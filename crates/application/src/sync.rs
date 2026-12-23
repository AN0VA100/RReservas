//! `SyncService` (SPEC §10): Google Calendar en ambos sentidos.
//!
//! PostgreSQL manda. Hacia afuera se **reconcilia** el estado actual de la reserva; hacia
//! adentro solo se anotan ocupaciones ajenas: un choque con una cita confirmada se avisa y se
//! audita, nunca la toca.

use std::{collections::HashSet, future::Future, sync::Arc};

use domain::{
    BookingId, ResourceId, TenantId,
    booking::BookingStatus,
    onboarding::{IntegrationProvider, IntegrationStatus},
    rbac::{Permission, Target, authorize},
    slots::TimeRange,
};
use jiff::{
    SignedDuration, Timestamp,
    civil::{Date, Time},
    tz::TimeZone,
};
use serde_json::json;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    AppError,
    audit::{AuditEntry, AuditMetadata},
    booking::{member_entry, member_of, timezone},
    booking_ports::StoreResult,
    onboarding::{OnboardingContext, OnboardingStore, StoredIntegration, open_account},
    outbox::{JOB_CALENDAR_SYNC, JOB_CALENDAR_WATCH, JobFailure, NewJob, OutboxJob, OutboxStore},
    ports::{GatewayAccount, InfraResult, Principal, Toolkit},
};

/// Los avisos del proveedor pueden perderse: cada tanto se sincroniza igual.
const SYNC_EVERY: SignedDuration = SignedDuration::from_mins(15);
/// Un canal se renueva cuando le queda menos que esto.
const RENEW_BEFORE: SignedDuration = SignedDuration::from_hours(24);
/// Tope de páginas de una sincronización.
const MAX_PAGES: usize = 200;
/// Hasta dónde se leen los calendarios externos (12 meses).
const WINDOW: SignedDuration = SignedDuration::from_hours(24 * 365);
const FULL_EVERY: SignedDuration = SignedDuration::from_hours(24 * 30);

fn ahead(from: Timestamp, by: SignedDuration) -> Result<Timestamp, JobFailure> {
    from.checked_add(by).map_err(|_| JobFailure {
        code: "calendar_window".to_owned(),
        permanent: true,
    })
}
const MAX_EVENT_ID_CHARS: usize = 1_024;

// ── Proveedor ───────────────────────────────────────────────────────────────

/// Lo que se publica en el calendario del local: sin datos del cliente.
#[derive(Debug, Clone)]
pub struct CalendarEvent {
    /// Derivado de la reserva, para que reintentar no duplique.
    pub id: String,
    pub booking_id: BookingId,
    pub summary: String,
    pub start: Timestamp,
    pub end: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventTime {
    At(Timestamp),
    /// Día completo; el fin es exclusivo.
    Day(Date),
}

#[derive(Debug, Clone)]
pub struct ExternalEvent {
    pub id: String,
    pub cancelled: bool,
    /// No ocupa agenda ("disponible").
    pub free: bool,
    pub start: Option<EventTime>,
    pub end: Option<EventTime>,
    /// `extendedProperties.private.booking_id`.
    pub booking_id: Option<String>,
}

#[derive(Debug, Default)]
pub struct EventPage {
    pub events: Vec<ExternalEvent>,
    pub next_page: Option<String>,
    /// Solo en la última página.
    pub next_sync_token: Option<String>,
}

pub enum Listing {
    Page(EventPage),
    /// `410 Gone`: el `sync_token` ya no sirve.
    Gone,
}

#[derive(Debug, Clone)]
pub struct WatchChannel {
    pub resource_id: String,
    pub expires_at: Timestamp,
}

pub trait CalendarProvider: Send + Sync + 'static {
    fn verify_credentials(
        &self,
        account: &GatewayAccount,
    ) -> impl Future<Output = InfraResult<bool>> + Send;
    /// Crea o reemplaza el evento `event.id`.
    fn upsert_event(
        &self,
        account: &GatewayAccount,
        calendar: &str,
        event: &CalendarEvent,
    ) -> impl Future<Output = InfraResult<()>> + Send;
    /// Borrar lo que no existe no es un error.
    fn delete_event(
        &self,
        account: &GatewayAccount,
        calendar: &str,
        event_id: &str,
    ) -> impl Future<Output = InfraResult<()>> + Send;
    /// Sin `sync_token`: eventos entre `since` y `until`.
    fn list_events(
        &self,
        account: &GatewayAccount,
        calendar: &str,
        sync_token: Option<&str>,
        since: Timestamp,
        until: Timestamp,
        page: Option<&str>,
    ) -> impl Future<Output = InfraResult<Listing>> + Send;
    /// Abre un canal de avisos. `None` si este despliegue no puede recibirlos.
    fn watch(
        &self,
        account: &GatewayAccount,
        calendar: &str,
        tenant: TenantId,
        channel_id: &str,
        token: &str,
    ) -> impl Future<Output = InfraResult<Option<WatchChannel>>> + Send;
    fn stop(
        &self,
        account: &GatewayAccount,
        channel_id: &str,
        resource_id: &str,
    ) -> impl Future<Output = InfraResult<()>> + Send;
    fn receives_notifications(&self) -> bool;
}

// ── Persistencia ────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct SyncState {
    pub id: Uuid,
    /// `None` = calendario general: sus eventos bloquean todo el local.
    pub resource_id: Option<ResourceId>,
    pub calendar_id: String,
    pub sync_token: Option<String>,
    pub channel_id: Option<String>,
    pub watch_resource_id: Option<String>,
    pub watch_expires_at: Option<Timestamp>,
    pub last_synced_at: Option<Timestamp>,
    /// Última vez que se leyó la ventana completa.
    pub full_synced_at: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarBooking {
    pub status: BookingStatus,
    pub start: Timestamp,
    pub end: Timestamp,
    pub service_name: String,
    /// Recursos que la cita tiene o tenía; los profesionales primero.
    pub resources: Vec<ResourceId>,
    pub event_id: Option<String>,
    pub state_id: Option<Uuid>,
}

#[derive(Debug, Clone)]
pub struct BusyEvent {
    pub event_id: String,
    pub range: TimeRange,
}

/// Cambios de una sincronización, a aplicar en una sola transacción.
#[derive(Debug, Default)]
pub struct SyncChanges {
    /// Reemplaza todos los bloques del calendario en vez de parchearlos.
    pub full: bool,
    pub busy: Vec<BusyEvent>,
    pub removed: Vec<String>,
    pub sync_token: Option<String>,
}

pub struct NewCalendar {
    pub id: Uuid,
    pub calendar_id: String,
    pub resource_id: Option<ResourceId>,
}

pub trait SyncStore: Send + Sync + 'static {
    /// Credenciales `google_calendar`, solo si están verificadas.
    fn calendar_integration(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<Option<StoredIntegration>>> + Send;
    fn states(&self, tenant: TenantId) -> impl Future<Output = StoreResult<Vec<SyncState>>> + Send;
    fn tenants_with_calendars(&self) -> impl Future<Output = StoreResult<Vec<TenantId>>> + Send;
    fn timezone(&self, tenant: TenantId) -> impl Future<Output = StoreResult<String>> + Send;
    fn calendar_booking(
        &self,
        tenant: TenantId,
        booking: BookingId,
    ) -> impl Future<Output = StoreResult<Option<CalendarBooking>>> + Send;
    /// Anota dónde quedó publicada la cita (`None` = en ninguna parte).
    fn record_event(
        &self,
        tenant: TenantId,
        booking: BookingId,
        event: Option<(&str, Uuid)>,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// De esos eventos, los que publicó esta plataforma: por `external_calendar_event_id` o
    /// porque su `booking_id` es una reserva del local.
    fn own_events(
        &self,
        tenant: TenantId,
        events: &[(String, Option<Uuid>)],
    ) -> impl Future<Output = StoreResult<HashSet<String>>> + Send;
    /// Escribe los bloques y el `sync_token`; por cada cita confirmada que choque, audita y
    /// encola el aviso una vez. Devuelve cuántos choques nuevos.
    fn apply_changes(
        &self,
        tenant: TenantId,
        state: &SyncState,
        changes: &SyncChanges,
    ) -> impl Future<Output = StoreResult<u32>> + Send;
    /// `410 Gone`: olvida el `sync_token`.
    fn reset_sync_token(
        &self,
        tenant: TenantId,
        state: Uuid,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Antes de llamar al proveedor, para que su primer aviso ya se reconozca.
    fn prepare_watch(
        &self,
        tenant: TenantId,
        state: Uuid,
        channel_id: &str,
        token_hash: [u8; 32],
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn confirm_watch(
        &self,
        tenant: TenantId,
        state: Uuid,
        channel: Option<&WatchChannel>,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Calendario del canal, comparando el hash del token en tiempo constante.
    fn state_by_channel(
        &self,
        tenant: TenantId,
        channel_id: &str,
        token_hash: [u8; 32],
    ) -> impl Future<Output = StoreResult<Option<Uuid>>> + Send;

    // Administración, con el contexto RLS del integrante.
    fn calendars(
        &self,
        context: OnboardingContext,
    ) -> impl Future<Output = StoreResult<Vec<SyncState>>> + Send;
    /// Encola además su primera sincronización y su canal.
    fn add_calendar(
        &self,
        context: OnboardingContext,
        calendar: NewCalendar,
        audit: AuditEntry,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn remove_calendar(
        &self,
        context: OnboardingContext,
        id: Uuid,
        audit: AuditEntry,
    ) -> impl Future<Output = StoreResult<Option<SyncState>>> + Send;
}

// ── Servicio ────────────────────────────────────────────────────────────────

pub struct SyncService<S, I, T, C, O> {
    store: Arc<S>,
    integrations: Arc<I>,
    tools: Arc<T>,
    calendar: Arc<C>,
    outbox: Arc<O>,
}

impl<S, I, T, C, O> Clone for SyncService<S, I, T, C, O> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            integrations: Arc::clone(&self.integrations),
            tools: Arc::clone(&self.tools),
            calendar: Arc::clone(&self.calendar),
            outbox: Arc::clone(&self.outbox),
        }
    }
}

fn state_job(job_type: &'static str, state: Uuid) -> NewJob {
    NewJob {
        job_type,
        dedupe_key: format!("{job_type}:{state}"),
        payload: json!({ "id": state }),
        run_at: None,
    }
}

/// Destino de una cita: el calendario de su profesional u otro recurso; si no, el general.
fn target<'a>(states: &'a [SyncState], resources: &[ResourceId]) -> Option<&'a SyncState> {
    resources
        .iter()
        .find_map(|r| states.iter().find(|s| s.resource_id == Some(*r)))
        .or_else(|| states.iter().find(|s| s.resource_id.is_none()))
}

fn instant(time: EventTime, tz: &TimeZone) -> Option<Timestamp> {
    match time {
        EventTime::At(at) => Some(at),
        EventTime::Day(date) => date
            .to_datetime(Time::midnight())
            .to_zoned_datetime(tz.clone())
            .ok()
            .map(|z| z.timestamp()),
    }
}

impl<S, I, T, C, O> SyncService<S, I, T, C, O>
where
    S: SyncStore,
    I: OnboardingStore,
    T: Toolkit,
    C: CalendarProvider,
    O: OutboxStore,
{
    pub fn new(
        store: Arc<S>,
        integrations: Arc<I>,
        tools: Arc<T>,
        calendar: Arc<C>,
        outbox: Arc<O>,
    ) -> Self {
        Self {
            store,
            integrations,
            tools,
            calendar,
            outbox,
        }
    }

    async fn account(&self, tenant: TenantId) -> Result<Option<GatewayAccount>, AppError> {
        self.store
            .calendar_integration(tenant)
            .await?
            .map(|stored| open_account(self.tools.as_ref(), &stored))
            .transpose()
    }

    // ── Hacia Google ────────────────────────────────────────────────────────

    /// Deja el calendario como dice la base para esta reserva.
    pub async fn push(&self, tenant: TenantId, booking: BookingId) -> Result<(), JobFailure> {
        let Some(account) = self.account(tenant).await? else {
            return Ok(());
        };
        let states = self.store.states(tenant).await?;
        let Some(found) = self.store.calendar_booking(tenant, booking).await? else {
            return Ok(());
        };
        let id = booking.as_uuid().simple().to_string();
        let current = found
            .state_id
            .and_then(|state| states.iter().find(|s| s.id == state));
        let wanted = matches!(
            found.status,
            BookingStatus::Confirmed
                | BookingStatus::CheckedIn
                | BookingStatus::Completed
                | BookingStatus::NoShow
        );
        let destination = target(&states, &found.resources);
        match destination.filter(|_| wanted) {
            Some(state) => {
                if let Some(old) = current.filter(|old| old.id != state.id) {
                    self.calendar
                        .delete_event(&account, &old.calendar_id, &id)
                        .await?;
                }
                let event = CalendarEvent {
                    id: id.clone(),
                    booking_id: booking,
                    summary: format!("Reserva · {}", found.service_name),
                    start: found.start,
                    end: found.end,
                };
                self.calendar
                    .upsert_event(&account, &state.calendar_id, &event)
                    .await?;
                self.store
                    .record_event(tenant, booking, Some((&id, state.id)))
                    .await?;
            }
            None => {
                // También sin anotación previa: un intento anterior pudo alcanzar a crearlo.
                if let Some(state) = current.or(destination) {
                    self.calendar
                        .delete_event(&account, &state.calendar_id, &id)
                        .await?;
                }
                if found.event_id.is_some() {
                    self.store.record_event(tenant, booking, None).await?;
                }
            }
        }
        // Si la cita cambió mientras se publicaba, se repite.
        let after = self.store.calendar_booking(tenant, booking).await?;
        if after.is_some_and(|a| a.status != found.status || a.start != found.start) {
            return Err(JobFailure {
                code: "booking_changed".to_owned(),
                permanent: false,
            });
        }
        Ok(())
    }

    // ── Desde Google ────────────────────────────────────────────────────────

    /// Aviso del proveedor: se comprueba el canal y se encola la sincronización.
    pub async fn notification(
        &self,
        tenant: TenantId,
        channel_id: &str,
        token: &str,
        resource_state: &str,
    ) -> Result<(), AppError> {
        let state = self
            .store
            .state_by_channel(tenant, channel_id, self.tools.sha256(token.as_bytes()))
            .await?
            .ok_or(AppError::InvalidSignature)?;
        // `sync` solo anuncia el canal nuevo.
        if resource_state != "sync" {
            self.outbox
                .enqueue_coalesced(tenant, state_job(JOB_CALENDAR_SYNC, state), false)
                .await?;
        }
        Ok(())
    }

    async fn fetch(
        &self,
        tenant: TenantId,
        account: &GatewayAccount,
        state: &SyncState,
        sync_token: Option<&str>,
    ) -> Result<Option<SyncChanges>, JobFailure> {
        let now = Timestamp::now();
        let until = ahead(now, WINDOW)?;
        let mut events = Vec::new();
        let mut page: Option<String> = None;
        let mut next_token = None;
        for _ in 0..MAX_PAGES {
            let listing = self
                .calendar
                .list_events(
                    account,
                    &state.calendar_id,
                    sync_token,
                    now,
                    until,
                    page.as_deref(),
                )
                .await?;
            let Listing::Page(found) = listing else {
                return Ok(None);
            };
            events.extend(found.events);
            next_token = found.next_sync_token;
            page = found.next_page;
            if page.is_none() {
                break;
            }
        }
        if page.is_some() || next_token.is_none() {
            return Err(JobFailure {
                code: "calendar_pages".to_owned(),
                permanent: false,
            });
        }

        events.retain(|e| !e.id.is_empty() && e.id.len() <= MAX_EVENT_ID_CHARS);
        let ids: Vec<(String, Option<Uuid>)> = events
            .iter()
            .map(|e| {
                let booking = e
                    .booking_id
                    .as_deref()
                    .and_then(|b| Uuid::try_parse(b).ok());
                (e.id.clone(), booking)
            })
            .collect();
        // Anti-eco: lo nuestro no es una ocupación ajena.
        let own = self.store.own_events(tenant, &ids).await?;
        let tz = timezone(&self.store.timezone(tenant).await?)?;
        let mut changes = SyncChanges {
            full: sync_token.is_none(),
            sync_token: next_token,
            ..SyncChanges::default()
        };
        for event in events {
            let range = event
                .start
                .and_then(|s| instant(s, &tz))
                .zip(event.end.and_then(|e| instant(e, &tz)))
                .and_then(|(start, end)| TimeRange::new(start, end).ok());
            match range {
                Some(range)
                    if !event.cancelled
                        && !event.free
                        && !own.contains(&event.id)
                        && range.end() > now
                        && range.start() < until =>
                {
                    changes.busy.push(BusyEvent {
                        event_id: event.id,
                        range,
                    });
                }
                _ => changes.removed.push(event.id),
            }
        }
        Ok(Some(changes))
    }

    /// Sincronización incremental; ante `410 Gone` olvida el token y rehace todo.
    pub async fn sync(&self, tenant: TenantId, state_id: Uuid) -> Result<(), JobFailure> {
        let Some(account) = self.account(tenant).await? else {
            return Ok(());
        };
        let Some(mut state) = self
            .store
            .states(tenant)
            .await?
            .into_iter()
            .find(|s| s.id == state_id)
        else {
            return Ok(());
        };
        // El token conserva la ventana con que nació: una vez al mes se relee completa.
        let fresh = match state.full_synced_at {
            Some(at) => ahead(at, FULL_EVERY)? > Timestamp::now(),
            None => false,
        };
        let mut changes = match state.sync_token.clone().filter(|_| fresh) {
            Some(token) => self.fetch(tenant, &account, &state, Some(&token)).await?,
            None => None,
        };
        if changes.is_none() {
            self.store.reset_sync_token(tenant, state.id).await?;
            state.sync_token = None;
            changes = self.fetch(tenant, &account, &state, None).await?;
        }
        let changes = changes.ok_or_else(|| JobFailure {
            code: "calendar_gone".to_owned(),
            permanent: false,
        })?;
        self.store.apply_changes(tenant, &state, &changes).await?;
        Ok(())
    }

    /// Abre o renueva el canal de avisos.
    pub async fn watch(&self, tenant: TenantId, state_id: Uuid) -> Result<(), JobFailure> {
        if !self.calendar.receives_notifications() {
            return Ok(());
        }
        let Some(account) = self.account(tenant).await? else {
            return Ok(());
        };
        let Some(state) = self
            .store
            .states(tenant)
            .await?
            .into_iter()
            .find(|s| s.id == state_id)
        else {
            return Ok(());
        };
        let channel = Uuid::new_v4().to_string();
        let secret = self.tools.random_secret()?;
        let token = Zeroizing::new(
            secret
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
        );
        self.store
            .prepare_watch(
                tenant,
                state.id,
                &channel,
                self.tools.sha256(token.as_bytes()),
            )
            .await?;
        let opened = self
            .calendar
            .watch(&account, &state.calendar_id, tenant, &channel, &token)
            .await?;
        self.store
            .confirm_watch(tenant, state.id, opened.as_ref())
            .await?;
        if let (Some(old), Some(resource)) = (&state.channel_id, &state.watch_resource_id) {
            // El canal viejo ya no se reconoce; cerrarlo es cortesía.
            let _ = self.calendar.stop(&account, old, resource).await;
        }
        Ok(())
    }

    /// Encola sincronizaciones atrasadas y renovaciones de canal.
    pub async fn schedule(&self) -> Result<(), AppError> {
        let now = Timestamp::now();
        let renew_at = now.checked_add(RENEW_BEFORE).unwrap_or(now);
        for tenant in self.store.tenants_with_calendars().await? {
            if self.store.calendar_integration(tenant).await?.is_none() {
                continue;
            }
            for state in self.store.states(tenant).await? {
                let stale = state
                    .last_synced_at
                    .is_none_or(|at| at.checked_add(SYNC_EVERY).is_ok_and(|due| due <= now));
                if stale {
                    self.outbox
                        .enqueue_coalesced(tenant, state_job(JOB_CALENDAR_SYNC, state.id), true)
                        .await?;
                }
                if self.calendar.receives_notifications()
                    && state.watch_expires_at.is_none_or(|at| at <= renew_at)
                {
                    self.outbox
                        .enqueue_coalesced(tenant, state_job(JOB_CALENDAR_WATCH, state.id), true)
                        .await?;
                }
            }
        }
        Ok(())
    }

    pub async fn sync_job(&self, job: &OutboxJob) -> Result<(), JobFailure> {
        self.sync(job.tenant_id, job.entity()?).await
    }

    pub async fn watch_job(&self, job: &OutboxJob) -> Result<(), JobFailure> {
        self.watch(job.tenant_id, job.entity()?).await
    }

    // ── Administración (`owner` con Step-Up) ────────────────────────────────

    fn authorized(principal: &Principal) -> Result<OnboardingContext, AppError> {
        let (staff, actor) = member_of(principal)?;
        let target = Target {
            tenant_id: Some(staff.tenant_id),
            ..Target::default()
        };
        authorize(&actor, Permission::IntegrationsWrite, &target)?;
        Ok(OnboardingContext {
            account_id: principal.account_id,
            staff,
        })
    }

    pub async fn verify_integration(
        &self,
        principal: &Principal,
    ) -> Result<IntegrationStatus, AppError> {
        let context = Self::authorized(principal)?;
        let provider = IntegrationProvider::GoogleCalendar;
        let stored = self
            .integrations
            .integration(context, provider)
            .await?
            .ok_or(AppError::NotFound)?;
        let account = open_account(self.tools.as_ref(), &stored)?;
        let status = if self.calendar.verify_credentials(&account).await? {
            IntegrationStatus::Verified
        } else {
            IntegrationStatus::Error
        };
        let mut audit = member_entry(
            principal,
            context.staff.tenant_id,
            "integration.verify",
            "tenant_integration",
            stored.id,
        );
        audit.metadata = AuditMetadata::default()
            .with("status", status.as_str())
            .map_err(|_| crate::InfraError("audit_metadata".to_owned()))?;
        if self
            .integrations
            .set_integration_status(context, provider, &stored.credentials_enc, status, audit)
            .await?
        {
            Ok(status)
        } else {
            Err(AppError::Conflict)
        }
    }

    pub async fn calendars(&self, principal: &Principal) -> Result<Vec<SyncState>, AppError> {
        let context = Self::authorized(principal)?;
        self.store.calendars(context).await
    }

    pub async fn add_calendar(
        &self,
        principal: &Principal,
        calendar_id: &str,
        resource_id: Option<ResourceId>,
    ) -> Result<Uuid, AppError> {
        let context = Self::authorized(principal)?;
        let calendar_id = calendar_id.trim();
        if !(1..=254).contains(&calendar_id.len())
            || !calendar_id.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(AppError::InvalidInput("calendar_id"));
        }
        let id = Uuid::new_v4();
        let audit = member_entry(
            principal,
            context.staff.tenant_id,
            "calendar.add",
            "calendar_sync_state",
            id,
        );
        self.store
            .add_calendar(
                context,
                NewCalendar {
                    id,
                    calendar_id: calendar_id.to_owned(),
                    resource_id,
                },
                audit,
            )
            .await?;
        Ok(id)
    }

    /// Deja de sincronizarlo y borra sus bloqueos; los eventos ya publicados quedan.
    pub async fn remove_calendar(&self, principal: &Principal, id: Uuid) -> Result<(), AppError> {
        let context = Self::authorized(principal)?;
        let audit = member_entry(
            principal,
            context.staff.tenant_id,
            "calendar.remove",
            "calendar_sync_state",
            id,
        );
        let removed = self
            .store
            .remove_calendar(context, id, audit)
            .await?
            .ok_or(AppError::NotFound)?;
        if let (Some(channel), Some(resource)) = (&removed.channel_id, &removed.watch_resource_id)
            && let Ok(Some(account)) = self.account(context.staff.tenant_id).await
        {
            let _ = self.calendar.stop(&account, channel, resource).await;
        }
        Ok(())
    }
}
