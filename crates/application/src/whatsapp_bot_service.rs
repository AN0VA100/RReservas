//! `WhatsAppBotService` (SPEC §10): menús sobre [`BookingService`] y [`RescheduleService`].
//!
//! - Los botones no se creen: cada uno se revalida contra PostgreSQL al tocarlo.
//! - El enlace de pago solo existe si la reserva existe, y la reserva exige cada
//!   consentimiento aceptado por separado.
//! - Reagendar solo crea una solicitud `pending`.
//! - No hay dónde poner notas sensibles ni fotos: el bot no las pide ni las lee.

use std::{future::Future, sync::Arc};

use domain::{
    BookingId, Clp, ServiceId, TenantId,
    booking::BookingStatus,
    contact::PhoneE164,
    onboarding::Slug,
    types::{Channel, ConsentType, DurationMode, KeyScope, PaymentMode},
};
use jiff::{SignedDuration, Timestamp, civil::Date, tz::TimeZone};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    AppError,
    booking::{
        AcceptedConsents, AvailabilityQuery, BookingRequest, BookingService, ClientMeta,
        GuestContact,
    },
    booking_ports::{BookingStore, MenuService, PublicMenu, StoreResult},
    notifications::{MailError, NotificationStore, SealedField, Template, job_notice},
    outbox::{JobFailure, OutboxJob},
    ports::{Toolkit, WrappedKey},
    reschedule::{Client, Proposal, RescheduleService},
};

/// Máximos de Meta para el cuerpo de un mensaje con botones y de uno de texto.
const BUTTON_BODY_CHARS: usize = 1024;
const TEXT_CHARS: usize = 4096;
/// Filas que admite una lista de WhatsApp.
const ROWS: usize = 10;
/// Días hacia adelante que se ofrecen.
const DAYS_AHEAD: i64 = 14;
/// Inactividad tras la cual la conversación empieza de nuevo.
const DRAFT_TTL: SignedDuration = SignedDuration::from_mins(30);
/// Ventana de Meta para texto libre, con margen; fuera de ella solo plantillas.
const FREE_TEXT_WINDOW: SignedDuration = SignedDuration::from_mins(24 * 60 - 5);
/// Cuánto se recuerda un `wamid`.
const DEDUPE_TTL: SignedDuration = SignedDuration::from_hours(24 * 7);
const RESERVE_PREFIX: &str = "RESERVAR-";

/// Mensaje entrante ya autenticado. `from` es PII.
pub struct Inbound {
    pub wamid: String,
    /// Número que recibió el mensaje.
    pub phone_number_id: String,
    /// Remitente en dígitos, con código de país.
    pub from: Zeroizing<String>,
    pub profile_name: Option<String>,
    pub input: Input,
}

pub enum Input {
    Text(String),
    /// Identificador del botón o de la fila tocada.
    Choice(String),
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    pub id: String,
    pub title: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outbound {
    Text(String),
    /// Hasta 3 botones.
    Buttons {
        body: String,
        buttons: Vec<Choice>,
    },
    /// Hasta 10 filas.
    List {
        body: String,
        button: String,
        rows: Vec<Choice>,
    },
    /// Plantilla *Utilidad* aprobada en Meta.
    Template {
        name: &'static str,
        language: String,
        params: Vec<String>,
    },
}

pub trait WhatsAppProvider: Send + Sync + 'static {
    fn send(
        &self,
        phone_number_id: &str,
        to: &str,
        message: &Outbound,
    ) -> impl Future<Output = Result<(), MailError>> + Send;
}

/// Conversación con un número en el número central. Sin PII: el número solo queda como índice ciego.
pub struct Session {
    pub id: Uuid,
    pub phone_bidx: [u8; 32],
    pub state: String,
    pub draft: serde_json::Value,
    pub expires_at: Timestamp,
}

pub struct NewSession {
    pub session: Session,
    /// Solo se usan si la conversación es nueva.
    pub key: WrappedKey,
    pub last_message_id: String,
}

pub trait WhatsAppStore: Send + Sync + 'static {
    /// `false` si ese `wamid` ya se procesó, o se está procesando.
    fn claim_event(
        &self,
        wamid: &str,
        expires_at: Timestamp,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    /// Procesado: un reintento de Meta ya no lo repite.
    fn finish_event(&self, wamid: &str) -> impl Future<Output = StoreResult<()>> + Send;
    /// Permite que Meta reintente un mensaje cuyo proceso falló.
    fn release_event(&self, wamid: &str) -> impl Future<Output = StoreResult<()>> + Send;
    fn session(
        &self,
        phone_bidx: [u8; 32],
    ) -> impl Future<Output = StoreResult<Option<Session>>> + Send;
    fn save_session(&self, session: &NewSession) -> impl Future<Output = StoreResult<()>> + Send;
    /// Último mensaje recibido de ese número.
    fn last_inbound(
        &self,
        phone_bidx: [u8; 32],
    ) -> impl Future<Output = StoreResult<Option<Timestamp>>> + Send;
}

/// Número central del despliegue.
#[derive(Debug, Clone)]
pub struct BotSettings {
    pub phone_number_id: String,
    /// Base pública del frontend, para el enlace de gestión.
    pub app_url: String,
    pub template_language: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Received {
    Handled {
        /// Respuestas que el proveedor no aceptó; no se reintentan.
        failed_sends: u32,
    },
    Duplicate,
    /// Para otro número o con un remitente ilegible.
    Ignored,
}

#[derive(Default, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Step {
    #[default]
    Idle,
    ConsentRefund,
    ConsentAge,
    Reminder,
}

impl Step {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::ConsentRefund => "consent_refund",
            Self::ConsentAge => "consent_age",
            Self::Reminder => "reminder",
        }
    }
}

/// Lo elegido hasta ahora: identificadores, horas y versiones aceptadas. Sin PII.
#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(default)]
struct Draft {
    slug: Option<String>,
    service: Option<Uuid>,
    duration_min: Option<u32>,
    start: Option<i64>,
    /// Une los botones de consentimiento a esta selección y evita reservarla dos veces.
    nonce: Option<String>,
    refund_version: Option<String>,
    age_version: Option<String>,
    #[serde(skip)]
    step: Step,
}

impl Draft {
    /// Conserva el local y olvida la selección.
    fn reset(&mut self) {
        *self = Self {
            slug: self.slug.take(),
            ..Self::default()
        };
    }
}

fn choice(id: impl Into<String>, title: impl Into<String>) -> Choice {
    Choice {
        id: id.into(),
        title: title.into(),
        description: None,
    }
}

fn text(body: impl Into<String>) -> Outbound {
    Outbound::Text(body.into())
}

/// Sin saltos de línea: un nombre del local no puede fabricar párrafos.
fn line(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn clp(amount: i64) -> String {
    let digits = amount.to_string();
    let mut out = String::from("$");
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push('.');
        }
        out.push(c);
    }
    out
}

fn zone(name: &str) -> Result<TimeZone, AppError> {
    crate::booking::timezone(name)
}

fn day_label(date: Date) -> String {
    const DAYS: [&str; 7] = ["dom", "lun", "mar", "mié", "jue", "vie", "sáb"];
    let day = usize::try_from(date.weekday().to_sunday_zero_offset()).unwrap_or(0);
    format!("{} {:02}/{:02}", DAYS[day % 7], date.day(), date.month())
}

fn when(at: Timestamp, tz: &TimeZone) -> String {
    let local = at.to_zoned_datetime(tz.clone());
    format!(
        "{} a las {:02}:{:02}",
        day_label(local.date()),
        local.hour(),
        local.minute()
    )
}

fn clock(at: Timestamp, tz: &TimeZone) -> String {
    let local = at.to_zoned_datetime(tz.clone());
    format!("{:02}:{:02}", local.hour(), local.minute())
}

fn today(tz: &TimeZone) -> Date {
    Timestamp::now().to_zoned_datetime(tz.clone()).date()
}

fn plus_days(date: Date, days: i64) -> Result<Date, AppError> {
    date.checked_add(jiff::Span::new().days(days))
        .map_err(|_| AppError::InvalidInput("fecha"))
}

/// Fechas locales con horas libres, sin repetir.
fn days_of(starts: &[Timestamp], tz: &TimeZone) -> Vec<Date> {
    let mut days: Vec<Date> = starts
        .iter()
        .map(|t| t.to_zoned_datetime(tz.clone()).date())
        .collect();
    days.dedup();
    days
}

/// Una página de filas, dejando la última para "Ver más" si sobran.
fn page(mut all: Vec<Choice>, offset: usize, more: impl Fn(usize) -> String) -> Vec<Choice> {
    let offset = if offset < all.len() { offset } else { 0 };
    let mut rows = all.split_off(offset);
    if rows.len() > ROWS {
        rows.truncate(ROWS - 1);
        rows.push(choice(more(offset + ROWS - 1), "Ver más"));
    }
    rows
}

/// Lo que se acepta se muestra entero: la evidencia guarda el hash del texto completo, así que
/// no puede llegar recortado. Si no cabe junto a los botones, va antes en mensajes de texto.
fn consent_prompt(document: String, buttons: Vec<Choice>) -> Vec<Outbound> {
    if document.chars().count() <= BUTTON_BODY_CHARS {
        return vec![Outbound::Buttons {
            body: document,
            buttons,
        }];
    }
    let chars: Vec<char> = document.chars().collect();
    let mut replies: Vec<Outbound> = chars
        .chunks(TEXT_CHARS)
        .map(|part| text(part.iter().collect::<String>()))
        .collect();
    replies.push(Outbound::Buttons {
        body: "¿Aceptas lo anterior?".to_owned(),
        buttons,
    });
    replies
}

fn main_menu(body: impl Into<String>) -> Outbound {
    Outbound::Buttons {
        body: body.into(),
        buttons: vec![choice("menu", "Reservar"), choice("mine", "Mis horas")],
    }
}

fn no_link_yet() -> Outbound {
    main_menu(
        "Para reservar, abre el enlace de WhatsApp del local que quieres visitar. \
         Si ya reservaste por aquí, toca \"Mis horas\".",
    )
}

/// Una cita propia, con lo necesario para mostrarla.
struct Mine {
    tenant: TenantId,
    booking: BookingId,
    status: BookingStatus,
    start: Timestamp,
    tz: TimeZone,
    tenant_name: String,
    service_name: String,
    manage_token: Option<SealedField>,
}

pub struct WhatsAppBotService<S, T, W, N, P> {
    bookings: BookingService<S, T>,
    reschedules: RescheduleService<S>,
    tools: Arc<T>,
    store: Arc<W>,
    notices: Arc<N>,
    provider: Arc<P>,
    settings: Arc<BotSettings>,
}

impl<S, T, W, N, P> Clone for WhatsAppBotService<S, T, W, N, P> {
    fn clone(&self) -> Self {
        Self {
            bookings: self.bookings.clone(),
            reschedules: self.reschedules.clone(),
            tools: Arc::clone(&self.tools),
            store: Arc::clone(&self.store),
            notices: Arc::clone(&self.notices),
            provider: Arc::clone(&self.provider),
            settings: Arc::clone(&self.settings),
        }
    }
}

impl<S, T, W, N, P> WhatsAppBotService<S, T, W, N, P>
where
    S: BookingStore,
    T: Toolkit,
    W: WhatsAppStore,
    N: NotificationStore,
    P: WhatsAppProvider,
{
    pub fn new(
        bookings: BookingService<S, T>,
        reschedules: RescheduleService<S>,
        tools: Arc<T>,
        store: Arc<W>,
        notices: Arc<N>,
        provider: Arc<P>,
        settings: BotSettings,
    ) -> Self {
        Self {
            bookings,
            reschedules,
            tools,
            store,
            notices,
            provider,
            settings: Arc::new(settings),
        }
    }

    /// Procesa un mensaje una sola vez y responde en la conversación.
    pub async fn receive(&self, inbound: Inbound) -> Result<Received, AppError> {
        if inbound.phone_number_id != self.settings.phone_number_id
            || inbound.wamid.is_empty()
            || inbound.wamid.len() > 256
        {
            return Ok(Received::Ignored);
        }
        let Ok(phone) = PhoneE164::parse(&format!("+{}", inbound.from.as_str())) else {
            return Ok(Received::Ignored);
        };
        let expires = Timestamp::now()
            .checked_add(DEDUPE_TTL)
            .map_err(|_| AppError::InvalidInput("fecha"))?;
        if !self.store.claim_event(&inbound.wamid, expires).await? {
            return Ok(Received::Duplicate);
        }
        let replies = match self.process(&inbound, &phone).await {
            Ok(replies) => replies,
            Err(error) => {
                self.store.release_event(&inbound.wamid).await?;
                return Err(error);
            }
        };
        self.store.finish_event(&inbound.wamid).await?;
        let mut failed_sends = 0;
        for reply in &replies {
            let sent = self
                .provider
                .send(&self.settings.phone_number_id, &inbound.from, reply)
                .await;
            if sent.is_err() {
                failed_sends += 1;
            }
        }
        Ok(Received::Handled { failed_sends })
    }

    async fn process(
        &self,
        inbound: &Inbound,
        phone: &PhoneE164,
    ) -> Result<Vec<Outbound>, AppError> {
        let bidx = self.tools.blind_phone(phone).0;
        let found = self.store.session(bidx).await?;
        let session_id = found.as_ref().map_or_else(Uuid::new_v4, |s| s.id);
        let mut draft = match found {
            Some(session) => {
                let mut draft: Draft = serde_json::from_value(session.draft).unwrap_or_default();
                if session.expires_at <= Timestamp::now() {
                    draft.reset();
                } else {
                    draft.step = [Step::ConsentRefund, Step::ConsentAge, Step::Reminder]
                        .into_iter()
                        .find(|s| s.as_str() == session.state)
                        .unwrap_or_default();
                }
                draft
            }
            None => Draft::default(),
        };

        let replies = match self.dispatch(inbound, phone, bidx, &mut draft).await {
            Ok(replies) => replies,
            Err(AppError::Infra(error)) => return Err(error.into()),
            // Un botón de algo que ya no existe o ya no se puede hacer.
            Err(_) => {
                draft.reset();
                vec![main_menu("Esa opción ya no está disponible.")]
            }
        };

        let key = self
            .tools
            .new_data_key(KeyScope::GuestBooking, session_id)?;
        self.store
            .save_session(&NewSession {
                session: Session {
                    id: session_id,
                    phone_bidx: bidx,
                    state: draft.step.as_str().to_owned(),
                    draft: serde_json::to_value(&draft)
                        .map_err(|_| AppError::InvalidInput("draft"))?,
                    expires_at: Timestamp::now()
                        .checked_add(DRAFT_TTL)
                        .map_err(|_| AppError::InvalidInput("fecha"))?,
                },
                key,
                last_message_id: inbound.wamid.clone(),
            })
            .await?;
        Ok(replies)
    }

    async fn dispatch(
        &self,
        inbound: &Inbound,
        phone: &PhoneE164,
        bidx: [u8; 32],
        draft: &mut Draft,
    ) -> Result<Vec<Outbound>, AppError> {
        let id = match &inbound.input {
            Input::Choice(id) => id.as_str(),
            Input::Text(body) => return self.on_text(body, bidx, draft).await,
            Input::Other => return self.fallback(draft).await,
        };
        let parts: Vec<&str> = id.split(':').collect();
        let number = |v: &str| {
            v.parse::<i64>()
                .map_err(|_| AppError::InvalidInput("opción"))
        };
        let offset = |v: &str| {
            v.parse::<usize>()
                .map_err(|_| AppError::InvalidInput("opción"))
        };
        let uuid = |v: &str| Uuid::try_parse(v).map_err(|_| AppError::InvalidInput("opción"));
        let date = |v: &str| {
            v.parse::<Date>()
                .map_err(|_| AppError::InvalidInput("opción"))
        };
        match parts.as_slice() {
            ["menu"] => self.services(draft, 0).await,
            ["menu", from] => self.services(draft, offset(from)?).await,
            ["mine"] => self.mine(bidx).await,
            ["svc", service] => self.choose_service(draft, uuid(service)?).await,
            ["dur", minutes] => {
                draft.duration_min = u32::try_from(number(minutes)?).ok();
                self.days(draft).await
            }
            ["days"] => self.days(draft).await,
            ["day", day, from] => self.times(draft, date(day)?, offset(from)?).await,
            ["slot", service, start, minutes] => {
                draft.reset();
                draft.service = Some(uuid(service)?);
                draft.duration_min = match number(minutes)? {
                    0 => None,
                    m => u32::try_from(m).ok(),
                };
                self.choose_slot(draft, number(start)?).await
            }
            ["ok", nonce] => self.consent(draft, Step::ConsentRefund, nonce).await,
            ["age", nonce] => self.consent(draft, Step::ConsentAge, nonce).await,
            ["rem", nonce, answer] => {
                if draft.step != Step::Reminder || draft.nonce.as_deref() != Some(*nonce) {
                    return self.stale(draft).await;
                }
                self.create(draft, phone, inbound, *answer == "y").await
            }
            ["no", _] => {
                draft.reset();
                Ok(vec![main_menu("No se hizo ninguna reserva.")])
            }
            ["bk", booking] => self.show(bidx, uuid(booking)?).await,
            ["rs", booking] => self.move_days(bidx, uuid(booking)?).await,
            ["rsd", booking, day, from] => {
                self.move_times(bidx, uuid(booking)?, date(day)?, offset(from)?)
                    .await
            }
            ["rss", booking, start] => {
                self.move_confirm(bidx, uuid(booking)?, number(start)?)
                    .await
            }
            ["rsok", booking, start] => {
                self.move_request(bidx, uuid(booking)?, number(start)?)
                    .await
            }
            _ => self.fallback(draft).await,
        }
    }

    async fn on_text(
        &self,
        body: &str,
        bidx: [u8; 32],
        draft: &mut Draft,
    ) -> Result<Vec<Outbound>, AppError> {
        let body = body.trim();
        let slug = body
            .get(..RESERVE_PREFIX.len())
            .filter(|p| p.eq_ignore_ascii_case(RESERVE_PREFIX))
            .and_then(|_| body.get(RESERVE_PREFIX.len()..))
            .map(|s| s.trim().to_ascii_lowercase());
        if let Some(slug) = slug {
            *draft = Draft::default();
            let Ok(slug) = Slug::parse(&slug) else {
                return Ok(vec![no_link_yet()]);
            };
            draft.slug = Some(slug.as_str().to_owned());
            return match self.services(draft, 0).await {
                Err(AppError::NotFound) => {
                    draft.slug = None;
                    Ok(vec![no_link_yet()])
                }
                other => other,
            };
        }
        if body.eq_ignore_ascii_case("mis horas") {
            return self.mine(bidx).await;
        }
        self.fallback(draft).await
    }

    async fn fallback(&self, draft: &mut Draft) -> Result<Vec<Outbound>, AppError> {
        draft.reset();
        Ok(vec![if draft.slug.is_some() {
            main_menu("¿Qué necesitas?")
        } else {
            no_link_yet()
        }])
    }

    /// Un botón de consentimiento de una selección anterior.
    async fn stale(&self, draft: &mut Draft) -> Result<Vec<Outbound>, AppError> {
        draft.reset();
        let mut replies = vec![text("Ese menú ya no está vigente. Elige de nuevo.")];
        replies.extend(self.services(draft, 0).await?);
        Ok(replies)
    }

    async fn menu_of(&self, draft: &Draft) -> Result<(String, PublicMenu), AppError> {
        let slug = draft.slug.clone().ok_or(AppError::NotFound)?;
        let menu = self.bookings.menu(&slug).await?;
        Ok((slug, menu))
    }

    async fn service_of(&self, draft: &Draft) -> Result<(String, String, MenuService), AppError> {
        let (slug, menu) = self.menu_of(draft).await?;
        let service = draft.service.ok_or(AppError::NotFound)?;
        let found = menu
            .services
            .into_iter()
            .find(|s| s.id.as_uuid() == service)
            .ok_or(AppError::NotFound)?;
        Ok((slug, menu.tenant_name, found))
    }

    async fn services(&self, draft: &mut Draft, from: usize) -> Result<Vec<Outbound>, AppError> {
        if draft.slug.is_none() {
            return Ok(vec![no_link_yet()]);
        }
        draft.reset();
        let (_, menu) = self.menu_of(draft).await?;
        let tenant = line(&menu.tenant_name);
        if menu.services.is_empty() {
            return Ok(vec![text(format!(
                "{tenant} no tiene servicios para reservar."
            ))]);
        }
        let rows = menu
            .services
            .iter()
            .map(|s| Choice {
                id: format!("svc:{}", s.id.as_uuid()),
                title: line(&s.name),
                description: Some(format!("{} · {}", line(&s.name), clp(s.price_clp))),
            })
            .collect();
        Ok(vec![Outbound::List {
            body: format!("Reservas en {tenant}. ¿Qué servicio quieres?"),
            button: "Ver servicios".to_owned(),
            rows: page(rows, from, |next| format!("menu:{next}")),
        }])
    }

    async fn choose_service(
        &self,
        draft: &mut Draft,
        service: Uuid,
    ) -> Result<Vec<Outbound>, AppError> {
        draft.reset();
        draft.service = Some(service);
        let (_, _, found) = self.service_of(draft).await?;
        if found.duration_mode == DurationMode::Fixed
            || found.min_duration_min == found.max_duration_min
        {
            return self.days(draft).await;
        }
        let step = found.step_min.max(1);
        let count = (found.max_duration_min - found.min_duration_min) / step + 1;
        // Con demasiadas opciones se ofrecen salteadas, siempre en múltiplos del paso.
        let stride = step * count.div_ceil(ROWS as u32).max(1);
        let rows = (found.min_duration_min..=found.max_duration_min)
            .step_by(stride as usize)
            .map(|m| choice(format!("dur:{m}"), format!("{m} minutos")))
            .collect();
        Ok(vec![Outbound::List {
            body: "¿Cuánto tiempo necesitas?".to_owned(),
            button: "Ver duraciones".to_owned(),
            rows,
        }])
    }

    /// Horas libres reales entre dos fechas.
    async fn free(
        &self,
        draft: &Draft,
        from: Date,
        to: Date,
    ) -> Result<crate::booking::Availability, AppError> {
        self.bookings
            .availability(
                draft.slug.as_deref().ok_or(AppError::NotFound)?,
                AvailabilityQuery {
                    service_id: ServiceId::from_uuid(draft.service.ok_or(AppError::NotFound)?),
                    from,
                    to,
                    addon_ids: Vec::new(),
                    duration_min: draft.duration_min,
                    resource_id: None,
                },
            )
            .await
    }

    async fn days(&self, draft: &mut Draft) -> Result<Vec<Outbound>, AppError> {
        // La zona del local aún no se conoce: un día de margen y la respuesta la trae.
        let from = today(&TimeZone::UTC);
        let found = self
            .free(draft, plus_days(from, -1)?, plus_days(from, DAYS_AHEAD)?)
            .await?;
        let tz = zone(&found.timezone)?;
        let starts: Vec<Timestamp> = found.slots.iter().map(|s| s.start()).collect();
        let rows: Vec<Choice> = days_of(&starts, &tz)
            .into_iter()
            .take(ROWS)
            .map(|d| choice(format!("day:{d}:0"), day_label(d)))
            .collect();
        if rows.is_empty() {
            return Ok(vec![main_menu("No quedan horas en los próximos días.")]);
        }
        Ok(vec![Outbound::List {
            body: "¿Qué día te acomoda?".to_owned(),
            button: "Ver días".to_owned(),
            rows,
        }])
    }

    async fn times(
        &self,
        draft: &mut Draft,
        day: Date,
        from: usize,
    ) -> Result<Vec<Outbound>, AppError> {
        let found = self.free(draft, day, day).await?;
        let tz = zone(&found.timezone)?;
        let service = draft.service.ok_or(AppError::NotFound)?;
        let minutes = draft.duration_min.unwrap_or(0);
        let rows: Vec<Choice> = found
            .slots
            .iter()
            .map(|s| {
                choice(
                    format!("slot:{service}:{}:{minutes}", s.start().as_second()),
                    clock(s.start(), &tz),
                )
            })
            .collect();
        if rows.is_empty() {
            return self.days(draft).await;
        }
        Ok(vec![Outbound::List {
            body: format!("Horas libres el {}", day_label(day)),
            button: "Ver horas".to_owned(),
            rows: page(rows, from, |next| format!("day:{day}:{next}")),
        }])
    }

    /// Sigue libre: la disponibilidad se vuelve a calcular contra la base.
    async fn still_free(
        &self,
        draft: &Draft,
        start: Timestamp,
    ) -> Result<(Option<crate::booking::Availability>, Date), AppError> {
        let utc = start.to_zoned_datetime(TimeZone::UTC).date();
        let around = self
            .free(draft, plus_days(utc, -1)?, plus_days(utc, 1)?)
            .await?;
        let tz = zone(&around.timezone)?;
        let day = start.to_zoned_datetime(tz).date();
        let free = around.slots.iter().any(|s| s.start() == start);
        Ok((free.then_some(around), day))
    }

    async fn taken(&self, draft: &mut Draft, day: Date) -> Result<Vec<Outbound>, AppError> {
        draft.step = Step::Idle;
        draft.start = None;
        draft.nonce = None;
        let mut replies = vec![text(
            "Esa hora ya no está disponible. Estas son otras opciones:",
        )];
        replies.extend(self.times(draft, day, 0).await?);
        Ok(replies)
    }

    async fn choose_slot(&self, draft: &mut Draft, start: i64) -> Result<Vec<Outbound>, AppError> {
        let at = Timestamp::from_second(start).map_err(|_| AppError::InvalidInput("hora"))?;
        let (free, day) = self.still_free(draft, at).await?;
        let Some(free) = free else {
            return self.taken(draft, day).await;
        };
        draft.start = Some(start);
        draft.nonce = Some(Uuid::new_v4().simple().to_string());
        let tz = zone(&free.timezone)?;
        let (_, tenant, service) = self.service_of(draft).await?;
        let summary = format!(
            "{}\n{}\n{}\nPrecio: {}. Para reservar se paga un abono.",
            line(&tenant),
            line(&service.name),
            when(at, &tz),
            clp(Clp::new(service.price_clp)?.amount()),
        );
        self.ask_refund(draft, &free, summary)
    }

    fn ask_refund(
        &self,
        draft: &mut Draft,
        free: &crate::booking::Availability,
        summary: String,
    ) -> Result<Vec<Outbound>, AppError> {
        let nonce = draft.nonce.clone().ok_or(AppError::NotFound)?;
        let (_, document) = free
            .documents
            .iter()
            .find(|(kind, _)| *kind == ConsentType::PaymentNonRefundable)
            .ok_or(AppError::NotFound)?;
        draft.step = Step::ConsentRefund;
        draft.refund_version = Some(document.version.clone());
        draft.age_version = None;
        let mut replies = vec![text(summary)];
        replies.extend(consent_prompt(
            document.text.clone(),
            vec![
                choice(format!("ok:{nonce}"), "Acepto"),
                choice(format!("no:{nonce}"), "No acepto"),
            ],
        ));
        Ok(replies)
    }

    fn ask_reminder(
        &self,
        draft: &mut Draft,
        free: &crate::booking::Availability,
    ) -> Result<Vec<Outbound>, AppError> {
        let nonce = draft.nonce.clone().ok_or(AppError::NotFound)?;
        draft.step = Step::Reminder;
        Ok(consent_prompt(
            format!("Opcional: {}", free.reminders_document.text),
            vec![
                choice(format!("rem:{nonce}:y"), "Sí, recordarme"),
                choice(format!("rem:{nonce}:n"), "No, gracias"),
            ],
        ))
    }

    /// Cada consentimiento es un paso propio; ninguno va premarcado ni agrupado.
    async fn consent(
        &self,
        draft: &mut Draft,
        step: Step,
        nonce: &str,
    ) -> Result<Vec<Outbound>, AppError> {
        if draft.step != step || draft.nonce.as_deref() != Some(nonce) {
            // Doble toque: el paso ya avanzó y no se repite nada.
            if draft.nonce.as_deref() == Some(nonce) {
                return Ok(Vec::new());
            }
            return self.stale(draft).await;
        }
        let start = draft.start.ok_or(AppError::NotFound)?;
        let at = Timestamp::from_second(start).map_err(|_| AppError::InvalidInput("hora"))?;
        let (free, day) = self.still_free(draft, at).await?;
        let Some(free) = free else {
            return self.taken(draft, day).await;
        };
        let age = free
            .documents
            .iter()
            .find(|(kind, _)| *kind == ConsentType::Age18Plus);
        match (step, age) {
            (Step::ConsentRefund, Some((_, document))) => {
                draft.step = Step::ConsentAge;
                Ok(consent_prompt(
                    document.text.clone(),
                    vec![
                        choice(format!("age:{nonce}"), "Sí, lo declaro"),
                        choice(format!("no:{nonce}"), "No"),
                    ],
                ))
            }
            (Step::ConsentAge, age) => {
                draft.age_version = age.map(|(_, d)| d.version.clone());
                self.ask_reminder(draft, &free)
            }
            _ => self.ask_reminder(draft, &free),
        }
    }

    async fn create(
        &self,
        draft: &mut Draft,
        phone: &PhoneE164,
        inbound: &Inbound,
        remind: bool,
    ) -> Result<Vec<Outbound>, AppError> {
        let start = draft.start.ok_or(AppError::NotFound)?;
        let at = Timestamp::from_second(start).map_err(|_| AppError::InvalidInput("hora"))?;
        let (free, day) = self.still_free(draft, at).await?;
        let Some(free) = free else {
            return self.taken(draft, day).await;
        };
        let tz = zone(&free.timezone)?;
        let nonce = draft.nonce.clone().ok_or(AppError::NotFound)?;
        let (slug, _, service) = self.service_of(draft).await?;
        let name: String = inbound
            .profile_name
            .as_deref()
            .map(line)
            .unwrap_or_default()
            .trim()
            .chars()
            .take(120)
            .collect();
        let request = BookingRequest {
            channel: Channel::Whatsapp,
            service_id: service.id,
            addon_ids: Vec::new(),
            duration_min: draft.duration_min,
            start_at: at,
            resource_ids: Vec::new(),
            payment_mode: PaymentMode::Deposit,
            guest: Some(GuestContact {
                full_name: if name.is_empty() {
                    "Cliente de WhatsApp".to_owned()
                } else {
                    name
                },
                email: None,
                phone: Some(phone.as_str().to_owned()),
            }),
            customer_notes: None,
            sensitive_notes: None,
            consents: AcceptedConsents {
                payment_non_refundable: draft.refund_version.clone(),
                age_18_plus: draft.age_version.clone(),
                sensitive_data_processing: None,
                operational_reminders: remind.then(|| free.reminders_document.version.clone()),
            },
            idempotency_key: format!("wa-{nonce}"),
            meta: ClientMeta {
                ip: None,
                user_agent: Some("whatsapp".to_owned()),
            },
        };
        let created = self.bookings.create(&slug, None, request).await;
        draft.step = Step::Idle;
        match created {
            Ok(created) => {
                draft.reset();
                let link = self.link(&created.manage_token);
                Ok(vec![text(match created.hold_expires_at {
                    Some(limit) => format!(
                        "Reservamos tu hora por un momento. Paga el abono de {} antes de las {} \
                         o se liberará:\n{link}",
                        clp(created.due_now.amount()),
                        clock(limit, &tz),
                    ),
                    None => format!(
                        "Recibimos tu solicitud. El local debe aprobarla y te avisaremos por \
                         aquí.\n{link}"
                    ),
                })])
            }
            Err(AppError::SlotTaken) => self.taken(draft, day).await,
            Err(AppError::DuplicateIdempotencyKey) => {
                draft.reset();
                Ok(vec![main_menu("Esa reserva ya está registrada.")])
            }
            Err(AppError::UnpaidLimit) => {
                draft.reset();
                Ok(vec![main_menu(
                    "Ya tienes reservas sin pagar en este local. Págalas o espera a que venzan.",
                )])
            }
            Err(AppError::BookingNotAllowed) => {
                draft.reset();
                Ok(vec![text("No es posible reservar en este local.")])
            }
            // El texto legal cambió entre que se mostró y se aceptó: se muestra el vigente.
            Err(AppError::ConsentRequired(_)) => {
                draft.nonce = Some(Uuid::new_v4().simple().to_string());
                self.ask_refund(draft, &free, "Las condiciones cambiaron.".to_owned())
            }
            Err(other) => Err(other),
        }
    }

    fn link(&self, token: &str) -> String {
        format!(
            "{}/manage/{token}",
            self.settings.app_url.trim_end_matches('/')
        )
    }

    fn open(&self, field: &SealedField) -> Result<Option<Zeroizing<String>>, AppError> {
        if field.key.wrapped.is_none() {
            return Ok(None);
        }
        let plain = self
            .tools
            .decrypt(&field.key, &field.context, &field.sealed)?;
        Ok(Some(Zeroizing::new(
            String::from_utf8_lossy(&plain).into_owned(),
        )))
    }

    async fn load(&self, tenant: TenantId, booking: BookingId) -> Result<Option<Mine>, AppError> {
        let Some(found) = self.notices.booking_notice(tenant, booking).await? else {
            return Ok(None);
        };
        Ok(Some(Mine {
            tenant,
            booking,
            status: found.status,
            start: found.start,
            tz: zone(&found.timezone)?,
            tenant_name: found.tenant_name,
            service_name: found.service_name,
            manage_token: found.manage_token,
        }))
    }

    /// La cita, solo si es de este número: el identificador de un botón no prueba nada.
    async fn owned(&self, bidx: [u8; 32], booking: Uuid) -> Result<Mine, AppError> {
        let (tenant, id) = self
            .bookings
            .of_whatsapp_phone(bidx)
            .await?
            .into_iter()
            .find(|(_, id)| id.as_uuid() == booking)
            .ok_or(AppError::NotFound)?;
        self.load(tenant, id).await?.ok_or(AppError::NotFound)
    }

    async fn mine(&self, bidx: [u8; 32]) -> Result<Vec<Outbound>, AppError> {
        let mut rows = Vec::new();
        for (tenant, id) in self.bookings.of_whatsapp_phone(bidx).await? {
            if let Some(mine) = self.load(tenant, id).await? {
                rows.push(Choice {
                    id: format!("bk:{}", mine.booking.as_uuid()),
                    title: when(mine.start, &mine.tz),
                    description: Some(format!(
                        "{} · {}",
                        line(&mine.tenant_name),
                        line(&mine.service_name)
                    )),
                });
            }
        }
        if rows.is_empty() {
            return Ok(vec![text(
                "No tienes horas próximas reservadas por WhatsApp. Las hechas en la web se \
                 gestionan con el enlace que recibiste.",
            )]);
        }
        Ok(vec![Outbound::List {
            body: "Tus próximas horas".to_owned(),
            button: "Ver horas".to_owned(),
            rows,
        }])
    }

    async fn show(&self, bidx: [u8; 32], booking: Uuid) -> Result<Vec<Outbound>, AppError> {
        let mine = self.owned(bidx, booking).await?;
        let status = match mine.status {
            BookingStatus::PendingApproval => "esperando aprobación del local",
            BookingStatus::PendingPayment => "pendiente de pago",
            BookingStatus::Confirmed => "confirmada",
            BookingStatus::CancelledByTenant => "anulada por el local",
            BookingStatus::CheckedIn
            | BookingStatus::Completed
            | BookingStatus::NoShow
            | BookingStatus::CancelledByClient
            | BookingStatus::Rejected
            | BookingStatus::Expired
            | BookingStatus::ExpiredRefundRequired => return Err(AppError::NotFound),
        };
        let mut body = format!(
            "{}\n{}\n{}\nEstado: {status}",
            line(&mine.tenant_name),
            line(&mine.service_name),
            when(mine.start, &mine.tz),
        );
        if let Some(field) = &mine.manage_token
            && let Some(token) = self.open(field)?
        {
            body.push_str(&format!("\nGestiona tu reserva: {}", self.link(&token)));
        }
        let movable = matches!(
            mine.status,
            BookingStatus::Confirmed | BookingStatus::CancelledByTenant
        );
        Ok(vec![if movable {
            Outbound::Buttons {
                body,
                buttons: vec![
                    choice(format!("rs:{booking}"), "Reagendar"),
                    choice("mine", "Mis horas"),
                ],
            }
        } else {
            text(body)
        }])
    }

    fn client(mine: &Mine) -> Client {
        Client::Guest {
            tenant_id: mine.tenant,
            booking_id: mine.booking,
        }
    }

    async fn move_days(&self, bidx: [u8; 32], booking: Uuid) -> Result<Vec<Outbound>, AppError> {
        let mine = self.owned(bidx, booking).await?;
        let from = today(&mine.tz);
        let (_, slots) = self
            .reschedules
            .options(Self::client(&mine), from, plus_days(from, DAYS_AHEAD)?)
            .await?;
        let starts: Vec<Timestamp> = slots.iter().map(|s| s.start()).collect();
        let rows: Vec<Choice> = days_of(&starts, &mine.tz)
            .into_iter()
            .take(ROWS)
            .map(|d| choice(format!("rsd:{booking}:{d}:0"), day_label(d)))
            .collect();
        if rows.is_empty() {
            return Ok(vec![text("No quedan horas en los próximos días.")]);
        }
        Ok(vec![Outbound::List {
            body: "¿A qué día quieres moverla? El local debe confirmarlo.".to_owned(),
            button: "Ver días".to_owned(),
            rows,
        }])
    }

    async fn move_times(
        &self,
        bidx: [u8; 32],
        booking: Uuid,
        day: Date,
        from: usize,
    ) -> Result<Vec<Outbound>, AppError> {
        let mine = self.owned(bidx, booking).await?;
        let (_, slots) = self
            .reschedules
            .options(Self::client(&mine), day, day)
            .await?;
        let rows: Vec<Choice> = slots
            .iter()
            .map(|s| {
                choice(
                    format!("rss:{booking}:{}", s.start().as_second()),
                    clock(s.start(), &mine.tz),
                )
            })
            .collect();
        if rows.is_empty() {
            return self.move_days(bidx, booking).await;
        }
        Ok(vec![Outbound::List {
            body: format!("Horas libres el {}", day_label(day)),
            button: "Ver horas".to_owned(),
            rows: page(rows, from, |next| format!("rsd:{booking}:{day}:{next}")),
        }])
    }

    /// La hora propuesta si sigue libre; si no, las alternativas del mismo día.
    async fn move_check(
        &self,
        bidx: [u8; 32],
        booking: Uuid,
        start: i64,
    ) -> Result<Result<(Mine, Timestamp), Vec<Outbound>>, AppError> {
        let mine = self.owned(bidx, booking).await?;
        let at = Timestamp::from_second(start).map_err(|_| AppError::InvalidInput("hora"))?;
        let day = at.to_zoned_datetime(mine.tz.clone()).date();
        let (_, slots) = self
            .reschedules
            .options(Self::client(&mine), day, day)
            .await?;
        if slots.iter().any(|s| s.start() == at) {
            return Ok(Ok((mine, at)));
        }
        let mut replies = vec![text(
            "Esa hora ya no está disponible. Estas son otras opciones:",
        )];
        replies.extend(self.move_times(bidx, booking, day, 0).await?);
        Ok(Err(replies))
    }

    async fn move_confirm(
        &self,
        bidx: [u8; 32],
        booking: Uuid,
        start: i64,
    ) -> Result<Vec<Outbound>, AppError> {
        let (mine, at) = match self.move_check(bidx, booking, start).await? {
            Ok(found) => found,
            Err(alternatives) => return Ok(alternatives),
        };
        Ok(vec![Outbound::Buttons {
            body: format!(
                "¿Pedir al local mover tu hora al {}? Hasta que lo confirme, tu hora actual \
                 ({}) se mantiene.",
                when(at, &mine.tz),
                when(mine.start, &mine.tz),
            ),
            buttons: vec![
                choice(format!("rsok:{booking}:{start}"), "Pedir cambio"),
                choice("mine", "Volver"),
            ],
        }])
    }

    async fn move_request(
        &self,
        bidx: [u8; 32],
        booking: Uuid,
        start: i64,
    ) -> Result<Vec<Outbound>, AppError> {
        let (mine, at) = match self.move_check(bidx, booking, start).await? {
            Ok(found) => found,
            Err(alternatives) => return Ok(alternatives),
        };
        let proposal = Proposal {
            start_at: at,
            resource_ids: Vec::new(),
            reason: "Pedido por WhatsApp".to_owned(),
        };
        match self
            .reschedules
            .request(Self::client(&mine), proposal)
            .await
        {
            Ok(_) => Ok(vec![text(
                "Enviamos tu solicitud. El local debe confirmarla; tu hora actual no cambia \
                 hasta entonces.",
            )]),
            Err(AppError::PendingRescheduleExists) => Ok(vec![text(
                "Ya tienes una solicitud de cambio esperando respuesta del local.",
            )]),
            Err(other) => Err(other),
        }
    }

    // ── Avisos fuera de la conversación ─────────────────────────────────────

    /// Procesa un trabajo `notify.whatsapp`.
    pub async fn notify(&self, job: &OutboxJob) -> Result<(), JobFailure> {
        let (template, booking) = job_notice(job)?;
        let Some(found) = self.notices.booking_notice(job.tenant_id, booking).await? else {
            return Ok(());
        };
        if !found.still_due(template, job) {
            return Ok(());
        }
        let Some(contact) = &found.whatsapp else {
            return Ok(());
        };
        // Clave destruida: no queda a quién escribir.
        let Some(phone) = self.open(&contact.phone)? else {
            return Ok(());
        };
        let Some((name, lead)) = wording(template) else {
            return Ok(());
        };
        let link = match &found.manage_token {
            Some(field) => self.open(field)?,
            None => None,
        };
        let params = vec![
            line(&found.tenant_name),
            line(&found.service_name),
            when(found.start, &zone(&found.timezone)?),
            link.map_or_else(|| self.settings.app_url.clone(), |token| self.link(&token)),
        ];
        let recent = self
            .store
            .last_inbound(contact.phone_bidx)
            .await?
            .is_some_and(|at| Timestamp::now().duration_since(at) < FREE_TEXT_WINDOW);
        let message = if recent {
            let [tenant, service, date, link] = [&params[0], &params[1], &params[2], &params[3]];
            text(format!("{lead}\n{tenant}\n{service}\n{date}\n{link}"))
        } else {
            Outbound::Template {
                name,
                language: self.settings.template_language.clone(),
                params,
            }
        };
        self.provider
            .send(
                &self.settings.phone_number_id,
                phone.trim_start_matches('+'),
                &message,
            )
            .await
            .map_err(|e| JobFailure {
                code: e.code,
                permanent: e.permanent,
            })
    }
}

/// Nombre de la plantilla en Meta y primera línea del texto libre. Las alertas van solo por
/// correo a quienes administran.
fn wording(template: Template) -> Option<(&'static str, &'static str)> {
    Some(match template {
        Template::MagicLink => (
            "reserva_aprobada",
            "El local aprobó tu solicitud. Paga el abono para confirmarla.",
        ),
        Template::Confirmation => (
            "reserva_confirmada",
            "Tu hora quedó confirmada. Si cancelas o no asistes, el pago no se devuelve.",
        ),
        Template::Reminder => ("recordatorio_hora", "Recordatorio de tu hora."),
        Template::LatePayment => (
            "pago_tardio",
            "Tu pago llegó cuando la hora ya estaba tomada. Corresponde devolverlo.",
        ),
        Template::CancelledByTenant => (
            "hora_anulada",
            "El local anuló tu hora. Elige en tu enlace entre reagendar o pedir la devolución.",
        ),
        Template::RescheduleApproved => (
            "reagendamiento_aprobado",
            "Tu hora cambió. Esta es la nueva fecha.",
        ),
        Template::RescheduleRejected => (
            "reagendamiento_rechazado",
            "El local no aprobó el cambio. Tu reserva sigue como estaba.",
        ),
        Template::BookingRejected => (
            "solicitud_rechazada",
            "El local no pudo aceptar tu solicitud de hora. No se te cobró nada.",
        ),
        Template::AlertLatePayment
        | Template::AlertPaymentReview
        | Template::AlertCalendarConflict
        | Template::AlertApprovalRequested
        | Template::AlertRescheduleRequested
        | Template::AlertRefundRequested => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_consent_text_is_never_cut() {
        let long = "á".repeat(TEXT_CHARS + 10);
        let sent = consent_prompt(long.clone(), vec![choice("ok", "Acepto")]);
        let [
            Outbound::Text(first),
            Outbound::Text(rest),
            Outbound::Buttons { body, .. },
        ] = sent.as_slice()
        else {
            panic!("{sent:?}");
        };
        assert_eq!(format!("{first}{rest}"), long);
        assert!(body.chars().count() <= BUTTON_BODY_CHARS);
    }
}
