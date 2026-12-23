//! `OnboardingService` (SPEC §6.2): alta del local, perfil, DPA, integraciones, publicación e
//! integrantes.

use std::{collections::BTreeMap, future::Future, sync::Arc};

use domain::{
    AccountId, MemberId, TenantId,
    contact::Email,
    onboarding::{IntegrationProvider, IntegrationStatus, MemberStatus, PublishRequirement, Slug},
    rbac::{Actor, Permission, Role, Target, authorize},
    types::{ActorType, KeyScope, TenantCategory},
};
use jiff::{Timestamp, tz::TimeZone};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    AppError, InfraError,
    audit::{AuditEntry, AuditMetadata},
    booking::{LegalDocument, member_entry, member_of},
    ports::{GatewayAccount, PaymentProvider, Principal, StaffContext, Toolkit, WrappedKey},
};

const MAX_CREDENTIALS: usize = 20;
const MAX_CREDENTIAL_BYTES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GeoPoint {
    pub lat: f64,
    pub lng: f64,
}

#[derive(Debug, Clone)]
pub struct TenantProfile {
    pub name: String,
    pub slug: String,
    pub category: TenantCategory,
    pub description: String,
    pub address: String,
    pub commune: String,
    pub region: String,
    pub location: Option<GeoPoint>,
    pub timezone: String,
    pub default_hold_minutes: u32,
    pub default_buffer_before_min: u32,
    pub default_buffer_after_min: u32,
    pub approval_payment_ttl_hours: u32,
}

impl TenantProfile {
    /// Requisito 3 de publicación.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        [
            &self.name,
            &self.slug,
            &self.address,
            &self.commune,
            &self.region,
            &self.timezone,
        ]
        .iter()
        .all(|v| !v.trim().is_empty())
            && self.location.is_some()
    }
}

/// Reemplazo del perfil. Los valores de agenda sin informar se conservan.
pub struct ProfileUpdate {
    pub name: String,
    pub slug: String,
    pub category: TenantCategory,
    pub description: String,
    pub address: String,
    pub commune: String,
    pub region: String,
    pub location: Option<GeoPoint>,
    pub timezone: String,
    pub default_hold_minutes: Option<u32>,
    pub default_buffer_before_min: Option<u32>,
    pub default_buffer_after_min: Option<u32>,
    pub approval_payment_ttl_hours: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct TenantRecord {
    pub id: TenantId,
    pub profile: TenantProfile,
    pub onboarding_status: String,
    pub is_published: bool,
    pub status: String,
    pub dpa_version_accepted: Option<String>,
    pub dpa_accepted_at: Option<Timestamp>,
}

pub struct NewTenant {
    pub name: String,
    pub slug: String,
    pub category: TenantCategory,
}

pub struct StoredIntegration {
    pub id: Uuid,
    pub key: WrappedKey,
    pub credentials_enc: Vec<u8>,
    pub webhook_secret_enc: Option<Vec<u8>>,
}

pub struct IntegrationWrite {
    pub id: Uuid,
    pub provider: IntegrationProvider,
    pub key: WrappedKey,
    /// La llave todavía no está en `encryption_keys`.
    pub new_key: bool,
    pub credentials_enc: Vec<u8>,
    pub webhook_secret_enc: Option<Vec<u8>>,
    pub external_account_id: Option<String>,
}

pub struct IntegrationInput {
    pub credentials: BTreeMap<String, Zeroizing<String>>,
    pub webhook_secret: Option<Zeroizing<String>>,
    pub external_account_id: Option<String>,
}

pub struct MemberRecord {
    pub id: MemberId,
    pub account_id: AccountId,
    pub role: Role,
    pub can_approve: bool,
    pub status: MemberStatus,
    pub key: WrappedKey,
    pub email_enc: Option<Vec<u8>>,
}

pub struct MemberView {
    pub id: MemberId,
    pub role: Role,
    pub can_approve: bool,
    pub status: MemberStatus,
    pub email: Option<String>,
}

pub struct NewMember {
    pub email: String,
    pub role: Role,
    pub can_approve: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MemberChange {
    pub role: Option<Role>,
    pub can_approve: Option<bool>,
    pub status: Option<MemberStatus>,
}

#[derive(Debug, Clone, Copy)]
pub struct OnboardingContext {
    pub account_id: AccountId,
    pub staff: StaffContext,
}

/// Cada método es una transacción con el contexto RLS del integrante; las escrituras incluyen
/// su evento de auditoría.
pub trait OnboardingStore: Send + Sync + 'static {
    /// Local en `draft` y su `owner`. Un `slug` repetido es `Conflict`.
    fn create_tenant(
        &self,
        context: OnboardingContext,
        tenant: NewTenant,
        audit: AuditEntry,
    ) -> impl Future<Output = Result<(), AppError>> + Send;
    fn tenant(
        &self,
        context: OnboardingContext,
    ) -> impl Future<Output = Result<TenantRecord, AppError>> + Send;
    /// `false` si el local está publicado y el perfil nuevo quedaría incompleto.
    fn update_profile(
        &self,
        context: OnboardingContext,
        profile: TenantProfile,
        audit: AuditEntry,
    ) -> impl Future<Output = Result<bool, AppError>> + Send;
    fn accept_dpa(
        &self,
        context: OnboardingContext,
        version: &str,
        audit: AuditEntry,
    ) -> impl Future<Output = Result<(), AppError>> + Send;
    fn integration(
        &self,
        context: OnboardingContext,
        provider: IntegrationProvider,
    ) -> impl Future<Output = Result<Option<StoredIntegration>, AppError>> + Send;
    /// Deja la integración `unconfigured` hasta verificarla.
    fn save_integration(
        &self,
        context: OnboardingContext,
        integration: IntegrationWrite,
        audit: AuditEntry,
    ) -> impl Future<Output = Result<(), AppError>> + Send;
    /// `false` si las credenciales cambiaron desde que se leyeron.
    fn set_integration_status(
        &self,
        context: OnboardingContext,
        provider: IntegrationProvider,
        checked: &[u8],
        status: IntegrationStatus,
        audit: AuditEntry,
    ) -> impl Future<Output = Result<bool, AppError>> + Send;
    /// Requisitos que faltan.
    fn publish_check(
        &self,
        context: OnboardingContext,
        dpa_version: &str,
        gateway: &str,
    ) -> impl Future<Output = Result<Vec<PublishRequirement>, AppError>> + Send;
    /// Evalúa y publica en la misma transacción; con faltantes no escribe nada.
    fn publish(
        &self,
        context: OnboardingContext,
        dpa_version: &str,
        gateway: &str,
        audit: AuditEntry,
    ) -> impl Future<Output = Result<Vec<PublishRequirement>, AppError>> + Send;
    fn members(
        &self,
        context: OnboardingContext,
    ) -> impl Future<Output = Result<Vec<MemberRecord>, AppError>> + Send;
    /// Cuenta activa dueña del correo.
    fn account_by_email(
        &self,
        email_bidx: [u8; 32],
    ) -> impl Future<Output = Result<Option<AccountId>, AppError>> + Send;
    fn add_member(
        &self,
        context: OnboardingContext,
        id: MemberId,
        account: AccountId,
        role: Role,
        can_approve: bool,
        audit: AuditEntry,
    ) -> impl Future<Output = Result<(), AppError>> + Send;
    /// Falla con `Conflict` si el rol ya no es `expected` y con `LastOwner` si dejaría el
    /// local sin propietario. Incrementa `auth_version` cuando algo cambia.
    fn update_member(
        &self,
        context: OnboardingContext,
        id: MemberId,
        expected: Role,
        change: MemberChange,
        audit: AuditEntry,
    ) -> impl Future<Output = Result<(), AppError>> + Send;
}

pub struct OnboardingService<S, T, P> {
    store: Arc<S>,
    tools: Arc<T>,
    payments: Arc<P>,
    dpa: Arc<LegalDocument>,
}

impl<S, T, P> Clone for OnboardingService<S, T, P> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            tools: Arc::clone(&self.tools),
            payments: Arc::clone(&self.payments),
            dpa: Arc::clone(&self.dpa),
        }
    }
}

pub(crate) fn credentials_context(integration: Uuid) -> String {
    format!("tenant_integrations.credentials_enc:{integration}")
}

fn webhook_secret_context(integration: Uuid) -> String {
    format!("tenant_integrations.webhook_secret_enc:{integration}")
}

/// Descifra las credenciales de una integración para una sola llamada al proveedor.
pub(crate) fn open_account<T: Toolkit>(
    tools: &T,
    stored: &StoredIntegration,
) -> Result<GatewayAccount, AppError> {
    let invalid = || AppError::Infra(InfraError("credentials_json".to_owned()));
    let plain = tools.decrypt(
        &stored.key,
        &credentials_context(stored.id),
        &stored.credentials_enc,
    )?;
    let credentials: BTreeMap<String, String> =
        serde_json::from_slice(&plain).map_err(|_| invalid())?;
    let webhook_secret = stored
        .webhook_secret_enc
        .as_ref()
        .map(|sealed| {
            let plain = tools.decrypt(&stored.key, &webhook_secret_context(stored.id), sealed)?;
            std::str::from_utf8(&plain)
                .map(|s| Zeroizing::new(s.to_owned()))
                .map_err(|_| invalid())
        })
        .transpose()?;
    Ok(GatewayAccount {
        credentials: credentials
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v)))
            .collect(),
        webhook_secret,
    })
}

fn text(value: &str, max: usize, field: &'static str) -> Result<String, AppError> {
    let value = value.trim();
    if value.chars().count() > max || value.chars().any(|c| c.is_control() && c != '\n') {
        return Err(AppError::InvalidInput(field));
    }
    Ok(value.to_owned())
}

fn required(value: &str, max: usize, field: &'static str) -> Result<String, AppError> {
    let value = text(value, max, field)?;
    if value.is_empty() {
        return Err(AppError::InvalidInput(field));
    }
    Ok(value)
}

/// Nombre IANA exacto: `jiff` acepta variantes de mayúsculas que PostgreSQL no reconocería.
fn iana(name: &str) -> Result<String, AppError> {
    TimeZone::get(name)
        .ok()
        .filter(|tz| tz.iana_name() == Some(name) && name != "Etc/Unknown")
        .map(|_| name.to_owned())
        .ok_or(AppError::InvalidInput("timezone"))
}

fn within(value: u32, min: u32, max: u32, field: &'static str) -> Result<u32, AppError> {
    (min..=max)
        .contains(&value)
        .then_some(value)
        .ok_or(AppError::InvalidInput(field))
}

impl<S, T, P> OnboardingService<S, T, P>
where
    S: OnboardingStore,
    T: Toolkit,
    P: PaymentProvider,
{
    pub fn new(store: Arc<S>, tools: Arc<T>, payments: Arc<P>, dpa: LegalDocument) -> Self {
        Self {
            store,
            tools,
            payments,
            dpa: Arc::new(dpa),
        }
    }

    /// El DPA vigente.
    #[must_use]
    pub fn dpa(&self) -> &LegalDocument {
        &self.dpa
    }

    fn authorized(
        principal: &Principal,
        permission: Permission,
        member_role: Option<Role>,
    ) -> Result<OnboardingContext, AppError> {
        let (staff, actor) = member_of(principal)?;
        check(&actor, staff.tenant_id, permission, member_role)?;
        Ok(OnboardingContext {
            account_id: principal.account_id,
            staff,
        })
    }

    /// Alta autoservicio: una cuenta con segundo factor queda como `owner` del local nuevo.
    pub async fn create_tenant(
        &self,
        principal: &Principal,
        input: NewTenant,
    ) -> Result<TenantId, AppError> {
        if !principal.mfa_verified() {
            return Err(domain::rbac::AccessError::MfaRequired.into());
        }
        let tenant = NewTenant {
            name: required(&input.name, 120, "name")?,
            slug: Slug::parse(&input.slug)?.as_str().to_owned(),
            category: input.category,
        };
        let id = TenantId::random();
        let context = OnboardingContext {
            account_id: principal.account_id,
            staff: StaffContext {
                tenant_id: id,
                member_id: MemberId::random(),
                role: Role::Owner,
                can_approve: true,
                member_version: 1,
            },
        };
        let audit = AuditEntry {
            tenant_id: Some(id),
            actor_type: ActorType::Account,
            actor_id: Some(principal.account_id.as_uuid()),
            break_glass_grant_id: None,
            action: "tenant.create",
            resource_type: "tenant",
            resource_id: Some(id.as_uuid()),
            metadata: AuditMetadata::default(),
        };
        self.store.create_tenant(context, tenant, audit).await?;
        Ok(id)
    }

    /// SPEC no define un permiso de perfil: usa `CatalogWrite` (owner y admin).
    pub async fn profile(&self, principal: &Principal) -> Result<TenantRecord, AppError> {
        let context = Self::authorized(principal, Permission::CatalogWrite, None)?;
        self.store.tenant(context).await
    }

    pub async fn update_profile(
        &self,
        principal: &Principal,
        input: ProfileUpdate,
    ) -> Result<TenantRecord, AppError> {
        let context = Self::authorized(principal, Permission::CatalogWrite, None)?;
        let current = self.store.tenant(context).await?.profile;
        if input
            .location
            .is_some_and(|p| !(-90.0..=90.0).contains(&p.lat) || !(-180.0..=180.0).contains(&p.lng))
        {
            return Err(AppError::InvalidInput("location"));
        }
        let profile = TenantProfile {
            name: required(&input.name, 120, "name")?,
            slug: Slug::parse(&input.slug)?.as_str().to_owned(),
            category: input.category,
            description: text(&input.description, 2_000, "description")?,
            address: text(&input.address, 200, "address")?,
            commune: text(&input.commune, 80, "commune")?,
            region: text(&input.region, 80, "region")?,
            location: input.location,
            timezone: iana(&input.timezone)?,
            default_hold_minutes: within(
                input
                    .default_hold_minutes
                    .unwrap_or(current.default_hold_minutes),
                10,
                15,
                "default_hold_minutes",
            )?,
            default_buffer_before_min: within(
                input
                    .default_buffer_before_min
                    .unwrap_or(current.default_buffer_before_min),
                0,
                24 * 60,
                "default_buffer_before_min",
            )?,
            default_buffer_after_min: within(
                input
                    .default_buffer_after_min
                    .unwrap_or(current.default_buffer_after_min),
                0,
                24 * 60,
                "default_buffer_after_min",
            )?,
            approval_payment_ttl_hours: within(
                input
                    .approval_payment_ttl_hours
                    .unwrap_or(current.approval_payment_ttl_hours),
                1,
                168,
                "approval_payment_ttl_hours",
            )?,
        };
        let audit = member_entry(
            principal,
            context.staff.tenant_id,
            "tenant.profile_update",
            "tenant",
            context.staff.tenant_id.as_uuid(),
        );
        if !self.store.update_profile(context, profile, audit).await? {
            return Err(AppError::InvalidInput(
                "un local publicado no puede quedar con el perfil incompleto",
            ));
        }
        self.store.tenant(context).await
    }

    /// Solo se acepta la versión vigente, declarada por quien la leyó.
    pub async fn accept_dpa(&self, principal: &Principal, version: &str) -> Result<(), AppError> {
        let context = Self::authorized(principal, Permission::DpaAccept, None)?;
        if version != self.dpa.version {
            return Err(AppError::ConsentRequired("dpa"));
        }
        let mut audit = member_entry(
            principal,
            context.staff.tenant_id,
            "tenant.dpa_accept",
            "tenant",
            context.staff.tenant_id.as_uuid(),
        );
        audit.metadata = AuditMetadata::default()
            .with("dpa_version", version)
            .map_err(|_| AppError::Infra(InfraError("dpa_version".to_owned())))?;
        self.store.accept_dpa(context, version, audit).await
    }

    pub async fn put_integration(
        &self,
        principal: &Principal,
        provider: IntegrationProvider,
        input: IntegrationInput,
    ) -> Result<(), AppError> {
        let context = Self::authorized(principal, Permission::IntegrationsWrite, None)?;
        let valid_name = |name: &str| {
            (1..=64).contains(&name.len())
                && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        };
        if input.credentials.is_empty()
            || input.credentials.len() > MAX_CREDENTIALS
            || !input.credentials.iter().all(|(name, value)| {
                valid_name(name) && (1..=MAX_CREDENTIAL_BYTES).contains(&value.len())
            })
        {
            return Err(AppError::InvalidInput("credentials"));
        }
        if input
            .webhook_secret
            .as_ref()
            .is_some_and(|s| !(1..=MAX_CREDENTIAL_BYTES).contains(&s.len()))
        {
            return Err(AppError::InvalidInput("webhook_secret"));
        }
        let external_account_id = input
            .external_account_id
            .as_deref()
            .map(|v| required(v, 128, "external_account_id"))
            .transpose()?;

        let existing = self.store.integration(context, provider).await?;
        let new_key = existing.is_none();
        let (id, key) = match existing {
            Some(found) => (found.id, found.key),
            None => (
                Uuid::new_v4(),
                self.tools.new_data_key(
                    KeyScope::TenantIntegration,
                    context.staff.tenant_id.as_uuid(),
                )?,
            ),
        };
        let plain: BTreeMap<&str, &str> = input
            .credentials
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let json = Zeroizing::new(
            serde_json::to_vec(&plain)
                .map_err(|_| AppError::Infra(InfraError("credentials_json".to_owned())))?,
        );
        let credentials_enc = self.tools.encrypt(&key, &credentials_context(id), &json)?;
        let webhook_secret_enc = input
            .webhook_secret
            .map(|s| {
                self.tools
                    .encrypt(&key, &webhook_secret_context(id), s.as_bytes())
            })
            .transpose()?;
        let audit = member_entry(
            principal,
            context.staff.tenant_id,
            "integration.write",
            "tenant_integration",
            id,
        );
        self.store
            .save_integration(
                context,
                IntegrationWrite {
                    id,
                    provider,
                    key,
                    new_key,
                    credentials_enc,
                    webhook_secret_enc,
                    external_account_id,
                },
                audit,
            )
            .await
    }

    /// Solo se verifica el proveedor de pagos activo en este despliegue.
    pub async fn verify_integration(
        &self,
        principal: &Principal,
        provider: IntegrationProvider,
    ) -> Result<IntegrationStatus, AppError> {
        let context = Self::authorized(principal, Permission::IntegrationsWrite, None)?;
        if provider.as_str() != self.payments.name() {
            return Err(AppError::InvalidInput(
                "provider: su verificación todavía no está disponible",
            ));
        }
        let stored = self
            .store
            .integration(context, provider)
            .await?
            .ok_or(AppError::NotFound)?;
        let account = open_account(self.tools.as_ref(), &stored)?;
        let status = if self.payments.verify_credentials(&account).await? {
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
            .map_err(|_| AppError::Infra(InfraError("audit_metadata".to_owned())))?;
        let saved = self
            .store
            .set_integration_status(context, provider, &stored.credentials_enc, status, audit)
            .await?;
        if saved {
            Ok(status)
        } else {
            Err(AppError::Conflict)
        }
    }

    pub async fn publish_checklist(
        &self,
        principal: &Principal,
    ) -> Result<Vec<PublishRequirement>, AppError> {
        let context = Self::authorized(principal, Permission::CatalogWrite, None)?;
        self.store
            .publish_check(context, &self.dpa.version, self.payments.name())
            .await
    }

    pub async fn publish(&self, principal: &Principal) -> Result<(), AppError> {
        let context = Self::authorized(principal, Permission::TenantPublish, None)?;
        let audit = member_entry(
            principal,
            context.staff.tenant_id,
            "tenant.publish",
            "tenant",
            context.staff.tenant_id.as_uuid(),
        );
        let missing = self
            .store
            .publish(context, &self.dpa.version, self.payments.name(), audit)
            .await?;
        if missing.is_empty() {
            Ok(())
        } else {
            let names: Vec<&str> = missing.iter().map(|r| r.as_str()).collect();
            Err(AppError::NotPublishable(names.join(", ")))
        }
    }

    /// Un `admin` ve la lista completa: necesita saber a quién asignar recursos.
    pub async fn members(&self, principal: &Principal) -> Result<Vec<MemberView>, AppError> {
        let context = Self::authorized(principal, Permission::MembersWrite, Some(Role::Staff))?;
        self.store
            .members(context)
            .await?
            .into_iter()
            .map(|m| {
                let email = m
                    .email_enc
                    .filter(|_| m.key.wrapped.is_some())
                    .map(|sealed| {
                        let aad = format!("accounts.email_enc:{}", m.account_id);
                        let plain = self.tools.decrypt(&m.key, &aad, &sealed)?;
                        Ok::<_, AppError>(String::from_utf8_lossy(&plain).into_owned())
                    })
                    .transpose()?;
                Ok(MemberView {
                    id: m.id,
                    role: m.role,
                    can_approve: m.can_approve,
                    status: m.status,
                    email,
                })
            })
            .collect()
    }

    /// Incorpora una cuenta ya registrada; queda activa de inmediato.
    pub async fn add_member(
        &self,
        principal: &Principal,
        input: NewMember,
    ) -> Result<MemberId, AppError> {
        let context = Self::authorized(principal, Permission::MembersWrite, Some(input.role))?;
        let email = Email::parse(&input.email)?;
        let account = self
            .store
            .account_by_email(self.tools.blind_email(&email).0)
            .await?
            .ok_or(AppError::InvalidInput(
                "email: no hay una cuenta registrada",
            ))?;
        let id = MemberId::random();
        let audit = member_entry(
            principal,
            context.staff.tenant_id,
            "member.add",
            "tenant_member",
            id.as_uuid(),
        );
        self.store
            .add_member(context, id, account, input.role, input.can_approve, audit)
            .await?;
        Ok(id)
    }

    /// El actor debe poder gestionar tanto el rol actual como el que se otorga.
    pub async fn update_member(
        &self,
        principal: &Principal,
        id: MemberId,
        change: MemberChange,
    ) -> Result<(), AppError> {
        let context = Self::authorized(principal, Permission::MembersWrite, Some(Role::Staff))?;
        if matches!(change.status, Some(MemberStatus::Invited)) {
            return Err(AppError::InvalidInput("status: active o disabled"));
        }
        let current = self
            .store
            .members(context)
            .await?
            .into_iter()
            .find(|m| m.id == id)
            .ok_or(AppError::NotFound)?
            .role;
        Self::authorized(principal, Permission::MembersWrite, Some(current))?;
        if let Some(role) = change.role {
            Self::authorized(principal, Permission::MembersWrite, Some(role))?;
        }
        let audit = member_entry(
            principal,
            context.staff.tenant_id,
            "member.update",
            "tenant_member",
            id.as_uuid(),
        );
        self.store
            .update_member(context, id, current, change, audit)
            .await
    }
}

fn check(
    actor: &Actor,
    tenant: TenantId,
    permission: Permission,
    member_role: Option<Role>,
) -> Result<(), AppError> {
    let target = Target {
        tenant_id: Some(tenant),
        member_role,
        ..Target::default()
    };
    authorize(actor, permission, &target)?;
    Ok(())
}
