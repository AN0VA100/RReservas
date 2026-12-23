//! Puertos que implementa `infrastructure`.

use std::{collections::BTreeMap, future::Future};

use domain::{
    AccountId, BookingId, BreakGlassGrantId, Clp, EncryptionKeyId, MemberId, PaymentId, SessionId,
    TenantId,
    contact::{Email, PhoneE164},
    rbac::{Permission, Role},
    types::{Audience, AuthMethod, KeyScope},
};
use jiff::Timestamp;
use serde_json::Value;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::InfraError;

pub type InfraResult<T> = Result<T, InfraError>;

// ── Identidad y sesión ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaffContext {
    pub tenant_id: TenantId,
    pub member_id: MemberId,
    pub role: Role,
    pub can_approve: bool,
    pub member_version: i32,
}

/// Lo que afirma un *access token* ya verificado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub account_id: AccountId,
    pub session_id: SessionId,
    pub audience: Audience,
    /// Presente si y solo si `audience == Staff`.
    pub staff: Option<StaffContext>,
    pub account_version: i32,
    pub amr: Vec<AuthMethod>,
    pub auth_time: Timestamp,
}

impl Principal {
    #[must_use]
    pub fn mfa_verified(&self) -> bool {
        self.amr.iter().any(|m| m.is_strong())
    }
}

// ── Cifrado ─────────────────────────────────────────────────────────────────

/// DEK envuelta, tal como se guarda en `encryption_keys`. `wrapped = None` = destruida.
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedKey {
    pub id: EncryptionKeyId,
    pub scope: KeyScope,
    pub scope_id: Uuid,
    pub kek_version: i32,
    pub algorithm: String,
    pub wrapped: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindHash(pub [u8; 32]);

// ── Cuentas ─────────────────────────────────────────────────────────────────

pub struct NewAccount {
    pub account_id: AccountId,
    pub key: WrappedKey,
    pub email_enc: Vec<u8>,
    pub email_bidx: BlindHash,
    pub phone_enc: Option<Vec<u8>>,
    pub phone_bidx: Option<BlindHash>,
    pub password_hash: String,
    pub full_name_enc: Vec<u8>,
}

pub struct Credentials {
    pub account_id: AccountId,
    pub password_hash: Option<String>,
}

pub struct AccountRecord {
    pub active: bool,
    pub auth_version: i32,
    pub key: WrappedKey,
    pub email_enc: Option<Vec<u8>>,
    pub email_verified: bool,
}

#[derive(Clone)]
pub struct TotpFactor {
    pub secret_enc: Vec<u8>,
    pub verified: bool,
}

#[derive(Clone)]
pub struct StoredPasskey {
    pub id: Uuid,
    pub credential_id: Vec<u8>,
    /// Serialización del adaptador WebAuthn (solo material público y contador).
    pub data: Vec<u8>,
    pub sign_count: i64,
}

pub struct SecondFactors {
    pub totp: Option<TotpFactor>,
    pub passkeys: Vec<StoredPasskey>,
}

impl SecondFactors {
    #[must_use]
    pub fn enrolled(&self) -> bool {
        self.totp.as_ref().is_some_and(|t| t.verified) || !self.passkeys.is_empty()
    }
}

// ── Sesiones ────────────────────────────────────────────────────────────────

pub struct NewSession {
    pub principal: Principal,
    pub family_id: Uuid,
    pub refresh_hash: [u8; 32],
    pub user_agent_hash: Option<[u8; 32]>,
    pub expires_at: Timestamp,
}

pub struct NextRefresh {
    pub session_id: SessionId,
    pub refresh_hash: [u8; 32],
}

pub enum Rotation {
    Rotated {
        principal: Principal,
        expires_at: Timestamp,
    },
    /// Token ya rotado o revocado: la familia completa quedó revocada y auditada.
    Reused,
    Invalid,
}

/// Login a medio camino: la contraseña fue correcta y falta el segundo factor.
#[derive(Clone)]
pub struct PendingLogin {
    pub account_id: AccountId,
    pub account_version: i32,
    pub audience: Audience,
    pub staff: Option<StaffContext>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Membership {
    pub context: StaffContext,
}

// ── Break-glass ─────────────────────────────────────────────────────────────

pub struct NewGrant {
    pub id: BreakGlassGrantId,
    pub platform_admin: AccountId,
    pub tenant_id: TenantId,
    pub ticket_ref: String,
    pub reason: String,
    pub legal_order_ref: Option<String>,
    pub scopes: Vec<Permission>,
    pub starts_at: Timestamp,
    pub expires_at: Timestamp,
}

/// Quién escribe sobre `break_glass_grants`.
#[derive(Debug, Clone, Copy)]
pub enum GrantAuthor {
    Platform {
        account_id: AccountId,
    },
    Owner {
        account_id: AccountId,
        staff: StaffContext,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveGrant {
    pub id: BreakGlassGrantId,
    pub tenant_id: TenantId,
    pub has_legal_order: bool,
}

// ── Pagos ───────────────────────────────────────────────────────────────────

/// Cobro que se le pide al proveedor. `reference` vuelve en cada verificación.
#[derive(Debug, Clone, Copy)]
pub struct CheckoutOrder {
    pub tenant_id: TenantId,
    pub reference: PaymentId,
    /// Lo que viaja como referencia externa ante el proveedor.
    pub booking_id: BookingId,
    pub amount: Clp,
    /// Después de esto el proveedor no debería aceptar el pago.
    pub expires_at: Option<Timestamp>,
}

#[derive(Debug, Clone)]
pub struct Checkout {
    pub redirect_url: String,
    /// Webpay: el navegador llega a `redirect_url` con un `POST` que lleva `token_ws`.
    pub token_ws: Option<String>,
}

/// Aviso ya autenticado. No se le cree nada más: el estado se consulta aparte.
#[derive(Debug, Clone)]
pub struct WebhookNotification {
    pub event_id: String,
    /// `None` si el aviso es auténtico pero no habla de un pago.
    pub external_payment_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderOutcome {
    Approved,
    Rejected,
    Pending,
    /// Devuelto o desconocido por el titular: lo revisa una persona.
    Reversed,
}

/// Lo que el proveedor responde al preguntarle por un pago.
#[derive(Debug, Clone)]
pub struct VerifiedPayment {
    pub booking_id: BookingId,
    pub external_payment_id: String,
    pub amount: Clp,
    pub outcome: ProviderOutcome,
}

/// Credenciales de un local ya descifradas. Solo viven lo que dura la llamada.
#[derive(Default)]
pub struct GatewayAccount {
    pub credentials: BTreeMap<String, Zeroizing<String>>,
    pub webhook_secret: Option<Zeroizing<String>>,
}

/// Aviso tal como llegó, antes de creerle nada.
#[derive(Debug, Clone, Copy, Default)]
pub struct WebhookRequest<'a> {
    pub signature: Option<&'a str>,
    pub request_id: Option<&'a str>,
    /// Parámetros `data.id` y `type` de la URL.
    pub data_id: Option<&'a str>,
    pub topic: Option<&'a str>,
    pub body: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefundReceipt {
    pub provider_refund_id: String,
}

pub trait PaymentProvider: Send + Sync + 'static {
    /// Valor de `payments.provider`.
    fn name(&self) -> &'static str;
    /// `false` si cobra sin credenciales del local (proveedor simulado).
    fn requires_account(&self) -> bool {
        true
    }
    fn create_checkout(
        &self,
        account: &GatewayAccount,
        order: CheckoutOrder,
    ) -> impl Future<Output = InfraResult<Checkout>> + Send;
    /// Comprueba contra el proveedor que las credenciales del local sirven.
    fn verify_credentials(
        &self,
        account: &GatewayAccount,
    ) -> impl Future<Output = InfraResult<bool>> + Send;
    /// `None` si la firma o el formato no son válidos.
    fn authenticate_webhook(
        &self,
        account: &GatewayAccount,
        request: WebhookRequest<'_>,
    ) -> Option<WebhookNotification>;
    /// Confirma (Webpay `commit`) o consulta el pago en el servidor del proveedor.
    fn commit_or_verify(
        &self,
        account: &GatewayAccount,
        external_payment_id: &str,
    ) -> impl Future<Output = InfraResult<Option<VerifiedPayment>>> + Send;
    /// `true` si [`Self::commit_or_verify`] es lo que captura el dinero (Webpay): entonces solo
    /// se llama para un intento propio de una reserva impaga.
    fn commit_captures(&self) -> bool {
        false
    }
    /// Consulta el pago sin confirmarlo jamás.
    fn status(
        &self,
        account: &GatewayAccount,
        external_payment_id: &str,
    ) -> impl Future<Output = InfraResult<Option<VerifiedPayment>>> + Send {
        self.commit_or_verify(account, external_payment_id)
    }
    /// Repetirlo con la misma `idempotency_key` no devuelve el dinero dos veces.
    fn refund(
        &self,
        account: &GatewayAccount,
        external_payment_id: &str,
        amount: Clp,
        idempotency_key: &str,
    ) -> impl Future<Output = InfraResult<RefundReceipt>> + Send;
}

// ── Puertos ─────────────────────────────────────────────────────────────────

/// Correos de la cuenta global, sin local de por medio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountMail {
    VerifyEmail,
    ResetPassword,
    /// Alguien intentó registrarse con un correo que ya tiene cuenta.
    AlreadyRegistered,
}

impl AccountMail {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifyEmail => "verify_email",
            Self::ResetPassword => "reset_password",
            Self::AlreadyRegistered => "already_registered",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        [
            Self::VerifyEmail,
            Self::ResetPassword,
            Self::AlreadyRegistered,
        ]
        .into_iter()
        .find(|m| m.as_str() == value)
    }
}

/// Trabajo `account.email` ya tomado.
pub struct AccountMailJob {
    pub id: Uuid,
    pub account_id: AccountId,
    pub kind: AccountMail,
    pub attempts: u32,
    pub max_attempts: u32,
}

pub trait AccountMailer: Send + Sync + 'static {
    /// `token` es el secreto del enlace, si el correo lleva uno.
    fn deliver_account(
        &self,
        to: &str,
        kind: AccountMail,
        token: Option<&str>,
        idempotency_key: &str,
    ) -> impl Future<Output = Result<(), crate::notifications::MailError>> + Send;
}

/// Persistencia y estado efímero de autenticación. Cada método es una transacción.
pub trait AuthStore: Send + Sync + 'static {
    /// `false` si el correo ya estaba registrado. Un teléfono ajeno se descarta sin avisar: nadie
    /// ha probado aún de quién es. Encola la verificación del correo.
    fn create_account(&self, account: NewAccount)
    -> impl Future<Output = InfraResult<bool>> + Send;
    /// Encola un correo para la cuenta activa de esa dirección, si existe. Como máximo uno por
    /// tipo y cuenta cada pocos minutos.
    fn queue_account_mail(
        &self,
        email: BlindHash,
        kind: AccountMail,
    ) -> impl Future<Output = InfraResult<()>> + Send;
    fn claim_account_mail(
        &self,
        worker: &str,
    ) -> impl Future<Output = InfraResult<Option<AccountMailJob>>> + Send;
    /// `retry_in = None` con `error` = `dead_letter`.
    fn finish_account_mail(
        &self,
        job: Uuid,
        worker: &str,
        error: Option<&str>,
        retry_in: Option<jiff::SignedDuration>,
    ) -> impl Future<Output = InfraResult<()>> + Send;
    /// Guarda el hash de un enlace nuevo.
    fn save_account_token(
        &self,
        account: AccountId,
        kind: AccountMail,
        hash: [u8; 32],
        expires_at: Timestamp,
    ) -> impl Future<Output = InfraResult<()>> + Send;
    /// Consume el enlace y marca el correo como verificado.
    fn verify_email(&self, token: [u8; 32]) -> impl Future<Output = InfraResult<bool>> + Send;
    /// Consume el enlace, fija la contraseña y revoca todas las sesiones. Si nadie había probado
    /// ser dueño del correo, también quita los factores que otra persona pudo enrolar.
    fn reset_password(
        &self,
        token: [u8; 32],
        password_hash: String,
    ) -> impl Future<Output = InfraResult<bool>> + Send;
    fn password_hash(
        &self,
        account: AccountId,
    ) -> impl Future<Output = InfraResult<Option<String>>> + Send;
    /// Cambia la contraseña y revoca todas las sesiones.
    fn change_password(
        &self,
        account: AccountId,
        password_hash: String,
    ) -> impl Future<Output = InfraResult<()>> + Send;
    fn revoke_all_sessions(
        &self,
        account: AccountId,
    ) -> impl Future<Output = InfraResult<()>> + Send;
    /// Sustituye un hash con parámetros antiguos, si nadie lo cambió entretanto.
    fn upgrade_password_hash(
        &self,
        account: AccountId,
        old: &str,
        new: String,
    ) -> impl Future<Output = InfraResult<()>> + Send;
    /// Cuenta un intento de contraseña. `false` = hay que esperar.
    fn claim_login_attempt(
        &self,
        email: BlindHash,
    ) -> impl Future<Output = InfraResult<bool>> + Send;
    fn clear_login_attempts(
        &self,
        email: BlindHash,
    ) -> impl Future<Output = InfraResult<()>> + Send;
    fn credentials_by_email(
        &self,
        email: BlindHash,
    ) -> impl Future<Output = InfraResult<Option<Credentials>>> + Send;
    fn account(
        &self,
        id: AccountId,
    ) -> impl Future<Output = InfraResult<Option<AccountRecord>>> + Send;
    fn second_factors(
        &self,
        id: AccountId,
    ) -> impl Future<Output = InfraResult<SecondFactors>> + Send;

    /// Membresías activas de la cuenta, opcionalmente en un local concreto.
    fn memberships(
        &self,
        account: AccountId,
        tenant: Option<TenantId>,
    ) -> impl Future<Output = InfraResult<Vec<Membership>>> + Send;
    fn is_platform_admin(
        &self,
        account: AccountId,
    ) -> impl Future<Output = InfraResult<bool>> + Send;
    /// Garantiza la ficha de cliente global y devuelve su identificador.
    fn customer_id(
        &self,
        account: AccountId,
    ) -> impl Future<Output = InfraResult<Option<domain::CustomerId>>> + Send;

    /// `false` si la versión de la cuenta cambió desde que se comprobaron las credenciales.
    fn create_session(&self, session: NewSession)
    -> impl Future<Output = InfraResult<bool>> + Send;
    fn rotate_session(
        &self,
        old_hash: [u8; 32],
        next: NextRefresh,
    ) -> impl Future<Output = InfraResult<Rotation>> + Send;
    fn revoke_family_of(
        &self,
        refresh_hash: [u8; 32],
    ) -> impl Future<Output = InfraResult<()>> + Send;
    /// Registra una autenticación fuerte sobre la sesión viva de la familia de `session`.
    fn strengthen_session(
        &self,
        session: SessionId,
        method: AuthMethod,
        at: Timestamp,
    ) -> impl Future<Output = InfraResult<Option<Vec<AuthMethod>>>> + Send;
    /// `acct_ver`, `mbr_ver`, estado y sesión siguen vigentes. `fresh` omite el caché.
    fn principal_is_current(
        &self,
        principal: &Principal,
        fresh: bool,
    ) -> impl Future<Output = InfraResult<bool>> + Send;

    fn save_pending_totp(
        &self,
        account: AccountId,
        key: EncryptionKeyId,
        secret_enc: Vec<u8>,
    ) -> impl Future<Output = InfraResult<bool>> + Send;
    fn activate_totp(
        &self,
        account: AccountId,
        key: EncryptionKeyId,
        recovery_hashes: Vec<[u8; 32]>,
    ) -> impl Future<Output = InfraResult<()>> + Send;
    fn consume_recovery_code(
        &self,
        account: AccountId,
        hash: [u8; 32],
    ) -> impl Future<Output = InfraResult<bool>> + Send;
    fn save_passkey(
        &self,
        account: AccountId,
        passkey: StoredPasskey,
        device_label: String,
    ) -> impl Future<Output = InfraResult<bool>> + Send;
    fn update_passkey(
        &self,
        account: AccountId,
        passkey: StoredPasskey,
    ) -> impl Future<Output = InfraResult<()>> + Send;

    // Estado efímero (memoria del proceso).
    fn put_pending_login(
        &self,
        id: [u8; 32],
        login: PendingLogin,
    ) -> impl Future<Output = ()> + Send;
    fn pending_login(&self, id: [u8; 32]) -> impl Future<Output = Option<PendingLogin>> + Send;
    fn discard_pending_login(&self, id: [u8; 32]) -> impl Future<Output = ()> + Send;
    /// `false` si ese paso TOTP ya fue usado por la cuenta.
    fn claim_totp_step(&self, account: AccountId, step: u64) -> impl Future<Output = bool> + Send;
    /// Cuenta un intento de segundo factor y devuelve el total en la ventana.
    fn count_factor_attempt(&self, account: AccountId) -> impl Future<Output = u32> + Send;
    fn reset_factor_attempts(&self, account: AccountId) -> impl Future<Output = ()> + Send;
}

pub trait BreakGlassStore: Send + Sync + 'static {
    /// Inserta la concesión y su evento de auditoría en la misma transacción.
    fn create_grant(
        &self,
        author: GrantAuthor,
        grant: NewGrant,
    ) -> impl Future<Output = InfraResult<bool>> + Send;
    /// `false` si no existe, no es visible para el autor o ya estaba revocada.
    fn revoke_grant(
        &self,
        author: GrantAuthor,
        grant: BreakGlassGrantId,
    ) -> impl Future<Output = InfraResult<bool>> + Send;
    /// Busca una concesión vigente con ese alcance y, en la misma transacción, audita su uso.
    fn use_grant(
        &self,
        platform_admin: AccountId,
        tenant: TenantId,
        permission: Permission,
    ) -> impl Future<Output = InfraResult<Option<LiveGrant>>> + Send;
}

pub struct IssuedToken {
    pub token: String,
    pub expires_in_secs: u64,
}

pub struct RegistrationCeremony {
    pub ceremony_id: Uuid,
    pub options: Value,
}

pub struct AuthenticationCeremony {
    pub ceremony_id: Uuid,
    pub options: Value,
}

pub struct PasskeyAssertion {
    pub account_id: AccountId,
    /// Contexto de login elegido al iniciar la ceremonia.
    pub audience: Audience,
    pub tenant_id: Option<TenantId>,
    /// Credencial con el contador actualizado.
    pub passkey: StoredPasskey,
}

/// Operaciones criptográficas y de protocolo.
pub trait Toolkit: Send + Sync + 'static {
    fn hash_password(
        &self,
        password: Zeroizing<String>,
    ) -> impl Future<Output = InfraResult<String>> + Send;
    /// Con `hash = None` hace una verificación ficticia de igual costo (anti-enumeración).
    fn verify_password(
        &self,
        password: Zeroizing<String>,
        hash: Option<String>,
    ) -> impl Future<Output = InfraResult<bool>> + Send;

    /// El hash usa parámetros distintos de los vigentes.
    fn password_needs_rehash(&self, hash: &str) -> bool;

    fn new_data_key(&self, scope: KeyScope, scope_id: Uuid) -> InfraResult<WrappedKey>;
    fn encrypt(&self, key: &WrappedKey, context: &str, plain: &[u8]) -> InfraResult<Vec<u8>>;
    fn decrypt(
        &self,
        key: &WrappedKey,
        context: &str,
        sealed: &[u8],
    ) -> InfraResult<Zeroizing<Vec<u8>>>;
    fn blind_email(&self, email: &Email) -> BlindHash;
    fn blind_phone(&self, phone: &PhoneE164) -> BlindHash;

    fn random_secret(&self) -> InfraResult<Zeroizing<[u8; 32]>>;
    fn sha256(&self, data: &[u8]) -> [u8; 32];

    fn issue_access_token(&self, principal: &Principal) -> InfraResult<IssuedToken>;
    /// `None` ante cualquier defecto: algoritmo, firma, `kid`, claims o expiración.
    fn verify_access_token(&self, token: &str) -> Option<Principal>;

    fn new_totp_secret(&self) -> InfraResult<Zeroizing<Vec<u8>>>;
    fn totp_uri(&self, secret: &[u8], account_name: &str) -> InfraResult<Zeroizing<String>>;
    /// Devuelve el paso de tiempo que coincidió.
    fn check_totp(&self, secret: &[u8], code: &str, at: Timestamp) -> Option<u64>;

    fn start_passkey_registration(
        &self,
        account: AccountId,
        account_name: &str,
        existing: &[StoredPasskey],
    ) -> InfraResult<RegistrationCeremony>;
    fn finish_passkey_registration(
        &self,
        account: AccountId,
        ceremony: Uuid,
        credential: Value,
    ) -> Option<StoredPasskey>;
    /// Sin cuenta o sin passkeys devuelve un desafío señuelo derivado de `decoy_seed`.
    fn start_passkey_authentication(
        &self,
        account: Option<AccountId>,
        audience: Audience,
        tenant: Option<TenantId>,
        passkeys: &[StoredPasskey],
        decoy_seed: BlindHash,
    ) -> InfraResult<AuthenticationCeremony>;
    fn finish_passkey_authentication(
        &self,
        ceremony: Uuid,
        credential: Value,
    ) -> Option<PasskeyAssertion>;
}
