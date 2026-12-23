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

/// Persistencia y estado efímero de autenticación. Cada método es una transacción.
pub trait AuthStore: Send + Sync + 'static {
    /// `false` si el correo o teléfono ya estaban registrados.
    fn create_account(&self, account: NewAccount)
    -> impl Future<Output = InfraResult<bool>> + Send;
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

    fn create_session(&self, session: NewSession) -> impl Future<Output = InfraResult<()>> + Send;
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
