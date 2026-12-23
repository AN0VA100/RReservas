//! `AuthService` (SPEC §4): registro, login, segundo factor, rotación de refresh, Step-Up y
//! validación de *access tokens*.

use std::sync::Arc;

use domain::{
    AccountId, SessionId, TenantId,
    contact::{Email, PhoneE164},
    rbac::{
        AccessError, Actor, AuthStrength, BreakGlassGrant, MemberActor, Permission,
        STEP_UP_MAX_AGE_SECS, Target, authorize, authorize_membership, customer_may,
    },
    types::{Audience, AuthMethod, KeyScope},
};
use jiff::{SignedDuration, Timestamp};
use serde_json::Value;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    AppError,
    outbox::{JobFailure, backoff},
    ports::{
        AccountMail, AccountMailJob, AccountMailer, AccountRecord, AuthStore,
        AuthenticationCeremony, BreakGlassStore, IssuedToken, LiveGrant, NewAccount, NewSession,
        NextRefresh, PendingLogin, Principal, RegistrationCeremony, Rotation, StaffContext,
        Toolkit,
    },
};

pub const PASSWORD_MIN_CHARS: usize = 10;
pub const PASSWORD_MAX_BYTES: usize = 128;
/// Intentos de segundo factor por cuenta dentro de la ventana del almacén.
pub const MAX_FACTOR_ATTEMPTS: u32 = 8;
const RECOVERY_CODES: usize = 10;

/// Rutas cuya vigencia se comprueba directo en PostgreSQL, sin caché (SPEC §4.4).
#[must_use]
pub const fn is_critical(permission: Permission) -> bool {
    use Permission as P;
    match permission {
        P::IntegrationsWrite
        | P::CustomerCrmExport
        | P::MembersWrite
        | P::TenantPublish
        | P::DpaAccept
        | P::BreakGlassManage => true,
        P::DirectoryRead
        | P::BookingSelfRead
        | P::BookingSelfCancel
        | P::RescheduleRequest
        | P::RescheduleWithdraw
        | P::BookingRead
        | P::BookingSensitiveRead
        | P::BookingAttend
        | P::BookingApprove
        | P::RescheduleApprove
        | P::BookingManageOverride
        | P::PaymentRead
        | P::RefundMarkProcessed
        | P::CatalogWrite
        | P::ScheduleWrite
        | P::CustomerCrmRead
        | P::AuditRead
        | P::PrivacyArsopManage
        | P::PlatformCompliance => false,
    }
}

/// Vida de los enlaces enviados por correo.
const VERIFY_TTL: SignedDuration = SignedDuration::from_hours(24);
const RESET_TTL: SignedDuration = SignedDuration::from_mins(30);
/// Correos de cuenta por pasada.
const MAIL_BATCH: usize = 20;

fn check_password(password: &str) -> Result<(), AppError> {
    if password.chars().count() < PASSWORD_MIN_CHARS || password.len() > PASSWORD_MAX_BYTES {
        return Err(AppError::InvalidInput(
            "password: entre 10 y 128 caracteres",
        ));
    }
    Ok(())
}

pub struct Registration {
    pub email: String,
    pub password: Zeroizing<String>,
    pub full_name: String,
    pub phone: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct LoginTarget {
    pub audience: Audience,
    /// Solo para `staff`; opcional si la cuenta pertenece a un único local.
    pub tenant_id: Option<TenantId>,
}

/// Metadatos de la petición que quedan en la sesión, ya sin PII.
#[derive(Debug, Clone, Copy, Default)]
pub struct Device {
    pub user_agent_hash: Option<[u8; 32]>,
}

pub struct SessionTokens {
    pub access: IssuedToken,
    pub refresh: Zeroizing<String>,
    pub refresh_expires_at: Timestamp,
}

pub enum LoginOutcome {
    Session(SessionTokens),
    SecondFactorRequired { challenge: Zeroizing<String> },
}

pub enum SecondFactor {
    Totp(Zeroizing<String>),
    Recovery(Zeroizing<String>),
    Passkey {
        ceremony_id: Uuid,
        credential: Value,
    },
}

pub struct TotpEnrollment {
    pub otpauth_uri: Zeroizing<String>,
}

pub struct Enrolled {
    pub access: IssuedToken,
    /// Se muestran una sola vez.
    pub recovery_codes: Vec<Zeroizing<String>>,
}

pub struct AuthService<S, T> {
    store: Arc<S>,
    tools: Arc<T>,
    refresh_ttl: SignedDuration,
}

impl<S, T> Clone for AuthService<S, T> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            tools: Arc::clone(&self.tools),
            refresh_ttl: self.refresh_ttl,
        }
    }
}

fn now() -> Timestamp {
    Timestamp::now()
}

impl<S: AuthStore, T: Toolkit> AuthService<S, T> {
    /// Ficha de cliente global de una sesión `customer`.
    pub async fn customer_of(&self, principal: &Principal) -> Result<domain::CustomerId, AppError> {
        if principal.audience != Audience::Customer {
            return Err(AccessError::Forbidden.into());
        }
        self.store
            .customer_id(principal.account_id)
            .await?
            .ok_or_else(|| AccessError::Forbidden.into())
    }
}

fn auth_age_secs(principal: &Principal) -> u64 {
    u64::try_from(now().as_second() - principal.auth_time.as_second()).unwrap_or(0)
}

fn strength(principal: &Principal) -> AuthStrength {
    AuthStrength {
        mfa_verified: principal.mfa_verified(),
        auth_age_secs: auth_age_secs(principal),
    }
}

/// Step-Up: segundo factor y autenticación fuerte reciente.
pub fn require_step_up(principal: &Principal) -> Result<(), AccessError> {
    if !principal.mfa_verified() {
        Err(AccessError::MfaRequired)
    } else if auth_age_secs(principal) > STEP_UP_MAX_AGE_SECS {
        Err(AccessError::StepUpRequired)
    } else {
        Ok(())
    }
}

/// Refresh y códigos viajan como texto; en el servidor solo existe su SHA-256.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn recovery_normalized(code: &str) -> Zeroizing<String> {
    Zeroizing::new(
        code.chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect(),
    )
}

fn email_context(account: AccountId) -> String {
    format!("accounts.email_enc:{account}")
}

fn totp_context(account: AccountId) -> String {
    format!("mfa_factors.secret_enc:{account}")
}

impl<S: AuthStore, T: Toolkit> AuthService<S, T> {
    pub fn new(store: Arc<S>, tools: Arc<T>, refresh_ttl: SignedDuration) -> Self {
        Self {
            store,
            tools,
            refresh_ttl,
        }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    // ── Registro y login ────────────────────────────────────────────────────

    /// Responde igual exista o no la cuenta: no devuelve sesión ni identificador.
    pub async fn register(&self, input: Registration) -> Result<(), AppError> {
        let email = Email::parse(&input.email)?;
        let phone = input.phone.as_deref().map(PhoneE164::parse).transpose()?;
        check_password(&input.password)?;
        let full_name = input.full_name.trim();
        if full_name.is_empty() || full_name.chars().count() > 120 {
            return Err(AppError::InvalidInput(
                "full_name: entre 1 y 120 caracteres",
            ));
        }

        // El hash se calcula siempre, exista o no la cuenta.
        let password_hash = self.tools.hash_password(input.password.clone()).await?;
        let account_id = AccountId::random();
        let key = self
            .tools
            .new_data_key(KeyScope::PlatformAccount, account_id.as_uuid())?;
        let email_enc =
            self.tools
                .encrypt(&key, &email_context(account_id), email.as_str().as_bytes())?;
        let phone_enc = phone
            .as_ref()
            .map(|p| {
                let context = format!("accounts.phone_e164_enc:{account_id}");
                self.tools.encrypt(&key, &context, p.as_str().as_bytes())
            })
            .transpose()?;
        let full_name_enc = self.tools.encrypt(
            &key,
            &format!("customers.full_name_enc:{account_id}"),
            full_name.as_bytes(),
        )?;
        let email_bidx = self.tools.blind_email(&email);
        let created = self
            .store
            .create_account(NewAccount {
                account_id,
                email_bidx,
                phone_bidx: phone.as_ref().map(|p| self.tools.blind_phone(p)),
                key,
                email_enc,
                phone_enc,
                password_hash,
                full_name_enc,
            })
            .await?;
        if !created {
            // La respuesta es la misma; solo el dueño del correo se entera.
            self.store
                .queue_account_mail(email_bidx, AccountMail::AlreadyRegistered)
                .await?;
        }
        Ok(())
    }

    // ── Correo verificado y contraseña ──────────────────────────────────────

    /// Siempre responde igual, exista o no la cuenta.
    pub async fn request_mail(&self, email: &str, kind: AccountMail) -> Result<(), AppError> {
        let email = Email::parse(email)?;
        self.store
            .queue_account_mail(self.tools.blind_email(&email), kind)
            .await?;
        Ok(())
    }

    pub async fn verify_email(&self, token: &str) -> Result<(), AppError> {
        if self
            .store
            .verify_email(self.tools.sha256(token.as_bytes()))
            .await?
        {
            Ok(())
        } else {
            Err(AppError::InvalidCredentials)
        }
    }

    /// No abre sesión ni salta el segundo factor: después hay que iniciar sesión.
    pub async fn reset_password(
        &self,
        token: &str,
        password: Zeroizing<String>,
    ) -> Result<(), AppError> {
        check_password(&password)?;
        let hash = self.tools.hash_password(password).await?;
        if self
            .store
            .reset_password(self.tools.sha256(token.as_bytes()), hash)
            .await?
        {
            Ok(())
        } else {
            Err(AppError::InvalidCredentials)
        }
    }

    /// Exige la contraseña actual y, si hay segundo factor, Step-Up. Cierra todas las sesiones.
    pub async fn change_password(
        &self,
        principal: &Principal,
        current: Zeroizing<String>,
        new: Zeroizing<String>,
    ) -> Result<(), AppError> {
        self.ensure_current(principal, true).await?;
        let account = principal.account_id;
        if self.store.second_factors(account).await?.enrolled() {
            require_step_up(principal)?;
        }
        check_password(&new)?;
        if current.len() > PASSWORD_MAX_BYTES {
            return Err(AppError::InvalidCredentials);
        }
        if self.store.count_factor_attempt(account).await > MAX_FACTOR_ATTEMPTS {
            return Err(AppError::TooManyAttempts);
        }
        let stored = self.store.password_hash(account).await?;
        if !self.tools.verify_password(current, stored).await? {
            return Err(AppError::InvalidCredentials);
        }
        self.store.reset_factor_attempts(account).await;
        let hash = self.tools.hash_password(new).await?;
        self.store.change_password(account, hash).await?;
        Ok(())
    }

    pub async fn revoke_all_sessions(&self, principal: &Principal) -> Result<(), AppError> {
        self.ensure_current(principal, true).await?;
        self.store.revoke_all_sessions(principal.account_id).await?;
        Ok(())
    }

    /// La cuenta probó ser dueña de su correo.
    pub async fn require_verified_email(&self, principal: &Principal) -> Result<(), AppError> {
        if self
            .active_account(principal.account_id)
            .await?
            .email_verified
        {
            Ok(())
        } else {
            Err(AppError::EmailNotVerified)
        }
    }

    /// Trabajos `account.email`: el secreto de cada enlace se crea al enviarlo y nunca se guarda.
    /// Devuelve cuántos se entregaron.
    pub async fn deliver_mail<M: AccountMailer>(
        &self,
        mailer: &M,
        worker: &str,
    ) -> Result<usize, AppError> {
        let mut sent = 0;
        for _ in 0..MAIL_BATCH {
            let Some(job) = self.store.claim_account_mail(worker).await? else {
                break;
            };
            match self.send_mail(mailer, &job).await {
                Ok(()) => {
                    self.store
                        .finish_account_mail(job.id, worker, None, None)
                        .await?;
                    sent += 1;
                }
                Err(failure) => {
                    let retry_in = (!failure.permanent && job.attempts < job.max_attempts)
                        .then(|| backoff(job.attempts));
                    self.store
                        .finish_account_mail(job.id, worker, Some(&failure.code), retry_in)
                        .await?;
                }
            }
        }
        Ok(sent)
    }

    async fn send_mail<M: AccountMailer>(
        &self,
        mailer: &M,
        job: &AccountMailJob,
    ) -> Result<(), JobFailure> {
        let Some(account) = self
            .store
            .account(job.account_id)
            .await?
            .filter(|a| a.active)
        else {
            return Ok(());
        };
        let Some(sealed) = &account.email_enc else {
            return Ok(());
        };
        let ttl = match job.kind {
            AccountMail::VerifyEmail if account.email_verified => return Ok(()),
            AccountMail::VerifyEmail => Some(VERIFY_TTL),
            AccountMail::ResetPassword => Some(RESET_TTL),
            AccountMail::AlreadyRegistered => None,
        };
        let plain = self
            .tools
            .decrypt(&account.key, &email_context(job.account_id), sealed)?;
        let to = Zeroizing::new(String::from_utf8_lossy(&plain).into_owned());
        let token = match ttl {
            Some(ttl) => {
                let secret = self.tools.random_secret()?;
                let token = Zeroizing::new(hex(secret.as_slice()));
                let expires_at = now().checked_add(ttl).map_err(|_| AppError::Conflict)?;
                self.store
                    .save_account_token(
                        job.account_id,
                        job.kind,
                        self.tools.sha256(token.as_bytes()),
                        expires_at,
                    )
                    .await?;
                Some(token)
            }
            None => None,
        };
        // Cada intento lleva un enlace distinto: no se pueden deduplicar entre sí.
        let key = format!("{}:{}", job.id, job.attempts);
        mailer
            .deliver_account(&to, job.kind, token.as_ref().map(|t| t.as_str()), &key)
            .await
            .map_err(|e| JobFailure {
                code: e.code,
                permanent: e.permanent,
            })
    }

    pub async fn login(
        &self,
        email: &str,
        password: Zeroizing<String>,
        target: LoginTarget,
        device: Device,
    ) -> Result<LoginOutcome, AppError> {
        if password.len() > PASSWORD_MAX_BYTES {
            return Err(AppError::InvalidCredentials);
        }
        let bidx = Email::parse(email)
            .ok()
            .map(|email| self.tools.blind_email(&email));
        let credentials = match bidx {
            Some(bidx) => {
                // Cuenta igual para correos sin cuenta: la espera no revela cuáles existen.
                if !self.store.claim_login_attempt(bidx).await? {
                    return Err(AppError::TooManyAttempts);
                }
                self.store.credentials_by_email(bidx).await?
            }
            None => None,
        };
        let hash = credentials.as_ref().and_then(|c| c.password_hash.clone());
        let verified = self
            .tools
            .verify_password(password.clone(), hash.clone())
            .await?;
        let Some(credentials) = credentials.filter(|_| verified) else {
            return Err(AppError::InvalidCredentials);
        };
        if let Some(bidx) = bidx {
            self.store.clear_login_attempts(bidx).await?;
        }
        if let Some(old) = hash.filter(|h| self.tools.password_needs_rehash(h)) {
            let new = self.tools.hash_password(password).await?;
            self.store
                .upgrade_password_hash(credentials.account_id, &old, new)
                .await?;
        }

        let account_id = credentials.account_id;
        let account = self.active_account(account_id).await?;
        let staff = self.login_context(account_id, target).await?;
        let pending = PendingLogin {
            account_id,
            account_version: account.auth_version,
            audience: target.audience,
            staff,
        };

        if self.store.second_factors(account_id).await?.enrolled() {
            let secret = self.tools.random_secret()?;
            let challenge = Zeroizing::new(hex(secret.as_slice()));
            let id = self.tools.sha256(challenge.as_bytes());
            self.store.put_pending_login(id, pending).await;
            return Ok(LoginOutcome::SecondFactorRequired { challenge });
        }
        let session = self
            .open_session(pending, vec![AuthMethod::Pwd], device)
            .await?;
        Ok(LoginOutcome::Session(session))
    }

    /// Segundo paso de `login`.
    pub async fn challenge(
        &self,
        challenge: &str,
        factor: SecondFactor,
        device: Device,
    ) -> Result<SessionTokens, AppError> {
        let id = self.tools.sha256(challenge.as_bytes());
        let pending = self
            .store
            .pending_login(id)
            .await
            .ok_or(AppError::InvalidCredentials)?;
        let method = self.verify_factor(pending.account_id, factor).await?;
        let account = self.active_account(pending.account_id).await?;
        if account.auth_version != pending.account_version {
            return Err(AppError::InvalidCredentials);
        }
        self.store.discard_pending_login(id).await;
        self.open_session(pending, vec![AuthMethod::Pwd, method], device)
            .await
    }

    async fn active_account(&self, id: AccountId) -> Result<AccountRecord, AppError> {
        self.store
            .account(id)
            .await?
            .filter(|a| a.active)
            .ok_or(AppError::InvalidCredentials)
    }

    /// Verifica que la cuenta pueda operar en la audiencia pedida.
    async fn login_context(
        &self,
        account: AccountId,
        target: LoginTarget,
    ) -> Result<Option<StaffContext>, AppError> {
        match target.audience {
            Audience::Customer => {
                self.store
                    .customer_id(account)
                    .await?
                    .ok_or(AppError::InvalidCredentials)?;
                Ok(None)
            }
            Audience::PlatformAdmin => {
                if !self.store.is_platform_admin(account).await? {
                    return Err(AppError::InvalidCredentials);
                }
                Ok(None)
            }
            Audience::Staff => {
                let found = self.store.memberships(account, target.tenant_id).await?;
                match found.as_slice() {
                    [only] => Ok(Some(only.context)),
                    [] => Err(AppError::InvalidCredentials),
                    _ => Err(AppError::InvalidInput("tenant_id requerido")),
                }
            }
        }
    }

    async fn open_session(
        &self,
        login: PendingLogin,
        amr: Vec<AuthMethod>,
        device: Device,
    ) -> Result<SessionTokens, AppError> {
        let now = now();
        let principal = Principal {
            account_id: login.account_id,
            session_id: SessionId::random(),
            audience: login.audience,
            staff: login.staff,
            account_version: login.account_version,
            amr,
            // Precisión de segundos, como en el claim.
            auth_time: Timestamp::from_second(now.as_second())
                .map_err(|_| AppError::InvalidSession)?,
        };
        let secret = self.tools.random_secret()?;
        let refresh = Zeroizing::new(hex(secret.as_slice()));
        let expires_at = now
            .checked_add(self.refresh_ttl)
            .map_err(|_| AppError::InvalidSession)?;
        let access = self.tools.issue_access_token(&principal)?;
        let opened = self
            .store
            .create_session(NewSession {
                principal,
                family_id: Uuid::new_v4(),
                refresh_hash: self.tools.sha256(refresh.as_bytes()),
                user_agent_hash: device.user_agent_hash,
                expires_at,
            })
            .await?;
        if !opened {
            return Err(AppError::InvalidCredentials);
        }
        Ok(SessionTokens {
            access,
            refresh,
            refresh_expires_at: expires_at,
        })
    }

    // ── Refresh y logout ────────────────────────────────────────────────────

    pub async fn refresh(&self, refresh: &str) -> Result<SessionTokens, AppError> {
        let secret = self.tools.random_secret()?;
        let next = Zeroizing::new(hex(secret.as_slice()));
        let rotation = self
            .store
            .rotate_session(
                self.tools.sha256(refresh.as_bytes()),
                NextRefresh {
                    session_id: SessionId::random(),
                    refresh_hash: self.tools.sha256(next.as_bytes()),
                },
            )
            .await?;
        match rotation {
            Rotation::Rotated {
                principal,
                expires_at,
            } => Ok(SessionTokens {
                access: self.tools.issue_access_token(&principal)?,
                refresh: next,
                refresh_expires_at: expires_at,
            }),
            Rotation::Reused | Rotation::Invalid => Err(AppError::InvalidSession),
        }
    }

    pub async fn logout(&self, refresh: &str) -> Result<(), AppError> {
        self.store
            .revoke_family_of(self.tools.sha256(refresh.as_bytes()))
            .await?;
        Ok(())
    }

    // ── Validación de peticiones ────────────────────────────────────────────

    pub async fn authenticate(&self, access_token: &str) -> Result<Principal, AppError> {
        let principal = self
            .tools
            .verify_access_token(access_token)
            .ok_or(AppError::InvalidSession)?;
        self.ensure_current(&principal, false).await?;
        Ok(principal)
    }

    pub async fn ensure_current(&self, principal: &Principal, fresh: bool) -> Result<(), AppError> {
        if self.store.principal_is_current(principal, fresh).await? {
            Ok(())
        } else {
            Err(AppError::InvalidSession)
        }
    }

    // ── Segundo factor y Step-Up ────────────────────────────────────────────

    /// Comprueba un factor ya enrolado. Limita intentos por cuenta.
    async fn verify_factor(
        &self,
        account: AccountId,
        factor: SecondFactor,
    ) -> Result<AuthMethod, AppError> {
        if self.store.count_factor_attempt(account).await > MAX_FACTOR_ATTEMPTS {
            return Err(AppError::TooManyAttempts);
        }
        let method = match factor {
            SecondFactor::Totp(code) => {
                let factors = self.store.second_factors(account).await?;
                let totp = factors
                    .totp
                    .filter(|t| t.verified)
                    .ok_or(AppError::InvalidCredentials)?;
                self.use_totp(account, &totp.secret_enc, &code).await?;
                AuthMethod::Totp
            }
            SecondFactor::Recovery(code) => {
                let normalized = recovery_normalized(&code);
                let hash = self.tools.sha256(normalized.as_bytes());
                if !self.store.consume_recovery_code(account, hash).await? {
                    return Err(AppError::InvalidCredentials);
                }
                AuthMethod::Recovery
            }
            SecondFactor::Passkey {
                ceremony_id,
                credential,
            } => {
                let assertion = self
                    .tools
                    .finish_passkey_authentication(ceremony_id, credential)
                    .filter(|a| a.account_id == account)
                    .ok_or(AppError::InvalidCredentials)?;
                self.store
                    .update_passkey(account, assertion.passkey)
                    .await?;
                AuthMethod::Passkey
            }
        };
        self.store.reset_factor_attempts(account).await;
        Ok(method)
    }

    async fn use_totp(
        &self,
        account: AccountId,
        secret_enc: &[u8],
        code: &str,
    ) -> Result<(), AppError> {
        let record = self.active_account(account).await?;
        let secret = self
            .tools
            .decrypt(&record.key, &totp_context(account), secret_enc)?;
        let step = self
            .tools
            .check_totp(&secret, code, now())
            .ok_or(AppError::InvalidCredentials)?;
        if self.store.claim_totp_step(account, step).await {
            Ok(())
        } else {
            Err(AppError::InvalidCredentials)
        }
    }

    pub async fn step_up(
        &self,
        principal: &Principal,
        factor: SecondFactor,
    ) -> Result<IssuedToken, AppError> {
        self.ensure_current(principal, true).await?;
        let method = self.verify_factor(principal.account_id, factor).await?;
        self.strengthen(principal, method).await
    }

    async fn strengthen(
        &self,
        principal: &Principal,
        method: AuthMethod,
    ) -> Result<IssuedToken, AppError> {
        let at = Timestamp::from_second(now().as_second()).map_err(|_| AppError::InvalidSession)?;
        let amr = self
            .store
            .strengthen_session(principal.session_id, method, at)
            .await?
            .ok_or(AppError::InvalidSession)?;
        let upgraded = Principal {
            amr,
            auth_time: at,
            ..principal.clone()
        };
        Ok(self.tools.issue_access_token(&upgraded)?)
    }

    /// Agregar un factor exige autenticación reciente; si ya hay uno, además Step-Up.
    async fn ensure_may_enroll(&self, principal: &Principal) -> Result<(), AppError> {
        self.ensure_current(principal, true).await?;
        if self
            .store
            .second_factors(principal.account_id)
            .await?
            .enrolled()
        {
            require_step_up(principal)?;
        } else if auth_age_secs(principal) > STEP_UP_MAX_AGE_SECS {
            return Err(AccessError::StepUpRequired.into());
        }
        Ok(())
    }

    async fn account_name(&self, account: AccountId) -> Result<Zeroizing<String>, AppError> {
        let record = self.active_account(account).await?;
        let Some(sealed) = record.email_enc else {
            return Ok(Zeroizing::new("cuenta".to_owned()));
        };
        let plain = self
            .tools
            .decrypt(&record.key, &email_context(account), &sealed)?;
        Ok(Zeroizing::new(String::from_utf8_lossy(&plain).into_owned()))
    }

    pub async fn enroll_totp(&self, principal: &Principal) -> Result<TotpEnrollment, AppError> {
        self.ensure_may_enroll(principal).await?;
        let account = principal.account_id;
        let record = self.active_account(account).await?;
        let secret = self.tools.new_totp_secret()?;
        let sealed = self
            .tools
            .encrypt(&record.key, &totp_context(account), &secret)?;
        if !self
            .store
            .save_pending_totp(account, record.key.id, sealed)
            .await?
        {
            return Err(AppError::Conflict);
        }
        let name = self.account_name(account).await?;
        Ok(TotpEnrollment {
            otpauth_uri: self.tools.totp_uri(&secret, &name)?,
        })
    }

    /// Confirma el TOTP pendiente y entrega los códigos de respaldo.
    pub async fn verify_totp(
        &self,
        principal: &Principal,
        code: &str,
    ) -> Result<Enrolled, AppError> {
        self.ensure_may_enroll(principal).await?;
        let account = principal.account_id;
        if self.store.count_factor_attempt(account).await > MAX_FACTOR_ATTEMPTS {
            return Err(AppError::TooManyAttempts);
        }
        let factor = self
            .store
            .second_factors(account)
            .await?
            .totp
            .filter(|t| !t.verified)
            .ok_or(AppError::NotFound)?;
        self.use_totp(account, &factor.secret_enc, code).await?;

        let mut recovery_codes = Vec::with_capacity(RECOVERY_CODES);
        let mut hashes = Vec::with_capacity(RECOVERY_CODES);
        for _ in 0..RECOVERY_CODES {
            let random = self.tools.random_secret()?;
            let code = Zeroizing::new(hex(random.get(..8).unwrap_or_default()));
            hashes.push(self.tools.sha256(code.as_bytes()));
            recovery_codes.push(code);
        }
        let record = self.active_account(account).await?;
        self.store
            .activate_totp(account, record.key.id, hashes)
            .await?;
        self.store.reset_factor_attempts(account).await;
        Ok(Enrolled {
            access: self.strengthen(principal, AuthMethod::Totp).await?,
            recovery_codes,
        })
    }

    pub async fn start_passkey_registration(
        &self,
        principal: &Principal,
    ) -> Result<RegistrationCeremony, AppError> {
        self.ensure_may_enroll(principal).await?;
        let account = principal.account_id;
        let factors = self.store.second_factors(account).await?;
        let name = self.account_name(account).await?;
        Ok(self
            .tools
            .start_passkey_registration(account, &name, &factors.passkeys)?)
    }

    pub async fn finish_passkey_registration(
        &self,
        principal: &Principal,
        ceremony_id: Uuid,
        credential: Value,
        device_label: &str,
    ) -> Result<IssuedToken, AppError> {
        self.ensure_may_enroll(principal).await?;
        let label = device_label.trim();
        if label.is_empty() || label.chars().count() > 60 {
            return Err(AppError::InvalidInput(
                "device_label: entre 1 y 60 caracteres",
            ));
        }
        let account = principal.account_id;
        let passkey = self
            .tools
            .finish_passkey_registration(account, ceremony_id, credential)
            .ok_or(AppError::InvalidCredentials)?;
        if !self
            .store
            .save_passkey(account, passkey, label.to_owned())
            .await?
        {
            return Err(AppError::Conflict);
        }
        self.strengthen(principal, AuthMethod::Passkey).await
    }

    /// Sirve para login, segundo factor y Step-Up. No revela si la cuenta existe.
    pub async fn start_passkey_login(
        &self,
        email: &str,
        target: LoginTarget,
    ) -> Result<AuthenticationCeremony, AppError> {
        let email = Email::parse(email)?;
        let bidx = self.tools.blind_email(&email);
        let account = self.store.credentials_by_email(bidx).await?;
        let passkeys = match &account {
            Some(found) => self.store.second_factors(found.account_id).await?.passkeys,
            None => Vec::new(),
        };
        Ok(self.tools.start_passkey_authentication(
            account.map(|a| a.account_id),
            target.audience,
            target.tenant_id,
            &passkeys,
            bidx,
        )?)
    }

    pub async fn finish_passkey_login(
        &self,
        ceremony_id: Uuid,
        credential: Value,
        device: Device,
    ) -> Result<SessionTokens, AppError> {
        let assertion = self
            .tools
            .finish_passkey_authentication(ceremony_id, credential)
            .ok_or(AppError::InvalidCredentials)?;
        let account_id = assertion.account_id;
        let account = self.active_account(account_id).await?;
        let target = LoginTarget {
            audience: assertion.audience,
            tenant_id: assertion.tenant_id,
        };
        let staff = self.login_context(account_id, target).await?;
        self.store
            .update_passkey(account_id, assertion.passkey)
            .await?;
        let login = PendingLogin {
            account_id,
            account_version: account.auth_version,
            audience: target.audience,
            staff,
        };
        self.open_session(login, vec![AuthMethod::Passkey], device)
            .await
    }
}

/// Resultado de autorizar una petición sobre un local.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authorized {
    Member(StaffContext),
    Customer,
    /// Acceso excepcional, ya auditado.
    BreakGlass(LiveGrant),
    /// Acción propia de la plataforma, sin datos operativos de un local.
    Platform,
}

/// Puerta única de RBAC para los adaptadores (HTTP y, más adelante, WhatsApp).
pub async fn authorize_request<S, T, B>(
    auth: &AuthService<S, T>,
    grants: &B,
    principal: &Principal,
    permission: Permission,
    tenant: Option<TenantId>,
) -> Result<Authorized, AppError>
where
    S: AuthStore,
    T: Toolkit,
    B: BreakGlassStore,
{
    let authorized = match principal.audience {
        Audience::Staff => {
            let staff = principal.staff.ok_or(AccessError::Forbidden)?;
            let actor = MemberActor {
                tenant_id: staff.tenant_id,
                member_id: staff.member_id,
                role: staff.role,
                can_approve: staff.can_approve,
                auth: strength(principal),
            };
            // Las rutas de `staff` siempre son de un local.
            authorize_membership(&actor, permission, tenant.ok_or(AccessError::Forbidden)?)?;
            Authorized::Member(staff)
        }
        Audience::Customer => {
            if !customer_may(permission) {
                return Err(AccessError::Forbidden.into());
            }
            Authorized::Customer
        }
        Audience::PlatformAdmin => {
            let strength = strength(principal);
            if !strength.mfa_verified {
                return Err(AccessError::MfaRequired.into());
            }
            let needs_grant = matches!(
                permission,
                Permission::BookingRead | Permission::BookingSensitiveRead | Permission::AuditRead
            );
            let live = match tenant {
                Some(tenant) if needs_grant => {
                    auth.ensure_current(principal, true).await?;
                    grants
                        .use_grant(principal.account_id, tenant, permission)
                        .await?
                }
                _ => None,
            };
            let actor = Actor::PlatformAdmin {
                auth: strength,
                grant: live.map(|g| BreakGlassGrant {
                    tenant_id: g.tenant_id,
                    scopes: vec![permission],
                    has_legal_order: g.has_legal_order,
                }),
            };
            let target = Target {
                tenant_id: tenant,
                ..Target::default()
            };
            authorize(&actor, permission, &target)?;
            live.map_or(Authorized::Platform, Authorized::BreakGlass)
        }
    };
    if is_critical(permission) {
        auth.ensure_current(principal, true).await?;
    }
    Ok(authorized)
}
