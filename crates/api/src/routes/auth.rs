//! `/api/v1/auth/*`. El refresh solo viaja en la cookie `__Host-rt`.

use application::{
    AppError,
    auth::{Device, LoginOutcome, LoginTarget, Registration, SecondFactor, SessionTokens},
    ports::{AccountMail, IssuedToken},
};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use domain::{TenantId, types::Audience};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    SharedState,
    error::{ApiError, Body, ErrorBody},
    extract::{AuthenticatedUser, SameOrigin},
};

pub const REFRESH_COOKIE: &str = "__Host-rt";

#[derive(Deserialize, ToSchema)]
pub struct RegisterRequest {
    email: String,
    password: String,
    full_name: String,
    phone: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct LoginRequest {
    email: String,
    password: String,
    /// `customer`, `staff` o `platform_admin`.
    audience: String,
    tenant_id: Option<Uuid>,
}

#[derive(Deserialize, ToSchema)]
#[serde(tag = "method", rename_all = "lowercase")]
pub enum Factor {
    Totp {
        code: String,
    },
    Recovery {
        code: String,
    },
    Passkey {
        ceremony_id: Uuid,
        #[schema(value_type = Object)]
        credential: Value,
    },
}

impl From<Factor> for SecondFactor {
    fn from(factor: Factor) -> Self {
        match factor {
            Factor::Totp { code } => Self::Totp(Zeroizing::new(code)),
            Factor::Recovery { code } => Self::Recovery(Zeroizing::new(code)),
            Factor::Passkey {
                ceremony_id,
                credential,
            } => Self::Passkey {
                ceremony_id,
                credential,
            },
        }
    }
}

#[derive(Deserialize, ToSchema)]
pub struct ChallengeRequest {
    challenge: String,
    factor: Factor,
}

#[derive(Deserialize, ToSchema)]
pub struct StepUpRequest {
    factor: Factor,
}

#[derive(Deserialize, ToSchema)]
pub struct TotpVerifyRequest {
    code: String,
}

#[derive(Deserialize, ToSchema)]
pub struct PasskeyRegisterFinishRequest {
    ceremony_id: Uuid,
    #[schema(value_type = Object)]
    credential: Value,
    device_label: String,
}

#[derive(Deserialize, ToSchema)]
pub struct PasskeyLoginStartRequest {
    email: String,
    audience: String,
    tenant_id: Option<Uuid>,
}

#[derive(Deserialize, ToSchema)]
pub struct PasskeyLoginFinishRequest {
    ceremony_id: Uuid,
    #[schema(value_type = Object)]
    credential: Value,
}

#[derive(Serialize, ToSchema)]
pub struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
}

impl From<IssuedToken> for TokenResponse {
    fn from(issued: IssuedToken) -> Self {
        Self {
            access_token: issued.token,
            token_type: "Bearer",
            expires_in: issued.expires_in_secs,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct ChallengeResponse {
    mfa_required: bool,
    challenge: String,
}

#[derive(Serialize, ToSchema)]
pub struct TotpEnrollResponse {
    otpauth_uri: String,
}

#[derive(Serialize, ToSchema)]
pub struct TotpVerifyResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
    /// Se muestran una sola vez.
    recovery_codes: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct CeremonyResponse {
    ceremony_id: Uuid,
    #[schema(value_type = Object)]
    options: Value,
}

#[derive(Deserialize, ToSchema)]
pub struct EmailRequest {
    email: String,
}

#[derive(Deserialize, ToSchema)]
pub struct EmailTokenRequest {
    /// Secreto del enlace recibido por correo.
    token: String,
}

#[derive(Deserialize, ToSchema)]
pub struct PasswordResetRequest {
    token: String,
    password: String,
}

#[derive(Deserialize, ToSchema)]
pub struct PasswordChangeRequest {
    current_password: String,
    new_password: String,
}

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/register", post(register))
        .route("/email/verify", post(verify_email))
        .route("/email/resend", post(resend_verification))
        .route("/password/forgot", post(forgot_password))
        .route("/password/reset", post(reset_password))
        .route("/password/change", post(change_password))
        .route("/sessions/revoke-all", post(revoke_all_sessions))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/refresh", post(refresh))
        .route("/step-up", post(step_up))
        .route("/mfa/challenge", post(mfa_challenge))
        .route("/mfa/totp/enroll", post(totp_enroll))
        .route("/mfa/totp/verify", post(totp_verify))
        .route("/passkeys/register/start", post(passkey_register_start))
        .route("/passkeys/register/finish", post(passkey_register_finish))
        .route("/passkeys/login/start", post(passkey_login_start))
        .route("/passkeys/login/finish", post(passkey_login_finish))
        .layer(axum::middleware::map_response(no_store))
}

async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn device(headers: &HeaderMap) -> Device {
    Device {
        user_agent_hash: headers.get(header::USER_AGENT).map(|agent| {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&Sha256::digest(agent.as_bytes()));
            hash
        }),
    }
}

fn target(audience: &str, tenant: Option<Uuid>) -> Result<LoginTarget, ApiError> {
    Ok(LoginTarget {
        audience: audience.parse::<Audience>().map_err(AppError::from)?,
        tenant_id: tenant.map(TenantId::from_uuid),
    })
}

fn cookie(value: &str, max_age: i64) -> Result<HeaderValue, ApiError> {
    let text = format!(
        "{REFRESH_COOKIE}={value}; Path=/; Max-Age={max_age}; HttpOnly; Secure; SameSite=Lax"
    );
    let mut header = HeaderValue::from_str(&text).map_err(|_| ApiError::Unauthorized)?;
    header.set_sensitive(true);
    Ok(header)
}

fn refresh_cookie(headers: &HeaderMap) -> Option<Zeroizing<String>> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == REFRESH_COOKIE)
        .map(|(_, value)| Zeroizing::new(value.to_owned()))
}

fn session_response(tokens: SessionTokens) -> Result<Response, ApiError> {
    let max_age = tokens.refresh_expires_at.as_second() - Timestamp::now().as_second();
    let set = cookie(&tokens.refresh, max_age.max(0))?;
    let body = Json(TokenResponse::from(tokens.access));
    Ok(([(header::SET_COOKIE, set)], body).into_response())
}

#[utoipa::path(post, path = "/api/v1/auth/register", request_body = RegisterRequest,
    responses((status = 202, description = "Aceptado, exista o no la cuenta"),
              (status = 400, body = ErrorBody)))]
pub async fn register(
    State(state): State<SharedState>,
    Body(body): Body<RegisterRequest>,
) -> Result<StatusCode, ApiError> {
    state
        .auth
        .register(Registration {
            email: body.email,
            password: Zeroizing::new(body.password),
            full_name: body.full_name,
            phone: body.phone,
        })
        .await?;
    Ok(StatusCode::ACCEPTED)
}

#[utoipa::path(post, path = "/api/v1/auth/email/verify", request_body = EmailTokenRequest,
    responses((status = 204), (status = 401, body = ErrorBody)))]
pub async fn verify_email(
    State(state): State<SharedState>,
    Body(body): Body<EmailTokenRequest>,
) -> Result<StatusCode, ApiError> {
    state.auth.verify_email(&body.token).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/api/v1/auth/email/resend", request_body = EmailRequest,
    responses((status = 202, description = "Aceptado, exista o no la cuenta"),
              (status = 400, body = ErrorBody)))]
pub async fn resend_verification(
    State(state): State<SharedState>,
    Body(body): Body<EmailRequest>,
) -> Result<StatusCode, ApiError> {
    state
        .auth
        .request_mail(&body.email, AccountMail::VerifyEmail)
        .await?;
    Ok(StatusCode::ACCEPTED)
}

#[utoipa::path(post, path = "/api/v1/auth/password/forgot", request_body = EmailRequest,
    responses((status = 202, description = "Aceptado, exista o no la cuenta"),
              (status = 400, body = ErrorBody)))]
pub async fn forgot_password(
    State(state): State<SharedState>,
    Body(body): Body<EmailRequest>,
) -> Result<StatusCode, ApiError> {
    state
        .auth
        .request_mail(&body.email, AccountMail::ResetPassword)
        .await?;
    Ok(StatusCode::ACCEPTED)
}

/// No abre sesión: después hay que iniciarla, con el segundo factor si lo hay.
#[utoipa::path(post, path = "/api/v1/auth/password/reset", request_body = PasswordResetRequest,
    responses((status = 204), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)))]
pub async fn reset_password(
    State(state): State<SharedState>,
    Body(body): Body<PasswordResetRequest>,
) -> Result<StatusCode, ApiError> {
    state
        .auth
        .reset_password(&body.token, Zeroizing::new(body.password))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Cierra todas las sesiones, incluida esta.
#[utoipa::path(post, path = "/api/v1/auth/password/change", request_body = PasswordChangeRequest,
    security(("bearer" = [])),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
              (status = 429, body = ErrorBody)))]
pub async fn change_password(
    AuthenticatedUser(principal): AuthenticatedUser,
    State(state): State<SharedState>,
    Body(body): Body<PasswordChangeRequest>,
) -> Result<Response, ApiError> {
    state
        .auth
        .change_password(
            &principal,
            Zeroizing::new(body.current_password),
            Zeroizing::new(body.new_password),
        )
        .await?;
    let clear = cookie("", 0)?;
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, clear)]).into_response())
}

/// Cierra todas las sesiones de la cuenta, incluida esta.
#[utoipa::path(post, path = "/api/v1/auth/sessions/revoke-all", security(("bearer" = [])),
    responses((status = 204), (status = 401, body = ErrorBody)))]
pub async fn revoke_all_sessions(
    AuthenticatedUser(principal): AuthenticatedUser,
    State(state): State<SharedState>,
) -> Result<Response, ApiError> {
    state.auth.revoke_all_sessions(&principal).await?;
    let clear = cookie("", 0)?;
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, clear)]).into_response())
}

#[utoipa::path(post, path = "/api/v1/auth/login", request_body = LoginRequest,
    responses((status = 200, body = TokenResponse, description = "O `ChallengeResponse` si la cuenta tiene MFA"),
              (status = 401, body = ErrorBody), (status = 429, body = ErrorBody)))]
pub async fn login(
    _csrf: SameOrigin,
    State(state): State<SharedState>,
    headers: HeaderMap,
    Body(body): Body<LoginRequest>,
) -> Result<Response, ApiError> {
    let outcome = state
        .auth
        .login(
            &body.email,
            Zeroizing::new(body.password),
            target(&body.audience, body.tenant_id)?,
            device(&headers),
        )
        .await?;
    match outcome {
        LoginOutcome::Session(tokens) => session_response(tokens),
        LoginOutcome::SecondFactorRequired { challenge } => Ok(Json(ChallengeResponse {
            mfa_required: true,
            challenge: challenge.to_string(),
        })
        .into_response()),
    }
}

#[utoipa::path(post, path = "/api/v1/auth/mfa/challenge", request_body = ChallengeRequest,
    responses((status = 200, body = TokenResponse), (status = 401, body = ErrorBody),
              (status = 429, body = ErrorBody)))]
pub async fn mfa_challenge(
    _csrf: SameOrigin,
    State(state): State<SharedState>,
    headers: HeaderMap,
    Body(body): Body<ChallengeRequest>,
) -> Result<Response, ApiError> {
    let tokens = state
        .auth
        .challenge(&body.challenge, body.factor.into(), device(&headers))
        .await?;
    session_response(tokens)
}

#[utoipa::path(post, path = "/api/v1/auth/refresh",
    responses((status = 200, body = TokenResponse), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn refresh(
    _csrf: SameOrigin,
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let token = refresh_cookie(&headers).ok_or(ApiError::Unauthorized)?;
    match state.auth.refresh(&token).await {
        Ok(tokens) => session_response(tokens),
        Err(error @ AppError::InvalidSession) => {
            let clear = cookie("", 0)?;
            Ok(([(header::SET_COOKIE, clear)], ApiError::from(error)).into_response())
        }
        Err(error) => Err(error.into()),
    }
}

#[utoipa::path(post, path = "/api/v1/auth/logout",
    responses((status = 204), (status = 403, body = ErrorBody)))]
pub async fn logout(
    _csrf: SameOrigin,
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if let Some(token) = refresh_cookie(&headers) {
        state.auth.logout(&token).await?;
    }
    let clear = cookie("", 0)?;
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, clear)]).into_response())
}

#[utoipa::path(post, path = "/api/v1/auth/step-up", request_body = StepUpRequest,
    security(("bearer" = [])),
    responses((status = 200, body = TokenResponse), (status = 401, body = ErrorBody)))]
pub async fn step_up(
    AuthenticatedUser(principal): AuthenticatedUser,
    State(state): State<SharedState>,
    Body(body): Body<StepUpRequest>,
) -> Result<Json<TokenResponse>, ApiError> {
    let token = state.auth.step_up(&principal, body.factor.into()).await?;
    Ok(Json(token.into()))
}

#[utoipa::path(post, path = "/api/v1/auth/mfa/totp/enroll", security(("bearer" = [])),
    responses((status = 200, body = TotpEnrollResponse), (status = 403, body = ErrorBody),
              (status = 409, body = ErrorBody)))]
pub async fn totp_enroll(
    AuthenticatedUser(principal): AuthenticatedUser,
    State(state): State<SharedState>,
) -> Result<Json<TotpEnrollResponse>, ApiError> {
    let enrollment = state.auth.enroll_totp(&principal).await?;
    Ok(Json(TotpEnrollResponse {
        otpauth_uri: enrollment.otpauth_uri.to_string(),
    }))
}

#[utoipa::path(post, path = "/api/v1/auth/mfa/totp/verify", request_body = TotpVerifyRequest,
    security(("bearer" = [])),
    responses((status = 200, body = TotpVerifyResponse), (status = 401, body = ErrorBody)))]
pub async fn totp_verify(
    AuthenticatedUser(principal): AuthenticatedUser,
    State(state): State<SharedState>,
    Body(body): Body<TotpVerifyRequest>,
) -> Result<Json<TotpVerifyResponse>, ApiError> {
    let code = Zeroizing::new(body.code);
    let enrolled = state.auth.verify_totp(&principal, &code).await?;
    Ok(Json(TotpVerifyResponse {
        access_token: enrolled.access.token,
        token_type: "Bearer",
        expires_in: enrolled.access.expires_in_secs,
        recovery_codes: enrolled
            .recovery_codes
            .iter()
            .map(|c| c.to_string())
            .collect(),
    }))
}

#[utoipa::path(post, path = "/api/v1/auth/passkeys/register/start", security(("bearer" = [])),
    responses((status = 200, body = CeremonyResponse), (status = 403, body = ErrorBody)))]
pub async fn passkey_register_start(
    AuthenticatedUser(principal): AuthenticatedUser,
    State(state): State<SharedState>,
) -> Result<Json<CeremonyResponse>, ApiError> {
    let ceremony = state.auth.start_passkey_registration(&principal).await?;
    Ok(Json(CeremonyResponse {
        ceremony_id: ceremony.ceremony_id,
        options: ceremony.options,
    }))
}

#[utoipa::path(post, path = "/api/v1/auth/passkeys/register/finish",
    request_body = PasskeyRegisterFinishRequest, security(("bearer" = [])),
    responses((status = 200, body = TokenResponse), (status = 401, body = ErrorBody)))]
pub async fn passkey_register_finish(
    AuthenticatedUser(principal): AuthenticatedUser,
    State(state): State<SharedState>,
    Body(body): Body<PasskeyRegisterFinishRequest>,
) -> Result<Json<TokenResponse>, ApiError> {
    let token = state
        .auth
        .finish_passkey_registration(
            &principal,
            body.ceremony_id,
            body.credential,
            &body.device_label,
        )
        .await?;
    Ok(Json(token.into()))
}

#[utoipa::path(post, path = "/api/v1/auth/passkeys/login/start",
    request_body = PasskeyLoginStartRequest,
    responses((status = 200, body = CeremonyResponse), (status = 400, body = ErrorBody)))]
pub async fn passkey_login_start(
    State(state): State<SharedState>,
    Body(body): Body<PasskeyLoginStartRequest>,
) -> Result<Json<CeremonyResponse>, ApiError> {
    let ceremony = state
        .auth
        .start_passkey_login(&body.email, target(&body.audience, body.tenant_id)?)
        .await?;
    Ok(Json(CeremonyResponse {
        ceremony_id: ceremony.ceremony_id,
        options: ceremony.options,
    }))
}

#[utoipa::path(post, path = "/api/v1/auth/passkeys/login/finish",
    request_body = PasskeyLoginFinishRequest,
    responses((status = 200, body = TokenResponse), (status = 401, body = ErrorBody)))]
pub async fn passkey_login_finish(
    _csrf: SameOrigin,
    State(state): State<SharedState>,
    headers: HeaderMap,
    Body(body): Body<PasskeyLoginFinishRequest>,
) -> Result<Response, ApiError> {
    let tokens = state
        .auth
        .finish_passkey_login(body.ceremony_id, body.credential, device(&headers))
        .await?;
    session_response(tokens)
}
