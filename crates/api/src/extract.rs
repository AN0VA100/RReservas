//! Extractores de autenticación y autorización (SPEC §4.4 y §5).

use std::marker::PhantomData;

use application::{
    AppError,
    auth::{Authorized, authorize_request, require_step_up},
    ports::Principal,
};
use axum::{
    extract::{FromRequestParts, RawPathParams, Request, State},
    http::{HeaderMap, header, request::Parts},
    middleware::Next,
    response::Response,
};
use domain::{TenantId, rbac::AccessError, rbac::Permission, types::Audience};
use uuid::Uuid;

use crate::{SharedState, error::ApiError};

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

async fn principal_of(parts: &mut Parts, state: &SharedState) -> Result<Principal, ApiError> {
    if let Some(known) = parts.extensions.get::<Principal>() {
        return Ok(known.clone());
    }
    let token = bearer(&parts.headers).ok_or(ApiError::Unauthorized)?;
    let principal = state.auth.authenticate(token).await?;
    parts.extensions.insert(principal.clone());
    Ok(principal)
}

fn forbidden() -> ApiError {
    AppError::from(AccessError::Forbidden).into()
}

/// Guardia de zona: `/me`, `/admin` y `/platform` no comparten audiencia.
pub async fn audience_guard(
    State((state, audience)): State<(SharedState, Audience)>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let (mut parts, body) = request.into_parts();
    if principal_of(&mut parts, &state).await?.audience != audience {
        return Err(forbidden());
    }
    Ok(next.run(Request::from_parts(parts, body)).await)
}

/// Cualquier sesión vigente.
pub struct AuthenticatedUser(pub Principal);

impl FromRequestParts<SharedState> for AuthenticatedUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        principal_of(parts, state).await.map(Self)
    }
}

pub trait AudienceKind: Send + Sync {
    const AUDIENCE: Audience;
}

pub mod audience {
    use domain::types::Audience;

    macro_rules! kinds {
        ($($name:ident),+) => {$(
            pub struct $name;
            impl super::AudienceKind for $name {
                const AUDIENCE: Audience = Audience::$name;
            }
        )+};
    }
    kinds!(Customer, Staff, PlatformAdmin);
}

pub struct RequireAudience<A>(pub Principal, PhantomData<A>);

impl<A: AudienceKind> FromRequestParts<SharedState> for RequireAudience<A> {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        let principal = principal_of(parts, state).await?;
        if principal.audience != A::AUDIENCE {
            return Err(forbidden());
        }
        Ok(Self(principal, PhantomData))
    }
}

/// Sesión con segundo factor.
pub struct RequireMfa(pub Principal);

impl FromRequestParts<SharedState> for RequireMfa {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        let principal = principal_of(parts, state).await?;
        if !principal.mfa_verified() {
            return Err(AppError::from(AccessError::MfaRequired).into());
        }
        Ok(Self(principal))
    }
}

/// Segundo factor presentado hace 5 minutos o menos.
pub struct RequireStepUp(pub Principal);

impl FromRequestParts<SharedState> for RequireStepUp {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        let principal = principal_of(parts, state).await?;
        require_step_up(&principal).map_err(AppError::from)?;
        Ok(Self(principal))
    }
}

pub trait PermissionKind: Send + Sync {
    const PERMISSION: Permission;
}

pub mod permission {
    use domain::rbac::Permission;

    macro_rules! kinds {
        ($($name:ident),+ $(,)?) => {$(
            pub struct $name;
            impl super::PermissionKind for $name {
                const PERMISSION: Permission = Permission::$name;
            }
        )+};
    }
    kinds!(
        DirectoryRead,
        BookingSelfRead,
        BookingSelfCancel,
        RescheduleRequest,
        RescheduleWithdraw,
        BookingRead,
        BookingSensitiveRead,
        BookingAttend,
        BookingApprove,
        RescheduleApprove,
        BookingManageOverride,
        PaymentRead,
        RefundMarkProcessed,
        CatalogWrite,
        ScheduleWrite,
        CustomerCrmRead,
        CustomerCrmExport,
        IntegrationsWrite,
        MembersWrite,
        TenantPublish,
        DpaAccept,
        AuditRead,
        PrivacyArsopManage,
        PlatformCompliance,
        BreakGlassManage,
    );
}

/// Exige el permiso `P` sobre el local `{tid}` de la ruta (o sin local, en rutas de plataforma).
pub struct RequirePermission<P> {
    pub principal: Principal,
    pub tenant_id: Option<TenantId>,
    pub authorized: Authorized,
    kind: PhantomData<P>,
}

async fn path_tenant(parts: &mut Parts, state: &SharedState) -> Result<Option<TenantId>, ApiError> {
    let params = RawPathParams::from_request_parts(parts, state)
        .await
        .map_err(|_| ApiError::BadRequest)?;
    params
        .iter()
        .find(|(name, _)| *name == "tid")
        .map(|(_, value)| {
            Uuid::try_parse(value)
                .map(TenantId::from_uuid)
                .map_err(|_| ApiError::BadRequest)
        })
        .transpose()
}

impl<P: PermissionKind> FromRequestParts<SharedState> for RequirePermission<P> {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        let principal = principal_of(parts, state).await?;
        let tenant_id = path_tenant(parts, state).await?;
        let authorized = authorize_request(
            &state.auth,
            state.break_glass.store(),
            &principal,
            P::PERMISSION,
            tenant_id,
        )
        .await?;
        Ok(Self {
            principal,
            tenant_id,
            authorized,
            kind: PhantomData,
        })
    }
}

/// CSRF para mutaciones que leen o escriben la cookie de refresh: `Origin` permitido y la
/// cabecera `X-Requested-With`, que un formulario ajeno no puede enviar.
pub struct SameOrigin;

impl FromRequestParts<SharedState> for SameOrigin {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        let origin = parts
            .headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok());
        let allowed = origin.is_some_and(|o| state.allowed_origins.iter().any(|a| a == o));
        if allowed && parts.headers.contains_key("x-requested-with") {
            Ok(Self)
        } else {
            Err(ApiError::Csrf)
        }
    }
}
