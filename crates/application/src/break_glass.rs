//! Concesiones *break-glass* (SPEC §5.2). La plataforma sola necesita una orden legal; sin ella,
//! la concesión la aprueba el `owner` del local.

use std::sync::Arc;

use domain::{
    AccountId, BreakGlassGrantId, TenantId,
    rbac::{AccessError, Permission, validate_break_glass_scopes},
};
use jiff::{SignedDuration, Timestamp};

use crate::{
    AppError,
    ports::{BreakGlassStore, GrantAuthor, NewGrant},
};

/// Tope de vigencia: el acceso excepcional no puede volverse permanente.
pub const MAX_GRANT_MINUTES: i64 = 24 * 60;

pub struct GrantRequest {
    pub platform_admin: AccountId,
    pub tenant_id: TenantId,
    pub ticket_ref: String,
    pub reason: String,
    pub legal_order_ref: Option<String>,
    pub scopes: Vec<String>,
    pub duration_minutes: i64,
}

pub struct BreakGlassService<B> {
    store: Arc<B>,
}

impl<B> Clone for BreakGlassService<B> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
        }
    }
}

fn bounded(value: &str, field: &'static str, max: usize) -> Result<String, AppError> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > max {
        return Err(AppError::InvalidInput(field));
    }
    Ok(value.to_owned())
}

impl<B: BreakGlassStore> BreakGlassService<B> {
    pub fn new(store: Arc<B>) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &B {
        &self.store
    }

    pub async fn create(
        &self,
        author: GrantAuthor,
        request: GrantRequest,
    ) -> Result<BreakGlassGrantId, AppError> {
        let legal_order_ref = request
            .legal_order_ref
            .as_deref()
            .map(|v| bounded(v, "legal_order_ref", 120))
            .transpose()?;
        match author {
            GrantAuthor::Platform { account_id } => {
                if account_id != request.platform_admin {
                    return Err(AccessError::Forbidden.into());
                }
                if legal_order_ref.is_none() {
                    return Err(AccessError::Forbidden.into());
                }
            }
            GrantAuthor::Owner { staff, .. } => {
                // Una orden legal la registra la plataforma, no el local.
                if staff.tenant_id != request.tenant_id || legal_order_ref.is_some() {
                    return Err(AccessError::Forbidden.into());
                }
            }
        }
        let scopes = request
            .scopes
            .iter()
            .map(|s| s.parse::<Permission>())
            .collect::<Result<Vec<_>, _>>()?;
        validate_break_glass_scopes(&scopes, legal_order_ref.is_some())?;
        if !(1..=MAX_GRANT_MINUTES).contains(&request.duration_minutes) {
            return Err(AppError::InvalidInput("duration_minutes: entre 1 y 1440"));
        }
        let starts_at = Timestamp::now();
        let expires_at = starts_at
            .checked_add(SignedDuration::from_mins(request.duration_minutes))
            .map_err(|_| AppError::InvalidInput("duration_minutes"))?;
        let id = BreakGlassGrantId::random();
        let created = self
            .store
            .create_grant(
                author,
                NewGrant {
                    id,
                    platform_admin: request.platform_admin,
                    tenant_id: request.tenant_id,
                    ticket_ref: bounded(&request.ticket_ref, "ticket_ref", 80)?,
                    reason: bounded(&request.reason, "reason", 500)?,
                    legal_order_ref,
                    scopes,
                    starts_at,
                    expires_at,
                },
            )
            .await?;
        if created {
            Ok(id)
        } else {
            Err(AppError::NotFound)
        }
    }

    pub async fn revoke(
        &self,
        author: GrantAuthor,
        grant: BreakGlassGrantId,
    ) -> Result<(), AppError> {
        if self.store.revoke_grant(author, grant).await? {
            Ok(())
        } else {
            Err(AppError::NotFound)
        }
    }
}
