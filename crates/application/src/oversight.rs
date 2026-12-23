//! Supervisión: lectura de la auditoría de un local y suspensión por parte de la plataforma
//! (SPEC §3.3 y §9).

use std::{future::Future, sync::Arc};

use domain::{AccountId, TenantId, rbac::AccessError};
use jiff::Timestamp;
use serde_json::Value;
use uuid::Uuid;

use crate::{
    AppError,
    auth::{Authorized, require_step_up},
    booking_ports::StoreResult,
    ports::{LiveGrant, Principal, StaffContext},
};

/// Eventos por página.
pub const AUDIT_PAGE: u32 = 100;

/// Quién lee, ya autorizado para `audit:read`.
#[derive(Debug, Clone, Copy)]
pub enum AuditReader {
    Member {
        account_id: AccountId,
        staff: StaffContext,
    },
    Grant {
        account_id: AccountId,
        grant: LiveGrant,
    },
}

#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub seq: i64,
    pub actor_type: String,
    pub actor_id: Option<Uuid>,
    pub break_glass_grant_id: Option<Uuid>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<Uuid>,
    pub metadata: Value,
    pub created_at: Timestamp,
}

pub trait OversightStore: Send + Sync + 'static {
    /// Del más reciente al más antiguo, anteriores a `before`.
    fn audit_events(
        &self,
        reader: AuditReader,
        before: Option<i64>,
        limit: u32,
    ) -> impl Future<Output = StoreResult<Vec<AuditEvent>>> + Send;
    /// Suspende y audita en la misma transacción. `false` si el local no existe o está cerrado;
    /// repetirlo no cambia nada.
    fn suspend_tenant(
        &self,
        admin: AccountId,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
}

pub struct OversightService<O> {
    store: Arc<O>,
}

impl<O: OversightStore> OversightService<O> {
    pub fn new(store: Arc<O>) -> Self {
        Self { store }
    }

    pub async fn audit_events(
        &self,
        principal: &Principal,
        authorized: Authorized,
        before: Option<i64>,
    ) -> Result<Vec<AuditEvent>, AppError> {
        let account_id = principal.account_id;
        let reader = match authorized {
            Authorized::Member(staff) => AuditReader::Member { account_id, staff },
            Authorized::BreakGlass(grant) => AuditReader::Grant { account_id, grant },
            Authorized::Customer | Authorized::Platform => {
                return Err(AccessError::Forbidden.into());
            }
        };
        self.store.audit_events(reader, before, AUDIT_PAGE).await
    }

    /// Un local suspendido sale del directorio y no recibe reservas; sus citas siguen vigentes.
    pub async fn suspend(&self, principal: &Principal, tenant: TenantId) -> Result<(), AppError> {
        require_step_up(principal)?;
        if self
            .store
            .suspend_tenant(principal.account_id, tenant)
            .await?
        {
            Ok(())
        } else {
            Err(AppError::NotFound)
        }
    }
}
