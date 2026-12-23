//! Vencimiento de holds de pago y de solicitudes de reagendamiento (worker `hold_expiry`).

use std::sync::Arc;

use domain::TenantId;

use crate::{
    AppError,
    booking_ports::{BookingStore, BookingTx, TxContext},
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Expired {
    pub holds: u64,
    pub reschedules: u64,
    /// Locales que fallaron; se reintentan en la pasada siguiente.
    pub failed: u64,
}

pub struct HoldExpiry<S> {
    store: Arc<S>,
}

impl<S> Clone for HoldExpiry<S> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
        }
    }
}

impl<S: BookingStore> HoldExpiry<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }

    /// Una transacción por local.
    pub async fn run_once(&self) -> Result<Expired, AppError> {
        let mut total = Expired::default();
        for tenant in self.store.tenants_with_expirable_items().await? {
            match self.run_tenant(tenant).await {
                Ok((holds, reschedules)) => {
                    total.holds += holds;
                    total.reschedules += reschedules;
                }
                // El fallo de un local no deja sin vencer a los demás.
                Err(error) => {
                    total.failed += 1;
                    tracing::error!(%tenant, %error, "vencimiento de un local falló");
                }
            }
        }
        Ok(total)
    }

    async fn run_tenant(&self, tenant: TenantId) -> Result<(u64, u64), AppError> {
        let mut tx = self
            .store
            .begin(TxContext::Worker { tenant_id: tenant })
            .await?;
        let holds = u64::from(tx.expire_stale_holds().await?);
        let reschedules = tx.expire_reschedules().await?;
        tx.commit().await?;
        Ok((holds, reschedules))
    }
}
