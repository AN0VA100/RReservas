//! Vencimiento de holds de pago y de solicitudes de reagendamiento (worker `hold_expiry`).

use std::sync::Arc;

use crate::{
    AppError,
    booking_ports::{BookingStore, BookingTx, TxContext},
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Expired {
    pub holds: u64,
    pub reschedules: u64,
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
            let mut tx = self
                .store
                .begin(TxContext::Worker { tenant_id: tenant })
                .await?;
            let holds = u64::from(tx.expire_stale_holds().await?);
            let reschedules = tx.expire_reschedules().await?;
            tx.commit().await?;
            total.holds += holds;
            total.reschedules += reschedules;
        }
        Ok(total)
    }
}
