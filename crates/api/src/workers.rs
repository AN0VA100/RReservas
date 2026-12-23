//! Tareas en segundo plano del mismo binario.

use std::time::Duration;

use application::expiry::HoldExpiry;
use infrastructure::booking_store::PgBookingStore;
use tokio::task::JoinHandle;

/// `hold_expiry`: vence holds de pago y solicitudes de reagendamiento.
pub fn spawn_hold_expiry(expiry: HoldExpiry<PgBookingStore>, every: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticks = tokio::time::interval(every);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            match expiry.run_once().await {
                Ok(done) if done.holds + done.reschedules > 0 => tracing::info!(
                    holds = done.holds,
                    reschedules = done.reschedules,
                    "vencidos"
                ),
                Ok(_) => {}
                // El error solo lleva códigos técnicos, nunca datos.
                Err(error) => tracing::error!(%error, "hold_expiry falló"),
            }
        }
    })
}
