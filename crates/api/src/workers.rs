//! Tareas en segundo plano del mismo binario.

pub mod outbox_dispatcher;

use crate::http::Limiters;
use std::time::Duration;

use application::{availability::AvailabilityProjector, expiry::HoldExpiry};

use crate::Privacy;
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

/// `availability`: proyector de `tenant_next_availability`, incluido el cambio de día local.
pub fn spawn_availability(
    projector: AvailabilityProjector<PgBookingStore>,
    every: Duration,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticks = tokio::time::interval(every);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            match projector.run_once().await {
                Ok(pass) if pass.failed > 0 => {
                    tracing::error!(failed = pass.failed, "availability: locales con error");
                }
                Ok(_) => {}
                Err(error) => tracing::error!(%error, "availability falló"),
            }
        }
    })
}

/// `privacy`: exportaciones y supresiones de cuenta encoladas en `outbox_jobs`.
pub fn spawn_privacy_jobs(privacy: Privacy, every: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticks = tokio::time::interval(every);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            match privacy.run_jobs().await {
                Ok(pass) if pass.failed > 0 => {
                    tracing::error!(failed = pass.failed, "privacy: trabajos con error");
                }
                Ok(_) => {}
                Err(error) => tracing::error!(%error, "privacy falló"),
            }
        }
    })
}

/// `retention_worker`: aplica `retention_policies` (diario; también al arrancar).
pub fn spawn_retention(privacy: Privacy, every: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticks = tokio::time::interval(every);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            match privacy.run_retention().await {
                Ok(pass) => tracing::info!(
                    attachments = pass.attachments,
                    notes = pass.notes,
                    drafts = pass.drafts,
                    sessions = pass.sessions,
                    exports = pass.exports,
                    failed = pass.failed,
                    "retención aplicada"
                ),
                Err(error) => tracing::error!(%error, "retention falló"),
            }
        }
    })
}

/// Libera la memoria de los límites de peticiones.
pub fn spawn_limiter_cleanup(limiters: Limiters) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(60));
        loop {
            ticker.tick().await;
            limiters.retain_recent();
        }
    })
}
