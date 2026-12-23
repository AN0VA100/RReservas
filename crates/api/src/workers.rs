//! Tareas en segundo plano del mismo binario. Cada pasada corre aislada: un `panic` o un error
//! se registra y la siguiente se intenta igual. Al cerrar, la pasada en curso termina.

pub mod outbox_dispatcher;

use std::{
    collections::BTreeMap,
    future::Future,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use infrastructure::audit;
use tokio::{sync::watch, task::JoinHandle};

use crate::SharedState;

/// Cada cuánto corre cada tarea.
#[derive(Debug, Clone, Copy)]
pub struct Intervals {
    pub hold_expiry: Duration,
    pub availability: Duration,
    pub privacy: Duration,
    pub retention: Duration,
    pub outbox: Duration,
    pub audit: Duration,
}

/// Última pasada correcta de cada tarea.
#[derive(Clone, Default)]
pub struct Heartbeats(Arc<Mutex<BTreeMap<&'static str, (Instant, Duration)>>>);

impl Heartbeats {
    fn beat(&self, name: &'static str, every: Duration) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name, (Instant::now(), every));
    }

    /// Tareas sin una pasada correcta en tres intervalos más cinco minutos.
    #[must_use]
    pub fn stalled(&self) -> Vec<&'static str> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, (last, every))| last.elapsed() > *every * 3 + Duration::from_secs(300))
            .map(|(name, _)| *name)
            .collect()
    }
}

/// Repite `pass` cada `every` hasta que `stop` cambie. `pass` devuelve si salió bien.
fn supervise<F, Fut>(
    name: &'static str,
    every: Duration,
    beats: Heartbeats,
    mut stop: watch::Receiver<bool>,
    pass: F,
) -> JoinHandle<()>
where
    F: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = bool> + Send + 'static,
{
    beats.beat(name, every);
    tokio::spawn(async move {
        let mut ticks = tokio::time::interval(every);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = stop.changed() => return,
                _ = ticks.tick() => {}
            }
            match tokio::spawn(pass()).await {
                Ok(true) => beats.beat(name, every),
                Ok(false) => {}
                Err(error) => {
                    tracing::error!(worker = name, panicked = error.is_panic(), "pasada caída");
                }
            }
        }
    })
}

/// Todas las tareas en marcha.
pub struct Workers {
    stop: watch::Sender<bool>,
    handles: Vec<JoinHandle<()>>,
}

impl Workers {
    #[must_use]
    pub fn start(state: &SharedState, every: Intervals) -> Self {
        let (stop, stopped) = watch::channel(false);
        let beats = &state.heartbeats;
        let run = |name, interval| (name, interval, beats.clone(), stopped.clone());
        macro_rules! worker {
            ($name:literal, $every:expr, $pass:ident) => {{
                let (name, interval, beats, stopped) = run($name, $every);
                let state = Arc::clone(state);
                supervise(name, interval, beats, stopped, move || {
                    $pass(Arc::clone(&state))
                })
            }};
        }
        let handles = vec![
            worker!("hold_expiry", every.hold_expiry, hold_expiry),
            worker!("availability", every.availability, availability),
            worker!("privacy", every.privacy, privacy),
            worker!("retention", every.retention, retention),
            worker!("outbox", every.outbox, outbox),
            worker!("account_mail", every.outbox, account_mail),
            worker!("audit", every.audit, verify_audit),
            worker!("limiters", Duration::from_secs(60), limiters),
        ];
        Self { stop, handles }
    }

    /// Deja terminar la pasada en curso de cada tarea, hasta `grace` en total.
    pub async fn shutdown(self, grace: Duration) {
        let _ = self.stop.send(true);
        let deadline = tokio::time::Instant::now() + grace;
        for mut handle in self.handles {
            if tokio::time::timeout_at(deadline, &mut handle)
                .await
                .is_err()
            {
                tracing::warn!("una tarea no terminó a tiempo");
                handle.abort();
            }
        }
    }
}

/// `hold_expiry`: vence holds de pago, solicitudes sin aprobar y de reagendamiento.
async fn hold_expiry(state: SharedState) -> bool {
    match state.hold_expiry.run_once().await {
        Ok(done) => {
            if done.holds + done.reschedules > 0 {
                tracing::info!(
                    holds = done.holds,
                    reschedules = done.reschedules,
                    "vencidos"
                );
            }
            done.failed == 0
        }
        // El error solo lleva códigos técnicos, nunca datos.
        Err(error) => {
            tracing::error!(%error, "hold_expiry falló");
            false
        }
    }
}

/// `availability`: proyector de `tenant_next_availability`, incluido el cambio de día local.
async fn availability(state: SharedState) -> bool {
    match state.availability.run_once().await {
        Ok(pass) => {
            if pass.failed > 0 {
                tracing::error!(failed = pass.failed, "availability: locales con error");
            }
            pass.failed == 0
        }
        Err(error) => {
            tracing::error!(%error, "availability falló");
            false
        }
    }
}

/// `privacy`: exportaciones y supresiones de cuenta encoladas en `outbox_jobs`.
async fn privacy(state: SharedState) -> bool {
    match state.privacy.run_jobs().await {
        Ok(pass) => {
            if pass.failed > 0 {
                tracing::error!(failed = pass.failed, "privacy: trabajos con error");
            }
            pass.failed == 0
        }
        Err(error) => {
            tracing::error!(%error, "privacy falló");
            false
        }
    }
}

/// `retention_worker`: aplica `retention_policies` (diario; también al arrancar).
async fn retention(state: SharedState) -> bool {
    match state.privacy.run_retention().await {
        Ok(pass) => {
            tracing::info!(
                attachments = pass.attachments,
                notes = pass.notes,
                drafts = pass.drafts,
                sessions = pass.sessions,
                exports = pass.exports,
                contacts = pass.contacts,
                technical = pass.technical,
                failed = pass.failed,
                "retención aplicada"
            );
            pass.failed == 0
        }
        Err(error) => {
            tracing::error!(%error, "retention falló");
            false
        }
    }
}

/// Reparte y entrega `outbox_jobs`. Un trabajo fallido se reintenta: no cuenta como caída.
async fn outbox(state: SharedState) -> bool {
    match state.dispatcher().pass().await {
        Ok(()) => true,
        Err(error) => {
            tracing::error!(%error, "outbox falló");
            false
        }
    }
}

/// Correos de cuentas globales, sin local.
async fn account_mail(state: SharedState) -> bool {
    match state.deliver_account_mail().await {
        Ok(_) => true,
        Err(error) => {
            tracing::error!(%error, "account_mail falló");
            false
        }
    }
}

/// `audit`: recorre todas las cadenas y las compara con el ancla externa de la vez anterior.
async fn verify_audit(state: SharedState) -> bool {
    match audit::verify_all(&state.pool, state.storage.as_ref()).await {
        Ok(pass) => {
            for (scope, defect) in &pass.broken {
                tracing::error!(%scope, ?defect, "CADENA DE AUDITORÍA ALTERADA");
            }
            tracing::info!(
                chains = pass.intact,
                broken = pass.broken.len(),
                "auditoría verificada"
            );
            pass.broken.is_empty()
        }
        Err(error) => {
            tracing::error!(%error, "verificación de auditoría falló");
            false
        }
    }
}

/// Libera la memoria de los límites de peticiones.
async fn limiters(state: SharedState) -> bool {
    state.limiters.retain_recent();
    true
}
