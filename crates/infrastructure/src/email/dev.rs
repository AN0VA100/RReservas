//! Bandeja de desarrollo: guarda en memoria y no envía nada fuera.

use std::sync::{Mutex, MutexGuard, PoisonError};

use application::notifications::MailError;

use super::{Email, EmailProvider};

const KEPT: usize = 200;

#[derive(Default)]
struct State {
    sent: Vec<(String, Email)>,
    failures: Vec<MailError>,
}

#[derive(Default)]
pub struct DevMailbox {
    state: Mutex<State>,
}

impl DevMailbox {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lo enviado, con su `idempotency_key`.
    pub fn sent(&self) -> Vec<(String, Email)> {
        self.state().sent.clone()
    }

    /// El próximo envío falla con este error.
    pub fn fail_next(&self, error: MailError) {
        self.state().failures.push(error);
    }
}

impl EmailProvider for DevMailbox {
    async fn send(&self, email: &Email, idempotency_key: &str) -> Result<(), MailError> {
        let mut state = self.state();
        if let Some(error) = state.failures.pop() {
            return Err(error);
        }
        if state.sent.len() >= KEPT {
            state.sent.remove(0);
        }
        state.sent.push((idempotency_key.to_owned(), email.clone()));
        tracing::info!("correo guardado en la bandeja de desarrollo");
        Ok(())
    }
}
