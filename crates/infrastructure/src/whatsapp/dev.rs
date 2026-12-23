//! Bandeja de desarrollo: guarda en memoria y no envía nada fuera.

use std::sync::{Mutex, MutexGuard, PoisonError};

use application::{
    notifications::MailError,
    whatsapp_bot_service::{Outbound, WhatsAppProvider},
};

const KEPT: usize = 200;

#[derive(Default)]
pub struct DevWhatsApp {
    sent: Mutex<Vec<(String, Outbound)>>,
}

impl DevWhatsApp {
    fn state(&self) -> MutexGuard<'_, Vec<(String, Outbound)>> {
        self.sent.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Entrega y vacía lo enviado, con su destinatario.
    pub fn take(&self) -> Vec<(String, Outbound)> {
        std::mem::take(&mut *self.state())
    }
}

impl WhatsAppProvider for DevWhatsApp {
    async fn send(
        &self,
        _phone_number_id: &str,
        to: &str,
        message: &Outbound,
    ) -> Result<(), MailError> {
        let mut sent = self.state();
        if sent.len() >= KEPT {
            sent.remove(0);
        }
        sent.push((to.to_owned(), message.clone()));
        Ok(())
    }
}
