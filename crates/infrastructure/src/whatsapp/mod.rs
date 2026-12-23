//! WhatsApp Cloud API: avisos entrantes, envío y sesiones.

pub mod dev;
pub mod meta;
pub mod store;

use std::sync::Arc;

use application::{
    notifications::MailError,
    whatsapp_bot_service::{Outbound, WhatsAppProvider},
};

use self::{dev::DevWhatsApp, meta::MetaWhatsApp};

/// El transporte activo en este despliegue (`WHATSAPP_PROVIDER`).
#[derive(Clone)]
pub enum Messenger {
    Dev(Arc<DevWhatsApp>),
    Meta(Arc<MetaWhatsApp>),
}

impl WhatsAppProvider for Messenger {
    async fn send(
        &self,
        phone_number_id: &str,
        to: &str,
        message: &Outbound,
    ) -> Result<(), MailError> {
        match self {
            Self::Dev(provider) => provider.send(phone_number_id, to, message).await,
            Self::Meta(provider) => provider.send(phone_number_id, to, message).await,
        }
    }
}
