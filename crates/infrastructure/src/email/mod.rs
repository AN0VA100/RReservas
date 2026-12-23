//! Correo saliente. [`EmailProvider`] transporta; [`templates`] decide qué dice. Solo existe lo
//! que cabe en [`Notice`], así que notas sensibles y fotos no tienen por dónde entrar.

pub mod dev;
pub mod ics;
pub mod resend;
pub mod templates;

use std::{future::Future, sync::Arc};

use application::{
    notifications::{MailError, Mailer, Notice},
    ports::{AccountMail, AccountMailer},
};
use zeroize::Zeroizing;

use self::{dev::DevMailbox, resend::ResendEmail};

#[derive(Debug, Clone)]
pub struct Attachment {
    pub filename: &'static str,
    pub content_type: &'static str,
    pub content: Vec<u8>,
}

/// Correo ya redactado. Solo texto plano: nada que interpretar como HTML.
#[derive(Debug, Clone)]
pub struct Email {
    pub to: Zeroizing<String>,
    pub subject: String,
    pub text: Zeroizing<String>,
    pub attachments: Vec<Attachment>,
}

pub trait EmailProvider: Send + Sync + 'static {
    fn send(
        &self,
        email: &Email,
        idempotency_key: &str,
    ) -> impl Future<Output = Result<(), MailError>> + Send;
}

/// El transporte activo en este despliegue (`EMAIL_PROVIDER`).
#[derive(Clone)]
pub enum Transport {
    Dev(Arc<DevMailbox>),
    Resend(Arc<ResendEmail>),
}

impl EmailProvider for Transport {
    async fn send(&self, email: &Email, idempotency_key: &str) -> Result<(), MailError> {
        match self {
            Self::Dev(provider) => provider.send(email, idempotency_key).await,
            Self::Resend(provider) => provider.send(email, idempotency_key).await,
        }
    }
}

/// [`Mailer`] que redacta con las plantillas y entrega por un [`EmailProvider`].
pub struct TemplatedMailer<P> {
    provider: P,
    /// Base pública del frontend, para los enlaces de gestión.
    app_url: String,
}

impl<P: EmailProvider> TemplatedMailer<P> {
    pub fn new(provider: P, app_url: impl Into<String>) -> Self {
        Self {
            provider,
            app_url: app_url.into(),
        }
    }
}

impl<P: EmailProvider> AccountMailer for TemplatedMailer<P> {
    async fn deliver_account(
        &self,
        to: &str,
        kind: AccountMail,
        token: Option<&str>,
        idempotency_key: &str,
    ) -> Result<(), MailError> {
        let email = templates::account(to, kind, token, &self.app_url);
        self.provider.send(&email, idempotency_key).await
    }
}

impl<P: EmailProvider> Mailer for TemplatedMailer<P> {
    async fn deliver(
        &self,
        to: &str,
        notice: &Notice,
        idempotency_key: &str,
    ) -> Result<(), MailError> {
        let email = templates::render(to, notice, &self.app_url).ok_or_else(|| MailError {
            code: "email_render".to_owned(),
            permanent: true,
        })?;
        self.provider.send(&email, idempotency_key).await
    }
}
