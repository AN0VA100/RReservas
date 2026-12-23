//! API de Resend (`POST /emails`).

use application::{InfraError, notifications::MailError};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{
    Method,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue},
};
use serde::Serialize;
use url::Url;
use zeroize::Zeroizing;

use super::{Email, EmailProvider};
use crate::http_client::OutboundClient;

const API_HOST: &str = "api.resend.com";

#[derive(Serialize)]
struct File<'a> {
    filename: &'a str,
    content_type: &'a str,
    content: String,
}

#[derive(Serialize)]
struct Body<'a> {
    from: &'a str,
    to: [&'a str; 1],
    subject: &'a str,
    text: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    attachments: Vec<File<'a>>,
}

pub struct ResendEmail {
    http: OutboundClient,
    url: Url,
    authorization: Zeroizing<String>,
    from: String,
}

fn fail(code: &str, permanent: bool) -> MailError {
    MailError {
        code: format!("resend_{code}"),
        permanent,
    }
}

impl ResendEmail {
    pub fn new(api_key: &str, from: String) -> Result<Self, InfraError> {
        let invalid = || InfraError("resend_config".to_owned());
        Ok(Self {
            http: OutboundClient::new(&[API_HOST]).map_err(|_| invalid())?,
            url: Url::parse(&format!("https://{API_HOST}/emails")).map_err(|_| invalid())?,
            authorization: Zeroizing::new(format!("Bearer {api_key}")),
            from,
        })
    }

    /// Contra un servidor simulado en *loopback*. Solo para pruebas.
    pub fn local_mock(
        address: std::net::SocketAddr,
        api_key: &str,
        from: String,
    ) -> Result<Self, InfraError> {
        let invalid = || InfraError("resend_config".to_owned());
        Ok(Self {
            http: OutboundClient::local_mock(address).map_err(|_| invalid())?,
            url: Url::parse(&format!("http://{address}/emails")).map_err(|_| invalid())?,
            authorization: Zeroizing::new(format!("Bearer {api_key}")),
            from,
        })
    }
}

impl EmailProvider for ResendEmail {
    async fn send(&self, email: &Email, idempotency_key: &str) -> Result<(), MailError> {
        let body = Body {
            from: &self.from,
            to: [email.to.as_str()],
            subject: &email.subject,
            text: email.text.as_str(),
            attachments: email
                .attachments
                .iter()
                .map(|a| File {
                    filename: a.filename,
                    content_type: a.content_type,
                    content: STANDARD.encode(&a.content),
                })
                .collect(),
        };
        let body = serde_json::to_vec(&body).map_err(|_| fail("request", true))?;
        let mut authorization =
            HeaderValue::from_str(&self.authorization).map_err(|_| fail("key", false))?;
        authorization.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, authorization);
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            "idempotency-key",
            HeaderValue::from_str(idempotency_key).map_err(|_| fail("idempotency_key", true))?,
        );
        let response = self
            .http
            .send(Method::POST, self.url.clone(), headers, Some(body))
            .await
            .map_err(|_| fail("transport", false))?;
        match response.status {
            200..=299 => Ok(()),
            // El mensaje está mal: repetirlo no lo arregla. Una clave o un dominio mal
            // configurados sí se corrigen, así que esos se reintentan.
            status @ (400 | 422) => Err(fail(&format!("status_{status}"), true)),
            status => Err(fail(&format!("status_{status}"), false)),
        }
    }
}
