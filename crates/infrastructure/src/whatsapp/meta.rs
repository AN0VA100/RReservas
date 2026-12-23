//! Meta WhatsApp Cloud API: firma `X-Hub-Signature-256`, lectura de avisos y envío.

use application::{
    notifications::MailError,
    whatsapp_bot_service::{Choice, Inbound, Input, Outbound, WhatsAppProvider},
};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{
    Method,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue},
};
use serde_json::{Value, json};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use url::Url;
use zeroize::Zeroizing;

use crate::http_client::{OutboundClient, OutboundError};

const HOST: &str = "graph.facebook.com";

/// Lo necesario para creer un aviso de Meta. Existe también sin envío real.
pub struct WebhookKeys {
    app_secret: Zeroizing<Vec<u8>>,
    verify_token: Zeroizing<String>,
}

impl WebhookKeys {
    pub fn new(app_secret: Zeroizing<Vec<u8>>, verify_token: Zeroizing<String>) -> Self {
        Self {
            app_secret,
            verify_token,
        }
    }

    /// `hub.verify_token` del alta del webhook, en tiempo constante.
    #[must_use]
    pub fn verifies_token(&self, token: &str) -> bool {
        token.as_bytes().ct_eq(self.verify_token.as_bytes()).into()
    }

    fn mac(&self, body: &[u8]) -> Option<Hmac<Sha256>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.app_secret).ok()?;
        mac.update(body);
        Some(mac)
    }

    /// Cabecera `X-Hub-Signature-256` de ese cuerpo.
    #[must_use]
    pub fn sign(&self, body: &[u8]) -> Option<String> {
        let digest = self.mac(body)?.finalize().into_bytes();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        Some(format!("sha256={hex}"))
    }

    /// Firma del cuerpo crudo, comparada en tiempo constante.
    #[must_use]
    pub fn verifies(&self, body: &[u8], header: Option<&str>) -> bool {
        let (Some(header), Some(expected)) = (header, self.sign(body)) else {
            return false;
        };
        header.as_bytes().ct_eq(expected.as_bytes()).into()
    }
}

/// Mensajes de un aviso ya autenticado. Estados de entrega y otros eventos se ignoran;
/// `None` si el cuerpo no es un aviso.
#[must_use]
pub fn parse(body: &[u8]) -> Option<Vec<Inbound>> {
    let payload: Value = serde_json::from_slice(body).ok()?;
    let mut found = Vec::new();
    for entry in payload.get("entry")?.as_array()? {
        for change in entry.get("changes").and_then(Value::as_array)? {
            let Some(value) = change.get("value") else {
                continue;
            };
            let Some(number) = value
                .pointer("/metadata/phone_number_id")
                .and_then(Value::as_str)
            else {
                continue;
            };
            let messages = value.get("messages").and_then(Value::as_array);
            for message in messages.into_iter().flatten() {
                let text_at = |pointer: &str| message.pointer(pointer).and_then(Value::as_str);
                let (Some(wamid), Some(from)) = (text_at("/id"), text_at("/from")) else {
                    continue;
                };
                let choice = text_at("/interactive/button_reply/id")
                    .or_else(|| text_at("/interactive/list_reply/id"))
                    .or_else(|| text_at("/button/payload"));
                let input = match (choice, text_at("/text/body")) {
                    (Some(id), _) => Input::Choice(id.to_owned()),
                    (None, Some(body)) => Input::Text(body.to_owned()),
                    (None, None) => Input::Other,
                };
                let profile_name = value
                    .get("contacts")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .find(|c| c.get("wa_id").and_then(Value::as_str) == Some(from))
                    .and_then(|c| c.pointer("/profile/name"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                found.push(Inbound {
                    wamid: wamid.to_owned(),
                    phone_number_id: number.to_owned(),
                    from: Zeroizing::new(from.to_owned()),
                    profile_name,
                    input,
                });
            }
        }
    }
    Some(found)
}

/// Meta rechaza el mensaje entero si un texto excede su máximo.
fn cut(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_owned();
    }
    let mut out: String = value.chars().take(max - 1).collect();
    out.push('…');
    out
}

fn row(choice: &Choice) -> Value {
    let mut row = json!({ "id": choice.id, "title": cut(&choice.title, 24) });
    if let Some(description) = &choice.description {
        row["description"] = json!(cut(description, 72));
    }
    row
}

/// Cuerpo de `POST /{phone_number_id}/messages`.
#[must_use]
pub fn payload(to: &str, message: &Outbound) -> Value {
    let mut body = json!({
        "messaging_product": "whatsapp",
        "recipient_type": "individual",
        "to": to,
    });
    let (kind, content) = match message {
        Outbound::Text(text) => ("text", json!({ "body": cut(text, 4096) })),
        Outbound::Buttons { body, buttons } => (
            "interactive",
            json!({
                "type": "button",
                "body": { "text": cut(body, 1024) },
                "action": { "buttons": buttons.iter().take(3).map(|b| json!({
                    "type": "reply",
                    "reply": { "id": b.id, "title": cut(&b.title, 20) },
                })).collect::<Vec<_>>() },
            }),
        ),
        Outbound::List { body, button, rows } => (
            "interactive",
            json!({
                "type": "list",
                "body": { "text": cut(body, 1024) },
                "action": {
                    "button": cut(button, 20),
                    "sections": [{ "rows": rows.iter().take(10).map(row).collect::<Vec<_>>() }],
                },
            }),
        ),
        Outbound::Template {
            name,
            language,
            params,
        } => (
            "template",
            json!({
                "name": name,
                "language": { "code": language },
                "components": [{
                    "type": "body",
                    "parameters": params
                        .iter()
                        .map(|p| json!({ "type": "text", "text": p }))
                        .collect::<Vec<_>>(),
                }],
            }),
        ),
    };
    body["type"] = json!(kind);
    body[kind] = content;
    body
}

/// [`WhatsAppProvider`] sobre la Cloud API.
pub struct MetaWhatsApp {
    client: OutboundClient,
    base: String,
    authorization: HeaderValue,
}

impl MetaWhatsApp {
    /// `version` es la de la Graph API, p. ej. `v23.0`.
    pub fn new(access_token: &str, version: &str) -> Result<Self, OutboundError> {
        let client = OutboundClient::new(&[HOST])?;
        Self::with_client(client, &format!("https://{HOST}"), access_token, version)
    }

    pub fn with_client(
        client: OutboundClient,
        base: &str,
        access_token: &str,
        version: &str,
    ) -> Result<Self, OutboundError> {
        let valid = version
            .strip_prefix('v')
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
        if !valid {
            return Err(OutboundError::Forbidden);
        }
        let bearer = Zeroizing::new(format!("Bearer {access_token}"));
        let mut authorization =
            HeaderValue::from_str(&bearer).map_err(|_| OutboundError::Forbidden)?;
        authorization.set_sensitive(true);
        Ok(Self {
            client,
            base: format!("{}/{version}", base.trim_end_matches('/')),
            authorization,
        })
    }
}

fn failure(code: &str, permanent: bool) -> MailError {
    MailError {
        code: code.to_owned(),
        permanent,
    }
}

impl WhatsAppProvider for MetaWhatsApp {
    async fn send(
        &self,
        phone_number_id: &str,
        to: &str,
        message: &Outbound,
    ) -> Result<(), MailError> {
        // Va en la ruta: solo dígitos.
        if phone_number_id.is_empty() || !phone_number_id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(failure("whatsapp_number_id", true));
        }
        let url = Url::parse(&format!("{}/{phone_number_id}/messages", self.base))
            .map_err(|_| failure("whatsapp_url", true))?;
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, self.authorization.clone());
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let body = payload(to, message).to_string().into_bytes();
        let response = self
            .client
            .send(Method::POST, url, headers, Some(body))
            .await
            .map_err(|_| failure("whatsapp_network", false))?;
        match response.status {
            200..=299 => Ok(()),
            429 => Err(failure("whatsapp_429", false)),
            // La respuesta puede repetir el número: solo se conserva el código.
            status @ 400..=499 => Err(failure(&format!("whatsapp_{status}"), true)),
            status => Err(failure(&format!("whatsapp_{status}"), false)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_covers_the_raw_body() {
        let keys = WebhookKeys::new(
            Zeroizing::new(b"secreto-de-la-app".to_vec()),
            Zeroizing::new("token".to_owned()),
        );
        let signed = keys.sign(b"{}").unwrap_or_default();
        assert!(keys.verifies(b"{}", Some(&signed)));
        assert!(!keys.verifies(b"{ }", Some(&signed)));
        assert!(!keys.verifies(b"{}", Some("sha256=00")));
        assert!(!keys.verifies(b"{}", None));
        assert!(keys.verifies_token("token"));
        assert!(!keys.verifies_token("toke"));
    }

    #[test]
    fn payload_respects_meta_limits() {
        let long = "x".repeat(2_000);
        let buttons = Outbound::Buttons {
            body: long.clone(),
            buttons: vec![Choice {
                id: "a".to_owned(),
                title: long,
                description: None,
            }],
        };
        let sent = payload("56912345678", &buttons);
        let chars = |p: &str| {
            sent.pointer(p)
                .and_then(Value::as_str)
                .map(|s| s.chars().count())
        };
        assert_eq!(chars("/interactive/body/text"), Some(1024));
        assert_eq!(chars("/interactive/action/buttons/0/reply/title"), Some(20));
    }
}
