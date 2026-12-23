//! Transbank Webpay Plus REST 1.2. El retorno del navegador no prueba nada: el estado sale de
//! `commit` (o `status`) pedido por el servidor con las credenciales del local.
//!
//! `buy_order` admite 26 caracteres: lleva el identificador de la reserva en base64url (22)
//! más 4 aleatorios, porque cada intento de cobro debe usar uno distinto.

use std::net::SocketAddr;

use application::{
    InfraError,
    ports::{
        Checkout, CheckoutOrder, GatewayAccount, PaymentProvider, ProviderOutcome, RefundReceipt,
        VerifiedPayment, WebhookNotification, WebhookRequest,
    },
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use domain::{BookingId, Clp};
use reqwest::{
    Method,
    header::{CONTENT_TYPE, HeaderMap, HeaderValue},
};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use crate::http_client::{OutboundClient, OutboundError, OutboundResponse};

const PRODUCTION_HOST: &str = "webpay3g.transbank.cl";
const INTEGRATION_HOST: &str = "webpay3gint.transbank.cl";
const BASE_PATH: &str = "/rswebpaytransaction/api/webpay/v1.2/transactions";
const COMMERCE_CODE: &str = "commerce_code";
const API_KEY: &str = "api_key";
const ENCODED_UUID: usize = 22;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebpayEnvironment {
    Integration,
    Production,
}

pub struct TransbankWebpayPlus {
    http: OutboundClient,
    base: Url,
    /// Base pública de esta API, para `return_url`.
    api_base: String,
}

#[derive(Deserialize)]
struct Created {
    token: String,
    url: String,
}

#[derive(Deserialize)]
struct Transaction {
    status: String,
    amount: Option<serde_json::Number>,
    buy_order: Option<String>,
    response_code: Option<i64>,
}

#[derive(Deserialize)]
struct Refunded {
    #[serde(rename = "type")]
    kind: String,
    authorization_code: Option<String>,
    response_code: Option<i64>,
}

fn fail(code: &str) -> InfraError {
    InfraError(format!("webpay_{code}"))
}

fn outbound(error: OutboundError) -> InfraError {
    fail(match error {
        OutboundError::Forbidden => "destination",
        OutboundError::Transport => "transport",
        OutboundError::TooLarge => "too_large",
    })
}

fn status(response: &OutboundResponse) -> InfraError {
    fail(&format!("status_{}", response.status))
}

fn parsed<T: serde::de::DeserializeOwned>(response: &OutboundResponse) -> Result<T, InfraError> {
    if !(200..300).contains(&response.status) {
        return Err(status(response));
    }
    serde_json::from_slice(&response.body).map_err(|_| fail("response"))
}

/// El token termina dentro de una ruta: solo letras y dígitos.
pub fn valid_token(value: &str) -> bool {
    (1..=64).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn buy_order(booking: BookingId) -> String {
    let random = Uuid::new_v4().simple().to_string();
    format!(
        "{}{}",
        URL_SAFE_NO_PAD.encode(booking.as_uuid().as_bytes()),
        &random[..4]
    )
}

fn booking_of(buy_order: &str) -> Option<BookingId> {
    let bytes = URL_SAFE_NO_PAD
        .decode(buy_order.get(..ENCODED_UUID)?)
        .ok()?;
    Uuid::from_slice(&bytes).ok().map(BookingId::from_uuid)
}

/// Pesos enteros sin pasar por punto flotante; admite `6000.0`.
fn pesos(number: &serde_json::Number) -> Option<Clp> {
    let text = number.to_string();
    let (whole, fraction) = text.split_once('.').unwrap_or((&text, ""));
    if !fraction.bytes().all(|b| b == b'0') {
        return None;
    }
    Clp::new(whole.parse().ok()?).ok()
}

fn headers(account: &GatewayAccount) -> Result<HeaderMap, InfraError> {
    let value = |name: &str| {
        let text = account
            .credentials
            .get(name)
            .ok_or_else(|| fail("credentials"))?;
        let mut value = HeaderValue::from_str(text).map_err(|_| fail("credentials"))?;
        value.set_sensitive(true);
        Ok::<_, InfraError>(value)
    };
    let mut headers = HeaderMap::new();
    headers.insert("tbk-api-key-id", value(COMMERCE_CODE)?);
    headers.insert("tbk-api-key-secret", value(API_KEY)?);
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Ok(headers)
}

impl TransbankWebpayPlus {
    pub fn new(environment: WebpayEnvironment, api_base: String) -> Result<Self, InfraError> {
        let host = match environment {
            WebpayEnvironment::Integration => INTEGRATION_HOST,
            WebpayEnvironment::Production => PRODUCTION_HOST,
        };
        Ok(Self {
            http: OutboundClient::new(&[host]).map_err(outbound)?,
            base: Url::parse(&format!("https://{host}")).map_err(|_| fail("base"))?,
            api_base,
        })
    }

    /// Contra un servidor simulado en *loopback*. Solo para pruebas.
    pub fn local_mock(address: SocketAddr, api_base: String) -> Result<Self, InfraError> {
        Ok(Self {
            http: OutboundClient::local_mock(address).map_err(outbound)?,
            base: Url::parse(&format!("http://{address}")).map_err(|_| fail("base"))?,
            api_base,
        })
    }

    async fn call(
        &self,
        account: &GatewayAccount,
        method: Method,
        suffix: &str,
        body: Option<Value>,
    ) -> Result<OutboundResponse, InfraError> {
        let url = self
            .base
            .join(&format!("{BASE_PATH}{suffix}"))
            .map_err(|_| fail("url"))?;
        let body = body
            .map(|b| serde_json::to_vec(&b).map_err(|_| fail("request")))
            .transpose()?;
        self.http
            .send(method, url, headers(account)?, body)
            .await
            .map_err(outbound)
    }

    async fn create(
        &self,
        account: &GatewayAccount,
        buy_order: &str,
        session_id: &str,
        amount: i64,
        return_url: &str,
    ) -> Result<OutboundResponse, InfraError> {
        let body = json!({
            "buy_order": buy_order,
            "session_id": session_id,
            "amount": amount,
            "return_url": return_url,
        });
        self.call(account, Method::POST, "", Some(body)).await
    }

    fn return_url(&self, tenant: Uuid) -> String {
        format!(
            "{}/api/v1/webhooks/webpay/{tenant}/return",
            self.api_base.trim_end_matches('/')
        )
    }

    async fn transaction(
        &self,
        account: &GatewayAccount,
        token: &str,
    ) -> Result<Option<Transaction>, InfraError> {
        let response = self
            .call(account, Method::GET, &format!("/{token}"), None)
            .await?;
        if matches!(response.status, 404 | 422) {
            return Ok(None);
        }
        parsed(&response).map(Some)
    }
}

fn verified(token: &str, found: &Transaction) -> Result<Option<VerifiedPayment>, InfraError> {
    // Una transacción que no nació aquí no es nuestra.
    let Some(booking_id) = found.buy_order.as_deref().and_then(booking_of) else {
        return Ok(None);
    };
    let outcome = match found.status.as_str() {
        "AUTHORIZED" if found.response_code == Some(0) => ProviderOutcome::Approved,
        "AUTHORIZED" | "FAILED" => ProviderOutcome::Rejected,
        "REVERSED" | "NULLIFIED" | "PARTIALLY_NULLIFIED" => ProviderOutcome::Reversed,
        _ => ProviderOutcome::Pending,
    };
    Ok(Some(VerifiedPayment {
        booking_id,
        external_payment_id: token.to_owned(),
        amount: found
            .amount
            .as_ref()
            .and_then(pesos)
            .ok_or_else(|| fail("amount"))?,
        outcome,
    }))
}

impl PaymentProvider for TransbankWebpayPlus {
    fn name(&self) -> &'static str {
        "webpay"
    }

    async fn create_checkout(
        &self,
        account: &GatewayAccount,
        order: CheckoutOrder,
    ) -> Result<Checkout, InfraError> {
        let response = self
            .create(
                account,
                &buy_order(order.booking_id),
                &order.reference.as_uuid().to_string(),
                order.amount.amount(),
                &self.return_url(order.tenant_id.as_uuid()),
            )
            .await?;
        let created: Created = parsed(&response)?;
        if !valid_token(&created.token) {
            return Err(fail("response"));
        }
        Ok(Checkout {
            redirect_url: created.url,
            token_ws: Some(created.token),
        })
    }

    /// No hay una consulta de comercio: se abre una transacción mínima, que nadie paga.
    async fn verify_credentials(&self, account: &GatewayAccount) -> Result<bool, InfraError> {
        if headers(account).is_err() {
            return Ok(false);
        }
        let probe = Uuid::new_v4().simple().to_string();
        let response = self
            .create(
                account,
                &probe[..26],
                &probe,
                50,
                &self.return_url(Uuid::nil()),
            )
            .await?;
        match response.status {
            200..=299 => Ok(true),
            401 | 403 => Ok(false),
            _ => Err(status(&response)),
        }
    }

    /// Webpay no firma el retorno: solo se toma el token, y vale lo que diga `commit`.
    fn authenticate_webhook(
        &self,
        _account: &GatewayAccount,
        request: WebhookRequest<'_>,
    ) -> Option<WebhookNotification> {
        let token = request.data_id.filter(|t| valid_token(t))?;
        Some(WebhookNotification {
            event_id: token.to_owned(),
            external_payment_id: Some(token.to_owned()),
        })
    }

    fn commit_captures(&self) -> bool {
        true
    }

    async fn status(
        &self,
        account: &GatewayAccount,
        external_payment_id: &str,
    ) -> Result<Option<VerifiedPayment>, InfraError> {
        if !valid_token(external_payment_id) {
            return Ok(None);
        }
        match self.transaction(account, external_payment_id).await? {
            Some(found) => verified(external_payment_id, &found),
            None => Ok(None),
        }
    }

    async fn commit_or_verify(
        &self,
        account: &GatewayAccount,
        external_payment_id: &str,
    ) -> Result<Option<VerifiedPayment>, InfraError> {
        if !valid_token(external_payment_id) {
            return Ok(None);
        }
        let suffix = format!("/{external_payment_id}");
        let response = self.call(account, Method::PUT, &suffix, None).await?;
        let found = match response.status {
            // Ya confirmada (o no confirmable): se consulta.
            422 => self.transaction(account, external_payment_id).await?,
            404 => None,
            _ => Some(parsed(&response)?),
        };
        match found {
            Some(found) => verified(external_payment_id, &found),
            None => Ok(None),
        }
    }

    /// Webpay no admite clave de idempotencia: si ya figura devuelta, no se repite.
    async fn refund(
        &self,
        account: &GatewayAccount,
        external_payment_id: &str,
        amount: Clp,
        _idempotency_key: &str,
    ) -> Result<RefundReceipt, InfraError> {
        if !valid_token(external_payment_id) {
            return Err(fail("token"));
        }
        let found = self.transaction(account, external_payment_id).await?;
        if found.is_some_and(|t| matches!(t.status.as_str(), "REVERSED" | "NULLIFIED")) {
            return Ok(RefundReceipt {
                provider_refund_id: "already_refunded".to_owned(),
            });
        }
        let response = self
            .call(
                account,
                Method::POST,
                &format!("/{external_payment_id}/refunds"),
                Some(json!({ "amount": amount.amount() })),
            )
            .await?;
        let done: Refunded = parsed(&response)?;
        let ok = match done.kind.as_str() {
            "REVERSED" => true,
            "NULLIFIED" => done.response_code == Some(0),
            _ => false,
        };
        if !ok {
            return Err(fail("refund_rejected"));
        }
        Ok(RefundReceipt {
            provider_refund_id: done
                .authorization_code
                .unwrap_or_else(|| "reversed".to_owned()),
        })
    }
}
