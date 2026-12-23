//! MercadoPago Checkout Pro. Cada local cobra en su propia cuenta: las credenciales llegan
//! descifradas en cada llamada y no se guardan aquí.
//!
//! Formato de firma y endpoints según los SDK oficiales `mercadopago/sdk-nodejs` y
//! `sdk-python`.

use application::{
    InfraError,
    ports::{
        Checkout, CheckoutOrder, GatewayAccount, PaymentProvider, ProviderOutcome, RefundReceipt,
        VerifiedPayment, WebhookNotification, WebhookRequest,
    },
};
use domain::{BookingId, Clp};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{
    Method,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue},
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

use crate::http_client::{OutboundClient, OutboundError, OutboundResponse};

const API_HOST: &str = "api.mercadopago.com";
const ACCESS_TOKEN: &str = "access_token";

/// Direcciones propias que MercadoPago necesita conocer.
#[derive(Debug, Clone, Default)]
pub struct MercadoPagoUrls {
    /// Base pública de esta API, para `notification_url`.
    pub api_base: String,
    /// A dónde vuelve el cliente tras pagar. Sus parámetros no se usan para nada.
    pub return_url: Option<String>,
}

pub struct MercadoPagoCheckoutPro {
    http: OutboundClient,
    base: Url,
    urls: MercadoPagoUrls,
}

#[derive(Serialize)]
struct Item<'a> {
    title: &'a str,
    quantity: u8,
    currency_id: &'a str,
    unit_price: i64,
}

#[derive(Serialize)]
struct BackUrls<'a> {
    success: &'a str,
    pending: &'a str,
    failure: &'a str,
}

#[derive(Serialize)]
struct Preference<'a> {
    items: [Item<'a>; 1],
    external_reference: String,
    notification_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    back_urls: Option<BackUrls<'a>>,
    expires: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    expiration_date_to: Option<String>,
}

#[derive(Deserialize)]
struct PreferenceCreated {
    init_point: String,
}

#[derive(Deserialize)]
struct Payment {
    id: u64,
    status: String,
    transaction_amount: serde_json::Number,
    currency_id: String,
    external_reference: Option<String>,
}

#[derive(Deserialize)]
struct RefundCreated {
    id: u64,
}

fn fail(code: &str) -> InfraError {
    InfraError(format!("mercadopago_{code}"))
}

fn outbound(error: OutboundError) -> InfraError {
    fail(match error {
        OutboundError::Forbidden => "destination",
        OutboundError::Transport => "transport",
        OutboundError::TooLarge => "too_large",
    })
}

fn headers(account: &GatewayAccount) -> Result<HeaderMap, InfraError> {
    let token = account
        .credentials
        .get(ACCESS_TOKEN)
        .ok_or_else(|| fail("no_token"))?;
    let mut value =
        HeaderValue::from_str(&format!("Bearer {}", token.as_str())).map_err(|_| fail("token"))?;
    value.set_sensitive(true);
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, value);
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Ok(headers)
}

fn parsed<T: serde::de::DeserializeOwned>(response: &OutboundResponse) -> Result<T, InfraError> {
    if !(200..300).contains(&response.status) {
        return Err(fail(&format!("status_{}", response.status)));
    }
    serde_json::from_slice(&response.body).map_err(|_| fail("response"))
}

/// Identificador de pago: solo dígitos, porque termina dentro de una ruta.
fn payment_id(value: &str) -> bool {
    (1..=32).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
}

/// Pesos enteros sin pasar por aritmética de punto flotante; admite `6000.0`.
fn pesos(number: &serde_json::Number) -> Option<Clp> {
    let text = number.to_string();
    let (whole, fraction) = text.split_once('.').unwrap_or((&text, ""));
    if !fraction.bytes().all(|b| b == b'0') {
        return None;
    }
    Clp::new(whole.parse().ok()?).ok()
}

fn hex_bytes(text: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

impl MercadoPagoCheckoutPro {
    pub fn new(urls: MercadoPagoUrls) -> Result<Self, InfraError> {
        Ok(Self {
            http: OutboundClient::new(&[API_HOST]).map_err(outbound)?,
            base: Url::parse(&format!("https://{API_HOST}")).map_err(|_| fail("base"))?,
            urls,
        })
    }

    /// Contra un servidor simulado en *loopback*. Solo para pruebas.
    pub fn local_mock(
        address: std::net::SocketAddr,
        urls: MercadoPagoUrls,
    ) -> Result<Self, InfraError> {
        Ok(Self {
            http: OutboundClient::local_mock(address).map_err(outbound)?,
            base: Url::parse(&format!("http://{address}")).map_err(|_| fail("base"))?,
            urls,
        })
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        headers: HeaderMap,
        body: Option<Vec<u8>>,
    ) -> Result<OutboundResponse, InfraError> {
        let url = self.base.join(path).map_err(|_| fail("url"))?;
        self.http
            .send(method, url, headers, body)
            .await
            .map_err(outbound)
    }

    fn idempotent(account: &GatewayAccount, key: &str) -> Result<HeaderMap, InfraError> {
        let mut headers = headers(account)?;
        headers.insert(
            "x-idempotency-key",
            HeaderValue::from_str(key).map_err(|_| fail("idempotency_key"))?,
        );
        Ok(headers)
    }
}

impl PaymentProvider for MercadoPagoCheckoutPro {
    fn name(&self) -> &'static str {
        "mercadopago"
    }

    async fn create_checkout(
        &self,
        account: &GatewayAccount,
        order: CheckoutOrder,
    ) -> Result<Checkout, InfraError> {
        let preference = Preference {
            items: [Item {
                // Sin datos del cliente ni del servicio: el concepto es genérico.
                title: "Reserva",
                quantity: 1,
                currency_id: "CLP",
                unit_price: order.amount.amount(),
            }],
            external_reference: order.booking_id.as_uuid().to_string(),
            notification_url: format!(
                "{}/api/v1/webhooks/mercadopago/{}",
                self.urls.api_base.trim_end_matches('/'),
                order.tenant_id.as_uuid()
            ),
            back_urls: self.urls.return_url.as_deref().map(|url| BackUrls {
                success: url,
                pending: url,
                failure: url,
            }),
            expires: order.expires_at.is_some(),
            expiration_date_to: order.expires_at.map(|t| t.to_string()),
        };
        let body = serde_json::to_vec(&preference).map_err(|_| fail("request"))?;
        let headers = Self::idempotent(account, &order.reference.as_uuid().to_string())?;
        let response = self
            .call(Method::POST, "/checkout/preferences", headers, Some(body))
            .await?;
        let created: PreferenceCreated = parsed(&response)?;
        Ok(Checkout {
            redirect_url: created.init_point,
            token_ws: None,
        })
    }

    /// Exige también el secreto de avisos: sin él ningún pago llegaría a confirmarse.
    async fn verify_credentials(&self, account: &GatewayAccount) -> Result<bool, InfraError> {
        if account.webhook_secret.is_none() || !account.credentials.contains_key(ACCESS_TOKEN) {
            return Ok(false);
        }
        let Ok(headers) = headers(account) else {
            return Ok(false);
        };
        let response = self.call(Method::GET, "/users/me", headers, None).await?;
        match response.status {
            200 => Ok(true),
            401 | 403 => Ok(false),
            status => Err(fail(&format!("status_{status}"))),
        }
    }

    /// `x-signature: ts=…,v1=HMAC("id:{data.id};request-id:{x-request-id};ts:{ts};")`.
    /// El cuerpo no está firmado: de él no se toma nada.
    fn authenticate_webhook(
        &self,
        account: &GatewayAccount,
        request: WebhookRequest<'_>,
    ) -> Option<WebhookNotification> {
        let secret = account.webhook_secret.as_ref()?;
        let data_id = request.data_id.filter(|id| !id.is_empty())?;
        let request_id = request.request_id.filter(|id| !id.is_empty())?;
        let (mut ts, mut v1) = (None, None);
        for part in request.signature?.split(',') {
            match part.split_once('=').map(|(k, v)| (k.trim(), v.trim())) {
                Some(("ts", value)) => ts = Some(value),
                Some(("v1", value)) => v1 = Some(value),
                _ => {}
            }
        }
        let ts = ts.filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))?;
        let received = hex_bytes(v1?)?;
        let mut mac = <Hmac<Sha256>>::new_from_slice(secret.as_bytes()).ok()?;
        mac.update(format!("id:{data_id};request-id:{request_id};ts:{ts};").as_bytes());
        let expected = mac.finalize().into_bytes();
        if !bool::from(expected.as_slice().ct_eq(&received)) {
            return None;
        }
        let about_payment = request.topic.is_none_or(|t| t == "payment") && payment_id(data_id);
        Some(WebhookNotification {
            event_id: format!("{data_id}:{request_id}"),
            external_payment_id: about_payment.then(|| data_id.to_owned()),
        })
    }

    async fn commit_or_verify(
        &self,
        account: &GatewayAccount,
        external_payment_id: &str,
    ) -> Result<Option<VerifiedPayment>, InfraError> {
        if !payment_id(external_payment_id) {
            return Ok(None);
        }
        let path = format!("/v1/payments/{external_payment_id}");
        let response = self
            .call(Method::GET, &path, headers(account)?, None)
            .await?;
        if response.status == 404 {
            return Ok(None);
        }
        let payment: Payment = parsed(&response)?;
        if payment.id.to_string() != external_payment_id {
            return Err(fail("response"));
        }
        // Un pago de la cuenta del local que no nació aquí no es nuestro.
        let Some(booking) = payment
            .external_reference
            .as_deref()
            .and_then(|r| Uuid::try_parse(r).ok())
        else {
            return Ok(None);
        };
        if payment.currency_id != "CLP" {
            return Err(fail("currency"));
        }
        let outcome = match payment.status.as_str() {
            "approved" => ProviderOutcome::Approved,
            "rejected" | "cancelled" => ProviderOutcome::Rejected,
            "refunded" | "charged_back" => ProviderOutcome::Reversed,
            // `pending`, `in_process`, `authorized`, `in_mediation` y lo que se agregue.
            _ => ProviderOutcome::Pending,
        };
        Ok(Some(VerifiedPayment {
            booking_id: BookingId::from_uuid(booking),
            external_payment_id: external_payment_id.to_owned(),
            amount: pesos(&payment.transaction_amount).ok_or_else(|| fail("amount"))?,
            outcome,
        }))
    }

    async fn refund(
        &self,
        account: &GatewayAccount,
        external_payment_id: &str,
        amount: Clp,
        idempotency_key: &str,
    ) -> Result<RefundReceipt, InfraError> {
        if !payment_id(external_payment_id) {
            return Err(fail("payment_id"));
        }
        let path = format!("/v1/payments/{external_payment_id}/refunds");
        let body = serde_json::to_vec(&serde_json::json!({ "amount": amount.amount() }))
            .map_err(|_| fail("request"))?;
        let headers = Self::idempotent(account, idempotency_key)?;
        let response = self.call(Method::POST, &path, headers, Some(body)).await?;
        let created: RefundCreated = parsed(&response)?;
        Ok(RefundReceipt {
            provider_refund_id: created.id.to_string(),
        })
    }
}
