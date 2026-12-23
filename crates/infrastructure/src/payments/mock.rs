//! Proveedor simulado para desarrollo y pruebas. El estado vive en memoria; los avisos van
//! firmados con HMAC-SHA-256 como los de un proveedor real.

use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
};

use application::{
    InfraError,
    ports::{
        Checkout, CheckoutOrder, GatewayAccount, PaymentProvider, ProviderOutcome, RefundReceipt,
        VerifiedPayment, WebhookNotification, WebhookRequest,
    },
};
use domain::{BookingId, Clp, PaymentId};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Default)]
struct State {
    /// Reserva y monto pedido en cada cobro abierto.
    orders: HashMap<PaymentId, (BookingId, Clp)>,
    /// Pagos resueltos, por identificador externo.
    payments: HashMap<String, VerifiedPayment>,
    /// Devoluciones hechas, por clave de idempotencia.
    refunds: HashMap<String, RefundReceipt>,
}

pub struct MockPaymentProvider {
    secret: Zeroizing<Vec<u8>>,
    state: Mutex<State>,
}

/// Aviso listo para enviar al webhook.
#[derive(Debug, Clone)]
pub struct MockWebhook {
    pub body: String,
    pub signature: String,
}

impl MockPaymentProvider {
    pub fn new(secret: Zeroizing<Vec<u8>>) -> Self {
        Self {
            secret,
            state: Mutex::new(State::default()),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sign(&self, body: &[u8]) -> Option<String> {
        let mut mac = <Hmac<Sha256>>::new_from_slice(&self.secret).ok()?;
        mac.update(body);
        Some(
            mac.finalize()
                .into_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        )
    }

    /// Simula que el usuario pagó (o fue rechazado) en el proveedor por el monto pedido.
    pub fn settle(&self, reference: PaymentId, outcome: ProviderOutcome) -> Option<MockWebhook> {
        let (_, amount) = *self.state().orders.get(&reference)?;
        self.settle_amount(reference, amount, outcome)
    }

    pub fn settle_amount(
        &self,
        reference: PaymentId,
        amount: Clp,
        outcome: ProviderOutcome,
    ) -> Option<MockWebhook> {
        let (booking_id, _) = *self.state().orders.get(&reference)?;
        let external = format!("mock-{}", Uuid::new_v4().simple());
        self.state().payments.insert(
            external.clone(),
            VerifiedPayment {
                booking_id,
                external_payment_id: external.clone(),
                amount,
                outcome,
            },
        );
        self.notification(&external)
    }

    /// Un aviso nuevo (con otro identificador de evento) sobre un pago ya resuelto.
    pub fn notification(&self, external_payment_id: &str) -> Option<MockWebhook> {
        let body = json!({
            "event_id": Uuid::new_v4().to_string(),
            "payment_id": external_payment_id,
        })
        .to_string();
        let signature = self.sign(body.as_bytes())?;
        Some(MockWebhook { body, signature })
    }
}

impl PaymentProvider for MockPaymentProvider {
    fn name(&self) -> &'static str {
        "mock"
    }

    fn requires_account(&self) -> bool {
        false
    }

    async fn create_checkout(
        &self,
        _account: &GatewayAccount,
        order: CheckoutOrder,
    ) -> Result<Checkout, InfraError> {
        self.state()
            .orders
            .insert(order.reference, (order.booking_id, order.amount));
        Ok(Checkout {
            redirect_url: format!("mock://checkout/{}", order.reference),
            token_ws: None,
        })
    }

    /// Acepta cualquier `api_key` no vacía salvo las que empiezan con `invalid`, para poder
    /// probar el rechazo.
    async fn verify_credentials(&self, account: &GatewayAccount) -> Result<bool, InfraError> {
        Ok(account
            .credentials
            .get("api_key")
            .is_some_and(|k| !k.is_empty() && !k.starts_with("invalid")))
    }

    /// El secreto es el del despliegue, no uno por local.
    fn authenticate_webhook(
        &self,
        _account: &GatewayAccount,
        request: WebhookRequest<'_>,
    ) -> Option<WebhookNotification> {
        let expected = self.sign(request.body)?;
        if !bool::from(expected.as_bytes().ct_eq(request.signature?.as_bytes())) {
            return None;
        }
        let value: Value = serde_json::from_slice(request.body).ok()?;
        Some(WebhookNotification {
            event_id: value.get("event_id")?.as_str()?.to_owned(),
            external_payment_id: Some(value.get("payment_id")?.as_str()?.to_owned()),
        })
    }

    async fn commit_or_verify(
        &self,
        _account: &GatewayAccount,
        external_payment_id: &str,
    ) -> Result<Option<VerifiedPayment>, InfraError> {
        Ok(self.state().payments.get(external_payment_id).cloned())
    }

    async fn refund(
        &self,
        _account: &GatewayAccount,
        external_payment_id: &str,
        _amount: Clp,
        idempotency_key: &str,
    ) -> Result<RefundReceipt, InfraError> {
        let mut state = self.state();
        if !state.payments.contains_key(external_payment_id) {
            return Err(InfraError("mock_unknown_payment".to_owned()));
        }
        Ok(state
            .refunds
            .entry(idempotency_key.to_owned())
            .or_insert_with(|| RefundReceipt {
                provider_refund_id: format!("mock-refund-{}", Uuid::new_v4().simple()),
            })
            .clone())
    }
}
