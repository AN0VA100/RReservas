//! Proveedor simulado para desarrollo y pruebas. El estado vive en memoria; los avisos van
//! firmados con HMAC-SHA-256 como los de un proveedor real.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Mutex, MutexGuard, PoisonError},
};

use application::{
    InfraError,
    ports::{
        Checkout, CheckoutOrder, PaymentProvider, ProviderOutcome, VerifiedPayment,
        WebhookNotification,
    },
};
use domain::{Clp, PaymentId};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Default)]
struct State {
    /// Monto pedido en cada cobro abierto.
    orders: HashMap<PaymentId, Clp>,
    /// Pagos resueltos, por identificador externo.
    payments: HashMap<String, VerifiedPayment>,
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
        let amount = *self.state().orders.get(&reference)?;
        self.settle_amount(reference, amount, outcome)
    }

    pub fn settle_amount(
        &self,
        reference: PaymentId,
        amount: Clp,
        outcome: ProviderOutcome,
    ) -> Option<MockWebhook> {
        let external = format!("mock-{}", Uuid::new_v4().simple());
        self.state().payments.insert(
            external.clone(),
            VerifiedPayment {
                reference,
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

    async fn create_checkout(&self, order: CheckoutOrder) -> Result<Checkout, InfraError> {
        self.state().orders.insert(order.reference, order.amount);
        Ok(Checkout {
            redirect_url: format!("mock://checkout/{}", order.reference),
        })
    }

    /// Acepta cualquier `api_key` no vacía salvo las que empiezan con `invalid`, para poder
    /// probar el rechazo.
    async fn verify_credentials(
        &self,
        credentials: &BTreeMap<String, Zeroizing<String>>,
    ) -> Result<bool, InfraError> {
        Ok(credentials
            .get("api_key")
            .is_some_and(|k| !k.is_empty() && !k.starts_with("invalid")))
    }

    fn authenticate_webhook(
        &self,
        signature: Option<&str>,
        body: &[u8],
    ) -> Option<WebhookNotification> {
        let expected = self.sign(body)?;
        if !bool::from(expected.as_bytes().ct_eq(signature?.as_bytes())) {
            return None;
        }
        let value: Value = serde_json::from_slice(body).ok()?;
        Some(WebhookNotification {
            event_id: value.get("event_id")?.as_str()?.to_owned(),
            external_payment_id: value.get("payment_id")?.as_str()?.to_owned(),
        })
    }

    async fn commit_or_verify(
        &self,
        external_payment_id: &str,
    ) -> Result<Option<VerifiedPayment>, InfraError> {
        Ok(self.state().payments.get(external_payment_id).cloned())
    }
}
