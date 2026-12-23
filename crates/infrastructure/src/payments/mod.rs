//! Adaptadores de [`application::ports::PaymentProvider`].

pub mod mercadopago;
pub mod mock;
pub mod webpay;

use std::sync::Arc;

use application::{
    InfraError,
    ports::{
        Checkout, CheckoutOrder, GatewayAccount, PaymentProvider, RefundReceipt, VerifiedPayment,
        WebhookNotification, WebhookRequest,
    },
};
use domain::Clp;

use self::{
    mercadopago::MercadoPagoCheckoutPro, mock::MockPaymentProvider, webpay::TransbankWebpayPlus,
};

/// El proveedor activo en este despliegue (`PAYMENT_PROVIDER`).
#[derive(Clone)]
pub enum Gateway {
    Mock(Arc<MockPaymentProvider>),
    MercadoPago(Arc<MercadoPagoCheckoutPro>),
    Webpay(Arc<TransbankWebpayPlus>),
}

impl From<Arc<MockPaymentProvider>> for Gateway {
    fn from(provider: Arc<MockPaymentProvider>) -> Self {
        Self::Mock(provider)
    }
}

impl From<MercadoPagoCheckoutPro> for Gateway {
    fn from(provider: MercadoPagoCheckoutPro) -> Self {
        Self::MercadoPago(Arc::new(provider))
    }
}

impl From<TransbankWebpayPlus> for Gateway {
    fn from(provider: TransbankWebpayPlus) -> Self {
        Self::Webpay(Arc::new(provider))
    }
}

macro_rules! delegate {
    ($self:ident, $provider:ident => $call:expr) => {
        match $self {
            Gateway::Mock($provider) => $call,
            Gateway::MercadoPago($provider) => $call,
            Gateway::Webpay($provider) => $call,
        }
    };
}

impl PaymentProvider for Gateway {
    fn name(&self) -> &'static str {
        delegate!(self, p => p.name())
    }

    fn requires_account(&self) -> bool {
        delegate!(self, p => p.requires_account())
    }

    fn commit_captures(&self) -> bool {
        delegate!(self, p => p.commit_captures())
    }

    async fn status(
        &self,
        account: &GatewayAccount,
        external_payment_id: &str,
    ) -> Result<Option<VerifiedPayment>, InfraError> {
        delegate!(self, p => p.status(account, external_payment_id).await)
    }

    async fn create_checkout(
        &self,
        account: &GatewayAccount,
        order: CheckoutOrder,
    ) -> Result<Checkout, InfraError> {
        delegate!(self, p => p.create_checkout(account, order).await)
    }

    async fn verify_credentials(&self, account: &GatewayAccount) -> Result<bool, InfraError> {
        delegate!(self, p => p.verify_credentials(account).await)
    }

    fn authenticate_webhook(
        &self,
        account: &GatewayAccount,
        request: WebhookRequest<'_>,
    ) -> Option<WebhookNotification> {
        delegate!(self, p => p.authenticate_webhook(account, request))
    }

    async fn commit_or_verify(
        &self,
        account: &GatewayAccount,
        external_payment_id: &str,
    ) -> Result<Option<VerifiedPayment>, InfraError> {
        delegate!(self, p => p.commit_or_verify(account, external_payment_id).await)
    }

    async fn refund(
        &self,
        account: &GatewayAccount,
        external_payment_id: &str,
        amount: Clp,
        idempotency_key: &str,
    ) -> Result<RefundReceipt, InfraError> {
        delegate!(self, p => p.refund(account, external_payment_id, amount, idempotency_key).await)
    }
}
