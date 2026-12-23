//! Autoservicio del titular: enlace de gestión (invitado) y cuenta global (cliente).

use std::sync::Arc;

use domain::{
    BookingId,
    rbac::{Permission, authorize},
    types::ActorType,
};

use crate::{
    AppError,
    audit::{AuditEntry, AuditMetadata},
    booking::{SignedInCustomer, booking_target},
    booking_ports::*,
    payment_ports::*,
    ports::Toolkit,
    reschedule::Client,
};

/// 256 bits en hexadecimal.
const TOKEN_CHARS: usize = 64;

/// Lo que ve quien abre su enlace de gestión.
pub struct ManagedBooking {
    pub summary: BookingSummary,
    pub pending_reschedule: Option<RescheduleRecord>,
}

pub struct SelfService<S, T> {
    store: Arc<S>,
    tools: Arc<T>,
}

impl<S, T> Clone for SelfService<S, T> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            tools: Arc::clone(&self.tools),
        }
    }
}

impl<S, T> SelfService<S, T>
where
    S: PaymentStore,
    S::Tx: Send,
    T: Toolkit,
{
    pub fn new(store: Arc<S>, tools: Arc<T>) -> Self {
        Self { store, tools }
    }

    /// Única puerta al contexto `guest`: el token presentado, comparado por su SHA-256.
    pub async fn guest(&self, token: &str) -> Result<Client, AppError> {
        if token.len() != TOKEN_CHARS || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(AppError::NotFound);
        }
        let (tenant_id, booking_id) = self
            .store
            .booking_by_token(self.tools.sha256(token.as_bytes()))
            .await?
            .ok_or(AppError::NotFound)?;
        Ok(Client::Guest {
            tenant_id,
            booking_id,
        })
    }

    /// `NotFound` si la reserva no es de este cliente.
    pub async fn customer(
        &self,
        customer: SignedInCustomer,
        booking: BookingId,
    ) -> Result<Client, AppError> {
        let mut tx = self.store.begin(customer_context(customer)).await?;
        let found = tx
            .booking(booking, false)
            .await?
            .ok_or(AppError::NotFound)?;
        Ok(Client::Customer {
            tenant_id: found.tenant_id,
            booking_id: found.id,
            account_id: customer.account_id,
            customer_id: customer.customer_id,
        })
    }

    pub async fn view(&self, client: Client) -> Result<ManagedBooking, AppError> {
        let (_, id) = client.booking();
        let mut tx = self.store.begin(client.context()).await?;
        let summary = tx
            .booking_summaries(Some(id))
            .await?
            .pop()
            .ok_or(AppError::NotFound)?;
        authorize(
            &client.actor(),
            Permission::BookingSelfRead,
            &booking_target(&summary.booking, &[]),
        )?;
        let pending_reschedule = tx.pending_reschedule_of(id).await?;
        Ok(ManagedBooking {
            summary,
            pending_reschedule,
        })
    }

    pub async fn bookings(
        &self,
        customer: SignedInCustomer,
    ) -> Result<Vec<BookingSummary>, AppError> {
        let mut tx = self.store.begin(customer_context(customer)).await?;
        tx.booking_summaries(None).await
    }

    /// Asocia a la cuenta una reserva hecha como invitado. La prueba de propiedad es el
    /// enlace de gestión: un correo sin verificar no basta.
    pub async fn claim(
        &self,
        customer: SignedInCustomer,
        token: &str,
    ) -> Result<BookingId, AppError> {
        let (tenant, id) = self.guest(token).await?.booking();
        let mut tx = self
            .store
            .begin(TxContext::Worker { tenant_id: tenant })
            .await?;
        let booking = tx.booking(id, true).await?.ok_or(AppError::NotFound)?;
        match booking.customer_id {
            Some(owner) if owner == customer.customer_id => return Ok(id),
            Some(_) => return Err(AppError::Conflict),
            None => {}
        }
        let fresh = self.tools.new_data_key(
            domain::types::KeyScope::TenantSubject,
            customer.customer_id.as_uuid(),
        )?;
        // Alta en la cartera del local, igual que al reservar con sesión.
        tx.customer_key(customer.customer_id, fresh).await?;
        tx.assign_customer(id, customer.customer_id).await?;
        tx.audit(&AuditEntry {
            tenant_id: Some(tenant),
            actor_type: ActorType::Account,
            actor_id: Some(customer.account_id.as_uuid()),
            break_glass_grant_id: None,
            action: "booking.claim",
            resource_type: "booking",
            resource_id: Some(id.as_uuid()),
            metadata: AuditMetadata::default(),
        })
        .await?;
        tx.commit().await?;
        Ok(id)
    }
}

fn customer_context(customer: SignedInCustomer) -> TxContext {
    TxContext::Customer {
        account_id: customer.account_id,
        customer_id: customer.customer_id,
    }
}
