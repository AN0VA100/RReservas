//! Adaptadores de [`application::sync::CalendarProvider`].

pub mod google;

use std::sync::Arc;

use application::{
    InfraError,
    ports::GatewayAccount,
    sync::{CalendarEvent, CalendarProvider, Listing, WatchChannel},
};
use domain::TenantId;
use jiff::Timestamp;

use self::google::GoogleCalendarProvider;

/// El calendario externo de este despliegue. `Disabled` hasta que la configuración lo arma:
/// ningún local puede verificarse contra él.
#[derive(Clone, Default)]
pub enum Calendar {
    #[default]
    Disabled,
    Google(Arc<GoogleCalendarProvider>),
}

impl From<GoogleCalendarProvider> for Calendar {
    fn from(provider: GoogleCalendarProvider) -> Self {
        Self::Google(Arc::new(provider))
    }
}

fn disabled() -> InfraError {
    InfraError("calendar_disabled".to_owned())
}

macro_rules! delegate {
    ($self:ident, $provider:ident => $call:expr, $disabled:expr) => {
        match $self {
            Calendar::Google($provider) => $call,
            Calendar::Disabled => $disabled,
        }
    };
}

impl CalendarProvider for Calendar {
    async fn verify_credentials(&self, account: &GatewayAccount) -> Result<bool, InfraError> {
        delegate!(self, p => p.verify_credentials(account).await, Err(disabled()))
    }

    async fn upsert_event(
        &self,
        account: &GatewayAccount,
        calendar: &str,
        event: &CalendarEvent,
    ) -> Result<(), InfraError> {
        delegate!(self, p => p.upsert_event(account, calendar, event).await, Err(disabled()))
    }

    async fn delete_event(
        &self,
        account: &GatewayAccount,
        calendar: &str,
        event_id: &str,
    ) -> Result<(), InfraError> {
        delegate!(self, p => p.delete_event(account, calendar, event_id).await, Err(disabled()))
    }

    async fn list_events(
        &self,
        account: &GatewayAccount,
        calendar: &str,
        sync_token: Option<&str>,
        since: Timestamp,
        until: Timestamp,
        page: Option<&str>,
    ) -> Result<Listing, InfraError> {
        delegate!(
            self,
            p => p.list_events(account, calendar, sync_token, since, until, page).await,
            Err(disabled())
        )
    }

    async fn watch(
        &self,
        account: &GatewayAccount,
        calendar: &str,
        tenant: TenantId,
        channel_id: &str,
        token: &str,
    ) -> Result<Option<WatchChannel>, InfraError> {
        delegate!(
            self,
            p => p.watch(account, calendar, tenant, channel_id, token).await,
            Ok(None)
        )
    }

    async fn stop(
        &self,
        account: &GatewayAccount,
        channel_id: &str,
        resource_id: &str,
    ) -> Result<(), InfraError> {
        delegate!(self, p => p.stop(account, channel_id, resource_id).await, Ok(()))
    }

    fn receives_notifications(&self) -> bool {
        delegate!(self, p => p.receives_notifications(), false)
    }
}
