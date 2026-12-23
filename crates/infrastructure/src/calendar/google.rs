//! Google Calendar v3. Cada local autoriza su cuenta: `client_id`, `client_secret` y
//! `refresh_token` llegan descifrados; el `access_token` se renueva solo y vive en memoria.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Mutex, MutexGuard, PoisonError},
};

use application::{
    InfraError,
    ports::GatewayAccount,
    sync::{
        CalendarEvent, CalendarProvider, EventPage, EventTime, ExternalEvent, Listing, WatchChannel,
    },
};
use domain::TenantId;
use jiff::{SignedDuration, Timestamp};
use reqwest::{
    Method,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

use crate::http_client::{OutboundClient, OutboundError, OutboundResponse};

const API_HOST: &str = "www.googleapis.com";
const TOKEN_HOST: &str = "oauth2.googleapis.com";
/// Solo lo necesario: ni títulos ni invitados de los eventos ajenos.
const LIST_FIELDS: &str = "nextPageToken,nextSyncToken,\
                           items(id,status,transparency,start,end,extendedProperties/private)";
/// Un token se descarta un poco antes de vencer.
const EXPIRY_MARGIN: SignedDuration = SignedDuration::from_secs(60);

type TokenCache = HashMap<[u8; 32], (Zeroizing<String>, Timestamp)>;

pub struct GoogleCalendarProvider {
    http: OutboundClient,
    api: Url,
    token: Url,
    /// Base pública de esta API; sin ella no se pueden recibir avisos.
    public_api_url: Option<String>,
    tokens: Mutex<TokenCache>,
}

fn fail(code: &str) -> InfraError {
    InfraError(format!("gcal_{code}"))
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

fn credential<'a>(account: &'a GatewayAccount, name: &str) -> Result<&'a str, InfraError> {
    account
        .credentials
        .get(name)
        .map(|v| v.as_str())
        .ok_or_else(|| fail("credentials"))
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    expires_in: i64,
}

#[derive(Deserialize)]
struct Listed {
    #[serde(default)]
    items: Vec<Item>,
    #[serde(rename = "nextPageToken")]
    next_page_token: Option<String>,
    #[serde(rename = "nextSyncToken")]
    next_sync_token: Option<String>,
}

#[derive(Deserialize)]
struct Item {
    id: String,
    status: Option<String>,
    transparency: Option<String>,
    start: Option<When>,
    end: Option<When>,
    #[serde(rename = "extendedProperties")]
    extended: Option<Extended>,
}

#[derive(Deserialize)]
struct When {
    date: Option<String>,
    #[serde(rename = "dateTime")]
    date_time: Option<String>,
}

#[derive(Deserialize)]
struct Extended {
    private: Option<HashMap<String, String>>,
}

#[derive(Deserialize)]
struct Watched {
    #[serde(rename = "resourceId")]
    resource_id: String,
    /// Milisegundos desde la época, como texto o número.
    expiration: Value,
}

fn when(value: When) -> Option<EventTime> {
    match (value.date_time, value.date) {
        (Some(text), _) => text.parse().ok().map(EventTime::At),
        (None, date) => date.and_then(|d| d.parse().ok()).map(EventTime::Day),
    }
}

/// Aparte: el serializador no puede quedar vivo a través de un `await`.
fn refresh_form(account: &GatewayAccount) -> Result<String, InfraError> {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    for name in ["client_id", "client_secret", "refresh_token"] {
        form.append_pair(name, credential(account, name)?);
    }
    form.append_pair("grant_type", "refresh_token");
    Ok(form.finish())
}

impl GoogleCalendarProvider {
    pub fn new(public_api_url: Option<String>) -> Result<Self, InfraError> {
        let url = |host: &str| Url::parse(&format!("https://{host}")).map_err(|_| fail("base"));
        Ok(Self {
            http: OutboundClient::new(&[API_HOST, TOKEN_HOST]).map_err(outbound)?,
            api: url(API_HOST)?,
            token: url(TOKEN_HOST)?,
            public_api_url,
            tokens: Mutex::default(),
        })
    }

    /// Contra un servidor simulado en *loopback*. Solo para pruebas.
    pub fn local_mock(
        address: SocketAddr,
        public_api_url: Option<String>,
    ) -> Result<Self, InfraError> {
        let url = Url::parse(&format!("http://{address}")).map_err(|_| fail("base"))?;
        Ok(Self {
            http: OutboundClient::local_mock(address).map_err(outbound)?,
            api: url.clone(),
            token: url,
            public_api_url,
            tokens: Mutex::default(),
        })
    }

    fn cache(&self) -> MutexGuard<'_, TokenCache> {
        self.tokens.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn cache_key(account: &GatewayAccount) -> Result<[u8; 32], InfraError> {
        let mut hash = Sha256::new();
        for name in ["client_id", "client_secret", "refresh_token"] {
            hash.update(credential(account, name)?.as_bytes());
            hash.update([0]);
        }
        Ok(hash.finalize().into())
    }

    /// `None` si Google rechaza las credenciales.
    async fn refresh(
        &self,
        account: &GatewayAccount,
    ) -> Result<Option<Zeroizing<String>>, InfraError> {
        let key = Self::cache_key(account)?;
        let now = Timestamp::now();
        if let Some((token, expires)) = self.cache().get(&key)
            && *expires > now
        {
            return Ok(Some(token.clone()));
        }
        let form = refresh_form(account)?;
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        let url = self.token.join("/token").map_err(|_| fail("url"))?;
        let response = self
            .http
            .send(Method::POST, url, headers, Some(form.into_bytes()))
            .await
            .map_err(outbound)?;
        if matches!(response.status, 400 | 401) {
            return Ok(None);
        }
        let token: Token = parsed(&response)?;
        let access = Zeroizing::new(token.access_token);
        let lifetime = SignedDuration::from_secs(token.expires_in.clamp(0, 86_400));
        let expires = now
            .checked_add(lifetime - EXPIRY_MARGIN)
            .map_err(|_| fail("expiry"))?;
        self.cache().insert(key, (access.clone(), expires));
        Ok(Some(access))
    }

    fn url(&self, segments: &[&str]) -> Result<Url, InfraError> {
        let mut url = self.api.clone();
        url.path_segments_mut()
            .map_err(|()| fail("url"))?
            .clear()
            .extend(["calendar", "v3"])
            .extend(segments);
        Ok(url)
    }

    /// Llamada autenticada; ante `401` renueva el token y repite una vez.
    async fn call(
        &self,
        account: &GatewayAccount,
        method: Method,
        url: Url,
        body: Option<&Value>,
    ) -> Result<OutboundResponse, InfraError> {
        let body = body
            .map(|b| serde_json::to_vec(b).map_err(|_| fail("request")))
            .transpose()?;
        let mut retried = false;
        loop {
            let token = self
                .refresh(account)
                .await?
                .ok_or_else(|| fail("invalid_grant"))?;
            let mut value = HeaderValue::from_str(&format!("Bearer {}", token.as_str()))
                .map_err(|_| fail("token"))?;
            value.set_sensitive(true);
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, value);
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            let response = self
                .http
                .send(method.clone(), url.clone(), headers, body.clone())
                .await
                .map_err(outbound)?;
            if response.status != 401 || retried {
                return Ok(response);
            }
            retried = true;
            self.cache().remove(&Self::cache_key(account)?);
        }
    }
}

impl CalendarProvider for GoogleCalendarProvider {
    async fn verify_credentials(&self, account: &GatewayAccount) -> Result<bool, InfraError> {
        if Self::cache_key(account).is_err() {
            return Ok(false);
        }
        Ok(self.refresh(account).await?.is_some())
    }

    async fn upsert_event(
        &self,
        account: &GatewayAccount,
        calendar: &str,
        event: &CalendarEvent,
    ) -> Result<(), InfraError> {
        let body = json!({
            "id": event.id,
            "status": "confirmed",
            "summary": event.summary,
            "start": { "dateTime": event.start.to_string() },
            "end": { "dateTime": event.end.to_string() },
            "extendedProperties": {
                "private": { "booking_id": event.booking_id.as_uuid().to_string() }
            },
        });
        let insert = self.url(&["calendars", calendar, "events"])?;
        let response = self
            .call(account, Method::POST, insert, Some(&body))
            .await?;
        let response = if response.status == 409 {
            // Ya existe (o se borró antes): se reemplaza.
            let update = self.url(&["calendars", calendar, "events", &event.id])?;
            self.call(account, Method::PUT, update, Some(&body)).await?
        } else {
            response
        };
        if (200..300).contains(&response.status) {
            Ok(())
        } else {
            Err(status(&response))
        }
    }

    async fn delete_event(
        &self,
        account: &GatewayAccount,
        calendar: &str,
        event_id: &str,
    ) -> Result<(), InfraError> {
        let url = self.url(&["calendars", calendar, "events", event_id])?;
        let response = self.call(account, Method::DELETE, url, None).await?;
        match response.status {
            200..=299 | 404 | 410 => Ok(()),
            _ => Err(status(&response)),
        }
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
        let mut url = self.url(&["calendars", calendar, "events"])?;
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("singleEvents", "true")
                .append_pair("maxResults", "100")
                .append_pair("fields", LIST_FIELDS);
            match sync_token {
                Some(token) => query.append_pair("syncToken", token),
                None => query
                    .append_pair("timeMin", &since.to_string())
                    .append_pair("timeMax", &until.to_string()),
            };
            if let Some(page) = page {
                query.append_pair("pageToken", page);
            }
        }
        let response = self.call(account, Method::GET, url, None).await?;
        if response.status == 410 {
            return Ok(Listing::Gone);
        }
        let listed: Listed = parsed(&response)?;
        Ok(Listing::Page(EventPage {
            events: listed
                .items
                .into_iter()
                .map(|i| ExternalEvent {
                    id: i.id,
                    cancelled: i.status.as_deref() == Some("cancelled"),
                    free: i.transparency.as_deref() == Some("transparent"),
                    start: i.start.and_then(when),
                    end: i.end.and_then(when),
                    booking_id: i
                        .extended
                        .and_then(|e| e.private)
                        .and_then(|mut p| p.remove("booking_id")),
                })
                .collect(),
            next_page: listed.next_page_token,
            next_sync_token: listed.next_sync_token,
        }))
    }

    async fn watch(
        &self,
        account: &GatewayAccount,
        calendar: &str,
        tenant: TenantId,
        channel_id: &str,
        token: &str,
    ) -> Result<Option<WatchChannel>, InfraError> {
        let Some(base) = &self.public_api_url else {
            return Ok(None);
        };
        let body = json!({
            "id": channel_id,
            "type": "web_hook",
            "token": token,
            "address": format!("{}/api/v1/webhooks/google-calendar/{}",
                base.trim_end_matches('/'), tenant.as_uuid()),
        });
        let url = self.url(&["calendars", calendar, "events", "watch"])?;
        let response = self.call(account, Method::POST, url, Some(&body)).await?;
        let watched: Watched = parsed(&response)?;
        let millis = match &watched.expiration {
            Value::String(text) => text.parse().ok(),
            other => other.as_i64(),
        };
        let expires_at = millis
            .and_then(|ms| Timestamp::from_millisecond(ms).ok())
            .ok_or_else(|| fail("expiration"))?;
        Ok(Some(WatchChannel {
            resource_id: watched.resource_id,
            expires_at,
        }))
    }

    async fn stop(
        &self,
        account: &GatewayAccount,
        channel_id: &str,
        resource_id: &str,
    ) -> Result<(), InfraError> {
        let url = self.url(&["channels", "stop"])?;
        let body = json!({ "id": channel_id, "resourceId": resource_id });
        let response = self.call(account, Method::POST, url, Some(&body)).await?;
        match response.status {
            200..=299 | 404 => Ok(()),
            _ => Err(status(&response)),
        }
    }

    fn receives_notifications(&self) -> bool {
        self.public_api_url.is_some()
    }
}
