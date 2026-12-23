//! Passkeys WebAuthn (`webauthn-rs`). El estado de cada ceremonia vive en memoria 5 minutos y
//! se consume una sola vez.

use std::time::Duration;

use application::{
    InfraError,
    ports::{AuthenticationCeremony, PasskeyAssertion, RegistrationCeremony, StoredPasskey},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use domain::{AccountId, TenantId, types::Audience};
use moka::sync::Cache;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Webauthn, WebauthnBuilder,
};

use crate::crypto::random_bytes;

const CEREMONY_TTL: Duration = Duration::from_secs(300);
const MAX_CEREMONIES: u64 = 10_000;

fn fail() -> InfraError {
    InfraError("webauthn".to_owned())
}

#[derive(Clone)]
struct Authentication {
    account_id: AccountId,
    audience: Audience,
    tenant_id: Option<TenantId>,
    stored: Vec<StoredPasskey>,
    state: PasskeyAuthentication,
}

pub struct PasskeyEngine {
    webauthn: Webauthn,
    rp_id: String,
    registrations: Cache<Uuid, (AccountId, PasskeyRegistration)>,
    authentications: Cache<Uuid, Authentication>,
}

fn cache<V: Clone + Send + Sync + 'static>() -> Cache<Uuid, V> {
    Cache::builder()
        .max_capacity(MAX_CEREMONIES)
        .time_to_live(CEREMONY_TTL)
        .build()
}

impl PasskeyEngine {
    pub fn new(rp_id: &str, rp_origin: &str) -> Result<Self, InfraError> {
        let origin = Url::parse(rp_origin).map_err(|_| fail())?;
        let webauthn = WebauthnBuilder::new(rp_id, &origin)
            .and_then(|b| b.rp_name("Reservas").build())
            .map_err(|_| fail())?;
        Ok(Self {
            webauthn,
            rp_id: rp_id.to_owned(),
            registrations: cache(),
            authentications: cache(),
        })
    }

    pub fn start_registration(
        &self,
        account: AccountId,
        account_name: &str,
        existing: &[StoredPasskey],
    ) -> Result<RegistrationCeremony, InfraError> {
        let exclude = existing.iter().map(|p| p.credential_id.clone()).collect();
        let (options, state) = self
            .webauthn
            .start_passkey_registration(
                account.as_uuid(),
                account_name,
                account_name,
                Some(exclude),
            )
            .map_err(|_| fail())?;
        let ceremony_id = Uuid::new_v4();
        self.registrations.insert(ceremony_id, (account, state));
        Ok(RegistrationCeremony {
            ceremony_id,
            options: serde_json::to_value(options).map_err(|_| fail())?,
        })
    }

    #[must_use]
    pub fn finish_registration(
        &self,
        account: AccountId,
        ceremony: Uuid,
        credential: Value,
    ) -> Option<StoredPasskey> {
        let (owner, state) = self.registrations.remove(&ceremony)?;
        if owner != account {
            return None;
        }
        let credential: RegisterPublicKeyCredential = serde_json::from_value(credential).ok()?;
        let passkey = self
            .webauthn
            .finish_passkey_registration(&credential, &state)
            .ok()?;
        Some(StoredPasskey {
            id: Uuid::new_v4(),
            credential_id: passkey.cred_id().to_vec(),
            data: serde_json::to_vec(&passkey).ok()?,
            sign_count: 0,
        })
    }

    pub fn start_authentication(
        &self,
        account: Option<AccountId>,
        audience: Audience,
        tenant_id: Option<TenantId>,
        stored: &[StoredPasskey],
        decoy_seed: &[u8; 32],
    ) -> Result<AuthenticationCeremony, InfraError> {
        let ceremony_id = Uuid::new_v4();
        let Some(account_id) = account.filter(|_| !stored.is_empty()) else {
            return Ok(AuthenticationCeremony {
                ceremony_id,
                options: self.decoy(decoy_seed)?,
            });
        };
        let passkeys = stored
            .iter()
            .map(|p| serde_json::from_slice::<Passkey>(&p.data))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| fail())?;
        let (options, state) = self
            .webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(|_| fail())?;
        self.authentications.insert(
            ceremony_id,
            Authentication {
                account_id,
                audience,
                tenant_id,
                stored: stored.to_vec(),
                state,
            },
        );
        Ok(AuthenticationCeremony {
            ceremony_id,
            options: serde_json::to_value(options).map_err(|_| fail())?,
        })
    }

    /// Desafío con la misma forma que uno real, para no revelar qué cuentas tienen passkeys.
    fn decoy(&self, seed: &[u8; 32]) -> Result<Value, InfraError> {
        let credential = Sha256::new()
            .chain_update(b"passkey-decoy")
            .chain_update(seed)
            .finalize();
        Ok(json!({ "publicKey": {
            "challenge": URL_SAFE_NO_PAD.encode(random_bytes::<32>()?.as_slice()),
            "timeout": 300_000,
            "rpId": self.rp_id,
            "allowCredentials": [
                { "type": "public-key", "id": URL_SAFE_NO_PAD.encode(credential) }
            ],
            "userVerification": "required",
        }}))
    }

    #[must_use]
    pub fn finish_authentication(
        &self,
        ceremony: Uuid,
        credential: Value,
    ) -> Option<PasskeyAssertion> {
        let pending = self.authentications.remove(&ceremony)?;
        let credential: PublicKeyCredential = serde_json::from_value(credential).ok()?;
        let result = self
            .webauthn
            .finish_passkey_authentication(&credential, &pending.state)
            .ok()?;
        if !result.user_verified() {
            return None;
        }
        let used: &[u8] = result.cred_id();
        let mut stored = pending
            .stored
            .into_iter()
            .find(|p| p.credential_id == used)?;
        let mut passkey: Passkey = serde_json::from_slice(&stored.data).ok()?;
        passkey.update_credential(&result)?;
        stored.data = serde_json::to_vec(&passkey).ok()?;
        stored.sign_count = i64::from(result.counter());
        Some(PasskeyAssertion {
            account_id: pending.account_id,
            audience: pending.audience,
            tenant_id: pending.tenant_id,
            passkey: stored,
        })
    }
}
