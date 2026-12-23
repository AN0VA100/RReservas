//! Implementación de [`Toolkit`] que reúne los adaptadores criptográficos.

use application::{
    InfraError,
    ports::{
        AuthenticationCeremony, BlindHash, IssuedToken, PasskeyAssertion, Principal,
        RegistrationCeremony, StoredPasskey, Toolkit, WrappedKey,
    },
};
use domain::{
    AccountId, TenantId,
    contact::{Email, PhoneE164},
    types::{Audience, KeyScope},
};
use jiff::Timestamp;
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    crypto::{self, BlindIndex, EnvelopeCrypto},
    jwt::JwtKeys,
    passkey::PasskeyEngine,
    password::Argon2Hasher,
    totp,
};

pub struct CryptoToolkit {
    pub passwords: Argon2Hasher,
    pub envelope: EnvelopeCrypto,
    pub blind: BlindIndex,
    pub jwt: JwtKeys,
    pub passkeys: PasskeyEngine,
}

impl Toolkit for CryptoToolkit {
    async fn hash_password(&self, password: Zeroizing<String>) -> Result<String, InfraError> {
        self.passwords.hash(password).await
    }

    async fn verify_password(
        &self,
        password: Zeroizing<String>,
        hash: Option<String>,
    ) -> Result<bool, InfraError> {
        self.passwords.verify(password, hash).await
    }

    fn password_needs_rehash(&self, hash: &str) -> bool {
        self.passwords.needs_rehash(hash)
    }

    fn new_data_key(&self, scope: KeyScope, scope_id: Uuid) -> Result<WrappedKey, InfraError> {
        self.envelope.new_data_key(scope, scope_id)
    }

    fn encrypt(
        &self,
        key: &WrappedKey,
        context: &str,
        plain: &[u8],
    ) -> Result<Vec<u8>, InfraError> {
        self.envelope.encrypt(key, context, plain)
    }

    fn decrypt(
        &self,
        key: &WrappedKey,
        context: &str,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, InfraError> {
        self.envelope.decrypt(key, context, sealed)
    }

    fn blind_email(&self, email: &Email) -> BlindHash {
        self.blind.email(email)
    }

    fn blind_phone(&self, phone: &PhoneE164) -> BlindHash {
        self.blind.phone(phone)
    }

    fn random_secret(&self) -> Result<Zeroizing<[u8; 32]>, InfraError> {
        crypto::random_bytes::<32>()
    }

    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&Sha256::digest(data));
        out
    }

    fn issue_access_token(&self, principal: &Principal) -> Result<IssuedToken, InfraError> {
        self.jwt.issue(principal)
    }

    fn verify_access_token(&self, token: &str) -> Option<Principal> {
        self.jwt.verify(token)
    }

    fn new_totp_secret(&self) -> Result<Zeroizing<Vec<u8>>, InfraError> {
        totp::new_secret()
    }

    fn totp_uri(&self, secret: &[u8], account_name: &str) -> Result<Zeroizing<String>, InfraError> {
        totp::uri(secret, account_name)
    }

    fn check_totp(&self, secret: &[u8], code: &str, at: Timestamp) -> Option<u64> {
        totp::check(secret, code, at)
    }

    fn start_passkey_registration(
        &self,
        account: AccountId,
        account_name: &str,
        existing: &[StoredPasskey],
    ) -> Result<RegistrationCeremony, InfraError> {
        self.passkeys
            .start_registration(account, account_name, existing)
    }

    fn finish_passkey_registration(
        &self,
        account: AccountId,
        ceremony: Uuid,
        credential: Value,
    ) -> Option<StoredPasskey> {
        self.passkeys
            .finish_registration(account, ceremony, credential)
    }

    fn start_passkey_authentication(
        &self,
        account: Option<AccountId>,
        audience: Audience,
        tenant: Option<TenantId>,
        passkeys: &[StoredPasskey],
        decoy_seed: BlindHash,
    ) -> Result<AuthenticationCeremony, InfraError> {
        self.passkeys
            .start_authentication(account, audience, tenant, passkeys, &decoy_seed.0)
    }

    fn finish_passkey_authentication(
        &self,
        ceremony: Uuid,
        credential: Value,
    ) -> Option<PasskeyAssertion> {
        self.passkeys.finish_authentication(ceremony, credential)
    }
}
