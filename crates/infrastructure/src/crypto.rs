//! *Envelope encryption* y *blind index* (SPEC §2, §4.1; Ley N° 21.719).
//!
//! La KEK vive fuera de la base. Cada DEK se guarda envuelta en `encryption_keys`; destruirla
//! (`wrapped_dek = NULL`) hace irrecuperables los datos cifrados con ella.

use std::collections::BTreeMap;

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
};
use application::{
    InfraError,
    ports::{BlindHash, WrappedKey},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::XChaCha20Poly1305;
use domain::{
    EncryptionKeyId,
    contact::{Email, PhoneE164},
    types::KeyScope,
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const AES_256_GCM: &str = "aes-256-gcm";
pub const XCHACHA20_POLY1305: &str = "xchacha20-poly1305";

pub type Key32 = Zeroizing<[u8; 32]>;

fn fail(code: &str) -> InfraError {
    InfraError(format!("crypto_{code}"))
}

pub fn random_bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>, InfraError> {
    let mut bytes = Zeroizing::new([0u8; N]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| fail("rng"))?;
    Ok(bytes)
}

/// Decodifica una clave de 32 bytes en base64.
pub fn parse_key(encoded: &str) -> Result<Key32, InfraError> {
    let decoded = Zeroizing::new(
        STANDARD
            .decode(encoded.trim())
            .map_err(|_| fail("key_encoding"))?,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    if decoded.len() != key.len() {
        return Err(fail("key_length"));
    }
    key.copy_from_slice(&decoded);
    Ok(key)
}

/// Devuelve `nonce || texto cifrado+tag` con un nonce aleatorio.
fn seal(algorithm: &str, key: &Key32, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, InfraError> {
    let payload = Payload { msg: plain, aad };
    let (mut out, sealed) = match algorithm {
        AES_256_GCM => {
            let nonce = random_bytes::<12>()?;
            let cipher = Aes256Gcm::new_from_slice(key.as_slice()).map_err(|_| fail("key"))?;
            let sealed = cipher.encrypt(&(*nonce).into(), payload);
            (nonce.to_vec(), sealed)
        }
        XCHACHA20_POLY1305 => {
            let nonce = random_bytes::<24>()?;
            let cipher =
                XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| fail("key"))?;
            let sealed = cipher.encrypt(&(*nonce).into(), payload);
            (nonce.to_vec(), sealed)
        }
        _ => return Err(fail("algorithm")),
    };
    out.extend_from_slice(&sealed.map_err(|_| fail("encrypt"))?);
    Ok(out)
}

fn open(
    algorithm: &str,
    key: &Key32,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, InfraError> {
    let split = |n: usize| sealed.split_at_checked(n).ok_or_else(|| fail("decrypt"));
    let plain = match algorithm {
        AES_256_GCM => {
            let (nonce, msg) = split(12)?;
            let nonce: [u8; 12] = nonce.try_into().map_err(|_| fail("decrypt"))?;
            Aes256Gcm::new_from_slice(key.as_slice())
                .map_err(|_| fail("key"))?
                .decrypt(&nonce.into(), Payload { msg, aad })
        }
        XCHACHA20_POLY1305 => {
            let (nonce, msg) = split(24)?;
            let nonce: [u8; 24] = nonce.try_into().map_err(|_| fail("decrypt"))?;
            XChaCha20Poly1305::new_from_slice(key.as_slice())
                .map_err(|_| fail("key"))?
                .decrypt(&nonce.into(), Payload { msg, aad })
        }
        _ => return Err(fail("algorithm")),
    };
    plain.map(Zeroizing::new).map_err(|_| fail("decrypt"))
}

/// KEKs por versión. La vigente envuelve las DEKs nuevas; las anteriores solo desenvuelven.
pub struct EnvelopeCrypto {
    keks: BTreeMap<i32, Key32>,
    current: i32,
    algorithm: &'static str,
}

impl EnvelopeCrypto {
    pub fn new(current_version: i32, current_kek: Key32) -> Self {
        Self {
            keks: BTreeMap::from([(current_version, current_kek)]),
            current: current_version,
            algorithm: XCHACHA20_POLY1305,
        }
    }

    #[must_use]
    pub fn with_previous_kek(mut self, version: i32, kek: Key32) -> Self {
        if version != self.current {
            self.keks.insert(version, kek);
        }
        self
    }

    /// El servicio usa siempre XChaCha20: esto existe para probar que los datos en AES se leen.
    #[must_use]
    pub fn with_aes_gcm(mut self) -> Self {
        self.algorithm = AES_256_GCM;
        self
    }

    /// AAD de la DEK envuelta: la ata a su fila, alcance y versión de KEK.
    fn wrap_aad(id: EncryptionKeyId, scope: KeyScope, scope_id: Uuid, version: i32) -> String {
        format!("dek:{id}:{}:{scope_id}:{version}", scope.as_str())
    }

    pub fn new_data_key(&self, scope: KeyScope, scope_id: Uuid) -> Result<WrappedKey, InfraError> {
        let id = EncryptionKeyId::random();
        let kek = self.keks.get(&self.current).ok_or_else(|| fail("kek"))?;
        let dek = random_bytes::<32>()?;
        let aad = Self::wrap_aad(id, scope, scope_id, self.current);
        let wrapped = seal(self.algorithm, kek, aad.as_bytes(), dek.as_slice())?;
        Ok(WrappedKey {
            id,
            scope,
            scope_id,
            kek_version: self.current,
            algorithm: self.algorithm.to_owned(),
            wrapped: Some(wrapped),
        })
    }

    fn unwrap_key(&self, key: &WrappedKey) -> Result<Key32, InfraError> {
        let wrapped = key.wrapped.as_ref().ok_or_else(|| fail("key_shredded"))?;
        let kek = self
            .keks
            .get(&key.kek_version)
            .ok_or_else(|| fail("kek_version"))?;
        let aad = Self::wrap_aad(key.id, key.scope, key.scope_id, key.kek_version);
        let plain = open(&key.algorithm, kek, aad.as_bytes(), wrapped)?;
        let mut dek = Zeroizing::new([0u8; 32]);
        if plain.len() != dek.len() {
            return Err(fail("key_length"));
        }
        dek.copy_from_slice(&plain);
        Ok(dek)
    }

    #[must_use]
    pub fn current_version(&self) -> i32 {
        self.current
    }

    /// La misma DEK envuelta con la KEK vigente: lo ya cifrado no cambia.
    pub fn rewrap(&self, key: &WrappedKey) -> Result<WrappedKey, InfraError> {
        let dek = self.unwrap_key(key)?;
        let kek = self.keks.get(&self.current).ok_or_else(|| fail("kek"))?;
        let aad = Self::wrap_aad(key.id, key.scope, key.scope_id, self.current);
        Ok(WrappedKey {
            id: key.id,
            scope: key.scope,
            scope_id: key.scope_id,
            kek_version: self.current,
            algorithm: key.algorithm.clone(),
            wrapped: Some(seal(&key.algorithm, kek, aad.as_bytes(), dek.as_slice())?),
        })
    }

    /// `context` identifica columna y fila: un valor copiado a otra celda no descifra.
    pub fn encrypt(
        &self,
        key: &WrappedKey,
        context: &str,
        plain: &[u8],
    ) -> Result<Vec<u8>, InfraError> {
        let dek = self.unwrap_key(key)?;
        seal(&key.algorithm, &dek, context.as_bytes(), plain)
    }

    pub fn decrypt(
        &self,
        key: &WrappedKey,
        context: &str,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, InfraError> {
        let dek = self.unwrap_key(key)?;
        open(&key.algorithm, &dek, context.as_bytes(), sealed)
    }
}

/// HMAC-SHA-256 con `BLIND_INDEX_KEY` sobre el valor ya normalizado por sus *newtypes*.
pub struct BlindIndex {
    key: Key32,
}

impl BlindIndex {
    pub fn new(key: Key32) -> Self {
        Self { key }
    }

    fn mac(&self, value: &str) -> BlindHash {
        // HMAC admite claves de cualquier largo: `new_from_slice` no falla.
        let mut out = [0u8; 32];
        if let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(self.key.as_slice()) {
            mac.update(value.as_bytes());
            out.copy_from_slice(&mac.finalize().into_bytes());
        }
        BlindHash(out)
    }

    #[must_use]
    pub fn email(&self, email: &Email) -> BlindHash {
        self.mac(email.as_str())
    }

    #[must_use]
    pub fn phone(&self, phone: &PhoneE164) -> BlindHash {
        self.mac(phone.as_str())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn key() -> Key32 {
        random_bytes::<32>().unwrap()
    }

    #[test]
    fn round_trip_binds_context_key_and_version() {
        let old = key();
        for crypto in [
            EnvelopeCrypto::new(1, old.clone()),
            EnvelopeCrypto::new(1, old.clone()).with_aes_gcm(),
        ] {
            let dek = crypto
                .new_data_key(KeyScope::TenantSubject, Uuid::new_v4())
                .unwrap();
            let sealed = crypto.encrypt(&dek, "t.col:1", b"secreto").unwrap();
            assert_ne!(sealed, crypto.encrypt(&dek, "t.col:1", b"secreto").unwrap());
            assert_eq!(
                *crypto.decrypt(&dek, "t.col:1", &sealed).unwrap(),
                b"secreto"
            );
            assert!(crypto.decrypt(&dek, "t.col:2", &sealed).is_err());

            // Rotación de KEK: la anterior sigue desenvolviendo.
            let rotated = EnvelopeCrypto::new(2, key()).with_previous_kek(1, old.clone());
            assert!(rotated.decrypt(&dek, "t.col:1", &sealed).is_ok());
            // Reenvuelta, ya no necesita la KEK anterior.
            let current = key();
            let both = EnvelopeCrypto::new(2, current.clone()).with_previous_kek(1, old.clone());
            let rewrapped = both.rewrap(&dek).unwrap();
            assert_eq!(rewrapped.kek_version, 2);
            let only_new = EnvelopeCrypto::new(2, current);
            assert!(only_new.decrypt(&dek, "t.col:1", &sealed).is_err());
            assert_eq!(
                *only_new.decrypt(&rewrapped, "t.col:1", &sealed).unwrap(),
                b"secreto"
            );
            // Cambiar el alcance de la DEK la invalida; destruirla también.
            let moved = WrappedKey {
                scope_id: Uuid::new_v4(),
                ..dek.clone()
            };
            assert!(crypto.decrypt(&moved, "t.col:1", &sealed).is_err());
            let shredded = WrappedKey {
                wrapped: None,
                ..dek
            };
            assert!(crypto.decrypt(&shredded, "t.col:1", &sealed).is_err());
        }
    }

    #[test]
    fn blind_index_is_keyed_and_normalized() {
        let index = BlindIndex::new(key());
        let a = index.email(&Email::parse(" Ana@X.cl").unwrap());
        assert_eq!(a, index.email(&Email::parse("ana@x.cl").unwrap()));
        assert_ne!(
            a,
            BlindIndex::new(key()).email(&Email::parse("ana@x.cl").unwrap())
        );
        assert_eq!(
            index.phone(&PhoneE164::parse("912345678").unwrap()),
            index.phone(&PhoneE164::parse("+56 9 1234 5678").unwrap())
        );
    }
}
