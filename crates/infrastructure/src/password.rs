//! Argon2id con hash ficticio para no revelar qué cuentas existen (SPEC §4.1).

use std::sync::Arc;

use application::InfraError;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::crypto::random_bytes;

/// Verificaciones simultáneas: cada una reserva `memory_kib` de RAM.
const MAX_CONCURRENT: usize = 4;

fn fail() -> InfraError {
    InfraError("argon2".to_owned())
}

#[derive(Debug, Clone, Copy)]
pub struct Argon2Settings {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

pub struct Argon2Hasher {
    params: Params,
    dummy: String,
    permits: Arc<Semaphore>,
}

fn argon2(params: Params) -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

fn hash(params: Params, password: &[u8]) -> Result<String, InfraError> {
    let salt = random_bytes::<16>()?;
    argon2(params)
        .hash_password_with_salt(password, salt.as_slice())
        .map(|h| h.to_string())
        .map_err(|_| fail())
}

impl Argon2Hasher {
    pub fn new(settings: Argon2Settings) -> Result<Self, InfraError> {
        let params = Params::new(
            settings.memory_kib,
            settings.iterations,
            settings.parallelism,
            None,
        )
        .map_err(|_| fail())?;
        // Mismo costo que un hash real; su contraseña se descarta.
        let dummy = hash(params.clone(), random_bytes::<32>()?.as_slice())?;
        Ok(Self {
            params,
            dummy,
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT)),
        })
    }

    async fn blocking<R: Send + 'static>(
        &self,
        work: impl FnOnce() -> R + Send + 'static,
    ) -> Result<R, InfraError> {
        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(|_| fail())?;
        tokio::task::spawn_blocking(move || {
            let result = work();
            drop(permit);
            result
        })
        .await
        .map_err(|_| fail())
    }

    pub async fn hash(&self, password: Zeroizing<String>) -> Result<String, InfraError> {
        let params = self.params.clone();
        self.blocking(move || hash(params, password.as_bytes()))
            .await?
    }

    /// El hash guardado se calculó con otros parámetros.
    #[must_use]
    pub fn needs_rehash(&self, stored: &str) -> bool {
        PasswordHash::new(stored)
            .ok()
            .and_then(|parsed| Params::try_from(&parsed).ok())
            .is_some_and(|p| {
                (p.m_cost(), p.t_cost(), p.p_cost())
                    != (
                        self.params.m_cost(),
                        self.params.t_cost(),
                        self.params.p_cost(),
                    )
            })
    }

    pub async fn verify(
        &self,
        password: Zeroizing<String>,
        stored: Option<String>,
    ) -> Result<bool, InfraError> {
        let exists = stored.is_some();
        let stored = stored.unwrap_or_else(|| self.dummy.clone());
        let params = self.params.clone();
        let matches = self
            .blocking(move || {
                PasswordHash::new(&stored).is_ok_and(|parsed| {
                    argon2(params)
                        .verify_password(password.as_bytes(), &parsed)
                        .is_ok()
                })
            })
            .await?;
        Ok(matches && exists)
    }
}
