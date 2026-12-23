//! [`StorageProvider`]: disco local en desarrollo y S3/R2 en producción.

pub mod local;
pub mod s3;

use application::{InfraError, ports::InfraResult, storage::StorageProvider};

pub use local::{LocalStorageProvider, SignedRequest};
pub use s3::{S3Settings, S3StorageProvider};

/// Las claves las genera el servidor; esto impide además salir del directorio o del *bucket*.
pub(crate) fn checked(key: &str) -> InfraResult<&str> {
    let safe = !key.is_empty()
        && key.len() <= 256
        && key.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        });
    safe.then_some(key)
        .ok_or_else(|| InfraError("storage_key".to_owned()))
}

pub enum Storage {
    Local(LocalStorageProvider),
    S3(S3StorageProvider),
}

impl StorageProvider for Storage {
    fn presign_put(&self, key: &str, content_type: &str, length: usize) -> InfraResult<String> {
        match self {
            Self::Local(s) => s.presign_put(key, content_type, length),
            Self::S3(s) => s.presign_put(key, content_type, length),
        }
    }

    fn presign_get(&self, key: &str, filename: &str) -> InfraResult<String> {
        match self {
            Self::Local(s) => s.presign_get(key, filename),
            Self::S3(s) => s.presign_get(key, filename),
        }
    }

    async fn put(&self, key: &str, content_type: &str, bytes: Vec<u8>) -> InfraResult<()> {
        match self {
            Self::Local(s) => s.put(key, content_type, bytes).await,
            Self::S3(s) => s.put(key, content_type, bytes).await,
        }
    }

    async fn get(&self, key: &str, limit: usize) -> InfraResult<Option<Vec<u8>>> {
        match self {
            Self::Local(s) => s.get(key, limit).await,
            Self::S3(s) => s.get(key, limit).await,
        }
    }

    async fn delete(&self, key: &str) -> InfraResult<()> {
        match self {
            Self::Local(s) => s.delete(key).await,
            Self::S3(s) => s.delete(key).await,
        }
    }
}
