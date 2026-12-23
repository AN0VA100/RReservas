//! Almacenamiento en disco con URL firmadas (HMAC), servidas por un *router* aparte sin
//! cookies, en otro host que la API.

use std::{io::ErrorKind, path::PathBuf};

use application::{
    InfraError,
    ports::InfraResult,
    storage::{PRESIGN_TTL_SECS, StorageProvider},
};
use hmac::{Hmac, KeyInit, Mac};
use jiff::Timestamp;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::{fs, io::AsyncReadExt};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::checked;

pub struct LocalStorageProvider {
    root: PathBuf,
    public_url: Url,
    secret: Zeroizing<Vec<u8>>,
}

/// Parámetros firmados de una URL local.
#[derive(Debug, Clone, Default)]
pub struct SignedRequest {
    pub expires: i64,
    /// Solo en subidas.
    pub content_type: String,
    pub length: usize,
    /// Solo en descargas.
    pub filename: String,
    pub signature: String,
}

fn failed(error: &std::io::Error) -> InfraError {
    InfraError(format!("storage_io_{:?}", error.kind()).to_lowercase())
}

impl LocalStorageProvider {
    pub fn new(root: PathBuf, public_url: &str, secret: Zeroizing<Vec<u8>>) -> InfraResult<Self> {
        let public_url = Url::parse(public_url)
            .ok()
            .filter(|u| u.host_str().is_some() && matches!(u.scheme(), "http" | "https"))
            .ok_or_else(|| InfraError("storage_url".to_owned()))?;
        Ok(Self {
            root,
            public_url,
            secret,
        })
    }

    fn mac(&self, method: &str, key: &str, request: &SignedRequest) -> InfraResult<Vec<u8>> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.secret)
            .map_err(|_| InfraError("storage_secret".to_owned()))?;
        for field in [
            method,
            key,
            &request.expires.to_string(),
            &request.content_type,
            &request.length.to_string(),
            &request.filename,
        ] {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field.as_bytes());
        }
        Ok(mac.finalize().into_bytes().to_vec())
    }

    /// Firma correcta y sin vencer.
    #[must_use]
    pub fn verify(&self, method: &str, key: &str, request: &SignedRequest) -> bool {
        let Ok(expected) = self.mac(method, key, request) else {
            return false;
        };
        let expected: String = expected.iter().map(|b| format!("{b:02x}")).collect();
        checked(key).is_ok()
            && bool::from(expected.as_bytes().ct_eq(request.signature.as_bytes()))
            && Timestamp::now().as_second() <= request.expires
    }

    fn signed_url(
        &self,
        method: &str,
        key: &str,
        mut request: SignedRequest,
    ) -> InfraResult<String> {
        let key = checked(key)?;
        request.expires = Timestamp::now().as_second() + i64::from(PRESIGN_TTL_SECS);
        let signature = self.mac(method, key, &request)?;
        let signature: String = signature.iter().map(|b| format!("{b:02x}")).collect();
        let mut url = self.public_url.clone();
        url.set_path(&format!("/storage/{key}"));
        url.query_pairs_mut()
            .append_pair("expires", &request.expires.to_string())
            .append_pair("content_type", &request.content_type)
            .append_pair("length", &request.length.to_string())
            .append_pair("filename", &request.filename)
            .append_pair("signature", &signature);
        Ok(url.into())
    }
}

impl StorageProvider for LocalStorageProvider {
    fn presign_put(&self, key: &str, content_type: &str, length: usize) -> InfraResult<String> {
        self.signed_url(
            "PUT",
            key,
            SignedRequest {
                content_type: content_type.to_owned(),
                length,
                ..SignedRequest::default()
            },
        )
    }

    fn presign_get(&self, key: &str, filename: &str) -> InfraResult<String> {
        self.signed_url(
            "GET",
            key,
            SignedRequest {
                filename: filename.to_owned(),
                ..SignedRequest::default()
            },
        )
    }

    async fn put(&self, key: &str, _content_type: &str, bytes: Vec<u8>) -> InfraResult<()> {
        let path = self.root.join(checked(key)?);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).await.map_err(|e| failed(&e))?;
        }
        // Escritura atómica: nadie lee un archivo a medias.
        let temporary = path.with_extension(format!("tmp-{}", Uuid::new_v4().simple()));
        fs::write(&temporary, bytes).await.map_err(|e| failed(&e))?;
        fs::rename(&temporary, &path).await.map_err(|e| failed(&e))
    }

    async fn get(&self, key: &str, limit: usize) -> InfraResult<Option<Vec<u8>>> {
        let file = match fs::File::open(self.root.join(checked(key)?)).await {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(failed(&e)),
        };
        let mut bytes = Vec::new();
        file.take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|e| failed(&e))?;
        Ok((bytes.len() <= limit).then_some(bytes))
    }

    async fn delete(&self, key: &str) -> InfraResult<()> {
        match fs::remove_file(self.root.join(checked(key)?)).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(failed(&e)),
        }
    }
}
