//! Servidor de archivos del proveedor local: solo atiende URL firmadas, no lee ni emite
//! cookies y debe publicarse en un host distinto al de la API y el frontend.

use std::sync::Arc;

use application::storage::{MAX_IMAGE_BYTES, StorageProvider};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use infrastructure::storage::{LocalStorageProvider, SignedRequest, Storage};
use serde::Deserialize;

/// Tope de lo que se sirve: un paquete de exportación puede superar al de una imagen.
const MAX_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone)]
struct Files {
    storage: Arc<Storage>,
    allowed_origins: Arc<Vec<String>>,
}

impl Files {
    fn local(&self) -> Option<&LocalStorageProvider> {
        match self.storage.as_ref() {
            Storage::Local(local) => Some(local),
            Storage::S3(_) => None,
        }
    }

    fn cors(&self, headers: &HeaderMap, mut response: Response) -> Response {
        let origin = headers.get(header::ORIGIN).filter(|o| {
            o.to_str()
                .is_ok_and(|o| self.allowed_origins.iter().any(|a| a == o))
        });
        if let Some(origin) = origin {
            let h = response.headers_mut();
            h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
            h.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("PUT"),
            );
            h.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("content-type"),
            );
        }
        response
    }
}

#[derive(Deserialize)]
struct Signed {
    expires: i64,
    content_type: String,
    length: usize,
    filename: String,
    signature: String,
}

impl From<Signed> for SignedRequest {
    fn from(s: Signed) -> Self {
        Self {
            expires: s.expires,
            content_type: s.content_type,
            length: s.length,
            filename: s.filename,
            signature: s.signature,
        }
    }
}

async fn download(
    State(files): State<Files>,
    Path(key): Path<String>,
    Query(signed): Query<Signed>,
) -> Response {
    let signed = SignedRequest::from(signed);
    let Some(local) = files.local().filter(|l| l.verify("GET", &key, &signed)) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let Ok(disposition) =
        HeaderValue::from_str(&format!("attachment; filename=\"{}\"", signed.filename))
    else {
        return StatusCode::FORBIDDEN.into_response();
    };
    match local.get(&key, MAX_DOWNLOAD_BYTES).await {
        Ok(Some(bytes)) => (
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                ),
                (header::CONTENT_DISPOSITION, disposition),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                (
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                ),
                (
                    header::CONTENT_SECURITY_POLICY,
                    HeaderValue::from_static("default-src 'none'; sandbox"),
                ),
            ],
            bytes,
        )
            .into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => {
            tracing::error!(code = %error.0, "lectura de archivo");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn upload(
    State(files): State<Files>,
    Path(key): Path<String>,
    Query(signed): Query<Signed>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let signed = SignedRequest::from(signed);
    let declared = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let status = match files.local().filter(|l| l.verify("PUT", &key, &signed)) {
        Some(local)
            if declared == Some(signed.content_type.as_str()) && body.len() == signed.length =>
        {
            match local.put(&key, &signed.content_type, body.to_vec()).await {
                Ok(()) => StatusCode::OK,
                Err(error) => {
                    tracing::error!(code = %error.0, "escritura de archivo");
                    StatusCode::INTERNAL_SERVER_ERROR
                }
            }
        }
        _ => StatusCode::FORBIDDEN,
    };
    files.cors(&headers, status.into_response())
}

async fn preflight(State(files): State<Files>, headers: HeaderMap) -> Response {
    files.cors(&headers, StatusCode::NO_CONTENT.into_response())
}

pub fn router(storage: Arc<Storage>, allowed_origins: Vec<String>) -> Router {
    Router::new()
        .route(
            "/storage/{*key}",
            get(download).put(upload).options(preflight),
        )
        .layer(DefaultBodyLimit::max(MAX_IMAGE_BYTES))
        .with_state(Files {
            storage,
            allowed_origins: Arc::new(allowed_origins),
        })
}
