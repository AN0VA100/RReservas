//! S3 compatible (AWS, Cloudflare R2) en estilo *path*, con URL prefirmadas SigV4. El propio
//! servidor usa esas mismas URL, así hay una sola implementación de la firma.

use std::time::Duration;

use application::{
    InfraError,
    ports::InfraResult,
    storage::{PRESIGN_TTL_SECS, StorageProvider},
};
use hmac::{Hmac, KeyInit, Mac};
use jiff::{Timestamp, tz::TimeZone};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

use super::checked;

pub struct S3Settings {
    /// `https://<cuenta>.r2.cloudflarestorage.com`; `http` solo hacia loopback.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
}

pub struct S3StorageProvider {
    settings: S3Settings,
    /// Único destino permitido: fijado al arrancar (anti-SSRF).
    endpoint: Url,
    http: reqwest::Client,
}

fn fail(code: &str) -> InfraError {
    InfraError(format!("storage_{code}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hmac(key: &[u8], data: &str) -> InfraResult<Zeroizing<Vec<u8>>> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| fail("key"))?;
    mac.update(data.as_bytes());
    Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
}

/// Codificación URI de SigV4: solo quedan sin escapar los caracteres no reservados.
fn encode(value: &str, keep_slash: bool) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(b).to_string()
            }
            b'/' if keep_slash => "/".to_owned(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

struct Presign<'a> {
    method: &'a str,
    host: &'a str,
    path: &'a str,
    /// Cabeceras firmadas además de `host`, en minúsculas.
    headers: &'a [(&'a str, String)],
    query: &'a [(&'a str, String)],
    at: Timestamp,
}

/// Cadena de consulta firmada, incluida la firma.
fn sign(settings: &S3Settings, request: &Presign<'_>) -> InfraResult<String> {
    let at = request.at.to_zoned_datetime(TimeZone::UTC);
    let date = at.strftime("%Y%m%d").to_string();
    let stamp = at.strftime("%Y%m%dT%H%M%SZ").to_string();
    let scope = format!("{date}/{}/s3/aws4_request", settings.region);
    let mut headers: Vec<(&str, &str)> = request
        .headers
        .iter()
        .map(|(k, v)| (*k, v.as_str()))
        .collect();
    headers.push(("host", request.host));
    headers.sort_unstable();
    let signed_headers = headers
        .iter()
        .map(|(k, _)| *k)
        .collect::<Vec<_>>()
        .join(";");
    let mut query: Vec<(String, String)> = vec![
        ("X-Amz-Algorithm".to_owned(), "AWS4-HMAC-SHA256".to_owned()),
        (
            "X-Amz-Credential".to_owned(),
            format!("{}/{scope}", settings.access_key_id),
        ),
        ("X-Amz-Date".to_owned(), stamp.clone()),
        ("X-Amz-Expires".to_owned(), PRESIGN_TTL_SECS.to_string()),
        ("X-Amz-SignedHeaders".to_owned(), signed_headers.clone()),
    ];
    query.extend(
        request
            .query
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone())),
    );
    let mut encoded: Vec<String> = query
        .iter()
        .map(|(k, v)| format!("{}={}", encode(k, false), encode(v, false)))
        .collect();
    encoded.sort_unstable();
    let canonical_query = encoded.join("&");
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let canonical = format!(
        "{}\n{}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\nUNSIGNED-PAYLOAD",
        request.method,
        encode(request.path, true),
    );
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let secret = Zeroizing::new(format!("AWS4{}", settings.secret_access_key.as_str()));
    let mut key = hmac(secret.as_bytes(), &date)?;
    for part in [settings.region.as_str(), "s3", "aws4_request"] {
        key = hmac(&key, part)?;
    }
    let signature = hex(&hmac(&key, &to_sign)?);
    Ok(format!("{canonical_query}&X-Amz-Signature={signature}"))
}

impl S3StorageProvider {
    pub fn new(settings: S3Settings) -> InfraResult<Self> {
        let endpoint = Url::parse(&settings.endpoint).map_err(|_| fail("endpoint"))?;
        let loopback = matches!(endpoint.host_str(), Some("127.0.0.1" | "localhost"));
        let secure = endpoint.scheme() == "https" || (endpoint.scheme() == "http" && loopback);
        let bare = endpoint.path() == "/"
            && endpoint.query().is_none()
            && endpoint.username().is_empty()
            && endpoint.password().is_none();
        let bucket_ok = !settings.bucket.is_empty()
            && settings
                .bucket
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'));
        if !(secure && bare && bucket_ok && endpoint.host_str().is_some()) {
            return Err(fail("endpoint"));
        }
        let http = reqwest::Client::builder()
            // Una redirección podría llevar la petición firmada a otro destino.
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|_| fail("client"))?;
        Ok(Self {
            settings,
            endpoint,
            http,
        })
    }

    #[must_use]
    pub fn host(&self) -> Option<&str> {
        self.endpoint.host_str()
    }

    fn url(
        &self,
        method: &str,
        key: &str,
        headers: &[(&str, String)],
        query: &[(&str, String)],
    ) -> InfraResult<String> {
        let path = format!("/{}/{}", self.settings.bucket, checked(key)?);
        let name = self.endpoint.host_str().ok_or_else(|| fail("endpoint"))?;
        let host = self
            .endpoint
            .port()
            .map_or_else(|| name.to_owned(), |port| format!("{name}:{port}"));
        let query = sign(
            &self.settings,
            &Presign {
                method,
                host: &host,
                path: &path,
                headers,
                query,
                at: Timestamp::now(),
            },
        )?;
        Ok(format!(
            "{}://{host}{}?{query}",
            self.endpoint.scheme(),
            encode(&path, true)
        ))
    }
}

/// El mensaje de `reqwest` puede llevar la URL firmada: solo queda el estado.
fn status(code: reqwest::StatusCode) -> InfraError {
    InfraError(format!("storage_http_{}", code.as_u16()))
}

impl StorageProvider for S3StorageProvider {
    fn presign_put(&self, key: &str, content_type: &str, length: usize) -> InfraResult<String> {
        self.url(
            "PUT",
            key,
            &[
                ("content-length", length.to_string()),
                ("content-type", content_type.to_owned()),
            ],
            &[],
        )
    }

    fn presign_get(&self, key: &str, filename: &str) -> InfraResult<String> {
        self.url(
            "GET",
            key,
            &[],
            &[(
                "response-content-disposition",
                format!("attachment; filename=\"{filename}\""),
            )],
        )
    }

    async fn put(&self, key: &str, content_type: &str, bytes: Vec<u8>) -> InfraResult<()> {
        let url = self.presign_put(key, content_type, bytes.len())?;
        let response = self
            .http
            .put(url)
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .body(bytes)
            .send()
            .await
            .map_err(|_| fail("network"))?;
        response
            .status()
            .is_success()
            .then_some(())
            .ok_or_else(|| status(response.status()))
    }

    async fn get(&self, key: &str, limit: usize) -> InfraResult<Option<Vec<u8>>> {
        let url = self.url("GET", key, &[], &[])?;
        let mut response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|_| fail("network"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(status(response.status()));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| fail("network"))? {
            if bytes.len() + chunk.len() > limit {
                return Ok(None);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(Some(bytes))
    }

    async fn delete(&self, key: &str) -> InfraResult<()> {
        let url = self.url("DELETE", key, &[], &[])?;
        let response = self
            .http
            .delete(url)
            .send()
            .await
            .map_err(|_| fail("network"))?;
        let code = response.status();
        (code.is_success() || code == reqwest::StatusCode::NOT_FOUND)
            .then_some(())
            .ok_or_else(|| status(code))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Ejemplo publicado por AWS para autenticación por cadena de consulta.
    #[test]
    fn matches_the_aws_presigned_example() {
        let settings = S3Settings {
            endpoint: "https://examplebucket.s3.amazonaws.com".to_owned(),
            region: "us-east-1".to_owned(),
            bucket: "examplebucket".to_owned(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            secret_access_key: Zeroizing::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()),
        };
        // El ejemplo usa 86400 s de vigencia; aquí son 300, así que se compara la firma
        // calculada con la que da el mismo procedimiento para ese valor.
        let query = sign(
            &settings,
            &Presign {
                method: "GET",
                host: "examplebucket.s3.amazonaws.com",
                path: "/test.txt",
                headers: &[],
                query: &[],
                at: "2013-05-24T00:00:00Z".parse().unwrap(),
            },
        )
        .unwrap();
        assert!(query.contains(
            "X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request"
        ));
        assert!(query.contains("X-Amz-Date=20130524T000000Z&X-Amz-Expires=300"));
        assert!(query.ends_with(&format!("X-Amz-Signature={EXPECTED_300}")));
    }

    const EXPECTED_300: &str = "740e3aa1082c13c8e98692e947b7a2d0a320789d55eb29bf12f9fbff9dd393a2";

    #[test]
    fn rejects_insecure_endpoints() {
        let build = |endpoint: &str| {
            S3StorageProvider::new(S3Settings {
                endpoint: endpoint.to_owned(),
                region: "auto".to_owned(),
                bucket: "b".to_owned(),
                access_key_id: "a".to_owned(),
                secret_access_key: Zeroizing::new("s".to_owned()),
            })
        };
        assert!(build("https://x.r2.cloudflarestorage.com").is_ok());
        assert!(build("http://127.0.0.1:9000").is_ok());
        for bad in [
            "http://example.com",
            "https://u:p@example.com",
            "ftp://x",
            "https://x/y",
        ] {
            assert!(build(bad).is_err(), "{bad}");
        }
    }
}
