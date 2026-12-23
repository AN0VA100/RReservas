//! Cliente HTTP saliente (SPEC §9, anti-SSRF): solo hosts declarados, solo HTTPS hacia
//! direcciones públicas, sin seguir redirecciones, sin proxy y con plazos y tamaño acotados.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use reqwest::{
    Method,
    dns::{Addrs, Name, Resolve, Resolving},
    header::HeaderMap,
    redirect,
};
use thiserror::Error;
use url::{Host, Url};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OutboundError {
    #[error("destino no permitido")]
    Forbidden,
    #[error("fallo de red")]
    Transport,
    #[error("respuesta demasiado grande")]
    TooLarge,
}

#[derive(Debug)]
pub struct OutboundResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Origin {
    https: bool,
    host: String,
    port: u16,
}

/// `false` para todo lo que no sea una dirección de Internet enrutable.
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => public_v4(v4),
            None => public_v6(v6),
        },
    }
}

fn public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_broadcast()
        || address.is_documentation()
        // "Esta red", CGNAT, asignaciones IETF, pruebas de rendimiento y reservado.
        || a == 0
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240)
}

fn public_v6(address: Ipv6Addr) -> bool {
    let first = address.segments()[0];
    // Solo *global unicast* (2000::/3), sin Teredo, documentación ni 6to4, que pueden
    // encapsular una dirección interna.
    (first & 0xe000) == 0x2000
        && !(first == 0x2001 && address.segments()[1] == 0)
        && !(first == 0x2001 && address.segments()[1] == 0x0db8)
        && first != 0x2002
}

/// Resuelve y descarta lo no público en el mismo paso: un DNS que cambie entre la
/// comprobación y la conexión no sirve de nada.
struct PublicOnly;

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|a| is_public(a.ip()))
                .collect();
            if found.is_empty() {
                return Err(Box::new(OutboundError::Forbidden) as _);
            }
            Ok(Box::new(found.into_iter()) as Addrs)
        })
    }
}

pub struct OutboundClient {
    client: reqwest::Client,
    allowed: Vec<Origin>,
}

impl OutboundClient {
    /// Solo `https://<host>:443` para los hosts dados.
    pub fn new(hosts: &[&str]) -> Result<Self, OutboundError> {
        let allowed = hosts
            .iter()
            .map(|host| Origin {
                https: true,
                host: host.to_ascii_lowercase(),
                port: 443,
            })
            .collect();
        Self::build(allowed, true)
    }

    /// Para pruebas contra un servidor simulado: un único destino `http` en *loopback*.
    /// Ninguna configuración de entorno llega hasta aquí.
    pub fn local_mock(address: SocketAddr) -> Result<Self, OutboundError> {
        if !address.ip().is_loopback() {
            return Err(OutboundError::Forbidden);
        }
        let origin = Origin {
            https: false,
            host: address.ip().to_string(),
            port: address.port(),
        };
        Self::build(vec![origin], false)
    }

    fn build(allowed: Vec<Origin>, https_only: bool) -> Result<Self, OutboundError> {
        let mut builder = reqwest::Client::builder()
            .redirect(redirect::Policy::none())
            .no_proxy()
            .https_only(https_only)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TOTAL_TIMEOUT);
        if https_only {
            builder = builder.dns_resolver(Arc::new(PublicOnly));
        }
        let client = builder.build().map_err(|_| OutboundError::Transport)?;
        Ok(Self { client, allowed })
    }

    /// Comprueba el destino sin conectarse.
    pub fn check(&self, url: &Url) -> Result<(), OutboundError> {
        let host = match url.host() {
            Some(Host::Domain(name)) => name.to_ascii_lowercase(),
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) => ip.to_string(),
            None => return Err(OutboundError::Forbidden),
        };
        let https = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return Err(OutboundError::Forbidden),
        };
        let port = url
            .port_or_known_default()
            .ok_or(OutboundError::Forbidden)?;
        let wanted = Origin { https, host, port };
        if url.username().is_empty() && url.password().is_none() && self.allowed.contains(&wanted) {
            Ok(())
        } else {
            Err(OutboundError::Forbidden)
        }
    }

    pub async fn send(
        &self,
        method: Method,
        url: Url,
        headers: HeaderMap,
        body: Option<Vec<u8>>,
    ) -> Result<OutboundResponse, OutboundError> {
        self.check(&url)?;
        let mut request = self.client.request(method, url).headers(headers);
        if let Some(body) = body {
            request = request.body(body);
        }
        let mut response = request.send().await.map_err(|_| OutboundError::Transport)?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| OutboundError::Transport)?
        {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(OutboundError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(OutboundResponse { status, body })
    }
}
