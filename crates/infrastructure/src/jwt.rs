//! *Access tokens* EdDSA (Ed25519) con `kid` (SPEC §4.2). Ningún otro algoritmo se acepta.

use std::collections::HashMap;

use application::{
    InfraError,
    ports::{IssuedToken, Principal, StaffContext},
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use domain::{
    AccountId, MemberId, SessionId, TenantId,
    rbac::Role,
    types::{Audience, AuthMethod},
};
use jiff::Timestamp;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MIN_TTL_SECS: u64 = 600;
pub const MAX_TTL_SECS: u64 = 900;
const LEEWAY_SECS: u64 = 5;

/// Claims exactos de SPEC §4.2: sin PII; cualquier otro campo invalida el token.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    sub: Uuid,
    iss: String,
    aud: String,
    jti: Uuid,
    sid: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    tid: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mid: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    can_approve: Option<bool>,
    acct_ver: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    mbr_ver: Option<i32>,
    amr: Vec<String>,
    auth_time: i64,
    iat: i64,
    exp: i64,
}

fn fail(code: &str) -> InfraError {
    InfraError(format!("jwt_{code}"))
}

pub struct JwtKeys {
    kid: String,
    signing: EncodingKey,
    public: [u8; 32],
    verifying: HashMap<String, DecodingKey>,
    issuer: String,
    ttl_secs: u64,
}

impl JwtKeys {
    /// `private_pem`: PKCS#8 Ed25519 (`openssl genpkey -algorithm ed25519`).
    pub fn new(
        private_pem: &[u8],
        kid: String,
        issuer: String,
        ttl_secs: u64,
    ) -> Result<Self, InfraError> {
        let signing = EncodingKey::from_ed_pem(private_pem).map_err(|_| fail("private_key"))?;
        let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(signing.as_bytes())
            .map_err(|_| fail("private_key"))?;
        let public: [u8; 32] = pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| fail("public_key"))?;
        let verifying = HashMap::from([(kid.clone(), DecodingKey::from_ed_der(&public))]);
        Ok(Self {
            kid,
            signing,
            public,
            verifying,
            issuer,
            ttl_secs: ttl_secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS),
        })
    }

    /// Clave pública de una firma anterior, aceptada mientras dure la rotación.
    #[must_use]
    pub fn with_previous_key(mut self, kid: String, public: &[u8; 32]) -> Self {
        if kid != self.kid {
            self.verifying.insert(kid, DecodingKey::from_ed_der(public));
        }
        self
    }

    #[must_use]
    pub const fn public_key(&self) -> &[u8; 32] {
        &self.public
    }

    pub fn issue(&self, principal: &Principal) -> Result<IssuedToken, InfraError> {
        let iat = Timestamp::now().as_second();
        let ttl = i64::try_from(self.ttl_secs).map_err(|_| fail("ttl"))?;
        let staff = principal.staff;
        let claims = Claims {
            sub: principal.account_id.as_uuid(),
            iss: self.issuer.clone(),
            aud: principal.audience.as_str().to_owned(),
            jti: Uuid::new_v4(),
            sid: principal.session_id.as_uuid(),
            tid: staff.map(|s| s.tenant_id.as_uuid()),
            mid: staff.map(|s| s.member_id.as_uuid()),
            role: staff.map(|s| s.role.as_str().to_owned()),
            can_approve: staff.map(|s| s.can_approve),
            acct_ver: principal.account_version,
            mbr_ver: staff.map(|s| s.member_version),
            amr: principal
                .amr
                .iter()
                .map(|m| m.as_str().to_owned())
                .collect(),
            auth_time: principal.auth_time.as_second(),
            iat,
            exp: iat + ttl,
        };
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(self.kid.clone());
        let token =
            jsonwebtoken::encode(&header, &claims, &self.signing).map_err(|_| fail("encode"))?;
        Ok(IssuedToken {
            token,
            expires_in_secs: self.ttl_secs,
        })
    }

    #[must_use]
    pub fn verify(&self, token: &str) -> Option<Principal> {
        // `none` ni siquiera se deserializa; HS*/RS* se descartan antes de elegir clave.
        let header = jsonwebtoken::decode_header(token).ok()?;
        if header.alg != Algorithm::EdDSA {
            return None;
        }
        let key = self.verifying.get(header.kid.as_deref()?)?;
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.leeway = LEEWAY_SECS;
        validation.set_issuer(&[&self.issuer]);
        let audiences: Vec<&str> = Audience::ALL.iter().map(|a| a.as_str()).collect();
        validation.set_audience(&audiences);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        let claims = jsonwebtoken::decode::<Claims>(token, key, &validation)
            .ok()?
            .claims;

        let audience: Audience = claims.aud.parse().ok()?;
        let staff = match (
            audience,
            claims.tid,
            claims.mid,
            claims.role,
            claims.can_approve,
            claims.mbr_ver,
        ) {
            (Audience::Staff, Some(tid), Some(mid), Some(role), Some(can_approve), Some(ver)) => {
                Some(StaffContext {
                    tenant_id: TenantId::from_uuid(tid),
                    member_id: MemberId::from_uuid(mid),
                    role: role.parse::<Role>().ok()?,
                    can_approve,
                    member_version: ver,
                })
            }
            (Audience::Customer | Audience::PlatformAdmin, None, None, None, None, None) => None,
            _ => return None,
        };
        let amr = claims
            .amr
            .iter()
            .map(|m| m.parse::<AuthMethod>().ok())
            .collect::<Option<Vec<_>>>()?;
        Some(Principal {
            account_id: AccountId::from_uuid(claims.sub),
            session_id: SessionId::from_uuid(claims.sid),
            audience,
            staff,
            account_version: claims.acct_ver,
            amr,
            auth_time: Timestamp::from_second(claims.auth_time).ok()?,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use aws_lc_rs::hmac;
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use domain::{AccountId, SessionId};

    use super::*;

    /// El ataque conocido: firmar con HS256 usando la clave pública como secreto.
    #[test]
    fn the_public_key_is_not_an_hmac_secret() {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(pkcs8.as_ref())
        );
        let keys = JwtKeys::new(pem.as_bytes(), "k".into(), "https://x.test".into(), 900).unwrap();
        let principal = Principal {
            account_id: AccountId::random(),
            session_id: SessionId::random(),
            audience: Audience::Customer,
            account_version: 1,
            staff: None,
            amr: vec![AuthMethod::Pwd],
            auth_time: Timestamp::now(),
        };
        let token = keys.issue(&principal).unwrap().token;
        assert!(keys.verify(&token).is_some());

        let payload = token.split('.').nth(1).unwrap();
        for alg in ["HS256", "EdDSA"] {
            let header = format!(r#"{{"alg":"{alg}","typ":"JWT","kid":"k"}}"#);
            let input = format!("{}.{payload}", URL_SAFE_NO_PAD.encode(header));
            let secret = hmac::Key::new(hmac::HMAC_SHA256, keys.public_key());
            let mac = hmac::sign(&secret, input.as_bytes());
            let forged = format!("{input}.{}", URL_SAFE_NO_PAD.encode(mac.as_ref()));
            assert!(keys.verify(&forged).is_none(), "{alg}");
        }
    }
}
