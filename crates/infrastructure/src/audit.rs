//! Auditoría *hash-chained* (SPEC §9). `audit_chain_heads FOR UPDATE` serializa los escritores
//! de cada `scope_key`, así la cadena no se bifurca.

use application::{InfraError, audit::AuditEntry, storage::StorageProvider};
use domain::TenantId;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use uuid::Uuid;

pub const GENESIS_HASH: [u8; 32] = [0; 32];

#[must_use]
pub fn scope_key(tenant: Option<TenantId>) -> String {
    tenant.map_or_else(|| "platform".to_owned(), |t| format!("tenant:{t}"))
}

/// Campos cubiertos por `entry_hash`, en el orden de la fórmula.
pub struct HashInput<'a> {
    pub prev_hash: &'a [u8],
    pub seq_num: i64,
    pub actor_type: &'a str,
    pub actor_id: Option<Uuid>,
    pub action: &'a str,
    pub resource_type: &'a str,
    pub resource_id: Option<Uuid>,
    pub metadata: &'a serde_json::Value,
    pub created_at: Timestamp,
    pub scope_key: &'a str,
    pub break_glass_grant_id: Option<Uuid>,
}

#[must_use]
pub fn entry_hash(input: &HashInput<'_>) -> [u8; 32] {
    let uuid = |id: Option<Uuid>| id.map(|u| u.as_bytes().to_vec()).unwrap_or_default();
    let metadata = input.metadata.to_string();
    let fields: [&[u8]; 11] = [
        input.prev_hash,
        &input.seq_num.to_be_bytes(),
        input.actor_type.as_bytes(),
        &uuid(input.actor_id),
        input.action.as_bytes(),
        input.resource_type.as_bytes(),
        &uuid(input.resource_id),
        metadata.as_bytes(),
        &input.created_at.as_microsecond().to_be_bytes(),
        input.scope_key.as_bytes(),
        &uuid(input.break_glass_grant_id),
    ];
    let mut hasher = Sha256::new();
    for field in fields {
        // Prefijo de longitud: ("ab","c") y ("a","bc") no pueden coincidir.
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Agrega un evento dentro de la transacción en curso, cuyo contexto RLS debe permitirlo.
/// Devuelve el `seq_num` asignado.
pub async fn append(conn: &mut PgConnection, entry: &AuditEntry) -> Result<i64, sqlx::Error> {
    let scope = scope_key(entry.tenant_id);
    let tenant = entry.tenant_id.map(TenantId::as_uuid);
    sqlx::query!(
        "INSERT INTO audit_chain_heads (scope_key, tenant_id, last_seq, last_hash, updated_at)
         VALUES ($1, $2, 0, $3, now()) ON CONFLICT (scope_key) DO NOTHING",
        scope,
        tenant,
        &GENESIS_HASH[..],
    )
    .execute(&mut *conn)
    .await?;
    let head = sqlx::query!(
        "SELECT last_seq, last_hash FROM audit_chain_heads WHERE scope_key = $1 FOR UPDATE",
        scope,
    )
    .fetch_one(&mut *conn)
    .await?;

    let seq_num = head.last_seq + 1;
    // PostgreSQL guarda microsegundos: el hash usa exactamente lo que quedará almacenado.
    let now = Timestamp::now().as_microsecond();
    let created_at =
        Timestamp::from_microsecond(now).map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
    let metadata = entry.metadata.to_value();
    let grant = entry.break_glass_grant_id.map(|g| g.as_uuid());
    let hash = entry_hash(&HashInput {
        prev_hash: &head.last_hash,
        seq_num,
        actor_type: entry.actor_type.as_str(),
        actor_id: entry.actor_id,
        action: entry.action,
        resource_type: entry.resource_type,
        resource_id: entry.resource_id,
        metadata: &metadata,
        created_at,
        scope_key: &scope,
        break_glass_grant_id: grant,
    });

    sqlx::query!(
        "INSERT INTO audit_events (id, scope_key, seq_num, tenant_id, actor_type, actor_id,
             break_glass_grant_id, action, resource_type, resource_id, metadata, prev_hash,
             entry_hash, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        Uuid::new_v4(),
        scope,
        seq_num,
        tenant,
        entry.actor_type.as_str(),
        entry.actor_id,
        grant,
        entry.action,
        entry.resource_type,
        entry.resource_id,
        metadata,
        head.last_hash,
        &hash[..],
        created_at.to_sqlx() as _,
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        "UPDATE audit_chain_heads SET last_seq = $2, last_hash = $3, updated_at = now()
          WHERE scope_key = $1",
        scope,
        seq_num,
        &hash[..],
    )
    .execute(&mut *conn)
    .await?;
    Ok(seq_num)
}

/// Primer defecto encontrado al recorrer una cadena.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainBreak {
    /// Falta (o sobra) un eslabón: `seq_num` no es correlativo desde 1.
    Gap { expected: i64, found: i64 },
    /// `prev_hash` no es el `entry_hash` del evento anterior.
    PrevHash { seq_num: i64 },
    /// El contenido no corresponde a su `entry_hash`.
    EntryHash { seq_num: i64 },
    /// El último evento no es el que registra `audit_chain_heads` (cola truncada).
    Head { expected: i64, found: i64 },
    /// El evento anclado fuera de la base ya no está o tiene otro hash.
    Anchor { seq_num: i64 },
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("scope_key inválido")]
    InvalidScope,
    #[error("error de base de datos")]
    Database(#[from] sqlx::Error),
    #[error("ancla de auditoría: {0}")]
    Anchor(InfraError),
}

/// Resultado de recorrer todas las cadenas.
#[derive(Debug, Default)]
pub struct AuditPass {
    pub intact: u64,
    pub broken: Vec<(String, ChainBreak)>,
}

const ANCHOR_BYTES: usize = 256;

/// Verifica cada cadena y publica su último hash fuera de la base (`audit-anchors/`). Quien
/// reescriba una cadena completa en PostgreSQL no puede cambiar el ancla ya publicada.
pub async fn verify_all<S: StorageProvider>(
    pool: &sqlx::PgPool,
    anchors: &S,
) -> Result<AuditPass, VerifyError> {
    let mut tx = pool.begin().await?;
    crate::db::Scope::System.apply(&mut tx).await?;
    let scopes = sqlx::query_scalar!(r#"SELECT app.audit_scopes() AS "scope!""#)
        .fetch_all(&mut *tx)
        .await?;
    drop(tx);
    let mut pass = AuditPass::default();
    for scope in scopes {
        let key = format!("audit-anchors/{}", scope.replace(':', "-"));
        let previous = anchors
            .get(&key, ANCHOR_BYTES)
            .await
            .map_err(VerifyError::Anchor)?
            .and_then(|bytes| {
                let text = String::from_utf8(bytes).ok()?;
                let (seq, hash) = text.split_once(':')?;
                Some((seq.parse::<i64>().ok()?, hash.to_owned()))
            });
        let anchored = previous.as_ref().map(|(seq, hash)| (*seq, hash.as_str()));
        match walk(pool, &scope, anchored).await? {
            Ok((seq, hash)) => {
                let hash: String = hash.iter().map(|b| format!("{b:02x}")).collect();
                // También al registro del sistema, que sale del servidor con los demás logs.
                tracing::info!(%scope, seq, %hash, "ancla de auditoría");
                anchors
                    .put(&key, "text/plain", format!("{seq}:{hash}").into_bytes())
                    .await
                    .map_err(VerifyError::Anchor)?;
                pass.intact += 1;
            }
            // El ancla anterior se conserva como evidencia.
            Err(defect) => pass.broken.push((scope, defect)),
        }
    }
    Ok(pass)
}

const PAGE: i64 = 500;

/// JSONB no conserva el orden de las claves; el hash se calculó con ellas ordenadas.
fn canonical(metadata: serde_json::Value) -> serde_json::Value {
    match metadata {
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.into_iter()
                .collect::<std::collections::BTreeMap<_, _>>()
                .into_iter()
                .collect(),
        ),
        other => other,
    }
}

/// Recorre `audit_events` de `scope_key` por `seq_num` sobre una misma foto de la base.
/// `Ok(Ok(n))` = cadena íntegra de `n` eventos.
pub async fn verify_audit_chain(
    pool: &sqlx::PgPool,
    scope_key: &str,
) -> Result<Result<i64, ChainBreak>, VerifyError> {
    Ok(walk(pool, scope_key, None).await?.map(|(seq, _)| seq))
}

/// `anchored` es el `(seq_num, entry_hash en hexadecimal)` publicado antes.
async fn walk(
    pool: &sqlx::PgPool,
    scope_key: &str,
    anchored: Option<(i64, &str)>,
) -> Result<Result<(i64, Vec<u8>), ChainBreak>, VerifyError> {
    let tenant = match scope_key.strip_prefix("tenant:") {
        Some(id) => Some(Uuid::try_parse(id).map_err(|_| VerifyError::InvalidScope)?),
        None if scope_key == "platform" => None,
        None => return Err(VerifyError::InvalidScope),
    };
    let mut tx = pool.begin().await?;
    sqlx::query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    match tenant {
        Some(id) => {
            crate::db::Scope::Worker {
                tenant_id: TenantId::from_uuid(id),
            }
            .apply(&mut tx)
            .await?;
        }
        None => {
            sqlx::query!("SELECT set_config('app.scope', 'platform', true)")
                .fetch_one(&mut *tx)
                .await?;
        }
    }

    let mut last_seq = 0_i64;
    let mut last_hash = GENESIS_HASH.to_vec();
    loop {
        let page = sqlx::query!(
            r#"SELECT seq_num, actor_type, actor_id, break_glass_grant_id, action, resource_type,
                      resource_id, metadata, prev_hash, entry_hash,
                      created_at AS "created_at: jiff_sqlx::Timestamp"
                 FROM audit_events WHERE scope_key = $1 AND seq_num > $2
                ORDER BY seq_num LIMIT $3"#,
            scope_key,
            last_seq,
            PAGE,
        )
        .fetch_all(&mut *tx)
        .await?;
        if page.is_empty() {
            break;
        }
        for event in page {
            let expected = last_seq + 1;
            if event.seq_num != expected {
                return Ok(Err(ChainBreak::Gap {
                    expected,
                    found: event.seq_num,
                }));
            }
            let seq_num = event.seq_num;
            if event.prev_hash != last_hash {
                return Ok(Err(ChainBreak::PrevHash { seq_num }));
            }
            let metadata = canonical(event.metadata);
            let hash = entry_hash(&HashInput {
                prev_hash: &event.prev_hash,
                seq_num,
                actor_type: &event.actor_type,
                actor_id: event.actor_id,
                action: &event.action,
                resource_type: &event.resource_type,
                resource_id: event.resource_id,
                metadata: &metadata,
                created_at: event.created_at.to_jiff(),
                scope_key,
                break_glass_grant_id: event.break_glass_grant_id,
            });
            if event.entry_hash != hash {
                return Ok(Err(ChainBreak::EntryHash { seq_num }));
            }
            last_seq = seq_num;
            last_hash = event.entry_hash;
            if let Some((_, expected)) = anchored.filter(|(seq, _)| *seq == seq_num) {
                let found: String = last_hash.iter().map(|b| format!("{b:02x}")).collect();
                if found != expected {
                    return Ok(Err(ChainBreak::Anchor { seq_num }));
                }
            }
        }
    }

    if let Some((seq_num, _)) = anchored.filter(|(seq, _)| *seq > last_seq) {
        return Ok(Err(ChainBreak::Anchor { seq_num }));
    }
    let head = sqlx::query!(
        "SELECT last_seq, last_hash FROM audit_chain_heads WHERE scope_key = $1",
        scope_key,
    )
    .fetch_optional(&mut *tx)
    .await?;
    let (head_seq, head_hash) =
        head.map_or_else(|| (0, GENESIS_HASH.to_vec()), |h| (h.last_seq, h.last_hash));
    Ok(if head_seq == last_seq && head_hash == last_hash {
        Ok((last_seq, last_hash))
    } else {
        Err(ChainBreak::Head {
            expected: head_seq,
            found: last_seq,
        })
    })
}
