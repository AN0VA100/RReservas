//! Auditoría *hash-chained* (SPEC §9). `audit_chain_heads FOR UPDATE` serializa los escritores
//! de cada `scope_key`, así la cadena no se bifurca.

use application::audit::AuditEntry;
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
