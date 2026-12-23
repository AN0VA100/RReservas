//! Rotación de la KEK (SPEC §4.1): vuelve a envolver las DEKs hechas con una versión anterior.
//! Los datos cifrados no se tocan. Una clave destruida no tiene nada que envolver.

use application::{
    InfraError,
    audit::{AuditEntry, AuditMetadata},
    ports::WrappedKey,
};
use domain::{EncryptionKeyId, types::ActorType};
use sqlx::PgPool;

use crate::{
    audit,
    crypto::EnvelopeCrypto,
    db::{Scope, ScopedTx},
    db_error,
};

const BATCH: i64 = 200;

/// Cantidad de claves reenvueltas. Se puede interrumpir y repetir: avanza por lotes.
pub async fn rewrap_all(pool: &PgPool, crypto: &EnvelopeCrypto) -> Result<u64, InfraError> {
    let db = |e: sqlx::Error| db_error(&e);
    let mut total = 0u64;
    loop {
        let mut tx = ScopedTx::begin(pool, Scope::System).await.map_err(db)?;
        let rows = sqlx::query!(
            "SELECT id, scope_type, scope_id, kek_version, algorithm, wrapped_dek
               FROM encryption_keys
              WHERE wrapped_dek IS NOT NULL AND kek_version <> $1
              ORDER BY id LIMIT $2 FOR UPDATE",
            crypto.current_version(),
            BATCH,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        if rows.is_empty() {
            return Ok(total);
        }
        let count = rows.len();
        for row in rows {
            let old = WrappedKey {
                id: EncryptionKeyId::from_uuid(row.id),
                scope: row
                    .scope_type
                    .parse()
                    .map_err(|_| InfraError("corrupt_key_scope".to_owned()))?,
                scope_id: row.scope_id,
                kek_version: row.kek_version,
                algorithm: row.algorithm,
                wrapped: row.wrapped_dek,
            };
            let new = crypto.rewrap(&old)?;
            sqlx::query!(
                "UPDATE encryption_keys SET wrapped_dek = $2, kek_version = $3 WHERE id = $1",
                row.id,
                new.wrapped,
                new.kek_version,
            )
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        let metadata = AuditMetadata::default()
            .with("count", count as u64)
            .and_then(|m| m.with("kek_version", crypto.current_version()))
            .map_err(|_| InfraError("audit_metadata".to_owned()))?;
        audit::append(
            &mut tx,
            &AuditEntry {
                tenant_id: None,
                actor_type: ActorType::System,
                actor_id: None,
                break_glass_grant_id: None,
                action: "encryption.rewrap",
                resource_type: "encryption_key",
                resource_id: None,
                metadata,
            },
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        total += count as u64;
    }
}
