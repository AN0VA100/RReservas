//! [`AuthStore`] sobre PostgreSQL más el estado efímero en memoria (`moka`).

use std::time::Duration;

use application::{
    InfraError,
    audit::{AuditEntry, AuditMetadata},
    outbox::NewJob,
    ports::{
        AccountMail, AccountMailJob, AccountRecord, AuthStore, BlindHash, Credentials, Membership,
        NewAccount, NewSession, NextRefresh, PendingLogin, Principal, Rotation, SecondFactors,
        StaffContext, StoredPasskey, TotpFactor, WrappedKey,
    },
};
use domain::{
    AccountId, CustomerId, EncryptionKeyId, MemberId, SessionId, TenantId,
    rbac::Role,
    types::{ActorType, Audience, AuthMethod, KeyScope},
};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use moka::future::Cache;
use sqlx::{PgConnection, PgPool};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{
    audit,
    db::{Scope, ScopedTx},
    db_error,
    outbox_store::enqueue,
};

/// TTL máximo del caché de versiones (SPEC §4.4).
pub const VERSION_CACHE_TTL: Duration = Duration::from_secs(30);
const PENDING_LOGIN_TTL: Duration = Duration::from_secs(300);
/// Un código TOTP es válido ±1 paso de 30 s.
const TOTP_REPLAY_TTL: Duration = Duration::from_secs(120);
const ATTEMPT_WINDOW: Duration = Duration::from_secs(900);
const CAPACITY: u64 = 10_000;
const JOB_ACCOUNT_EMAIL: &str = "account.email";
/// Contraseñas erradas antes de empezar a esperar.
const FREE_ATTEMPTS: i32 = 5;
/// Espera máxima entre intentos. No es un bloqueo: así nadie deja fuera a otra persona.
const MAX_LOGIN_WAIT_SECS: f64 = 300.0;

/// Lo vigente en la base para una sesión.
#[derive(Clone)]
struct SecurityState {
    account_version: i32,
    session_live: bool,
    audience: String,
    staff: Option<(TenantId, MemberId, String, bool, i32)>,
}

impl SecurityState {
    fn matches(&self, principal: &Principal) -> bool {
        let staff_matches = match (principal.staff, &self.staff) {
            (None, None) => true,
            (Some(claim), Some((tenant, member, role, can_approve, version))) => {
                claim.tenant_id == *tenant
                    && claim.member_id == *member
                    && claim.role.as_str() == role
                    && claim.can_approve == *can_approve
                    && claim.member_version == *version
            }
            _ => false,
        };
        self.session_live
            && self.account_version == principal.account_version
            && self.audience == principal.audience.as_str()
            && staff_matches
    }
}

fn cache<K, V>(ttl: Duration) -> Cache<K, V>
where
    K: std::hash::Hash + Eq + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    Cache::builder()
        .max_capacity(CAPACITY)
        .time_to_live(ttl)
        .build()
}

pub struct PgAuthStore {
    pool: PgPool,
    versions: Cache<(AccountId, SessionId), SecurityState>,
    pending: Cache<[u8; 32], PendingLogin>,
    used_totp: Cache<(AccountId, u64), ()>,
    attempts: Cache<AccountId, u32>,
}

fn corrupt(what: &str) -> InfraError {
    InfraError(format!("corrupt_{what}"))
}

fn to_bytes32(value: &[u8]) -> Result<[u8; 32], InfraError> {
    value.try_into().map_err(|_| corrupt("hash"))
}

/// Serializa todo cambio sobre una familia: sin esto, una rotación concurrente podría insertar
/// un token que la revocación no alcanza a ver.
async fn lock_family(conn: &mut PgConnection, family: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 0))::text",
        family,
    )
    .fetch_one(conn)
    .await?;
    Ok(())
}

async fn family_of(conn: &mut PgConnection, hash: &[u8]) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar!(
        "SELECT family_id FROM auth_sessions WHERE refresh_token_hash = $1",
        hash,
    )
    .fetch_optional(conn)
    .await
}

async fn revoke_family(conn: &mut PgConnection, family: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "UPDATE auth_sessions SET revoked_at = now()
          WHERE family_id = $1 AND revoked_at IS NULL",
        family,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Membresías activas visibles para la propia cuenta.
async fn active_memberships(
    conn: &mut PgConnection,
    account: AccountId,
    tenant: Option<TenantId>,
) -> Result<Vec<Membership>, sqlx::Error> {
    let rows = sqlx::query!(
        "SELECT id, tenant_id, role, can_approve, auth_version FROM tenant_members
          WHERE account_id = $1 AND status = 'active' AND ($2::uuid IS NULL OR tenant_id = $2)
          ORDER BY created_at",
        account.as_uuid(),
        tenant.map(TenantId::as_uuid),
    )
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        // Un rol desconocido no concede nada.
        .filter_map(|r| {
            Some(Membership {
                context: StaffContext {
                    tenant_id: TenantId::from_uuid(r.tenant_id),
                    member_id: MemberId::from_uuid(r.id),
                    role: r.role.parse::<Role>().ok()?,
                    can_approve: r.can_approve,
                    member_version: r.auth_version,
                },
            })
        })
        .collect())
}

async fn platform_admin_active(
    conn: &mut PgConnection,
    account: AccountId,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM platform_admins
            WHERE account_id = $1 AND status = 'active') AS "active!""#,
        account.as_uuid(),
    )
    .fetch_one(conn)
    .await
}

struct SessionRow {
    id: Uuid,
    account_id: AccountId,
    family_id: Uuid,
    audience: Audience,
    active_tenant_id: Option<TenantId>,
    amr: Vec<AuthMethod>,
    auth_time: Timestamp,
    expires_at: Timestamp,
    user_agent_hash: Option<Vec<u8>>,
    spent: bool,
}

async fn lock_session(
    conn: &mut PgConnection,
    hash: &[u8],
) -> Result<Option<SessionRow>, InfraError> {
    let row = sqlx::query!(
        r#"SELECT id, account_id, family_id, audience, active_tenant_id, amr,
                  auth_time AS "auth_time: jiff_sqlx::Timestamp",
                  expires_at AS "expires_at: jiff_sqlx::Timestamp",
                  user_agent_hash,
                  (rotated_at IS NOT NULL OR revoked_at IS NOT NULL) AS "spent!"
             FROM auth_sessions WHERE refresh_token_hash = $1 FOR UPDATE"#,
        hash,
    )
    .fetch_optional(conn)
    .await
    .map_err(|e| db_error(&e))?;
    row.map(|r| {
        Ok(SessionRow {
            id: r.id,
            account_id: AccountId::from_uuid(r.account_id),
            family_id: r.family_id,
            audience: r.audience.parse().map_err(|_| corrupt("audience"))?,
            active_tenant_id: r.active_tenant_id.map(TenantId::from_uuid),
            amr: parse_amr(&r.amr)?,
            auth_time: r.auth_time.to_jiff(),
            expires_at: r.expires_at.to_jiff(),
            user_agent_hash: r.user_agent_hash,
            spent: r.spent,
        })
    })
    .transpose()
}

fn parse_amr(values: &[String]) -> Result<Vec<AuthMethod>, InfraError> {
    values
        .iter()
        .map(|v| v.parse().map_err(|_| corrupt("amr")))
        .collect()
}

fn amr_text(amr: &[AuthMethod]) -> Vec<String> {
    amr.iter().map(|m| m.as_str().to_owned()).collect()
}

async fn insert_session(conn: &mut PgConnection, session: &NewSession) -> Result<(), sqlx::Error> {
    let p = &session.principal;
    sqlx::query!(
        "INSERT INTO auth_sessions (id, account_id, family_id, refresh_token_hash, audience,
             active_tenant_id, user_agent_hash, amr, auth_time, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        p.session_id.as_uuid(),
        p.account_id.as_uuid(),
        session.family_id,
        &session.refresh_hash[..],
        p.audience.as_str(),
        p.staff.map(|s| s.tenant_id.as_uuid()),
        session.user_agent_hash.map(|h| h.to_vec()),
        &amr_text(&p.amr),
        p.auth_time.to_sqlx() as _,
        session.expires_at.to_sqlx() as _,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// A lo más un correo por tipo y cuenta en cada tramo de 5 minutos.
async fn insert_account_mail(
    conn: &mut PgConnection,
    account: AccountId,
    kind: AccountMail,
) -> Result<(), sqlx::Error> {
    let slot = Timestamp::now().as_second() / 300;
    let job = NewJob {
        job_type: JOB_ACCOUNT_EMAIL,
        dedupe_key: format!("{JOB_ACCOUNT_EMAIL}:{}:{account}:{slot}", kind.as_str()),
        payload: serde_json::json!({ "id": account.as_uuid(), "kind": kind.as_str() }),
        run_at: None,
    };
    enqueue(conn, None, &job).await?;
    Ok(())
}

/// Consume un enlace vigente de una cuenta activa, junto con los demás del mismo tipo. Devuelve
/// la cuenta y si su correo ya estaba verificado.
async fn use_token(
    conn: &mut PgConnection,
    hash: [u8; 32],
    kind: AccountMail,
) -> Result<Option<(AccountId, bool)>, sqlx::Error> {
    let found = sqlx::query!(
        r#"SELECT a.id, a.email_verified_at IS NOT NULL AS "verified!"
             FROM account_tokens t JOIN accounts a ON a.id = t.account_id
            WHERE t.token_hash = $1 AND t.purpose = $2 AND t.used_at IS NULL
              AND t.expires_at > now() AND a.status = 'active'
              FOR UPDATE"#,
        &hash[..],
        kind.as_str(),
    )
    .fetch_optional(&mut *conn)
    .await?;
    let Some(found) = found else {
        return Ok(None);
    };
    sqlx::query!(
        "UPDATE account_tokens SET used_at = now()
          WHERE account_id = $1 AND purpose = $2 AND used_at IS NULL",
        found.id,
        kind.as_str(),
    )
    .execute(conn)
    .await?;
    Ok(Some((AccountId::from_uuid(found.id), found.verified)))
}

async fn replace_password(
    conn: &mut PgConnection,
    account: AccountId,
    hash: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "INSERT INTO password_credentials (account_id, password_hash) VALUES ($1, $2)
         ON CONFLICT (account_id) DO UPDATE
            SET password_hash = EXCLUDED.password_hash, updated_at = now()",
        account.as_uuid(),
        hash,
    )
    .execute(conn)
    .await?;
    Ok(())
}

async fn append_account_event(
    conn: &mut PgConnection,
    account: AccountId,
    action: &'static str,
) -> Result<(), InfraError> {
    let entry = AuditEntry {
        tenant_id: None,
        actor_type: ActorType::Account,
        actor_id: Some(account.as_uuid()),
        break_glass_grant_id: None,
        action,
        resource_type: "account",
        resource_id: Some(account.as_uuid()),
        metadata: AuditMetadata::default(),
    };
    audit::append(conn, &entry)
        .await
        .map(|_| ())
        .map_err(|e| db_error(&e))
}

/// Invalida todo lo emitido: los *access tokens* por versión y los refresh por revocación.
async fn close_sessions(
    conn: &mut PgConnection,
    account: AccountId,
    action: &'static str,
) -> Result<(), InfraError> {
    let db = |e: sqlx::Error| db_error(&e);
    Scope::Platform {
        account_id: account,
    }
    .apply(conn)
    .await
    .map_err(db)?;
    // La fila de la cuenta primero: una rotación en curso lee aquí la versión vigente.
    sqlx::query!(
        "UPDATE accounts SET auth_version = auth_version + 1, updated_at = now() WHERE id = $1",
        account.as_uuid(),
    )
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    let families = sqlx::query_scalar!(
        "SELECT DISTINCT family_id FROM auth_sessions
          WHERE account_id = $1 AND revoked_at IS NULL ORDER BY family_id",
        account.as_uuid(),
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    for family in families {
        lock_family(conn, family).await.map_err(db)?;
        revoke_family(conn, family).await.map_err(db)?;
    }
    append_account_event(conn, account, action).await
}

impl PgAuthStore {
    pub fn new(pool: PgPool) -> Self {
        Self::with_version_ttl(pool, VERSION_CACHE_TTL)
    }

    /// El TTL nunca supera [`VERSION_CACHE_TTL`].
    pub fn with_version_ttl(pool: PgPool, ttl: Duration) -> Self {
        Self {
            pool,
            versions: cache(ttl.min(VERSION_CACHE_TTL)),
            pending: cache(PENDING_LOGIN_TTL),
            used_totp: cache(TOTP_REPLAY_TTL),
            attempts: cache(ATTEMPT_WINDOW),
        }
    }

    async fn begin(&self, scope: Scope) -> Result<ScopedTx, InfraError> {
        ScopedTx::begin(&self.pool, scope)
            .await
            .map_err(|e| db_error(&e))
    }

    async fn security_state(&self, p: &Principal) -> Result<Option<SecurityState>, InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let scope = match p.staff {
            Some(s) => Scope::Tenant {
                tenant_id: s.tenant_id,
                account_id: p.account_id,
                member_id: s.member_id,
                role: s.role,
                can_approve: s.can_approve,
            },
            None => Scope::Identity {
                account_id: p.account_id,
            },
        };
        let mut tx = self.begin(scope).await?;
        let row = sqlx::query!(
            r#"SELECT a.auth_version, s.audience,
                      (a.status = 'active' AND s.revoked_at IS NULL AND s.expires_at > now()
                       AND (s.audience <> 'platform_admin' OR EXISTS (
                            SELECT 1 FROM platform_admins p
                             WHERE p.account_id = a.id AND p.status = 'active'))) AS "live!"
                 FROM accounts a JOIN auth_sessions s ON s.account_id = a.id
                WHERE a.id = $1 AND s.id = $2"#,
            p.account_id.as_uuid(),
            p.session_id.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let staff = match p.staff {
            Some(claim) => active_memberships(&mut tx, p.account_id, Some(claim.tenant_id))
                .await
                .map_err(db)?
                .first()
                .map(|m| {
                    let c = m.context;
                    (
                        c.tenant_id,
                        c.member_id,
                        c.role.as_str().to_owned(),
                        c.can_approve,
                        c.member_version,
                    )
                }),
            None => None,
        };
        Ok(Some(SecurityState {
            account_version: row.auth_version,
            session_live: row.live,
            audience: row.audience,
            staff,
        }))
    }
}

impl AuthStore for PgAuthStore {
    async fn create_account(&self, account: NewAccount) -> Result<bool, InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let id = account.account_id;
        let customer = CustomerId::random();
        let mut tx = self
            .begin(Scope::Customer {
                account_id: id,
                customer_id: customer,
            })
            .await?;
        let key = &account.key;
        sqlx::query!(
            "INSERT INTO encryption_keys (id, scope_type, scope_id, kek_version, wrapped_dek,
                 algorithm) VALUES ($1, $2, $3, $4, $5, $6)",
            key.id.as_uuid(),
            key.scope.as_str(),
            key.scope_id,
            key.kek_version,
            key.wrapped,
            key.algorithm,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        // Un teléfono sin verificar no puede impedir el registro de otra persona.
        let phone_bidx = account.phone_bidx.map(|b| b.0.to_vec());
        let phone_taken = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM accounts WHERE phone_bidx = $1) AS "taken!""#,
            phone_bidx,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        let (phone_enc, phone_bidx) = if phone_taken {
            (None, None)
        } else {
            (account.phone_enc, phone_bidx)
        };
        let inserted = sqlx::query!(
            "INSERT INTO accounts (id, key_id, email_enc, email_bidx, phone_e164_enc,
                 phone_bidx, status)
             VALUES ($1, $2, $3, $4, $5, $6, 'active') ON CONFLICT DO NOTHING",
            id.as_uuid(),
            key.id.as_uuid(),
            account.email_enc,
            &account.email_bidx.0[..],
            phone_enc,
            phone_bidx,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        if inserted == 0 {
            // La transacción se revierte al soltarla: tampoco queda la DEK.
            return Ok(false);
        }
        sqlx::query!(
            "INSERT INTO password_credentials (account_id, password_hash) VALUES ($1, $2)",
            id.as_uuid(),
            account.password_hash,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        sqlx::query!(
            "INSERT INTO customers (id, account_id, key_id, full_name_enc)
             VALUES ($1, $2, $3, $4)",
            customer.as_uuid(),
            id.as_uuid(),
            key.id.as_uuid(),
            account.full_name_enc,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        insert_account_mail(&mut tx, id, AccountMail::VerifyEmail)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(true)
    }

    async fn queue_account_mail(
        &self,
        email: BlindHash,
        kind: AccountMail,
    ) -> Result<(), InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let mut tx = self.begin(Scope::System).await?;
        let account = sqlx::query_scalar!(
            "SELECT id FROM accounts WHERE email_bidx = $1 AND status = 'active'",
            &email.0[..],
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if let Some(account) = account {
            insert_account_mail(&mut tx, AccountId::from_uuid(account), kind)
                .await
                .map_err(db)?;
        }
        tx.commit().await.map_err(db)
    }

    async fn claim_account_mail(&self, worker: &str) -> Result<Option<AccountMailJob>, InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let mut tx = self.begin(Scope::System).await?;
        let row = sqlx::query!(
            "UPDATE outbox_jobs SET status = 'processing', attempts = attempts + 1,
                    locked_at = now(), locked_by = $2, updated_at = now()
              WHERE id = (SELECT id FROM outbox_jobs
                           WHERE tenant_id IS NULL AND job_type = $1
                             AND ((status = 'pending' AND run_at <= now())
                                  OR (status = 'processing' AND attempts < max_attempts
                                      AND locked_at < now() - interval '5 minutes'))
                           ORDER BY run_at LIMIT 1 FOR UPDATE SKIP LOCKED)
          RETURNING id, payload, attempts, max_attempts",
            JOB_ACCOUNT_EMAIL,
            worker,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        row.map(|r| {
            let text = |key: &str| r.payload.get(key).and_then(serde_json::Value::as_str);
            Ok(AccountMailJob {
                id: r.id,
                account_id: text("id")
                    .and_then(|v| Uuid::try_parse(v).ok())
                    .map(AccountId::from_uuid)
                    .ok_or_else(|| corrupt("payload"))?,
                kind: text("kind")
                    .and_then(AccountMail::parse)
                    .ok_or_else(|| corrupt("payload"))?,
                attempts: u32::try_from(r.attempts).map_err(|_| corrupt("integer"))?,
                max_attempts: u32::try_from(r.max_attempts).map_err(|_| corrupt("integer"))?,
            })
        })
        .transpose()
    }

    async fn finish_account_mail(
        &self,
        job: Uuid,
        worker: &str,
        error: Option<&str>,
        retry_in: Option<jiff::SignedDuration>,
    ) -> Result<(), InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let status = match (error, retry_in) {
            (None, _) => "done",
            (Some(_), Some(_)) => "pending",
            (Some(_), None) => "dead_letter",
        };
        let mut tx = self.begin(Scope::System).await?;
        sqlx::query!(
            "UPDATE outbox_jobs
                SET status = $3, last_error = $4, locked_at = NULL, locked_by = NULL,
                    run_at = now() + make_interval(secs => $5), updated_at = now()
              WHERE id = $1 AND locked_by = $2 AND status = 'processing'",
            job,
            worker,
            status,
            error,
            retry_in.map_or(0.0, |d| d.as_secs_f64()),
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)
    }

    async fn save_account_token(
        &self,
        account: AccountId,
        kind: AccountMail,
        hash: [u8; 32],
        expires_at: Timestamp,
    ) -> Result<(), InfraError> {
        sqlx::query!(
            "INSERT INTO account_tokens (id, account_id, purpose, token_hash, expires_at)
             VALUES ($1, $2, $3, $4, $5)",
            Uuid::new_v4(),
            account.as_uuid(),
            kind.as_str(),
            &hash[..],
            expires_at.to_sqlx() as _,
        )
        .execute(&self.pool)
        .await
        .map_err(|e| db_error(&e))?;
        Ok(())
    }

    async fn verify_email(&self, token: [u8; 32]) -> Result<bool, InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let mut tx = self.pool.begin().await.map_err(db)?;
        let Some((account, _)) = use_token(&mut tx, token, AccountMail::VerifyEmail)
            .await
            .map_err(db)?
        else {
            return Ok(false);
        };
        Scope::Platform {
            account_id: account,
        }
        .apply(&mut tx)
        .await
        .map_err(db)?;
        sqlx::query!(
            "UPDATE accounts SET email_verified_at = COALESCE(email_verified_at, now()),
                    updated_at = now() WHERE id = $1",
            account.as_uuid(),
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        append_account_event(&mut tx, account, "auth.email_verified").await?;
        tx.commit().await.map_err(db)?;
        Ok(true)
    }

    async fn reset_password(
        &self,
        token: [u8; 32],
        password_hash: String,
    ) -> Result<bool, InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let mut tx = self.pool.begin().await.map_err(db)?;
        let Some((account, verified)) = use_token(&mut tx, token, AccountMail::ResetPassword)
            .await
            .map_err(db)?
        else {
            return Ok(false);
        };
        if !verified {
            for statement in [
                sqlx::query!(
                    "DELETE FROM mfa_factors WHERE account_id = $1",
                    account.as_uuid()
                ),
                sqlx::query!(
                    "DELETE FROM passkey_credentials WHERE account_id = $1",
                    account.as_uuid()
                ),
            ] {
                statement.execute(&mut *tx).await.map_err(db)?;
            }
        }
        sqlx::query!(
            "UPDATE accounts SET email_verified_at = COALESCE(email_verified_at, now())
              WHERE id = $1",
            account.as_uuid(),
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        sqlx::query!(
            "DELETE FROM login_throttles
              WHERE email_bidx = (SELECT email_bidx FROM accounts WHERE id = $1)",
            account.as_uuid(),
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        replace_password(&mut tx, account, &password_hash)
            .await
            .map_err(db)?;
        close_sessions(&mut tx, account, "auth.password_reset").await?;
        tx.commit().await.map_err(db)?;
        self.versions.invalidate_all();
        Ok(true)
    }

    async fn password_hash(&self, account: AccountId) -> Result<Option<String>, InfraError> {
        sqlx::query_scalar!(
            "SELECT password_hash FROM password_credentials WHERE account_id = $1",
            account.as_uuid(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| db_error(&e))
    }

    async fn change_password(
        &self,
        account: AccountId,
        password_hash: String,
    ) -> Result<(), InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let mut tx = self.pool.begin().await.map_err(db)?;
        replace_password(&mut tx, account, &password_hash)
            .await
            .map_err(db)?;
        close_sessions(&mut tx, account, "auth.password_changed").await?;
        tx.commit().await.map_err(db)?;
        self.versions.invalidate_all();
        Ok(())
    }

    async fn revoke_all_sessions(&self, account: AccountId) -> Result<(), InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let mut tx = self.pool.begin().await.map_err(db)?;
        close_sessions(&mut tx, account, "auth.sessions_revoked").await?;
        tx.commit().await.map_err(db)?;
        self.versions.invalidate_all();
        Ok(())
    }

    async fn upgrade_password_hash(
        &self,
        account: AccountId,
        old: &str,
        new: String,
    ) -> Result<(), InfraError> {
        sqlx::query!(
            "UPDATE password_credentials SET password_hash = $3, updated_at = now()
              WHERE account_id = $1 AND password_hash = $2",
            account.as_uuid(),
            old,
            new,
        )
        .execute(&self.pool)
        .await
        .map_err(|e| db_error(&e))?;
        Ok(())
    }

    async fn claim_login_attempt(&self, email: BlindHash) -> Result<bool, InfraError> {
        // Una sola sentencia: intentos simultáneos no pasan todos por la misma ventana.
        let claimed = sqlx::query_scalar!(
            "INSERT INTO login_throttles AS t (email_bidx, failures, blocked_until)
             VALUES ($1, 1, now())
             ON CONFLICT (email_bidx) DO UPDATE SET
                 failures = CASE WHEN t.updated_at < now() - interval '1 day' THEN 1
                                 ELSE LEAST(t.failures, 1000) + 1 END,
                 blocked_until = CASE
                     WHEN t.updated_at < now() - interval '1 day' OR t.failures < $2 THEN now()
                     ELSE now() + make_interval(secs =>
                              LEAST($3, 2 ^ LEAST(t.failures - $2, 20))) END,
                 updated_at = now()
              WHERE t.blocked_until <= now()
          RETURNING failures",
            &email.0[..],
            FREE_ATTEMPTS,
            MAX_LOGIN_WAIT_SECS,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| db_error(&e))?;
        Ok(claimed.is_some())
    }

    async fn clear_login_attempts(&self, email: BlindHash) -> Result<(), InfraError> {
        sqlx::query!(
            "DELETE FROM login_throttles WHERE email_bidx = $1",
            &email.0[..]
        )
        .execute(&self.pool)
        .await
        .map_err(|e| db_error(&e))?;
        Ok(())
    }

    async fn credentials_by_email(
        &self,
        email: BlindHash,
    ) -> Result<Option<Credentials>, InfraError> {
        let row = sqlx::query!(
            r#"SELECT a.id, p.password_hash AS "password_hash?"
                 FROM accounts a LEFT JOIN password_credentials p ON p.account_id = a.id
                WHERE a.email_bidx = $1 AND a.status = 'active'"#,
            &email.0[..],
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| db_error(&e))?;
        Ok(row.map(|r| Credentials {
            account_id: AccountId::from_uuid(r.id),
            password_hash: r.password_hash,
        }))
    }

    async fn account(&self, id: AccountId) -> Result<Option<AccountRecord>, InfraError> {
        let row = sqlx::query!(
            r#"SELECT a.status, a.auth_version, a.email_enc, k.id AS key_id, k.scope_type,
                    k.scope_id, k.kek_version, k.algorithm, k.wrapped_dek,
                    a.email_verified_at IS NOT NULL AS "email_verified!"
               FROM accounts a JOIN encryption_keys k ON k.id = a.key_id
              WHERE a.id = $1"#,
            id.as_uuid(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| db_error(&e))?;
        row.map(|r| {
            Ok(AccountRecord {
                active: r.status == "active",
                auth_version: r.auth_version,
                email_enc: r.email_enc,
                email_verified: r.email_verified,
                key: WrappedKey {
                    id: EncryptionKeyId::from_uuid(r.key_id),
                    scope: r
                        .scope_type
                        .parse::<KeyScope>()
                        .map_err(|_| corrupt("scope_type"))?,
                    scope_id: r.scope_id,
                    kek_version: r.kek_version,
                    algorithm: r.algorithm,
                    wrapped: r.wrapped_dek,
                },
            })
        })
        .transpose()
    }

    async fn second_factors(&self, id: AccountId) -> Result<SecondFactors, InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let totp = sqlx::query!(
            r#"SELECT secret_enc, verified_at IS NOT NULL AS "verified!" FROM mfa_factors
                WHERE account_id = $1 AND factor_type = 'totp'"#,
            id.as_uuid(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?
        .and_then(|r| {
            Some(TotpFactor {
                secret_enc: r.secret_enc?,
                verified: r.verified,
            })
        });
        let passkeys = sqlx::query!(
            "SELECT id, credential_id, public_key, sign_count FROM passkey_credentials
              WHERE account_id = $1 ORDER BY created_at",
            id.as_uuid(),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?
        .into_iter()
        .map(|r| StoredPasskey {
            id: r.id,
            credential_id: r.credential_id,
            data: r.public_key,
            sign_count: r.sign_count,
        })
        .collect();
        Ok(SecondFactors { totp, passkeys })
    }

    async fn memberships(
        &self,
        account: AccountId,
        tenant: Option<TenantId>,
    ) -> Result<Vec<Membership>, InfraError> {
        let mut tx = self
            .begin(Scope::Identity {
                account_id: account,
            })
            .await?;
        active_memberships(&mut tx, account, tenant)
            .await
            .map_err(|e| db_error(&e))
    }

    async fn is_platform_admin(&self, account: AccountId) -> Result<bool, InfraError> {
        let mut conn = self.pool.acquire().await.map_err(|e| db_error(&e))?;
        platform_admin_active(&mut conn, account)
            .await
            .map_err(|e| db_error(&e))
    }

    async fn customer_id(&self, account: AccountId) -> Result<Option<CustomerId>, InfraError> {
        let mut tx = self
            .begin(Scope::Identity {
                account_id: account,
            })
            .await?;
        let id = sqlx::query_scalar!(
            "SELECT id FROM customers WHERE account_id = $1",
            account.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| db_error(&e))?;
        Ok(id.map(CustomerId::from_uuid))
    }

    async fn create_session(&self, session: NewSession) -> Result<bool, InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let mut tx = self.pool.begin().await.map_err(db)?;
        // Compartido: un cambio de contraseña simultáneo revoca esta sesión o la impide.
        let version = sqlx::query_scalar!(
            "SELECT auth_version FROM accounts WHERE id = $1 AND status = 'active' FOR SHARE",
            session.principal.account_id.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if version != Some(session.principal.account_version) {
            return Ok(false);
        }
        insert_session(&mut tx, &session).await.map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(true)
    }

    async fn rotate_session(
        &self,
        old_hash: [u8; 32],
        next: NextRefresh,
    ) -> Result<Rotation, InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let mut tx = self.pool.begin().await.map_err(db)?;
        let Some(family) = family_of(&mut tx, &old_hash).await.map_err(db)? else {
            return Ok(Rotation::Invalid);
        };
        lock_family(&mut tx, family).await.map_err(db)?;
        let Some(old) = lock_session(&mut tx, &old_hash).await? else {
            return Ok(Rotation::Invalid);
        };

        if old.spent {
            Scope::Platform {
                account_id: old.account_id,
            }
            .apply(&mut tx)
            .await
            .map_err(db)?;
            revoke_family(&mut tx, old.family_id).await.map_err(db)?;
            let entry = AuditEntry {
                tenant_id: None,
                actor_type: ActorType::System,
                actor_id: None,
                break_glass_grant_id: None,
                action: "auth.refresh_reuse",
                resource_type: "account",
                resource_id: Some(old.account_id.as_uuid()),
                metadata: AuditMetadata::default()
                    .with("family_id", old.family_id.to_string())
                    .map_err(|_| corrupt("audit_metadata"))?,
            };
            audit::append(&mut tx, &entry).await.map_err(db)?;
            tx.commit().await.map_err(db)?;
            self.versions.invalidate_all();
            return Ok(Rotation::Reused);
        }
        if old.expires_at <= Timestamp::now() {
            return Ok(Rotation::Invalid);
        }

        // La cuenta y su vínculo con la audiencia deben seguir vigentes.
        Scope::Identity {
            account_id: old.account_id,
        }
        .apply(&mut tx)
        .await
        .map_err(db)?;
        let version = sqlx::query_scalar!(
            "SELECT auth_version FROM accounts WHERE id = $1 AND status = 'active'",
            old.account_id.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let staff = match (old.audience, old.active_tenant_id) {
            (Audience::Staff, Some(tenant)) => {
                active_memberships(&mut tx, old.account_id, Some(tenant))
                    .await
                    .map_err(db)?
                    .first()
                    .map(|m| Some(m.context))
            }
            (Audience::Staff, None) => None,
            (Audience::Customer, _) => Some(None),
            (Audience::PlatformAdmin, _) => platform_admin_active(&mut tx, old.account_id)
                .await
                .map_err(db)?
                .then_some(None),
        };
        let (Some(account_version), Some(staff)) = (version, staff) else {
            revoke_family(&mut tx, old.family_id).await.map_err(db)?;
            tx.commit().await.map_err(db)?;
            self.versions.invalidate_all();
            return Ok(Rotation::Invalid);
        };

        let principal = Principal {
            account_id: old.account_id,
            session_id: next.session_id,
            audience: old.audience,
            staff,
            account_version,
            amr: old.amr,
            auth_time: old.auth_time,
        };
        let session = NewSession {
            principal: principal.clone(),
            family_id: old.family_id,
            refresh_hash: next.refresh_hash,
            user_agent_hash: old.user_agent_hash.as_deref().map(to_bytes32).transpose()?,
            // Vida absoluta desde el login: rotar no la extiende.
            expires_at: old.expires_at,
        };
        sqlx::query!(
            "UPDATE auth_sessions SET rotated_at = now() WHERE id = $1",
            old.id,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        insert_session(&mut tx, &session).await.map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(Rotation::Rotated {
            principal,
            expires_at: old.expires_at,
        })
    }

    async fn revoke_family_of(&self, refresh_hash: [u8; 32]) -> Result<(), InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let mut tx = self.pool.begin().await.map_err(db)?;
        if let Some(family) = family_of(&mut tx, &refresh_hash).await.map_err(db)? {
            lock_family(&mut tx, family).await.map_err(db)?;
            revoke_family(&mut tx, family).await.map_err(db)?;
        }
        tx.commit().await.map_err(db)?;
        self.versions.invalidate_all();
        Ok(())
    }

    async fn strengthen_session(
        &self,
        session: SessionId,
        method: AuthMethod,
        at: Timestamp,
    ) -> Result<Option<Vec<AuthMethod>>, InfraError> {
        // El token puede ser anterior a una rotación: se actualiza la fila viva de la familia.
        let row = sqlx::query_scalar!(
            "UPDATE auth_sessions
                SET amr = CASE WHEN $2 = ANY (amr) THEN amr ELSE array_append(amr, $2) END,
                    auth_time = $3
              WHERE family_id = (SELECT family_id FROM auth_sessions WHERE id = $1)
                AND rotated_at IS NULL AND revoked_at IS NULL
          RETURNING amr",
            session.as_uuid(),
            method.as_str(),
            at.to_sqlx() as _,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| db_error(&e))?;
        row.map(|amr| parse_amr(&amr)).transpose()
    }

    async fn principal_is_current(
        &self,
        principal: &Principal,
        fresh: bool,
    ) -> Result<bool, InfraError> {
        let key = (principal.account_id, principal.session_id);
        if !fresh && let Some(state) = self.versions.get(&key).await {
            return Ok(state.matches(principal));
        }
        let Some(state) = self.security_state(principal).await? else {
            return Ok(false);
        };
        let current = state.matches(principal);
        self.versions.insert(key, state).await;
        Ok(current)
    }

    async fn save_pending_totp(
        &self,
        account: AccountId,
        key: EncryptionKeyId,
        secret_enc: Vec<u8>,
    ) -> Result<bool, InfraError> {
        // Un TOTP ya verificado no se reemplaza: dejaría la cuenta sin MFA a medio camino.
        let done = sqlx::query!(
            "INSERT INTO mfa_factors (id, account_id, factor_type, key_id, secret_enc)
             VALUES ($1, $2, 'totp', $3, $4)
             ON CONFLICT (account_id, factor_type) DO UPDATE
                SET key_id = EXCLUDED.key_id, secret_enc = EXCLUDED.secret_enc
              WHERE mfa_factors.verified_at IS NULL",
            Uuid::new_v4(),
            account.as_uuid(),
            key.as_uuid(),
            secret_enc,
        )
        .execute(&self.pool)
        .await
        .map_err(|e| db_error(&e))?;
        Ok(done.rows_affected() == 1)
    }

    async fn activate_totp(
        &self,
        account: AccountId,
        key: EncryptionKeyId,
        recovery_hashes: Vec<[u8; 32]>,
    ) -> Result<(), InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let hashes: Vec<Vec<u8>> = recovery_hashes.iter().map(|h| h.to_vec()).collect();
        let mut tx = self
            .begin(Scope::Platform {
                account_id: account,
            })
            .await?;
        sqlx::query!(
            "UPDATE mfa_factors SET verified_at = now()
              WHERE account_id = $1 AND factor_type = 'totp'",
            account.as_uuid(),
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        sqlx::query!(
            "INSERT INTO mfa_factors (id, account_id, factor_type, key_id, recovery_hashes,
                 verified_at)
             VALUES ($1, $2, 'recovery_code_set', $3, $4, now())
             ON CONFLICT (account_id, factor_type) DO UPDATE
                SET recovery_hashes = EXCLUDED.recovery_hashes, verified_at = now()",
            Uuid::new_v4(),
            account.as_uuid(),
            key.as_uuid(),
            &hashes,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let entry = AuditEntry {
            tenant_id: None,
            actor_type: ActorType::Account,
            actor_id: Some(account.as_uuid()),
            break_glass_grant_id: None,
            action: "auth.mfa_enrolled",
            resource_type: "account",
            resource_id: Some(account.as_uuid()),
            metadata: AuditMetadata::default()
                .with("factor", "totp")
                .map_err(|_| corrupt("audit_metadata"))?,
        };
        audit::append(&mut tx, &entry).await.map_err(db)?;
        tx.commit().await.map_err(db)
    }

    async fn consume_recovery_code(
        &self,
        account: AccountId,
        hash: [u8; 32],
    ) -> Result<bool, InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let mut tx = self.pool.begin().await.map_err(db)?;
        let hashes = sqlx::query_scalar!(
            "SELECT recovery_hashes FROM mfa_factors
              WHERE account_id = $1 AND factor_type = 'recovery_code_set' FOR UPDATE",
            account.as_uuid(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .flatten()
        .unwrap_or_default();
        let total = hashes.len();
        // Se comparan todos, en tiempo constante.
        let remaining: Vec<Vec<u8>> = hashes
            .into_iter()
            .filter(|stored| !bool::from(stored.as_slice().ct_eq(&hash)))
            .collect();
        if remaining.len() == total {
            return Ok(false);
        }
        sqlx::query!(
            "UPDATE mfa_factors SET recovery_hashes = $2
              WHERE account_id = $1 AND factor_type = 'recovery_code_set'",
            account.as_uuid(),
            &remaining,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(true)
    }

    async fn save_passkey(
        &self,
        account: AccountId,
        passkey: StoredPasskey,
        device_label: String,
    ) -> Result<bool, InfraError> {
        let db = |e: sqlx::Error| db_error(&e);
        let mut tx = self
            .begin(Scope::Platform {
                account_id: account,
            })
            .await?;
        let done = sqlx::query!(
            "INSERT INTO passkey_credentials (id, account_id, credential_id, public_key,
                 sign_count, device_label)
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (credential_id) DO NOTHING",
            passkey.id,
            account.as_uuid(),
            passkey.credential_id,
            passkey.data,
            passkey.sign_count,
            device_label,
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if done.rows_affected() == 0 {
            return Ok(false);
        }
        let entry = AuditEntry {
            tenant_id: None,
            actor_type: ActorType::Account,
            actor_id: Some(account.as_uuid()),
            break_glass_grant_id: None,
            action: "auth.mfa_enrolled",
            resource_type: "account",
            resource_id: Some(account.as_uuid()),
            metadata: AuditMetadata::default()
                .with("factor", "passkey")
                .map_err(|_| corrupt("audit_metadata"))?,
        };
        audit::append(&mut tx, &entry).await.map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(true)
    }

    async fn update_passkey(
        &self,
        account: AccountId,
        passkey: StoredPasskey,
    ) -> Result<(), InfraError> {
        sqlx::query!(
            "UPDATE passkey_credentials SET public_key = $3, sign_count = $4, last_used_at = now()
              WHERE id = $1 AND account_id = $2",
            passkey.id,
            account.as_uuid(),
            passkey.data,
            passkey.sign_count,
        )
        .execute(&self.pool)
        .await
        .map_err(|e| db_error(&e))?;
        Ok(())
    }

    async fn put_pending_login(&self, id: [u8; 32], login: PendingLogin) {
        self.pending.insert(id, login).await;
    }

    async fn pending_login(&self, id: [u8; 32]) -> Option<PendingLogin> {
        self.pending.get(&id).await
    }

    async fn discard_pending_login(&self, id: [u8; 32]) {
        self.pending.invalidate(&id).await;
    }

    async fn claim_totp_step(&self, account: AccountId, step: u64) -> bool {
        self.used_totp
            .entry((account, step))
            .or_insert(())
            .await
            .is_fresh()
    }

    async fn count_factor_attempt(&self, account: AccountId) -> u32 {
        self.attempts
            .entry(account)
            .and_upsert_with(|current| {
                std::future::ready(current.map_or(1, |e| e.into_value().saturating_add(1)))
            })
            .await
            .into_value()
    }

    async fn reset_factor_attempts(&self, account: AccountId) {
        self.attempts.invalidate(&account).await;
    }
}
