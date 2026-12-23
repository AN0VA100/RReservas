//! Transacciones con contexto RLS (SPEC §3.2). Todas las variables se fijan con
//! `is_local = true`; las que no corresponden al contexto quedan sin definir (fail-closed).

use std::ops::{Deref, DerefMut};

use application::InfraError;
use domain::{AccountId, BookingId, BreakGlassGrantId, CustomerId, MemberId, TenantId, rbac::Role};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};

use crate::db_error;

/// Contexto de sesión completo de una transacción.
#[derive(Debug, Clone, Copy)]
pub enum Scope {
    Tenant {
        tenant_id: TenantId,
        account_id: AccountId,
        member_id: MemberId,
        role: Role,
        can_approve: bool,
    },
    Customer {
        account_id: AccountId,
        customer_id: CustomerId,
    },
    Guest {
        tenant_id: TenantId,
        booking_id: BookingId,
    },
    Platform {
        account_id: AccountId,
    },
    BreakGlass {
        account_id: AccountId,
        tenant_id: TenantId,
        grant_id: BreakGlassGrantId,
    },
    Worker {
        tenant_id: TenantId,
    },
    /// Worker sin local (cuenta global y plataforma).
    System,
    /// Alta de una reserva; `booking_id` se genera antes de insertar.
    Create {
        tenant_id: TenantId,
        booking_id: BookingId,
        customer_id: Option<CustomerId>,
    },
    /// Previo a tener sesión (scope `customer` aún sin `customer_id`): solo permite ver las
    /// membresías y la ficha de la propia cuenta.
    Identity {
        account_id: AccountId,
    },
}

impl Scope {
    fn variables(self) -> Vec<(&'static str, String)> {
        let scope = |s: &str| ("app.scope", s.to_owned());
        let account = |a: AccountId| ("app.account_id", a.to_string());
        let tenant = |t: TenantId| ("app.tenant_id", t.to_string());
        match self {
            Self::Tenant {
                tenant_id,
                account_id,
                member_id,
                role,
                can_approve,
            } => vec![
                scope("tenant"),
                tenant(tenant_id),
                account(account_id),
                ("app.member_id", member_id.to_string()),
                ("app.member_role", role.as_str().to_owned()),
                ("app.member_can_approve", can_approve.to_string()),
            ],
            Self::Customer {
                account_id,
                customer_id,
            } => vec![
                scope("customer"),
                account(account_id),
                ("app.customer_id", customer_id.to_string()),
            ],
            Self::Guest {
                tenant_id,
                booking_id,
            } => vec![
                scope("guest"),
                tenant(tenant_id),
                ("app.booking_id", booking_id.to_string()),
            ],
            Self::Platform { account_id } => vec![scope("platform"), account(account_id)],
            Self::BreakGlass {
                account_id,
                tenant_id,
                grant_id,
            } => vec![
                scope("break_glass"),
                account(account_id),
                tenant(tenant_id),
                ("app.break_glass_grant_id", grant_id.to_string()),
            ],
            Self::Worker { tenant_id } => vec![scope("system_worker"), tenant(tenant_id)],
            Self::System => vec![scope("system_worker")],
            Self::Identity { account_id } => vec![scope("customer"), account(account_id)],
            Self::Create {
                tenant_id,
                booking_id,
                customer_id,
            } => {
                let mut vars = vec![
                    scope("booking_create"),
                    tenant(tenant_id),
                    ("app.booking_id", booking_id.to_string()),
                ];
                vars.extend(customer_id.map(|c| ("app.customer_id", c.to_string())));
                vars
            }
        }
    }

    /// Fija el contexto en la transacción en curso.
    pub async fn apply(self, conn: &mut PgConnection) -> Result<(), sqlx::Error> {
        for (name, value) in self.variables() {
            sqlx::query!("SELECT set_config($1, $2, true)", name, value)
                .fetch_one(&mut *conn)
                .await?;
        }
        Ok(())
    }
}

/// El rol de conexión no debe poder saltarse RLS: ni superusuario, ni `BYPASSRLS`, ni dueño de
/// las tablas (un dueño puede quitar `FORCE`).
pub async fn check_runtime_role(pool: &PgPool) -> Result<bool, InfraError> {
    sqlx::query_scalar!(
        r#"SELECT NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb
                       OR EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n
                                    ON n.oid = c.relnamespace
                                   WHERE n.nspname = 'public' AND c.relkind = 'r'
                                     AND pg_has_role(r.oid, c.relowner, 'MEMBER'))) AS "safe!"
             FROM pg_roles r WHERE r.rolname = current_user"#
    )
    .fetch_one(pool)
    .await
    .map_err(|e| db_error(&e))
}

/// Transacción con contexto fijado. Se revierte si no se llama a [`ScopedTx::commit`].
pub struct ScopedTx(Transaction<'static, Postgres>);

impl ScopedTx {
    pub async fn begin(pool: &PgPool, scope: Scope) -> Result<Self, sqlx::Error> {
        let mut tx = pool.begin().await?;
        scope.apply(&mut tx).await?;
        Ok(Self(tx))
    }

    /// Directorio público (SPEC §3.2): sin identidad ni local.
    pub async fn begin_public(pool: &PgPool) -> Result<Self, sqlx::Error> {
        let mut tx = pool.begin().await?;
        sqlx::query!("SELECT set_config('app.scope', 'public', true)")
            .fetch_one(&mut *tx)
            .await?;
        Ok(Self(tx))
    }

    pub async fn commit(self) -> Result<(), sqlx::Error> {
        self.0.commit().await
    }
}

impl Deref for ScopedTx {
    type Target = PgConnection;

    fn deref(&self) -> &PgConnection {
        &self.0
    }
}

impl DerefMut for ScopedTx {
    fn deref_mut(&mut self) -> &mut PgConnection {
        &mut self.0
    }
}

macro_rules! typed_tx {
    ($(#[$meta:meta])* $name:ident { $($field:ident: $ty:ty),+ } => $variant:ident) => {
        $(#[$meta])*
        pub struct $name(ScopedTx);

        impl $name {
            pub async fn begin(pool: &PgPool, $($field: $ty),+) -> Result<Self, sqlx::Error> {
                ScopedTx::begin(pool, Scope::$variant { $($field),+ }).await.map(Self)
            }

            pub async fn commit(self) -> Result<(), sqlx::Error> {
                self.0.commit().await
            }
        }

        impl Deref for $name {
            type Target = PgConnection;

            fn deref(&self) -> &PgConnection {
                &self.0
            }
        }

        impl DerefMut for $name {
            fn deref_mut(&mut self) -> &mut PgConnection {
                &mut self.0
            }
        }
    };
}

typed_tx!(TenantTx {
    tenant_id: TenantId,
    account_id: AccountId,
    member_id: MemberId,
    role: Role,
    can_approve: bool
} => Tenant);
typed_tx!(CustomerTx { account_id: AccountId, customer_id: CustomerId } => Customer);
typed_tx!(
    /// `booking_id` debe derivarse de un `manage_token_hash` ya verificado.
    GuestTx { tenant_id: TenantId, booking_id: BookingId } => Guest
);
typed_tx!(PlatformTx { account_id: AccountId } => Platform);
typed_tx!(BreakGlassTx {
    account_id: AccountId,
    tenant_id: TenantId,
    grant_id: BreakGlassGrantId
} => BreakGlass);
typed_tx!(WorkerTx { tenant_id: TenantId } => Worker);
