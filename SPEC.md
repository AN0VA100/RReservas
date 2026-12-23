# SPEC.md — Plataforma Multi-Tenant de Reservas (Peluquerías, Belleza y Tatuajes)

> **Versión:** 4.0 (definitiva, fuente única de verdad).  
> **Estándar objetivo:** OWASP ASVS Nivel 2 + privacidad por diseño alineada con la **Ley N° 21.719** (Chile).  
> **Nota legal:** Los plazos exactos, textos legales, cláusulas del DPA y tratamiento de cuentas de menores deben validarse con asesoría legal chilena antes de producción; se modelan como parámetros configurables, no constantes legales rígidas.

---

## 1. Resumen Ejecutivo y No-Objetivos

SaaS multi-tenant en Chile (moneda `CLP`, entero sin decimales) con **directorio público geolocalizado** para peluquerías, salones de belleza y estudios de tatuajes. Cada local opera también bajo su URL directa (`/{slug}`), cobra en su propia cuenta de pasarela (sin custodia de fondos ni marketplace split) y acepta reservas desde web (invitado o cuenta global) y WhatsApp.

### No-Objetivos en v1
- Custodia de fondos, liquidaciones o split automático tipo marketplace.
- Facturación electrónica SII automatizada.
- App móvil nativa (el frontend web es SPA responsive / PWA-friendly).
- Cobro recurrente automático de suscripción SaaS a locales (solo `subscription_status`).
- Calendarios distintos de Google Calendar (arquitectura preparada vía trait `CalendarProvider`).
- Puntos de fidelización o packs prepago de sesiones.
- Reagendamiento autoservicio del cliente (toda reprogramación exige confirmación de un integrante autorizado del local).

---

## 2. Stack Técnico, Workspace y Despliegue (VPS Linux + PostgreSQL)

| Capa | Tecnología | Notas |
| :--- | :--- | :--- |
| **Backend API + Worker** | Rust (`axum`, `tokio`, `sqlx`, `tower-http`, `utoipa`, `jsonwebtoken`, `webauthn-rs`, `totp-rs`, `argon2`, `aes-gcm` / `chacha20poly1305`, `hmac`, `sha2`, `subtle`, `zeroize`, `moka`, `image`, `jiff`, `jiff-sqlx`, `thiserror`) | Un binario expone REST + webhooks y ejecuta workers en background. |
| **Frontend** | React + TypeScript (SPA separada) | Cliente tipado generado desde OpenAPI (`utoipa`). Access token solo en memoria; refresh en cookie `__Host-rt`. |
| **Base de datos** | PostgreSQL >= 15 con `btree_gist`, `pg_trgm`, `postgis`, `pgcrypto` | Persistencia, `FORCE RLS` + ABAC, exclusión mutua anti-choque, búsqueda geo/texto y cola `outbox_jobs` (`FOR UPDATE SKIP LOCKED`). |
| **Storage privado** | S3-compatible / Cloudflare R2 (dev: `LocalStorageProvider`) | Vía trait `StorageProvider`. Presigned GET de 5 min en dominio separado sin cookies. |
| **Proxy TLS / Proceso** | Caddy + `systemd` (`--release` endurecido) | Sin Redis ni RabbitMQ en v1. |
| **Criptografía** | *Envelope encryption* (KEK externa/KMS + DEKs en `encryption_keys`) + *blind index* HMAC-SHA-256 | `zeroize` para limpiar llaves en memoria. |
| **Backups** | `pg_dump -Fc` cifrado (`age` / KMS) diario hacia bucket externo + prueba periódica de restauración | Cobertura de rotación compatible con supresión ARSOP. |

### Estructura del Workspace Rust

```text
Cargo.toml
.cargo/config.toml   # [build] jobs = 2; linker mold en Linux
deny.toml
rustfmt.toml
.env.example
scripts/
└── db_bootstrap_roles.sql  # Crea app_migrator y app_runtime fuera de migraciones
migrations/
├── 0001_extensions.sql
├── 0002_encryption_and_identity.sql
├── 0003_tenants_and_members.sql
├── 0004_catalog_and_schedule.sql
├── 0005_bookings_payments_reschedule.sql
├── 0006_privacy_audit_comms_outbox.sql
└── 0007_rls_grants_and_public_views.sql
crates/
├── domain/          # Cero deps de axum, sqlx, reqwest. Newtypes, enums, Permission, ABAC, transiciones, slots
├── application/     # AuthService, OnboardingService, CatalogService, BookingService, RescheduleService, PaymentService, DirectoryService, PrivacyService, SyncService, WhatsAppBotService, ports
├── infrastructure/  # SQLx repos, EnvelopeCrypto, BlindIndex, AuditChain, Auth/JWT/WebAuthn/TOTP, Storage+ImageSanitizer, Payment (Mock, MP, Webpay), GCal, WhatsApp, Email
└── api/             # Axum router, extractores (JWT/Audience/Permission/Mfa/StepUp/Tx), middleware (CSRF/CORS/rate-limit/headers), OpenAPI, workers, health
deploy/
├── booking-api.service
├── Caddyfile
├── backup_postgres.sh
└── restore_test.sh
tests/
```

---

## 3. Roles de DB, Scopes de Datos y RLS + ABAC

### 3.1 Roles PostgreSQL (`scripts/db_bootstrap_roles.sql`)
- `app_migrator`: propietario de tablas, ejecuta migraciones, vistas públicas y funciones `SECURITY DEFINER`. Sin acceso desde runtime HTTP.
- `app_runtime`: rol de la aplicación **sin** `SUPERUSER`, **sin** `BYPASSRLS`, **sin** `CREATEDB`, **sin** `CREATEROLE`.
- Privilegios inmutables: `REVOKE UPDATE, DELETE, TRUNCATE ON audit_events, booking_consents, privacy_consents FROM app_runtime;` más trigger `BEFORE UPDATE OR DELETE` que lanza excepción en esas tres tablas (defensa en profundidad incluso contra scripts con `app_migrator`).

### 3.2 Variables de Sesión Transaccionales (siempre `is_local = true`)
Toda transacción abre con `SELECT set_config(..., true)` (nunca `false` para evitar fuga entre conexiones del pool). Toda evaluación SQL convierte con `NULLIF(current_setting('...', true), '')::uuid` para comportarse **fail-closed** (`NULL` → `FALSE`).

| Contexto | Variables fijadas (`is_local = true`) |
| :--- | :--- |
| **Operación tenant-scoped (`staff`/`admin`/`owner`)** | `app.scope = 'tenant'`, `app.tenant_id`, `app.account_id`, `app.member_id`, `app.member_role` (`owner \| admin \| staff`), `app.member_can_approve` (`true \| false`) |
| **Portal cliente global (`customer`)** | `app.scope = 'customer'`, `app.account_id`, `app.customer_id` |
| **Invitado por magic link** | `app.scope = 'guest'`, `app.tenant_id`, `app.booking_id` (derivado estrictamente de `manage_token_hash` verificado) |
| **Operación `platform_admin` sin break-glass** | `app.scope = 'platform'`, `app.account_id` |
| **Acceso excepcional *break-glass*** | `app.scope = 'break_glass'`, `app.account_id`, `app.tenant_id`, `app.break_glass_grant_id` |
| **Público (directorio)** | `app.scope = 'public'` (solo lectura vía vistas/funciones `SECURITY DEFINER`) |
| **Creación de reserva** | `app.scope = 'booking_create'`, `app.tenant_id`, `app.booking_id` (generado antes de insertar) y `app.customer_id` si hay sesión. Los *holds* vencidos se liberan solo vía `app.expire_stale_holds()` (`SECURITY DEFINER`, acotada al local en contexto) |
| **Workers internos (outbox, expiración, retención)** | Transacción acotada por `tenant_id` usando `app.scope = 'system_worker'` y `app.tenant_id` (o iterando `tenant_id` descubiertos vía función `SECURITY DEFINER` mínima que retorna solo IDs con trabajo pendiente, sin `BYPASSRLS` en `app_runtime`) |

### 3.3 Estrategia Exacta de Vistas Públicas con `FORCE RLS`
Con `ENABLE` + `FORCE ROW LEVEL SECURITY` en todas las tablas operativas, un `SELECT` directo de `app_runtime` no ve filas ajenas. Para el directorio público **sin desactivar `FORCE RLS` ni dar `BYPASSRLS` a `app_runtime`**:
- Las tablas `tenants`, `services`, `service_addons`, `resources` y `tenant_next_availability` declaran una política `FOR SELECT TO app_migrator USING (...)` acotada a locales con `is_published = TRUE AND status = 'active'` (y `is_active = TRUE` en hijas).
- Las vistas `public_tenant_catalog`, `public_services`, `public_service_addons`, `public_resources` (sin PII ni `tenant_integrations`) y las funciones `search_public_tenants(...)` / `get_public_tenant_by_slug(...)` pertenecen a `app_migrator`, usan `security_invoker = false`, fijan `SET search_path = public, pg_temp` y se exponen con `GRANT SELECT` / `GRANT EXECUTE` a `app_runtime`.

### 3.4 Integridad Referencial Multi-Tenant
Todas las tablas tenant-scoped declaran `UNIQUE (tenant_id, id)` y las claves foráneas hacia otras tablas tenant-scoped son **compuestas `(tenant_id, <fk>_id)`** (con `MATCH SIMPLE` cuando la FK es opcional). Esto hace imposible enlazar filas entre distintos tenants incluso ante un bug de aplicación.

---

## 4. Autenticación, Sesiones, MFA y Step-Up

### 4.1 Cuentas Unificadas y Credenciales
- Identidad única en `accounts`; una persona puede actuar como `customer` y como `tenant_member`, pero siempre con **sesiones y audiencias (`aud`) separadas**.
- **Blind index (sin PII en claro en índices):** `email` y `phone_e164` se cifran con DEK (`*_enc BYTEA`) y se indexan con `HMAC-SHA-256` usando una clave dedicada `BLIND_INDEX_KEY` (`*_bidx BYTEA`, normalizado a minúsculas/E.164 antes de hashear).
- **Passwords:** `Argon2id` (parámetros configurables por env, objetivo ~250–500 ms en el VPS). Anti-enumeración: ejecutar verificación dummy de Argon2id cuando el identificador no existe y devolver mensajes genéricos.
- **MFA:** `totp-rs` (RFC 6238, secreto cifrado con `EnvelopeCrypto` + códigos de respaldo hasheados SHA-256 de un solo uso) y **Passkeys WebAuthn / FIDO2** (`webauthn-rs`).
- **Obligatoriedad MFA:** `owner`, `admin` y `platform_admin` no pueden operar rutas administrativas ni publicar locales sin MFA verificado.

### 4.2 Access Token (JWT EdDSA)
- Algoritmo único permitido: **`EdDSA` (Ed25519)** con header `kid` para rotación sin corte. Rechazar explícitamente `none`, `HS256`, `RS256` y cualquier algoritmo distinto.
- TTL: 10–15 minutos. Frontend lo almacena **exclusivamente en memoria**.
- Claims exactos (prohibido PII):
  - `sub` (`AccountId`)
  - `iss` (string canónico)
  - `aud` (`customer` | `staff` | `platform_admin`)
  - `jti` (UUID único)
  - `sid` (`SessionId`)
  - `tid` (`TenantId`, obligatorio si `aud == 'staff'`, ausente en otros)
  - `mid` (`MemberId`, obligatorio si `aud == 'staff'`, ausente en otros)
  - `role` (`owner` | `admin` | `staff`, obligatorio si `aud == 'staff'`)
  - `can_approve` (`bool`, presente solo si `aud == 'staff'`)
  - `acct_ver` (`i32`, copia de `accounts.auth_version`)
  - `mbr_ver` (`Option<i32>`, copia de `tenant_members.auth_version` cuando `aud == 'staff'`)
  - `amr` (`Vec<String>`, ej. `["pwd", "totp"]` o `["passkey"]`)
  - `auth_time` (`i64`, epoch seconds de la última autenticación fuerte)
  - `iat`, `exp`

### 4.3 Refresh Tokens Opacos y Detección de Reuso
- 256 bits aleatorios (`OsRng`), almacenando solo `SHA-256` en `auth_sessions.refresh_token_hash`.
- Entregado en cookie `__Host-rt` (`HttpOnly; Secure; SameSite=Lax; Path=/`, sin `Domain`: los navegadores exigen `Path=/` para el prefijo `__Host-`; solo las rutas `/api/v1/auth` la leen).
- Cada `POST /api/v1/auth/refresh` invalida el token previo (`rotated_at = now()`) y emite nuevo par en la misma `family_id`.
- **Si llega un refresh token ya rotado o revocado:** revocar inmediatamente **toda** la `family_id` (`revoked_at = now()`), registrar `audit_events` en `platform` y responder `401`.

### 4.4 Revocación Instantánea y Step-Up Auth
- Cambiar contraseña, cambiar rol, cambiar `can_approve`, desactivar miembro o cerrar sesiones remotas incrementa `accounts.auth_version` o `tenant_members.auth_version`.
- **Correo propio:** el registro envía un enlace de verificación (secreto de 256 bits, solo SHA-256 en `account_tokens`, un uso, 24 h). Sin correo verificado no se crea un local ni se recibe una membresía.
- **Contraseña:** `password/forgot` responde siempre igual y envía un enlace de 30 minutos y un uso; restablecerla **no** salta el MFA. `password/change` pide la contraseña actual y, si hay segundo factor, Step-Up. Restablecer, cambiar o `sessions/revoke-all` suben `auth_version` y revocan todas las sesiones en la misma transacción.
- **Fuerza bruta:** tras 5 fallos por correo (exista o no la cuenta), espera creciente de hasta 5 minutos, nunca un bloqueo permanente. Se suma al límite por IP.
- Middleware valida `acct_ver` y `mbr_ver` contra caché `moka` (TTL <= 30 s) y **directamente contra PostgreSQL** en rutas críticas (`integrations:write`, `customer_crm:export`, `members:write`, `tenant:publish`, `break_glass`).
- **Aislamiento de audiencias:** `/me/*` exige `aud == 'customer'`; `/admin/*` exige `aud == 'staff'`; `/platform/*` exige `aud == 'platform_admin'`.
- **Step-Up Auth (`now() - auth_time <= 300s`):** obligatorio para `integrations:write`, `customer_crm:export`, cambios de roles `owner`/`admin`, `tenant:publish`, aceptación de DPA y creación/aprobación de `break_glass_grants`.

---

## 5. Matriz RBAC + ABAC y *Zero Standing Access*

Todo endpoint declara un permiso tipado del enum `Permission` (evaluado vía extractor `RequirePermission` en Rust + respaldo RLS/ABAC en PostgreSQL). Prohibidos cheques `if role == "admin"` sueltos.

### 5.1 Matriz Oficial de Permisos

| Permiso (`Permission`) | `guest` (magic) | `customer` | `staff` (`can_approve=false`) | `staff` (`can_approve=true`) | `admin` | `owner` | `platform_admin` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `DirectoryRead` | Sí | Sí | Sí | Sí | Sí | Sí | Sí |
| `BookingSelfRead` / `BookingSelfCancel` | Solo token | Solo propias | — | — | — | — | No |
| `RescheduleRequest` / `RescheduleWithdraw` | Solo token | Solo propias | — | — | — | — | No |
| `BookingRead` | — | — | Solo asignadas\* | Solo asignadas\* | Todas | Todas | Solo *break-glass* |
| `BookingSensitiveRead` (notas y fotos) | — | Solo propias | Solo asignadas\* (auditado) | Solo asignadas\* (auditado) | Todas (auditado) | Todas (auditado) | **No**\*\* |
| `BookingAttend` (`check-in`, `complete`, `no-show`) | — | — | Solo asignadas\* | Solo asignadas\* | Todas | Todas | No |
| `BookingApprove` (`pending_approval` → `pending_payment` / `reject`) | — | — | **No** | **Solo asignadas\*** | Todas | Todas | No |
| `RescheduleApprove` (aprobar/rechazar `reschedule_requests`) | — | — | **No** | **Solo asignadas\* (sin cambiar profesional)** | Todas | Todas | No |
| `BookingManageOverride` (`staff_direct`, `cancelled_by_tenant`) | — | — | No | No | Sí | Sí | No |
| `PaymentRead` / `RefundMarkProcessed` | — | Solo propios | No | No | Sí | Sí | No |
| `CatalogWrite` / `ScheduleWrite` | — | — | Solo `blackouts` propios | Solo `blackouts` propios | Sí | Sí | No |
| `CustomerCrmRead` | — | — | **No** | **No** | Sí | Sí | No |
| `CustomerCrmExport` | — | — | **No** | **No** | Step-Up MFA (auditado) | Step-Up MFA (auditado) | No |
| `IntegrationsWrite` (Webpay/MP/GCal/WA) | — | — | No | No | No | **Step-Up MFA** | No |
| `MembersWrite` | — | — | No | No | Solo `staff` | Step-Up MFA | No |
| `TenantPublish` / `DpaAccept` | — | — | No | No | No | **Step-Up MFA** | Solo suspender abuso |
| `AuditRead` | — | — | No | No | Sí | Sí | Solo incidente/*break-glass* |
| `PrivacyArsopManage` | — | Solo propias | No | No | Sí (tenant) | Sí (tenant) | Scope plataforma |
| `PlatformCompliance` (`incidents`, `processors`, `suspend`) | — | — | No | No | No | No | Sí (MFA) |
| `BreakGlassManage` (crear/aprobar/revocar concesiones) | — | — | No | No | No | **Step-Up MFA** | Step-Up MFA (solo con `legal_order_ref`) |

*\*Regla ABAC exacta para `staff`: un booking es visible/operativo para `app.member_id` si y solo si existe al menos una fila en `booking_allocations` (activa, tentativa o liberada por `cancelled_by_tenant`; nunca borrada) cuyo `resource_id` apunta a un registro en `resources` con `assigned_member_id = app.member_id`. En `RescheduleApprove`, además, todos los `proposed_resource_ids` de tipo profesional deben seguir perteneciendo al mismo `app.member_id` (transferir una cita a otro colega exige `admin` o `owner`).*  
*\*\*`BookingSensitiveRead` está denegado a `platform_admin` incluso en *break-glass*, salvo que `break_glass_grants.legal_order_ref IS NOT NULL` y `'booking:sensitive_read' = ANY(scopes)`.*

### 5.2 *Zero Standing Access* (`break_glass_grants`)
`platform_admin` no tiene lectura permanente sobre datos operativos ni PII de locales. Todo acceso excepcional exige fila vigente en `break_glass_grants` (`revoked_at IS NULL AND now() BETWEEN starts_at AND expires_at`), `ticket_ref`, `reason`, `approved_by_owner_id` (o `legal_order_ref` no nulo), `scopes` explícitos (nunca incluye `integrations:write`), Step-Up MFA y registro de cada operación en `audit_events.break_glass_grant_id`.

---

## 6. Dominio, Reglas de Negocio y Disponibilidad

### 6.1 Dinero, Tiempo y Rangos
- Dinero: `Clp(i64)` (unidad mínima entera, aritmética `checked_*`, prohibido `f32`/`f64`).
- Tiempo: instantes reales en `TIMESTAMPTZ` (UTC); reglas semanales, feriados y ventanas "hoy/mañana" evaluados en `tenants.timezone` (`jiff`, default `America/Santiago`; con SQLx vía `jiff-sqlx`).
- **Preparación y limpieza:** toda reserva las incluye. Cada local define un valor por defecto (`tenants.default_buffer_before_min` / `default_buffer_after_min`) y cada servicio puede sobrescribirlo (`services.buffer_before_min` / `buffer_after_min`; `NULL` = usa el del local). El bloque completo (`blocked_range`) debe caber dentro de la regla de disponibilidad.
- Rangos semiabiertos `[inicio, fin)` (`TSTZRANGE`).

### 6.2 Onboarding Autoservicio (`check_tenant_publishable`)
Un local nace `onboarding_status = 'draft', is_published = FALSE`. Solo pasa a `published` / `is_published = TRUE` vía `POST /api/v1/admin/tenants/:tid/publish` (requiere `owner` + `Step-Up MFA`) si cumple los 7 requisitos:
1. `owner` activo con al menos 1 factor MFA verificado (`passkey_credentials` o `mfa_factors` verificado).
2. `dpa_version_accepted` igual a la versión vigente (`dpa_accepted_at IS NOT NULL`).
3. Perfil completo (`name`, `slug`, `category`, `address`, `commune`, `region`, `location`, `timezone`).
4. >= 1 `resource` activo.
5. >= 1 `service` activo con >= 1 `service_resource_requirements` válido.
6. >= 1 `availability_rule` activa.
7. >= 1 `tenant_integrations` de pago (`mock` en dev, `mercadopago` o `webpay` en prod) con `status = 'verified'`.

**Alta del local:** `POST /api/v1/tenants` (`aud='customer'` con MFA) crea el local en `draft` y deja a la cuenta como `owner`.
**Integrantes:** `POST .../members` incorpora, por correo, una cuenta **ya registrada y con correo verificado**, que queda `active` de inmediato (no hay flujo de invitación). Siempre debe quedar al menos un `owner` activo.
**Después de publicar:** los 7 requisitos solo se exigen al publicar. Si dejan de cumplirse, el local **sigue publicado**; no se permite vaciar campos obligatorios del perfil.
El perfil y el checklist usan `CatalogWrite` (`owner`/`admin`).

### 6.3 Catálogo, Extras, Reservas Compuestas y Directorio
- **`resources`:** `resource_type` (`space | chair | box | station | professional`), `allocation_mode` (`exclusive | pooled`), `max_capacity`, `assigned_member_id` (opcional, vincula a `tenant_members` para ABAC).
- **`services`:** `duration_mode` (`fixed | range`), `min_duration_min`, `max_duration_min`, `step_min`, `buffer_before_min`, `buffer_after_min`, `price_clp`, `deposit_type` (`fixed_clp | percentage`), `deposit_value`, `allow_full_payment`, `requires_approval`, `requires_age_consent`, `allows_reference_images`, `max_reference_images`, `may_collect_sensitive_data`.
- **`service_addons`:** combos/extras con `duration_delta_min` y `price_delta_clp`, congelados al reservar en `booking_items`. El abono se calcula sobre `total_price_clp = base + SUM(addons)` y se congela en `bookings`.
- **Abono mínimo (20 %):** el abono nunca es cero ni simbólico, porque es lo que asegura el compromiso del cliente con un primer pago. Todo servicio tiene `price_clp > 0`; con `percentage`, `deposit_value` va de 20 a 100; con `fixed_clp`, va del 20 % del precio (redondeado hacia arriba) al precio. Si los extras dejan un abono fijo bajo el 20 % de `total_price_clp`, el abono de esa reserva sube hasta ese mínimo. No hay servicios gratuitos.
- **Profesional específico vs. "cualquiera disponible":** si el cliente elige cualquiera disponible, ordenar candidatos por menor carga del día e intentar en transacción; ante `23P01` reintentar con el siguiente antes de responder `409 SlotTaken`.
- **Disponibilidad y proyección:** `availability_rules` (`slot_template | open_window`), `blackouts` y `external_busy_blocks`. El directorio público usa `public_tenant_catalog` + PostGIS (`ST_DWithin` / `ST_Distance`) + `pg_trgm` + `tenant_next_availability(tenant_id, local_date)` (recalculada debounced vía `outbox_jobs` ante cambios en agenda/reservas/bloqueos/externos + cron diario de horizonte >= 14 días). El detalle `/{slug}` siempre calcula disponibilidad en vivo.

### 6.4 Máquinas de Estado, Reagendamiento y Dinero
- **`BookingStatus`:** `pending_approval | pending_payment | confirmed | checked_in | completed | no_show | cancelled_by_client | cancelled_by_tenant | rejected | expired | expired_refund_required`.
  - `requires_approval = TRUE` nace en `pending_approval` (`holds_slot = FALSE`). Al aprobar (`BookingApprove`), valida disponibilidad, adquiere `holds_slot = TRUE` y pasa a `pending_payment` con `approval_payment_ttl_hours`, sin superar nunca la hora de la cita.
  - Una reserva en `pending_approval` o `pending_payment` vence (`expired`) al llegar su hora de inicio. Desde entonces no se puede pagar; un cargo que llegue igual se trata como pago tardío.
  - **Correo obligatorio en la web:** un invitado web debe dar su correo, donde recibe la confirmación escrita. Por WhatsApp basta el teléfono.
  - Flujo instantáneo nace en `pending_payment` (`holds_slot = TRUE`, `hold_expires_at = now() + default_hold_minutes`).
  - **Solo un pago confirma:** una reserva pasa de `pending_payment` a `confirmed` únicamente al acreditarse su pago. Si el pago queda pendiente, la reserva se libera al vencer el plazo (`expired`).
  - **Clientes bloqueados (`tenant_customers.is_blocked`):** no pueden crear reservas en ese local, ni con sesión ni como invitados con el correo o teléfono de su cuenta (`403 booking_not_allowed`, sin persistir nada). El bloqueo no afecta a otros locales.
  - Limpieza oportunista en transacción antes de insertar/aprobar/reagendar: marca `expired` filas `pending_payment` vencidas solapantes (`holds_slot = FALSE`, `released_at = now()`, `released_reason = 'expired'`).
  - Pago tardío sobre `expired`: reintenta adquirir `holds_slot = TRUE`. Si está libre → `confirmed`; si falla (`23P01` o cupo agotado) → `expired_refund_required` + `refund_records(reason='late_payment_slot_taken', status='required')` + alerta urgente.
- **`PaymentStatus` (desacoplado de `BookingStatus`):** `initiated | paid | failed | forfeited | partially_refunded | refunded`.
  - **Regla innegociable de no-reembolso:** ante `cancelled_by_client` o `no_show`, **ningún pago es reembolsable** — tanto `deposit` como `full` pasan al **100%** a `payments.status = 'forfeited'` (`forfeited_at = now()`), con **cero** `refund_records`.
  - **Únicos motivos válidos de `refund_records`:** `tenant_cancelled` (el local cancela la hora) y `late_payment_slot_taken` (se cobró una hora que ya no existía). No hay reembolsos manuales.
  - **`forfeited` es definitivo:** ningún pago retenido se devuelve ni cambia de estado.
  - **Un pago por reserva:** reintentar el cobro reutiliza el mismo pago (`failed` → `paid` si el proveedor lo aprueba). Un segundo cargo aprobado sobre un pago ya cobrado no cambia ese pago: se devuelve en el proveedor (`payment.refund_duplicate`), se audita y alerta. Es una corrección de cobro, no un reembolso: no crea `refund_records`.
  - **Intentos de cobro (`payment_attempts`):** cada `token_ws` o cargo se guarda antes de entregarlo al navegador. `commit` se ejecuta siempre en el servidor, **y solo si la reserva sigue impaga**; un solo intento a la vez puede estar capturando. `payment.reconcile` consulta al proveedor los intentos sin resultado (10 y 60 minutos, y luego a diario hasta el sexto día).
  - Un pago acreditado después de que el cliente canceló su reserva sin pagar queda `forfeited`.
- **`RescheduleRequestStatus`:** `pending | approved | rejected | withdrawn | expired`.
  - **Regla innegociable de reagendamiento:** las acciones del cliente (web, cuenta global, magic link, WhatsApp) **solo** insertan `reschedule_requests(status='pending')` (máximo 1 `pending` por reserva). **Nunca** modifican `booking_allocations` ni bloquean el horario propuesto.
  - Aprobación atómica por `owner`, `admin` o `staff` con `can_approve = TRUE` y asignado al recurso (sin cambiar de profesional): limpia holds vencidos en rango destino → bloquea recursos `id ASC` (`FOR UPDATE` si `pooled`) → revalida `blackouts` y `external_busy_blocks` → libera filas anteriores (`holds_slot = FALSE, released_at = now(), released_reason = 'rescheduled'`) → inserta nuevas (`holds_slot = TRUE`; rollback total ante `23P01` conservando cita original intacta) → actualiza `bookings` a `confirmed` → cierra `reschedule_requests` como `approved` → inserta `audit_events` y encola `outbox_jobs` (aviso, GCal, `tenant_next_availability`).
  - `staff_direct` (`origin='staff_direct'`, exclusivo `owner`/`admin`): ejecuta la misma transacción atómica dejando registro `approved`.
    Cierra además, en la misma transacción, la solicitud `pending` que tenga la reserva (queda `rejected`, con el integrante como revisor).
  - `cancelled_by_tenant`: libera `holds_slot = FALSE` (`released_reason = 'cancelled_by_tenant'`, conservando la fila para trazabilidad/ABAC), **no** marca `forfeited`, el cliente elige (él, desde su enlace o su cuenta; no lo registra el local) entre solicitar reagendamiento conservando el crédito o recibir `refund_records(reason='tenant_cancelled', status='pending')`. Son **excluyentes**: con un reembolso registrado no se puede reagendar, y solo existe reembolso `tenant_cancelled` mientras la reserva está en `cancelled_by_tenant` (la base lo impone).

---

## 7. Esquema Exacto de Base de Datos (PostgreSQL, en orden de migración)

> Todas las columnas de dinero son `BIGINT` (`Clp(i64)`). Todos los timestamps son `TIMESTAMPTZ`. Los PK son `UUID PRIMARY KEY` (salvo tablas compuestas o `wamid`/dedupe). Donde dice `[RLS]`, aplicar `ENABLE` + `FORCE ROW LEVEL SECURITY`.

### `0001_extensions.sql`
`CREATE EXTENSION IF NOT EXISTS btree_gist; pg_trgm; postgis; pgcrypto;`

### `0002_encryption_and_identity.sql`
- **`encryption_keys`**: `id UUID PK`, `scope_type TEXT CHECK (scope_type IN ('tenant_integration','platform_account','tenant_subject','guest_booking'))`, `scope_id UUID NOT NULL`, `kek_version INT NOT NULL`, `wrapped_dek BYTEA NULL`, `algorithm TEXT NOT NULL CHECK (algorithm IN ('aes-256-gcm','xchacha20-poly1305'))`, `created_at`, `shredded_at TIMESTAMPTZ NULL`, `CHECK ((shredded_at IS NULL AND wrapped_dek IS NOT NULL) OR (shredded_at IS NOT NULL AND wrapped_dek IS NULL))`. Índice `INDEX (scope_type, scope_id)`.
- **`accounts`**: `id UUID PK`, `key_id UUID NOT NULL REFERENCES encryption_keys(id)`, `email_enc BYTEA NULL`, `email_bidx BYTEA NULL UNIQUE`, `phone_e164_enc BYTEA NULL`, `phone_bidx BYTEA NULL UNIQUE`, `email_verified_at NULL`, `phone_verified_at NULL`, `auth_version INT NOT NULL DEFAULT 1`, `status TEXT NOT NULL CHECK (status IN ('active','suspended','deleted'))`, `created_at`, `updated_at`, `CHECK (status = 'deleted' OR email_bidx IS NOT NULL OR phone_bidx IS NOT NULL)`.
- **`password_credentials`**: `account_id UUID PK REFERENCES accounts(id) ON DELETE CASCADE`, `password_hash TEXT NOT NULL`, `updated_at`.
- **`passkey_credentials`**: `id UUID PK`, `account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE`, `credential_id BYTEA NOT NULL UNIQUE`, `public_key BYTEA NOT NULL`, `sign_count BIGINT NOT NULL DEFAULT 0`, `transports TEXT[] NOT NULL DEFAULT '{}'`, `device_label TEXT NOT NULL`, `last_used_at NULL`, `created_at`.
- **`mfa_factors`**: `id UUID PK`, `account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE`, `factor_type TEXT NOT NULL CHECK (factor_type IN ('totp','recovery_code_set'))`, `key_id UUID NOT NULL REFERENCES encryption_keys(id)`, `secret_enc BYTEA NULL`, `recovery_hashes BYTEA[] NULL`, `verified_at NULL`, `created_at`, `UNIQUE (account_id, factor_type)`.
- **`auth_sessions`**: `id UUID PK`, `account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE`, `family_id UUID NOT NULL`, `refresh_token_hash BYTEA NOT NULL UNIQUE`, `audience TEXT NOT NULL CHECK (audience IN ('customer','staff','platform_admin'))`, `active_tenant_id UUID NULL`, `device_label TEXT NULL`, `ip_prefix TEXT NULL`, `user_agent_hash BYTEA NULL`, `amr TEXT[] NOT NULL`, `auth_time TIMESTAMPTZ NOT NULL`, `expires_at TIMESTAMPTZ NOT NULL`, `rotated_at TIMESTAMPTZ NULL`, `revoked_at TIMESTAMPTZ NULL`, `created_at`. Índice `(family_id)`, `(account_id, revoked_at)`.
- **`platform_admins`**: `account_id UUID PK REFERENCES accounts(id)`, `status TEXT NOT NULL CHECK (status IN ('active','suspended'))`, `created_at`.

### `0003_tenants_and_members.sql`
- **`tenants`** `[RLS]`: `id UUID PK`, `slug TEXT NOT NULL UNIQUE`, `name TEXT NOT NULL`, `category TEXT NOT NULL CHECK (category IN ('hair_salon','beauty_salon','tattoo_studio'))`, `description TEXT NOT NULL DEFAULT ''`, `address TEXT NOT NULL DEFAULT ''`, `commune TEXT NOT NULL DEFAULT ''`, `region TEXT NOT NULL DEFAULT ''`, `location GEOGRAPHY(Point,4326) NULL`, `timezone TEXT NOT NULL DEFAULT 'America/Santiago'`, `default_hold_minutes INT NOT NULL DEFAULT 15 CHECK (default_hold_minutes BETWEEN 10 AND 15)`, `default_buffer_before_min INT NOT NULL DEFAULT 0 CHECK (default_buffer_before_min >= 0)`, `default_buffer_after_min INT NOT NULL DEFAULT 0 CHECK (default_buffer_after_min >= 0)`, `approval_payment_ttl_hours INT NOT NULL DEFAULT 24 CHECK (approval_payment_ttl_hours BETWEEN 1 AND 168)`, `dpa_version_accepted TEXT NULL`, `dpa_accepted_at TIMESTAMPTZ NULL`, `dpa_accepted_by_account_id UUID NULL REFERENCES accounts(id)`, `onboarding_status TEXT NOT NULL DEFAULT 'draft' CHECK (onboarding_status IN ('draft','published'))`, `is_published BOOL NOT NULL DEFAULT FALSE`, `subscription_status TEXT NOT NULL DEFAULT 'trial' CHECK (subscription_status IN ('trial','active','past_due','cancelled'))`, `status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','closed'))`, `created_at`, `updated_at`. Índice `GIST (location)`, `GIN (name gin_trgm_ops)`.
- **`tenant_members`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL REFERENCES tenants(id)`, `account_id UUID NOT NULL REFERENCES accounts(id)`, `role TEXT NOT NULL CHECK (role IN ('owner','admin','staff'))`, `can_approve BOOL NOT NULL DEFAULT FALSE`, `auth_version INT NOT NULL DEFAULT 1`, `status TEXT NOT NULL CHECK (status IN ('active','invited','disabled'))`, `created_at`, `updated_at`, `UNIQUE (tenant_id, id)`, `UNIQUE (tenant_id, account_id)`.
- **`tenant_integrations`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL REFERENCES tenants(id)`, `provider TEXT NOT NULL CHECK (provider IN ('mock','mercadopago','webpay','google_calendar','whatsapp','email'))`, `status TEXT NOT NULL CHECK (status IN ('unconfigured','verified','error','disabled'))`, `key_id UUID NOT NULL REFERENCES encryption_keys(id)`, `credentials_enc BYTEA NOT NULL`, `webhook_secret_enc BYTEA NULL`, `external_account_id TEXT NULL`, `last_verified_at NULL`, `updated_at`, `UNIQUE (tenant_id, provider)`.
- **`customers`** `[RLS]`: `id UUID PK`, `account_id UUID NOT NULL UNIQUE REFERENCES accounts(id)`, `key_id UUID NOT NULL REFERENCES encryption_keys(id)`, `full_name_enc BYTEA NULL`, `email_enc BYTEA NULL`, `phone_e164_enc BYTEA NULL`, `created_at`, `updated_at`.
- **`tenant_customers`** `[RLS]`: `tenant_id UUID NOT NULL REFERENCES tenants(id)`, `customer_id UUID NOT NULL REFERENCES customers(id)`, `key_id UUID NOT NULL REFERENCES encryption_keys(id)`, `internal_notes_enc BYTEA NULL`, `no_show_count INT NOT NULL DEFAULT 0`, `completed_count INT NOT NULL DEFAULT 0`, `is_blocked BOOL NOT NULL DEFAULT FALSE`, `created_at`, `updated_at`, `PRIMARY KEY (tenant_id, customer_id)`.
- **`break_glass_grants`** `[RLS]`: `id UUID PK`, `platform_admin_account_id UUID NOT NULL REFERENCES platform_admins(account_id)`, `tenant_id UUID NOT NULL REFERENCES tenants(id)`, `ticket_ref TEXT NOT NULL`, `reason TEXT NOT NULL`, `approved_by_owner_id UUID NULL REFERENCES accounts(id)`, `legal_order_ref TEXT NULL`, `scopes TEXT[] NOT NULL`, `starts_at TIMESTAMPTZ NOT NULL`, `expires_at TIMESTAMPTZ NOT NULL`, `revoked_at TIMESTAMPTZ NULL`, `created_at`, `CHECK (approved_by_owner_id IS NOT NULL OR legal_order_ref IS NOT NULL)`, `CHECK (expires_at > starts_at)`, `CHECK (NOT ('integrations:write' = ANY(scopes)))`.

### `0004_catalog_and_schedule.sql`
- **`resources`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL REFERENCES tenants(id)`, `resource_type TEXT NOT NULL CHECK (resource_type IN ('space','chair','box','station','professional'))`, `public_name TEXT NOT NULL`, `public_avatar_url TEXT NULL`, `allocation_mode TEXT NOT NULL CHECK (allocation_mode IN ('exclusive','pooled'))`, `max_capacity INT NOT NULL DEFAULT 1`, `assigned_member_id UUID NULL`, `is_active BOOL NOT NULL DEFAULT TRUE`, `created_at`, `UNIQUE (tenant_id, id)`, `FOREIGN KEY (tenant_id, assigned_member_id) REFERENCES tenant_members(tenant_id, id)`, `CHECK ((allocation_mode = 'exclusive' AND max_capacity = 1) OR (allocation_mode = 'pooled' AND max_capacity >= 2))`.
- **`services`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL REFERENCES tenants(id)`, `name TEXT NOT NULL`, `description TEXT NOT NULL DEFAULT ''`, `duration_mode TEXT NOT NULL CHECK (duration_mode IN ('fixed','range'))`, `min_duration_min INT NOT NULL CHECK (min_duration_min > 0)`, `max_duration_min INT NOT NULL`, `step_min INT NOT NULL DEFAULT 15 CHECK (step_min > 0)`, `buffer_before_min INT NULL CHECK (buffer_before_min >= 0)`, `buffer_after_min INT NULL CHECK (buffer_after_min >= 0)`, `price_clp BIGINT NOT NULL CHECK (price_clp >= 0)`, `deposit_type TEXT NOT NULL CHECK (deposit_type IN ('fixed_clp','percentage'))`, `deposit_value BIGINT NOT NULL`, `allow_full_payment BOOL NOT NULL DEFAULT TRUE`, `requires_approval BOOL NOT NULL DEFAULT FALSE`, `requires_age_consent BOOL NOT NULL DEFAULT FALSE`, `allows_reference_images BOOL NOT NULL DEFAULT FALSE`, `max_reference_images INT NOT NULL DEFAULT 0 CHECK (max_reference_images BETWEEN 0 AND 5)`, `may_collect_sensitive_data BOOL NOT NULL DEFAULT FALSE`, `is_active BOOL NOT NULL DEFAULT TRUE`, `UNIQUE (tenant_id, id)`, `CHECK ((duration_mode = 'fixed' AND min_duration_min = max_duration_min) OR (duration_mode = 'range' AND min_duration_min <= max_duration_min))`, `CHECK ((deposit_type = 'percentage' AND deposit_value BETWEEN 1 AND 100) OR (deposit_type = 'fixed_clp' AND deposit_value >= 0 AND deposit_value <= price_clp))`. Índice `GIN (name gin_trgm_ops)`.
- **`service_addons`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL REFERENCES tenants(id)`, `service_id UUID NOT NULL`, `name TEXT NOT NULL`, `duration_delta_min INT NOT NULL DEFAULT 0 CHECK (duration_delta_min >= 0)`, `price_delta_clp BIGINT NOT NULL DEFAULT 0 CHECK (price_delta_clp >= 0)`, `is_active BOOL NOT NULL DEFAULT TRUE`, `UNIQUE (tenant_id, id)`, `FOREIGN KEY (tenant_id, service_id) REFERENCES services(tenant_id, id)`. Índice `GIN (name gin_trgm_ops)`.
- **`service_resource_requirements`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL`, `service_id UUID NOT NULL`, `resource_id UUID NULL` (NULL si acepta cualquiera del `resource_type`), `resource_type TEXT NOT NULL CHECK (resource_type IN ('space','chair','box','station','professional'))`, `quantity INT NOT NULL DEFAULT 1 CHECK (quantity > 0)`, `FOREIGN KEY (tenant_id, service_id) REFERENCES services(tenant_id, id)`, `FOREIGN KEY (tenant_id, resource_id) REFERENCES resources(tenant_id, id)`.
- **`availability_rules`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL`, `resource_id UUID NULL`, `rule_type TEXT NOT NULL CHECK (rule_type IN ('slot_template','open_window'))`, `day_of_week SMALLINT NOT NULL CHECK (day_of_week BETWEEN 0 AND 6)`, `local_start TIME NOT NULL`, `local_end TIME NOT NULL`, `valid_from DATE NULL`, `valid_until DATE NULL`, `is_active BOOL NOT NULL DEFAULT TRUE`, `FOREIGN KEY (tenant_id, resource_id) REFERENCES resources(tenant_id, id)`, `CHECK (local_end > local_start)`.
- **`blackouts`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL REFERENCES tenants(id)`, `resource_id UUID NULL`, `blocked_range TSTZRANGE NOT NULL`, `reason TEXT NOT NULL DEFAULT ''`, `created_by_member_id UUID NULL`, `FOREIGN KEY (tenant_id, resource_id) REFERENCES resources(tenant_id, id)`, `FOREIGN KEY (tenant_id, created_by_member_id) REFERENCES tenant_members(tenant_id, id)`. Índice `GIST (tenant_id, blocked_range)`.
- **`calendar_sync_states`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL REFERENCES tenants(id)`, `resource_id UUID NULL`, `provider TEXT NOT NULL CHECK (provider IN ('google_calendar'))`, `external_calendar_id TEXT NOT NULL`, `sync_token TEXT NULL`, `watch_channel_id TEXT NULL UNIQUE`, `watch_resource_id TEXT NULL`, `watch_token_hash BYTEA NULL`, `watch_expires_at TIMESTAMPTZ NULL`, `last_synced_at NULL`, `UNIQUE (tenant_id, id)`, `UNIQUE (tenant_id, provider, external_calendar_id)`, `FOREIGN KEY (tenant_id, resource_id) REFERENCES resources(tenant_id, id)`.
- **`external_busy_blocks`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL`, `sync_state_id UUID NOT NULL`, `resource_id UUID NULL`, `external_event_id TEXT NOT NULL`, `busy_range TSTZRANGE NOT NULL`, `updated_at`, `UNIQUE (tenant_id, sync_state_id, external_event_id)`, `FOREIGN KEY (tenant_id, sync_state_id) REFERENCES calendar_sync_states(tenant_id, id) ON DELETE CASCADE`, `FOREIGN KEY (tenant_id, resource_id) REFERENCES resources(tenant_id, id)`. Índice `GIST (tenant_id, busy_range)`.
- **`tenant_next_availability`** `[RLS]`: `tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE`, `local_date DATE NOT NULL`, `has_available_slot BOOL NOT NULL`, `earliest_slot_at TIMESTAMPTZ NULL`, `updated_at TIMESTAMPTZ NOT NULL`, `PRIMARY KEY (tenant_id, local_date)`. Índice `(local_date, has_available_slot, tenant_id)`.

### `0005_bookings_payments_reschedule.sql`
- **`bookings`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL REFERENCES tenants(id)`, `customer_id UUID NULL REFERENCES customers(id)`, `subject_key_id UUID NOT NULL REFERENCES encryption_keys(id)`, `guest_name_enc BYTEA NULL`, `guest_email_enc BYTEA NULL`, `guest_email_bidx BYTEA NULL`, `guest_phone_e164_enc BYTEA NULL`, `guest_phone_bidx BYTEA NULL`, `channel TEXT NOT NULL CHECK (channel IN ('web','whatsapp','admin'))`, `service_id UUID NOT NULL`, `requested_start_at TIMESTAMPTZ NOT NULL`, `requested_end_at TIMESTAMPTZ NOT NULL`, `approved_by_member_id UUID NULL`, `total_price_clp BIGINT NOT NULL CHECK (total_price_clp >= 0)`, `deposit_amount_clp BIGINT NOT NULL CHECK (deposit_amount_clp >= 0 AND deposit_amount_clp <= total_price_clp)`, `amount_due_now_clp BIGINT NOT NULL CHECK (amount_due_now_clp >= 0 AND amount_due_now_clp <= total_price_clp)`, `currency TEXT NOT NULL DEFAULT 'CLP' CHECK (currency = 'CLP')`, `payment_mode TEXT NOT NULL CHECK (payment_mode IN ('deposit','full'))`, `status TEXT NOT NULL CHECK (status IN ('pending_approval','pending_payment','confirmed','checked_in','completed','no_show','cancelled_by_client','cancelled_by_tenant','rejected','expired','expired_refund_required'))`, `hold_expires_at TIMESTAMPTZ NULL`, `manage_token_hash BYTEA NOT NULL UNIQUE`, `customer_notes_enc BYTEA NULL`, `idempotency_key TEXT NOT NULL`, `external_calendar_event_id TEXT NULL`, `created_at`, `updated_at`, `UNIQUE (tenant_id, id)`, `UNIQUE (tenant_id, idempotency_key)`, `FOREIGN KEY (tenant_id, service_id) REFERENCES services(tenant_id, id)`, `FOREIGN KEY (tenant_id, approved_by_member_id) REFERENCES tenant_members(tenant_id, id)`, `CHECK (requested_end_at > requested_start_at)`. (No existe `full_payment_cancel_policy_snapshot`: todo pago es no reembolsable ante falta del cliente).
- **`booking_items`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL`, `booking_id UUID NOT NULL`, `item_type TEXT NOT NULL CHECK (item_type IN ('base_service','addon'))`, `source_id UUID NOT NULL`, `name_snapshot TEXT NOT NULL`, `duration_delta_min INT NOT NULL`, `price_delta_clp BIGINT NOT NULL`, `FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id) ON DELETE CASCADE`.
- **`booking_allocations`** `[RLS]`:
  ```sql
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL,
  booking_id UUID NOT NULL,
  resource_id UUID NOT NULL,
  allocation_mode TEXT NOT NULL CHECK (allocation_mode IN ('exclusive', 'pooled')),
  service_range TSTZRANGE NOT NULL,
  blocked_range TSTZRANGE NOT NULL,
  seats_reserved INT NOT NULL DEFAULT 1 CHECK (seats_reserved > 0),
  holds_slot BOOLEAN NOT NULL DEFAULT TRUE,
  released_at TIMESTAMPTZ NULL,
  released_reason TEXT NULL CHECK (released_reason IN ('expired','cancelled_by_client','cancelled_by_tenant','no_show','rescheduled')),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, resource_id) REFERENCES resources(tenant_id, id),
  -- holds_slot = FALSE sin liberación = asignación tentativa (reserva en pending_approval)
  CHECK ((released_at IS NULL) = (released_reason IS NULL)),
  CHECK (NOT holds_slot OR released_at IS NULL),
  CHECK (blocked_range @> service_range),
  CONSTRAINT no_overlap_exclusive_resource
      EXCLUDE USING gist (
          tenant_id WITH =,
          resource_id WITH =,
          blocked_range WITH &&
      )
      WHERE (allocation_mode = 'exclusive' AND holds_slot = TRUE)
  ```
  *(PROHIBIDO usar `now()` en predicados de índices parciales).*
- **`booking_sensitive_notes`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL`, `booking_id UUID NOT NULL`, `key_id UUID NOT NULL REFERENCES encryption_keys(id)`, `content_enc BYTEA NULL`, `created_by_account_id UUID NULL REFERENCES accounts(id)`, `created_at`, `updated_at`, `shredded_at TIMESTAMPTZ NULL`, `FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id) ON DELETE CASCADE`.
- **`reschedule_requests`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL`, `booking_id UUID NOT NULL`, `origin TEXT NOT NULL CHECK (origin IN ('client_request','tenant_cancelled_recovery','staff_direct'))`, `proposed_start_at TIMESTAMPTZ NOT NULL`, `proposed_end_at TIMESTAMPTZ NOT NULL`, `proposed_resource_ids UUID[] NOT NULL`, `reason TEXT NOT NULL DEFAULT ''`, `status TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','withdrawn','expired'))`, `requested_by_customer_id UUID NULL REFERENCES customers(id)`, `requested_by_member_id UUID NULL`, `reviewed_by_member_id UUID NULL`, `reviewed_at TIMESTAMPTZ NULL`, `resolution_notes TEXT NULL`, `created_at`, `FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id) ON DELETE CASCADE`, `FOREIGN KEY (tenant_id, requested_by_member_id) REFERENCES tenant_members(tenant_id, id)`, `FOREIGN KEY (tenant_id, reviewed_by_member_id) REFERENCES tenant_members(tenant_id, id)`, `CHECK (proposed_end_at > proposed_start_at)`. Índice único parcial: `CREATE UNIQUE INDEX uq_one_pending_reschedule ON reschedule_requests (tenant_id, booking_id) WHERE status = 'pending';`.
- **`booking_consents`** `[RLS, APPEND-ONLY]`: `id UUID PK`, `tenant_id UUID NOT NULL`, `booking_id UUID NOT NULL`, `consent_type TEXT NOT NULL CHECK (consent_type IN ('payment_non_refundable','age_18_plus','tattoo_terms'))`, `document_version TEXT NOT NULL`, `statement_text_sha256 BYTEA NOT NULL`, `key_id UUID NOT NULL REFERENCES encryption_keys(id)`, `accepted_by_name_enc BYTEA NULL`, `client_ip_enc BYTEA NULL`, `user_agent_enc BYTEA NULL`, `signature_storage_key TEXT NULL`, `declared_at TIMESTAMPTZ NOT NULL`, `FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id)`.
- **`booking_attachments`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL`, `booking_id UUID NOT NULL`, `storage_key TEXT NOT NULL UNIQUE`, `mime_type TEXT NOT NULL CHECK (mime_type IN ('image/jpeg','image/png','image/webp'))`, `size_bytes INT NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 5242880)`, `width_px INT NULL`, `height_px INT NULL`, `sha256 BYTEA NULL`, `status TEXT NOT NULL CHECK (status IN ('pending_upload','processing','ready','rejected','deleted'))`, `created_at`, `deleted_at TIMESTAMPTZ NULL`, `FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id) ON DELETE CASCADE`.
- **`payments`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL`, `booking_id UUID NOT NULL`, `provider TEXT NOT NULL CHECK (provider IN ('mock','mercadopago','webpay'))`, `external_payment_id TEXT NULL`, `payment_type TEXT NOT NULL CHECK (payment_type IN ('deposit','full'))`, `amount_clp BIGINT NOT NULL CHECK (amount_clp > 0)`, `status TEXT NOT NULL CHECK (status IN ('initiated','paid','failed','forfeited','partially_refunded','refunded'))`, `idempotency_key TEXT NOT NULL`, `paid_at TIMESTAMPTZ NULL`, `forfeited_at TIMESTAMPTZ NULL`, `created_at`, `updated_at`, `UNIQUE (tenant_id, id)`, `UNIQUE (tenant_id, idempotency_key)`, `FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id)`, `CHECK (status <> 'forfeited' OR forfeited_at IS NOT NULL)`.
- **`payment_webhook_events`** `[RLS]`: `provider TEXT NOT NULL`, `external_event_id TEXT NOT NULL`, `tenant_id UUID NOT NULL REFERENCES tenants(id)`, `payment_id UUID NULL`, `payload_sha256 BYTEA NOT NULL`, `processed_at TIMESTAMPTZ NOT NULL`, `PRIMARY KEY (provider, external_event_id)`, `FOREIGN KEY (tenant_id, payment_id) REFERENCES payments(tenant_id, id)`.
- **`refund_records`** `[RLS]`: `id UUID PK`, `tenant_id UUID NOT NULL`, `payment_id UUID NOT NULL`, `booking_id UUID NOT NULL`, `amount_clp BIGINT NOT NULL CHECK (amount_clp > 0)`, `reason TEXT NOT NULL CHECK (reason IN ('tenant_cancelled','late_payment_slot_taken'))`, `status TEXT NOT NULL CHECK (status IN ('required','pending','processed','failed'))`, `provider_refund_id TEXT NULL`, `resolved_by_member_id UUID NULL`, `notes TEXT NOT NULL DEFAULT ''`, `created_at`, `updated_at`, `FOREIGN KEY (tenant_id, payment_id) REFERENCES payments(tenant_id, id)`, `FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id)`, `FOREIGN KEY (tenant_id, resolved_by_member_id) REFERENCES tenant_members(tenant_id, id)`.

### `0006_privacy_audit_comms_outbox.sql`
- **`privacy_consents`** `[RLS, APPEND-ONLY]`: `id UUID PK`, `tenant_id UUID NULL REFERENCES tenants(id)`, `account_id UUID NULL REFERENCES accounts(id)`, `booking_id UUID NULL`, `purpose TEXT NOT NULL CHECK (purpose IN ('booking_contract','operational_reminders','sensitive_data_processing','marketing_communications'))`, `granted BOOL NOT NULL`, `supersedes_id UUID NULL REFERENCES privacy_consents(id)`, `policy_version TEXT NOT NULL`, `text_sha256 BYTEA NOT NULL`, `channel TEXT NOT NULL CHECK (channel IN ('web','whatsapp','admin'))`, `recorded_at TIMESTAMPTZ NOT NULL`. *(La revocación se registra insertando una nueva fila con `granted = FALSE` y `supersedes_id`, manteniendo la tabla 100% inmutable).*
- **`data_subject_requests`** `[RLS]`: `id UUID PK`, `tenant_id UUID NULL REFERENCES tenants(id)`, `account_id UUID NULL REFERENCES accounts(id)`, `key_id UUID NOT NULL REFERENCES encryption_keys(id)`, `requester_email_enc BYTEA NULL`, `request_type TEXT NOT NULL CHECK (request_type IN ('access','rectification','suppression','opposition','portability','restriction'))`, `status TEXT NOT NULL CHECK (status IN ('received','verifying','in_progress','completed','partially_completed_legal_retention','rejected'))`, `received_at TIMESTAMPTZ NOT NULL`, `legal_due_at TIMESTAMPTZ NOT NULL`, `completed_at TIMESTAMPTZ NULL`, `resolution_summary TEXT NOT NULL DEFAULT ''`, `export_storage_key TEXT NULL`.
- **`retention_policies`** `[RLS]`: `id UUID PK`, `tenant_id UUID NULL REFERENCES tenants(id)` (NULL = default global), `data_category TEXT NOT NULL CHECK (data_category IN ('reference_attachments','sensitive_notes','expired_drafts','whatsapp_sessions','audit_logs','accounting_records'))`, `retention_days INT NOT NULL CHECK (retention_days > 0)`, `max_allowed_days INT NOT NULL CHECK (retention_days <= max_allowed_days)`, `UNIQUE (tenant_id, data_category)`.
- **`data_processors`**: `id UUID PK`, `name TEXT NOT NULL UNIQUE`, `purpose TEXT NOT NULL`, `data_categories TEXT[] NOT NULL`, `hosting_country TEXT NOT NULL`, `transfer_mechanism TEXT NOT NULL`, `dpa_signed_at DATE NULL`, `is_active BOOL NOT NULL DEFAULT TRUE`.
- **`security_incidents`**: `id UUID PK`, `severity TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical'))`, `summary TEXT NOT NULL`, `affected_tenant_ids UUID[] NOT NULL DEFAULT '{}'`, `affected_data_categories TEXT[] NOT NULL DEFAULT '{}'`, `detected_at TIMESTAMPTZ NOT NULL`, `contained_at TIMESTAMPTZ NULL`, `authority_notified_at TIMESTAMPTZ NULL`, `subjects_notified_at TIMESTAMPTZ NULL`, `status TEXT NOT NULL CHECK (status IN ('open','contained','closed'))`.
- **`audit_chain_heads`** `[RLS]`: `scope_key TEXT PRIMARY KEY` (`'platform'` o `'tenant:' || tenant_id`), `tenant_id UUID NULL`, `last_seq BIGINT NOT NULL DEFAULT 0`, `last_hash BYTEA NOT NULL`, `updated_at TIMESTAMPTZ NOT NULL`.
- **`audit_events`** `[RLS, APPEND-ONLY]`: `id UUID PK`, `scope_key TEXT NOT NULL`, `seq_num BIGINT NOT NULL`, `tenant_id UUID NULL`, `actor_type TEXT NOT NULL CHECK (actor_type IN ('account','guest','system','webhook','platform_admin'))`, `actor_id UUID NULL`, `break_glass_grant_id UUID NULL REFERENCES break_glass_grants(id)`, `action TEXT NOT NULL`, `resource_type TEXT NOT NULL`, `resource_id UUID NULL`, `metadata JSONB NOT NULL DEFAULT '{}'::jsonb` (sin PII ni tokens), `prev_hash BYTEA NOT NULL`, `entry_hash BYTEA NOT NULL`, `created_at TIMESTAMPTZ NOT NULL`, `UNIQUE (scope_key, seq_num)`.
- **`whatsapp_inbound_events`**: `wamid TEXT PRIMARY KEY`, `tenant_id UUID NULL`, `received_at TIMESTAMPTZ NOT NULL`, `expires_at TIMESTAMPTZ NOT NULL`.
- **`whatsapp_sessions`** `[RLS]`: `id UUID PK`, `tenant_id UUID NULL REFERENCES tenants(id)`, `phone_bidx BYTEA NOT NULL`, `phone_e164_enc BYTEA NULL`, `key_id UUID NOT NULL REFERENCES encryption_keys(id)`, `state TEXT NOT NULL`, `draft_payload JSONB NOT NULL DEFAULT '{}'::jsonb`, `last_message_id TEXT NULL`, `expires_at TIMESTAMPTZ NOT NULL`, `updated_at`. Índices únicos parciales: `(phone_bidx) WHERE tenant_id IS NULL` y `(tenant_id, phone_bidx) WHERE tenant_id IS NOT NULL`.
- **`outbox_jobs`** `[RLS]`: `id UUID PK`, `tenant_id UUID NULL REFERENCES tenants(id)`, `job_type TEXT NOT NULL`, `dedupe_key TEXT NOT NULL UNIQUE`, `payload JSONB NOT NULL`, `status TEXT NOT NULL CHECK (status IN ('pending','processing','done','dead_letter'))`, `attempts INT NOT NULL DEFAULT 0`, `max_attempts INT NOT NULL DEFAULT 5`, `locked_at TIMESTAMPTZ NULL`, `locked_by TEXT NULL`, `run_at TIMESTAMPTZ NOT NULL`, `last_error TEXT NULL`, `created_at`, `updated_at`. Índice `(status, run_at) WHERE status = 'pending'`.

### `0007_rls_grants_and_public_views.sql`
- `ENABLE` + `FORCE ROW LEVEL SECURITY` en todas las tablas marcadas `[RLS]`.
- **Bloqueo de columnas** (trigger `app.guard_columns`, además de RLS): montos, ítems y vínculos de una reserva, pago o reembolso son inmutables; cliente, invitado y `staff` solo modifican las columnas propias de su operación; publicar/DPA es del `owner`, suspender de la plataforma; una concesión *break-glass* no se amplía. Todo cambio nuevo de columna debe declararse en el trigger.
- Políticas tenant, ABAC (`staff` → `booking_allocations` → `resources.assigned_member_id`), `customer` global (`app.customer_id`), `guest` (`manage_token_hash`), `break_glass_grant_id` vigente, `app_migrator` para vistas públicas y triggers append-only en `audit_events`, `booking_consents` y `privacy_consents`.

### `0008_booking_engine.sql`
- Funciones `SECURITY DEFINER` y políticas `TO app_migrator` para la disponibilidad pública en vivo, el conteo de asignaciones vigentes y los locales con vencimientos pendientes.
- **Abono mínimo (§6.3):** endurece los `CHECK` de `0004` y `0005`. `services`: `price_clp > 0` y abono de al menos el 20 %. `bookings`: `deposit_amount_clp > 0` y al menos el 20 % de `total_price_clp`.
- `app.is_booking_blocked(email_bidx, phone_bidx)` (`SECURITY DEFINER`, solo en scope `booking_create`): responde sí o no sin exponer cuentas ni cartera.

### `0009_payments_and_self_service.sql`
- `app.booking_by_manage_token()` (`SECURITY DEFINER`, scope `guest_lookup`): resuelve local y reserva a partir del SHA-256 del enlace.
- Índice único `refund_records (tenant_id, payment_id)`: un reembolso por pago.

### `0010_onboarding_and_directory.sql`
- Triggers diferidos en `bookings`, `booking_allocations`, `availability_rules`, `blackouts`, `external_busy_blocks`, `services`, `service_resource_requirements`, `resources` y `tenants` encolan un único job `availability.recompute` por local (*debounce* de 5 s).
- `app.schedule_availability()` (`SECURITY DEFINER`): encola los locales publicados cuyo horizonte quedó corto (cambio de día local) o cuya primera hora de hoy ya pasó.
- `search_public_tenants` recibe la ventana como días desde el "hoy" de cada local y devuelve además `distance_m` y `next_slot_at`. `next_7_days` incluye hoy.

### `0011_privacy_and_storage.sql`
- `data_subject_requests.subject_booking_id` (solicitudes de un invitado) y política del worker para solicitudes sin local.
- Único parcial en `privacy_consents (supersedes_id)`: un consentimiento se revoca una vez.
- El titular confirma sus propios adjuntos; el worker vacía el texto libre de `reschedule_requests` al suprimir; una clave de cartera destruida se reemplaza si el cliente vuelve a reservar.
- Trigger `app.retention_bounds`: un local no supera el `max_allowed_days` global. Siembra las políticas globales de §8.
- `app.tenants_for_retention()` y `app.tenants_with_privacy_work()` (`SECURITY DEFINER`).

### `0012_integrations_outbox.sql`
- `bookings.manage_token_enc`: el token del enlace de gestión cifrado con la clave del titular, para incluir el enlace en los correos; la supresión ARSOP lo nulifica.
- `bookings.external_calendar_state_id`: calendario donde se publicó el evento de la cita.
- Únicos parciales en `calendar_sync_states`: un calendario general por local y uno por recurso.
- `app.tenants_with_outbox_work(text[])` y `app.tenants_with_calendars()` (`SECURITY DEFINER`).

### `0013_whatsapp.sql`
- Único parcial en `tenant_integrations (external_account_id) WHERE provider = 'whatsapp'`: un número propio identifica a un local.
- `app.whatsapp_bookings(phone_bidx)` (`SECURITY DEFINER`, scope `system_worker`): citas futuras hechas por WhatsApp desde ese número; solo identificadores.
- `app.unpaid_whatsapp_bookings(phone_bidx)` (`SECURITY DEFINER`, scope `booking_create`): cuenta las reservas sin pagar o sin aprobar, serializando por local y número.

### `0014_deadlines_and_hardening.sql` a `0017_privacy_retention_audit.sql` (auditoría de diciembre de 2026)
- `0014`: vencimiento por hora de inicio, claves únicas de cobro y de eventos por local, `scope_type NOT NULL`, solo el flujo de pago puede fijar `confirmed`, sin `DELETE` de `app_runtime` sobre reservas, notas y adjuntos, e índices de purga.
- `0015`: `payment_attempts` `[RLS]`; único parcial de un intento `committing` por pago.
- `0016`: `account_tokens` y `login_throttles`, tablas de identidad sin `tenant_id`, como `accounts`.
- `0017`: categoría de retención `guest_contacts`, lectura de consentimientos para quien accede a datos sensibles, `app.purge_technical()`, `app.audit_scopes()`, `whatsapp_inbound_events.processed_at` y `calendar_sync_states.full_synced_at`.

---

## 8. Privacidad por Diseño (Ley N° 21.719)

1. **Roles legales:** Plataforma = *Responsable* en cuentas globales (`accounts`, `customers`), directorio y logs de seguridad. Local = *Responsable* en cartera (`tenant_customers`), agenda, `booking_sensitive_notes`, `booking_consents` y `booking_attachments`; aquí la Plataforma actúa como *Encargado* (DPA obligatorio en `check_tenant_publishable`).
2. **Consentimientos granulares (prohibido agrupar o premarcar):** `booking_contract`, `operational_reminders`, `sensitive_data_processing` (exigido antes de guardar notas sensibles o emitir presign de adjuntos) y `marketing_communications` (opt-in explícito, revocable en 1 clic insertando fila `granted = FALSE`). Adicionalmente `booking_consents` exige `payment_non_refundable` en todo pago y `age_18_plus` si `service.requires_age_consent = TRUE`.
3. **Datos sensibles:** `booking_sensitive_notes` cifradas con DEK, excluidas de emails/WhatsApp y auditadas en cada lectura (`audit_events`).
4. **Derechos ARSOP + *Crypto-Shredding*:**
   - Acceso/Portabilidad vía `outbox_jobs` (paquete JSON + adjuntos en link firmado temporal).
   - Supresión ARSOP: distinguir alcance `tenant_id` vs global (`encryption_keys.scope_type = 'tenant_subject'` permite suprimir un local sin destruir la cuenta global ni citas en otro local). Elimina adjuntos en S3/R2, nulifica `*_enc` / `*_bidx` operativos y ejecuta `UPDATE encryption_keys SET wrapped_dek = NULL, shredded_at = now()`, preservando intactos `payments` y la prueba estructural hash de `booking_consents`.
5. **Retención, RAT, incidentes y menores:** worker diario ejecuta `retention_policies`; `data_processors` inventaría subencargados y transferencias internacionales; `security_incidents` registra alcance y notificaciones; gate `+18` obligatorio en tatuajes y política configurable para cuentas de menores.
6. **Supresión con obligaciones pendientes:** si el titular tiene citas vivas (`pending_approval`, `pending_payment`, `confirmed`, `checked_in`), una cancelada por el local cuyo pago aún espera elección, o reembolsos sin procesar, **no se borra nada**: la ejecución responde `409 subject_has_obligations` y la solicitud queda `in_progress` hasta que se cierren. La supresión no mueve dinero.
7. **Supresión de la cuenta global:** se hace en cascada (cuenta y su alcance en todos los locales, conservando `payments` y la evidencia de consentimientos). La pide el propio cliente con una sesión con segundo factor y la ejecuta un worker sin intervención. Espera mientras haya obligaciones (punto 6) o la cuenta sea miembro activo de un local o `platform_admin`.
8. **Plazos de retención por defecto (máximo):** imágenes de referencia 30 días tras la cita (180); notas sensibles 180 (730); reservas vencidas o rechazadas sin pago 7 (30); sesiones de WhatsApp 1 (7); contacto de invitados 365 días tras la cita (365), conservando `payments` y la evidencia de consentimientos. Limpieza técnica: sesiones vencidas y trabajos terminados a los 30 días, eventos de pago a los 24 meses. La auditoría y los registros contables no se borran.
9. **Plazo de respuesta ARSOP:** `ARSOP_RESPONSE_DAYS`, 30 por defecto; validar con asesoría legal. El paquete exportado se borra a las 48 horas.
10. **Revocación de `sensitive_data_processing`:** bloquea de inmediato la lectura de notas, el listado y la descarga de adjuntos (`403 consent_revoked`). Una URL ya firmada dura a lo más 5 minutos. El contenido se borra con su plazo de retención.
11. **Respaldos:** `deploy/export_suppressions.sh` guarda fuera del servidor los UUID de las claves destruidas; tras restaurar una copia se ejecuta `deploy/replay_suppressions.sh` **antes** de abrir el servicio.

---

## 9. Seguridad, Auditoría *Hash-Chained* y Hardening VPS

- **Cadena de hashes sin bifurcaciones:** dentro de la misma transacción, `SELECT last_seq, last_hash FROM audit_chain_heads WHERE scope_key = $1 FOR UPDATE`, incrementar `seq_num = last_seq + 1` y calcular `entry_hash = SHA-256(prev_hash || seq_num || actor_type || actor_id || action || resource_type || resource_id || canonical_metadata || created_at || scope_key || break_glass_grant_id)`, con cada campo precedido por su longitud para evitar ambigüedad. Cero PII o tokens en `audit_events.metadata` y en `tracing`.
- **Verificación externa:** un worker diario recorre cada cadena y publica su último hash en el almacenamiento (`audit-anchors/`); una cadena que no contiene su ancla anterior genera una alerta. El bucket debe impedir a la aplicación borrar esas versiones.
- **Rotación de la KEK:** `api rewrap-keys` reenvuelve las DEK vigentes con la KEK actual y queda auditado; recién entonces se retira la anterior.
- **Arranque:** con `APP_ENV=production` se rechazan proveedores simulados y textos legales en borrador o que no mencionen el retracto. Con cualquier ambiente, el servicio no arranca si su rol tiene `SUPERUSER`, `BYPASSRLS` o tablas propias.
- **Adjuntos (`ImageSanitizer`):** validar *magic bytes* (JPEG/PNG/WebP), <= 5 MB, <= 5 por reserva, `image::Limits` anti *decompression bomb*, decodificar y re-codificar en `spawn_blocking` (elimina EXIF/GPS y payloads), presigned GET 5 min en dominio separado sin cookies y `Content-Disposition: attachment`, cada descarga auditada.
- **Web/API:** `DefaultBodyLimit`, `tower_governor` + rate limit Caddy, CORS estricto, CSRF (`Origin` allowlist + `X-Requested-With` en mutaciones con cookie), `CSP`, `HSTS`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `subtle::ConstantTimeEq` en HMAC/tokens, `reqwest` con allowlist de dominios salientes (anti-SSRF).
- **Red y `systemd`:** PostgreSQL solo en `127.0.0.1`/red privada; `systemd` con `User=app`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `PrivateDevices=true`, `ProtectKernelTunables=true`, `ProtectControlGroups=true`, `CapabilityBoundingSet=`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `LockPersonality=true`, `RestrictSUIDSGID=true`, `MemoryMax=1G`.
- **Supply Chain CI:** `cargo-audit`, `cargo-deny`, `cargo clippy -- -D warnings`.

---

## 10. Integraciones Externas y Contratos REST (`/api/v1`)

### Orden de Integración (Chile)
1. `MockPaymentProvider` → 2. **MercadoPago Checkout Pro** (`x-signature` HMAC + consulta real + `X-Idempotency-Key`) → 3. Email + `.ics` → 4. **Transbank Webpay Plus** (`commit` server-side tras `token_ws`) → 5. **Google Calendar** bidireccional (`watch` + `syncToken` + `410 Gone` + anti-eco por `extendedProperties.private.booking_id`) → 6. **WhatsApp Cloud API** (número central MVP `wa.me/<num>?text=RESERVAR-{slug}`, `X-Hub-Signature-256`, dedupe `wamid`, anti-menú obsoleto, reagendamiento solo `pending`, cero datos sensibles, plantillas Utilidad fuera de ventana 24 h).

### Superficie de Endpoints
- **Auth (`/auth`):** `register`, `login`, `logout`, `refresh`, `passkeys/register|login/start|finish`, `mfa/totp/enroll|verify`, `mfa/challenge`, `step-up`, `email/verify|resend`, `password/forgot|reset|change`, `sessions/revoke-all`.
- **Alta (`/tenants`, `aud='customer'` + MFA):** `POST /tenants`.
- **Directorio (`/directory`):** `GET /tenants`, `GET /tenants/:slug`, `GET /tenants/:slug/availability`.
- **Público/Invitado:** `POST /tenants/:slug/bookings` (`Idempotency-Key`), `POST /tenants/:slug/bookings/:id/attachments/presign|confirm` (sesión de cliente, o `X-Manage-Token` si es invitado), `GET /manage/:token`, `POST /manage/:token/cancel`, `POST /manage/:token/reschedule-requests`, `DELETE /manage/:token/reschedule-requests/:rid`, `POST /manage/:token/payment` (abre el cobro), `POST /manage/:token/refund` (solo tras `cancelled_by_tenant`).
- **Cliente Global (`/me`, `aud='customer'`):** `GET /bookings`, `POST /bookings/claim` (prueba de propiedad: el token del enlace de gestión), `POST /bookings/:bid/cancel|payment|refund`, `POST|DELETE /bookings/:bid/reschedule-requests`, `GET /privacy/consents`, `POST /privacy/consents/:purpose/revoke`, `GET|POST /privacy/requests`, `GET /privacy/requests/:rid/export`.
- **Admin/Staff (`/admin/tenants/:tid`, `aud='staff'`, `RequirePermission`):** `profile`, `dpa/accept`, `publish-checklist`, `publish`, `members`, `resources`, `services`, `addons`, `availability-rules`, `blackouts`, `integrations/:provider` (+ `verify`), `bookings` (`approve|reject|check-in|complete|no-show|cancel-by-tenant|reschedule|sensitive-notes`), `reschedule-requests` (`approve|reject`), `payments`, `refunds` (`mark-processed`), `customers` (+ `export`), `break-glass` (+ `revoke`; el `owner` aprueba con Step-Up MFA), `audit-events`, `privacy/requests` (`PATCH :rid`, `POST :rid/execute`, `GET :rid/export`), `privacy/retention` (`GET|PUT`), `bookings/:bid/attachments` (+ `/:aid`, URL de descarga).
- **Plataforma (`/platform`, `aud='platform_admin'`, MFA):** `break-glass` (+ `revoke`; sin aprobación del `owner`, exige `legal_order_ref`), `incidents`, `processors`, `tenants/:tid/suspend` (Step-Up) y, solo con `break_glass_grants` vigente y de lectura, `tenants/:tid/audit-events`, `tenants/:tid/bookings` (+ `/:bid`, `/:bid/sensitive-notes`).
- **Webhooks & Salud:** `/webhooks/mock/:tenant_id` (desarrollo), `/webhooks/mercadopago/:tenant_id`, `/webhooks/webpay/:tenant_id/return`, `/webhooks/whatsapp`, `/webhooks/google-calendar/:tenant_id`, `/health/live`, `/health/ready`.

**Listados:** reservas, pagos, reembolsos, solicitudes de cambio, clientes y solicitudes de privacidad entregan hasta 500 filas; se continúa con `?after=<id de la última>`. `audit-events` entrega 100 y continúa con `?before=<seq_num>`. La disponibilidad se consulta de a 16 días como máximo.

### Correo, Webpay y Google Calendar (decisiones de la Fase 8)
- **Outbox:** un hecho del negocio se reparte en trabajos propios (correo, calendario) con `dedupe_key` determinista. Entrega *al menos una vez*; espera exponencial (30 s, tope 1 h) y `dead_letter` al agotar `max_attempts` o ante un error definitivo.
- **Correo:** `EMAIL_PROVIDER=dev|resend`. Recordatorio 24 h antes, solo con el consentimiento opcional `operational_reminders` (casilla no premarcada).
- **Webpay:** credenciales por local `commerce_code` + `api_key`. `CheckoutResponse.token_ws` se envía por `POST` a `redirect_url`. Un retorno con `TBK_TOKEN` o `TBK_ORDEN_COMPRA` nunca confirma. Una sola pasarela activa por despliegue (`PAYMENT_PROVIDER`).
- **Google Calendar:** credenciales por local `client_id`, `client_secret`, `refresh_token`. Un calendario por profesional más uno general (sin recurso, bloquea todo el local): `GET|POST /admin/tenants/:tid/integrations/google_calendar/calendars` y `DELETE .../:id` (`integrations:write` + Step-Up). Sin `PUBLIC_API_URL` no hay avisos `watch`; se sincroniza cada 15 minutos.

### WhatsApp (decisiones de la Fase 9)
- **Número central:** `WHATSAPP_PROVIDER=disabled|dev|meta`; credenciales del despliegue. Un local con número propio usará `tenant_integrations.external_account_id` (`phone_number_id`).
- **Link de pago:** el enlace de gestión (`/manage/{token}`), donde se abre el cobro; vale para las tres pasarelas. El bot cobra siempre el abono.
- **Alcance por número:** solo ve, reagenda y recibe avisos de las reservas hechas por WhatsApp desde ese número. Las de la web se gestionan con su enlace.
- **Recordatorio:** el bot pregunta aparte, opcional y sin premarcar (`operational_reminders`).
- **Abuso:** máximo 2 reservas sin pagar o sin aprobar por teléfono y local (`409 unpaid_limit`), además del límite de mensajes por número.
- **Avisos:** texto libre dentro de las 24 h del último mensaje del cliente; fuera, plantilla *Utilidad* con local, servicio, fecha y enlace.

---

## 11. Criterios de Aceptación v1 (19 pruebas obligatorias)

1. 20 peticiones concurrentes sobre recurso exclusivo/bloque → 1 creada, 19 `409 Conflict`.
2. Recurso `pooled` (`max_capacity = 3`) bajo 10 concurrentes → exactamente 3.
3. Pago tardío sobre `expired` con bloque ocupado → `expired_refund_required` + `refund_records(required)` sin sobrescribir la nueva cita; si está libre → `confirmed` sin doble cobro.
4. `cancelled_by_client` y `no_show` (`deposit` y `full`) → 100% `forfeited`, 0 `refund_records`.
5. Solicitud de reagendamiento de cliente → `reschedule_requests(pending)` sin tocar `booking_allocations` ni bloquear el horario propuesto; cliente recibe `403` al intentar aprobar.
6. Aprobación por `owner`/`admin`/`staff(can_approve=true asignado)` intercambia atómicamente (rollback ante `23P01`); `staff` sin `can_approve` o intentando reasignar a otro colega recibe `403`.
7. `cancelled_by_tenant` conserva crédito para reagendamiento confirmado por local o genera `refund_records(reason='tenant_cancelled')`.
8. `requires_approval = true` no bloquea agenda en `pending_approval`.
9. Cambio en `blackouts`/`bookings`/`booking_allocations` actualiza `tenant_next_availability`.
10. Sin `payment_non_refundable`, `age_18_plus` (si aplica) o `sensitive_data_processing` (para adjuntos/notas sensibles) se rechaza la operación y los aceptados quedan en tablas append-only.
11. WhatsApp: `wamid` duplicado es no-op; botón de bloque ocupado devuelve nuevas opciones; reagendar crea solo `reschedule_requests(pending)`; sin aceptación de no-reembolso no entrega link de pago.
12. Google Calendar: evento propio outbound no se reimporta en `external_busy_blocks` (anti-eco).
13. JWT `HS256`/`none` rechazado; cero PII en payload; reuso de refresh revoca `family_id`; cambio de `auth_version` invalida de inmediato; `customer` rechazado en `/admin/*` y `/platform/*`.
14. `owner` sin MFA no publica ni edita integraciones; `auth_time` mayor a 5 min falla Step-Up.
15. IDOR/BOLA/RLS: `tenant A` vs `tenant B`; `staff A` vs `staff B`; `staff` denegado en `customer_crm:export`; `platform_admin` sin `break_glass_grant` recibe `403`.
16. `check_tenant_publishable` bloquea publicación sin MFA del `owner` o sin DPA vigente.
17. Supresión ARSOP destruye DEK (`wrapped_dek IS NULL, shredded_at IS NOT NULL`), borra adjuntos y conserva `payments` + hash de `booking_consents`; supresión de `tenant_subject` no destruye la cuenta global.
18. Lectura de `booking_sensitive_notes`/adjuntos audita en `audit_events`; `UPDATE`/`DELETE` falla para `app_runtime` y trigger; `audit_chain_heads` evita bifurcaciones y verificador detecta alteración.
19. `ImageSanitizer` rechaza falso `.jpg` y *decompression bomb*, y elimina EXIF/GPS en JPEG válido.