# CLAUDE.md — Reglas de Implementación para Claude Code

Lee `SPEC.md` (v4.0) completo antes de escribir o modificar código. `SPEC.md` es la fuente única de verdad. Si encuentras una contradicción o falta un detalle que no está en `SPEC.md`, **detente y pregúntalo** en vez de inventar reglas o simplificar la seguridad.

## 1. Arquitectura y Reglas de Workspace
- Monolito modular Rust: `domain` → `application` → `infrastructure` → `api`.
  - `crates/domain` tiene **cero** dependencias de `axum`, `sqlx` y `reqwest`.
  - Lógica de negocio y reglas RBAC/ABAC viven en `domain`/`application`; handlers Axum y webhooks de WhatsApp solo adaptan entrada/salida y delegan a `BookingService` y `RescheduleService`.
- Mantén `utoipa` actualizado cada vez que cambies un DTO o endpoint.

## 2. Invariantes Innegociables (PROHIBIDO omitir o simplificar)

### Base de datos, RLS, ABAC y Vistas Públicas
1. Dos roles: `app_migrator` (DDL / dueño de vistas) y `app_runtime` (**sin** `SUPERUSER`, **sin** `BYPASSRLS`, **sin** `CREATEDB/CREATEROLE`).
2. `ENABLE ROW LEVEL SECURITY` y `FORCE ROW LEVEL SECURITY` en **todas** las tablas marcadas `[RLS]` en `SPEC.md` §7 (incluyendo `reschedule_requests`, `booking_sensitive_notes`, `booking_attachments`, `audit_events`, `audit_chain_heads`, `privacy_consents`, `data_subject_requests`, `retention_policies`, `break_glass_grants`).
3. Claves foráneas compuestas `(tenant_id, <fk>_id)` entre tablas tenant-scoped (con `UNIQUE (tenant_id, id)`).
4. Fijar siempre `set_config(..., true)` (`is_local = true`) y evaluar con `NULLIF(current_setting('...', true), '')::uuid` (fail-closed).
5. Directorio público lee **únicamente** vistas/funciones `SECURITY DEFINER` de `app_migrator` con `SET search_path = public, pg_temp` y política `TO app_migrator` acotada a `is_published = TRUE AND status = 'active'`. Prohibido desactivar `FORCE RLS` o conceder `BYPASSRLS` a `app_runtime`.
6. Revocar `UPDATE`, `DELETE`, `TRUNCATE` a `app_runtime` en `audit_events`, `booking_consents` y `privacy_consents`, más trigger `BEFORE UPDATE OR DELETE`. Para revocar consentimientos en `privacy_consents`, insertar nueva fila con `granted = FALSE` y `supersedes_id`.

### Autenticación, RBAC/ABAC y *Zero Standing Access*
7. Identidades unificadas en `accounts` + `password_credentials` (Argon2id + dummy hash anti-enumeración) + `passkey_credentials` (`webauthn-rs`) + `mfa_factors` (TOTP cifrado + recovery hashes) + `auth_sessions` (cookie `__Host-rt`, refresh opaco >= 256 bits solo SHA-256, rotación; reuso revoca toda la `family_id`).
8. JWT estrictamente `EdDSA` (Ed25519) + `kid` (rechazar `none`, `HS256`, `RS256`). Cero PII en claims (`sub`, `iss`, `aud`, `jti`, `sid`, `tid`, `mid`, `role`, `can_approve`, `acct_ver`, `mbr_ver`, `amr`, `auth_time`, `iat`, `exp`). Validar `acct_ver`/`mbr_ver` con `moka` (<= 30 s) y directo en Postgres en rutas críticas. Aislar audiencias `customer | staff | platform_admin`.
9. MFA obligatorio para `owner`, `admin`, `platform_admin`. Step-Up (`auth_time <= 300s`) en `integrations:write`, `customer_crm:export`, cambios de roles `owner`/`admin`, `tenant:publish`, `dpa/accept` y `break_glass_grants`.
10. Prohibido `if role == "admin"` en handlers; usar enum `Permission` (mapping exhaustivo sin `_ =>`) y extractor `RequirePermission`.
11. **ABAC `staff`:** un `staff` solo accede a reservas donde exista una fila en `booking_allocations` (activa, tentativa o liberada por `cancelled_by_tenant`) cuyo `resource_id` tenga `resources.assigned_member_id = app.member_id`. `staff` no accede a `customer_crm:read/export`.
12. *Zero Standing Access*: `platform_admin` recibe `403` en rutas operativas sin `break_glass_grants` vigente (`approved_by_owner_id` o `legal_order_ref`). Nunca otorga `integrations:write`.

### Concurrencia, Dinero, Reagendamiento y No-Reembolso
- Además de RLS, las columnas se bloquean con `app.guard_columns`: ningún flujo puede cambiar montos ni campos ajenos a su operación.
13. Dinero en `Clp(i64)` con aritmética `checked_*` (cero `f32`/`f64`). Instantes reales en `TIMESTAMPTZ` (UTC); reglas semanales/feriados en `tenants.timezone` (`jiff`). Toda reserva incluye preparación y limpieza en `blocked_range` (valor por defecto del local, sobrescribible por servicio). Rangos semiabiertos `[inicio, fin)`.
14. Exclusión mutua `exclusive`: `EXCLUDE USING gist` sobre `blocked_range` con `allocation_mode = 'exclusive' AND holds_slot = TRUE` + `CHECK` de consistencia entre `holds_slot`, `released_at` y `released_reason` (se admite la asignación tentativa de `pending_approval`). **Prohibido usar `now()` en predicados de índices parciales.** Limpieza oportunista en transacción + worker periódico.
15. Recursos `pooled`: `SELECT ... FROM resources WHERE id = ANY($1) ORDER BY id FOR UPDATE`. Reservas compuestas: ordenar `resource_id ASC`.
16. **No-reembolso total ante falta del cliente:** `cancelled_by_client` y `no_show` pasan el **100%** del pago (`deposit` y `full`) a `payments.status = 'forfeited'` (`forfeited_at = now()`), con cero `refund_records`. Únicos motivos válidos de reembolso: `tenant_cancelled` y `late_payment_slot_taken`; no hay reembolsos manuales y `forfeited` es definitivo. Única excepción: un **cargo duplicado** sobre una reserva ya pagada se devuelve en el proveedor (`payment.refund_duplicate`) como corrección de cobro, sin crear `refund_records`.
17. **Reagendamiento solo con confirmación del local:** el cliente solo crea `reschedule_requests(status='pending')` (único parcial `pending` por reserva) sin tocar `booking_allocations` ni bloquear el bloque propuesto. **Solo** `owner`, `admin` o **`staff` con `can_approve = TRUE` Y asignado al recurso de la cita** (y sin transferir a otro colega) pueden aprobar; `staff_direct` solo `owner`/`admin`. Rollback íntegro ante `23P01` dejando la cita original intacta.
18. Servicios `requires_approval = TRUE` nacen en `pending_approval` con `holds_slot = FALSE`. Snapshots obligatorios en `booking_items`.

### Privacidad (Ley N° 21.719), Criptografía, Auditoría y Archivos
19. *Envelope encryption* (`encryption_keys` con `scope_type`: `tenant_integration | platform_account | tenant_subject | guest_booking`) usando `AES-256-GCM` o `XChaCha20-Poly1305` + AAD + `zeroize`. Blind index `HMAC-SHA-256` (`BLIND_INDEX_KEY`) para lookups de email/teléfono sin texto plano.
20. *Crypto-shredding* en supresión ARSOP: eliminar adjuntos, nulificar `*_enc`/`*_bidx` operativos y ejecutar `SET wrapped_dek = NULL, shredded_at = now()` respetando `scope_type` (`tenant_subject` no afecta cuenta global), manteniendo intactos `payments` y la evidencia hash de `booking_consents`.
21. `booking_sensitive_notes` cifradas, separadas de `bookings`, excluidas de emails/WhatsApp y auditadas en cada lectura. Publicación exige MFA del `owner` + `dpa_version_accepted` vigente.
22. Auditoría *hash-chained*: serializar toda escritura con `SELECT last_seq, last_hash FROM audit_chain_heads WHERE scope_key = $1 FOR UPDATE` en la misma transacción. Cero PII ni tokens en `audit_events.metadata` ni en `tracing`.
23. `ImageSanitizer`: validar *magic bytes*, <= 5 MB, `image::Limits` anti *decompression bomb*, decodificar y re-codificar en `spawn_blocking` (elimina EXIF/GPS), presigned GET 5 min en dominio separado sin cookies. Comparaciones de firmas/tokens con `subtle::ConstantTimeEq`. CSRF (`Origin` + `X-Requested-With`), `DefaultBodyLimit`, rate limit y `reqwest` con allowlist anti-SSRF.

### Integraciones
24. Webhooks verifican firma antes de mutar estado y se deduplican (`payment_webhook_events`, `whatsapp_inbound_events.wamid`). Webpay Plus ejecuta `commit` siempre en el servidor tras `token_ws`, **y solo si la reserva sigue impaga** (`payment_attempts`). Google Calendar anti-eco por `extendedProperties.private.booking_id` / `external_calendar_event_id`. WhatsApp revalida disponibilidad real al tocar botón, reagendar solo crea `reschedule_requests(pending)` y usa plantillas Utilidad fuera de 24 h. Todo job asíncrono pasa por `outbox_jobs` (`FOR UPDATE SKIP LOCKED`).

## 3. Convenciones Rust y SQLx
- Cero `unwrap()`/`expect()` en producción (solo tests). Errores tipados con `thiserror`.
- *Newtypes* obligatorios en `domain` y `application` (`AccountId`, `TenantId`, `MemberId`, `BookingId`, `ResourceId`, `CustomerId`, `SessionId`, `EncryptionKeyId`, `Clp`).
- `match` exhaustivo sin `_ =>` en `BookingStatus`, `PaymentStatus`, `RescheduleRequestStatus`, `Role -> Permission` y `Permission`.
- Traducir `23P01` (`SlotTaken`) y `23505` (`DuplicateIdempotencyKey`, `PendingRescheduleExists`) explícitamente.

## 4. Verificación Obligatoria por Fase
1. `sqlx migrate run` (desde DB limpia cuando cambien migraciones) y `cargo sqlx prepare --check --workspace`
2. `cargo check --workspace --all-targets`
3. `cargo clippy --workspace --all-targets -- -D warnings`
4. `cargo test --workspace` (con PostgreSQL + PostGIS real)
5. `cargo audit` y `cargo deny check` (en CI y tras tocar dependencias)

## 5. Entorno Local Modesto (8 GB RAM)
- `.cargo/config.toml` con `[build] jobs = 2` y enlazador `mold` en Linux.
- PostgreSQL + PostGIS nativo (sin Docker pesado), `.env.example`, `MockPaymentProvider` y `LocalStorageProvider` por defecto en dev.

## 6. Fases de Implementación (en orden estricto)
1. **Fase 1:** Workspace + migraciones `0001..0007` completas + `scripts/db_bootstrap_roles.sql` + `crates/domain` puro (`newtypes`, enums, `Permission`, ABAC `can_approve` + `assigned_member_id`, transiciones, slots) + tests unitarios e invariantes DB.
2. **Fase 2:** `EnvelopeCrypto`, `BlindIndex`, `AuthService` (Argon2id, JWT EdDSA + `kid`, `__Host-rt` rotativo, Passkeys/TOTP, Step-Up, `moka`), `audit_chain_heads`, `TenantTx`/`CustomerTx`/`BreakGlassTx` + tests auth/RBAC/ABAC/IDOR/hash-chain.
3. **Fase 3:** `CatalogService`, `BookingService`, `RescheduleService`, `booking_consents`, `booking_sensitive_notes` auditadas, limpieza oportunista, worker de expiración + tests de concurrencia real.
4. **Fase 4:** `MockPaymentProvider`, `PaymentService` (forfeit 100%, pago tardío, `cancelled_by_tenant`, `refund_records`), magic link, cuenta global, verificador de `audit_events`.
5. **Fase 5:** Onboarding autoservicio (`check_tenant_publishable` con MFA + DPA), `tenant_next_availability`, directorio público PostGIS/`pg_trgm`.
6. **Fase 6:** `PrivacyService` (ARSOP, exportación, *crypto-shredding* por alcance, `retention_policies`, `data_processors`, `security_incidents`) + `StorageProvider` + `ImageSanitizer`.
7. **Fase 7:** OpenAPI (`utoipa`) + **MercadoPago Checkout Pro** + hardening HTTP/CSRF/rate-limit/anti-SSRF.
8. **Fase 8:** `outbox_jobs` (`SKIP LOCKED`) + Email/``.ics`` + **Transbank Webpay Plus** + **Google Calendar** bidireccional (`calendar_sync_states`, anti-eco).
9. **Fase 9:** **WhatsApp Cloud API** (número central MVP, `whatsapp_inbound_events`, sesiones, menús, reagendamiento `pending`, plantillas Utilidad) + `deploy/` (`systemd`, Caddy, backup/restore cifrado `age`) + CI (`cargo-audit`/`cargo-deny`) + trazabilidad de los 19 criterios de `SPEC.md` §11.