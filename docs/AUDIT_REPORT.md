# Informe de auditoría: Fases 1 a 9

- **Fecha:** 23 de diciembre de 2026
- **Commit auditado:** `677c01d` (`main`, árbol limpio)
- **Referencia:** `SPEC.md` v4.0, `CLAUDE.md`, OWASP ASVS L2, Ley N° 21.719, Ley N° 19.496
- **Alcance:** `scripts/`, `migrations/0001..0013`, `crates/*/src`, tests, `deploy/`, `.github/`
- **Cambios al código:** ninguno durante la auditoría. La remediación posterior está en la sección 9; las secciones 1 a 8 describen el estado **auditado**.

## 1. Conclusión

La base es sólida: no encontré fallas de severidad **Crítica** ni una forma de leer datos de otro local por la API. El aislamiento por RLS, la criptografía, la concurrencia y la regla de no-reembolso están bien resueltos y probados contra PostgreSQL real.

**No recomiendo cobrar a clientes reales todavía.** Hay cinco hallazgos de severidad **Alta**:

| ID | Hallazgo | Esfuerzo |
|---|---|---|
| A-01 | Webpay puede cobrar y que el sistema no se entere nunca | M |
| A-02 | Webpay puede cobrar dos veces la misma reserva | S |
| A-03 | Quien registra un correo ajeno puede quedarse con la membresía de otra persona | M |
| A-04 | No se puede cambiar ni recuperar la contraseña, ni cerrar sesiones remotas | M |
| A-05 | El texto de no-reembolso no excluye el derecho a retracto | S |

| Severidad | Cantidad |
|---|---|
| Crítico | 0 |
| Alto | 5 |
| Medio | 19 |
| Bajo | 26 |

**Cobertura de `SPEC.md` §11:** 16 de 19 criterios con prueba completa, 3 parciales (#6, #13 y #15) y ninguno sin prueba. Detalle en la sección 6.

### Verificaciones ejecutadas

Contra una base desechable, con `scripts/with_test_db.sh`:

| Comando | Resultado |
|---|---|
| `cargo sqlx prepare --check --workspace` | Correcto |
| `cargo clippy --workspace --all-targets -- -D warnings` | Correcto |
| `cargo test --workspace --no-fail-fast` | 147 pasan, 0 fallan, 0 ignorados |
| `cargo deny check` | Correcto |
| `cargo audit` | 0 vulnerabilidades y 1 aviso: `chrono 0.4.46` sin mantenimiento (RUSTSEC-2026-0543) |

**Lo que no probé:** los proveedores reales. MercadoPago, Webpay, Google, Meta y Resend se prueban contra simuladores locales. Tampoco ejecuté `deploy/` en un servidor ni hice pruebas de carga. Los tiempos y límites de rendimiento que menciono salen de leer el código.

**Escala de esfuerzo:** S = un cambio acotado; M = varios archivos o una migración; L = rediseño.

## 2. Dos precisiones sobre el encargo

1. **`refund:manual_adjust` no existe, y es correcto.** El encargo lo pide dentro del Step-Up, pero `SPEC.md` §6.4 y `CLAUDE.md` (regla 16) prohíben los reembolsos manuales. No es un desvío.
2. **La Ley 21.719 fue postergada.** Según [Prieto](https://www.prieto.cl/en/congreso-despacha-la-postergacion-de-la-ley-n-21-719-nueva-ley-de-datos-personales-comenzara-a-regir-el-15-de-octubre-de-2027-2/), regirá desde el **15 de octubre de 2027**. [24 Horas](https://www.24horas.cl/tendencias/tecnologia-y-ciencias/corriges-tu-rut-pero-sigue-apareciendo-el-antiguo-la-prueba-empresas-ley-datos) atribuye el cambio a la Ley 21.855, publicada el 23 de noviembre. No pude abrir el texto en BCN, así que conviene confirmarlo ahí. Da más plazo, pero no cambia los controles exigidos por `SPEC.md`.

## 3. Hallazgos de severidad Alta

### A-01. Webpay puede cobrar sin que quede registro

- **Dónde:** `crates/application/src/payments.rs:206-232` y `:266-308`; `crates/infrastructure/src/payments/webpay.rs:310-330`
- **Qué pasa:** `checkout` crea la fila en `payments`, pero no guarda el `token_ws`. Al volver el cliente, `commit` captura el dinero **antes** de abrir la transacción que lo registra.
- **Riesgo concreto:** si el proceso o PostgreSQL caen entre ambos pasos y el cliente no recarga la página, el cobro queda hecho, la reserva vence y la hora se revende. Webpay no reenvía avisos, ningún worker concilia y no hay token guardado con el cual consultar. Si el cliente recarga, sí se recupera, porque `commit` responde 422 y el código consulta el estado.
- **Corrección:**
  1. Migración nueva: `payment_attempts(id, tenant_id, payment_id, provider, provider_token, status, created_at)` con RLS, FK compuesta y `UNIQUE (provider, provider_token)`.
  2. Guardar el intento al recibir el token y antes de entregarlo al navegador.
  3. Job `payment.reconcile` en `outbox_jobs`: consultar el estado de cada intento abierto a los 10 y 60 minutos, y luego a diario. Aplicar el resultado con la misma función `apply`.
  4. Cerrar el intento antes de 7 días: es la ventana en que [Transbank permite consultar el estado](https://www.transbankdevelopers.cl/documentacion/webpay-plus).
- **Prueba:** simular `commit` correcto, forzar un fallo de base y comprobar que el job deja `confirmed/paid`.
- **Esfuerzo:** M

### A-02. Webpay puede cobrar dos veces la misma reserva

- **Dónde:** `crates/application/src/payments.rs:180-181` y `:266-270`; `:593-601`
- **Qué pasa:** cada `checkout` abre una transacción nueva. Si el cliente paga en dos pestañas, ambos retornos ejecutan `commit` sin revisar antes si la reserva ya está pagada. El segundo solo genera la alerta `payment.duplicate_charge`.
- **Riesgo concreto:** doble cargo real. Tampoco hay forma de registrar su devolución, porque existe un pago por reserva y un reembolso por pago. El comentario «reintentar nunca genera un segundo cargo» es falso para Webpay. Con MercadoPago el segundo cargo también es posible, aunque ahí lo captura el proveedor.
- **Corrección:**
  1. Con el intento de A-01, leer la reserva y el pago bajo bloqueo **antes** de `commit`. No confirmar si ya está pagada con otro token.
  2. Permitir un solo intento en curso y marcar el resto como `superseded`.
  3. Si aun así se cobra dos veces, devolver el cargo sobrante con `PaymentProvider::refund`, que ya existe, y auditarlo como corrección de cobro.
- **Decidido (23-12-2026):** no se ejecuta `commit` si la reserva ya está pagada, y un cobro duplicado se devuelve como excepción. Al implementarlo hay que actualizar `CLAUDE.md` (reglas 16 y 24) y `SPEC.md` §6.4: «`commit` siempre en el servidor, y solo si la reserva sigue impaga».
- **Por confirmar en el ambiente de integración:** que una transacción autorizada sin `commit` no se cobre. La documentación que leí no lo afirma con claridad.
- **Esfuerzo:** S si A-01 está hecho

### A-03. El correo nunca se verifica y otorga membresías

- **Dónde:** `crates/application/src/onboarding.rs:700-726`; `crates/infrastructure/src/onboarding_store.rs:503-536`. `accounts.email_verified_at` existe (`migrations/0002:22`), pero el código solo lo pone en `NULL` (`privacy_store.rs:834`).
- **Qué pasa:** cualquiera puede registrar un correo ajeno. Cuando el dueño de un local agrega ese correo, la membresía queda **activa de inmediato** en la cuenta de quien lo registró primero.
- **Riesgo concreto:** una persona extraña obtiene acceso `staff` o `admin` a la agenda y la cartera. El MFA no lo impide, porque esa persona enrola su propio factor.
- **Corrección:** token de verificación por correo (guardar solo SHA-256, un uso, 24 h), `email_verified_at = now()` al usarlo, y `AND email_verified_at IS NOT NULL` en `account_by_email`. Exigirlo también en `POST /tenants`.
- **Prueba:** agregar un correo registrado sin verificar debe fallar.
- **Esfuerzo:** M

### A-04. No existe cambio ni recuperación de contraseña

- **Dónde:** `crates/api/src/routes/auth.rs:165-176` (rutas existentes); `crates/infrastructure/src/store.rs:531-641`
- **Qué pasa:** `SPEC.md` §4.4 dice que cambiar la contraseña o cerrar sesiones remotas incrementa `accounts.auth_version`. No hay endpoints para eso, y lo único que incrementa la versión es cerrar la cuenta (`privacy_store.rs:802`). Además, `rotate_session` vuelve a leer la versión vigente, por lo que subirla mata los *access tokens* pero no los *refresh*.
- **Riesgo concreto:** ante una contraseña robada, la persona no puede expulsar al intruso. Quien olvida su contraseña pierde la cuenta, y un `owner` pierde el local.
- **Corrección:** agregar `POST /auth/password/change` (contraseña actual y Step-Up si hay MFA), `/password/forgot`, `/password/reset` y `/sessions/revoke-all`. Todos deben, en una sola transacción, subir `auth_version`, revocar las familias en `auth_sessions` y auditar. La recuperación no debe saltarse el MFA.
- **Prueba:** tras el cambio, el *refresh* anterior responde 401.
- **Esfuerzo:** M; reutiliza el token de A-03

### A-05. El texto de no-reembolso no excluye el retracto

- **Dónde:** `crates/application/src/booking.rs:61-63`; `.env.example:78-79`
- **Qué pasa:** el [artículo 3 bis letra b) de la Ley 19.496](https://www.sernac.cl/portal/609/w3-propertyvalue-58897.html) da 10 días para arrepentirse de un servicio contratado a distancia. El proveedor puede excluirlo, pero debe informarlo «de manera inequívoca, destacada y fácilmente accesible, en forma previa». El texto por defecto dice solo que el pago no se devuelve si se cancela o no se asiste. La palabra «retracto» no aparece en el repositorio.
- **Riesgo concreto:** un cliente podría exigir la devolución aun con el consentimiento guardado, y la regla de retención del 100% perdería respaldo. Si no se envía la confirmación escrita, el plazo sube a 90 días. Una reserva hecha solo con teléfono en la web no recibe ninguna.
- **También hay que revisar:** la retención total frente al [artículo 16 letra g)](https://www.sernac.cl/portal/609/w3-propertyvalue-58716.html), que deja sin efecto cláusulas que causen un «desequilibrio importante». Esto requiere abogado.
- **Corrección:**
  1. Texto definitivo que mencione expresamente la exclusión del retracto.
  2. Impedir el arranque en producción si la versión legal empieza con `borrador` (junto con M-01).
  3. Exigir correo en reservas web, o mostrar una confirmación descargable.
- **Esfuerzo:** S en código, más la revisión legal

## 4. Hallazgos de severidad Media

| ID | Dónde | Riesgo concreto | Corrección exacta | Esf. |
|---|---|---|---|---|
| **M-01** | `crates/api/src/config.rs:153,199,307` | Si falta una variable, producción parte con pagos `mock`, correo `dev` (no envía nada) y archivos locales, sin avisar. | Agregar `APP_ENV`. Con `production`, exigir los tres proveedores en forma explícita, rechazar `mock`, `dev` y `local`, y rechazar textos `borrador-*`. | S |
| **M-02** | `application/src/privacy.rs:813-817,903,1220-1252,1286`; `attachments.rs:338-343` | **Llamadas HTTP a S3 (hasta 30 s) con la transacción abierta**, algunas con reservas bloqueadas. Un S3 lento congela reservas y agota las conexiones. | Encolar `storage.delete` en el outbox dentro de la transacción y borrar después del commit. En `confirm`, pasar a `processing`, hacer commit y recién entonces descargar. | M |
| **M-03** | `application/src/reschedule.rs:241→261`; `privacy.rs:691→723` | Una petición toma una segunda conexión con la primera abierta. Con un máximo de 10, diez peticiones simultáneas se bloquean entre sí. | Leer la agenda pública y el `customer_id` antes de abrir la transacción, o usar la misma. | S |
| **M-04** | `migrations/0007:449`, `0008:93` | `pending_approval` nunca vence. Los datos del invitado quedan indefinidamente. | Vencer la solicitud al pasar su hora de inicio, o antes si se define un plazo. Incluirla en `tenants_with_expirable_items`. | S |
| **M-05** | `application/src/booking.rs:921`; `payments.rs:199-202,606-613` | El plazo de pago tras aprobar puede llegar a 168 h y superar la hora de la cita. Se puede pagar y confirmar una cita ya pasada. | Usar el menor valor entre `now + ttl` y el inicio. Rechazar `checkout` si ya empezó. Tratar ese pago como tardío. | S |
| **M-06** | `api/src/workers/outbox_dispatcher.rs:194` | El local no recibe aviso de reservas por aprobar, solicitudes de cambio ni devoluciones pedidas. El cliente no se entera de un rechazo. | Agregar plantillas y destinatarios para `booking.rejected`, `reschedule.requested`, `refund.requested` y la creación con aprobación previa. | M |
| **M-07** | Sin ruta en `crates/api/src/routes/` | Faltan dos endpoints de `SPEC.md` §9: `GET /admin/tenants/:tid/audit-events` y `POST /platform/tenants/:tid/suspend`. El dueño no ve su auditoría y la plataforma no puede suspender un local fraudulento. | Implementarlos con paginación, permiso, Step-Up para suspender y registro en auditoría. | M |
| **M-08** | `api/src/routes/break_glass.rs`; `api/src/lib.rs:330` | Se pueden otorgar accesos *break-glass*, pero ninguna ruta de producción los usa. `Authorized::BreakGlass` solo opera en rutas de prueba. Soporte terminará entrando directo a la base, sin auditoría. | Agregar `GET /platform/tenants/:tid/bookings`, su detalle y `sensitive-notes`, de solo lectura y con `BreakGlassTx`. | M |
| **M-09** | `infrastructure/src/privacy_store.rs:982-1009` | El contacto de invitados en reservas `completed`, `no_show` y canceladas no caduca nunca. `SPEC.md` §8 no define plazo para ese caso. | **Decidido (23-12-2026): 12 meses** desde la cita. Agregar la categoría a `retention_policies` y a `SPEC.md` §8, con 365 días como valor por defecto y como máximo. Conservar `payments` y la evidencia de consentimientos. | M |
| **M-10** | `migrations/0002`, `0005`, `0006` | `auth_sessions`, `outbox_jobs` terminados y `payment_webhook_events` crecen sin límite. | Purga diaria: sesiones vencidas a 30 días, trabajos `done` a 30 días. Los eventos de pago, a 24 meses y mediante una función `SECURITY DEFINER`, porque `app_runtime` no tiene `DELETE` sobre esa tabla. | S |
| **M-11** | `application/src/privacy.rs:1047-1052` | El paquete ARSOP, con notas sensibles descifradas, queda como JSON en claro por 7 días. Si falla la transacción posterior, el reintento crea otra clave y el archivo anterior queda huérfano para siempre. | Clave determinista por solicitud (`exports/{id}`) y borrado al vencer por prefijo. Cifrar el objeto o reducir el plazo a 48 h. | M |
| **M-12** | `application/src/privacy.rs:1020-1031` | La exportación pedida para un local incluye los consentimientos dados en **otros** locales. El primero puede descargarlos. No expone nombres de locales. | Filtrar por `record.tenant_id` cuando exista. Agregar una prueba con dos locales. | S |
| **M-13** | `application/src/privacy.rs:298-326`; `booking.rs:1035` | Revocar `sensitive_data_processing` impide nuevas subidas, pero las notas y fotos existentes siguen visibles para el local. | **Decidido (23-12-2026):** la lectura se bloquea de inmediato. `sensitive_notes`, el listado y la descarga de adjuntos exigen consentimiento vigente. Las URL ya firmadas duran hasta 5 minutos. El contenido se borra con el plazo de retención normal. | M |
| **M-14** | `infrastructure/src/audit.rs:176` | El verificador de la cadena solo se usa en tests. Una alteración real no la detectaría nadie. Quien controle la base puede recalcular toda la cadena, porque el hash no usa clave. | Worker diario que verifique cada cadena y alerte. Copiar `last_hash` a un almacenamiento externo de solo escritura. | M |
| **M-15** | `domain/src/agenda.rs:200-240` | La disponibilidad pública cruza horarios por horarios por recursos, hasta 31 días. Una consulta grande ocupa CPU del servidor. | Calcular una vez las ofertas por recurso y buscar en un conjunto. Limitar a 14 días. Ejecutar en `spawn_blocking`. | M |
| **M-16** | `api/src/main.rs:53-78`; `outbox_dispatcher.rs:62-71`; `application/src/expiry.rs:34-46` | Si un worker entra en pánico, muere en silencio. Si falla la base en un local, se corta la pasada de los demás. Al apagar, se aborta el trabajo a medias. | Supervisar y reiniciar los workers, registrar y continuar por local, y apagar con `CancellationToken`. Exponer la última pasada en `/health/ready`. | M |
| **M-17** | `deploy/backup_postgres.sh:40-44`; falta `.timer` | El respaldo no está programado. Sin `RCLONE_REMOTE` queda solo en el mismo servidor y termina como éxito. Al restaurar reaparecen datos ya suprimidos. | Agregar `booking-backup.service` y `.timer`, fallar sin copia externa y mantener un registro de supresiones para reaplicarlo. | M |
| **M-18** | `infrastructure/src/crypto.rs`; `api/src/config.rs:143` | No hay forma de recifrar las DEK con una KEK nueva, así que una KEK comprometida no se puede retirar. | Comando `rewrap_keys`: por lotes, solo donde `wrapped_dek IS NOT NULL`, con auditoría. | M |
| **M-19** | `application/src/auth.rs`; `api/src/lib.rs:351-365` | El login se limita solo por IP. Un ataque repartido prueba contraseñas sin freno. Los intentos de MFA viven en memoria y se pierden al reiniciar. | Limitar por `email_bidx` con espera creciente, sin bloqueo permanente, y persistir los contadores. | M |

## 5. Hallazgos de severidad Baja

| ID | Dónde | Observación y corrección | Esf. |
|---|---|---|---|
| B-01 | `application/src/onboarding.rs:711-713` | Agregar un integrante revela si un correo tiene cuenta. Usar invitaciones con respuesta uniforme. | S |
| B-02 | `infrastructure/src/store.rs:357-375` | Registrarse con un teléfono ya usado responde 202 y no crea nada. Avisar por correo. | S |
| B-03 | `payments/{mercadopago,webpay,mock}.rs` (`refund`) | Código sin uso en producción: el local devuelve a mano y marca `mark-processed`. Conectarlo en A-02 o retirarlo. | S |
| B-04 | `migrations/0005` | La clave de `payment_webhook_events` no incluye `tenant_id`. Intenté explotarlo y no es posible, porque el evento debe verificarse en la cuenta propia. Agregarlo como defensa adicional. | S |
| B-05 | `migrations/0005:155-171` | «Un pago por reserva» depende de `idempotency_key`. Agregar `UNIQUE (tenant_id, provider, external_payment_id)`. | S |
| B-06 | `payments/mercadopago.rs` | No se revisa la antigüedad de `ts` en la firma. La deduplicación lo mitiga. Rechazar más de 10 minutos, si MercadoPago no reutiliza `ts` al reintentar. | S |
| B-07 | `onboarding_store.rs:82-84,146` | Un local publica con cualquier pasarela verificada, aunque no sea la activa. Quedaría publicado sin poder cobrar. | S |
| B-08 | `application/src/booking.rs`; `expiry.rs` | Crear una reserva y vencer un bloqueo no se auditan. | S |
| B-09 | Listados de reservas, pagos, reembolsos y cambios | Se cortan en 200 o 500 filas sin avisar. `customers` y `privacy/requests` no tienen límite. Agregar paginación con cursor. | M |
| B-10 | `sync_store.rs:314-333`; `availability.rs:104-105`; `privacy.rs:938` | Consultas N+1. Usar `ANY($1)`. | M |
| B-11 | `application/src/sync.rs`; `calendar/google.rs` | Sin `timeMax`, un calendario enorme supera `MAX_PAGES` y falla siempre. Limitar a 12 meses. | S |
| B-12 | `infrastructure/src/privacy_store.rs` | Los trabajos de privacidad no comprueban `locked_by` al cerrar. Un proceso lento puede cerrar el trabajo de otro. | S |
| B-13 | `application/src/attachments.rs:345-357` | Si el proceso cae en `processing`, la imagen ocupa un cupo cerca de una hora. | S |
| B-14 | `application/src/break_glass.rs` | La plataforma accede declarando `legal_order_ref` en texto libre. `SPEC.md` lo permite. Recomiendo segunda aprobación y aviso al dueño. | M |
| B-15 | `migrations/0002:5` | `scope_type` admite `NULL`. Agregar `NOT NULL`. | S |
| B-16 | `migrations/0007:246-249` | En la base, un `staff` podría fijar `confirmed`. La regla «solo un pago confirma» existe solo en la aplicación. | S |
| B-17 | `migrations/0007:688` | `app_runtime` puede borrar físicamente reservas, notas y adjuntos. Revocar `DELETE`: el código no lo usa en esas tablas. | S |
| B-18 | Migraciones | Faltan índices en `bookings(tenant_id, guest_email_bidx)`, `auth_sessions(expires_at)` y `whatsapp_inbound_events(expires_at)`. Este último se recorre completo **en cada mensaje** (`whatsapp/store.rs:38`). Sobra `idx_refunds_payment`. | S |
| B-19 | `migrations/0008:42` | `public_agenda_resources` devuelve `assigned_member_id`. No sale por la API; quitarlo de la función. | S |
| B-20 | `infrastructure/src/whatsapp/store.rs:113-146`; `privacy_store.rs:1017` | Al borrar sesiones de WhatsApp queda su fila en `encryption_keys`. No expone datos, pero se acumula. Además `phone_e164_enc` nunca se lee: no guardarlo. | S |
| B-21 | `application/src/whatsapp_bot_service.rs:409-431` | Si el proceso cae después de registrar el `wamid`, el reintento de Meta se descarta y el mensaje se pierde. Marcar `processed_at` al terminar. | S |
| B-22 | `api/src/lib.rs:364-379` | Sin límite propio en `POST /tenants`, `/me/*` y `/admin/*`. No hay tiempo máximo de petición ni `statement_timeout`. | S |
| B-23 | `api/src/main.rs` | No se verifica al arrancar que el rol carezca de `SUPERUSER` y `BYPASSRLS`. Un `DATABASE_URL` equivocado anula el RLS. | S |
| B-24 | `infrastructure/src/password.rs`; `crypto.rs:133` | No se recalcula Argon2 si cambian los parámetros. `with_aes_gcm` solo se usa en tests. | S |
| B-25 | `.github/workflows/ci.yml` | Acciones sin fijar por SHA, sin `cargo fmt --check` ni `rust-toolchain.toml`. | S |
| B-26 | `Cargo.lock`; `.env.example`; `.cargo/config.toml` | `chrono` figura en el lockfile por `serde_with`, pero no se compila. `DATABASE_MAX_CONNECTIONS` no está documentada. `mold` está comentado. | S |

## 6. Matriz de `SPEC.md` §11

«Completa» significa que la prueba ejecuta el comportamiento real contra PostgreSQL y fallaría si se rompiera.

| # | Criterio | Prueba principal | Cobertura |
|---|---|---|---|
| 1 | 20 concurrentes, 1 creada | `twenty_concurrent_requests_for_one_block_create_exactly_one` | Completa |
| 2 | `pooled` de 3 bajo 10 | `pooled_capacity_is_never_exceeded` | Completa |
| 3 | Pago tardío | `a_late_payment_recovers_a_free_slot…`, `a_late_payment_for_a_taken_slot…`, `a_blackout_placed_after_expiry…` | Completa |
| 4 | Retención del 100% | `a_client_cancellation_forfeits…`, `a_no_show_forfeits…` | Completa |
| 5 | Solicitud sin tocar agenda | `a_reschedule_request_touches_nothing_and_clients_cannot_approve` | Completa |
| 6 | Aprobación atómica y ABAC | `approval_swaps_atomically_and_respects_who_may_do_it` | **Parcial** |
| 7 | `cancelled_by_tenant` | `a_tenant_cancellation_keeps_credit_or_refunds_but_never_both` | Completa |
| 8 | `pending_approval` no bloquea | `pending_approval_does_not_block_the_agenda` | Completa |
| 9 | Proyección de disponibilidad | `schedule_changes_update_the_projection`, `a_booking_and_its_allocation_update_the_projection` | Completa |
| 10 | Consentimientos | `every_required_consent_is_enforced_and_recorded`, `attachments_need_consent_and_are_sanitized` | Completa |
| 11 | WhatsApp | `a_repeated_wamid_is_a_no_op` y 3 más | Completa, con Meta simulado |
| 12 | Google anti-eco | `own_events_are_never_imported_back` | Completa, con Google simulado |
| 13 | JWT y sesiones | `only_eddsa_tokens…`, `refresh_rotates_and_reuse…`, `bumping_a_version…`, `audiences_are_isolated` | **Parcial** |
| 14 | MFA y Step-Up | `dpa_publish_and_integrations_need_owner_mfa_and_step_up` | Completa, en rutas reales |
| 15 | IDOR, RLS y *break-glass* | `tenants_and_staff_cannot_reach…`, `sensitive_reads_are_audited_and_isolated`, `platform_admin_needs_a_break_glass_grant` | **Parcial** |
| 16 | Requisitos de publicación | `publishing_requires_owner_mfa_and_the_current_dpa` | Completa |
| 17 | Supresión por alcance | `suppression_shreds_only_its_scope`, `guest_suppression_is_isolated_per_booking` | Completa |
| 18 | Auditoría inmutable | `concurrent_writers_do_not_fork…`, `the_chain_verifier_detects…`, `downloads_follow_abac_and_are_audited` | Completa; ver M-14 |
| 19 | `ImageSanitizer` | `attachments_need_consent_and_are_sanitized` | Completa |

### Pruebas débiles o con apariencia engañosa

- **#6 no ejercita `23P01`.** El comentario del test dice que sí, pero `relocate` llama antes a `check_free` (`reschedule.rs:547`), que devuelve el mismo error sin llegar a la base. La restricción `EXCLUDE` se prueba aparte, en `exclusive_resources_cannot_overlap`. Falta una prueba que haga fallar el `INSERT` **después** de liberar la asignación y compruebe el rollback.
- **#13 sube `auth_version` por SQL.** Ninguna función de cuenta activa lo hace en producción (A-04), así que la prueba cubre un mecanismo sin disparador. Además espera a que venza la caché: el efecto toma hasta 30 s en rutas normales, no «de inmediato». El `HS256` se firma con una clave arbitraria; conviene usar la clave pública real, que es el ataque conocido.
- **#15 prueba *break-glass* en rutas `/probe`** que solo existen en los tests (M-08). El aislamiento entre locales y entre `staff` sí se prueba en rutas reales.
- **Webpay (fuera de §11):** no hay pruebas de caída entre `commit` y registro, ni de dos pagos simultáneos. Son A-01 y A-02.

## 7. Resultado por área

### 7.1 Base de datos, RLS y ABAC

- **Correcto:** `app_runtime` sin privilegios especiales; 32 tablas con `ENABLE` y `FORCE`; contexto siempre local a la transacción y cerrado por defecto; FK compuestas; funciones `SECURITY DEFINER` con `search_path` fijo; tablas de solo inserción protegidas por permisos y trigger; vistas públicas sin datos personales.
- **Tablas sin RLS por diseño:** `accounts`, credenciales, `auth_sessions`, `encryption_keys`, `platform_admins`, `data_processors`, `security_incidents` y `whatsapp_inbound_events`. `SPEC.md` no las marca `[RLS]`. Una inyección SQL las expondría, aunque los datos personales están cifrados.
- **Por mejorar:** B-15 a B-19.

### 7.2 Criptografía, autenticación y acceso de plataforma

- **Correcto:** AAD ligado a tabla, columna y fila; nonces aleatorios; destrucción de claves por alcance; solo `EdDSA` con `kid`; claims sin PII; rotación con revocación de la familia; caché de 30 s y consulta directa en rutas críticas; Step-Up en las acciones exigidas; notas sensibles solo con `legal_order_ref`.
- **Por mejorar:** A-03, A-04, M-08, M-18 y M-19.

### 7.3 Concurrencia, dinero y reagendamiento

- **Correcto:** `Clp(i64)` con operaciones verificadas; `f64` aparece solo en coordenadas y distancias; bloqueos en orden; sin `now()` en índices; retención del 100% con cero reembolsos; solicitudes que no tocan la agenda; rollback íntegro.
- **HTTP fuera de transacciones:** se cumple en pagos, calendario, correo y WhatsApp. **No se cumple con S3** (M-02).
- **Por mejorar:** A-01, A-02, M-03 a M-05.

### 7.4 Privacidad y archivos

- **Correcto:** notas separadas y auditadas en cada lectura; consentimientos con `supersedes_id`; supresión que distingue local y cuenta global, y conserva pagos y evidencia; imágenes validadas, limitadas y recodificadas sin EXIF.
- **Por mejorar:** A-05, M-09 y M-11 a M-13.

### 7.5 Integraciones y operación

- **Correcto:** firmas en tiempo constante antes de escribir; deduplicación en la misma transacción; recuperación ante `410 Gone`; `SKIP LOCKED`; CSRF, CORS, cabeceras y cliente HTTP con lista de destinos permitidos; respaldo cifrado sin pasar en claro por disco; CI con `audit` y `deny`.
- **Por mejorar:** M-01, M-06, M-07, M-14, M-16 y M-17.

### 7.6 Calidad de Rust

- **Correcto:** ningún `unwrap`, `expect`, `todo!` ni `panic!` en producción; `match` exhaustivo en los enums exigidos; los `_ =>` restantes operan sobre texto o códigos externos; ninguna comparación de rol en handlers; ninguna dependencia directa sin uso detectada por búsqueda de texto.
- **Por mejorar:** B-03, B-10 y B-24.

## 8. Plan de remediación para Sonnet

Cada lote es un commit independiente. Antes de cerrar cada uno: `sqlx prepare --check`, `clippy`, `test` y, si cambian dependencias, `audit` y `deny`. Las migraciones se agregan desde `0014`; no se editan las existentes.

### Antes del primer cobro real

| Lote | Contenido | Depende de |
|---|---|---|
| 1 | M-01 y B-23: arranque seguro en producción | — |
| 2 | M-05 y M-04: plazos de pago y aprobación | — |
| 3 | A-01: `payment_attempts` y conciliación | — |
| 4 | A-02 y B-05: un solo cobro por reserva | Lote 3 |
| 5 | A-03: verificación de correo | — |
| 6 | A-04: contraseñas y cierre de sesiones | Lote 5 |
| 7 | A-05: textos legales y confirmación escrita | Abogado |

### Antes de abrir a más locales

| Lote | Contenido | Depende de |
|---|---|---|
| 8 | M-03 y M-02: conexiones y S3 fuera de transacciones | — |
| 9 | M-12 y M-11: exportación ARSOP | — |
| 10 | M-16: workers supervisados | — |
| 11 | M-06: avisos faltantes | — |
| 12 | M-17: respaldo programado y prueba de restauración | — |
| 13 | M-07 y M-08: auditoría visible, suspensión y *break-glass* | — |
| 14 | Pruebas débiles de #6, #13 y #15 | Lotes 6 y 13 |

### Después

| Lote | Contenido | Depende de |
|---|---|---|
| 15 | M-10 y B-18: purgas e índices | — |
| 16 | M-09 y M-13: retención y revocación | — |
| 17 | M-15 y M-19: carga y fuerza bruta | — |
| 18 | M-14 y M-18: verificación externa y rotación de KEK | — |
| 19 | Resto de los hallazgos bajos, en grupos de 4 a 6 | — |

### Decisiones tomadas el 23 de diciembre de 2026

1. **A-02:** no se ejecuta `commit` si la reserva ya está pagada. Un cobro duplicado se devuelve como excepción.
2. **M-09:** el contacto de invitados se guarda 12 meses después de la cita.
3. **M-13:** al revocar el consentimiento de datos sensibles, la lectura se bloquea de inmediato.

Los lotes 4 y 16 deben actualizar `SPEC.md` y `CLAUDE.md` junto con el código.

## 9. Estado de la remediación (23 de diciembre de 2026)

Aplicada en la rama `remediacion-auditoria`, con las migraciones `0014` a `0017`. Todo hallazgo que no figura en las dos tablas siguientes quedó corregido según la columna «Corrección».

### Corregido, con algo pendiente

| ID | Qué quedó hecho | Qué falta |
|---|---|---|
| A-01, A-02 | Intentos guardados, conciliación, un solo `commit` y devolución del cargo duplicado. Probado contra un Webpay simulado. | Probar en el ambiente de integración de Transbank, incluida la duda sobre una autorización sin `commit`. |
| A-05 | El texto menciona el retracto, producción rechaza el borrador y la web exige correo. | Texto definitivo aprobado por un abogado, y su opinión sobre el artículo 16 letra g). |
| M-07 | Auditoría visible y suspensión de locales. | `SPEC.md` no define cómo **reactivar** un local suspendido. Requiere una decisión. |
| M-14 | Verificación diaria y anclas en el almacenamiento. | Configurar el bucket para que la aplicación no pueda borrar versiones de `audit-anchors/`. |
| M-15 | Cálculo por recurso y tope de 16 días. | No usa `spawn_blocking`: con el tope, el cálculo es corto. El tope es 16 y no 14 porque el bot consulta 15 días. |
| M-17 | Temporizadores, fallo sin copia externa y registro de supresiones con su reaplicación. El registro y la reaplicación se probaron en una base desechable. | Instalarlo en el servidor. `age`, `rclone` y las unidades de `systemd` no se ejecutaron aquí. |
| M-19 | Espera creciente por correo, guardada en la base. | Los intentos del segundo factor siguen en memoria y se pierden al reiniciar. |
| B-10 | Requisitos y calendario sin N+1. | La exportación ARSOP aún lee las notas reserva por reserva. |
| B-25 | Acciones fijadas por SHA, versión fija de Rust en CI y `cargo fmt --check`. | Sin `rust-toolchain.toml`: aquí `rustup` no logró instalar esa versión fija y el archivo bloqueaba `cargo`. |

### No corregido

| ID | Motivo |
|---|---|
| B-01 | Es consecuencia de una regla ya decidida: solo se agregan cuentas registradas, sin invitaciones. |
| B-06 | No pude confirmar si MercadoPago reutiliza `ts` al reintentar. Rechazar por antigüedad podría perder pagos reales. La deduplicación lo mitiga. |
| B-14 | Es una recomendación que cambia `SPEC.md`. Requiere una decisión. |

### Rectificación sobre el criterio #6

La sección 6 dice que la prueba no llega a `23P01`. **Era un error de este informe.** `check_free` solo revisa bloqueos y calendario externo cuando el recurso es `exclusive`; el choque con otra cita lo detecta la restricción `EXCLUDE` después de liberar la asignación. La prueba existente ya cubría ese rollback, así que el criterio estaba completo.

Los criterios #13 y #15 también quedan completos: hay un `HS256` firmado con la clave pública real, un cierre de sesiones que invalida el *access token* sin esperar la caché, y *break-glass* probado en rutas de producción.

### Verificación final

| Comando | Resultado |
|---|---|
| Migraciones `0001` a `0017` desde una base limpia | Correcto |
| `cargo sqlx prepare --check --workspace` | Correcto |
| `cargo fmt --all --check` y `cargo clippy ... -D warnings` | Correcto |
| `cargo test --workspace` | 167 pasan, 0 fallan |
| `cargo audit` y `cargo deny check` | 0 vulnerabilidades; sigue el aviso de `chrono` |
| Binario real | Rechaza un rol privilegiado, responde `/health/ready`, cierra con `SIGTERM` y rota la KEK |
