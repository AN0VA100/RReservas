#!/usr/bin/env bash
# Tras restaurar una copia y ANTES de abrir el servicio: vuelve a destruir las claves del
# registro de export_suppressions.sh y borra los datos operativos que dependían de ellas.
# Uso: replay_suppressions.sh <registro.txt>   (DB_NAME, por defecto `reservas`)
#
# Ejecutar como superusuario de PostgreSQL. Se puede repetir sin efecto. Pagos, evidencia de
# consentimientos y auditoría no cambian. Los archivos no vuelven: el almacenamiento no se
# restaura con la base.
set -euo pipefail

list="${1:?uso: replay_suppressions.sh <registro.txt>}"
[[ -r "$list" ]] || { echo "no se puede leer $list" >&2; exit 1; }
if grep -qvE '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' "$list"; then
    echo "el registro tiene líneas que no son UUID" >&2
    exit 1
fi

psql -X -q -v ON_ERROR_STOP=1 -d "${DB_NAME:-reservas}" <<SQL
BEGIN;
-- Los disparadores solo dejan pasar las operaciones de la aplicación.
SET LOCAL session_replication_role = replica;
CREATE TEMP TABLE gone (id uuid PRIMARY KEY) ON COMMIT DROP;
\copy gone FROM '$list'
UPDATE encryption_keys k SET wrapped_dek = NULL, shredded_at = COALESCE(k.shredded_at, now())
  FROM gone g WHERE g.id = k.id AND k.wrapped_dek IS NOT NULL;
CREATE TEMP TABLE lost ON COMMIT DROP AS
    SELECT b.id FROM bookings b JOIN gone g ON g.id = b.subject_key_id;
UPDATE bookings SET guest_name_enc = NULL, guest_email_enc = NULL, guest_email_bidx = NULL,
       guest_phone_e164_enc = NULL, guest_phone_bidx = NULL, customer_notes_enc = NULL,
       manage_token_enc = NULL, manage_token_hash = digest(gen_random_bytes(32), 'sha256')
 WHERE id IN (SELECT id FROM lost);
UPDATE booking_sensitive_notes SET content_enc = NULL, shredded_at = COALESCE(shredded_at, now())
 WHERE content_enc IS NOT NULL
   AND (key_id IN (SELECT id FROM gone) OR booking_id IN (SELECT id FROM lost));
UPDATE booking_attachments SET status = 'deleted', deleted_at = COALESCE(deleted_at, now())
 WHERE status <> 'deleted' AND booking_id IN (SELECT id FROM lost);
UPDATE reschedule_requests SET reason = '', resolution_notes = NULL
 WHERE booking_id IN (SELECT id FROM lost);
CREATE TEMP TABLE closed ON COMMIT DROP AS
    SELECT a.id FROM accounts a JOIN gone g ON g.id = a.key_id;
DELETE FROM password_credentials WHERE account_id IN (SELECT id FROM closed);
DELETE FROM passkey_credentials WHERE account_id IN (SELECT id FROM closed);
DELETE FROM mfa_factors WHERE account_id IN (SELECT id FROM closed);
DELETE FROM account_tokens WHERE account_id IN (SELECT id FROM closed);
UPDATE auth_sessions SET device_label = NULL, ip_prefix = NULL, user_agent_hash = NULL,
       revoked_at = COALESCE(revoked_at, now()) WHERE account_id IN (SELECT id FROM closed);
UPDATE customers SET full_name_enc = NULL, email_enc = NULL, phone_e164_enc = NULL
 WHERE account_id IN (SELECT id FROM closed);
UPDATE accounts SET status = 'deleted', email_enc = NULL, email_bidx = NULL,
       phone_e164_enc = NULL, phone_bidx = NULL, email_verified_at = NULL,
       phone_verified_at = NULL WHERE id IN (SELECT id FROM closed);
COMMIT;
SELECT count(*) || ' claves destruidas en la base' FROM encryption_keys WHERE wrapped_dek IS NULL;
SQL
