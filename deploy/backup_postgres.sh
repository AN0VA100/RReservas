#!/usr/bin/env bash
# Copia diaria: `pg_dump -Fc` cifrado con `age`, sin pasar por disco en claro.
#
# Debe ejecutarse con un rol que salte RLS (el superusuario `postgres` por autenticación
# `peer`): con FORCE RLS, `app_migrator` y `app_runtime` no pueden volcar las tablas.
#
# Obligatoria: AGE_RECIPIENTS_FILE (claves PÚBLICAS; la privada no vive en el servidor).
# Obligatoria: RCLONE_REMOTE (p. ej. r2:respaldos/reservas). Una copia que solo vive en este
# servidor se pierde con él: sin destino externo el respaldo falla. Para una copia local a
# propósito (p. ej. antes de migrar), ALLOW_LOCAL_ONLY=1.
# Opcionales: DB_NAME (reservas), BACKUP_DIR (/var/backups/booking), RETENTION_DAYS (14), AGE_BIN.
#
# La retención limita cuánto sobrevive en copias un dato suprimido (ARSOP): aplicar el mismo
# plazo al bucket. La KEK y BLIND_INDEX_KEY se respaldan aparte, nunca junto a las copias.
set -euo pipefail
umask 077

: "${AGE_RECIPIENTS_FILE:?falta AGE_RECIPIENTS_FILE}"
if [[ -z "${RCLONE_REMOTE:-}" && "${ALLOW_LOCAL_ONLY:-}" != 1 ]]; then
    echo "falta RCLONE_REMOTE: la copia debe salir de este servidor" >&2
    exit 1
fi
db="${DB_NAME:-reservas}"
dir="${BACKUP_DIR:-/var/backups/booking}"
keep="${RETENTION_DAYS:-14}"
age_bin="${AGE_BIN:-age}"

mkdir -p "$dir"
target="$dir/$db-$(date -u +%Y%m%dT%H%M%SZ).dump.age"
partial="$target.part"
trap 'rm -f "$partial"' EXIT

pg_dump -Fc "$db" | "$age_bin" -R "$AGE_RECIPIENTS_FILE" -o "$partial"
mv "$partial" "$target"

if [[ -n "${RCLONE_REMOTE:-}" ]]; then
    rclone copy "$target" "$RCLONE_REMOTE"
else
    echo "aviso: copia solo local (ALLOW_LOCAL_ONLY=1)" >&2
fi

find "$dir" -maxdepth 1 -name "$db-*.dump.age" -mtime "+$keep" -delete
echo "$target"
