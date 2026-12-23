#!/usr/bin/env bash
# Copia diaria: `pg_dump -Fc` cifrado con `age`, sin pasar por disco en claro.
#
# Debe ejecutarse con un rol que salte RLS (el superusuario `postgres` por autenticación
# `peer`): con FORCE RLS, `app_migrator` y `app_runtime` no pueden volcar las tablas.
#
# Obligatoria: AGE_RECIPIENTS_FILE (claves PÚBLICAS; la privada no vive en el servidor).
# Opcionales: DB_NAME (reservas), BACKUP_DIR (/var/backups/booking), RETENTION_DAYS (14),
# RCLONE_REMOTE (p. ej. r2:respaldos/reservas) para sacar la copia del servidor, AGE_BIN.
#
# La retención limita cuánto sobrevive en copias un dato suprimido (ARSOP): aplicar el mismo
# plazo al bucket. La KEK y BLIND_INDEX_KEY se respaldan aparte, nunca junto a las copias.
set -euo pipefail
umask 077

: "${AGE_RECIPIENTS_FILE:?falta AGE_RECIPIENTS_FILE}"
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
    echo "aviso: sin RCLONE_REMOTE la copia queda solo en este servidor" >&2
fi

find "$dir" -maxdepth 1 -name "$db-*.dump.age" -mtime "+$keep" -delete
echo "$target"
