#!/usr/bin/env bash
# Saca del servidor la lista de claves destruidas (supresión y retención), para volver a
# aplicarla si se restaura una copia anterior. Son solo UUID: no identifican a nadie.
#
# Obligatoria: RCLONE_REMOTE, o ALLOW_LOCAL_ONLY=1. Opcionales: DB_NAME, BACKUP_DIR.
# Mismo rol que backup_postgres.sh.
set -euo pipefail
umask 077

if [[ -z "${RCLONE_REMOTE:-}" && "${ALLOW_LOCAL_ONLY:-}" != 1 ]]; then
    echo "falta RCLONE_REMOTE: el registro debe salir de este servidor" >&2
    exit 1
fi
db="${DB_NAME:-reservas}"
dir="${BACKUP_DIR:-/var/backups/booking}"
mkdir -p "$dir"
target="$dir/$db-suppressions.txt"
partial="$target.part"
trap 'rm -f "$partial"' EXIT

psql -X -qtA -v ON_ERROR_STOP=1 -d "$db" \
    -c "SELECT id FROM encryption_keys WHERE shredded_at IS NOT NULL ORDER BY shredded_at, id" \
    >"$partial"
# Una base recién restaurada tiene menos supresiones que el registro: no se debe pisar.
if [[ -f "$target" ]] && (( $(wc -l <"$partial") < $(wc -l <"$target") )); then
    echo "el registro anterior tiene más supresiones: ¿base restaurada sin replay_suppressions.sh?" >&2
    exit 1
fi
mv "$partial" "$target"
if [[ -n "${RCLONE_REMOTE:-}" ]]; then
    rclone copy "$target" "$RCLONE_REMOTE"
fi
echo "$target"
