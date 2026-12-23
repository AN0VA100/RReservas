#!/usr/bin/env bash
# Restaura una copia en una base temporal, comprueba lo esencial y la borra.
# Uso: restore_test.sh [archivo.dump.age]   (por defecto, la más reciente de BACKUP_DIR)
#
# Obligatoria: AGE_IDENTITY_FILE (clave privada). Ejecutar como superusuario de PostgreSQL en
# un clúster donde existan `app_migrator` y `app_runtime`.
# Opcionales: DB_NAME (reservas), BACKUP_DIR (/var/backups/booking), AGE_BIN.
set -euo pipefail

: "${AGE_IDENTITY_FILE:?falta AGE_IDENTITY_FILE}"
db="${DB_NAME:-reservas}"
dir="${BACKUP_DIR:-/var/backups/booking}"
age_bin="${AGE_BIN:-age}"

backup="${1:-}"
if [[ -z "$backup" ]]; then
    # El nombre lleva la fecha: el orden alfabético es el cronológico.
    backup="$(find "$dir" -maxdepth 1 -name "$db-*.dump.age" | sort | tail -n 1)"
fi
[[ -f "$backup" ]] || { echo "no hay copia que restaurar" >&2; exit 1; }

scratch="restore_test_$(date -u +%s)_$$"
createdb "$scratch"
trap 'dropdb --if-exists --force "$scratch"' EXIT

"$age_bin" -d -i "$AGE_IDENTITY_FILE" "$backup" | pg_restore --exit-on-error -d "$scratch"

check() {
    local what="$1" sql="$2" got
    got="$(psql -X -qtA -v ON_ERROR_STOP=1 -d "$scratch" -c "$sql")"
    [[ "$got" == "t" ]] || { echo "FALLA: $what" >&2; exit 1; }
    echo "ok: $what"
}

check "migraciones aplicadas sin errores" \
    "SELECT count(*) > 0 AND bool_and(success) FROM _sqlx_migrations"
check "extensiones" \
    "SELECT count(*) = 4 FROM pg_extension
      WHERE extname IN ('btree_gist','pg_trgm','postgis','pgcrypto')"
check "RLS forzado en las tablas protegidas" \
    "SELECT count(*) >= 32 AND bool_and(relforcerowsecurity) FROM pg_class
      WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' AND relrowsecurity"
check "exclusión mutua de la agenda" \
    "SELECT count(*) = 1 FROM pg_constraint WHERE conname = 'no_overlap_exclusive_resource'"
check "app_runtime sin UPDATE ni DELETE sobre la auditoría" \
    "SELECT NOT has_table_privilege('app_runtime', 'audit_events', 'UPDATE')
        AND NOT has_table_privilege('app_runtime', 'audit_events', 'DELETE')"

echo "restauración correcta: $backup"
