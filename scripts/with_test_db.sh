#!/usr/bin/env bash
# Levanta un PostgreSQL desechable, aplica bootstrap y migraciones desde cero, ejecuta el
# comando dado y lo destruye. No toca ninguna instancia existente.
# Uso: scripts/with_test_db.sh cargo test --workspace
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
dir="$(mktemp -d)"
port="${TEST_PG_PORT:-55432}"

cleanup() {
    pg_ctl -D "$dir/data" -m immediate stop >/dev/null 2>&1 || true
    rm -rf "$dir"
}
trap cleanup EXIT

# Autenticación "trust" solo en loopback: la base vive lo que dura el comando.
initdb -D "$dir/data" -U postgres --auth=trust --encoding=UTF8 --no-locale >/dev/null
pg_ctl -D "$dir/data" -l "$dir/postgres.log" -w \
    -o "-p $port -k $dir -c listen_addresses=127.0.0.1" start >/dev/null

base="127.0.0.1:$port/reservas_test"
createdb -h 127.0.0.1 -p "$port" -U postgres reservas_test
psql -h 127.0.0.1 -p "$port" -U postgres -d reservas_test -q -v ON_ERROR_STOP=1 \
    -f "$root/scripts/db_bootstrap_roles.sql" >/dev/null
sqlx migrate run --source "$root/migrations" --database-url "postgres://app_migrator@$base"

export TEST_ADMIN_DATABASE_URL="postgres://postgres@$base"
export DATABASE_URL="postgres://app_runtime@$base"
export MIGRATOR_DATABASE_URL="postgres://app_migrator@$base"
"$@"
