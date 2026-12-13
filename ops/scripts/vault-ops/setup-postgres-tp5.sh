#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Install an INDEPENDENT native PostgreSQL 16 instance for Account Vault on tp5.
#
# CRITICAL SAFETY GUARANTEES:
#   - NEVER touches, restarts, stops, or alters any existing Docker container or port 5432.
#   - Listens ONLY on 127.0.0.1:${PG_PORT} (default 15432) and private Unix socket ${PG_SOCKET_DIR}.
#   - Separates migration owner role (camoufox_vault_migrator) from minimal-privilege app role (camoufox_vault_app).
#   - Requires explicit --confirm-tp5-prod flag so it cannot run accidentally.

set -euo pipefail
umask 077

CONFIRM=""
PG_MAJOR="${PG_MAJOR:-16}"
PG_CLUSTER="${PG_CLUSTER:-camoufox_vault}"
PG_PORT="${PG_PORT:-15432}"
PG_DB="${PG_DB:-camoufox_vault}"
PG_MIGRATOR_ROLE="${PG_MIGRATOR_ROLE:-camoufox_vault_migrator}"
PG_APP_ROLE="${PG_APP_ROLE:-camoufox_vault_app}"
GW_OS_USER="${GW_OS_USER:-camoufox-gw}"
VAULT_LIB_DIR="${VAULT_LIB_DIR:-/var/lib/camoufox-account-vault}"
PG_DATA_DIR="${PG_DATA_DIR:-${VAULT_LIB_DIR}/pgdata}"
BLOB_DIR="${BLOB_DIR:-${VAULT_LIB_DIR}/blobs}"
PG_SOCKET_DIR="${PG_SOCKET_DIR:-/var/run/camoufox-vault-pg}"
VAULT_ETC_DIR="${VAULT_ETC_DIR:-/etc/camoufox-vault}"
MIGRATION_SQL="${MIGRATION_SQL:-/opt/camoufox-cloud/cloud-server/migrations/001-account-vault.sql}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --confirm-tp5-prod) CONFIRM="yes"; shift ;;
        --port) PG_PORT="$2"; shift 2 ;;
        --migration-sql) MIGRATION_SQL="$2"; shift 2 ;;
        --help|-h)
            echo "Usage: sudo bash $0 --confirm-tp5-prod [--port 15432] [--migration-sql <path>]"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

if [[ "${CONFIRM}" != "yes" ]]; then
    echo "Refusing to run without --confirm-tp5-prod (dry guard)." >&2
    exit 2
fi

if [[ "$(id -u)" -ne 0 ]]; then
    echo "Must run as root." >&2
    exit 1
fi

if [[ ! -f "${MIGRATION_SQL}" ]]; then
    echo "Migration SQL not found: ${MIGRATION_SQL}" >&2
    exit 1
fi

# Strict identifier & port validation (prevents SQL/config injection via env overrides)
if [[ ! "${PG_PORT}" =~ ^[0-9]+$ ]] || (( PG_PORT < 1024 || PG_PORT > 65535 )); then
    echo "Invalid PG_PORT: ${PG_PORT} (must be 1024..65535)" >&2
    exit 2
fi
if [[ ! "${PG_MAJOR}" =~ ^[0-9]+$ ]]; then
    echo "Invalid PG_MAJOR: ${PG_MAJOR}" >&2
    exit 2
fi
if [[ ! "${PG_CLUSTER}" =~ ^[a-zA-Z0-9_]{1,48}$ ]]; then
    echo "Invalid PG_CLUSTER: ${PG_CLUSTER} (must not contain dashes; systemd postgresql@%I breaks on '-')" >&2
    exit 2
fi
if [[ ! "${PG_DB}" =~ ^[a-z_][a-z0-9_]{0,62}$ ]]; then
    echo "Invalid PG_DB identifier: ${PG_DB}" >&2
    exit 2
fi
if [[ ! "${PG_MIGRATOR_ROLE}" =~ ^[a-z_][a-z0-9_]{0,62}$ ]]; then
    echo "Invalid PG_MIGRATOR_ROLE identifier: ${PG_MIGRATOR_ROLE}" >&2
    exit 2
fi
if [[ ! "${PG_APP_ROLE}" =~ ^[a-z_][a-z0-9_]{0,62}$ ]]; then
    echo "Invalid PG_APP_ROLE identifier: ${PG_APP_ROLE}" >&2
    exit 2
fi

# 1. Verify existing Docker containers will NOT be touched and check port availability (idempotent if our cluster already owns it)
OUR_CLUSTER_EXISTS="no"
if command -v pg_lsclusters >/dev/null 2>&1 && pg_lsclusters -h | awk '{print $1, $2}' | grep -qx "${PG_MAJOR} ${PG_CLUSTER}"; then
    OUR_CLUSTER_EXISTS="yes"
fi
if ss -ltn | grep -qE "[:.]${PG_PORT}\b"; then
    if [[ "${OUR_CLUSTER_EXISTS}" == "yes" ]] && pg_lsclusters -h | awk -v maj="${PG_MAJOR}" -v cls="${PG_CLUSTER}" -v port="${PG_PORT}" '$1==maj && $2==cls && $3==port {found=1} END {exit !found}'; then
        echo "Cluster ${PG_MAJOR}/${PG_CLUSTER} already owns port ${PG_PORT}; continuing idempotently."
    else
        echo "Port ${PG_PORT} is already in use by another service; aborting to avoid touching existing services." >&2
        exit 1
    fi
fi

# 2. Install PostgreSQL packages (disable default port-5432 'main' cluster auto-start if freshly installed)
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
if ! command -v pg_createcluster >/dev/null 2>&1; then
    mkdir -p /etc/postgresql-common
    echo "create_main_cluster = false" >/etc/postgresql-common/createcluster.conf
    apt-get install -y -qq "postgresql-${PG_MAJOR}" "postgresql-client-${PG_MAJOR}"
fi

# 3. Prepare isolated directories (NEVER inside /opt/camoufox-cloud or /root/build-workspaces)
id -u "${GW_OS_USER}" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "${GW_OS_USER}"
mkdir -p "${VAULT_LIB_DIR}" "${PG_DATA_DIR}" "${BLOB_DIR}" "${PG_SOCKET_DIR}" "${VAULT_ETC_DIR}"
chown root:root "${VAULT_LIB_DIR}"
chmod 0755 "${VAULT_LIB_DIR}"
chown postgres:postgres "${PG_DATA_DIR}" "${PG_SOCKET_DIR}"
chmod 0700 "${PG_DATA_DIR}"
chmod 0750 "${PG_SOCKET_DIR}"
usermod -a -G postgres "${GW_OS_USER}" || true
chown -R "${GW_OS_USER}:${GW_OS_USER}" "${BLOB_DIR}"
chmod 0700 "${BLOB_DIR}"
chown root:"${GW_OS_USER}" "${VAULT_ETC_DIR}"
chmod 0750 "${VAULT_ETC_DIR}"

# 4. Create independent cluster listening ONLY on 127.0.0.1 and private Unix socket
if ! pg_lsclusters -h | awk '{print $1, $2}' | grep -qx "${PG_MAJOR} ${PG_CLUSTER}"; then
    pg_createcluster "${PG_MAJOR}" "${PG_CLUSTER}" \
        --datadir="${PG_DATA_DIR}" \
        --port="${PG_PORT}" \
        --encoding=UTF8 \
        --locale=C.UTF-8 \
        -- --auth-local=peer --auth-host=scram-sha-256
fi

PG_CONF_DIR="/etc/postgresql/${PG_MAJOR}/${PG_CLUSTER}"
mkdir -p "${PG_CONF_DIR}/conf.d"
chown postgres:postgres "${PG_CONF_DIR}/conf.d"
chmod 0750 "${PG_CONF_DIR}/conf.d"
if ! grep -qE "^[[:space:]]*include_dir[[:space:]]*=[[:space:]]*'conf\\.d'" "${PG_CONF_DIR}/postgresql.conf"; then
    printf "\ninclude_dir = 'conf.d'\n" >> "${PG_CONF_DIR}/postgresql.conf"
fi
cat >"/etc/tmpfiles.d/camoufox-vault-pg.conf" <<EOF
d ${PG_SOCKET_DIR} 0750 postgres postgres -
EOF
chmod 0644 "/etc/tmpfiles.d/camoufox-vault-pg.conf"
cat >"${PG_CONF_DIR}/conf.d/99-camoufox-vault.conf" <<EOF
listen_addresses = '127.0.0.1'
port = ${PG_PORT}
unix_socket_directories = '${PG_SOCKET_DIR}'
unix_socket_permissions = 0770
password_encryption = scram-sha-256
ssl = off
max_connections = 64
shared_buffers = 512MB
EOF

cat >"${PG_CONF_DIR}/pg_hba.conf" <<EOF
# Account Vault independent PG cluster: loopback + local socket ONLY (no public network access)
local   all             postgres                                peer
local   ${PG_DB}        ${PG_MIGRATOR_ROLE}                     scram-sha-256
local   ${PG_DB}        ${PG_APP_ROLE}                          scram-sha-256
host    ${PG_DB}        ${PG_MIGRATOR_ROLE}     127.0.0.1/32    scram-sha-256
host    ${PG_DB}        ${PG_APP_ROLE}          127.0.0.1/32    scram-sha-256
host    ${PG_DB}        ${PG_MIGRATOR_ROLE}     ::1/128         scram-sha-256
host    ${PG_DB}        ${PG_APP_ROLE}          ::1/128         scram-sha-256
EOF
chown postgres:postgres "${PG_CONF_DIR}/pg_hba.conf" "${PG_CONF_DIR}/conf.d/99-camoufox-vault.conf"
chmod 0640 "${PG_CONF_DIR}/pg_hba.conf" "${PG_CONF_DIR}/conf.d/99-camoufox-vault.conf"

systemctl enable "postgresql@${PG_MAJOR}-${PG_CLUSTER}.service"
systemctl restart "postgresql@${PG_MAJOR}-${PG_CLUSTER}.service"

# 5. Generate strong random passwords for migrator (root-only 0400) & minimal app role (gw-readable 0440)
APP_ENV="${VAULT_ETC_DIR}/pg-app.env"
MIGRATOR_ENV="${VAULT_ETC_DIR}/pg-migrator.env"
LEGACY_ENV="${VAULT_ETC_DIR}/pg-roles.env"
if [[ ! -f "${APP_ENV}" || ! -f "${MIGRATOR_ENV}" ]]; then
    if [[ -f "${LEGACY_ENV}" ]]; then
        # shellcheck disable=SC1090
        source "${LEGACY_ENV}"
        MIGRATOR_PASS="${CAMOUFOX_VAULT_MIGRATOR_PASSWORD:-$(openssl rand -hex 24)}"
        APP_PASS="${CAMOUFOX_VAULT_PG_PASSWORD:-$(openssl rand -hex 24)}"
    else
        MIGRATOR_PASS="$(openssl rand -hex 24)"
        APP_PASS="$(openssl rand -hex 24)"
    fi
    cat >"${APP_ENV}" <<EOF
CAMOUFOX_VAULT_PG_URL=postgres://${PG_APP_ROLE}:${APP_PASS}@127.0.0.1:${PG_PORT}/${PG_DB}
CAMOUFOX_VAULT_PG_SOCKET=${PG_SOCKET_DIR}
CAMOUFOX_VAULT_PG_PORT=${PG_PORT}
CAMOUFOX_VAULT_PG_DATABASE=${PG_DB}
CAMOUFOX_VAULT_PG_USER=${PG_APP_ROLE}
CAMOUFOX_VAULT_PG_PASSWORD=${APP_PASS}
EOF
    chown root:"${GW_OS_USER}" "${APP_ENV}"
    chmod 0440 "${APP_ENV}"

    cat >"${MIGRATOR_ENV}" <<EOF
CAMOUFOX_VAULT_PG_SOCKET=${PG_SOCKET_DIR}
CAMOUFOX_VAULT_PG_PORT=${PG_PORT}
CAMOUFOX_VAULT_PG_DATABASE=${PG_DB}
CAMOUFOX_VAULT_MIGRATOR_USER=${PG_MIGRATOR_ROLE}
CAMOUFOX_VAULT_MIGRATOR_PASSWORD=${MIGRATOR_PASS}
EOF
    chown root:root "${MIGRATOR_ENV}"
    chmod 0400 "${MIGRATOR_ENV}"
else
    # shellcheck disable=SC1090
    source "${APP_ENV}"
    # shellcheck disable=SC1090
    source "${MIGRATOR_ENV}"
    MIGRATOR_PASS="${CAMOUFOX_VAULT_MIGRATOR_PASSWORD}"
    APP_PASS="${CAMOUFOX_VAULT_PG_PASSWORD}"
fi

# 6. Create roles, database, and verify UTF-8 + C.UTF-8 collation
su - postgres -c "psql -h '${PG_SOCKET_DIR}' -p '${PG_PORT}' -v ON_ERROR_STOP=1" <<SQL
DO \$\$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${PG_MIGRATOR_ROLE}') THEN
        EXECUTE format('CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE', '${PG_MIGRATOR_ROLE}', '${MIGRATOR_PASS}');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${PG_APP_ROLE}') THEN
        EXECUTE format('CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE', '${PG_APP_ROLE}', '${APP_PASS}');
    END IF;
END
\$\$;
SQL

if ! su - postgres -c "psql -h '${PG_SOCKET_DIR}' -p '${PG_PORT}' -tAc \"SELECT 1 FROM pg_database WHERE datname='${PG_DB}'\"" | grep -qx '1'; then
    su - postgres -c "createdb -h '${PG_SOCKET_DIR}' -p '${PG_PORT}' -O '${PG_MIGRATOR_ROLE}' -E UTF8 --locale=C.UTF-8 -T template0 '${PG_DB}'"
fi

CHECK_RES="$(su - postgres -c "psql -h '${PG_SOCKET_DIR}' -p '${PG_PORT}' -d '${PG_DB}' -tAc \"SELECT current_setting('server_encoding') || '|' || ('中文' ~ '^[[:alnum:]]+\$')::text\"")"
if [[ "${CHECK_RES}" != "UTF8|true" ]]; then
    echo "Encoding/locale sanity check failed: ${CHECK_RES} (expected UTF8|true)" >&2
    exit 1
fi

# 7. Run 001-account-vault.sql as migrator role, then grant minimal DML-only permissions to app role
PGPASSWORD="${MIGRATOR_PASS}" psql -h "${PG_SOCKET_DIR}" -p "${PG_PORT}" -U "${PG_MIGRATOR_ROLE}" -d "${PG_DB}" -v ON_ERROR_STOP=1 -f "${MIGRATION_SQL}"

PGPASSWORD="${MIGRATOR_PASS}" psql -h "${PG_SOCKET_DIR}" -p "${PG_PORT}" -U "${PG_MIGRATOR_ROLE}" -d "${PG_DB}" -v ON_ERROR_STOP=1 <<SQL
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE ${PG_DB} FROM PUBLIC;
GRANT CONNECT ON DATABASE ${PG_DB} TO ${PG_APP_ROLE};
GRANT USAGE ON SCHEMA vault TO ${PG_APP_ROLE};
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA vault TO ${PG_APP_ROLE};
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE vault.audit_logs FROM ${PG_APP_ROLE};
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA vault TO ${PG_APP_ROLE};
ALTER DEFAULT PRIVILEGES FOR ROLE ${PG_MIGRATOR_ROLE} IN SCHEMA vault
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ${PG_APP_ROLE};
ALTER DEFAULT PRIVILEGES FOR ROLE ${PG_MIGRATOR_ROLE} IN SCHEMA vault
    GRANT USAGE, SELECT ON SEQUENCES TO ${PG_APP_ROLE};
SQL

echo "OK: Independent PostgreSQL cluster '${PG_MAJOR}/${PG_CLUSTER}' ready on 127.0.0.1:${PG_PORT} & ${PG_SOCKET_DIR}."
echo "Role envs written to ${APP_ENV} (0440) and ${MIGRATOR_ENV} (0400, root-only; never printed)."
