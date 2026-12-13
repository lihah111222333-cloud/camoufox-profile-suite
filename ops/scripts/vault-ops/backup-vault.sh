#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Account Vault 三分离 (Three-Way Separation) Backup Script:
#   1. PostgreSQL dump (pg_dump --format=custom --no-owner) -> 0600 local staging (7d retention)
#   2. Immutable encrypted Blobs (/var/lib/camoufox-account-vault/blobs) -> incremental sync
#   3. KEK (/etc/camoufox-vault/master.key) -> STRICTLY EXCLUDED (never copied to backup staging or offsite!)
#
# Requires --confirm-tp5-prod or --dry-run.

set -euo pipefail
umask 077

MODE=""
PG_SOCKET_DIR="${CAMOUFOX_VAULT_PG_SOCKET:-/var/run/camoufox-vault-pg}"
PG_PORT="${CAMOUFOX_VAULT_PG_PORT:-15432}"
PG_DB="${CAMOUFOX_VAULT_PG_DATABASE:-camoufox_vault}"
PG_USER="${CAMOUFOX_VAULT_PG_USER:-camoufox_vault_migrator}"
BLOB_DIR="${CAMOUFOX_VAULT_BLOB_DIR:-/var/lib/camoufox-account-vault/blobs}"
KEK_FILE="${CAMOUFOX_VAULT_KEY_FILE:-/etc/camoufox-vault/master.key}"
BACKUP_ROOT="${CAMOUFOX_VAULT_BACKUP_DIR:-/var/backups/camoufox-account-vault}"
OFFSITE_RSYNC="${CAMOUFOX_VAULT_OFFSITE_RSYNC:-}"
OFFSITE_RCLONE="${CAMOUFOX_VAULT_OFFSITE_RCLONE:-}"
RETENTION_DAYS="${CAMOUFOX_VAULT_BACKUP_RETENTION_DAYS:-7}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --confirm-tp5-prod) MODE="run"; shift ;;
        --dry-run) MODE="dry"; shift ;;
        --help|-h)
            echo "Usage: bash $0 (--confirm-tp5-prod | --dry-run)"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

if [[ -z "${MODE}" ]]; then
    echo "Refusing to run without --confirm-tp5-prod or --dry-run." >&2
    exit 2
fi

# Safety invariant: KEK MUST NEVER sit inside backup directory or blob directory (strict path-boundary check)
REAL_KEK_DIR="$(dirname "$(readlink -f "${KEK_FILE}" 2>/dev/null || echo "${KEK_FILE}")")"
REAL_BACKUP_ROOT="$(readlink -f "${BACKUP_ROOT}" 2>/dev/null || echo "${BACKUP_ROOT}")"
REAL_BLOB_DIR="$(readlink -f "${BLOB_DIR}" 2>/dev/null || echo "${BLOB_DIR}")"
paths_overlap() {
    local a="${1%/}/"
    local b="${2%/}/"
    [[ "${a}" == "${b}"* || "${b}" == "${a}"* ]]
}
if paths_overlap "${REAL_BACKUP_ROOT}" "${REAL_KEK_DIR}"; then
    echo "FATAL: KEK directory (${REAL_KEK_DIR}) overlaps backup directory (${REAL_BACKUP_ROOT}). Violates three-way separation!" >&2
    exit 1
fi
if paths_overlap "${REAL_BLOB_DIR}" "${REAL_KEK_DIR}"; then
    echo "FATAL: KEK directory (${REAL_KEK_DIR}) overlaps blob directory (${REAL_BLOB_DIR}). Violates three-way separation!" >&2
    exit 1
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DB_BACKUP_DIR="${BACKUP_ROOT}/db"
BLOB_BACKUP_DIR="${BACKUP_ROOT}/blobs"
DUMP_FILE="${DB_BACKUP_DIR}/camoufox-vault-${STAMP}.dump"

if [[ "${MODE}" == "dry" ]]; then
    echo "[dry-run] Would dump DB '${PG_DB}' (port=${PG_PORT}) -> ${DUMP_FILE}"
    echo "[dry-run] Would rsync immutable blobs ${BLOB_DIR}/ -> ${BLOB_BACKUP_DIR}/ (excluding master.key)"
    echo "[dry-run] KEK excluded: ${KEK_FILE}"
    exit 0
fi

mkdir -p "${DB_BACKUP_DIR}" "${BLOB_BACKUP_DIR}"
chmod 0700 "${BACKUP_ROOT}" "${DB_BACKUP_DIR}" "${BLOB_BACKUP_DIR}"

# Load migrator password from root-only env file when PGPASSWORD is not explicitly provided
MIGRATOR_ENV_FILE="${CAMOUFOX_VAULT_MIGRATOR_ENV:-/etc/camoufox-vault/pg-migrator.env}"
LEGACY_ROLES_ENV_FILE="/etc/camoufox-vault/pg-roles.env"
if [[ -z "${PGPASSWORD:-}" ]]; then
    if [[ -f "${MIGRATOR_ENV_FILE}" ]]; then
        # shellcheck disable=SC1090
        source "${MIGRATOR_ENV_FILE}"
        export PGPASSWORD="${CAMOUFOX_VAULT_MIGRATOR_PASSWORD:-}"
    elif [[ -f "${LEGACY_ROLES_ENV_FILE}" ]]; then
        # shellcheck disable=SC1090
        source "${LEGACY_ROLES_ENV_FILE}"
        export PGPASSWORD="${CAMOUFOX_VAULT_MIGRATOR_PASSWORD:-}"
    fi
fi

# 1. Database dump (consistent online custom format)
pg_dump \
    --host="${PG_SOCKET_DIR}" \
    --port="${PG_PORT}" \
    --username="${PG_USER}" \
    --dbname="${PG_DB}" \
    --format=custom \
    --no-owner \
    --no-privileges \
    --file="${DUMP_FILE}.tmp"
chmod 0600 "${DUMP_FILE}.tmp"
mv -f "${DUMP_FILE}.tmp" "${DUMP_FILE}"
sha256sum "${DUMP_FILE}" >"${DUMP_FILE}.sha256"
chmod 0600 "${DUMP_FILE}.sha256"

# Prune old local DB dumps (> RETENTION_DAYS)
find "${DB_BACKUP_DIR}" -maxdepth 1 -type f \( -name 'camoufox-vault-*.dump' -o -name 'camoufox-vault-*.dump.sha256' \) -mtime +"${RETENTION_DAYS}" -delete

# 2. Incremental immutable Blob sync (append-only, strictly excluding any *.key* / master.key)
if [[ -d "${BLOB_DIR}" ]]; then
    rsync -a \
        --exclude='*master.key*' \
        --exclude='*.key' \
        --exclude='*.tmp-*' \
        "${BLOB_DIR}/" "${BLOB_BACKUP_DIR}/"
fi

# 3. Optional offsite push (DB + Blobs only; NEVER KEK; no --delete so empty local mount never wipes offsite)
if [[ -n "${OFFSITE_RSYNC}" ]]; then
    rsync -az \
        --exclude='*master.key*' \
        --exclude='*.key' \
        "${BACKUP_ROOT}/" "${OFFSITE_RSYNC}/"
fi

if [[ -n "${OFFSITE_RCLONE}" ]]; then
    rclone copy "${BACKUP_ROOT}" "${OFFSITE_RCLONE}" \
        --exclude '*master.key*' \
        --exclude '*.key'
fi

echo "OK: Vault backup completed (${DUMP_FILE}); KEK strictly excluded."
