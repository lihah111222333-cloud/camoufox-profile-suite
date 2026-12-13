#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Isolated Quarterly Restore Drill for Account Vault.
#
# Safety guarantees:
#   - Creates an ephemeral 0700 temp directory & disposable PG Docker container bound ONLY to 127.0.0.1:<freePort>.
#   - NEVER touches production PostgreSQL, /opt/camoufox-cloud, or existing Docker containers.
#   - Always stops/removes ephemeral PG container and shreds temp workspace on EXIT.
#   - Verifies full decryption of ALL credentials, OAuth tokens, device specs, and Zstd+AEAD blobs
#     WITHOUT printing any plaintext secret!

set -euo pipefail
umask 077

DUMP_FILE=""
BLOB_BACKUP_DIR=""
KEK_FILE=""
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PG_IMAGE="${CAMOUFOX_VAULT_DRILL_PG_IMAGE:-postgres:16}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dump) DUMP_FILE="$2"; shift 2 ;;
        --blobs) BLOB_BACKUP_DIR="$2"; shift 2 ;;
        --kek) KEK_FILE="$2"; shift 2 ;;
        --help|-h)
            echo "Usage: bash $0 --dump <vault.dump> --blobs <blobs-dir> --kek <master.key>"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

if [[ -z "${DUMP_FILE}" || -z "${BLOB_BACKUP_DIR}" || -z "${KEK_FILE}" ]]; then
    echo "Missing required flags: --dump, --blobs, --kek" >&2
    exit 2
fi

if [[ ! -f "${DUMP_FILE}" || ! -d "${BLOB_BACKUP_DIR}" || ! -f "${KEK_FILE}" ]]; then
    echo "Input dump/blobs/kek path not found." >&2
    exit 1
fi

DRILL_DIR="$(mktemp -d /tmp/camoufox-vault-drill-XXXXXX)"
chmod 0700 "${DRILL_DIR}"
CONTAINER_NAME="camoufox-vault-drill-$$-$(date +%s)"

cleanup() {
    docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
    rm -rf "${DRILL_DIR}" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

FREE_PORT="$(node -e "const n=require('net').createServer();n.listen(0,'127.0.0.1',()=>{console.log(n.address().port);n.close();});")"
PG_PASS="$(openssl rand -hex 16)"

docker run -d --rm \
    --name "${CONTAINER_NAME}" \
    -e POSTGRES_USER=drill \
    -e POSTGRES_PASSWORD="${PG_PASS}" \
    -e POSTGRES_DB=camoufox_vault_drill \
    -p "127.0.0.1:${FREE_PORT}:5432" \
    "${PG_IMAGE}" >/dev/null

for _ in $(seq 1 40); do
    if docker exec "${CONTAINER_NAME}" pg_isready -U drill -d camoufox_vault_drill >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done

docker cp "${DUMP_FILE}" "${CONTAINER_NAME}:/tmp/drill.dump"
docker exec "${CONTAINER_NAME}" pg_restore \
    --no-owner \
    --no-privileges \
    --dbname=camoufox_vault_drill \
    --username=drill \
    /tmp/drill.dump

cp -R "${BLOB_BACKUP_DIR}" "${DRILL_DIR}/blobs"
cp "${KEK_FILE}" "${DRILL_DIR}/master.key"
chmod 0600 "${DRILL_DIR}/master.key"

PG_URL="postgres://drill:${PG_PASS}@127.0.0.1:${FREE_PORT}/camoufox_vault_drill"

node --input-type=module - <<EOF
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const cryptoMod = await import(pathToFileURL(path.join(${JSON.stringify(REPO_ROOT)}, 'ops/cloud-server/account-vault-crypto.mjs')).href);
const blobsMod = await import(pathToFileURL(path.join(${JSON.stringify(REPO_ROOT)}, 'ops/cloud-server/account-vault-blobs.mjs')).href);
const pgMod = await import(pathToFileURL(path.join(${JSON.stringify(REPO_ROOT)}, 'ops/cloud-server/account-vault-pg.mjs')).href);

const kekRing = cryptoMod.loadKekRing(${JSON.stringify(DRILL_DIR + '/master.key')});
const blobStore = blobsMod.createAccountVaultBlobStore({ blobDir: ${JSON.stringify(DRILL_DIR + '/blobs')} });
const db = pgMod.createVaultPgPool({ pgUrl: ${JSON.stringify(PG_URL)} });

try {
    const accounts = await db.query('SELECT id, email FROM vault.accounts');
    const creds = await db.query('SELECT id, account_id, cred_type, ciphertext, iv, auth_tag, wrapped_dek, kek_version FROM vault.account_credentials');
    for (const row of creds.rows) {
        const pt = cryptoMod.openField(kekRing, {
            ciphertext: row.ciphertext,
            iv: row.iv,
            authTag: row.auth_tag,
            wrappedDek: row.wrapped_dek,
            kekVersion: row.kek_version
        }, { table: 'account_credentials', entityId: row.account_id, recordId: row.id, kekVersion: row.kek_version });
        if (!pt || pt.length === 0) throw new Error('Empty decrypted credential: ' + row.id);
    }

    const tokens = await db.query('SELECT id, account_id, payload_enc, iv, auth_tag, wrapped_dek, kek_version FROM vault.account_oauth_tokens');
    for (const row of tokens.rows) {
        const pt = cryptoMod.openField(kekRing, {
            ciphertext: row.payload_enc,
            iv: row.iv,
            authTag: row.auth_tag,
            wrappedDek: row.wrapped_dek,
            kekVersion: row.kek_version
        }, { table: 'account_oauth_tokens', entityId: row.account_id, recordId: row.id, kekVersion: row.kek_version });
        JSON.parse(pt.toString('utf8'));
    }

    const devices = await db.query('SELECT device_id, profile_spec_enc, iv, auth_tag, wrapped_dek, kek_version FROM vault.devices WHERE profile_spec_enc IS NOT NULL');
    for (const row of devices.rows) {
        const pt = cryptoMod.openField(kekRing, {
            ciphertext: row.profile_spec_enc,
            iv: row.iv,
            authTag: row.auth_tag,
            wrappedDek: row.wrapped_dek,
            kekVersion: row.kek_version
        }, { table: 'devices', entityId: row.device_id, recordId: row.device_id, kekVersion: row.kek_version });
        JSON.parse(pt.toString('utf8'));
    }

    const snaps = await db.query('SELECT id, device_id, blob_key, content_sha256, iv, auth_tag, wrapped_dek, kek_version FROM vault.device_snapshots');
    for (const row of snaps.rows) {
        const cipherBuf = await blobStore.getBlob(row.blob_key);
        const rawBuf = cryptoMod.openBlobBuffer(kekRing, {
            cipherBuf,
            iv: row.iv,
            authTag: row.auth_tag,
            wrappedDek: row.wrapped_dek,
            kekVersion: row.kek_version,
            contentSha256: row.content_sha256
        }, { table: 'device_snapshots', entityId: row.device_id, recordId: row.id, kekVersion: row.kek_version });
        JSON.parse(rawBuf.toString('utf8'));
    }

    console.log(JSON.stringify({
        status: 'DRILL_PASS',
        accounts: accounts.rows.length,
        credentialsDecrypted: creds.rows.length,
        oauthTokensDecrypted: tokens.rows.length,
        devicesDecrypted: devices.rows.length,
        snapshotsVerified: snaps.rows.length
    }));
} finally {
    await db.close();
}
EOF
