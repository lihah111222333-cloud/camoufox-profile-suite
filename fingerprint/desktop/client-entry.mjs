// SPDX-License-Identifier: AGPL-3.0-or-later
// Camoufox Cloud (Client Edition) Adaptive Entrypoint
// Boots the full local-capable Camoufox bridge (local-server.mjs, CAMOUFOX_EDITION=client)
// when local browser runtime dependencies are bundled, and gracefully falls back to
// cloud-client-server.mjs on legacy cloud-only installations receiving a JS hot-patch.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const suiteRoot = path.resolve(__dirname, '..');

process.env.CAMOUFOX_EDITION = process.env.CAMOUFOX_EDITION || 'client';
process.env.CAMOUFOX_STUDIO_FORCE_LISTEN = '1';

const hasLocalServer = fs.existsSync(path.join(__dirname, 'local-server.mjs'));
const hasCamoufoxSrc = fs.existsSync(path.join(suiteRoot, 'src', 'camoufox', 'client.js'));
const hasPlaywrightDep =
    fs.existsSync(path.join(suiteRoot, 'node_modules', 'playwright-core', 'package.json')) ||
    fs.existsSync(path.join(__dirname, 'node_modules', 'playwright-core', 'package.json'));

if (hasLocalServer && hasCamoufoxSrc && hasPlaywrightDep) {
    await import('./local-server.mjs');
} else {
    await import('./cloud-client-server.mjs');
}
