#!/usr/bin/env node
/**
 * Install kernel-level virtual camera injection into Camoufox.app/Contents/Resources/
 * and purge stale /Users/Shared/.CamoufoxStudio-*.noindex copies so APFS wrappers rebuild cleanly.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_CAMOUFOX_RESOURCES =
    '/Applications/Camoufox Studio.app/Contents/Resources/resources/suite/runtime/camoufox/browsers/official/159.0-beta.43-7a9e73d2/Camoufox.app/Contents/Resources';
const BACKUP_CFG_PATH = '/tmp/camoufox.cfg.bak';

const targetRes = process.env.CAMOUFOX_APP_RESOURCES || DEFAULT_CAMOUFOX_RESOURCES;
if (!fs.existsSync(targetRes)) {
    console.error(`Target Camoufox Resources dir not found: ${targetRes}`);
    process.exit(1);
}

const cfgPath = path.join(targetRes, 'camoufox.cfg');
if (!fs.existsSync(cfgPath)) {
    console.error(`camoufox.cfg not found: ${cfgPath}`);
    process.exit(1);
}

// 1. Ensure clean backup exists
if (!fs.existsSync(BACKUP_CFG_PATH)) {
    fs.copyFileSync(cfgPath, BACKUP_CFG_PATH);
    console.log(`Backed up camoufox.cfg -> ${BACKUP_CFG_PATH}`);
}

// 2. Syntax-check JS modules before installing
for (const f of ['bootstrap.sys.mjs', 'child.sys.mjs']) {
    execFileSync(process.execPath, ['--check', path.join(__dirname, f)], { stdio: 'inherit' });
}

// 3. Install defaults/pref/autoconfig.js
const prefDir = path.join(targetRes, 'defaults', 'pref');
fs.mkdirSync(prefDir, { recursive: true });
fs.copyFileSync(path.join(__dirname, 'autoconfig.js'), path.join(prefDir, 'autoconfig.js'));
console.log(`Installed ${path.join(prefDir, 'autoconfig.js')}`);

// 4. Install camera-inject/{bootstrap.sys.mjs,child.sys.mjs}
const injectDir = path.join(targetRes, 'camera-inject');
fs.mkdirSync(injectDir, { recursive: true });
for (const name of ['bootstrap.sys.mjs', 'child.sys.mjs']) {
    fs.copyFileSync(path.join(__dirname, name), path.join(injectDir, name));
    console.log(`Installed ${path.join(injectDir, name)}`);
}

// 5. Build camoufox.cfg from clean backup + snippet, enforcing line 1 starts with '//'
const baseCfg = fs.readFileSync(BACKUP_CFG_PATH, 'utf8');
if (!baseCfg.startsWith('//')) {
    console.error(`Refusing to write camoufox.cfg: backup ${BACKUP_CFG_PATH} does not start with '//' comment!`);
    process.exit(1);
}
const snippet = fs.readFileSync(path.join(__dirname, 'camoufox-cfg-snippet.js'), 'utf8');
const mergedCfg = `${baseCfg.trimEnd()}\n\n${snippet.trim()}\n`;
if (!mergedCfg.startsWith('//')) {
    console.error('Merged camoufox.cfg must start with // comment');
    process.exit(1);
}
const tmpCfg = `${cfgPath}.${process.pid}.tmp`;
fs.writeFileSync(tmpCfg, mergedCfg, { mode: 0o755 });
fs.renameSync(tmpCfg, cfgPath);
console.log(`Patched ${cfgPath} (${mergedCfg.length} bytes, line 1 verified '//')`);

// 6. Purge stale /Users/Shared/.CamoufoxStudio-*.noindex copies unless --keep-copies is passed
if (!process.argv.includes('--keep-copies') && fs.existsSync('/Users/Shared')) {
    for (const entry of fs.readdirSync('/Users/Shared')) {
        if (/^\.CamoufoxStudio-.*\.noindex$/.test(entry)) {
            const full = path.join('/Users/Shared', entry);
            fs.rmSync(full, { recursive: true, force: true });
            console.log(`Purged stale app wrapper cache: ${full}`);
        }
    }
}

console.log('Kernel camera installation complete.');
