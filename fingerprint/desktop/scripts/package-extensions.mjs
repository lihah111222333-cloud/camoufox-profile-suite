#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const _twoUp = path.resolve(__dirname, '..', '..');
const _threeUp = path.resolve(__dirname, '..', '..', '..');
const REPO_ROOT = (!fs.existsSync(path.join(_twoUp, 'package.json')) && fs.existsSync(path.join(_threeUp, 'package.json')))
    ? _threeUp
    : _twoUp;

export function packageGoogleQrSmsHelper({
    repoRoot = REPO_ROOT,
    quiet = false
} = {}) {
    const extDir = path.join(repoRoot, 'desktop', 'vendor', 'extensions', 'google-qr-sms-helper');
    const outXpi = path.join(repoRoot, 'desktop', 'vendor', 'extensions', 'google-qr-sms-helper.xpi');

    if (!fs.existsSync(extDir)) {
        throw new Error(`Extension source directory not found: ${extDir}`);
    }

    // 1. Syntax check JS & JSON files
    for (const file of ['manifest.json', 'background.js', 'content.js', 'ua_spoof.js']) {
        const fullPath = path.join(extDir, file);
        if (!fs.existsSync(fullPath)) continue;
        if (file.endsWith('.json')) {
            JSON.parse(fs.readFileSync(fullPath, 'utf8'));
        } else if (file.endsWith('.js')) {
            execFileSync(process.execPath, ['--check', fullPath], { stdio: 'inherit' });
        }
    }

    // 2. Package into zip (.xpi)
    if (fs.existsSync(outXpi)) {
        fs.rmSync(outXpi, { force: true });
    }
    fs.mkdirSync(path.dirname(outXpi), { recursive: true });

    // Use /usr/bin/zip on mac / linux
    execFileSync('/usr/bin/zip', ['-q', '-r', '-9', outXpi, '.'], {
        cwd: extDir,
        stdio: 'inherit'
    });

    const stat = fs.statSync(outXpi);
    if (!quiet) {
        console.log(`[package-extensions] Packaged: ${outXpi} (${stat.size} bytes)`);
    }

    return outXpi;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
    packageGoogleQrSmsHelper();
}
