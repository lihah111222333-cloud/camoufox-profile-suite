import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const DESKTOP_ROOT = path.join(REPO_ROOT, 'fingerprint', 'desktop');
const require = createRequire(import.meta.url);

const ts = require(path.join(DESKTOP_ROOT, 'node_modules', 'typescript'));

function loadJsQr() {
    const jsQrPath = path.join(
        DESKTOP_ROOT,
        'vendor',
        'extensions',
        'google-qr-sms-helper',
        'vendor',
        'jsQR.js'
    );
    const code = fs.readFileSync(jsQrPath, 'utf8');
    const mod = { exports: {} };
    const sandbox = { module: mod, exports: mod.exports };
    sandbox.self = sandbox;
    sandbox.window = sandbox;
    sandbox.globalThis = sandbox;
    vm.runInNewContext(code, sandbox, { filename: jsQrPath });
    return typeof mod.exports === 'function' ? mod.exports : (mod.exports?.default ?? sandbox.jsQR);
}
const jsQR = loadJsQr();

async function importTsModule(relPath) {
    const absPath = path.join(DESKTOP_ROOT, relPath);
    const source = fs.readFileSync(absPath, 'utf8');
    const transpiled = ts.transpileModule(source, {
        compilerOptions: {
            module: ts.ModuleKind.ESNext,
            target: ts.ScriptTarget.ES2022,
            strict: true
        },
        fileName: absPath
    });
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-qr-test-'));
    const outPath = path.join(tmpDir, `${path.basename(relPath, '.ts')}.mjs`);
    const resolvedOutput = transpiled.outputText.replace(
        /from\s+(['"])(\.\.?\/[^'"]+)\1/g,
        (_, q, rel) => `from ${q}${pathToFileURL(path.resolve(path.dirname(absPath), rel)).href}${q}`
    );
    fs.writeFileSync(outPath, resolvedOutput, 'utf8');
    try {
        return await import(pathToFileURL(outPath).href);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

/** Rasterize a QR boolean matrix into an RGBA pixel buffer (with white quiet zone) for jsQR decoding. */
function rasterizeQr(matrix, scale = 6, quietZone = 4) {
    const totalModules = matrix.size + quietZone * 2;
    const width = totalModules * scale;
    const height = width;
    const data = new Uint8ClampedArray(width * height * 4);
    data.fill(255);

    for (let y = 0; y < matrix.size; y++) {
        for (let x = 0; x < matrix.size; x++) {
            if (!matrix.modules[y][x]) continue;
            const pxStart = (x + quietZone) * scale;
            const pyStart = (y + quietZone) * scale;
            for (let dy = 0; dy < scale; dy++) {
                for (let dx = 0; dx < scale; dx++) {
                    const idx = ((pyStart + dy) * width + (pxStart + dx)) * 4;
                    data[idx] = 0;
                    data[idx + 1] = 0;
                    data[idx + 2] = 0;
                    data[idx + 3] = 255;
                }
            }
        }
    }
    return { data, width, height };
}

test('buildProxyShareUri builds Shadowrocket and standard SOCKS5/HTTP URIs accurately', async () => {
    const {
        buildProxyShareUri,
        buildProxyPlainLine,
        isQrSupportedProxyKind
    } = await importTsModule('src/proxyQr.ts');

    assert.equal(isQrSupportedProxyKind('socks5'), true);
    assert.equal(isQrSupportedProxyKind('socks5h'), true);
    assert.equal(isQrSupportedProxyKind('http'), true);
    assert.equal(isQrSupportedProxyKind('https'), true);
    assert.equal(isQrSupportedProxyKind('wireguard'), false);
    assert.equal(isQrSupportedProxyKind(''), false);

    // Shadowrocket format with credentials + remark
    const srUri = buildProxyShareUri(
        {
            kind: 'socks5',
            host: '133.169.2.154',
            port: 7108,
            username: 'jp_user01',
            password: 'p@ss:word/+=#1',
            name: 'AdsPower #90 (133.169.2.154:7108)'
        },
        'shadowrocket'
    );
    const expectedB64 = Buffer.from('jp_user01:p@ss:word/+=#1@133.169.2.154:7108', 'utf8').toString('base64');
    assert.equal(
        srUri,
        `socks://${expectedB64}#${encodeURIComponent('AdsPower #90 (133.169.2.154:7108)')}`
    );

    // Standard format with credentials + remark
    const stdUri = buildProxyShareUri(
        {
            kind: 'socks5',
            host: '133.169.2.154',
            port: 7108,
            username: 'jp_user01',
            password: 'p@ss:word/+=#1',
            name: 'AdsPower #90'
        },
        'standard'
    );
    assert.equal(
        stdUri,
        `socks5://${encodeURIComponent('jp_user01')}:${encodeURIComponent('p@ss:word/+=#1')}@133.169.2.154:7108#${encodeURIComponent('AdsPower #90')}`
    );

    // Unauthenticated SOCKS5 + IPv6 host
    const noAuthIpv6 = buildProxyShareUri(
        {
            kind: 'socks5h',
            host: '2001:db8::1',
            port: 1080,
            username: null,
            password: null,
            name: '日本住宅'
        },
        'shadowrocket'
    );
    assert.equal(
        noAuthIpv6,
        `socks://${Buffer.from('[2001:db8::1]:1080', 'utf8').toString('base64')}#${encodeURIComponent('日本住宅')}`
    );

    // Plain host:port:user:pass line
    assert.equal(
        buildProxyPlainLine({
            kind: 'socks5',
            host: '133.169.2.154',
            port: 7108,
            username: 'u1',
            password: 'p1'
        }),
        '133.169.2.154:7108:u1:p1'
    );
    assert.equal(
        buildProxyPlainLine({
            kind: 'socks5',
            host: '133.169.2.154',
            port: 7108
        }),
        '133.169.2.154:7108'
    );

    // Validation rejections
    assert.equal(buildProxyShareUri({ kind: 'wireguard', host: '1.2.3.4', port: 51820 }), null);
    assert.equal(buildProxyShareUri({ kind: 'socks5', host: '', port: 1080 }), null);
    assert.equal(buildProxyShareUri({ kind: 'socks5', host: '1.2.3.4', port: 0 }), null);
    assert.equal(buildProxyShareUri({ kind: 'socks5', host: '1.2.3.4', port: 70000 }), null);
});

test('encodeQrMatrix round-trips through real jsQR decoder across versions and EC levels', async () => {
    const { encodeQrMatrix, qrMatrixToSvgPath } = await importTsModule('src/qrCode.ts');
    const { buildProxyShareUri } = await importTsModule('src/proxyQr.ts');

    const payloads = [
        // Short (Version 1-2)
        'socks://MTI3LjAuMC4xOjEwODA=',
        // Typical AdsPower JP SK5 in Shadowrocket format
        buildProxyShareUri(
            {
                kind: 'socks5',
                host: '133.169.2.154',
                port: 7108,
                username: 'res_jp_user_90',
                password: 'Str0ng!Pass#90',
                name: 'AdsPower #90 (133.169.2.154:7108)'
            },
            'shadowrocket'
        ),
        // Typical AdsPower JP SK5 in Standard format
        buildProxyShareUri(
            {
                kind: 'socks5',
                host: '133.169.2.154',
                port: 7108,
                username: 'res_jp_user_90',
                password: 'Str0ng!Pass#90',
                name: 'AdsPower #90 (133.169.2.154:7108)'
            },
            'standard'
        ),
        // Long residential proxy session string with Chinese remark (forces Version >= 7 version-info bits!)
        buildProxyShareUri(
            {
                kind: 'socks5',
                host: 'gw-jp-tokyo-residential-01.proxy-provider.example.net',
                port: 24000,
                username: 'customer-demo_country-jp_city-tokyo_session-a8f9c2e1b4d7_ttl-60',
                password: 'P@ssw0rd_Long_Session_Token_99887766554433221100',
                name: 'JP Gmail 原生住宅 #90 东京独享节点'
            },
            'shadowrocket'
        )
    ];

    const seenVersions = new Set();
    for (const payload of payloads) {
        assert.ok(payload && payload.length > 0);
        for (const ecl of ['L', 'M', 'Q', 'H']) {
            const matrix = encodeQrMatrix(payload, ecl);
            seenVersions.add(matrix.version);
            const { data, width, height } = rasterizeQr(matrix, 6, 4);
            const decoded = jsQR(data, width, height, { inversionAttempts: 'dontInvert' });
            assert.ok(decoded, `jsQR failed to decode payload (len=${payload.length}, ecl=${ecl}, v=${matrix.version})`);
            assert.equal(decoded.data, payload, `Decoded text mismatch for ecl=${ecl}, v=${matrix.version}`);

            const svgPath = qrMatrixToSvgPath(matrix, 4);
            assert.ok(svgPath.startsWith('M') && svgPath.length > 50, 'SVG path must contain encoded dark runs');
        }
    }

    assert.ok([...seenVersions].some((v) => v >= 7), `Expected at least one Version >= 7 QR to test version info bits, got: ${[...seenVersions]}`);
});

test('encodeQrMatrix decodes cleanly across ALL Versions 1..20 and V9->V10 16-bit length transition', async () => {
    const { encodeQrMatrix } = await importTsModule('src/qrCode.ts');

    // Approximate byte capacities for EC level M across Versions 1..20 so every version 1..20 is exercised.
    const sampleLengths = [
        0, 10, 24, 40, 60, 82, 104, 120, 148, 178, // V1..V9 (8-bit char count)
        210, 245, 285, 325, 355, 405, 445, 495, 550, 615, 660 // V10..V20 (16-bit char count)
    ];

    const coveredVersions = new Set();
    for (const len of sampleLengths) {
        const prefix = `socks://vtest_${len}_`;
        const payload = len === 0 ? '' : (prefix + 'A1b2C3d4'.repeat(Math.ceil(len / 8))).slice(0, len);
        const matrix = encodeQrMatrix(payload, 'M');
        coveredVersions.add(matrix.version);

        // Smaller pixel scale for higher versions keeps test fast while remaining sharp for jsQR.
        const scale = matrix.size > 70 ? 3 : 4;
        const { data, width, height } = rasterizeQr(matrix, scale, 4);
        const decoded = jsQR(data, width, height, { inversionAttempts: 'dontInvert' });
        assert.ok(decoded, `jsQR failed for len=${len}, version=${matrix.version}, size=${matrix.size}`);
        assert.equal(decoded.data, payload, `Payload mismatch for len=${len}, version=${matrix.version}`);
    }

    for (let v = 1; v <= 20; v++) {
        assert.ok(
            coveredVersions.has(v),
            `Expected QR Version ${v} to be covered and decoded, covered=[${[...coveredVersions].sort((a, b) => a - b).join(',')}]`
        );
    }

    // Also verify oversize payload throws RangeError instead of silently truncating.
    assert.throws(() => encodeQrMatrix('x'.repeat(2000), 'M'), RangeError);
});
