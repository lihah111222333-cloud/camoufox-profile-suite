// SPDX-License-Identifier: AGPL-3.0-or-later
// Shared zero-dependency Proxy QR encoder (ISO/IEC 18004 Versions 1..20),
// mobile proxy URI builders (Standard / NekoBox & Shadowrocket / v2rayNG),
// country flag helper, and 6-source IP reputation presentation helpers.
// Single source of truth shared between Desktop React UI (Admin) and Cloud Console (User).

export function flag(code) {
  const c = String(code ?? "").trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(c)) return "";
  return String.fromCodePoint(0x1f1e6 + c.charCodeAt(0) - 65, 0x1f1e6 + c.charCodeAt(1) - 65);
}

export function countryPrefix(code) {
  const f = flag(code);
  return f ? `${f} ${String(code ?? "").trim().toUpperCase()} · ` : "";
}

// ---- Proxy QR URI builders ----

export function normalizeQrProxyKind(kind) {
  const k = String(kind ?? "").trim().toLowerCase();
  if (k === "socks5" || k === "socks5h" || k === "socks") return "socks5";
  if (k === "http") return "http";
  if (k === "https") return "https";
  return null;
}

export function isQrSupportedProxyKind(kind) {
  return normalizeQrProxyKind(kind) !== null;
}

function encodeUtf8Base64(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return typeof btoa === "function" ? btoa(bin) : Buffer.from(bytes).toString("base64");
}

export function formatProxyHostPort(host, port) {
  const trimmedHost = String(host ?? "").trim();
  const numericPort = Number(port);
  if (!trimmedHost || !Number.isInteger(numericPort) || numericPort < 1 || numericPort > 65535) {
    return null;
  }
  const formattedHost =
    trimmedHost.includes(":") && !trimmedHost.startsWith("[")
      ? `[${trimmedHost}]`
      : trimmedHost;
  return `${formattedHost}:${numericPort}`;
}

export function buildProxyShareUri(proxy, format = "shadowrocket", remarkOverride) {
  if (!proxy) return null;
  const kind = normalizeQrProxyKind(proxy.kind);
  if (!kind) return null;
  const hostPort = formatProxyHostPort(proxy.host, proxy.port);
  if (!hostPort) return null;

  const user = proxy.username ?? "";
  const pass = proxy.password ?? "";
  const hasAuth = user.length > 0 || pass.length > 0;
  const remark = String(remarkOverride ?? proxy.name ?? "").trim();
  const fragment = remark ? `#${encodeURIComponent(remark)}` : "";

  if (format === "shadowrocket") {
    const scheme = kind === "socks5" ? "socks" : kind;
    const raw = hasAuth ? `${user}:${pass}@${hostPort}` : hostPort;
    return `${scheme}://${encodeUtf8Base64(raw)}${fragment}`;
  }

  const auth = hasAuth ? `${encodeURIComponent(user)}:${encodeURIComponent(pass)}@` : "";
  return `${kind}://${auth}${hostPort}${fragment}`;
}

export function buildProxyPlainLine(proxy) {
  if (!proxy) return null;
  const hostPort = formatProxyHostPort(proxy.host, proxy.port);
  if (!hostPort) return null;
  const user = proxy.username ?? "";
  const pass = proxy.password ?? "";
  if (user.length > 0 || pass.length > 0) {
    return `${hostPort}:${user}:${pass}`;
  }
  return hostPort;
}

// ---- Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, Versions 1..20) ----

const EC_FORMAT_BITS = { L: 1, M: 0, Q: 3, H: 2 };
const ECC_CODEWORDS_PER_BLOCK = {
  L: [0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28],
  M: [0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26],
  Q: [0, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30],
  H: [0, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28],
};
const NUM_EC_BLOCKS = {
  L: [0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8],
  M: [0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16],
  Q: [0, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20],
  H: [0, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25],
};
const MAX_VERSION = 20;

function getNumRawDataModules(ver) {
  let result = (16 * ver + 128) * ver + 64;
  if (ver >= 2) {
    const numAlign = Math.floor(ver / 7) + 2;
    result -= (25 * numAlign - 10) * numAlign - 55;
    if (ver >= 7) result -= 36;
  }
  return result;
}

function getNumDataCodewords(ver, ecl) {
  return (
    Math.floor(getNumRawDataModules(ver) / 8) -
    ECC_CODEWORDS_PER_BLOCK[ecl][ver] * NUM_EC_BLOCKS[ecl][ver]
  );
}

function getAlignmentPatternPositions(ver) {
  if (ver === 1) return [];
  const numAlign = Math.floor(ver / 7) + 2;
  const step = ver === 32 ? 26 : Math.ceil((ver * 4 + 4) / (numAlign * 2 - 2)) * 2;
  const result = [6];
  for (let pos = ver * 4 + 10; result.length < numAlign; pos -= step) {
    result.splice(1, 0, pos);
  }
  return result;
}

function rsMultiply(x, y) {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11d);
    z ^= ((y >>> i) & 1) * x;
  }
  return z;
}

function rsComputeDivisor(degree) {
  const result = new Uint8Array(degree);
  result[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < result.length; j++) {
      result[j] = rsMultiply(result[j], root);
      if (j + 1 < result.length) result[j] ^= result[j + 1];
    }
    root = rsMultiply(root, 0x02);
  }
  return result;
}

function rsComputeRemainder(data, divisor) {
  const result = new Uint8Array(divisor.length);
  for (const b of data) {
    const factor = b ^ result[0];
    result.copyWithin(0, 1);
    result[result.length - 1] = 0;
    for (let i = 0; i < divisor.length; i++) {
      result[i] ^= rsMultiply(divisor[i], factor);
    }
  }
  return result;
}

function appendBits(val, len, bb) {
  for (let i = len - 1; i >= 0; i--) {
    bb.push((val >>> i) & 1);
  }
}

function addEccAndInterleave(data, ver, ecl) {
  const numBlocks = NUM_EC_BLOCKS[ecl][ver];
  const blockEccLen = ECC_CODEWORDS_PER_BLOCK[ecl][ver];
  const rawCodewords = Math.floor(getNumRawDataModules(ver) / 8);
  const numShortBlocks = numBlocks - (rawCodewords % numBlocks);
  const shortBlockLen = Math.floor(rawCodewords / numBlocks);

  const blocks = [];
  const rsDiv = rsComputeDivisor(blockEccLen);
  let k = 0;
  for (let i = 0; i < numBlocks; i++) {
    const datLen = shortBlockLen - blockEccLen + (i < numShortBlocks ? 0 : 1);
    const dat = data.subarray(k, k + datLen);
    k += datLen;
    const ecc = rsComputeRemainder(dat, rsDiv);
    const block = new Uint8Array(shortBlockLen + 1);
    block.set(dat, 0);
    block.set(ecc, i < numShortBlocks ? datLen + 1 : datLen);
    blocks.push(block);
  }

  const result = new Uint8Array(rawCodewords);
  let out = 0;
  const maxDatLen = shortBlockLen - blockEccLen + 1;
  for (let i = 0; i < maxDatLen; i++) {
    for (let j = 0; j < blocks.length; j++) {
      if (i === shortBlockLen - blockEccLen && j < numShortBlocks) continue;
      result[out++] = blocks[j][i];
    }
  }
  for (let i = maxDatLen; i < shortBlockLen + 1; i++) {
    for (let j = 0; j < blocks.length; j++) {
      result[out++] = blocks[j][i];
    }
  }
  return result;
}

function createGrid(size, fill) {
  return Array.from({ length: size }, () => Array(size).fill(fill));
}

function drawFormatBits(ver, ecl, mask, modules, isFunction) {
  const size = ver * 4 + 17;
  const setFn = (x, y, isDark) => {
    modules[y][x] = isDark;
    isFunction[y][x] = true;
  };
  const data = (EC_FORMAT_BITS[ecl] << 3) | mask;
  let rem = data;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  const bits = ((data << 10) | rem) ^ 0x5412;

  for (let i = 0; i <= 5; i++) setFn(8, i, ((bits >>> i) & 1) !== 0);
  setFn(8, 7, ((bits >>> 6) & 1) !== 0);
  setFn(8, 8, ((bits >>> 7) & 1) !== 0);
  setFn(7, 8, ((bits >>> 8) & 1) !== 0);
  for (let i = 9; i < 15; i++) setFn(14 - i, 8, ((bits >>> i) & 1) !== 0);

  for (let i = 0; i < 8; i++) setFn(size - 1 - i, 8, ((bits >>> i) & 1) !== 0);
  for (let i = 8; i < 15; i++) setFn(8, size - 15 + i, ((bits >>> i) & 1) !== 0);
  setFn(8, size - 8, true);
}

function drawFunctionPatterns(ver, ecl, modules, isFunction) {
  const size = ver * 4 + 17;
  const setFn = (x, y, isDark) => {
    modules[y][x] = isDark;
    isFunction[y][x] = true;
  };

  for (let i = 0; i < size; i++) {
    setFn(6, i, i % 2 === 0);
    setFn(i, 6, i % 2 === 0);
  }

  const drawFinder = (cx, cy) => {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const x = cx + dx;
        const y = cy + dy;
        if (x >= 0 && x < size && y >= 0 && y < size) {
          const dist = Math.max(Math.abs(dx), Math.abs(dy));
          setFn(x, y, dist !== 2 && dist !== 4);
        }
      }
    }
  };
  drawFinder(3, 3);
  drawFinder(size - 4, 3);
  drawFinder(3, size - 4);

  const alignPos = getAlignmentPatternPositions(ver);
  const numAlign = alignPos.length;
  for (let i = 0; i < numAlign; i++) {
    for (let j = 0; j < numAlign; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === numAlign - 1) || (i === numAlign - 1 && j === 0)) {
        continue;
      }
      const cx = alignPos[i];
      const cy = alignPos[j];
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          setFn(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
        }
      }
    }
  }

  drawFormatBits(ver, ecl, 0, modules, isFunction);

  if (ver >= 7) {
    let rem = ver;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    const bits = (ver << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const dark = ((bits >>> i) & 1) !== 0;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFn(a, b, dark);
      setFn(b, a, dark);
    }
  }
}

function drawCodewords(codewords, modules, isFunction) {
  const size = modules.length;
  let bitIdx = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? size - 1 - vert : vert;
        if (!isFunction[y][x] && bitIdx < codewords.length * 8) {
          modules[y][x] = ((codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) !== 0;
          bitIdx++;
        }
      }
    }
  }
}

function applyMask(mask, modules, isFunction) {
  const size = modules.length;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (isFunction[y][x]) continue;
      let invert = false;
      switch (mask) {
        case 0: invert = (x + y) % 2 === 0; break;
        case 1: invert = y % 2 === 0; break;
        case 2: invert = x % 3 === 0; break;
        case 3: invert = (x + y) % 3 === 0; break;
        case 4: invert = (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0; break;
        case 5: invert = ((x * y) % 2) + ((x * y) % 3) === 0; break;
        case 6: invert = (((x * y) % 2) + ((x * y) % 3)) % 2 === 0; break;
        case 7: invert = (((x + y) % 2) + ((x * y) % 3)) % 2 === 0; break;
      }
      if (invert) modules[y][x] = !modules[y][x];
    }
  }
}

function finderPenaltyCountPatterns(runHistory) {
  const n = runHistory[1];
  const core =
    n > 0 &&
    runHistory[2] === n &&
    runHistory[3] === n * 3 &&
    runHistory[4] === n &&
    runHistory[5] === n;
  return (
    (core && runHistory[0] >= n * 4 && runHistory[6] >= n ? 1 : 0) +
    (core && runHistory[6] >= n * 4 && runHistory[0] >= n ? 1 : 0)
  );
}

function finderPenaltyAddHistory(currentRunLength, runHistory) {
  runHistory.pop();
  runHistory.unshift(currentRunLength);
}

function finderPenaltyTerminateAndCount(currentRunColor, currentRunLength, runHistory, size) {
  if (currentRunColor) {
    finderPenaltyAddHistory(currentRunLength, runHistory);
    currentRunLength = 0;
  }
  currentRunLength += size;
  finderPenaltyAddHistory(currentRunLength, runHistory);
  return finderPenaltyCountPatterns(runHistory);
}

function getPenaltyScore(modules) {
  const size = modules.length;
  let result = 0;

  for (let y = 0; y < size; y++) {
    let runColor = false;
    let runX = 0;
    const runHistory = [0, 0, 0, 0, 0, 0, 0];
    for (let x = 0; x < size; x++) {
      if (modules[y][x] === runColor) {
        runX++;
        if (runX === 5) result += 3;
        else if (runX > 5) result++;
      } else {
        if (runX > 0) {
          if (!runColor && runHistory[0] === 0) runX += size;
          finderPenaltyAddHistory(runX, runHistory);
          if (!runColor) result += finderPenaltyCountPatterns(runHistory) * 40;
        }
        runColor = modules[y][x];
        runX = 1;
      }
    }
    result += finderPenaltyTerminateAndCount(runColor, runX, runHistory, size) * 40;
  }

  for (let x = 0; x < size; x++) {
    let runColor = false;
    let runY = 0;
    const runHistory = [0, 0, 0, 0, 0, 0, 0];
    for (let y = 0; y < size; y++) {
      if (modules[y][x] === runColor) {
        runY++;
        if (runY === 5) result += 3;
        else if (runY > 5) result++;
      } else {
        if (runY > 0) {
          if (!runColor && runHistory[0] === 0) runY += size;
          finderPenaltyAddHistory(runY, runHistory);
          if (!runColor) result += finderPenaltyCountPatterns(runHistory) * 40;
        }
        runColor = modules[y][x];
        runY = 1;
      }
    }
    result += finderPenaltyTerminateAndCount(runColor, runY, runHistory, size) * 40;
  }

  for (let y = 0; y < size - 1; y++) {
    for (let x = 0; x < size - 1; x++) {
      const c = modules[y][x];
      if (c === modules[y][x + 1] && c === modules[y + 1][x] && c === modules[y + 1][x + 1]) {
        result += 3;
      }
    }
  }

  let dark = 0;
  for (const row of modules) {
    for (const c of row) if (c) dark++;
  }
  const total = size * size;
  const k = Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1;
  result += Math.max(0, k) * 10;
  return result;
}

export function encodeQrMatrix(text, ecLevel = "M") {
  const bytes = new TextEncoder().encode(text);

  let version = -1;
  let ecl = ecLevel;
  for (let v = 1; v <= MAX_VERSION; v++) {
    const ccBits = v <= 9 ? 8 : 16;
    const dataBitsNeeded = 4 + ccBits + bytes.length * 8;
    const capacityBits = getNumDataCodewords(v, ecl) * 8;
    if (dataBitsNeeded <= capacityBits) {
      version = v;
      break;
    }
  }
  if (version === -1) {
    throw new RangeError(`QR payload too long (${bytes.length} bytes) for version 1..${MAX_VERSION}`);
  }

  const order = { L: 0, M: 1, Q: 2, H: 3 };
  for (const candidate of ["H", "Q", "M", "L"]) {
    if (order[candidate] <= order[ecl]) continue;
    const ccBits = version <= 9 ? 8 : 16;
    const dataBitsNeeded = 4 + ccBits + bytes.length * 8;
    if (dataBitsNeeded <= getNumDataCodewords(version, candidate) * 8) {
      ecl = candidate;
      break;
    }
  }

  const bb = [];
  appendBits(0b0100, 4, bb);
  appendBits(bytes.length, version <= 9 ? 8 : 16, bb);
  for (const b of bytes) appendBits(b, 8, bb);

  const dataCapacityBits = getNumDataCodewords(version, ecl) * 8;
  appendBits(0, Math.min(4, dataCapacityBits - bb.length), bb);
  appendBits(0, (8 - (bb.length % 8)) % 8, bb);

  for (let padByte = 0xec; bb.length < dataCapacityBits; padByte ^= 0xec ^ 0x11) {
    appendBits(padByte, 8, bb);
  }

  const dataCodewords = new Uint8Array(bb.length / 8);
  for (let i = 0; i < bb.length; i++) {
    dataCodewords[i >>> 3] |= bb[i] << (7 - (i & 7));
  }

  const allCodewords = addEccAndInterleave(dataCodewords, version, ecl);
  const size = version * 4 + 17;
  const modules = createGrid(size, false);
  const isFunction = createGrid(size, false);

  drawFunctionPatterns(version, ecl, modules, isFunction);
  drawCodewords(allCodewords, modules, isFunction);

  let bestMask = 0;
  let minPenalty = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    applyMask(mask, modules, isFunction);
    drawFormatBits(version, ecl, mask, modules, isFunction);
    const penalty = getPenaltyScore(modules);
    if (penalty < minPenalty) {
      minPenalty = penalty;
      bestMask = mask;
    }
    applyMask(mask, modules, isFunction);
  }

  applyMask(bestMask, modules, isFunction);
  drawFormatBits(version, ecl, bestMask, modules, isFunction);

  return { version, size, modules };
}

export function qrMatrixToSvgPath(matrix, quietZone = 4) {
  const parts = [];
  const { size, modules } = matrix;
  for (let y = 0; y < size; y++) {
    const row = modules[y];
    let x = 0;
    while (x < size) {
      if (!row[x]) {
        x++;
        continue;
      }
      const start = x;
      while (x < size && row[x]) x++;
      const run = x - start;
      parts.push(`M${start + quietZone},${y + quietZone}h${run}v1h-${run}z`);
    }
  }
  return parts.join("");
}

// ---- Shared 6-Source IP Reputation presentation helpers ----

export const PROVIDER_ORDER = [
  { id: "ippure", name: "IPPure", descZh: "纯净度 · 原生 · 住宅", descEn: "Purity · Native · Residential", fallbackUrl: () => "https://ippure.com/" },
  { id: "ping0", name: "Ping0", descZh: "住宅/机房 · 风控值", descEn: "Residential/IDC · Risk", fallbackUrl: (ip) => (ip ? `https://ping0.cc/ip/${encodeURIComponent(ip)}` : "https://ping0.cc/") },
  { id: "scamalytics", name: "Scamalytics", descZh: "欺诈风险评分", descEn: "Fraud Risk Score", fallbackUrl: (ip) => (ip ? `https://scamalytics.com/ip/${encodeURIComponent(ip)}` : "https://scamalytics.com/") },
  { id: "ipqs", name: "IPQS", descZh: "欺诈分 · VPN/代理/滥用", descEn: "Fraud · VPN/Proxy/Abuse", fallbackUrl: (ip) => (ip ? `https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/${encodeURIComponent(ip)}` : "https://www.ipqualityscore.com/ip-reputation-check") },
  { id: "trustip", name: "TrustIP", descZh: "网络归属 · Tor · DNSBL", descEn: "Network · Tor · DNSBL", fallbackUrl: (ip) => (ip ? `https://trustip.org/check/${encodeURIComponent(ip)}` : "https://trustip.org/") },
  { id: "browserleaks", name: "BrowserLeaks", descZh: "ISP/用途 · BGP · 泄露检测", descEn: "ISP/Usage · BGP · Leak", fallbackUrl: (ip) => (ip ? `https://browserleaks.com/ip/${encodeURIComponent(ip)}` : "https://browserleaks.com/ip") },
  { id: "spamhaus", name: "Spamhaus", descZh: "ZEN 黑名单", descEn: "ZEN Blacklist", fallbackUrl: (ip) => (ip ? `https://check.spamhaus.org/listed/?searchterm=${encodeURIComponent(ip)}` : "https://check.spamhaus.org/") },
  { id: "whoer", name: "Whoer", descZh: "环境 · DNS/WebRTC", descEn: "Env · DNS/WebRTC", fallbackUrl: () => "https://whoer.net/" },
  { id: "skk", name: "ip.skk.moe", descZh: "分流 · 出口连通性", descEn: "Split-Routing · Egress", fallbackUrl: () => "https://ip.skk.moe/" },
];

export function recommendationTone(rec) {
  if (rec === "adopt") return "adopt";
  if (rec === "reject") return "reject";
  return "caution";
}

export function deriveShortReason(rep, isZh = true) {
  if (!rep) return "";
  const direct = isZh ? rep.shortReasonZh : rep.shortReasonEn;
  if (direct && direct.trim()) return direct.trim();
  const reasons = isZh ? rep.reasonsZh : rep.reasonsEn;
  if (Array.isArray(reasons) && reasons.length > 0) {
    const compact = reasons.slice(0, 2).map((r) =>
      isZh
        ? r
            .replace(/机房\/非住宅 IP/g, "机房IP")
            .replace(/广播 IP（非原生）/g, "广播IP")
            .replace(/分流出口 IP 不一致/g, "分流不一致")
            .replace(/环境时区与出口 IP 不一致/g, "时区偏差")
            .replace(/Google 连通性失败/g, "Google不通")
            .replace(/Google 连通正常/g, "连通正常")
            .replace(/Spamhaus 干净/g, "干净")
            .replace(/命中 Spamhaus 黑名单.*/g, "黑名单")
        : r,
    );
    return compact.join(" · ");
  }
  const full = isZh ? rep.verdictReasonZh : rep.verdictReasonEn;
  if (full && full.trim()) {
    return full.length > 22 ? `${full.slice(0, 22)}…` : full;
  }
  if (rep.recommendation === "adopt") return isZh ? "纯净度良好" : "Clean";
  if (rep.recommendation === "reject") return isZh ? "风险过高" : "High risk";
  return isZh ? "存在风控提示" : "Caution";
}

export function providerBadgeMeta(p, isZh = true) {
  if (!p) return { text: isZh ? "未检" : "N/A", cls: "idle" };
  if ((p.status === "ok" || p.status === "partial") && typeof p.score === "number") {
    return {
      text: isZh ? `${p.score} 分` : `${p.score}/100`,
      cls: p.score >= 75 ? "adopt" : p.score >= 45 ? "caution" : "reject",
    };
  }
  if (p.status === "ok") return { text: isZh ? "通过" : "OK", cls: "adopt" };
  if (p.status === "partial") return { text: isZh ? "部分" : "Partial", cls: "caution" };
  if (p.status === "challenge") return { text: isZh ? "需验证" : "Challenge", cls: "caution" };
  return { text: isZh ? "失败" : "Error", cls: "reject" };
}

function escapeSharedHtml(raw) {
  return String(raw ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Shared HTML pill renderer for multi-source IP reputation verdicts across
 * Line A profiles, Line B Vault subaccount workspaces, Proxy Pool, and Proxy Test modals.
 */
export function renderIpReputationPillHtml(
  rep,
  { action = "", idAttr = "data-id", idValue = "", isZh = true, interactive = true, extraStyle = "" } = {},
) {
  if (!rep || typeof rep !== "object") return "";
  const tone = recommendationTone(rep.recommendation);
  const cls = tone === "adopt" ? "ok" : tone === "reject" ? "danger" : "warn";
  const mark = tone === "adopt" ? "✓" : tone === "reject" ? "✕" : "!";
  const score = rep.overallScore != null && Number.isFinite(Number(rep.overallScore))
    ? Math.round(Number(rep.overallScore))
    : "?";
  const label = (isZh ? rep.verdictLabelZh : rep.verdictLabelEn) || rep.verdictLabelZh || "";
  const reason = deriveShortReason(rep, isZh);
  const titleText =
    (isZh ? rep.verdictReasonZh : rep.verdictReasonEn) ||
    rep.verdictReasonZh ||
    (isZh ? "点击查看 6 源详细评测" : "View multi-source IP evaluation");
  const inner = `${mark} ${score}${label ? ` · ${escapeSharedHtml(label)}` : ""}${reason ? ` · ${escapeSharedHtml(reason)}` : ""}`;
  const compactRepStyle = "border-radius:6px;padding:2px 8px;font-size:11px;line-height:1.35;white-space:nowrap;max-width:100%;overflow:hidden;text-overflow:ellipsis;display:inline-flex;align-items:center;text-align:left;";
  if (!interactive || !action) {
    return `<span class="pill ${cls}" style="${compactRepStyle}${escapeSharedHtml(extraStyle)}" title="${escapeSharedHtml(titleText)}">${inner}</span>`;
  }
  const safeAttrName = /^[a-z0-9-]+$/i.test(String(idAttr || "")) ? String(idAttr) : "data-id";
  return `<button type="button" class="pill ${cls}" style="cursor:pointer;margin-top:2px;${compactRepStyle}${escapeSharedHtml(extraStyle)}" data-action="${escapeSharedHtml(action)}" ${safeAttrName}="${escapeSharedHtml(idValue)}" title="${escapeSharedHtml(titleText)}">${inner}</button>`;
}

/**
 * Shared HTML report body renderer for the multi-source IP purity & exit modal across
 * Line A profiles, Line B Vault subaccount workspaces, and Proxy Pool.
 */
export function renderIpNetReportBodyHtml({
  report = null,
  reputation = null,
  ip = "-",
  country = "-",
  timezone = "-",
  loading = false,
  error = "",
  isZh = true,
} = {}) {
  const rep = report?.reputation || reputation || null;
  const resolvedIp = report?.exit?.ip || rep?.ip || ip || "-";
  const resolvedCountry = report?.exit?.country || rep?.country || country || "-";
  const resolvedTz = report?.exit?.timezone || rep?.timezone || timezone || "-";
  const cards = PROVIDER_ORDER.map((d) => {
    const pv = rep?.providers?.[d.id];
    const b = providerBadgeMeta(pv, isZh);
    const bCls = b.cls === "adopt" ? "ok" : b.cls === "reject" ? "danger" : b.cls === "caution" ? "warn" : "";
    const rawUrl = String(pv?.url || d.fallbackUrl(resolvedIp !== "-" ? resolvedIp : "") || "");
    const link = /^https?:\/\//i.test(rawUrl)
      ? `<a href="${escapeSharedHtml(rawUrl)}" target="_blank" rel="noopener noreferrer" style="color:#93c5fd;text-decoration:none;margin-left:6px;">${isZh ? "原站 ↗" : "Open ↗"}</a>`
      : "";
    const summary =
      (isZh ? pv?.summaryZh : pv?.summaryEn) ||
      pv?.summaryZh ||
      pv?.summaryEn ||
      (loading
        ? isZh ? "检测中…" : "Checking…"
        : isZh ? "点击右上角原站查看或点下方检测" : "Click link or run check below");
    return `<div class="stat-box"><div class="stat-label" style="display:flex;justify-content:space-between;align-items:center;"><strong>${escapeSharedHtml(d.name)}</strong><span><span class="pill ${bCls}">${escapeSharedHtml(b.text)}</span>${link}</span></div><div style="font-size:12px;">${escapeSharedHtml(summary)}</div></div>`;
  }).join("");

  const scoreText =
    rep?.overallScore != null && Number.isFinite(Number(rep.overallScore))
      ? `${Math.round(Number(rep.overallScore))} / 100 (${escapeSharedHtml((isZh ? rep.verdictLabelZh : rep.verdictLabelEn) || rep.verdictLabelZh || "")})`
      : loading
        ? isZh ? "检测中…" : "Checking…"
        : isZh ? "未检" : "Unchecked";

  const reasonText = (isZh ? rep?.verdictReasonZh : rep?.verdictReasonEn) || rep?.verdictReasonZh || "";
  const reasonTone = rep ? recommendationTone(rep.recommendation) : "adopt";
  const reasonBoxCls = reasonTone === "reject" ? "err-box" : reasonTone === "caution" ? "warn-box" : "info-box";

  return `${error ? `<div class="err-box">${escapeSharedHtml(error)}</div>` : ""}
    <div class="stat-grid">
      <div class="stat-box"><div class="stat-label">${isZh ? "出口 IP" : "Exit IP"}</div><div class="stat-val mono">${escapeSharedHtml(resolvedIp)}</div></div>
      <div class="stat-box"><div class="stat-label">${isZh ? "国家 / 时区" : "Country / Timezone"}</div><div class="stat-val">${escapeSharedHtml(flag(resolvedCountry))} ${escapeSharedHtml(resolvedCountry)} · ${escapeSharedHtml(resolvedTz)}</div></div>
      <div class="stat-box"><div class="stat-label">${isZh ? "综合评分" : "Overall Score"}</div><div class="stat-val">${scoreText}</div></div>
    </div>
    ${reasonText ? `<div class="${reasonBoxCls}" style="margin-bottom:12px;"><div class="notice-body">${escapeSharedHtml(reasonText)}</div></div>` : ""}
    ${cards ? `<div class="stat-grid">${cards}</div>` : loading ? `<div class="muted">${isZh ? "正在实时探测出口与 6 源纯净度…" : "Checking exit IP & multi-source purity…"}</div>` : ""}`;
}
