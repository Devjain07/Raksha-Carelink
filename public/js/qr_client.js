/**
 * Pure-JS ISO/IEC 18004 QR Code SVG generator (Byte mode, ECC Level M, Versions 1-10)
 * Used when offline or in pure static serverless fallback without Python backend.
 */

const VERSION_SPECS = [
  [1, 10, [[1, 16]], []],
  [2, 16, [[1, 28]], [6, 18]],
  [3, 26, [[1, 44]], [6, 22]],
  [4, 18, [[2, 32]], [6, 26]],
  [5, 24, [[2, 43]], [6, 30]],
  [6, 16, [[4, 27]], [6, 34]],
  [7, 18, [[4, 31]], [6, 22, 38]],
  [8, 22, [[2, 38], [2, 39]], [6, 24, 42]],
  [9, 22, [[3, 36], [2, 37]], [6, 26, 46]],
  [10, 26, [[4, 43], [1, 44]], [6, 28, 50]],
];

const GF_EXP = new Array(512).fill(0);
const GF_LOG = new Array(256).fill(0);
let val = 1;
for (let i = 0; i < 255; i++) {
  GF_EXP[i] = val;
  GF_LOG[val] = i;
  val <<= 1;
  if (val & 0x100) val ^= 0x11d;
}
for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];

function gfMul(a, b) {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGenPoly(deg) {
  let poly = [1];
  for (let i = 0; i < deg; i++) {
    const next = new Array(poly.length + 1).fill(0);
    const root = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data, ecCount) {
  const gen = rsGenPoly(ecCount);
  const res = [...data, ...new Array(ecCount).fill(0)];
  for (let i = 0; i < data.length; i++) {
    const coef = res[i];
    if (coef !== 0) {
      for (let j = 1; j < gen.length; j++) res[i + j] ^= gfMul(gen[j], coef);
    }
  }
  return res.slice(data.length);
}

function bchFormat(ecBits, maskId) {
  const data = (ecBits << 3) | maskId;
  let rem = data << 10;
  const poly = 0b10100110111;
  for (let i = 14; i >= 10; i--) {
    if ((rem >> i) & 1) rem ^= poly << (i - 10);
  }
  return ((data << 10) | rem) ^ 0b101010000010010;
}

function bchVersion(version) {
  let rem = version << 12;
  const poly = 0b1111100100101;
  for (let i = 17; i >= 12; i--) {
    if ((rem >> i) & 1) rem ^= poly << (i - 12);
  }
  return (version << 12) | rem;
}

function maskBit(maskId, r, c) {
  switch (maskId) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

export function generateQrSvgClient(text, modulePx = 5, quietZone = 3) {
  const bytes = new TextEncoder().encode(String(text).slice(0, 205));
  const spec = VERSION_SPECS.find(([v, , blocks]) => {
    const totalData = blocks.reduce((acc, [cnt, sz]) => acc + cnt * sz, 0);
    const ccBits = v <= 9 ? 8 : 16;
    return bytes.length <= Math.floor((totalData * 8 - 4 - ccBits) / 8);
  }) || VERSION_SPECS[VERSION_SPECS.length - 1];

  const [version, ecCount, blocksSpec, align] = spec;
  const totalData = blocksSpec.reduce((acc, [cnt, sz]) => acc + cnt * sz, 0);
  const ccBits = version <= 9 ? 8 : 16;
  const bits = [];
  const pushBits = (v, n) => {
    for (let s = n - 1; s >= 0; s--) bits.push((v >> s) & 1);
  };

  pushBits(0b0100, 4);
  pushBits(bytes.length, ccBits);
  bytes.forEach((b) => pushBits(b, 8));
  pushBits(0, Math.min(4, Math.max(0, totalData * 8 - bits.length)));
  while (bits.length % 8 !== 0) bits.push(0);

  const dataBytes = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    dataBytes.push(b);
  }
  const pads = [0xec, 0x11];
  let pi = 0;
  while (dataBytes.length < totalData) dataBytes.push(pads[pi++ % 2]);

  const dataBlocks = [];
  const ecBlocks = [];
  let pos = 0;
  for (const [cnt, sz] of blocksSpec) {
    for (let i = 0; i < cnt; i++) {
      const blk = dataBytes.slice(pos, pos + sz);
      pos += sz;
      dataBlocks.push(blk);
      ecBlocks.push(rsRemainder(blk, ecCount));
    }
  }
  const codewords = [];
  const maxLen = Math.max(...dataBlocks.map((b) => b.length));
  for (let i = 0; i < maxLen; i++) for (const b of dataBlocks) if (i < b.length) codewords.push(b[i]);
  for (let i = 0; i < ecCount; i++) for (const e of ecBlocks) codewords.push(e[i]);

  const bitStream = [];
  for (const cw of codewords) for (let s = 7; s >= 0; s--) bitStream.push((cw >> s) & 1);

  const size = version * 4 + 17;
  const base = Array.from({ length: size }, () => new Array(size).fill(null));
  const isFunc = Array.from({ length: size }, () => new Array(size).fill(false));
  const setF = (r, c, v) => { base[r][c] = v; isFunc[r][c] = true; };
  const finder = (top, left) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = top + dr, c = left + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        if (dr === -1 || dr === 7 || dc === -1 || dc === 7) setF(r, c, 0);
        else if (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)) setF(r, c, 1);
        else setF(r, c, 0);
      }
    }
  };
  finder(0, 0); finder(0, size - 7); finder(size - 7, 0);
  for (let i = 8; i < size - 8; i++) { const b = i % 2 === 0 ? 1 : 0; setF(6, i, b); setF(i, 6, b); }
  for (const r of align) {
    for (const c of align) {
      if ((r <= 8 && c <= 8) || (r <= 8 && c >= size - 9) || (r >= size - 9 && c <= 8)) continue;
      for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) {
        setF(r + dr, c + dc, Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0) ? 1 : 0);
      }
    }
  }
  setF(4 * version + 9, 8, 1);
  for (let i = 0; i < 9; i++) if (i !== 6) { setF(8, i, 0); setF(i, 8, 0); }
  for (let i = 0; i < 8; i++) setF(8, size - 1 - i, 0);
  for (let i = 0; i < 7; i++) setF(size - 1 - i, 8, 0);
  if (version >= 7) {
    const vb = bchVersion(version);
    for (let i = 0; i < 18; i++) {
      const bit = (vb >> i) & 1;
      setF(size - 11 + (i % 3), Math.floor(i / 3), bit);
      setF(Math.floor(i / 3), size - 11 + (i % 3), bit);
    }
  }

  let best = null, bestScore = 1e9;
  for (let m = 0; m < 8; m++) {
    const g = base.map((row) => row.slice());
    let bi = 0, up = true, col = size - 1;
    while (col > 0) {
      if (col === 6) col--;
      const rows = up ? [...Array(size).keys()].reverse() : [...Array(size).keys()];
      for (const r of rows) {
        for (const dc of [0, -1]) {
          const c = col + dc;
          if (isFunc[r][c]) continue;
          const db = bi < bitStream.length ? bitStream[bi++] : 0;
          g[r][c] = db ^ (maskBit(m, r, c) ? 1 : 0);
        }
      }
      up = !up;
      col -= 2;
    }
    const fmt = bchFormat(0b00, m);
    for (let i = 0; i < 15; i++) {
      const bit = (fmt >> i) & 1;
      if (i < 6) g[8][i] = bit; else if (i < 8) g[8][i + 1] = bit; else if (i === 8) g[7][8] = bit; else g[14 - i][8] = bit;
      if (i < 7) g[size - 1 - i][8] = bit; else g[8][size - 15 + i] = bit;
    }
    let score = 0;
    for (let r = 0; r < size - 1; r++) for (let c = 0; c < size - 1; c++) if (g[r][c] === g[r][c + 1] && g[r][c] === g[r + 1][c] && g[r][c] === g[r + 1][c + 1]) score += 3;
    if (score < bestScore) { bestScore = score; best = g; }
  }

  const total = (size + quietZone * 2) * modulePx;
  const rects = [];
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (best[r][c] === 1) {
        rects.push(`<rect x="${(c + quietZone) * modulePx}" y="${(r + quietZone) * modulePx}" width="${modulePx}" height="${modulePx}" fill="#0f172a"/>`);
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${total}" height="${total}" role="img" aria-label="RakshaCareLink Offline QR"><rect width="${total}" height="${total}" fill="#ffffff" rx="12"/>${rects.join("")}</svg>`;
}
