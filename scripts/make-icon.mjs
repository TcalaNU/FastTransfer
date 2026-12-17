// Generates a 1024x1024 RGBA app icon (app-icon.png) without external dependencies.
// FastTransfer v2 — by TcalaNU (https://github.com/TcalaNU)
// Run: npm run icons

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const SIZE = 1024;
const OUT_PATH = path.resolve(process.cwd(), "app-icon.png");

// Standard IEEE 802.3 CRC32 table
const crcTable = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  crcTable[n] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makeChunk(type, data) {
  const typeBuf = Buffer.from(type, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    const rowStart = y * (stride + 1);
    raw[rowStart] = 0; // filter type 0 (None)
    rgba.copy(raw, rowStart + 1, y * stride, (y + 1) * stride);
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // color type RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const idat = zlib.deflateSync(raw, { level: 9 });
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

  return Buffer.concat([
    signature,
    makeChunk("IHDR", ihdr),
    makeChunk("IDAT", idat),
    makeChunk("IEND", Buffer.alloc(0)),
  ]);
}

// Signed distance to a centered rounded rectangle (half-extents bx, by, corner radius r)
function sdRoundedBox(px, py, bx, by, r) {
  const qx = Math.abs(px) - bx + r;
  const qy = Math.abs(py) - by + r;
  const ox = Math.max(qx, 0);
  const oy = Math.max(qy, 0);
  return Math.hypot(ox, oy) + Math.min(Math.max(qx, qy), 0) - r;
}

// Lightning bolt polygon matching the header SVG (viewBox 0..24)
const boltPoly = [
  [13.4, 2.2],
  [3.4, 13.8],
  [11.6, 13.8],
  [10.6, 21.8],
  [20.6, 10.2],
  [12.4, 10.2],
];

function pointInPoly(x, y, poly) {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const xi = poly[i][0];
    const yi = poly[i][1];
    const xj = poly[j][0];
    const yj = poly[j][1];
    const intersect =
      yi > y !== yj > y && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}

function clamp01(v) {
  return v < 0 ? 0 : v > 1 ? 1 : v;
}

function lerp(a, b, t) {
  return a + (b - a) * t;
}

function samplePixel(x, y) {
  const cx = SIZE * 0.5;
  const cy = SIZE * 0.5;
  const half = SIZE * 0.445; // crisp margin around squircle
  const radius = SIZE * 0.21;

  const d = sdRoundedBox(x - cx, y - cy, half, half, radius);
  if (d > 1.0) {
    return [0, 0, 0, 0];
  }

  // Smooth alpha edge for outer rounded square
  const alpha = clamp01(0.5 - d);

  // Diagonal slate-to-indigo gradient
  const u = clamp01((x - (cx - half)) / (2 * half));
  const v = clamp01((y - (cy - half)) / (2 * half));
  const diag = clamp01(u * 0.45 + v * 0.55);

  // Base gradient: #1e1b4b -> #4f46e5 -> #6366f1
  let r = lerp(22, 79, diag);
  let g = lerp(27, 70, diag);
  let b = lerp(75, 229, diag);

  // Subtle top-left radial glow
  const glowDist = Math.hypot((u - 0.25) * 1.1, (v - 0.2) * 1.1);
  const glow = Math.max(0, 1 - glowDist * 1.35);
  r += glow * 42;
  g += glow * 58;
  b += glow * 90;

  // Subtle crisp inner highlight border
  if (d > -10 && d <= 0) {
    const rim = clamp01(1 - Math.abs(d + 4.5) / 5.5) * 0.32;
    r = lerp(r, 199, rim);
    g = lerp(g, 210, rim);
    b = lerp(b, 254, rim);
  }

  // Map pixel into 24x24 bolt coordinate space (centered, ~58% scale)
  const boltScale = SIZE * 0.62;
  const bx = ((x - (cx - boltScale * 0.5)) / boltScale) * 24;
  const by = ((y - (cy - boltScale * 0.5)) / boltScale) * 24;

  // Soft drop shadow behind lightning bolt
  if (pointInPoly(bx - 0.35, by - 0.75, boltPoly)) {
    r *= 0.62;
    g *= 0.62;
    b *= 0.68;
  }

  // Crisp white-to-cyan lightning bolt fill
  if (pointInPoly(bx, by, boltPoly)) {
    const bt = clamp01((by - 2) / 20);
    r = lerp(255, 165, bt * 0.65);
    g = lerp(255, 243, bt * 0.65);
    b = lerp(255, 252, bt * 0.45);
  }

  return [
    Math.min(255, Math.max(0, Math.round(r))),
    Math.min(255, Math.max(0, Math.round(g))),
    Math.min(255, Math.max(0, Math.round(b))),
    Math.round(alpha * 255),
  ];
}

// 2x2 supersampling for crisp anti-aliased edges
const rgba = Buffer.alloc(SIZE * SIZE * 4);
const offsets = [
  [-0.25, -0.25],
  [0.25, -0.25],
  [-0.25, 0.25],
  [0.25, 0.25],
];

for (let y = 0; y < SIZE; y++) {
  for (let x = 0; x < SIZE; x++) {
    let r = 0;
    let g = 0;
    let b = 0;
    let a = 0;
    for (let s = 0; s < 4; s++) {
      const [sr, sg, sb, sa] = samplePixel(x + 0.5 + offsets[s][0], y + 0.5 + offsets[s][1]);
      r += sr * sa;
      g += sg * sa;
      b += sb * sa;
      a += sa;
    }
    const idx = (y * SIZE + x) * 4;
    if (a > 0) {
      rgba[idx] = Math.round(r / a);
      rgba[idx + 1] = Math.round(g / a);
      rgba[idx + 2] = Math.round(b / a);
      rgba[idx + 3] = Math.round(a / 4);
    } else {
      rgba[idx] = 0;
      rgba[idx + 1] = 0;
      rgba[idx + 2] = 0;
      rgba[idx + 3] = 0;
    }
  }
}

const png = encodePng(SIZE, SIZE, rgba);
fs.writeFileSync(OUT_PATH, png);
console.log(`Generated ${OUT_PATH} (${png.length} bytes)`);
