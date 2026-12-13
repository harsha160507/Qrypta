// Writes placeholder PWA icons (dark square, light "Q") using only Node built-ins.
// Usage: node scripts/make-icons.mjs
import { writeFileSync, mkdirSync } from "node:fs";
import { deflateSync } from "node:zlib";

const BG = [0x11, 0x11, 0x11];
const FG = [0xfa, 0xfa, 0xfa];

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, "ascii"), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
}

// "Q" = a ring plus a diagonal tail toward the bottom right.
function isQ(x, y, size) {
  const c = size / 2;
  const r = size * 0.3;
  const t = size * 0.075; // half stroke width
  const d = Math.hypot(x - c, y - c);
  if (Math.abs(d - r) <= t) return true;
  // tail: segment from (c + 0.1s, c + 0.1s) to (c + 0.36s, c + 0.36s)
  const a = c + size * 0.1, b = c + size * 0.36;
  const u = ((x - a) + (y - a)) / 2;
  const len = b - a;
  if (u < 0 || u > len) return false;
  const px = a + u, py = a + u;
  return Math.hypot(x - px, y - py) <= t;
}

function png(size) {
  const row = 1 + size * 3;
  const raw = Buffer.alloc(row * size);
  for (let y = 0; y < size; y++) {
    raw[y * row] = 0; // filter: none
    for (let x = 0; x < size; x++) {
      const [r, g, b] = isQ(x + 0.5, y + 0.5, size) ? FG : BG;
      const o = y * row + 1 + x * 3;
      raw[o] = r; raw[o + 1] = g; raw[o + 2] = b;
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 2; // colour type: RGB
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(raw)),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

const outDir = new URL("../public/icons/", import.meta.url);
mkdirSync(outDir, { recursive: true });
for (const size of [192, 512]) {
  writeFileSync(new URL(`icon-${size}.png`, outDir), png(size));
  console.log(`wrote public/icons/icon-${size}.png`);
}
