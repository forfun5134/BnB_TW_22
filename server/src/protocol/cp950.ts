/**
 * Deterministic CP950 (Big5) <-> UTF-16 encoder/decoder.
 * Built once from Bun/ICU's native TextDecoder("big5") so Traditional Chinese strings
 * encode/decode with zero external dependencies and exact CP950 compatibility.
 */

const big5Decoder = new TextDecoder("big5");
let encodeTable: Map<string, number> | null = null;

function ensureEncodeTable(): Map<string, number> {
  if (encodeTable) return encodeTable;
  const map = new Map<string, number>();

  // Single-byte ASCII 0x00..0x7F
  for (let b = 0; b < 0x80; b++) {
    map.set(String.fromCharCode(b), b);
  }

  // Two-byte Big5 lead 0x81..0xFE, trail 0x40..0x7E & 0xA1..0xFE
  const pair = new Uint8Array(2);
  for (let lead = 0x81; lead <= 0xfe; lead++) {
    pair[0] = lead;
    for (let trail = 0x40; trail <= 0xfe; trail++) {
      if (trail >= 0x7f && trail <= 0xa0) continue;
      pair[1] = trail;
      const ch = big5Decoder.decode(pair);
      if (ch.length === 1 && ch !== "\uFFFD" && !map.has(ch)) {
        map.set(ch, (lead << 8) | trail);
      }
    }
  }

  encodeTable = map;
  return map;
}

export function decodeCP950(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";
  // Fast ASCII check
  let ascii = true;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i]! >= 0x80) {
      ascii = false;
      break;
    }
  }
  if (ascii) {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("latin1");
  }
  return big5Decoder.decode(bytes);
}

export function encodeCP950(str: string): Uint8Array {
  if (str.length === 0) return new Uint8Array(0);
  // Fast ASCII path
  let ascii = true;
  for (let i = 0; i < str.length; i++) {
    if (str.charCodeAt(i) >= 0x80) {
      ascii = false;
      break;
    }
  }
  if (ascii) {
    const out = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i++) {
      out[i] = str.charCodeAt(i) & 0x7f;
    }
    return out;
  }

  const table = ensureEncodeTable();
  const out: number[] = [];
  // Iterate Unicode code points, not UTF-16 code units, so one unsupported supplementary
  // character becomes one replacement byte rather than two question marks.
  for (const ch of str) {
    const code = ch.codePointAt(0)!;
    if (code < 0x80) {
      out.push(code);
      continue;
    }
    const mapped = table.get(ch);
    if (mapped !== undefined) {
      if (mapped > 0xff) {
        out.push((mapped >>> 8) & 0xff, mapped & 0xff);
      } else {
        out.push(mapped);
      }
    } else {
      out.push(0x3f); // '?' fallback per unsupported Unicode code point
    }
  }
  return Uint8Array.from(out);
}
