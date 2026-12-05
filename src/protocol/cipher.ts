/**
 * CA.exe Wire Cipher, Rolling Handshake Schedule, and Masked Field Buffer Codec
 * Verified against 0x695B00 / 0x695BA0, 0x699A30..0x699B46, and 0x6692F0 / 0x669490.
 */

export const SOCKET_CONSTANTS = {
  SEND_BASE: 102,
  RECV_BASE: 102,
  XOR_BIAS: 192,
  MAGIC_231: 231,
  INIT_KEY: 40,
  KEY_STEP: 3,
  CLIENT_VERSION: 22,
  STREAM_SEED_MASK: 0x53351d9c,
  STREAM_DELTA: 0x63caace3,
  MASK_U8: 0x5a,
  MASK_U16: 0xa569,
  MASK_U32: 0x96ca5395,
  MASK_U64_LO: 0x71b18589,
  ENC_STR_KEY_ID: 0x11223344,
  ENC_STR_KEY_PW: 0x44332211,
  ENC_STR_KEY_GI: 0xaabbccdd >>> 0,
} as const;

export function computeWireByte0(seedByte: number, rollingKey: number): number {
  return (((seedByte + SOCKET_CONSTANTS.XOR_BIAS) & 0xff) ^ ((SOCKET_CONSTANTS.SEND_BASE + rollingKey) & 0xff)) & 0xff;
}

export function recoverSeedFromWireByte0(wireByte0: number, rollingKey: number): number {
  return (((wireByte0 ^ ((SOCKET_CONSTANTS.RECV_BASE + rollingKey) & 0xff)) - SOCKET_CONSTANTS.XOR_BIAS) & 0xff);
}

/** 0x695B00 — Chained 32-bit LE stream encryption */
export function encryptStream(plain: Uint8Array, key: number): Uint8Array {
  const len = plain.length;
  const out = new Uint8Array(len);
  const inView = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
  const outView = new DataView(out.buffer, out.byteOffset, out.byteLength);

  let k = ((key >>> 0) ^ SOCKET_CONSTANTS.STREAM_SEED_MASK) >>> 0;
  let prevPlain = 0;
  let off = 0;

  while (off + 4 <= len) {
    const p = inView.getUint32(off, true);
    let c: number;
    if (off === 0) {
      c = (p ^ k) >>> 0;
    } else {
      k = (k - SOCKET_CONSTANTS.STREAM_DELTA) >>> 0;
      c = (k ^ p ^ prevPlain) >>> 0;
    }
    outView.setUint32(off, c, true);
    prevPlain = p;
    off += 4;
  }

  if (off < len) {
    const tail = off === 0 ? k : prevPlain;
    for (let j = 0; off + j < len; j++) {
      out[off + j] = plain[off + j]! ^ ((tail >>> (j * 8)) & 0xff);
    }
  }
  return out;
}

/** 0x695BA0 — Chained 32-bit LE stream decryption (exact inverse of encryptStream) */
export function decryptStream(cipher: Uint8Array, key: number): Uint8Array {
  const len = cipher.length;
  const out = new Uint8Array(len);
  const inView = new DataView(cipher.buffer, cipher.byteOffset, cipher.byteLength);
  const outView = new DataView(out.buffer, out.byteOffset, out.byteLength);

  let k = ((key >>> 0) ^ SOCKET_CONSTANTS.STREAM_SEED_MASK) >>> 0;
  let prevPlain = 0;
  let off = 0;

  while (off + 4 <= len) {
    const c = inView.getUint32(off, true);
    let p: number;
    if (off === 0) {
      p = (c ^ k) >>> 0;
    } else {
      k = (k - SOCKET_CONSTANTS.STREAM_DELTA) >>> 0;
      p = (c ^ k ^ prevPlain) >>> 0;
    }
    outView.setUint32(off, p, true);
    prevPlain = p;
    off += 4;
  }

  if (off < len) {
    const tail = off === 0 ? k : prevPlain;
    for (let j = 0; off + j < len; j++) {
      out[off + j] = cipher[off + j]! ^ ((tail >>> (j * 8)) & 0xff);
    }
  }
  return out;
}

/**
 * 0x6692F0 — Encode string/byte buffer for deg 1..3 packets.
 * Reads LE chunks and writes BE-XOR chunks: 4B ^ 0x96CA5395, 2B ^ 0xA569, 1B ^ 0x5A.
 */
export function encodeBufferMasked(plain: Uint8Array): Uint8Array {
  const len = plain.length;
  const out = new Uint8Array(len);
  const inView = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
  const outView = new DataView(out.buffer, out.byteOffset, out.byteLength);
  let off = 0;

  while (off + 4 <= len) {
    const val = inView.getUint32(off, true);
    outView.setUint32(off, (val ^ SOCKET_CONSTANTS.MASK_U32) >>> 0, false);
    off += 4;
  }
  if (off + 2 <= len) {
    const val = inView.getUint16(off, true);
    outView.setUint16(off, (val ^ SOCKET_CONSTANTS.MASK_U16) & 0xffff, false);
    off += 2;
  }
  if (off < len) {
    out[off] = plain[off]! ^ SOCKET_CONSTANTS.MASK_U8;
  }
  return out;
}

/**
 * 0x669490 — Decode string/byte buffer for deg 1..3 packets.
 * Reads BE-XOR chunks and writes LE plaintext bytes.
 */
export function decodeBufferMasked(encoded: Uint8Array): Uint8Array {
  const len = encoded.length;
  const out = new Uint8Array(len);
  const inView = new DataView(encoded.buffer, encoded.byteOffset, encoded.byteLength);
  const outView = new DataView(out.buffer, out.byteOffset, out.byteLength);
  let off = 0;

  while (off + 4 <= len) {
    const val = inView.getUint32(off, false);
    outView.setUint32(off, (val ^ SOCKET_CONSTANTS.MASK_U32) >>> 0, true);
    off += 4;
  }
  if (off + 2 <= len) {
    const val = inView.getUint16(off, false);
    outView.setUint16(off, (val ^ SOCKET_CONSTANTS.MASK_U16) & 0xffff, true);
    off += 2;
  }
  if (off < len) {
    out[off] = encoded[off]! ^ SOCKET_CONSTANTS.MASK_U8;
  }
  return out;
}
