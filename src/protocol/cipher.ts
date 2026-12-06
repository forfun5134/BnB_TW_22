/**
 * CA.exe Wire Cipher, Rolling Handshake Schedule, and Masked Field Buffer Codec
 * Verified against 0x695B00 / 0x695BA0, 0x699A30..0x699B46, and 0x6692F0 / 0x669490.
 * TCP frame cipher/CRC use the per-direction rolling key. The active header seed selects byte0;
 * native greeting callsites indicate a 0..15 degree-0 seed is replaced by the greeting's u32 sockKey.
 */

export const SOCKET_CONSTANTS = {
  /** CA.exe receive-side base used when validating server-to-client frames (`sub_699AB0`). */
  CLIENT_RECV_BASE: 102,
  /** CA.exe send-side base used when writing client-to-server frames (`sub_699B20`). */
  CLIENT_SEND_BASE: 192,
  /** Added to the active header seed's low byte before XOR with direction base and rolling key. */
  SEED_BIAS: 231,
  INIT_KEY: 40,
  KEY_STEP: 3,
  /** Maximum total frame size enforced by CClientSocket's CPacketSocket (`dwSize=0x1FFFE`). */
  MAX_FRAME_SIZE: 0x1fffe,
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

export type TcpFrameDirection = "client-to-server" | "server-to-client";

/**
 * CA.exe `sub_699B20` (C2S) and `sub_699AB0` (S2C receive) use different bases.
 * The first byte is ((activeHeaderSeed + 231) ^ (directionBase + rollingKey)) & 0xff.
 * The active value is a 0..15 greeting seed only for the initial degree-0 greeting; afterward
 * native greeting callsites indicate the u32 sockKey is installed and its low byte is used here.
 */
export function computeWireByte0(activeHeaderSeed: number, rollingKey: number, direction: TcpFrameDirection): number {
  const base =
    direction === "client-to-server" ? SOCKET_CONSTANTS.CLIENT_SEND_BASE : SOCKET_CONSTANTS.CLIENT_RECV_BASE;
  return (((activeHeaderSeed + SOCKET_CONSTANTS.SEED_BIAS) & 0xff) ^ ((base + rollingKey) & 0xff)) & 0xff;
}

/** Recover the initial 0..15 greeting seed from a server-to-client degree-0 byte (`sub_699AB0`). */
export function recoverSeedFromWireByte0(wireByte0: number, rollingKey: number): number {
  return (
    ((wireByte0 ^ ((SOCKET_CONSTANTS.CLIENT_RECV_BASE + rollingKey) & 0xff)) - SOCKET_CONSTANTS.SEED_BIAS) & 0xff
  );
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
 * 0x6692F0 — Encode generic ReadBuffer/WriteBuffer bytes for deg 1..3 packets (strings use it too).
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
 * 0x669490 — Decode generic ReadBuffer/WriteBuffer bytes for deg 1..3 packets (including strings).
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
