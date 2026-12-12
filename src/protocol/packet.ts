import {
  SOCKET_CONSTANTS,
  computeWireByte0,
  decodeBufferMasked,
  decryptStream,
  encodeBufferMasked,
  encryptStream,
  recoverSeedFromWireByte0,
  type TcpFrameDirection,
} from "./cipher.ts";
import { decodeCP950, encodeCP950 } from "./cp950.ts";
import { ccrc8, ccrc32 } from "./crc.ts";
import { sboxDecodeByte, sboxEncodeByte } from "./sboxes.ts";

export type PacketDegree = 0 | 1 | 2 | 3;

const OLE_EPOCH_OFFSET_DAYS = 25569; // days between 1899-12-30 and 1970-01-01
const MS_PER_DAY = 86_400_000;

/**
 * Checked wire count for a length-prefixed list. Builders previously wrote `.length` (or masked it with
 * `& 0xff`), which silently truncates a list longer than its field and produces a self-inconsistent packet.
 * Throwing here turns that corruption into a fail-closed error at the builder boundary.
 */
export function wireCount(n: number, max: number, label: string): number {
  if (!Number.isSafeInteger(n) || n < 0 || n > max) {
    throw new RangeError(`${label} = ${n} exceeds the wire count maximum ${max}`);
  }
  return n;
}

export function unixMsToOleDate(ms: number): number {
  return ms / MS_PER_DAY + OLE_EPOCH_OFFSET_DAYS;
}

export function oleDateToUnixMs(ole: number): number {
  return (ole - OLE_EPOCH_OFFSET_DAYS) * MS_PER_DAY;
}

/** 16-byte Win32 SYSTEMTIME buffer (used by CStockInfo sub_55CF70; CA writes it as one raw buffer). */
export function writeSystemTime(w: PacketWriter, unixMs: number): PacketWriter {
  const d = new Date(unixMs);
  const bytes = new Uint8Array(16);
  const view = new DataView(bytes.buffer);
  view.setUint16(0, d.getUTCFullYear(), true);
  view.setUint16(2, d.getUTCMonth() + 1, true);
  view.setUint16(4, d.getUTCDay(), true);
  view.setUint16(6, d.getUTCDate(), true);
  view.setUint16(8, d.getUTCHours(), true);
  view.setUint16(10, d.getUTCMinutes(), true);
  view.setUint16(12, d.getUTCSeconds(), true);
  view.setUint16(14, d.getUTCMilliseconds(), true);
  return w.buffer(bytes);
}

/** Reads the 16-byte Win32 SYSTEMTIME raw buffer and returns UTC Unix epoch milliseconds. */
export function readSystemTime(r: PacketReader): number {
  const bytes = r.buffer(16);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const year = view.getUint16(0, true);
  const month = view.getUint16(2, true);
  const day = view.getUint16(6, true);
  const hour = view.getUint16(8, true);
  const minute = view.getUint16(10, true);
  const second = view.getUint16(12, true);
  const ms = view.getUint16(14, true);
  if (year === 0) return 0;
  return Date.UTC(year, Math.max(0, month - 1), Math.max(1, day), hour, minute, second, ms);
}

/** Sequential CA.exe payload serializer (Write primitives) */
export class PacketWriter {
  private buf: Buffer;
  private len = 0;
  public readonly degree: PacketDegree;

  constructor(degree: PacketDegree = 3, initialCap = 256) {
    if (degree !== 0 && degree !== 1 && degree !== 2 && degree !== 3) {
      throw new RangeError(`Invalid packet degree: ${degree}`);
    }
    if (!Number.isSafeInteger(initialCap) || initialCap <= 0) {
      throw new RangeError(`PacketWriter initial capacity must be a positive safe integer, got ${initialCap}`);
    }
    this.degree = degree;
    this.buf = Buffer.allocUnsafe(initialCap);
  }

  static base(opcode: number, degree: PacketDegree = 3): PacketWriter {
    if (!Number.isInteger(opcode) || opcode < 0 || opcode > 0xffff) {
      throw new RangeError(`Base opcode must fit u16, got ${opcode}`);
    }
    const w = new PacketWriter(degree);
    w.u16(opcode);
    return w;
  }

  static connect(opcode: number, degree: PacketDegree = 0): PacketWriter {
    if (!Number.isInteger(opcode) || opcode < 0 || opcode > 0xff) {
      throw new RangeError(`Connect opcode must fit u8, got ${opcode}`);
    }
    const w = new PacketWriter(degree);
    w.u8(opcode);
    return w;
  }

  private ensure(extra: number): void {
    const need = this.len + extra;
    if (need <= this.buf.length) return;
    let nextCap = this.buf.length * 2;
    while (nextCap < need) nextCap *= 2;
    const next = Buffer.allocUnsafe(nextCap);
    this.buf.copy(next, 0, 0, this.len);
    this.buf = next;
  }

  private get masked(): boolean {
    return this.degree !== 0;
  }

  u8(v: number): this {
    this.ensure(1);
    const val = v & 0xff;
    this.buf[this.len++] = this.masked ? val ^ SOCKET_CONSTANTS.MASK_U8 : val;
    return this;
  }

  i8(v: number): this {
    return this.u8(v & 0xff);
  }

  u16(v: number): this {
    this.ensure(2);
    const val = (this.masked ? (v ^ SOCKET_CONSTANTS.MASK_U16) : v) & 0xffff;
    this.buf.writeUInt16BE(val, this.len);
    this.len += 2;
    return this;
  }

  i16(v: number): this {
    return this.u16(v & 0xffff);
  }

  u32(v: number): this {
    this.ensure(4);
    const val = (this.masked ? (v ^ SOCKET_CONSTANTS.MASK_U32) : v) >>> 0;
    this.buf.writeUInt32BE(val, this.len);
    this.len += 4;
    return this;
  }

  i32(v: number): this {
    return this.u32(v >>> 0);
  }

  /** Writes a raw-buffer little-endian u16 (`WriteBuffer` mask applies for degrees 1..3). */
  u16LE(v: number): this {
    this.ensure(2);
    const val = v & 0xffff;
    if (this.masked) this.buf.writeUInt16BE(val ^ SOCKET_CONSTANTS.MASK_U16, this.len);
    else this.buf.writeUInt16LE(val, this.len);
    this.len += 2;
    return this;
  }

  /** Writes a raw-buffer little-endian u32 (`WriteBuffer` mask applies for degrees 1..3). */
  u32LE(v: number): this {
    this.ensure(4);
    const val = v >>> 0;
    if (this.masked) this.buf.writeUInt32BE((val ^ SOCKET_CONSTANTS.MASK_U32) >>> 0, this.len);
    else this.buf.writeUInt32LE(val, this.len);
    this.len += 4;
    return this;
  }

  /** CA `WriteBuffer`: generic raw bytes are masked in 4/2/1-byte groups for degrees 1..3. */
  buffer(bytes: Uint8Array): this {
    if (bytes.length === 0) return this;
    return this.raw(this.masked ? encodeBufferMasked(bytes) : bytes);
  }

  /** Appends bytes verbatim; use only for already encoded/opaque wire fragments. */
  raw(bytes: Uint8Array): this {
    if (bytes.length === 0) return this;
    this.ensure(bytes.length);
    this.buf.set(bytes, this.len);
    this.len += bytes.length;
    return this;
  }

  f64LE(val: number): this {
    const bytes = Buffer.allocUnsafe(8);
    bytes.writeDoubleLE(val, 0);
    return this.buffer(bytes);
  }

  oleDate(unixMs: number): this {
    return this.f64LE(unixMsToOleDate(unixMs));
  }

  str(text: string): this {
    const rawBytes = encodeCP950(text);
    if (rawBytes.length > 0xffff) {
      throw new RangeError(`CP950 string exceeds 16-bit byte length: ${rawBytes.length}`);
    }
    this.u16(rawBytes.length);
    if (rawBytes.length === 0) return this;
    return this.buffer(rawBytes);
  }

  encStr(text: string, key: number): this {
    const rawBytes = encodeCP950(text);
    if (rawBytes.length > 0xffff) {
      throw new RangeError(`Encrypted CP950 string exceeds 16-bit byte length: ${rawBytes.length}`);
    }
    this.u16(rawBytes.length);
    if (rawBytes.length === 0) return this;
    return this.raw(encryptStream(rawBytes, key));
  }

  smartStream(smartBlob: Uint8Array): this {
    if (smartBlob.length > 0xffff_ffff) {
      throw new RangeError(`SmartStream exceeds 32-bit byte length: ${smartBlob.length}`);
    }
    this.u32(smartBlob.length);
    return this.buffer(smartBlob);
  }

  toUint8Array(): Uint8Array {
    return Uint8Array.from(this.buf.subarray(0, this.len));
  }
}

/** A well-formed read request exceeded the available C2S payload bytes. */
export class PacketTruncatedError extends RangeError {
  constructor(offset: number, bytes: number, length: number) {
    super(`PacketReader EOF at ${offset}, need ${bytes}, len=${length}`);
    this.name = "PacketTruncatedError";
  }
}

/** Sequential CA.exe payload deserializer (Read primitives) */
export class PacketReader {
  private readonly buf: Buffer;
  private offset = 0;
  public readonly degree: PacketDegree;

  constructor(payload: Uint8Array, degree: PacketDegree = 2) {
    this.buf = Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength);
    this.degree = degree;
  }

  get remaining(): number {
    return Math.max(0, this.buf.length - this.offset);
  }

  get position(): number {
    return this.offset;
  }

  private get masked(): boolean {
    return this.degree !== 0;
  }

  private need(bytes: number): void {
    if (!Number.isInteger(bytes) || bytes < 0) {
      throw new RangeError(`PacketReader read length must be a non-negative integer, got ${bytes}`);
    }
    if (this.offset + bytes > this.buf.length) {
      throw new PacketTruncatedError(this.offset, bytes, this.buf.length);
    }
  }

  u8(): number {
    this.need(1);
    const val = this.buf[this.offset++]!;
    return this.masked ? val ^ SOCKET_CONSTANTS.MASK_U8 : val;
  }

  peekU8(): number {
    this.need(1);
    const val = this.buf[this.offset]!;
    return this.masked ? val ^ SOCKET_CONSTANTS.MASK_U8 : val;
  }

  peekU8At(relOffset: number): number {
    this.need(relOffset + 1);
    const val = this.buf[this.offset + relOffset]!;
    return this.masked ? val ^ SOCKET_CONSTANTS.MASK_U8 : val;
  }

  peekU16At(relOffset: number): number {
    this.need(relOffset + 2);
    const val = this.buf.readUInt16BE(this.offset + relOffset);
    return (this.masked ? val ^ SOCKET_CONSTANTS.MASK_U16 : val) & 0xffff;
  }

  i8(): number {
    const v = this.u8();
    return v > 0x7f ? v - 0x100 : v;
  }

  u16(): number {
    this.need(2);
    const val = this.buf.readUInt16BE(this.offset);
    this.offset += 2;
    return (this.masked ? val ^ SOCKET_CONSTANTS.MASK_U16 : val) & 0xffff;
  }

  i16(): number {
    const v = this.u16();
    return v > 0x7fff ? v - 0x10000 : v;
  }

  u32(): number {
    this.need(4);
    const val = this.buf.readUInt32BE(this.offset);
    this.offset += 4;
    return (this.masked ? val ^ SOCKET_CONSTANTS.MASK_U32 : val) >>> 0;
  }

  i32(): number {
    return this.u32() | 0;
  }

  u16LE(): number {
    this.need(2);
    const val = this.masked
      ? this.buf.readUInt16BE(this.offset) ^ SOCKET_CONSTANTS.MASK_U16
      : this.buf.readUInt16LE(this.offset);
    this.offset += 2;
    return val & 0xffff;
  }

  u32LE(): number {
    this.need(4);
    const val = this.masked
      ? this.buf.readUInt32BE(this.offset) ^ SOCKET_CONSTANTS.MASK_U32
      : this.buf.readUInt32LE(this.offset);
    this.offset += 4;
    return val >>> 0;
  }

  /** CA `ReadBuffer`: decodes generic raw bytes for degrees 1..3; degree 0 copies verbatim. */
  buffer(len: number): Uint8Array {
    const wire = this.raw(len);
    return this.masked ? decodeBufferMasked(wire) : wire;
  }

  /** Reads bytes verbatim; use only for opaque wire fragments or data already encoded. */
  raw(len: number): Uint8Array {
    this.need(len);
    const slice = this.buf.subarray(this.offset, this.offset + len);
    this.offset += len;
    return Uint8Array.from(slice);
  }

  f64LE(): number {
    const bytes = this.buffer(8);
    return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getFloat64(0, true);
  }

  oleDate(): number {
    return oleDateToUnixMs(this.f64LE());
  }

  /**
   * Reads a str only when its u16 length prefix fits in the remaining bytes. Returns null and consumes nothing
   * otherwise, so a handler can drop a malformed packet whole instead of closing the session on truncation.
   */
  /** Current read position, for trying several layouts against the same payload (see reset). */
  mark(): number {
    return this.offset;
  }

  reset(mark: number): void {
    this.offset = mark;
  }

  tryStr(): string | null {
    if (this.remaining < 2) return null;
    const len = this.peekU16At(0);
    if (this.remaining < 2 + len) return null;
    return this.str();
  }

  str(): string {
    const len = this.u16();
    if (len === 0) return "";
    return decodeCP950(this.buffer(len));
  }

  encStr(key: number): string {
    const len = this.u16();
    if (len === 0) return "";
    const raw = this.raw(len);
    return decodeCP950(decryptStream(raw, key));
  }

  smartStream(): Uint8Array {
    const len = this.u32();
    return this.buffer(len);
  }

  skip(n: number): void {
    this.need(n);
    this.offset += n;
  }

  /**
   * True only when the unread payload is exactly `n` bytes. Used to reject a native-length mismatch as a
   * whole packet without a mid-read throw (a throw closes the session in the router).
   */
  hasExactly(n: number): boolean {
    return this.remaining === n;
  }
}

export interface FrameEncodeOptions {
  degree: PacketDegree;
  /** Header seed: greeting seed for the initial degree-0 hello, then the greeting's sockKey for later TCP frames. */
  seedByte: number;
  rollingKey: number;
  direction: TcpFrameDirection;
  /** Initial degree-0 Connect greeting layout (no Base pad byte); unsupported for degrees 1..3. */
  isConnect?: boolean;
}

/**
 * Serializes a decrypted payload (which begins with opcode bytes) into a complete wire TCP frame.
 * Degree-0 opcode S-Box handling is automatic and follows CA.exe's rolling-key enable flag.
 */
export function encodeTcpFrame(payload: Uint8Array, opts: FrameEncodeOptions): Uint8Array {
  const { degree, seedByte, rollingKey, direction, isConnect = false } = opts;
  const pLen = payload.length;
  if (degree !== 0 && degree !== 1 && degree !== 2 && degree !== 3) {
    throw new RangeError(`Invalid TCP frame degree: ${degree}`);
  }
  if (pLen === 0) throw new Error("TCP frame payload must not be empty");
  if (isConnect && degree !== 0) {
    throw new Error("Connect framing is only supported for the degree-0 initial greeting");
  }
  if (degree !== 3 && pLen > 0xffff) {
    throw new Error(`TCP frame payload exceeds 16-bit length field: ${pLen} bytes`);
  }
  const byte0 = computeWireByte0(seedByte, rollingKey, direction);
  const padZeroByte = isConnect ? 0 : 1;

  let lenFieldSize = 2;
  if (degree === 3) lenFieldSize = 4;

  let trailerSize = 0;
  if (degree === 1) trailerSize = 4;
  else if (degree === 2 || degree === 3) trailerSize = 1;

  const totalLen = 1 + padZeroByte + lenFieldSize + pLen + trailerSize;
  if (totalLen > SOCKET_CONSTANTS.MAX_FRAME_SIZE) {
    throw new Error(`TCP frame too large: ${totalLen} bytes (max ${SOCKET_CONSTANTS.MAX_FRAME_SIZE})`);
  }
  const out = Buffer.allocUnsafe(totalLen);
  let pos = 0;
  out[pos++] = byte0;
  if (!isConnect) out[pos++] = 0x00;

  if (degree === 0) {
    out.writeUInt16BE(pLen & 0xffff, pos);
    pos += 2;
    out.set(payload, pos);
    // CA.exe applies the S-Box to the opcode when the rolling key is nonzero:
    // Connect (sub_6969F0) maps its single opcode byte directly. Base (sub_695E20)
    // builds the 16-bit word from encode(low) then encode(high), so the two wire
    // opcode bytes are intentionally reversed relative to the plaintext u16 BE.
    if (rollingKey !== 0) {
      if (isConnect && pLen >= 1) {
        out[pos] = sboxEncodeByte(seedByte, payload[0]!);
      } else if (!isConnect && pLen >= 2) {
        out[pos] = sboxEncodeByte(seedByte, payload[1]!);
        out[pos + 1] = sboxEncodeByte(seedByte, payload[0]!);
      }
    }
    return Uint8Array.from(out);
  }

  // CA.exe computes TCP CRC over plaintext: the send source and receive decrypt destination.
  if (degree === 1) {
    out.writeUInt16BE((pLen ^ SOCKET_CONSTANTS.MASK_U16) & 0xffff, pos);
    pos += 2;
    const enc = encryptStream(payload, rollingKey);
    out.set(enc, pos);
    pos += pLen;
    out.writeUInt32BE(ccrc32(rollingKey, payload), pos);
    return Uint8Array.from(out);
  }

  if (degree === 2) {
    out.writeUInt16BE((pLen ^ SOCKET_CONSTANTS.MASK_U16) & 0xffff, pos);
    pos += 2;
    const enc = encryptStream(payload, rollingKey);
    out.set(enc, pos);
    pos += pLen;
    out[pos] = ccrc8(rollingKey & 0xff, payload);
    return Uint8Array.from(out);
  }

  // degree === 3
  out.writeUInt32BE((pLen ^ SOCKET_CONSTANTS.MASK_U32) >>> 0, pos);
  pos += 4;
  const enc = encryptStream(payload, rollingKey);
  out.set(enc, pos);
  pos += pLen;
  out[pos] = ccrc8(rollingKey & 0xff, payload);
  return Uint8Array.from(out);
}

export interface DecodedFrame {
  opcode: number;
  payload: Uint8Array;
  degree: PacketDegree;
  /** Header seed used for this frame: recovered greeting seed on hello, then u32 sockKey on later frames. */
  seedByte: number;
  rollingKey: number;
}

export interface FrameDecoderOptions {
  isServerSide: boolean;
  /** Active frame-header seed: greeting seed before the first client greeting, then the greeting's sockKey. */
  seedByte?: number;
  initialKey?: number;
  /** Expected layout of the first server greeting: Connect for primary, Base for GuildIcon/Shop. Later frames are Base. */
  isConnect?: boolean;
  /** Starting degree for server-side decoding; client-side decoding consumes a degree-0 greeting then switches to 3. */
  degree?: PacketDegree;
}

/**
 * Stateful streaming TCP frame decoder supporting partial/coalesced chunks,
 * initial greeting seed extraction, explicit post-greeting sockKey handoff, rolling keys, and CRC verification.
 */
export class TcpFrameDecoder {
  private buf: Buffer = Buffer.alloc(0);
  private seedByte: number;
  private rollingKey: number;
  private initializedGreeting: boolean;
  private degree: PacketDegree;
  private readonly isConnect: boolean;
  private readonly isServerSide: boolean;
  /** The client must parse the greeting's sockKey before later frames can be checked. */
  private awaitingHeaderSeed = false;

  constructor(opts: FrameDecoderOptions) {
    this.isServerSide = opts.isServerSide;
    this.seedByte = opts.seedByte ?? 0;
    this.rollingKey = opts.initialKey ?? SOCKET_CONSTANTS.INIT_KEY;
    this.degree = opts.degree ?? (opts.isServerSide ? 2 : 0);
    this.isConnect = opts.isConnect ?? !opts.isServerSide;
    this.initializedGreeting = opts.isServerSide;
  }

  get currentSeed(): number {
    return this.seedByte;
  }

  get currentKey(): number {
    return this.rollingKey;
  }

  setDegree(deg: PacketDegree): void {
    this.degree = deg;
  }

  /**
   * Install the active header seed after parsing the initial greeting's sockKey.
   * For a client-side decoder, the first push pauses after the degree-0 greeting until this is called;
   * call push(new Uint8Array(0)) afterward to resume any coalesced buffered frames.
   */
  setSeed(seedByte: number): void {
    if (!Number.isInteger(seedByte) || seedByte < 0 || seedByte > 0xffff_ffff) {
      throw new RangeError(`Header seed must be an unsigned 32-bit integer, got ${seedByte}`);
    }
    this.seedByte = seedByte >>> 0;
    this.awaitingHeaderSeed = false;
  }

  push(chunk: Uint8Array): DecodedFrame[] {
    if (chunk.length > 0) {
      this.buf = Buffer.concat([this.buf, chunk]);
    }
    const frames: DecodedFrame[] = [];

    while (true) {
      if (this.awaitingHeaderSeed) break;
      const isFirstClientGreeting = !this.isServerSide && !this.initializedGreeting;
      const expectConnect = isFirstClientGreeting && this.isConnect;
      const deg = isFirstClientGreeting ? 0 : this.degree;
      const padZero = expectConnect ? 0 : 1;
      const lenSize = deg === 3 ? 4 : 2;
      const headerSize = 1 + padZero + lenSize;

      if (this.buf.length < headerSize) break;

      const wireByte0 = this.buf[0]!;
      if (!isFirstClientGreeting) {
        const direction: TcpFrameDirection = this.isServerSide ? "client-to-server" : "server-to-client";
        const expectedByte0 = computeWireByte0(this.seedByte, this.rollingKey, direction);
        if (wireByte0 !== expectedByte0) {
          // Keep the diagnostic to the frame header only: it distinguishes a framing/endpoint
          // mismatch without dumping packet payloads (which may contain credentials).
          const wirePrefix = Array.from(this.buf.subarray(0, Math.min(headerSize, this.buf.length)), (byte) =>
            byte.toString(16).padStart(2, "0"),
          ).join(" ");
          throw new Error(
            `Rolling key mismatch: expected 0x${expectedByte0.toString(16)} got 0x${wireByte0.toString(16)} (seed=${this.seedByte}, key=${this.rollingKey}, prefix=${wirePrefix})`,
          );
        }
      } else {
        this.seedByte = recoverSeedFromWireByte0(wireByte0, this.rollingKey);
        if (this.seedByte < 0 || this.seedByte > 15) {
          throw new Error(`Invalid greeting seed_byte ${this.seedByte} (must be 0..15)`);
        }
      }

      // Base byte[1] is reserved. The CA.exe receive path reads the length at +2 and
      // payload at +4/+6; no parser/decode branch consumes byte[1]. Tolerate its inbound
      // value while our encoder continues to emit the canonical 0x00.

      const lenOff = 1 + padZero;
      let pLen: number;
      if (deg === 0) {
        pLen = this.buf.readUInt16BE(lenOff);
      } else if (deg === 1 || deg === 2) {
        pLen = (this.buf.readUInt16BE(lenOff) ^ SOCKET_CONSTANTS.MASK_U16) & 0xffff;
      } else {
        pLen = (this.buf.readUInt32BE(lenOff) ^ SOCKET_CONSTANTS.MASK_U32) >>> 0;
      }

      if (pLen === 0) {
        throw new Error("Frame payload must not be empty");
      }
      const trailerSize = deg === 0 ? 0 : deg === 1 ? 4 : 1;
      const totalSize = headerSize + pLen + trailerSize;
      if (totalSize > SOCKET_CONSTANTS.MAX_FRAME_SIZE) {
        throw new Error(`Frame too large: ${totalSize} bytes (max ${SOCKET_CONSTANTS.MAX_FRAME_SIZE})`);
      }
      if (this.buf.length < totalSize) break;

      const rawPayload = Uint8Array.from(this.buf.subarray(headerSize, headerSize + pLen));
      let plain: Uint8Array;

      if (deg === 0) {
        plain = rawPayload;
        // The C receive paths pass `rollingKey != 0` as the S-Box enable flag.
        // Connect decodes one opcode byte; Base decodes a u16 BE whose wire S-Box
        // order is reversed by the sender's low-byte-first construction.
        if (this.rollingKey !== 0) {
          if (expectConnect && plain.length >= 1) {
            plain[0] = sboxDecodeByte(this.seedByte, plain[0]!);
          } else if (!expectConnect && plain.length >= 2) {
            const wireFirst = plain[0]!;
            const wireSecond = plain[1]!;
            plain[0] = sboxDecodeByte(this.seedByte, wireSecond);
            plain[1] = sboxDecodeByte(this.seedByte, wireFirst);
          }
        }
      } else if (deg === 1) {
        const wireCrc = this.buf.readUInt32BE(headerSize + pLen);
        plain = decryptStream(rawPayload, this.rollingKey);
        const calcCrc = ccrc32(this.rollingKey, plain);
        if (wireCrc !== calcCrc) {
          throw new Error(`CRC32 mismatch: wire=0x${wireCrc.toString(16)} calc=0x${calcCrc.toString(16)}`);
        }
      } else {
        const wireCrc = this.buf[headerSize + pLen]!;
        plain = decryptStream(rawPayload, this.rollingKey);
        const calcCrc = ccrc8(this.rollingKey & 0xff, plain);
        if (wireCrc !== calcCrc) {
          throw new Error(`CRC8 mismatch (deg ${deg}): wire=0x${wireCrc.toString(16)} calc=0x${calcCrc.toString(16)}`);
        }
      }

      const usedKey = this.rollingKey;
      this.rollingKey = (this.rollingKey + SOCKET_CONSTANTS.KEY_STEP) >>> 0;
      if (isFirstClientGreeting) {
        this.initializedGreeting = true;
        // CA.exe upgrades its receive degree and installs the greeting's sockKey while processing the hello.
        // Pause here so the caller can parse that u32 before any coalesced post-greeting frame is validated.
        this.degree = 3;
        this.awaitingHeaderSeed = true;
      }

      this.buf = Uint8Array.prototype.slice.call(this.buf, totalSize) as Buffer;

      let opcode = 0;
      if (expectConnect) {
        opcode = plain.length >= 1 ? plain[0]! : 0;
      } else if (plain.length >= 2) {
        const rawOp = ((plain[0]! << 8) | plain[1]!) & 0xffff;
        opcode = deg === 0 ? rawOp : (rawOp ^ SOCKET_CONSTANTS.MASK_U16) & 0xffff;
      }

      frames.push({
        opcode,
        payload: plain,
        degree: deg,
        seedByte: this.seedByte,
        rollingKey: usedKey,
      });
    }

    return frames;
  }
}
