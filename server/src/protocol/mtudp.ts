import { ccrc8 } from "./crc.ts";
import { MTUDP_CONTROL } from "./opcodes.ts";

/**
 * MTUDP framing & Relay encapsulation (CA.exe 0x693100 / 0x5EBF73 / 0x5EC943 / 0x5EC374)
 * Sub-frame: [u8 len_plus_1][payload (len_plus_1 - 1 B)][u8 ccrc8(0, frame[0..len_plus_1-1])]
 */

export function encodeMtudpFrames(payloads: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of payloads) {
    if (p.length > 254) throw new RangeError(`MTUDP payload max 254 bytes, got ${p.length}`);
    total += p.length + 2;
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of payloads) {
    const lenPlus1 = p.length + 1;
    out[off] = lenPlus1;
    out.set(p, off + 1);
    const crc = ccrc8(0, out, off, off + lenPlus1);
    out[off + lenPlus1] = crc;
    off += lenPlus1 + 1;
  }
  return out;
}

export interface MtudpPrefixDecode {
  /** Sub-frames that validated before the first stop condition, in wire order. */
  frames: Uint8Array[];
  /** Offset of the sub-frame that stopped decoding, or undefined when the datagram was consumed cleanly. */
  stoppedAt: number | undefined;
  /** Why decoding stopped at `stoppedAt`. */
  stopReason: "malformed" | undefined;
  /** True when more valid-looking sub-frames remained after `maxFrames` was reached. */
  frameLimitReached: boolean;
  /** Zero length bytes skipped as no-op sub-frames (CA.exe behaviour; not a stop condition). */
  zeroLengthBytes: number;
}

/**
 * CA.exe `MTUDPPeer::sub_5EBF73` walks a datagram sub-frame by sub-frame (decompiled, L443601):
 * - A zero length byte is NOT a stop. Verified in the decompilation: the CRC8 table entry `byte_9BB438[0]` is 0
 *   (`sub_668EF0` generates it, i = 0 yields 0), and the receive loop (L443648) checks `sub_668F90(0, [0x00], 1) == 0`,
 *   so the single byte passes. The callee `sub_6943C0` then receives a payload length of `0xFFFF` and delivers nothing
 *   (`sub_694530` only delivers when `0 < n <= 0xFF`). The walk therefore skips exactly that one byte and continues.
 *   Difference, not observable: CA.exe's loop stops when fewer than 2 bytes remain (`n2 < 2`), while this decoder
 *   skips a trailing lone `0x00` and treats a trailing lone non-zero byte as malformed. Neither path delivers data.
 * - A truncated sub-frame or a CRC8 failure ends the walk. Every sub-frame already validated stays delivered.
 * `maxFrames` is a local CPU/abuse cap on top; skipped zero bytes do not count as frames.
 */
export function decodeMtudpFramesPrefix(
  datagram: Uint8Array,
  maxFrames = Number.POSITIVE_INFINITY,
): MtudpPrefixDecode {
  if (maxFrames !== Number.POSITIVE_INFINITY && (!Number.isSafeInteger(maxFrames) || maxFrames < 0)) {
    throw new RangeError(`Invalid MTUDP frame limit: ${maxFrames}`);
  }
  const frames: Uint8Array[] = [];
  let zeroLengthBytes = 0;
  let off = 0;
  while (off < datagram.length) {
    const lenPlus1 = datagram[off]!;
    if (lenPlus1 === 0) {
      // CA.exe: CRC8 over [0x00] is 0, the empty payload is a no-op, and the walk advances by one byte.
      zeroLengthBytes++;
      off += 1;
      continue;
    }
    if (frames.length >= maxFrames) {
      return { frames, stoppedAt: undefined, stopReason: undefined, frameLimitReached: true, zeroLengthBytes };
    }
    const frameTotal = lenPlus1 + 1;
    if (off + frameTotal > datagram.length) {
      return { frames, stoppedAt: off, stopReason: "malformed", frameLimitReached: false, zeroLengthBytes };
    }
    if (ccrc8(0, datagram, off, off + frameTotal) !== 0) {
      return { frames, stoppedAt: off, stopReason: "malformed", frameLimitReached: false, zeroLengthBytes };
    }
    frames.push(Uint8Array.from(datagram.subarray(off + 1, off + lenPlus1)));
    off += frameTotal;
  }
  return { frames, stoppedAt: undefined, stopReason: undefined, frameLimitReached: false, zeroLengthBytes };
}

/** Strict form: any malformed sub-frame or an over-limit datagram throws. Used by tests and encoders. */
export function decodeMtudpFrames(
  datagram: Uint8Array,
  maxFrames = Number.POSITIVE_INFINITY,
): Uint8Array[] {
  const decoded = decodeMtudpFramesPrefix(datagram, maxFrames);
  if (decoded.stopReason === "malformed") {
    const off = decoded.stoppedAt!;
    const lenPlus1 = datagram[off]!;
    if (off + lenPlus1 + 1 > datagram.length) {
      throw new Error(`Truncated MTUDP sub-frame at ${off}: need ${lenPlus1 + 1}, have ${datagram.length - off}`);
    }
    throw new Error(`MTUDP CRC8 mismatch at ${off}`);
  }
  if (decoded.frameLimitReached) {
    throw new Error(`MTUDP datagram exceeds frame limit: ${maxFrames}`);
  }
  if (decoded.zeroLengthBytes > 0) {
    throw new Error(`MTUDP datagram contains ${decoded.zeroLengthBytes} zero-length sub-frame byte(s)`);
  }
  return decoded.frames;
}

export const MTUDP_PROBE_REQUEST = MTUDP_CONTROL.NAT_PROBE_REQUEST;
export const MTUDP_PROBE_RESPONSE = MTUDP_CONTROL.NAT_PROBE_RESPONSE;
export const MTUDP_KEEPALIVE_ACK = MTUDP_CONTROL.KEEPALIVE_ACK_FRAME;

export interface MtudpRelayPacket {
  dstIp: number;
  dstPort: number;
  innerPayload: Uint8Array;
}

export function wrapMtudpRelay(dstIp: number, dstPort: number, innerPayload: Uint8Array): Uint8Array {
  const out = Buffer.allocUnsafe(8 + innerPayload.length);
  out.writeUInt32BE(dstIp >>> 0, 0);
  out.writeUInt32BE(dstPort >>> 0, 4);
  out.set(innerPayload, 8);
  return Uint8Array.from(out);
}

export function unwrapMtudpRelay(payload: Uint8Array): MtudpRelayPacket {
  if (payload.length < 8) {
    throw new RangeError(`Relay payload too short: ${payload.length}`);
  }
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  return {
    dstIp: view.getUint32(0, false),
    dstPort: view.getUint32(4, false),
    innerPayload: Uint8Array.from(payload.subarray(8)),
  };
}
