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

export function decodeMtudpFrames(
  datagram: Uint8Array,
  maxFrames = Number.POSITIVE_INFINITY,
): Uint8Array[] {
  if (maxFrames !== Number.POSITIVE_INFINITY && (!Number.isSafeInteger(maxFrames) || maxFrames < 0)) {
    throw new RangeError(`Invalid MTUDP frame limit: ${maxFrames}`);
  }
  const frames: Uint8Array[] = [];
  let off = 0;
  while (off < datagram.length) {
    if (frames.length >= maxFrames) {
      throw new Error(`MTUDP datagram exceeds frame limit: ${maxFrames}`);
    }
    const lenPlus1 = datagram[off]!;
    if (lenPlus1 === 0) {
      throw new Error(`Invalid MTUDP sub-frame lenPlus1=0 at offset ${off}`);
    }
    const frameTotal = lenPlus1 + 1;
    if (off + frameTotal > datagram.length) {
      throw new Error(`Truncated MTUDP sub-frame at ${off}: need ${frameTotal}, have ${datagram.length - off}`);
    }
    const check = ccrc8(0, datagram, off, off + frameTotal);
    if (check !== 0) {
      throw new Error(`MTUDP CRC8 mismatch at ${off}: remainder=0x${check.toString(16)}`);
    }
    frames.push(Uint8Array.from(datagram.subarray(off + 1, off + lenPlus1)));
    off += frameTotal;
  }
  return frames;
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
