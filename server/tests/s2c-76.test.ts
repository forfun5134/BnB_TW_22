import { describe, expect, test } from "bun:test";
import { buildS2C76ChannelVersionCheck } from "../src/server/packets/auth.ts";
import { PacketReader } from "../src/protocol/packet.ts";
import { S2C_OP } from "../src/protocol/opcodes.ts";
import { buildEmptyPackageMapSmartStream } from "../src/protocol/smartstream.ts";

// CA.exe sub_4B945F: `u32 version`; only a matching version continues to `u8 flag` (sub_5D3E91).
// The mismatch path is the bare u32; the match path with flag 0 is u32 + u8 0. A non-zero flag is followed by a
// SmartStream (sub_697660). The builder encodes it only when the caller supplies that SmartStream.
describe("S2C 76 channel version check layout", () => {
  test("match path with flag 0 is exactly one byte longer than the mismatch path", () => {
    // toUint8Array() returns the framed, obfuscated packet, so the body bytes are compared by length only.
    const mismatch = buildS2C76ChannelVersionCheck(7).toUint8Array();
    const matchFlag0 = buildS2C76ChannelVersionCheck(7, 0).toUint8Array();
    expect(matchFlag0.length - mismatch.length).toBe(1);
  });

  test("a non-zero flag without a SmartStream payload is refused", () => {
    expect(() => buildS2C76ChannelVersionCheck(7, 1)).toThrow(/SmartStream/);
  });

  test("a non-zero flag with a SmartStream payload encodes u8 flag then the SmartStream verbatim", () => {
    const blob = buildEmptyPackageMapSmartStream();
    const r = new PacketReader(buildS2C76ChannelVersionCheck(7, 1, blob).toUint8Array(), 3);
    expect([r.u16(), r.u32(), r.u8()]).toEqual([S2C_OP.CHANNEL_VERSION_CHECK, 7, 1]);
    // SmartStream on the wire is `u32 length` + payload (PacketWriter.smartStream), read back by PacketReader.smartStream.
    expect(Array.from(r.smartStream())).toEqual(Array.from(blob));
    expect(r.remaining).toBe(0);
  });
});
