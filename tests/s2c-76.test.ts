import { describe, expect, test } from "bun:test";
import { buildS2C76ChannelVersionCheck } from "../src/server/packets/auth.ts";

// CA.exe sub_4B945F: `u32 version`; only a matching version continues to `u8 flag` (sub_5D3E91).
// The mismatch path is the bare u32; the match path with flag 0 is u32 + u8 0. Flag != 0 needs a SmartStream
// the builder does not encode, so it must be refused.
describe("S2C 76 channel version check layout", () => {
  test("match path with flag 0 is exactly one byte longer than the mismatch path", () => {
    // toUint8Array() returns the framed, obfuscated packet, so the body bytes are compared by length only.
    const mismatch = buildS2C76ChannelVersionCheck(7).toUint8Array();
    const matchFlag0 = buildS2C76ChannelVersionCheck(7, 0).toUint8Array();
    expect(matchFlag0.length - mismatch.length).toBe(1);
  });

  test("a non-zero flag is refused because its SmartStream payload is not implemented", () => {
    expect(() => buildS2C76ChannelVersionCheck(7, 1)).toThrow(/SmartStream/);
  });
});
