import { describe, expect, test } from "bun:test";
import { PacketReader, PacketWriter } from "../src/protocol/packet.ts";

// PacketReader.tryStr backs the strict C2S handlers: a malformed string must be reported without consuming bytes,
// so the handler can drop the whole packet instead of closing the session on a truncation error.
describe("PacketReader.tryStr", () => {
  test("reads a complete string and leaves the rest for the next read", () => {
    const payload = PacketWriter.base(0, 2).str("abc").u8(7).toUint8Array().subarray(2);
    const r = new PacketReader(payload, 2);
    expect(r.tryStr()).toBe("abc");
    expect(r.remaining).toBe(1);
    expect(r.u8()).toBe(7);
  });

  test("returns null without consuming when the length prefix exceeds the remaining bytes", () => {
    // Real wire bytes for a 9-byte string, cut so only 2 body bytes remain after the length prefix.
    const full = PacketWriter.base(0, 2).str("ABCDEFGHI").toUint8Array().subarray(2);
    const payload = full.subarray(0, full.length - 7);
    const r = new PacketReader(payload, 2);
    expect(r.tryStr()).toBeNull();
    expect(r.remaining).toBe(payload.length);
  });

  test("returns null on an empty or one-byte payload", () => {
    expect(new PacketReader(new Uint8Array(), 2).tryStr()).toBeNull();
    expect(new PacketReader(new Uint8Array([0x00]), 2).tryStr()).toBeNull();
  });

  test("an empty string (length 0) is a valid value", () => {
    const r = new PacketReader(PacketWriter.base(0, 2).str("").toUint8Array().subarray(2), 2);
    expect(r.tryStr()).toBe("");
    expect(r.remaining).toBe(0);
  });
});
