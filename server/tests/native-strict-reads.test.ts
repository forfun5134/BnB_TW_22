import { describe, expect, test } from "bun:test";
import { PacketReader, PacketWriter } from "../src/protocol/packet.ts";
import { parseCreateAccountRequest } from "../src/server/handlers/auth.ts";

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

describe("PacketReader.mark/reset", () => {
  test("reset rewinds to a previous position", () => {
    const r = new PacketReader(new Uint8Array([1, 2, 3]), 0);
    const m = r.mark();
    expect(r.u8()).toBe(1);
    r.reset(m);
    expect(r.remaining).toBe(3);
  });
});

// C2S 4 CREATE_ACCOUNT_REQUEST. Native layouts (CA.exe 004985CD and 00496D15 TW path), see parseCreateAccountRequest.
describe("C2S 4 CREATE_ACCOUNT_REQUEST layouts", () => {
  const body = (w: PacketWriter) => new PacketReader(w.toUint8Array().subarray(2), 2);

  test("layout B: five str + u8 gender", () => {
    const req = parseCreateAccountRequest(
      body(PacketWriter.base(4, 2).str("twNew").str("pw").str("nick").str("A1").str("a@b").u8(1)),
    );
    expect(req).toEqual({
      loginId: "twNew",
      password: "pw",
      nick: "nick",
      gender: 1,
      recovery: { ssn: "A1", email: "a@b" },
    });
  });

  test("layout A (TW path, no 5148 tail): u8 str u8", () => {
    const req = parseCreateAccountRequest(body(PacketWriter.base(4, 2).u8(1).str("twA").u8(0)));
    expect(req?.loginId).toBe("twA");
    expect(req?.password).toBe("");
  });

  test("layout A with password tail: u8 str u8 str u8", () => {
    const req = parseCreateAccountRequest(body(PacketWriter.base(4, 2).u8(2).str("twA").u8(1).str("pwA").u8(1)));
    expect(req).toEqual({ loginId: "twA", password: "pwA", nick: "twA", gender: 0 });
  });

  test("rejects a packet that matches neither layout exactly", () => {
    expect(parseCreateAccountRequest(body(PacketWriter.base(4, 2).str("x").str("pw").u8(1).u8(9)))).toBeNull();
    expect(parseCreateAccountRequest(body(PacketWriter.base(4, 2).u8(2).str("twA").u8(1).str("pwA")))).toBeNull();
    expect(parseCreateAccountRequest(body(PacketWriter.base(4, 2).u8(2).str("twA").u8(1).str("pwA").u8(1).u8(0)))).toBeNull();
  });
});
