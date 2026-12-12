import { describe, expect, test } from "bun:test";
import { normalizeRemoteIp } from "../src/server/session.ts";
import { PacketWriter, encodeTcpFrame } from "../src/protocol/packet.ts";

describe("remote address normalization", () => {
  test("a socket with no remote address is not attributed to loopback", () => {
    expect(normalizeRemoteIp(undefined)).toBe("");
    expect(normalizeRemoteIp("")).toBe("");
  });

  test("IPv6 loopback and IPv4-mapped addresses are canonicalized; other addresses pass through", () => {
    expect(normalizeRemoteIp("::1")).toBe("127.0.0.1");
    expect(normalizeRemoteIp("::ffff:10.1.2.3")).toBe("10.1.2.3");
    expect(normalizeRemoteIp("127.0.0.1")).toBe("127.0.0.1");
    expect(normalizeRemoteIp("203.0.113.9")).toBe("203.0.113.9");
  });
});

describe("Connect greeting framing", () => {
  test("the Connect layout is only defined for the degree-0 initial greeting (production never requests more)", () => {
    const payload = PacketWriter.connect(0x00, 0).u8(0).toUint8Array();
    expect(() => encodeTcpFrame(payload, { degree: 1, seedByte: 0, rollingKey: 40, direction: "server-to-client", isConnect: true })).toThrow(
      "Connect framing is only supported for the degree-0 initial greeting",
    );
    expect(() => encodeTcpFrame(payload, { degree: 0, seedByte: 0, rollingKey: 40, direction: "server-to-client", isConnect: true })).not.toThrow();
  });
});
