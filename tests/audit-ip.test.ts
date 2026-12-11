import { describe, expect, test } from "bun:test";
import { maskRemoteIpForAudit } from "../src/server/auditIp.ts";
import { loadConfig } from "../src/config.ts";

describe("admin audit remote-address masking", () => {
  test("full mode stores the address unchanged", () => {
    expect(maskRemoteIpForAudit("203.0.113.77", "full")).toBe("203.0.113.77");
    expect(maskRemoteIpForAudit("2001:db8:1:2::7", "full")).toBe("2001:db8:1:2::7");
  });

  test("masked mode keeps /24 for IPv4", () => {
    expect(maskRemoteIpForAudit("203.0.113.77", "masked")).toBe("203.0.113.0");
    expect(maskRemoteIpForAudit("127.0.0.1", "masked")).toBe("127.0.0.0");
  });

  test("masked mode keeps /48 for IPv6, including compressed forms", () => {
    expect(maskRemoteIpForAudit("2001:db8:1:2:3:4:5:6", "masked")).toBe("2001:db8:1::");
    expect(maskRemoteIpForAudit("2001:db8::7", "masked")).toBe("2001:db8:0::");
    expect(maskRemoteIpForAudit("::1", "masked")).toBe("0:0:0::");
    expect(maskRemoteIpForAudit("fe80::1:2:3:4", "masked")).toBe("fe80:0:0::");
  });

  test("IPv4-mapped IPv6 is masked as IPv4", () => {
    expect(maskRemoteIpForAudit("::ffff:198.51.100.23", "masked")).toBe("::ffff:198.51.100.0");
  });

  test("unparseable or empty addresses never pass through masked mode", () => {
    expect(maskRemoteIpForAudit("", "masked")).toBe("");
    expect(maskRemoteIpForAudit("not-an-ip", "masked")).toBe("");
    expect(maskRemoteIpForAudit("999.1.1.1", "masked")).toBe("");
    expect(maskRemoteIpForAudit("1:2:3:4:5:6:7:8:9", "masked")).toBe("");
    expect(maskRemoteIpForAudit("1::2::3", "masked")).toBe("");
    expect(maskRemoteIpForAudit("1:2:3:4:5:6:7::8", "masked")).toBe("");
  });
});

describe("BNB_ADMIN_AUDIT_IP_MODE configuration", () => {
  test("defaults to full and accepts masked; other values fail startup", () => {
    const previous = process.env.BNB_ADMIN_AUDIT_IP_MODE;
    try {
      delete process.env.BNB_ADMIN_AUDIT_IP_MODE;
      expect(loadConfig().adminAuditIpMode).toBe("full");
      process.env.BNB_ADMIN_AUDIT_IP_MODE = "masked";
      expect(loadConfig().adminAuditIpMode).toBe("masked");
      process.env.BNB_ADMIN_AUDIT_IP_MODE = "MASKED";
      expect(() => loadConfig()).toThrow("BNB_ADMIN_AUDIT_IP_MODE");
      process.env.BNB_ADMIN_AUDIT_IP_MODE = "none";
      expect(() => loadConfig()).toThrow("BNB_ADMIN_AUDIT_IP_MODE");
    } finally {
      if (previous === undefined) delete process.env.BNB_ADMIN_AUDIT_IP_MODE;
      else process.env.BNB_ADMIN_AUDIT_IP_MODE = previous;
    }
  });
});
