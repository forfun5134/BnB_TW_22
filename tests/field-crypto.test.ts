import { describe, expect, test } from "bun:test";
import { isSealedWith, openField, parseFieldEncryptionKey, sealField } from "../src/db/fieldCrypto.ts";

const KEY = parseFieldEncryptionKey("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")!;
const OTHER = parseFieldEncryptionKey("ff".repeat(32))!;

describe("account field encryption", () => {
  test("key parsing is strict and empty means disabled", () => {
    expect(parseFieldEncryptionKey("")).toBeNull();
    expect(parseFieldEncryptionKey("   ")).toBeNull();
    expect(() => parseFieldEncryptionKey("abcd")).toThrow("BNB_FIELD_ENCRYPTION_KEY");
    expect(() => parseFieldEncryptionKey("zz".repeat(32))).toThrow("BNB_FIELD_ENCRYPTION_KEY");
  });

  test("seal/open round-trips, uses fresh IVs, and never leaks plaintext", () => {
    const sealed = sealField("A123456789", KEY);
    expect(sealed.startsWith("v1:")).toBe(true);
    expect(sealed).not.toContain("A123456789");
    expect(sealField("A123456789", KEY)).not.toBe(sealed);
    expect(openField(sealed, KEY)).toBe("A123456789");
    expect(openField("未加密舊值", KEY)).toBe("未加密舊值");
  });

  test("empty values and disabled keys leave text untouched", () => {
    expect(sealField("", KEY)).toBe("");
    expect(sealField("plain@example.com", null)).toBe("plain@example.com");
    expect(openField("plain@example.com", null)).toBe("plain@example.com");
  });

  test("tampering, wrong keys and missing keys fail closed", () => {
    const sealed = sealField("user@example.com", KEY);
    const tampered = sealed.slice(0, -4) + (sealed.endsWith("AAAA") ? "BBBB" : "AAAA");
    expect(() => openField(tampered, KEY)).toThrow();
    expect(() => openField(sealed, OTHER)).toThrow();
    expect(() => openField(sealed, null)).toThrow("BNB_FIELD_ENCRYPTION_KEY");
    expect(() => openField("v1:AAAA", KEY)).toThrow("Malformed");
    expect(isSealedWith(sealed, KEY)).toBe(true);
    expect(isSealedWith(sealed, OTHER)).toBe(false);
    expect(isSealedWith("v1:not-really", KEY)).toBe(false);
  });
});
