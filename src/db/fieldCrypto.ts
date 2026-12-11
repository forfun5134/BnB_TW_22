import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

/**
 * Application-level AES-256-GCM for sensitive account columns (SSN, email). Stored form is
 * `v1:` + base64(iv[12] || tag[16] || ciphertext). Empty strings are stored as-is so "no SSN on file" stays
 * distinguishable. Values without the prefix are legacy plaintext and are returned unchanged until the
 * store's startup migration seals them.
 */
export const FIELD_CIPHER_PREFIX = "v1:";
const IV_BYTES = 12;
const TAG_BYTES = 16;

/** Parses `BNB_FIELD_ENCRYPTION_KEY` (64 hex chars). Empty means disabled; anything else must be exact. */
export function parseFieldEncryptionKey(hex: string): Buffer | null {
  const trimmed = hex.trim();
  if (trimmed === "") return null;
  if (!/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    throw new Error("BNB_FIELD_ENCRYPTION_KEY must be exactly 64 hexadecimal characters (32 bytes)");
  }
  return Buffer.from(trimmed, "hex");
}

export function sealField(plain: string, key: Buffer | null): string {
  if (plain === "" || key === null) return plain;
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  return FIELD_CIPHER_PREFIX + Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString("base64");
}

/** Throws when the value is sealed but no key is configured, or when authentication fails. */
export function openField(stored: string, key: Buffer | null): string {
  if (!stored.startsWith(FIELD_CIPHER_PREFIX)) return stored;
  if (key === null) {
    throw new Error("Encrypted account field found but BNB_FIELD_ENCRYPTION_KEY is not configured");
  }
  const blob = Buffer.from(stored.slice(FIELD_CIPHER_PREFIX.length), "base64");
  if (blob.length < IV_BYTES + TAG_BYTES) throw new Error("Malformed encrypted account field");
  const decipher = createDecipheriv("aes-256-gcm", key, blob.subarray(0, IV_BYTES));
  decipher.setAuthTag(blob.subarray(IV_BYTES, IV_BYTES + TAG_BYTES));
  return Buffer.concat([decipher.update(blob.subarray(IV_BYTES + TAG_BYTES)), decipher.final()]).toString("utf8");
}

/** True when `open` would succeed with `key`: distinguishes a sealed value from legacy text that merely starts with `v1:`. */
export function isSealedWith(stored: string, key: Buffer | null): boolean {
  if (key === null || !stored.startsWith(FIELD_CIPHER_PREFIX)) return false;
  try {
    openField(stored, key);
    return true;
  } catch {
    return false;
  }
}
