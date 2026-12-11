import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Database } from "bun:sqlite";
import { parseFieldEncryptionKey } from "../src/db/fieldCrypto.ts";
import { GameStore } from "../src/db/store.ts";
import { PASSWORD_RECOVERY_RESULT } from "../src/protocol/opcodes.ts";

const KEY_HEX = "11".repeat(32);

function rawAccount(path: string, username: string): { ssn: string; email: string } {
  const db = new Database(path, { readonly: true });
  try {
    return db.query<{ ssn: string; email: string }, [string]>("SELECT ssn, email FROM accounts WHERE username = ?").get(username)!;
  } finally {
    db.close();
  }
}

describe("account SSN/email encryption at rest", () => {
  test("new writes are sealed, reads decrypt, recovery still matches, and legacy rows migrate on keyed startup", () => {
    const dir = mkdtempSync(join(tmpdir(), "bnb-fieldenc-"));
    const path = join(dir, "game.sqlite");
    try {
      // 1. Legacy plaintext row written without a key.
      let store = new GameStore(path, false, 10);
      store.createAccountWithCharacter("legacyUser", "pw1", "Legacy", 1, 1, 0, { ssn: "A123456789", email: "legacy@example.com" });
      store.close();
      expect(rawAccount(path, "legacyUser")).toEqual({ ssn: "A123456789", email: "legacy@example.com" });

      // 2. Keyed startup migrates it and seals new writes.
      const key = parseFieldEncryptionKey(KEY_HEX)!;
      store = new GameStore(path, false, 10, { fieldKey: key });
      expect(store.countPlaintextAccountFields()).toBe(0);
      const sealedLegacy = rawAccount(path, "legacyUser");
      expect(sealedLegacy.ssn.startsWith("v1:")).toBe(true);
      expect(sealedLegacy.email.startsWith("v1:")).toBe(true);
      expect(sealedLegacy.ssn).not.toContain("A123");

      store.createAccountWithCharacter("newUser", "pw2", "NewUser", 1, 1, 0, { ssn: "B987654321", email: "new@example.com" });
      expect(rawAccount(path, "newUser").ssn.startsWith("v1:")).toBe(true);
      expect(store.getAccountByUsername("newUser")!.ssn).toBe("B987654321");
      expect(store.getAccountByUsername("newUser")!.email).toBe("new@example.com");
      expect(store.getAccountSsn(store.getAccountByUsername("legacyUser")!.id)).toBe("A123456789");

      // Password recovery still matches on the decrypted values.
      const ok = store.recoverAccountPassword("newUser", "B987654321", "new@example.com");
      expect(ok.status).toBe(PASSWORD_RECOVERY_RESULT.OK);
      const wrong = store.recoverAccountPassword("newUser", "B987654321", "other@example.com");
      expect(wrong.status).not.toBe(PASSWORD_RECOVERY_RESULT.OK);
      store.close();

      // 3. Re-running the migration is idempotent (no double sealing).
      store = new GameStore(path, false, 10, { fieldKey: key });
      expect(store.getAccountByUsername("legacyUser")!.ssn).toBe("A123456789");
      store.close();

      // 4. Sealed data without the key fails closed instead of exposing ciphertext as an SSN.
      store = new GameStore(path, false, 10);
      expect(() => store.getAccountByUsername("legacyUser")).toThrow("BNB_FIELD_ENCRYPTION_KEY");
      store.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
