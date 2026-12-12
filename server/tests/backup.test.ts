import { describe, expect, test } from "bun:test";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Database } from "bun:sqlite";
import { backupDatabaseFile, restoreDatabaseFile, verifyBackupFile } from "../src/db/backup.ts";
import { GameStore } from "../src/db/store.ts";

describe("SQLite backup tool", () => {
  test("snapshots a live WAL database, verifies it, and keeps it owner-only", () => {
    const dir = mkdtempSync(join(tmpdir(), "bnb-backup-"));
    const src = join(dir, "game.sqlite");
    const dest = join(dir, "backup.sqlite");
    const store = new GameStore(src, false, 10);
    try {
      store.createAccountWithCharacter("backupUser", "pw", "BackupUser");
      // Source stays open (WAL, uncheckpointed writes) while the snapshot is taken.
      const { bytes } = backupDatabaseFile(src, dest);
      expect(bytes).toBeGreaterThan(0);
      if (process.platform !== "win32") expect(statSync(dest).mode & 0o777).toBe(0o600);

      const copy = new Database(dest, { readonly: true });
      try {
        const row = copy.query<{ n: number }, []>("SELECT COUNT(*) AS n FROM accounts WHERE username = 'backupUser'").get();
        expect(row?.n).toBe(1);
      } finally {
        copy.close();
      }
      // An existing destination is never overwritten.
      expect(() => backupDatabaseFile(src, dest)).toThrow("Refusing to overwrite");
    } finally {
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("rejects missing sources and in-memory databases", () => {
    expect(() => backupDatabaseFile(":memory:", "/tmp/never-written.sqlite")).toThrow("in-memory");
    expect(() => backupDatabaseFile("/nonexistent/path.sqlite", "/tmp/never-written.sqlite")).toThrow("not found");
  });

  test("restore drill: a snapshot copied into place reopens with the same rows and the original password", () => {
    const dir = mkdtempSync(join(tmpdir(), "bnb-restore-"));
    const src = join(dir, "game.sqlite");
    const dest = join(dir, "backup.sqlite");
    const restored = join(dir, "restored.sqlite");
    const store = new GameStore(src, false, 10);
    let restoredStore: GameStore | null = null;
    try {
      store.createAccountWithCharacter("drillUser", "drill-pw", "DrillUser");
      backupDatabaseFile(src, dest);
      const fromBackup = verifyBackupFile(dest);
      expect(fromBackup.accounts).toBe(store.listAccounts().length);
      expect(fromBackup.characters).toBeGreaterThanOrEqual(1);

      // Simulate the operator restore step: copy the snapshot to the live database path, then reopen it.
      copyFileSync(dest, restored);
      restoredStore = new GameStore(restored, false, 10);
      const acc = restoredStore.getAccountByUsername("drillUser");
      expect(acc).not.toBeNull();
      expect(restoredStore.verifyAccountPassword(acc!.id, "drill-pw")).toBe(true);
      expect(restoredStore.verifyAccountPassword(acc!.id, "wrong-pw")).toBe(false);
      expect(verifyBackupFile(restored)).toEqual(fromBackup);
    } finally {
      restoredStore?.close();
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("verification rejects non-database files and missing tables", () => {
    const dir = mkdtempSync(join(tmpdir(), "bnb-verify-"));
    const junk = join(dir, "junk.sqlite");
    const empty = join(dir, "empty.sqlite");
    try {
      writeFileSync(junk, "this is not a sqlite database at all, padding padding padding padding");
      expect(() => verifyBackupFile(junk)).toThrow();
      new Database(empty).close();
      expect(() => verifyBackupFile(empty)).toThrow("missing required table");
      expect(() => verifyBackupFile(join(dir, "absent.sqlite"))).toThrow("not found");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("SQLite restore tool (drill against a real snapshot file)", () => {
  function seededBackup(): { dir: string; backup: string; store: GameStore } {
    const dir = mkdtempSync(join(tmpdir(), "bnb-restore-"));
    const src = join(dir, "live.sqlite");
    const backup = join(dir, "snapshot.sqlite");
    const store = new GameStore(src, false, 10);
    store.createAccountWithCharacter("restoreAlpha", "pw", "RestoreAlpha");
    store.createAccountWithCharacter("restoreBeta", "pw", "RestoreBeta");
    backupDatabaseFile(src, backup);
    return { dir, backup, store };
  }

  test("restores a verified snapshot into a new path with the same rows, owner-only", () => {
    const { dir, backup, store } = seededBackup();
    try {
      const dest = join(dir, "restored.sqlite");
      const result = restoreDatabaseFile(backup, dest);
      expect(result).toMatchObject({ accounts: 2, characters: 2 });
      if (process.platform !== "win32") expect(statSync(dest).mode & 0o777).toBe(0o600);
      // The restored file is a usable GameStore database, not just a readable blob.
      const restored = new GameStore(dest, false, 10);
      try {
        expect(restored.getAccountByUsername("restoreAlpha")).not.toBeNull();
      } finally {
        restored.close();
      }
      // Verification of the restored file reports the same counts as the drill.
      expect(verifyBackupFile(dest)).toEqual({ accounts: 2, characters: 2 });
    } finally {
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("refuses to overwrite an existing database and leaves it untouched", () => {
    const { dir, backup, store } = seededBackup();
    try {
      const dest = join(dir, "existing.sqlite");
      writeFileSync(dest, "precious live data");
      expect(() => restoreDatabaseFile(backup, dest)).toThrow("Refusing to overwrite existing database");
      expect(readFileSync(dest, "utf8")).toBe("precious live data");
    } finally {
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("refuses a stale -wal sidecar that would otherwise be replayed onto the restored file", () => {
    const { dir, backup, store } = seededBackup();
    try {
      const dest = join(dir, "walstale.sqlite");
      writeFileSync(dest + "-wal", "stale wal");
      expect(() => restoreDatabaseFile(backup, dest)).toThrow("stale sidecar");
      expect(existsSync(dest)).toBe(false);
    } finally {
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("a corrupt snapshot fails closed: no destination file and no temporary file left behind", () => {
    const dir = mkdtempSync(join(tmpdir(), "bnb-restore-bad-"));
    try {
      const bad = join(dir, "bad.sqlite");
      writeFileSync(bad, "this is not a sqlite database at all");
      const dest = join(dir, "out.sqlite");
      expect(() => restoreDatabaseFile(bad, dest)).toThrow();
      expect(existsSync(dest)).toBe(false);
      expect(readdirSync(dir).filter((f) => f.includes(".restore-"))).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("the restore CLI performs a real restore and rejects missing arguments", () => {
    const { dir, backup, store } = seededBackup();
    try {
      const dest = join(dir, "cli-restored.sqlite");
      const ok = Bun.spawnSync([process.execPath, "run", "server/src/tools/backup-restore.ts", backup, dest]);
      expect(ok.exitCode).toBe(0);
      expect(ok.stdout.toString()).toContain("integrity ok, accounts=2, characters=2");
      expect(verifyBackupFile(dest)).toEqual({ accounts: 2, characters: 2 });
      const usage = Bun.spawnSync([process.execPath, "run", "server/src/tools/backup-restore.ts", backup]);
      expect(usage.exitCode).toBe(1);
    } finally {
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
