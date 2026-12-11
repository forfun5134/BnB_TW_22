import { Database } from "bun:sqlite";
import { chmodSync, copyFileSync, existsSync, renameSync, rmSync, statSync } from "node:fs";
import { withRestrictiveSqliteUmask } from "./store.ts";

/**
 * Writes a consistent online snapshot of a SQLite database with `VACUUM INTO` (safe while the server runs in WAL
 * mode), verifies the copy with `PRAGMA integrity_check`, and restricts it to owner-only permissions on POSIX.
 * Refuses to overwrite an existing destination so an accidental path cannot destroy an older backup.
 */
export function backupDatabaseFile(srcPath: string, destPath: string): { bytes: number } {
  if (srcPath === ":memory:") throw new Error("Cannot back up an in-memory database");
  if (!existsSync(srcPath)) throw new Error(`Source database not found: ${srcPath}`);
  if (existsSync(destPath)) throw new Error(`Refusing to overwrite existing file: ${destPath}`);
  withRestrictiveSqliteUmask(() => {
    const src = new Database(srcPath, { readonly: true });
    try {
      src.run("VACUUM INTO ?", [destPath]);
    } finally {
      src.close();
    }
  });
  const copy = new Database(destPath, { readonly: true });
  try {
    const row = copy.query<{ integrity_check: string }, []>("PRAGMA integrity_check").get();
    if (row?.integrity_check !== "ok") {
      throw new Error(`Backup integrity check failed: ${row?.integrity_check ?? "no result"}`);
    }
  } finally {
    copy.close();
  }
  if (process.platform !== "win32") chmodSync(destPath, 0o600);
  return { bytes: statSync(destPath).size };
}

/**
 * Offline check of a snapshot file, used by the restore drill: opens it read-only, runs `PRAGMA integrity_check`,
 * requires the core `accounts` and `characters` tables, and returns their row counts so a restore can be compared
 * with the source. Never modifies the file.
 */
export function verifyBackupFile(path: string): { accounts: number; characters: number } {
  if (!existsSync(path)) throw new Error(`Backup file not found: ${path}`);
  const db = new Database(path, { readonly: true });
  try {
    const check = db.query<{ integrity_check: string }, []>("PRAGMA integrity_check").get();
    if (check?.integrity_check !== "ok") {
      throw new Error(`Backup integrity check failed: ${check?.integrity_check ?? "no result"}`);
    }
    const tables = new Set(
      db.query<{ name: string }, []>("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((r) => r.name),
    );
    for (const required of ["accounts", "characters"]) {
      if (!tables.has(required)) throw new Error(`Backup is missing required table: ${required}`);
    }
    const accounts = db.query<{ n: number }, []>("SELECT COUNT(*) AS n FROM accounts").get()?.n ?? 0;
    const characters = db.query<{ n: number }, []>("SELECT COUNT(*) AS n FROM characters").get()?.n ?? 0;
    return { accounts, characters };
  } finally {
    db.close();
  }
}

/**
 * Restores a verified snapshot to a NEW database path (operator procedure: stop the server, move the live
 * database aside, then run this). It never overwrites an existing file, refuses leftover `-wal`/`-shm`/`-journal`
 * sidecars (a stale WAL would be replayed onto the restored file), copies to a temporary file in the same
 * directory, re-verifies that copy, and only then renames it into place. A failure leaves no destination file.
 */
export function restoreDatabaseFile(backupPath: string, destPath: string): { accounts: number; characters: number; bytes: number } {
  if (backupPath === destPath) throw new Error("Restore destination must differ from the backup file");
  if (destPath === ":memory:") throw new Error("Cannot restore into an in-memory database");
  const counts = verifyBackupFile(backupPath);
  if (existsSync(destPath)) throw new Error(`Refusing to overwrite existing database: ${destPath}`);
  for (const suffix of ["-wal", "-shm", "-journal"]) {
    if (existsSync(destPath + suffix)) {
      throw new Error(`Refusing to restore: stale sidecar ${destPath + suffix} would be replayed onto the restored file; move it aside first`);
    }
  }
  const tmpPath = `${destPath}.restore-${process.pid}-${Date.now()}.tmp`;
  try {
    withRestrictiveSqliteUmask(() => copyFileSync(backupPath, tmpPath));
    if (process.platform !== "win32") chmodSync(tmpPath, 0o600);
    const verified = verifyBackupFile(tmpPath);
    if (verified.accounts !== counts.accounts || verified.characters !== counts.characters) {
      throw new Error("Restored copy does not match the verified backup");
    }
    if (existsSync(destPath)) throw new Error(`Refusing to overwrite existing database: ${destPath}`);
    renameSync(tmpPath, destPath);
  } catch (err) {
    if (existsSync(tmpPath)) rmSync(tmpPath, { force: true });
    throw err;
  }
  return { ...counts, bytes: statSync(destPath).size };
}
