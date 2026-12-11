import { restoreDatabaseFile } from "../db/backup.ts";

const [backupPath, destPath] = process.argv.slice(2);
if (!backupPath || !destPath) {
  console.error("Usage: bun run backup:restore <backup.sqlite> <new-database-path>");
  console.error("Stop the server first; the destination must not exist (move the live database aside).");
  process.exit(1);
}
const { accounts, characters, bytes } = restoreDatabaseFile(backupPath, destPath);
console.log(`Restored ${backupPath} -> ${destPath} (${bytes} bytes, integrity ok, accounts=${accounts}, characters=${characters})`);
