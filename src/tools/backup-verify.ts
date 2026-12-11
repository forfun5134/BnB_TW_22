import { verifyBackupFile } from "../db/backup.ts";

const path = process.argv[2];
if (!path) {
  console.error("Usage: bun run backup:verify <backup.sqlite>");
  process.exit(1);
}
const { accounts, characters } = verifyBackupFile(path);
console.log(`Backup verified: ${path} (integrity ok, accounts=${accounts}, characters=${characters})`);
