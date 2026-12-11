import { loadConfig } from "../config.ts";
import { backupDatabaseFile } from "../db/backup.ts";

const destPath = process.argv[2];
if (!destPath) {
  console.error("Usage: bun run backup <destination.sqlite>");
  process.exit(1);
}
const config = loadConfig();
const { bytes } = backupDatabaseFile(config.dbPath, destPath);
console.log(`Backed up ${config.dbPath} -> ${destPath} (${bytes} bytes, integrity ok)`);
