import { copyFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";

const MINIMUM_BUN_VERSION = [1, 4, 5] as const;

function isSupportedBunVersion(version: string): boolean {
  const parts = version.split(/[.+-]/).slice(0, 3).map((part) => Number.parseInt(part, 10));
  const [major = 0, minor = 0, patch = 0] = parts;
  const actual = [major, minor, patch];

  for (let i = 0; i < MINIMUM_BUN_VERSION.length; i++) {
    if (actual[i]! > MINIMUM_BUN_VERSION[i]!) return true;
    if (actual[i]! < MINIMUM_BUN_VERSION[i]!) return false;
  }
  return true;
}

// Paths are derived from this file, not the cwd: server/ holds package.json and .env.example, while .env lives at the
// repository root because the server reads client assets and .env from its working directory (see `start` in server/package.json).
const serverDir = resolve(import.meta.dir, "..", "..");
const root = resolve(serverDir, "..");
if (!existsSync(resolve(serverDir, "package.json"))) {
  console.error("請在 BnB TW v22 的 server/ 目錄執行 `bun run setup`。");
  process.exit(1);
}

if (!isSupportedBunVersion(Bun.version)) {
  console.error(`需要 Bun ${MINIMUM_BUN_VERSION.join(".")} 或更新版本，目前版本為 ${Bun.version}。`);
  process.exit(1);
}

const examplePath = resolve(serverDir, ".env.example");
const envPath = resolve(root, ".env");
if (!existsSync(examplePath)) {
  console.error("找不到 .env.example，無法建立本機設定檔。");
  process.exit(1);
}

if (existsSync(envPath)) {
  console.log("已保留現有 .env（不覆寫自訂設定）。");
  console.log("啟動前請確認現有 .env 的監聽位址、管理 Token 與 multisvr 輸出設定符合你的用途。");
} else {
  copyFileSync(examplePath, envPath);
  console.log("已由 .env.example 建立本機 .env 設定檔。");
  console.log("此本機範本只綁定 127.0.0.1，並會在伺服器啟動時產生 multisvr.ssd。");
}

console.log("下一步：bun run start");
console.log("執行測試與型別檢查：bun run check");
console.log("正式對外部署前，請先閱讀 README.md 的安全與環境變數說明。");
