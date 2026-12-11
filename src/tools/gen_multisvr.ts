import { writeFileSync } from "node:fs";
import { loadConfig } from "../config.ts";
import { buildMultiSvrSsi1File } from "../server/app.ts";

const targetPath = process.argv[2] ?? "multisvr.ssd";
const config = loadConfig();
const ssi1 = buildMultiSvrSsi1File({
  serverGroupName: config.serverGroupName,
  publicIp: config.publicIp,
  loginPort: config.loginPort,
});
writeFileSync(targetPath, ssi1);
console.log(
  `Generated ${targetPath} (${ssi1.length} bytes) -> group="${config.serverGroupName}" ${config.publicIp}:${config.loginPort}`,
);
