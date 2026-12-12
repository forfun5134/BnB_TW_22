import { adminTransportSettingWarnings, publicIpSettingWarnings, resolveAdminBindHost } from "./config.ts";
import { GameServer } from "./server/app.ts";

const server = new GameServer();
try {
  await server.start();
} catch (err) {
  console.error("Failed to start BnB TW v22 server:", err);
  server.stop();
  process.exit(1);
}

const p = server.ports;
for (const warning of publicIpSettingWarnings(server.config.publicIp)) console.warn(warning);
for (const warning of adminTransportSettingWarnings(server.config)) console.warn(warning);
const emitMultisvr = process.argv.includes("--emit-multisvr") || server.config.emitMultiSvr;
if (emitMultisvr) {
  // A read-only working directory must not stop the server; the client just needs this file for its login target.
  try {
    const path = server.writeMultiSvrFile("multisvr.ssd");
    console.log(`Generated ${path} -> ${server.config.publicIp}:${p.loginPort}`);
  } catch (err) {
    console.warn(`[multisvr] could not write multisvr.ssd (${String(err)}); the server keeps running.`);
  }
}
// Display the address the admin listener actually binds, with 0.0.0.0 shown as the local address.
const adminBound = resolveAdminBindHost(server.config);
const adminHost = adminBound === "0.0.0.0" ? "127.0.0.1" : adminBound;
const shopLabel = server.config.singleServerShopMode ? `${p.shopPort} (single-server mode)` : `${p.shopPort}`;
console.log(
  [
    `BnB TW v22 Server listening on ${server.config.bindHost} (public=${server.config.publicIp}):`,
    `  Login TCP : ${p.loginPort}`,
    `  Game TCP  : ${p.gamePort}`,
    `  Shop TCP  : ${shopLabel}`,
    `  GuildIcon : ${p.guildIconPort}`,
    `  UDP Probe : ${p.udpProbePort}`,
    `  UDP Relay : ${p.udpRelayPort}`,
    ...(p.adminPort !== null ? [`  Admin UI  : http://${adminHost}:${p.adminPort}`] : []),
    `  SQLite DB : ${server.config.dbPath}`,
  ].join("\n"),
);

let stopping = false;
const shutdown = () => {
  if (stopping) return;
  stopping = true;
  console.log("Shutting down BnB TW v22 server...");
  server.stop();
  process.exit(0);
};

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
