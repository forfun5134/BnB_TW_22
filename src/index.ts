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
const emitMultisvr = process.argv.includes("--emit-multisvr") || process.env.BNB_EMIT_MULTISVR === "true";
if (emitMultisvr) {
  const path = server.writeMultiSvrFile("multisvr.ssd");
  console.log(`Generated ${path} -> ${server.config.publicIp}:${p.loginPort}`);
}
const adminHost = server.config.bindHost === "0.0.0.0" ? "127.0.0.1" : server.config.bindHost;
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
