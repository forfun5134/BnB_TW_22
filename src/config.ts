import { CHANNEL_TYPE } from "./protocol/opcodes.ts";

export interface ChannelConfigEntry {
  name: string;
  chType: number;
  maxUsers?: number;
  channelKind?: number;
  tabIndex?: number;
}

export interface ServerConfig {
  bindHost: string;
  publicIp: string; // IPv4 dotted quad advertised to clients in S2C 7 / 20 / 48 / 135
  loginPort: number;
  gamePort: number;
  shopPort: number;
  guildIconPort: number;
  udpProbePort: number; // loginPort + 1 by default (CA.exe probes server_port + 1)
  udpRelayPort: number;
  adminPort: number; // HTTP Admin Dashboard & GM API (-1 disables)
  adminToken: string; // Bearer token required when the Admin API is reachable beyond loopback
  dbPath: string;
  autoRegister: boolean;
  singleServerShopMode: boolean;
  serverGroupName: string;
  channelName: string;
  channelType: number;
  channels?: ChannelConfigEntry[];
  maxPlayersPerChannel: number;
  idleSessionTimeoutMs: number; // Idle TCP connection timeout in ms (0 disables)
}

function parseIpv4Octets(ip: string): [number, number, number, number] {
  const normalized = ip.startsWith("::ffff:") ? ip.slice(7) : ip;
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(normalized);
  if (!match) {
    throw new Error(`Invalid IPv4 address: ${ip}`);
  }
  const a = Number(match[1]);
  const b = Number(match[2]);
  const c = Number(match[3]);
  const d = Number(match[4]);
  if (a > 255 || b > 255 || c > 255 || d > 255) {
    throw new Error(`Invalid IPv4 address: ${ip}`);
  }
  return [a, b, c, d];
}

/** Host-byte-order u32 IPv4 (used with CA.exe S2C 7 / 48 which call htonl()) */
export function ipv4ToUint32(ip: string): number {
  const [a, b, c, d] = parseIpv4Octets(ip);
  return (((a << 24) | (b << 16) | (c << 8) | d) >>> 0);
}

/** Network-byte-order u32 IPv4 (used with CA.exe S2C 20 GuildIcon IP which stores sin_addr directly without htonl()) */
export function ipv4ToUint32Net(ip: string): number {
  const [a, b, c, d] = parseIpv4Octets(ip);
  return (((d << 24) | (c << 16) | (b << 8) | a) >>> 0);
}

export function uint32ToIpv4(ip: number): string {
  return [
    (ip >>> 24) & 0xff,
    (ip >>> 16) & 0xff,
    (ip >>> 8) & 0xff,
    ip & 0xff,
  ].join(".");
}

function parsePortEnv(name: string, fallback: number, allowMinusOne = false): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return fallback;
  const port = Number(raw);
  const min = allowMinusOne ? -1 : 0;
  if (!Number.isInteger(port) || port < min || port > 65535) {
    throw new Error(`Invalid port in ${name}: "${raw}" (expected ${min}..65535)`);
  }
  return port;
}

function parseNonNegativeIntEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return fallback;
  const val = Number(raw);
  if (!Number.isInteger(val) || val < 0) {
    throw new Error(`Invalid non-negative integer in ${name}: "${raw}"`);
  }
  return val;
}

export function resolveChannelEntries(config: Pick<ServerConfig, "channelName" | "channelType" | "maxPlayersPerChannel" | "channels">): Required<ChannelConfigEntry>[] {
  if (config.channels && config.channels.length > 0) {
    return config.channels.map((c, idx) => ({
      name: c.name,
      chType: c.chType,
      maxUsers: c.maxUsers ?? config.maxPlayersPerChannel,
      channelKind: c.channelKind ?? 2,
      tabIndex: c.tabIndex ?? (idx === 0 ? 0 : 0),
    }));
  }
  return [
    {
      name: config.channelName,
      chType: config.channelType,
      maxUsers: config.maxPlayersPerChannel,
      channelKind: 2,
      tabIndex: 0,
    },
  ];
}

export function isLoopbackBindHost(host: string): boolean {
  const normalized = host.toLowerCase().replace(/^\[|\]$/g, "");
  return normalized === "127.0.0.1" || normalized === "::1" || normalized === "localhost";
}

export function assertAdminAccessConfig(config: Pick<ServerConfig, "adminPort" | "adminToken" | "bindHost">): void {
  if (config.adminPort < 0 || config.adminToken.trim() || isLoopbackBindHost(config.bindHost)) return;
  throw new Error(
    `BNB_ADMIN_TOKEN must be set before exposing the admin server on ${config.bindHost}; use a loopback bind for local-only development.`,
  );
}

export function loadConfig(overrides: Partial<ServerConfig> = {}): ServerConfig {
  const loginPort = overrides.loginPort ?? parsePortEnv("BNB_LOGIN_PORT", 27015);
  const gamePort = overrides.gamePort ?? parsePortEnv("BNB_GAME_PORT", 27020);
  const channelType =
    overrides.channelType ?? parseNonNegativeIntEnv("BNB_CHANNEL_TYPE", CHANNEL_TYPE.LADDER_SOLO);
  return {
    bindHost: overrides.bindHost ?? process.env.BNB_BIND_HOST ?? "0.0.0.0",
    publicIp: overrides.publicIp ?? process.env.BNB_PUBLIC_IP ?? "127.0.0.1",
    loginPort,
    gamePort,
    shopPort: overrides.shopPort ?? parsePortEnv("BNB_SHOP_PORT", 27025),
    guildIconPort: overrides.guildIconPort ?? parsePortEnv("BNB_GUILD_ICON_PORT", 27026),
    udpProbePort: overrides.udpProbePort ?? parsePortEnv("BNB_UDP_PROBE_PORT", loginPort + 1),
    udpRelayPort: overrides.udpRelayPort ?? parsePortEnv("BNB_UDP_RELAY_PORT", gamePort + 1),
    adminPort: overrides.adminPort ?? parsePortEnv("BNB_ADMIN_PORT", 8080, true),
    adminToken: overrides.adminToken ?? process.env.BNB_ADMIN_TOKEN ?? "",
    dbPath: overrides.dbPath ?? process.env.BNB_DB_PATH ?? "data/bnb_tw22.sqlite",
    autoRegister: overrides.autoRegister ?? process.env.BNB_AUTO_REGISTER !== "false",
    singleServerShopMode: overrides.singleServerShopMode ?? process.env.BNB_SINGLE_SHOP === "true",
    serverGroupName: overrides.serverGroupName ?? process.env.BNB_GROUP_NAME ?? "TW-BnB-v22",
    channelName: overrides.channelName ?? process.env.BNB_CHANNEL_NAME ?? "自由頻道 1",
    channelType,
    channels: overrides.channels,
    maxPlayersPerChannel: overrides.maxPlayersPerChannel ?? 500,
    idleSessionTimeoutMs:
      overrides.idleSessionTimeoutMs ?? parseNonNegativeIntEnv("BNB_IDLE_TIMEOUT_MS", 180_000),
  };
}
