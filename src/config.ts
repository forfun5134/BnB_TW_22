import { CHANNEL_TYPE } from "./protocol/opcodes.ts";

export const DEFAULT_LOGIN_PORT = 3838;
export const DEFAULT_GAME_PORT = 27020;
export const DEFAULT_SHOP_PORT = 27025;
export const DEFAULT_GUILD_ICON_PORT = 27026;
export const DEFAULT_ADMIN_PORT = 8080;
export const DEFAULT_UDP_RELAY_PORT = DEFAULT_GAME_PORT + 1;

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
  udpProbePort: number; // loginPort + 1 by default; 0 when loginPort is 0 unless explicitly overridden
  udpRelayPort: number; // gamePort + 1 by default; 0 when gamePort is 0 unless explicitly overridden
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

function validatePort(name: string, port: number, allowMinusOne = false): number {
  const min = allowMinusOne ? -1 : 0;
  if (!Number.isInteger(port) || port < min || port > 65535) {
    throw new Error(`Invalid port in ${name}: "${port}" (expected ${min}..65535)`);
  }
  return port;
}

function parsePortEnv(name: string, fallback: number, allowMinusOne = false): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return validatePort(name, fallback, allowMinusOne);
  const port = Number(raw);
  const min = allowMinusOne ? -1 : 0;
  if (!Number.isInteger(port) || port < min || port > 65535) {
    throw new Error(`Invalid port in ${name}: "${raw}" (expected ${min}..65535)`);
  }
  return port;
}

function resolvePort(
  name: string,
  override: number | undefined,
  fallback: number,
  allowMinusOne = false,
): number {
  return override === undefined
    ? parsePortEnv(name, fallback, allowMinusOne)
    : validatePort(name, override, allowMinusOne);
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
  const loginPort = resolvePort("BNB_LOGIN_PORT", overrides.loginPort, DEFAULT_LOGIN_PORT);
  const gamePort = resolvePort("BNB_GAME_PORT", overrides.gamePort, DEFAULT_GAME_PORT);
  const udpProbePort = resolvePort(
    "BNB_UDP_PROBE_PORT",
    overrides.udpProbePort,
    loginPort === 0 ? 0 : loginPort + 1,
  );
  const udpRelayPort = resolvePort(
    "BNB_UDP_RELAY_PORT",
    overrides.udpRelayPort,
    gamePort === 0 ? 0 : gamePort + 1,
  );
  // CA.exe always derives these UDP destinations as TCP + 1; no override can make 65535 usable.
  if (loginPort === 65535) {
    throw new Error('Invalid port in BNB_LOGIN_PORT: "65535" (CA.exe requires a valid BNB_LOGIN_PORT + 1 UDP port)');
  }
  if (gamePort === 65535) {
    throw new Error('Invalid port in BNB_GAME_PORT: "65535" (CA.exe requires a valid BNB_GAME_PORT + 1 UDP port)');
  }
  const channelType =
    overrides.channelType ?? parseNonNegativeIntEnv("BNB_CHANNEL_TYPE", CHANNEL_TYPE.LADDER_SOLO);
  return {
    bindHost: overrides.bindHost ?? process.env.BNB_BIND_HOST ?? "0.0.0.0",
    publicIp: overrides.publicIp ?? process.env.BNB_PUBLIC_IP ?? "127.0.0.1",
    loginPort,
    gamePort,
    shopPort: resolvePort("BNB_SHOP_PORT", overrides.shopPort, DEFAULT_SHOP_PORT),
    guildIconPort: resolvePort("BNB_GUILD_ICON_PORT", overrides.guildIconPort, DEFAULT_GUILD_ICON_PORT),
    udpProbePort,
    udpRelayPort,
    adminPort: resolvePort("BNB_ADMIN_PORT", overrides.adminPort, DEFAULT_ADMIN_PORT, true),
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
