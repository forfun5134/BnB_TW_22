import { CHANNEL_TYPE } from "./protocol/opcodes.ts";
import { decodeCP950, encodeCP950 } from "./protocol/cp950.ts";

export const DEFAULT_LOGIN_PORT = 3838;
export const DEFAULT_GAME_PORT = 27020;
export const DEFAULT_SHOP_PORT = 27025;
export const DEFAULT_GUILD_ICON_PORT = 27026;
export const DEFAULT_ADMIN_PORT = 8080;
export const DEFAULT_UDP_RELAY_PORT = DEFAULT_GAME_PORT + 1;

/** Server-side MTUDP resource policy defaults; MTUDP wire-format limits remain protocol-fixed. */
export const DEFAULT_UDP_PROTECTION = {
  maxFramesPerDatagram: 64,
  relayFramesPerSecond: 256,
  relayBurstFrames: 512,
  sourcePacketsPerSecond: 2_000,
  sourceBytesPerSecond: 4_194_304,
  sourceFramesPerSecond: 8_192,
  globalPacketsPerSecond: 10_000,
  globalBytesPerSecond: 33_554_432,
  globalFramesPerSecond: 100_000,
  endpointIdleTimeoutMs: 300_000,
} as const;
export const DEFAULT_MATCH_INIT_DELAY_MS = 250;
export const DEFAULT_PASSWORD_HASH_COST = 10;
// Local process-wide TCP resource policies; these are not protocol or official-service limits.
export const DEFAULT_MAX_TCP_SESSIONS = 2_048;
export const DEFAULT_MAX_TCP_QUEUED_BYTES = 64 * 1024 * 1024;
const MAX_TIMER_DELAY_MS = 2_147_483_647;
const MAX_TCP_SESSIONS = 65_535;
const MAX_TCP_QUEUED_BYTES = 1024 * 1024 * 1024;

export interface ChannelConfigEntry {
  name: string;
  chType: number;
  /** Local active channel-socket admission cap; also serialized to CA.exe's channel list. */
  maxUsers?: number;
  channelKind?: number;
  /** CA.exe channel-list tab index (0..3); multi-channel configs must declare it explicitly. */
  tabIndex?: number;
}

export interface ServerConfig {
  bindHost: string;
  publicIp: string; // IPv4 dotted quad advertised to clients in S2C 7 / 20 / 48 / 135
  loginPort: number;
  gamePort: number;
  shopPort: number;
  guildIconPort: number;
  udpProbePort: number; // loginPort + 1 by default; 0 means derive actual TCP + 1 after ephemeral TCP bind
  udpRelayPort: number; // gamePort + 1 by default; 0 means derive actual TCP + 1 after ephemeral TCP bind
  udpMaxFramesPerDatagram: number;
  udpRelayFramesPerSecond: number;
  udpRelayBurstFrames: number;
  udpSourcePacketsPerSecond: number;
  udpSourceBytesPerSecond: number;
  udpSourceFramesPerSecond: number;
  udpGlobalPacketsPerSecond: number;
  udpGlobalBytesPerSecond: number;
  udpGlobalFramesPerSecond: number;
  udpEndpointIdleTimeoutMs: number; // UDP endpoint inactivity lease; 0 disables expiry
  matchInitDelayMs: number;
  adminPort: number; // HTTP Admin Dashboard & GM API (-1 disables)
  adminToken: string; // Bearer token required when the Admin API is reachable beyond loopback
  dbPath: string;
  autoRegister: boolean;
  passwordHashCost: number;
  singleServerShopMode: boolean;
  serverGroupName: string;
  channelName: string;
  channelType: number;
  channels?: ChannelConfigEntry[];
  maxPlayersPerChannel: number;
  maxTcpSessions: number; // Process-wide active TCP session cap across all listeners
  maxTcpQueuedBytes: number; // Process-wide application write-queue budget
  idleSessionTimeoutMs: number; // Idle TCP connection timeout in ms (0 disables)
  seedDevelopmentData: boolean; // Seed published test users/coupons/catalog only when explicitly enabled
  qmarkEnabled: boolean; // TW feat 23 is disabled; default off
  qmarkTokenItemId: number | null; // Must be explicitly configured before enabling the unsupported feature
  qmarkRewardLucci: number;
  gachaponTokenItemId: number | null;
  basketTokenItemId: number | null;
  kartFinishLap: number | null; // Null disables client-reported Kart finishes until track rules are configured
  kartMinProgressIntervalMs: number;
  stageClearRespawnDelayMs: number;
  survivalRespawnDelayMs: number;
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
  if (!Number.isSafeInteger(val) || val < 0) {
    throw new Error(`Invalid non-negative integer in ${name}: "${raw}"`);
  }
  return val;
}

function resolveBoundedIntEnv(
  name: string,
  override: number | undefined,
  fallback: number,
  min: number,
  max: number,
): number {
  const raw = override === undefined ? process.env[name] : String(override);
  if (raw === undefined || raw.trim() === "") return fallback;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`Invalid integer in ${name}: "${raw}" (expected ${min}..${max})`);
  }
  return value;
}

function parseBooleanEnv(name: string, fallback: boolean): boolean {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return fallback;
  if (raw === "true") return true;
  if (raw === "false") return false;
  throw new Error(`Invalid boolean in ${name}: "${raw}" (expected true or false)`);
}

function parseNullablePositiveIntEnv(name: string): number | null {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return null;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 1 || value > 0xffff_ffff) {
    throw new Error(`Invalid positive integer in ${name}: "${raw}"`);
  }
  return value;
}

function parseChannelsEnv(): unknown {
  const raw = process.env.BNB_CHANNELS;
  if (raw === undefined || raw.trim() === "") return undefined;
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    throw new Error('Invalid JSON in BNB_CHANNELS (expected an array of channel objects)');
  }
}

function validateChannelEntries(input: unknown, maxPlayersPerChannel: number): Required<ChannelConfigEntry>[] {
  if (!Array.isArray(input) || input.length === 0 || input.length > 64) {
    throw new Error("channels must contain 1..64 entries");
  }
  const channels = input as unknown[];
  if (channels.length > 1 && channels.some((c) => !c || typeof c !== "object" || Array.isArray(c) || (c as Record<string, unknown>).tabIndex === undefined)) {
    throw new Error("Every entry in a multi-channel config must be an object with an explicit tabIndex (0..3)");
  }
  const names = new Set<string>();
  const encodedNames = new Set<string>();
  const validated = channels.map((raw, idx) => {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error(`Invalid channel object at index ${idx}`);
    const c = raw as ChannelConfigEntry;
    const name = typeof c.name === "string" ? c.name.trim() : "";
    const chType = c.chType;
    const maxUsers = c.maxUsers ?? maxPlayersPerChannel;
    const channelKind = c.channelKind ?? 2;
    const tabIndex = c.tabIndex === undefined ? 0 : c.tabIndex;
    if (!name || name.length > 64) throw new Error(`Invalid channel name at index ${idx}`);
    if (names.has(name)) throw new Error(`Duplicate channel name: ${name}`);
    names.add(name);

    const encodedName = encodeCP950(name);
    if (encodedName.byteLength > 31) {
      throw new Error(`Invalid channel name at index ${idx}: CP950 encoded name must be at most 31 bytes`);
    }
    const encodedKey = Array.from(encodedName).join(",");
    if (encodedNames.has(encodedKey)) {
      throw new Error(`Duplicate channel name after CP950 encoding: ${name}`);
    }
    encodedNames.add(encodedKey);

    if (!Number.isInteger(chType) || chType < 0 || chType > 255) throw new Error(`Invalid chType for channel ${name}`);
    if (!Number.isInteger(maxUsers) || maxUsers < 1 || maxUsers > 65535) throw new Error(`Invalid maxUsers for channel ${name}`);
    if (!Number.isInteger(channelKind) || channelKind < 0 || channelKind > 255) throw new Error(`Invalid channelKind for channel ${name}`);
    if (!Number.isInteger(tabIndex) || tabIndex < 0 || tabIndex > 3) throw new Error(`Invalid tabIndex for channel ${name} (expected 0..3)`);
    return { name, chType, maxUsers, channelKind, tabIndex };
  });

  for (let idx = 0; idx < validated.length; idx++) {
    const name = validated[idx]!.name;
    if (decodeCP950(encodeCP950(name)) !== name) {
      throw new Error(`Invalid channel name at index ${idx}: contains characters not representable in CP950`);
    }
  }
  return validated;
}

export function resolveChannelEntries(config: Pick<ServerConfig, "channelName" | "channelType" | "maxPlayersPerChannel" | "channels">): Required<ChannelConfigEntry>[] {
  if (config.channels && config.channels.length > 0) {
    return validateChannelEntries(config.channels, config.maxPlayersPerChannel);
  }
  return validateChannelEntries(
    [
      {
        name: config.channelName,
        chType: config.channelType,
        maxUsers: config.maxPlayersPerChannel,
        channelKind: 2,
        tabIndex: 0,
      },
    ],
    config.maxPlayersPerChannel,
  );
}

/** Native C2S 5 normalizes NORMAL (18) to LADDER_SOLO (10) before indexing a type group. */
export function normalizeC2S5ChannelType(chType: number): number {
  return chType === CHANNEL_TYPE.NORMAL ? CHANNEL_TYPE.LADDER_SOLO : chType;
}

/** Return the zero-based C2S 5 channel ordinal for a configured entry, or null when invalid. */
export function getC2S5ChannelIndex(
  channels: ReadonlyArray<Pick<ChannelConfigEntry, "chType">>,
  entryIndex: number,
): number | null {
  const entry = channels[entryIndex];
  if (!entry || !Number.isSafeInteger(entryIndex) || entryIndex < 0) return null;
  const wireType = normalizeC2S5ChannelType(entry.chType);
  let ordinal = 0;
  for (let i = 0; i < entryIndex; i++) {
    if (normalizeC2S5ChannelType(channels[i]!.chType) === wireType) ordinal++;
  }
  return ordinal;
}

export function isLoopbackBindHost(host: string): boolean {
  const normalized = host.toLowerCase().replace(/^\[|\]$/g, "");
  return normalized === "127.0.0.1" || normalized === "::1" || normalized === "localhost";
}

const MIN_PUBLIC_ADMIN_TOKEN_LENGTH = 32;

export function assertAdminAccessConfig(config: Pick<ServerConfig, "adminPort" | "adminToken" | "bindHost">): void {
  if (config.adminPort < 0 || isLoopbackBindHost(config.bindHost)) return;
  const token = config.adminToken.trim();
  // RFC 6750 b64token grammar permits Base64 padding only in a trailing run.
  const isBearerToken = /^[A-Za-z0-9._~+/-]+=*$/.test(token);
  if (!isBearerToken || token.length < MIN_PUBLIC_ADMIN_TOKEN_LENGTH) {
    throw new Error(
      `BNB_ADMIN_TOKEN must contain at least ${MIN_PUBLIC_ADMIN_TOKEN_LENGTH} valid Bearer-token characters before exposing the admin server on ${config.bindHost}; use a loopback bind for local-only development.`,
    );
  }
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
  const udpMaxFramesPerDatagram = resolveBoundedIntEnv(
    "BNB_UDP_MAX_FRAMES_PER_DATAGRAM",
    overrides.udpMaxFramesPerDatagram,
    DEFAULT_UDP_PROTECTION.maxFramesPerDatagram,
    1,
    255,
  );
  const udpRelayFramesPerSecond = resolveBoundedIntEnv(
    "BNB_UDP_RELAY_FRAMES_PER_SECOND",
    overrides.udpRelayFramesPerSecond,
    DEFAULT_UDP_PROTECTION.relayFramesPerSecond,
    0,
    1_000_000_000,
  );
  const udpRelayBurstFrames = resolveBoundedIntEnv(
    "BNB_UDP_RELAY_BURST_FRAMES",
    overrides.udpRelayBurstFrames,
    DEFAULT_UDP_PROTECTION.relayBurstFrames,
    0,
    1_000_000_000,
  );
  if ((udpRelayFramesPerSecond === 0) !== (udpRelayBurstFrames === 0)) {
    throw new Error("BNB_UDP_RELAY_FRAMES_PER_SECOND and BNB_UDP_RELAY_BURST_FRAMES must both be zero or both be positive");
  }
  const udpSourcePacketsPerSecond = resolveBoundedIntEnv(
    "BNB_UDP_SOURCE_PACKETS_PER_SECOND",
    overrides.udpSourcePacketsPerSecond,
    DEFAULT_UDP_PROTECTION.sourcePacketsPerSecond,
    0,
    1_000_000_000,
  );
  const udpSourceBytesPerSecond = resolveBoundedIntEnv(
    "BNB_UDP_SOURCE_BYTES_PER_SECOND",
    overrides.udpSourceBytesPerSecond,
    DEFAULT_UDP_PROTECTION.sourceBytesPerSecond,
    0,
    1_000_000_000,
  );
  const udpSourceFramesPerSecond = resolveBoundedIntEnv(
    "BNB_UDP_SOURCE_FRAMES_PER_SECOND",
    overrides.udpSourceFramesPerSecond,
    DEFAULT_UDP_PROTECTION.sourceFramesPerSecond,
    0,
    1_000_000_000,
  );
  const udpGlobalPacketsPerSecond = resolveBoundedIntEnv(
    "BNB_UDP_GLOBAL_PACKETS_PER_SECOND",
    overrides.udpGlobalPacketsPerSecond,
    DEFAULT_UDP_PROTECTION.globalPacketsPerSecond,
    0,
    1_000_000_000,
  );
  const udpGlobalBytesPerSecond = resolveBoundedIntEnv(
    "BNB_UDP_GLOBAL_BYTES_PER_SECOND",
    overrides.udpGlobalBytesPerSecond,
    DEFAULT_UDP_PROTECTION.globalBytesPerSecond,
    0,
    1_000_000_000,
  );
  const udpGlobalFramesPerSecond = resolveBoundedIntEnv(
    "BNB_UDP_GLOBAL_FRAMES_PER_SECOND",
    overrides.udpGlobalFramesPerSecond,
    DEFAULT_UDP_PROTECTION.globalFramesPerSecond,
    0,
    1_000_000_000,
  );
  const udpEndpointIdleTimeoutMs = resolveBoundedIntEnv(
    "BNB_UDP_ENDPOINT_IDLE_TIMEOUT_MS",
    overrides.udpEndpointIdleTimeoutMs,
    DEFAULT_UDP_PROTECTION.endpointIdleTimeoutMs,
    0,
    2_147_483_647,
  );
  const matchInitDelayMs = resolveBoundedIntEnv(
    "BNB_MATCH_INIT_DELAY_MS",
    overrides.matchInitDelayMs,
    DEFAULT_MATCH_INIT_DELAY_MS,
    0,
    MAX_TIMER_DELAY_MS,
  );
  const idleSessionTimeoutMs = resolveBoundedIntEnv(
    "BNB_IDLE_TIMEOUT_MS",
    overrides.idleSessionTimeoutMs,
    180_000,
    0,
    MAX_TIMER_DELAY_MS,
  );
  const maxTcpSessions = resolveBoundedIntEnv(
    "BNB_MAX_TCP_SESSIONS",
    overrides.maxTcpSessions,
    DEFAULT_MAX_TCP_SESSIONS,
    1,
    MAX_TCP_SESSIONS,
  );
  const maxTcpQueuedBytes = resolveBoundedIntEnv(
    "BNB_MAX_TCP_QUEUED_BYTES",
    overrides.maxTcpQueuedBytes,
    DEFAULT_MAX_TCP_QUEUED_BYTES,
    0,
    MAX_TCP_QUEUED_BYTES,
  );
  const kartMinProgressIntervalMs = resolveBoundedIntEnv(
    "BNB_KART_MIN_PROGRESS_INTERVAL_MS",
    overrides.kartMinProgressIntervalMs,
    1_000,
    1,
    MAX_TIMER_DELAY_MS,
  );
  const stageClearRespawnDelayMs = resolveBoundedIntEnv(
    "BNB_STAGE_CLEAR_RESPAWN_DELAY_MS",
    overrides.stageClearRespawnDelayMs,
    3_000,
    0,
    MAX_TIMER_DELAY_MS,
  );
  const survivalRespawnDelayMs = resolveBoundedIntEnv(
    "BNB_SURVIVAL_RESPAWN_DELAY_MS",
    overrides.survivalRespawnDelayMs,
    1_000,
    0,
    MAX_TIMER_DELAY_MS,
  );
  const passwordHashCost = resolveBoundedIntEnv(
    "BNB_PASSWORD_HASH_COST",
    overrides.passwordHashCost,
    DEFAULT_PASSWORD_HASH_COST,
    10,
    15,
  );
  // CA.exe always derives these UDP destinations as TCP + 1; no override can make 65535 usable.
  if (loginPort === 65535) {
    throw new Error('Invalid port in BNB_LOGIN_PORT: "65535" (CA.exe requires a valid BNB_LOGIN_PORT + 1 UDP port)');
  }
  if (gamePort === 65535) {
    throw new Error('Invalid port in BNB_GAME_PORT: "65535" (CA.exe requires a valid BNB_GAME_PORT + 1 UDP port)');
  }
  const channelType = resolveBoundedIntEnv(
    "BNB_CHANNEL_TYPE",
    overrides.channelType,
    CHANNEL_TYPE.LADDER_SOLO,
    0,
    255,
  );
  const maxPlayersPerChannel = overrides.maxPlayersPerChannel ?? 500;
  if (!Number.isSafeInteger(maxPlayersPerChannel) || maxPlayersPerChannel < 1 || maxPlayersPerChannel > 65535) {
    throw new Error("maxPlayersPerChannel must be an integer in 1..65535");
  }
  const channelName = overrides.channelName ?? process.env.BNB_CHANNEL_NAME ?? "自由頻道 1";
  const rawChannels = overrides.channels ?? parseChannelsEnv();
  const hasConfiguredChannels = rawChannels !== undefined && !(Array.isArray(rawChannels) && rawChannels.length === 0);
  if (!hasConfiguredChannels) {
    validateChannelEntries(
      [{ name: channelName, chType: channelType, maxUsers: maxPlayersPerChannel, channelKind: 2, tabIndex: 0 }],
      maxPlayersPerChannel,
    );
  }
  const channels = hasConfiguredChannels
    ? validateChannelEntries(rawChannels, maxPlayersPerChannel)
    : (rawChannels as ChannelConfigEntry[] | undefined);
  const qmarkEnabled = overrides.qmarkEnabled ?? parseBooleanEnv("BNB_QMARK_ENABLED", false);
  const qmarkTokenItemId =
    overrides.qmarkTokenItemId !== undefined
      ? overrides.qmarkTokenItemId
      : parseNullablePositiveIntEnv("BNB_QMARK_TOKEN_ITEM_ID");
  const qmarkRewardLucci = overrides.qmarkRewardLucci ?? parseNonNegativeIntEnv("BNB_QMARK_REWARD_LUCCI", 2500);
  const gachaponTokenItemId =
    overrides.gachaponTokenItemId !== undefined
      ? overrides.gachaponTokenItemId
      : parseNullablePositiveIntEnv("BNB_GACHAPON_TOKEN_ITEM_ID");
  const basketTokenItemId =
    overrides.basketTokenItemId !== undefined
      ? overrides.basketTokenItemId
      : parseNullablePositiveIntEnv("BNB_BASKET_TOKEN_ITEM_ID");
  if (qmarkTokenItemId !== null && (!Number.isInteger(qmarkTokenItemId) || qmarkTokenItemId < 1 || qmarkTokenItemId > 0xffff_ffff)) {
    throw new Error("qmarkTokenItemId must be null or an integer in 1..4294967295");
  }
  if (!Number.isInteger(qmarkRewardLucci) || qmarkRewardLucci < 0 || qmarkRewardLucci > 3_000_000) {
    throw new Error("qmarkRewardLucci must be an integer in 0..3000000");
  }
  if (qmarkEnabled && (qmarkTokenItemId === null || qmarkRewardLucci === 0)) {
    throw new Error("QMark requires an explicit token item ID and a positive reward before it can be enabled");
  }
  for (const [name, itemId] of [["gachaponTokenItemId", gachaponTokenItemId], ["basketTokenItemId", basketTokenItemId]] as const) {
    if (itemId !== null && (!Number.isInteger(itemId) || itemId < 1 || itemId > 0xffff_ffff)) {
      throw new Error(`${name} must be null or an integer in 1..4294967295`);
    }
  }
  const publicIp = overrides.publicIp ?? process.env.BNB_PUBLIC_IP ?? "127.0.0.1";
  try {
    ipv4ToUint32(publicIp);
  } catch {
    throw new Error(`BNB_PUBLIC_IP must be an IPv4 dotted quad, got "${publicIp}"`);
  }
  return {
    bindHost: overrides.bindHost ?? process.env.BNB_BIND_HOST ?? "0.0.0.0",
    publicIp,
    loginPort,
    gamePort,
    shopPort: resolvePort("BNB_SHOP_PORT", overrides.shopPort, DEFAULT_SHOP_PORT),
    guildIconPort: resolvePort("BNB_GUILD_ICON_PORT", overrides.guildIconPort, DEFAULT_GUILD_ICON_PORT),
    udpProbePort,
    udpRelayPort,
    udpMaxFramesPerDatagram,
    udpRelayFramesPerSecond,
    udpRelayBurstFrames,
    udpSourcePacketsPerSecond,
    udpSourceBytesPerSecond,
    udpSourceFramesPerSecond,
    udpGlobalPacketsPerSecond,
    udpGlobalBytesPerSecond,
    udpGlobalFramesPerSecond,
    udpEndpointIdleTimeoutMs,
    matchInitDelayMs,
    adminPort: resolvePort("BNB_ADMIN_PORT", overrides.adminPort, DEFAULT_ADMIN_PORT, true),
    adminToken: overrides.adminToken ?? process.env.BNB_ADMIN_TOKEN ?? "",
    dbPath: overrides.dbPath ?? process.env.BNB_DB_PATH ?? "data/bnb_tw22.sqlite",
    autoRegister: overrides.autoRegister ?? parseBooleanEnv("BNB_AUTO_REGISTER", true),
    passwordHashCost,
    singleServerShopMode: overrides.singleServerShopMode ?? parseBooleanEnv("BNB_SINGLE_SHOP", false),
    serverGroupName: overrides.serverGroupName ?? process.env.BNB_GROUP_NAME ?? "TW-BnB-v22",
    channelName,
    channelType,
    channels,
    maxPlayersPerChannel,
    maxTcpSessions,
    maxTcpQueuedBytes,
    idleSessionTimeoutMs,
    seedDevelopmentData: overrides.seedDevelopmentData ?? parseBooleanEnv("BNB_SEED_DEV_DATA", false),
    qmarkEnabled,
    qmarkTokenItemId,
    qmarkRewardLucci,
    gachaponTokenItemId,
    basketTokenItemId,
    kartFinishLap: (() => {
      if (overrides.kartFinishLap !== undefined) {
        if (overrides.kartFinishLap === null) return null;
        if (!Number.isInteger(overrides.kartFinishLap) || overrides.kartFinishLap < 1 || overrides.kartFinishLap > 50) {
          throw new Error("kartFinishLap must be null or an integer in 1..50");
        }
        return overrides.kartFinishLap;
      }
      const raw = process.env.BNB_KART_FINISH_LAP;
      if (raw === undefined || raw.trim() === "") return null;
      const lap = Number(raw);
      if (!Number.isInteger(lap) || lap < 1 || lap > 50) throw new Error(`Invalid BNB_KART_FINISH_LAP: "${raw}" (expected 1..50)`);
      return lap;
    })(),
    kartMinProgressIntervalMs,
    stageClearRespawnDelayMs,
    survivalRespawnDelayMs,
  };
}
