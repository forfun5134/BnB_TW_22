import { CHANNEL_TYPE, SURVIVAL_DEFAULT_LIVES } from "./protocol/opcodes.ts";
import { decodeCP950, encodeCP950 } from "./protocol/cp950.ts";
import { parseFieldEncryptionKey } from "./db/fieldCrypto.ts";
import { MAX_CHANNEL_ENTRIES, MAX_CHANNEL_NAME_CHARS } from "./limits";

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
  endpointRebindIdleMs: 10_000,
  maxTrackedSources: 4_096,
  bucketBurstSeconds: 2,
  endpointSweepMs: 0,
  endpointSweepMinMs: 250,
  endpointSweepMaxMs: 30_000,
} as const;
/** Raw S2C 135 relay_mode byte. Unverified semantics; 0 is the value this server has always sent. */
export const DEFAULT_UDP_RELAY_MODE = 0;
/**
 * CA.exe `CUDPPeerClient::sub_5EC0A2` stores `1000 * relay_mode` into a 16-bit peer field (`*(WORD*)`), so any mode
 * above 65 wraps modulo 65536 (for example 66 becomes 464 ms). 65 is the largest value whose product fits in u16.
 */
export const UDP_RELAY_MODE_MAX = 65;
export const DEFAULT_MATCH_INIT_DELAY_MS = 250;
export const DEFAULT_PASSWORD_HASH_COST = 10;

/**
 * Economy and progression policy. Every default equals the value this server has always used, so an unset
 * environment behaves exactly as before. These are local operator policies, not official CA.exe/server rules.
 */
export interface EconomyPolicy {
  maxLucci: number; // Lucci ceiling enforced on every persisted credit (BNB_MAX_LUCCI)
  starterCash: number; // Cash granted to a newly registered account (BNB_STARTER_CASH)
  starterLucci: number; // Lucci granted to each newly created character (BNB_STARTER_LUCCI)
  cashToLucciRate: number; // Lucci per 1 Cash in C2S 329 exchange (BNB_CASH_TO_LUCCI_RATE)
  noTokenDrawLucci: number; // Lucci charged per gacha/basket draw without a token item (BNB_NO_TOKEN_DRAW_LUCCI)
  sellPriceFloor: number; // Minimum Lucci paid when reselling an item (BNB_SELL_PRICE_FLOOR)
  sellPriceFallback: number; // Resell base value when the catalog has no positive price (BNB_SELL_PRICE_FALLBACK)
  maxMemosPerCharacter: number; // Memo box capacity per character (BNB_MAX_MEMOS_PER_CHARACTER, 1..200)
  maxInventoryItemsPerCharacter: number; // Bag rows per character (BNB_MAX_INVENTORY_ITEMS_PER_CHARACTER, 1..400; 400 is the S2C 194 frame-safe ceiling)
  defaultItemPeriodDays: number; // Validity for an item missing from the shop catalog and for `/grant` without days (BNB_DEFAULT_ITEM_PERIOD_DAYS, 1..3650)
  starterItemPeriodDays: number; // Validity of the starter needle item granted to each new character (BNB_STARTER_ITEM_PERIOD_DAYS, 1..3650)
  starterCouponExpiryDays: number; // Expiry of the starter coupons seeded when the database is first created (BNB_STARTER_COUPON_EXPIRY_DAYS, 1..3650)
  expPerLevel: number; // EXP per character level (BNB_EXP_PER_LEVEL)
  matchRewards: {
    winLucci: number;
    drawLucci: number;
    lossLucci: number;
    winExp: number;
    drawExp: number;
    lossExp: number;
  }; // BNB_MATCH_REWARDS="winLucci,drawLucci,lossLucci,winExp,drawExp,lossExp"
}

export const DEFAULT_ECONOMY_POLICY: EconomyPolicy = {
  maxLucci: 3_000_000,
  starterCash: 10_000,
  starterLucci: 100_000,
  cashToLucciRate: 100,
  noTokenDrawLucci: 1_000,
  sellPriceFloor: 100,
  sellPriceFallback: 500,
  maxMemosPerCharacter: 20,
  maxInventoryItemsPerCharacter: 400,
  defaultItemPeriodDays: 30,
  starterItemPeriodDays: 365,
  starterCouponExpiryDays: 365,
  expPerLevel: 1_000,
  matchRewards: { winLucci: 300, drawLucci: 150, lossLucci: 75, winExp: 200, drawExp: 100, lossExp: 50 },
};

const ECONOMY_INT_MAX = 2_147_483_647;

export function resolveEconomyPolicy(env: Record<string, string | undefined> = process.env): EconomyPolicy {
  const int = (name: string, fallback: number, min: number, max: number): number => {
    const raw = env[name];
    if (raw === undefined || raw.trim() === "") return fallback;
    const value = /^\d+$/.test(raw.trim()) ? Number(raw.trim()) : Number.NaN;
    if (!Number.isSafeInteger(value) || value < min || value > max) {
      throw new Error(`Invalid integer in ${name}: "${raw}" (expected ${min}..${max})`);
    }
    return value;
  };
  const maxLucci = int("BNB_MAX_LUCCI", DEFAULT_ECONOMY_POLICY.maxLucci, 1, ECONOMY_INT_MAX);
  const starterLucci = int("BNB_STARTER_LUCCI", DEFAULT_ECONOMY_POLICY.starterLucci, 0, maxLucci);
  const starterCash = int("BNB_STARTER_CASH", DEFAULT_ECONOMY_POLICY.starterCash, 0, 0xffff_ffff);
  const cashToLucciRate = int("BNB_CASH_TO_LUCCI_RATE", DEFAULT_ECONOMY_POLICY.cashToLucciRate, 1, 10_000);
  const noTokenDrawLucci = int("BNB_NO_TOKEN_DRAW_LUCCI", DEFAULT_ECONOMY_POLICY.noTokenDrawLucci, 0, maxLucci);
  const sellPriceFloor = int("BNB_SELL_PRICE_FLOOR", DEFAULT_ECONOMY_POLICY.sellPriceFloor, 0, maxLucci);
  const sellPriceFallback = int("BNB_SELL_PRICE_FALLBACK", DEFAULT_ECONOMY_POLICY.sellPriceFallback, 0, maxLucci);
  const maxMemosPerCharacter = int("BNB_MAX_MEMOS_PER_CHARACTER", DEFAULT_ECONOMY_POLICY.maxMemosPerCharacter, 1, 200);
  const maxInventoryItemsPerCharacter = int(
    "BNB_MAX_INVENTORY_ITEMS_PER_CHARACTER",
    DEFAULT_ECONOMY_POLICY.maxInventoryItemsPerCharacter,
    1,
    400,
  );
  const defaultItemPeriodDays = int("BNB_DEFAULT_ITEM_PERIOD_DAYS", DEFAULT_ECONOMY_POLICY.defaultItemPeriodDays, 1, 3650);
  const starterItemPeriodDays = int("BNB_STARTER_ITEM_PERIOD_DAYS", DEFAULT_ECONOMY_POLICY.starterItemPeriodDays, 1, 3650);
  const starterCouponExpiryDays = int("BNB_STARTER_COUPON_EXPIRY_DAYS", DEFAULT_ECONOMY_POLICY.starterCouponExpiryDays, 1, 3650);
  const expPerLevel = int("BNB_EXP_PER_LEVEL", DEFAULT_ECONOMY_POLICY.expPerLevel, 1, 1_000_000);
  let matchRewards = DEFAULT_ECONOMY_POLICY.matchRewards;
  const rawRewards = env.BNB_MATCH_REWARDS;
  if (rawRewards !== undefined && rawRewards.trim() !== "") {
    const parts = rawRewards.split(",").map((part) => part.trim());
    const values = parts.map((part) => (/^\d+$/.test(part) ? Number(part) : Number.NaN));
    if (values.length !== 6 || values.some((v) => !Number.isSafeInteger(v) || v < 0 || v > maxLucci)) {
      throw new Error(
        `Invalid BNB_MATCH_REWARDS: "${rawRewards}" (expected six integers winLucci,drawLucci,lossLucci,winExp,drawExp,lossExp, each 0..${maxLucci})`,
      );
    }
    matchRewards = {
      winLucci: values[0]!,
      drawLucci: values[1]!,
      lossLucci: values[2]!,
      winExp: values[3]!,
      drawExp: values[4]!,
      lossExp: values[5]!,
    };
  }
  return {
    maxLucci,
    starterCash,
    starterLucci,
    cashToLucciRate,
    noTokenDrawLucci,
    sellPriceFloor,
    sellPriceFallback,
    maxMemosPerCharacter,
    maxInventoryItemsPerCharacter,
    defaultItemPeriodDays,
    starterItemPeriodDays,
    starterCouponExpiryDays,
    expPerLevel,
    matchRewards,
  };
}
// Local process-wide TCP resource policies; these are not protocol or official-service limits.
export const DEFAULT_MAX_TCP_SESSIONS = 2_048;
/** Per-source-IP active TCP sessions across all listeners; 0 disables the per-IP cap. Sized for NAT/internet-cafe play. */
export const DEFAULT_MAX_TCP_SESSIONS_PER_IP = 256;
export const DEFAULT_MAX_TCP_QUEUED_BYTES = 64 * 1024 * 1024;
/** Per-session unsent-write budget; equals the former MAX_QUEUED_TCP_WRITE_BYTES_PER_SESSION constant. */
export const DEFAULT_MAX_SESSION_QUEUED_BYTES = 1_048_576;
/** Former hard-coded per-call ceiling of the admin /api/grant Lucci and Cash deltas. */
export const DEFAULT_ADMIN_MAX_GRANT_DELTA = 100_000_000;

/** Former hard-coded hourly purge cadence. */
export const DEFAULT_RETENTION_SWEEP_INTERVAL_MS = 60 * 60 * 1000;
export const DEFAULT_MAX_UNVERIFIED_RABBIT_IDS_PER_ROOM = 512;
/** Initial lives per player in Survival mode (server policy default; the client-side source is not verified, see server/docs/OPEN_ITEMS.md). */
export const DEFAULT_SURVIVAL_DEFAULT_LIVES = SURVIVAL_DEFAULT_LIVES;
export const MAX_TIMER_DELAY_MS = 2_147_483_647;
const MAX_TCP_SESSIONS = 65_535;
/** Upper bound for record-retention windows (10 years); 0 keeps records forever. */
const MAX_RECORD_RETENTION_DAYS_CONFIG = 3_650;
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
  economy: EconomyPolicy;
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
  udpEndpointRebindIdleMs: number; // Idle time before a same-host NAT port migration is accepted; 0 disables
  udpRelayMode: number; // Raw S2C 135 relay_mode byte, 0..65 (client stores 1000 x mode in a u16); meaning unverified
  udpMaxTrackedSources: number; // Per-source-IP rate-limit buckets retained (LRU); 1..1000000
  udpBucketBurstSeconds: number; // Token-bucket burst capacity in seconds of rate; 1..60 (default 2)
  udpEndpointSweepMs: number; // Endpoint lease sweep interval; 0 = automatic (idle/4 clamped to [min, max])
  udpEndpointSweepMinMs: number; // Lower clamp for automatic sweep cadence (100..3600000, default 250)
  udpEndpointSweepMaxMs: number; // Upper clamp for automatic sweep cadence (100..3600000, default 30000; >= min)
  passwordRecoveryEnabled: boolean; // Legacy C2S 60/61 recovery returns the temporary password to the client; false disables it
  rateLimits: RateLimitPolicy; // Per-IP / per-account / per-session abuse limits (rate-limit env family)
  rateLimitWindows: RateLimitWindowPolicy; // Window length for each abuse-limit family (window env family, 1000..86400000 ms)
  maxSessionQueuedBytes: number; // Per-TCP-session unsent-write budget (BNB_MAX_TCP_QUEUED_BYTES_PER_SESSION, 65536..67108864)
  retentionSweepIntervalMs: number; // How often record-retention purges run (BNB_RETENTION_SWEEP_INTERVAL_MS, 60000..86400000)
  maxUnverifiedRabbitIdsPerRoom: number; // Cosmetic C2S 119 holder-tracking IDs per room (BNB_MAX_UNVERIFIED_RABBIT_IDS_PER_ROOM, 16..4096)
  fieldEncryptionRequired: boolean; // true: startup fails unless BNB_FIELD_ENCRYPTION_KEY is set (BNB_FIELD_ENCRYPTION_REQUIRED)
  adminMaxBodyBytes: number; // Admin API request body cap in bytes (BNB_ADMIN_MAX_BODY_BYTES, 4096..16777216)
  maxRateLimitBuckets: number; // Process-wide cap on live rate-limit keys (BNB_MAX_RATE_LIMIT_BUCKETS, 1024..1000000)
  tokenTtlMs: number; // Channel-entry token lifetime in ms (BNB_TOKEN_TTL_MS, 10000..3600000)
  socialRequestTtlMs: number; // Pending exchange / couple request lifetime in ms (BNB_SOCIAL_REQUEST_TTL_MS, 5000..3600000)
  pendingForceLoginTtlMs: number; // Duplicate-login force-kick grant lifetime in ms (BNB_PENDING_FORCE_LOGIN_TTL_MS, 5000..300000)
  udpLegacyIpPortRelay: boolean; // Accept the unverified [u32 dst_ip][u32 dst_port] relay header (default false)
  matchInitDelayMs: number;
  adminPort: number; // HTTP Admin Dashboard & GM API (-1 disables)
  adminToken: string; // Bearer token required when the Admin API is reachable beyond loopback
  adminTlsCertFile: string; // Optional PEM certificate for HTTPS Admin; must be paired with adminTlsKeyFile
  adminTlsKeyFile: string; // Optional PEM private key for HTTPS Admin; must be paired with adminTlsCertFile
  dbPath: string;
  /** Master switch for automatic and in-client account creation; existing accounts remain usable when false. */
  registrationEnabled: boolean;
  autoRegister: boolean;
  emitMultiSvr: boolean;
  passwordHashCost: number;
  fieldEncryptionKey: string; // 64 hex chars or "" (disabled); seals accounts.ssn/email at rest
  singleServerShopMode: boolean;
  serverGroupName: string;
  channelName: string;
  channelType: number;
  channels?: ChannelConfigEntry[];
  maxPlayersPerChannel: number;
  maxTcpSessions: number; // Process-wide active TCP session cap across all listeners
  maxTcpSessionsPerIp: number; // Active TCP sessions per remote IP across all listeners; 0 = disabled
  memoRetentionDays: number; // Delete memos older than N days; 0 = keep forever (default, no operator policy assumed)
  reportRetentionDays: number; // Delete player reports older than N days; 0 = keep forever
  matchHistoryRetentionDays: number; // Delete match-history rows older than N days; 0 = keep forever
  adminAuditRetentionDays: number; // Delete admin audit rows older than N days; 0 = keep forever (BNB_ADMIN_AUDIT_RETENTION_DAYS)
  adminAuditIpMode: "full" | "masked"; // full: store the remote address; masked: keep /24 (IPv4) or /48 (IPv6) only (BNB_ADMIN_AUDIT_IP_MODE)
  adminMaxGrantDelta: number; // Largest |deltaLucci| or |deltaCash| one admin /api/grant call may apply (BNB_ADMIN_MAX_GRANT_DELTA, 1..4294967295)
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
  roomTimers: {
    matchReturnDelayMs: number; // BNB_MATCH_RETURN_DELAY_MS
    voteKickTimeoutMs: number; // BNB_VOTE_KICK_TIMEOUT_MS
    roundTimeSec: number; // BNB_ROUND_TIME_SEC (0 disables the round timer)
    suddenDeathSec: number; // BNB_SUDDEN_DEATH_SEC
    timebombFuseMs: number; // BNB_TIMEBOMB_FUSE_MS
    hostIdleWarnDelayMs: number; // BNB_HOST_IDLE_WARN_MS
    hostIdleGraceMs: number; // BNB_HOST_IDLE_GRACE_MS
  };
  survivalRespawnDelayMs: number;
  survivalDefaultLives: number; // BNB_SURVIVAL_DEFAULT_LIVES, 1..99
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

/** Decimal digits only (optional leading minus). `Number()` would also accept "1e3", "0x10", and "0b1", which the docs do not promise. Returns NaN for anything else. */
function parseDecimalInteger(raw: string): number {
  const text = raw.trim();
  return /^-?\d+$/.test(text) ? Number(text) : Number.NaN;
}

function parsePortEnv(name: string, fallback: number, allowMinusOne = false): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return validatePort(name, fallback, allowMinusOne);
  const port = parseDecimalInteger(raw);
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
  const val = parseDecimalInteger(raw);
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
  const value = parseDecimalInteger(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`Invalid integer in ${name}: "${raw}" (expected ${min}..${max})`);
  }
  return value;
}

function parseAdminAuditIpModeEnv(name: string): "full" | "masked" {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return "full";
  if (raw === "full" || raw === "masked") return raw;
  throw new Error(`Invalid value in ${name}: "${raw}" (expected full or masked)`);
}

/** Text setting: a blank value (including whitespace only) means unset, the same as for the numeric and boolean parsers. */
function envText(name: string, fallback: string): string {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return fallback;
  return raw.trim();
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
  const value = parseDecimalInteger(raw);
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
  if (!Array.isArray(input) || input.length === 0 || input.length > MAX_CHANNEL_ENTRIES) {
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
    if (!name || name.length > MAX_CHANNEL_NAME_CHARS) throw new Error(`Invalid channel name at index ${idx}`);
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

export function assertAdminTlsConfig(config: Pick<ServerConfig, "adminTlsCertFile" | "adminTlsKeyFile">): void {
  const hasCert = config.adminTlsCertFile.length > 0;
  const hasKey = config.adminTlsKeyFile.length > 0;
  if (hasCert !== hasKey) {
    throw new Error("BNB_ADMIN_TLS_CERT_FILE and BNB_ADMIN_TLS_KEY_FILE must be set together (or both left unset).");
  }
}

/**
 * Address the Admin API listens on. Zero-config default: without a `BNB_ADMIN_TOKEN` the admin is loopback-only
 * even when the game listeners bind publicly (`BNB_BIND_HOST`, default 0.0.0.0), so `bun start` needs no secrets and
 * no administrative surface is exposed. With a token, the admin follows `BNB_BIND_HOST`; `assertAdminAccessConfig`
 * then validates that token before any public bind.
 */
export function resolveAdminBindHost(config: Pick<ServerConfig, "bindHost" | "adminToken">): string {
  if (isLoopbackBindHost(config.bindHost)) return config.bindHost;
  return config.adminToken.trim().length > 0 ? config.bindHost : "127.0.0.1";
}

export function assertAdminAccessConfig(config: Pick<ServerConfig, "adminPort" | "adminToken" | "bindHost">): void {
  if (config.adminPort < 0 || isLoopbackBindHost(config.bindHost)) return;
  const token = config.adminToken.trim();
  // No token: the admin stays on loopback (see resolveAdminBindHost); nothing to validate.
  if (token.length === 0) return;
  // RFC 6750 b64token grammar permits Base64 padding only in a trailing run.
  const isBearerToken = /^[A-Za-z0-9._~+/-]+=*$/.test(token);
  if (!isBearerToken || token.length < MIN_PUBLIC_ADMIN_TOKEN_LENGTH) {
    throw new Error(
      `BNB_ADMIN_TOKEN must contain at least ${MIN_PUBLIC_ADMIN_TOKEN_LENGTH} valid Bearer-token characters before exposing the admin server on ${config.bindHost}; use a loopback bind for local-only development.`,
    );
  }
}

/**
 * Operator-tunable abuse limits. Each count is the number of allowed actions inside the window documented beside it;
 * windows themselves stay fixed. NAT-shared IPs (internet cafés) can exhaust per-IP limits, so operators may raise them.
 * Defaults equal the values this server has always enforced.
 */
export interface RateLimitPolicy {
  loginFailurePerAccountIp: number; // failed logins per account+IP, 15 min
  loginFailurePerIp: number; // failed logins per IP, 15 min
  passwordChangePerAccountIp: number; // password changes per account+IP, 15 min
  passwordChangePerIp: number; // password changes per IP, 15 min
  registrationPerIp: number; // account registrations per IP, 15 min
  passwordRecoveryPerIp: number; // password-recovery queries per IP, 15 min
  passwordRecoveryPerUser: number; // password-recovery queries per login ID, 15 min
  ssnCheckPerIp: number; // SSN checks per IP, 15 min
  ssnCheckPerAccount: number; // SSN checks per account, 15 min
  shopTokenFailurePerIp: number; // failed Shop tokens per IP, 15 min
  chatPerAccount: number; // chat / whisper / memo / megaphone messages per account, 1 min
  chatPerIp: number; // the same messages per IP, 1 min
  reportPlayerPerAccount: number; // player reports per account, 1 min
  reportPlayerPerIp: number; // player reports per IP, 1 min
  gameRelayPerSession: number; // relayed in-game action opcodes per session, 1 s
  gameSyncObjectPerSession: number; // sync-object create/destroy per session, 1 s
  gameDynamicItemEventPerSession: number; // dynamic item spawn events per session, 1 s
  gameTileDestroyPerSession: number; // tile-destroy batches per session, 1 s
  gameItemWarningPerSession: number; // item-warning reports per session, gameWindowMs
  questQueryPerSession: number; // C2S 44 quest queries per session, questWindowMs
  stageClearMapPerSession: number; // C2S stage-clear map batches per session, gameWindowMs
  npcStatePerSession: number; // NPC state sync per session, gameWindowMs
  npcScriptPerSession: number; // NPC action-flag and script-emote packets per session (shared), gameWindowMs
  npcAiPerSession: number; // NPC AI events per session, gameWindowMs
  npcBossPerSession: number; // NPC boss/ghost actions per session, gameWindowMs
  adminAuthFailurePerIp: number; // Admin API 401 responses per source IP, authWindowMs
}

/** Time windows for the abuse limits above. Each equals the value previously hard-coded at its use site. */
export interface RateLimitWindowPolicy {
  authWindowMs: number; // login, password change, registration, recovery, SSN check, Admin 401 (default 15 min)
  shopTokenWindowMs: number; // failed Shop token attempts (default 15 min)
  chatWindowMs: number; // chat / whisper / memo / megaphone and their rejection notice (default 1 min)
  reportWindowMs: number; // player reports (default 1 min)
  questWindowMs: number; // quest queries (default 1 min)
  gameWindowMs: number; // in-game relay, sync, item, stage-clear, and NPC actions (default 1 s)
}

export const DEFAULT_RATE_LIMITS: Readonly<RateLimitPolicy> = {
  loginFailurePerAccountIp: 10,
  loginFailurePerIp: 100,
  passwordChangePerAccountIp: 10,
  passwordChangePerIp: 100,
  registrationPerIp: 20,
  passwordRecoveryPerIp: 10,
  passwordRecoveryPerUser: 3,
  ssnCheckPerIp: 20,
  ssnCheckPerAccount: 10,
  shopTokenFailurePerIp: 20,
  chatPerAccount: 60,
  chatPerIp: 600,
  reportPlayerPerAccount: 10,
  reportPlayerPerIp: 100,
  gameRelayPerSession: 120,
  gameSyncObjectPerSession: 60,
  gameDynamicItemEventPerSession: 20,
  gameTileDestroyPerSession: 20,
  gameItemWarningPerSession: 10,
  questQueryPerSession: 20,
  stageClearMapPerSession: 5,
  npcStatePerSession: 60,
  npcScriptPerSession: 30,
  npcAiPerSession: 60,
  npcBossPerSession: 60,
  adminAuthFailurePerIp: 20,
};

export const DEFAULT_RATE_LIMIT_WINDOWS: Readonly<RateLimitWindowPolicy> = {
  authWindowMs: 15 * 60_000,
  shopTokenWindowMs: 15 * 60_000,
  chatWindowMs: 60_000,
  reportWindowMs: 60_000,
  questWindowMs: 60_000,
  gameWindowMs: 1_000,
};

const RATE_LIMIT_WINDOW_ENV: Readonly<Record<keyof RateLimitWindowPolicy, string>> = {
  authWindowMs: "BNB_RATE_WINDOW_AUTH_MS",
  shopTokenWindowMs: "BNB_RATE_WINDOW_SHOP_TOKEN_MS",
  chatWindowMs: "BNB_RATE_WINDOW_CHAT_MS",
  reportWindowMs: "BNB_RATE_WINDOW_REPORT_MS",
  questWindowMs: "BNB_RATE_WINDOW_QUEST_MS",
  gameWindowMs: "BNB_RATE_WINDOW_GAME_MS",
};

const RATE_LIMIT_ENV: Readonly<Record<keyof RateLimitPolicy, string>> = {
  loginFailurePerAccountIp: "BNB_RATE_LOGIN_FAILURE_PER_ACCOUNT_IP",
  loginFailurePerIp: "BNB_RATE_LOGIN_FAILURE_PER_IP",
  passwordChangePerAccountIp: "BNB_RATE_PASSWORD_CHANGE_PER_ACCOUNT_IP",
  passwordChangePerIp: "BNB_RATE_PASSWORD_CHANGE_PER_IP",
  registrationPerIp: "BNB_RATE_REGISTRATION_PER_IP",
  passwordRecoveryPerIp: "BNB_RATE_PASSWORD_RECOVERY_PER_IP",
  passwordRecoveryPerUser: "BNB_RATE_PASSWORD_RECOVERY_PER_USER",
  ssnCheckPerIp: "BNB_RATE_SSN_CHECK_PER_IP",
  ssnCheckPerAccount: "BNB_RATE_SSN_CHECK_PER_ACCOUNT",
  shopTokenFailurePerIp: "BNB_RATE_SHOP_TOKEN_FAILURE_PER_IP",
  chatPerAccount: "BNB_RATE_CHAT_PER_ACCOUNT",
  chatPerIp: "BNB_RATE_CHAT_PER_IP",
  reportPlayerPerAccount: "BNB_RATE_REPORT_PLAYER_PER_ACCOUNT",
  reportPlayerPerIp: "BNB_RATE_REPORT_PLAYER_PER_IP",
  gameRelayPerSession: "BNB_RATE_GAME_RELAY_PER_SESSION",
  gameSyncObjectPerSession: "BNB_RATE_GAME_SYNC_OBJECT_PER_SESSION",
  gameDynamicItemEventPerSession: "BNB_RATE_GAME_DYNAMIC_ITEM_EVENT_PER_SESSION",
  gameTileDestroyPerSession: "BNB_RATE_GAME_TILE_DESTROY_PER_SESSION",
  gameItemWarningPerSession: "BNB_RATE_GAME_ITEM_WARNING_PER_SESSION",
  questQueryPerSession: "BNB_RATE_QUEST_QUERY_PER_SESSION",
  stageClearMapPerSession: "BNB_RATE_STAGE_CLEAR_MAP_PER_SESSION",
  npcStatePerSession: "BNB_RATE_NPC_STATE_PER_SESSION",
  npcScriptPerSession: "BNB_RATE_NPC_SCRIPT_PER_SESSION",
  npcAiPerSession: "BNB_RATE_NPC_AI_PER_SESSION",
  npcBossPerSession: "BNB_RATE_NPC_BOSS_PER_SESSION",
  adminAuthFailurePerIp: "BNB_RATE_ADMIN_AUTH_FAILURE_PER_IP",
};

function resolveRateLimitPolicy(overrides: Partial<RateLimitPolicy> = {}): RateLimitPolicy {
  const policy = {} as RateLimitPolicy;
  for (const key of Object.keys(RATE_LIMIT_ENV) as Array<keyof RateLimitPolicy>) {
    policy[key] = resolveBoundedIntEnv(RATE_LIMIT_ENV[key], overrides[key], DEFAULT_RATE_LIMITS[key], 1, 1_000_000);
  }
  return policy;
}

function resolveRateLimitWindows(overrides: Partial<RateLimitWindowPolicy> = {}): RateLimitWindowPolicy {
  const policy = {} as RateLimitWindowPolicy;
  for (const key of Object.keys(RATE_LIMIT_WINDOW_ENV) as Array<keyof RateLimitWindowPolicy>) {
    policy[key] = resolveBoundedIntEnv(
      RATE_LIMIT_WINDOW_ENV[key],
      overrides[key],
      DEFAULT_RATE_LIMIT_WINDOWS[key],
      1_000,
      86_400_000,
    );
  }
  return policy;
}

/** Defaults for the resource and timing knobs below; each equals the value previously hard-coded at its use site. */
export const DEFAULT_ADMIN_MAX_BODY_BYTES = 256 * 1024;
export const DEFAULT_MAX_RATE_LIMIT_BUCKETS = 8_192;
export const DEFAULT_TOKEN_TTL_MS = 5 * 60_000;
export const DEFAULT_SOCIAL_REQUEST_TTL_MS = 60_000;
export const DEFAULT_PENDING_FORCE_LOGIN_TTL_MS = 30_000;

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
  const udpEndpointRebindIdleMs = resolveBoundedIntEnv(
    "BNB_UDP_ENDPOINT_REBIND_IDLE_MS",
    overrides.udpEndpointRebindIdleMs,
    DEFAULT_UDP_PROTECTION.endpointRebindIdleMs,
    0,
    3_600_000,
  );
  const udpRelayMode = resolveBoundedIntEnv(
    "BNB_UDP_RELAY_MODE",
    overrides.udpRelayMode,
    DEFAULT_UDP_RELAY_MODE,
    0,
    UDP_RELAY_MODE_MAX,
  );
  const udpMaxTrackedSources = resolveBoundedIntEnv(
    "BNB_UDP_MAX_TRACKED_SOURCES",
    overrides.udpMaxTrackedSources,
    DEFAULT_UDP_PROTECTION.maxTrackedSources,
    1,
    1_000_000,
  );
  const udpBucketBurstSeconds = resolveBoundedIntEnv(
    "BNB_UDP_BUCKET_BURST_SECONDS",
    overrides.udpBucketBurstSeconds,
    DEFAULT_UDP_PROTECTION.bucketBurstSeconds,
    1,
    60,
  );
  const udpEndpointSweepMs = resolveBoundedIntEnv(
    "BNB_UDP_ENDPOINT_SWEEP_MS",
    overrides.udpEndpointSweepMs,
    DEFAULT_UDP_PROTECTION.endpointSweepMs,
    0,
    3_600_000,
  );
  if (udpEndpointSweepMs > 0 && udpEndpointSweepMs < 100) {
    throw new Error("BNB_UDP_ENDPOINT_SWEEP_MS must be 0 (automatic) or at least 100");
  }
  const udpEndpointSweepMinMs = resolveBoundedIntEnv(
    "BNB_UDP_ENDPOINT_SWEEP_MIN_MS",
    overrides.udpEndpointSweepMinMs,
    DEFAULT_UDP_PROTECTION.endpointSweepMinMs,
    100,
    3_600_000,
  );
  const udpEndpointSweepMaxMs = resolveBoundedIntEnv(
    "BNB_UDP_ENDPOINT_SWEEP_MAX_MS",
    overrides.udpEndpointSweepMaxMs,
    DEFAULT_UDP_PROTECTION.endpointSweepMaxMs,
    100,
    3_600_000,
  );
  if (udpEndpointSweepMinMs > udpEndpointSweepMaxMs) {
    throw new Error("BNB_UDP_ENDPOINT_SWEEP_MIN_MS must not exceed BNB_UDP_ENDPOINT_SWEEP_MAX_MS");
  }
  // Default false: CA.exe never emits the legacy header, so enabling it only widens the accepted surface.
  const udpLegacyIpPortRelay =
    overrides.udpLegacyIpPortRelay ?? parseBooleanEnv("BNB_UDP_LEGACY_IP_PORT_RELAY", false);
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
  const maxTcpSessionsPerIp = resolveBoundedIntEnv(
    "BNB_MAX_TCP_SESSIONS_PER_IP",
    overrides.maxTcpSessionsPerIp,
    DEFAULT_MAX_TCP_SESSIONS_PER_IP,
    0,
    MAX_TCP_SESSIONS,
  );
  const memoRetentionDays = resolveBoundedIntEnv(
    "BNB_MEMO_RETENTION_DAYS",
    overrides.memoRetentionDays,
    0,
    0,
    MAX_RECORD_RETENTION_DAYS_CONFIG,
  );
  const reportRetentionDays = resolveBoundedIntEnv(
    "BNB_REPORT_RETENTION_DAYS",
    overrides.reportRetentionDays,
    0,
    0,
    MAX_RECORD_RETENTION_DAYS_CONFIG,
  );
  const matchHistoryRetentionDays = resolveBoundedIntEnv(
    "BNB_MATCH_HISTORY_RETENTION_DAYS",
    overrides.matchHistoryRetentionDays,
    0,
    0,
    MAX_RECORD_RETENTION_DAYS_CONFIG,
  );
  const adminAuditRetentionDays = resolveBoundedIntEnv(
    "BNB_ADMIN_AUDIT_RETENTION_DAYS",
    overrides.adminAuditRetentionDays,
    0,
    0,
    MAX_RECORD_RETENTION_DAYS_CONFIG,
  );
  const adminAuditIpMode = overrides.adminAuditIpMode ?? parseAdminAuditIpModeEnv("BNB_ADMIN_AUDIT_IP_MODE");
  const adminMaxGrantDelta = resolveBoundedIntEnv(
    "BNB_ADMIN_MAX_GRANT_DELTA",
    overrides.adminMaxGrantDelta,
    DEFAULT_ADMIN_MAX_GRANT_DELTA,
    1,
    4_294_967_295,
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
  const roomTimers = {
    matchReturnDelayMs: resolveBoundedIntEnv("BNB_MATCH_RETURN_DELAY_MS", undefined, 3_500, 0, MAX_TIMER_DELAY_MS),
    voteKickTimeoutMs: resolveBoundedIntEnv("BNB_VOTE_KICK_TIMEOUT_MS", undefined, 15_000, 1, MAX_TIMER_DELAY_MS),
    roundTimeSec: resolveBoundedIntEnv("BNB_ROUND_TIME_SEC", undefined, 180, 0, 86_400),
    suddenDeathSec: resolveBoundedIntEnv("BNB_SUDDEN_DEATH_SEC", undefined, 150, 0, 86_400),
    timebombFuseMs: resolveBoundedIntEnv("BNB_TIMEBOMB_FUSE_MS", undefined, 5_000, 1, MAX_TIMER_DELAY_MS),
    hostIdleWarnDelayMs: resolveBoundedIntEnv("BNB_HOST_IDLE_WARN_MS", undefined, 45_000, 1, MAX_TIMER_DELAY_MS),
    hostIdleGraceMs: resolveBoundedIntEnv("BNB_HOST_IDLE_GRACE_MS", undefined, 15_000, 1, MAX_TIMER_DELAY_MS),
  };
  const survivalRespawnDelayMs = resolveBoundedIntEnv(
    "BNB_SURVIVAL_RESPAWN_DELAY_MS",
    overrides.survivalRespawnDelayMs,
    1_000,
    0,
    MAX_TIMER_DELAY_MS,
  );
  const survivalDefaultLives = resolveBoundedIntEnv(
    "BNB_SURVIVAL_DEFAULT_LIVES",
    overrides.survivalDefaultLives,
    DEFAULT_SURVIVAL_DEFAULT_LIVES,
    1,
    99,
  );
  const passwordHashCost = resolveBoundedIntEnv(
    "BNB_PASSWORD_HASH_COST",
    overrides.passwordHashCost,
    DEFAULT_PASSWORD_HASH_COST,
    10,
    15,
  );
  const fieldEncryptionKey = overrides.fieldEncryptionKey ?? process.env.BNB_FIELD_ENCRYPTION_KEY ?? "";
  // Validate eagerly so a malformed key fails startup instead of silently storing plaintext.
  parseFieldEncryptionKey(fieldEncryptionKey);
  const fieldEncryptionRequired = overrides.fieldEncryptionRequired ?? parseBooleanEnv("BNB_FIELD_ENCRYPTION_REQUIRED", false);
  if (fieldEncryptionRequired && !fieldEncryptionKey) {
    throw new Error("BNB_FIELD_ENCRYPTION_REQUIRED=true requires BNB_FIELD_ENCRYPTION_KEY to be set");
  }
  const rateLimitWindows = resolveRateLimitWindows(overrides.rateLimitWindows);
  const maxSessionQueuedBytes = resolveBoundedIntEnv(
    "BNB_MAX_TCP_QUEUED_BYTES_PER_SESSION",
    overrides.maxSessionQueuedBytes,
    DEFAULT_MAX_SESSION_QUEUED_BYTES,
    65_536,
    67_108_864,
  );
  const retentionSweepIntervalMs = resolveBoundedIntEnv(
    "BNB_RETENTION_SWEEP_INTERVAL_MS",
    overrides.retentionSweepIntervalMs,
    DEFAULT_RETENTION_SWEEP_INTERVAL_MS,
    60_000,
    86_400_000,
  );
  const maxUnverifiedRabbitIdsPerRoom = resolveBoundedIntEnv(
    "BNB_MAX_UNVERIFIED_RABBIT_IDS_PER_ROOM",
    overrides.maxUnverifiedRabbitIdsPerRoom,
    DEFAULT_MAX_UNVERIFIED_RABBIT_IDS_PER_ROOM,
    16,
    4_096,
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
  const channelName = overrides.channelName ?? envText("BNB_CHANNEL_NAME", "自由頻道 1");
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
  const registrationEnabled = overrides.registrationEnabled ?? parseBooleanEnv("BNB_REGISTRATION_ENABLED", true);
  const passwordRecoveryEnabled =
    overrides.passwordRecoveryEnabled ?? parseBooleanEnv("BNB_PASSWORD_RECOVERY_ENABLED", true);
  const rateLimits = resolveRateLimitPolicy(overrides.rateLimits);
  const adminMaxBodyBytes = resolveBoundedIntEnv(
    "BNB_ADMIN_MAX_BODY_BYTES",
    overrides.adminMaxBodyBytes,
    DEFAULT_ADMIN_MAX_BODY_BYTES,
    4_096,
    16_777_216,
  );
  const maxRateLimitBuckets = resolveBoundedIntEnv(
    "BNB_MAX_RATE_LIMIT_BUCKETS",
    overrides.maxRateLimitBuckets,
    DEFAULT_MAX_RATE_LIMIT_BUCKETS,
    1_024,
    1_000_000,
  );
  const tokenTtlMs = resolveBoundedIntEnv("BNB_TOKEN_TTL_MS", overrides.tokenTtlMs, DEFAULT_TOKEN_TTL_MS, 10_000, 3_600_000);
  const socialRequestTtlMs = resolveBoundedIntEnv(
    "BNB_SOCIAL_REQUEST_TTL_MS",
    overrides.socialRequestTtlMs,
    DEFAULT_SOCIAL_REQUEST_TTL_MS,
    5_000,
    3_600_000,
  );
  const pendingForceLoginTtlMs = resolveBoundedIntEnv(
    "BNB_PENDING_FORCE_LOGIN_TTL_MS",
    overrides.pendingForceLoginTtlMs,
    DEFAULT_PENDING_FORCE_LOGIN_TTL_MS,
    5_000,
    300_000,
  );
  const autoRegisterConfigured = overrides.autoRegister ?? parseBooleanEnv("BNB_AUTO_REGISTER", true);
  const autoRegister = registrationEnabled && autoRegisterConfigured;
  // Default on: a zero-config `bun start` writes multisvr.ssd so a local CA.exe finds this server without extra setup.
  const emitMultiSvr = overrides.emitMultiSvr ?? parseBooleanEnv("BNB_EMIT_MULTISVR", true);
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
  const publicIp = overrides.publicIp ?? envText("BNB_PUBLIC_IP", "127.0.0.1");
  try {
    ipv4ToUint32(publicIp);
  } catch {
    throw new Error(`BNB_PUBLIC_IP must be an IPv4 dotted quad, got "${publicIp}"`);
  }
  return {
    bindHost: overrides.bindHost ?? envText("BNB_BIND_HOST", "0.0.0.0"),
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
    udpEndpointRebindIdleMs,
    udpRelayMode,
    udpMaxTrackedSources,
    udpBucketBurstSeconds,
    udpEndpointSweepMs,
    udpEndpointSweepMinMs,
    udpEndpointSweepMaxMs,
    udpLegacyIpPortRelay,
    matchInitDelayMs,
    adminPort: resolvePort("BNB_ADMIN_PORT", overrides.adminPort, DEFAULT_ADMIN_PORT, true),
    adminToken: overrides.adminToken ?? process.env.BNB_ADMIN_TOKEN ?? "",
    adminTlsCertFile: overrides.adminTlsCertFile ?? process.env.BNB_ADMIN_TLS_CERT_FILE?.trim() ?? "",
    adminTlsKeyFile: overrides.adminTlsKeyFile ?? process.env.BNB_ADMIN_TLS_KEY_FILE?.trim() ?? "",
    dbPath: overrides.dbPath ?? envText("BNB_DB_PATH", "data/bnb_tw22.sqlite"),
    registrationEnabled,
    passwordRecoveryEnabled,
    rateLimits,
    rateLimitWindows,
    maxSessionQueuedBytes,
    retentionSweepIntervalMs,
    maxUnverifiedRabbitIdsPerRoom,
    fieldEncryptionRequired,
    adminMaxBodyBytes,
    maxRateLimitBuckets,
    tokenTtlMs,
    socialRequestTtlMs,
    pendingForceLoginTtlMs,
    autoRegister,
    emitMultiSvr,
    passwordHashCost,
    fieldEncryptionKey,
    economy: resolveEconomyPolicy(),
    // Default true. Observed on 2026-12-04 (user logs): with separate-shop mode the native client connects to the
    // Shop TCP port but sends C2S 38 with token=0 (it discards the S2C 48 ticket, `sub_529E8D`), so the server
    // rejects it (S2C 19 u8=1). Single-server mode keeps the native in-channel flow (S2C 263 flag -> C2S 316 -> S2C 261).
    singleServerShopMode: overrides.singleServerShopMode ?? parseBooleanEnv("BNB_SINGLE_SHOP", true),
    serverGroupName: overrides.serverGroupName ?? envText("BNB_GROUP_NAME", "TW-BnB-v22"),
    channelName,
    channelType,
    channels,
    maxPlayersPerChannel,
    maxTcpSessions,
    maxTcpSessionsPerIp,
    memoRetentionDays,
    reportRetentionDays,
    matchHistoryRetentionDays,
    adminAuditRetentionDays,
    adminAuditIpMode,
    adminMaxGrantDelta,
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
      const lap = parseDecimalInteger(raw);
      if (!Number.isInteger(lap) || lap < 1 || lap > 50) throw new Error(`Invalid BNB_KART_FINISH_LAP: "${raw}" (expected 1..50)`);
      return lap;
    })(),
    kartMinProgressIntervalMs,
    stageClearRespawnDelayMs,
    roomTimers,
    survivalRespawnDelayMs,
    survivalDefaultLives,
  };
}

/**
 * Operator-facing notices for UDP settings whose behavior is not verified against a real CA.exe client.
 * Returns one message per enabled risk; an empty array means every UDP setting is at its verified default.
 */
/**
 * Operator notice for a `BNB_PUBLIC_IP` no remote player can reach. The address is advertised in S2C 7/20/48/135,
 * so a loopback or unspecified address sends every client back to its own machine (a silent failure).
 */
/** Admin API on a non-loopback address without TLS sends the Bearer token in cleartext. */
export function adminTransportSettingWarnings(
  config: Pick<ServerConfig, "adminPort" | "bindHost" | "adminTlsCertFile" | "adminToken">,
): string[] {
  const adminHost = resolveAdminBindHost(config);
  if (config.adminPort < 0 || isLoopbackBindHost(adminHost) || config.adminTlsCertFile.length > 0) return [];
  return [
    `[admin] Admin API is bound to ${adminHost} without HTTPS; the Bearer token and admin traffic travel in cleartext. Set BNB_ADMIN_TLS_CERT_FILE and BNB_ADMIN_TLS_KEY_FILE or front it with a TLS proxy.`,
  ];
}

export function publicIpSettingWarnings(publicIp: string): string[] {
  const firstOctet = Number(publicIp.split(".")[0]);
  if (firstOctet === 127 || publicIp === "0.0.0.0") {
    return [
      `[net] BNB_PUBLIC_IP=${publicIp} is loopback or unspecified; clients will be redirected to themselves. Set it to the server address players can reach.`,
    ];
  }
  return [];
}

export function unverifiedUdpSettingWarnings(
  config: Pick<ServerConfig, "udpLegacyIpPortRelay" | "udpRelayMode" | "udpEndpointRebindIdleMs">,
): string[] {
  const warnings: string[] = [];
  if (config.udpLegacyIpPortRelay) {
    warnings.push(
      "[udp] legacy [dst_ip][dst_port] relay is enabled; CA.exe never emits this header. Destinations are limited to bound same-room member endpoints. Set BNB_UDP_LEGACY_IP_PORT_RELAY=false to disable.",
    );
  }
  if (config.udpRelayMode !== DEFAULT_UDP_RELAY_MODE) {
    warnings.push(
      `[udp] BNB_UDP_RELAY_MODE=${config.udpRelayMode} is an unverified operator value (client notification window ${1000 * config.udpRelayMode} ms; hole-punch cadence is fixed at 500 ms by the client).`,
    );
  }
  if (config.udpEndpointRebindIdleMs > 0) {
    warnings.push(
      `[udp] same-host NAT port migration is enabled after ${config.udpEndpointRebindIdleMs} ms idle; this is not authentication (see server/docs/PROJECT_AUDIT.md).`,
    );
  }
  return warnings;
}
