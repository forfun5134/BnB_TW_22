import { describe, expect, test } from "bun:test";
import { loadConfig, MAX_TIMER_DELAY_MS } from "../src/config.ts";

// Coverage for BNB_* settings that no other test names directly. Each row checks the documented bounds through the
// shared resolver, and that the value reaches the config field. Rows are data, so a new setting is one line.

const NO_OVERRIDES = { loginPort: 0, gamePort: 0, udpProbePort: 0, udpRelayPort: 0 };
const BASE = { ...NO_OVERRIDES, bindHost: "127.0.0.1", publicIp: "127.0.0.1" };

/** Replace every BNB_* variable with `values` for the duration of `fn`, then restore the original environment. */
function withBnbEnv(values: Record<string, string>, fn: () => void): void {
  const saved = { ...process.env };
  const clear = () => {
    for (const key of Object.keys(process.env)) if (key.startsWith("BNB_")) delete process.env[key];
  };
  try {
    clear();
    Object.assign(process.env, values);
    fn();
  } finally {
    clear();
    Object.assign(process.env, saved);
  }
}

function readPath(config: unknown, path: string): unknown {
  return path.split(".").reduce<unknown>((node, key) => (node as Record<string, unknown>)[key], config);
}

type IntRow = {
  env: string;
  path: string;
  min: number;
  max: number | null; // null: no upper bound is checked (the bound is an internal constant)
  ok: number; // a value accepted at the bound
  partner?: [string, string]; // companion variable that must be valid for this one to load
};

const INT_ROWS: IntRow[] = [
  { env: "BNB_UDP_MAX_FRAMES_PER_DATAGRAM", path: "udpMaxFramesPerDatagram", min: 1, max: 255, ok: 255 },
  { env: "BNB_UDP_RELAY_FRAMES_PER_SECOND", path: "udpRelayFramesPerSecond", min: 0, max: 1_000_000_000, ok: 1_000_000_000, partner: ["BNB_UDP_RELAY_BURST_FRAMES", "1000"] },
  { env: "BNB_UDP_RELAY_BURST_FRAMES", path: "udpRelayBurstFrames", min: 0, max: 1_000_000_000, ok: 1_000_000_000, partner: ["BNB_UDP_RELAY_FRAMES_PER_SECOND", "1000"] },
  { env: "BNB_UDP_SOURCE_PACKETS_PER_SECOND", path: "udpSourcePacketsPerSecond", min: 0, max: 1_000_000_000, ok: 1_000_000_000 },
  { env: "BNB_UDP_SOURCE_BYTES_PER_SECOND", path: "udpSourceBytesPerSecond", min: 0, max: 1_000_000_000, ok: 1_000_000_000 },
  { env: "BNB_UDP_SOURCE_FRAMES_PER_SECOND", path: "udpSourceFramesPerSecond", min: 0, max: 1_000_000_000, ok: 1_000_000_000 },
  { env: "BNB_UDP_GLOBAL_PACKETS_PER_SECOND", path: "udpGlobalPacketsPerSecond", min: 0, max: 1_000_000_000, ok: 1_000_000_000 },
  { env: "BNB_UDP_GLOBAL_BYTES_PER_SECOND", path: "udpGlobalBytesPerSecond", min: 0, max: 1_000_000_000, ok: 1_000_000_000 },
  { env: "BNB_UDP_GLOBAL_FRAMES_PER_SECOND", path: "udpGlobalFramesPerSecond", min: 0, max: 1_000_000_000, ok: 1_000_000_000 },
  { env: "BNB_UDP_ENDPOINT_IDLE_TIMEOUT_MS", path: "udpEndpointIdleTimeoutMs", min: 0, max: 2_147_483_647, ok: 2_147_483_647 },
  { env: "BNB_UDP_MAX_TRACKED_SOURCES", path: "udpMaxTrackedSources", min: 1, max: 1_000_000, ok: 1_000_000 },
  // Sweep bounds: the min/max pair is cross-checked against the other bound's default (250 / 30000), so the accepted
  // values are chosen to satisfy that cross-check.
  { env: "BNB_UDP_ENDPOINT_SWEEP_MIN_MS", path: "udpEndpointSweepMinMs", min: 100, max: 3_600_000, ok: 100 },
  { env: "BNB_UDP_ENDPOINT_SWEEP_MAX_MS", path: "udpEndpointSweepMaxMs", min: 100, max: 3_600_000, ok: 3_600_000 },
  { env: "BNB_MATCH_INIT_DELAY_MS", path: "matchInitDelayMs", min: 0, max: MAX_TIMER_DELAY_MS, ok: MAX_TIMER_DELAY_MS },
  { env: "BNB_SOCIAL_REQUEST_TTL_MS", path: "socialRequestTtlMs", min: 5_000, max: 3_600_000, ok: 5_000 },
  { env: "BNB_PENDING_FORCE_LOGIN_TTL_MS", path: "pendingForceLoginTtlMs", min: 5_000, max: 300_000, ok: 300_000 },
  // Admin rate limits (one row per env name). Bounds are the shared 1..1000000 policy.
  ...[
    ["BNB_RATE_CHAT_PER_ACCOUNT", "chatPerAccount"],
    ["BNB_RATE_CHAT_PER_IP", "chatPerIp"],
    ["BNB_RATE_GAME_DYNAMIC_ITEM_EVENT_PER_SESSION", "gameDynamicItemEventPerSession"],
    ["BNB_RATE_GAME_ITEM_WARNING_PER_SESSION", "gameItemWarningPerSession"],
    ["BNB_RATE_GAME_SYNC_OBJECT_PER_SESSION", "gameSyncObjectPerSession"],
    ["BNB_RATE_GAME_TILE_DESTROY_PER_SESSION", "gameTileDestroyPerSession"],
    ["BNB_RATE_LOGIN_FAILURE_PER_ACCOUNT_IP", "loginFailurePerAccountIp"],
    ["BNB_RATE_LOGIN_FAILURE_PER_IP", "loginFailurePerIp"],
    ["BNB_RATE_PASSWORD_CHANGE_PER_ACCOUNT_IP", "passwordChangePerAccountIp"],
    ["BNB_RATE_PASSWORD_CHANGE_PER_IP", "passwordChangePerIp"],
    ["BNB_RATE_PASSWORD_RECOVERY_PER_IP", "passwordRecoveryPerIp"],
    ["BNB_RATE_PASSWORD_RECOVERY_PER_USER", "passwordRecoveryPerUser"],
    ["BNB_RATE_REPORT_PLAYER_PER_ACCOUNT", "reportPlayerPerAccount"],
    ["BNB_RATE_REPORT_PLAYER_PER_IP", "reportPlayerPerIp"],
    ["BNB_RATE_SHOP_TOKEN_FAILURE_PER_IP", "shopTokenFailurePerIp"],
    ["BNB_RATE_SSN_CHECK_PER_ACCOUNT", "ssnCheckPerAccount"],
    ["BNB_RATE_SSN_CHECK_PER_IP", "ssnCheckPerIp"],
  ].map(([env, key]) => ({ env, path: `rateLimits.${key}`, min: 1, max: 1_000_000, ok: 1_000_000 }) as IntRow),
];

function load(values: Record<string, string>, overrides: Record<string, unknown> = BASE) {
  let config: ReturnType<typeof loadConfig> | undefined;
  withBnbEnv(values, () => {
    config = loadConfig(overrides as Parameters<typeof loadConfig>[0]);
  });
  return config!;
}

function rejects(values: Record<string, string>, env: string, overrides: Record<string, unknown> = BASE): boolean {
  let thrown: unknown;
  withBnbEnv(values, () => {
    try {
      loadConfig(overrides as Parameters<typeof loadConfig>[0]);
    } catch (error) {
      thrown = error;
    }
  });
  return thrown instanceof Error && thrown.message.includes(env);
}

describe("BNB_* integer settings: bounds, acceptance, and decimal-only parsing", () => {
  for (const row of INT_ROWS) {
    test(`${row.env}: the bound value loads into ${row.path}; out-of-range and non-decimal values are rejected`, () => {
      const base = (value: string) => {
        const values: Record<string, string> = { [row.env]: value };
        if (row.partner) values[row.partner[0]] = row.partner[1];
        return values;
      };
      expect(readPath(load(base(String(row.ok))), row.path)).toBe(row.ok);
      expect(rejects(base(String(row.min - 1)), row.env)).toBe(true);
      if (row.max !== null) expect(rejects(base(String(row.max + 1)), row.env)).toBe(true);
      for (const text of ["1e3", "0x10", "1.5", "abc"]) {
        expect(rejects(base(text), row.env)).toBe(true);
      }
    });
  }
});

describe("BNB_* string and nullable settings", () => {
  // Without overrides, the env value must reach the config field (BASE passes these explicitly and would mask env).
  const FREE = NO_OVERRIDES;
  test("BNB_PUBLIC_IP, BNB_DB_PATH, BNB_GROUP_NAME, and BNB_BIND_HOST load from the environment", () => {
    const config = load(
      { BNB_PUBLIC_IP: "203.0.113.5", BNB_DB_PATH: "/tmp/bnb-test.sqlite", BNB_GROUP_NAME: "Test-Group", BNB_BIND_HOST: "127.0.0.1" },
      FREE,
    );
    expect(config.publicIp).toBe("203.0.113.5");
    expect(config.dbPath).toBe("/tmp/bnb-test.sqlite");
    expect(config.serverGroupName).toBe("Test-Group");
    expect(config.bindHost).toBe("127.0.0.1");
  });

  test("the documented defaults hold when the variables are unset", () => {
    const config = load({}, FREE);
    expect(config.bindHost).toBe("0.0.0.0");
    expect(config.dbPath).toBe("data/bnb_tw22.sqlite");
    expect(config.serverGroupName).toBe("TW-BnB-v22");
    expect(config.publicIp).toBe("127.0.0.1");
    expect(config.gachaponTokenItemId).toBeNull();
    expect(config.basketTokenItemId).toBeNull();
  });

  for (const env of ["BNB_GACHAPON_TOKEN_ITEM_ID", "BNB_BASKET_TOKEN_ITEM_ID"] as const) {
    test(`${env}: positive decimal loads; zero, 1e3, 0x10 and garbage are rejected`, () => {
      const key = env === "BNB_GACHAPON_TOKEN_ITEM_ID" ? "gachaponTokenItemId" : "basketTokenItemId";
      expect(load({ [env]: "7" }, FREE)[key]).toBe(7);
      expect(rejects({ [env]: "0" }, env, FREE)).toBe(true);
      for (const text of ["1e3", "0x10", "abc"]) expect(rejects({ [env]: text }, env, FREE)).toBe(true);
    });
  }

  test("BNB_LOGIN_PORT and BNB_GAME_PORT reject non-decimal forms that Number() would accept", () => {
    // Ports are read from the environment only when no override is passed, so this set omits the port overrides.
    const PORTS_FROM_ENV = { bindHost: "127.0.0.1", publicIp: "127.0.0.1" };
    expect(load({ BNB_LOGIN_PORT: "8080" }, PORTS_FROM_ENV).loginPort).toBe(8080);
    expect(rejects({ BNB_LOGIN_PORT: "0x1F90" }, "BNB_LOGIN_PORT", PORTS_FROM_ENV)).toBe(true);
    expect(rejects({ BNB_GAME_PORT: "1e3" }, "BNB_GAME_PORT", PORTS_FROM_ENV)).toBe(true);
  });

  test("BNB_KART_FINISH_LAP accepts 1..50 decimal and rejects 1e1", () => {
    expect(load({ BNB_KART_FINISH_LAP: "3" }, FREE).kartFinishLap).toBe(3);
    expect(rejects({ BNB_KART_FINISH_LAP: "1e1" }, "BNB_KART_FINISH_LAP", FREE)).toBe(true);
  });
});
