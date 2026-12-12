import { afterEach, describe, expect, test } from "bun:test";
import {
  DEFAULT_ECONOMY_POLICY,
  DEFAULT_MAX_SESSION_QUEUED_BYTES,
  DEFAULT_RATE_LIMITS,
  DEFAULT_RATE_LIMIT_WINDOWS,
  DEFAULT_RETENTION_SWEEP_INTERVAL_MS,
  DEFAULT_UDP_RELAY_MODE,
  adminTransportSettingWarnings,
  loadConfig,
  resolveEconomyPolicy,
} from "../src/config.ts";
import { GameServer } from "../src/server/app.ts";
import { GameStore, MAX_INVENTORY_ITEMS_PER_CHARACTER, MAX_SHOP_PERIOD_DAYS } from "../src/db/store.ts";
import { ClientSession } from "../src/server/session.ts";
import { RoomManager } from "../src/server/rooms.ts";
import { startUdpServers } from "../src/server/udp.ts";
import { PacketReader, PacketWriter } from "../src/protocol/packet.ts";
import { C2S_OP, PASSWORD_RECOVERY_RESULT, REGISTER_RESULT, S2C_OP } from "../src/protocol/opcodes.ts";
import { SimClient } from "./client_harness.ts";

const BASE = { bindHost: "127.0.0.1", publicIp: "127.0.0.1", loginPort: 0, gamePort: 0, udpProbePort: 0, udpRelayPort: 0 };
const ENV_NAMES = [
  "BNB_UDP_LEGACY_IP_PORT_RELAY",
  "BNB_UDP_ENDPOINT_SWEEP_MIN_MS",
  "BNB_UDP_ENDPOINT_SWEEP_MAX_MS",
  "BNB_PASSWORD_RECOVERY_ENABLED",
] as const;

function withEnv(values: Partial<Record<(typeof ENV_NAMES)[number], string>>, fn: () => void): void {
  const previous = new Map<string, string | undefined>(ENV_NAMES.map((name) => [name, process.env[name]]));
  try {
    for (const name of ENV_NAMES) delete process.env[name];
    for (const [name, value] of Object.entries(values)) process.env[name] = value;
    fn();
  } finally {
    for (const [name, value] of previous) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
}

describe("Hardening settings: defaults, bounds, and warnings", () => {
  test("legacy [dst_ip][dst_port] relay defaults to off; sweep clamps and recovery switch are externalized", () => {
    withEnv({}, () => {
      const defaults = loadConfig(BASE);
      expect(defaults.udpLegacyIpPortRelay).toBe(false);
      expect([defaults.udpEndpointSweepMinMs, defaults.udpEndpointSweepMaxMs]).toEqual([250, 30_000]);
      expect(defaults.passwordRecoveryEnabled).toBe(true);
      expect(defaults.udpRelayMode).toBe(DEFAULT_UDP_RELAY_MODE);
    });
    withEnv(
      {
        BNB_UDP_LEGACY_IP_PORT_RELAY: "true",
        BNB_UDP_ENDPOINT_SWEEP_MIN_MS: "500",
        BNB_UDP_ENDPOINT_SWEEP_MAX_MS: "5000",
        BNB_PASSWORD_RECOVERY_ENABLED: "false",
      },
      () => {
        const configured = loadConfig(BASE);
        expect(configured.udpLegacyIpPortRelay).toBe(true);
        expect([configured.udpEndpointSweepMinMs, configured.udpEndpointSweepMaxMs]).toEqual([500, 5000]);
        expect(configured.passwordRecoveryEnabled).toBe(false);
      },
    );
    withEnv({ BNB_UDP_ENDPOINT_SWEEP_MIN_MS: "9000", BNB_UDP_ENDPOINT_SWEEP_MAX_MS: "1000" }, () => {
      expect(() => loadConfig(BASE)).toThrow("must not exceed");
    });
    withEnv({ BNB_UDP_ENDPOINT_SWEEP_MIN_MS: "50" }, () => {
      expect(() => loadConfig(BASE)).toThrow("BNB_UDP_ENDPOINT_SWEEP_MIN_MS");
    });
    withEnv({ BNB_PASSWORD_RECOVERY_ENABLED: "maybe" }, () => {
      expect(() => loadConfig(BASE)).toThrow("BNB_PASSWORD_RECOVERY_ENABLED");
    });
  });

  test("UDP rejects inverted or out-of-range automatic sweep clamps before any socket is bound", async () => {
    const store = new GameStore(":memory:");
    const rooms = new RoomManager(store, () => [], () => undefined);
    const base = { bindHost: "127.0.0.1", probePort: 0, relayPort: 0, getSessions: () => [], rooms };
    await expect(
      startUdpServers({ ...base, protection: { endpointSweepMinMs: 5000, endpointSweepMaxMs: 1000 } }),
    ).rejects.toThrow("must not exceed");
    await expect(startUdpServers({ ...base, protection: { endpointSweepMinMs: 50 } })).rejects.toThrow(
      "endpointSweepMinMs must be in 100..3600000",
    );
    store.close();
  });

  test("admin API without HTTPS on a non-loopback address produces a cleartext warning", () => {
    const base = { adminPort: 8080, bindHost: "0.0.0.0", adminTlsCertFile: "", adminToken: "x".repeat(32) };
    expect(adminTransportSettingWarnings(base)).toHaveLength(1);
    // Without a token the admin is loopback-only, so there is no cleartext exposure to warn about.
    expect(adminTransportSettingWarnings({ ...base, adminToken: "" })).toEqual([]);
    expect(adminTransportSettingWarnings({ ...base, adminTlsCertFile: "/etc/tls/cert.pem" })).toEqual([]);
    expect(adminTransportSettingWarnings({ ...base, bindHost: "127.0.0.1" })).toEqual([]);
    expect(adminTransportSettingWarnings({ ...base, adminPort: -1 })).toEqual([]);
  });
});

describe("Operator-tunable abuse limits", () => {
  const servers: GameServer[] = [];
  afterEach(() => {
    for (const s of servers.splice(0)) s.stop();
  });

  test("rate-limit knobs default to the historical counts, parse strictly, and reject out-of-range values", () => {
    const names = ["BNB_RATE_REGISTRATION_PER_IP", "BNB_RATE_GAME_RELAY_PER_SESSION"] as const;
    const previous = new Map<string, string | undefined>(names.map((n) => [n, process.env[n]]));
    try {
      for (const n of names) delete process.env[n];
      const defaults = loadConfig(BASE).rateLimits;
      expect(defaults).toEqual({ ...DEFAULT_RATE_LIMITS });
      expect(defaults.registrationPerIp).toBe(20);
      expect(defaults.gameRelayPerSession).toBe(120);
      process.env.BNB_RATE_REGISTRATION_PER_IP = "500";
      process.env.BNB_RATE_GAME_RELAY_PER_SESSION = "240";
      const configured = loadConfig(BASE).rateLimits;
      expect([configured.registrationPerIp, configured.gameRelayPerSession]).toEqual([500, 240]);
      expect(configured.chatPerIp).toBe(600);
      for (const bad of ["0", "-1", "1e3", "1000001", "x"]) {
        process.env.BNB_RATE_REGISTRATION_PER_IP = bad;
        expect(() => loadConfig(BASE)).toThrow("BNB_RATE_REGISTRATION_PER_IP");
      }
    } finally {
      for (const [n, v] of previous) {
        if (v === undefined) delete process.env[n];
        else process.env[n] = v;
      }
    }
  });

  test("the configured per-IP registration limit is what the server enforces", async () => {
    const server = new GameServer({
      ...BASE,
      adminPort: -1,
      shopPort: 0,
      guildIconPort: 0,
      dbPath: ":memory:",
      rateLimits: { ...DEFAULT_RATE_LIMITS, registrationPerIp: 1 },
    });
    servers.push(server);
    await server.start();
    const client = await SimClient.connect("127.0.0.1", server.ports.loginPort);
    try {
      const register = async (id: string): Promise<number> => {
        client.send(
          PacketWriter.base(C2S_OP.CREATE_ACCOUNT_REQUEST, 2)
            .str(id)
            .str("origPw")
            .str("限流測試")
            .str("A123456789")
            .str(`${id}@example.tw`)
            .u8(1),
        );
        const reg = new PacketReader((await client.waitForOpcode(S2C_OP.REGISTER_RESULT)).payload, 3);
        reg.u16();
        return reg.u8();
      };
      expect(await register("cfgLimitA")).toBe(REGISTER_RESULT.OK);
      expect(await register("cfgLimitB")).toBe(REGISTER_RESULT.ERROR);
    } finally {
      client.close();
    }
  });
});

describe("Password recovery kill switch (end-to-end)", () => {
  const servers: GameServer[] = [];
  afterEach(() => {
    for (const s of servers.splice(0)) s.stop();
  });

  async function recoveryStatus(passwordRecoveryEnabled: boolean): Promise<{ status: number; username: string }> {
    const server = new GameServer({
      ...BASE,
      adminPort: -1,
      shopPort: 0,
      guildIconPort: 0,
      dbPath: ":memory:",
      passwordRecoveryEnabled,
    });
    servers.push(server);
    await server.start();
    const client = await SimClient.connect("127.0.0.1", server.ports.loginPort);
    try {
      const id = passwordRecoveryEnabled ? "kswOn" : "kswOff";
      client.send(
        PacketWriter.base(C2S_OP.CREATE_ACCOUNT_REQUEST, 2)
          .str(id)
          .str("origPw")
          .str("開關測試")
          .str("A123456789")
          .str("switch@example.tw")
          .u8(1),
      );
      const reg = new PacketReader((await client.waitForOpcode(S2C_OP.REGISTER_RESULT)).payload, 3);
      reg.u16();
      expect(reg.u8()).toBe(REGISTER_RESULT.OK);

      client.send(PacketWriter.base(C2S_OP.RECOVER_PASSWORD_QUERY, 2).str(id).str("A123456789").str("switch@example.tw"));
      const r = new PacketReader((await client.waitForOpcode(S2C_OP.PASSWORD_RECOVERY_RESULT)).payload, 3);
      r.u16();
      const status = r.u8();
      return { status, username: status === PASSWORD_RECOVERY_RESULT.OK ? r.str() : "" };
    } finally {
      client.close();
    }
  }

  test("enabled returns the temporary password; disabled returns a generic failure without revealing the account", async () => {
    const enabled = await recoveryStatus(true);
    expect(enabled.status).toBe(PASSWORD_RECOVERY_RESULT.OK);
    expect(enabled.username).toBe("kswOn");

    const disabled = await recoveryStatus(false);
    expect(disabled.status).toBe(PASSWORD_RECOVERY_RESULT.FAILED);
    expect(disabled.username).toBe("");
  });
});

describe("Resource and timing knobs", () => {
  test("memo capacity is an economy-policy knob with a bounded parser and the historical default", () => {
    expect(resolveEconomyPolicy({}).maxMemosPerCharacter).toBe(20);
    expect(resolveEconomyPolicy({ BNB_MAX_MEMOS_PER_CHARACTER: "5" }).maxMemosPerCharacter).toBe(5);
    for (const bad of ["0", "201", "2.5", "x"]) {
      expect(() => resolveEconomyPolicy({ BNB_MAX_MEMOS_PER_CHARACTER: bad })).toThrow("BNB_MAX_MEMOS_PER_CHARACTER");
    }
  });

  test("timing and bucket knobs keep their defaults and reject out-of-range values", () => {
    const names = ["BNB_TOKEN_TTL_MS", "BNB_MAX_RATE_LIMIT_BUCKETS", "BNB_ADMIN_MAX_BODY_BYTES"] as const;
    const previous = new Map<string, string | undefined>(names.map((n) => [n, process.env[n]]));
    try {
      for (const n of names) delete process.env[n];
      const d = loadConfig(BASE);
      expect([d.tokenTtlMs, d.maxRateLimitBuckets, d.adminMaxBodyBytes, d.socialRequestTtlMs, d.pendingForceLoginTtlMs]).toEqual([
        300_000, 8_192, 262_144, 60_000, 30_000,
      ]);
      process.env.BNB_TOKEN_TTL_MS = "9999";
      expect(() => loadConfig(BASE)).toThrow("BNB_TOKEN_TTL_MS");
      process.env.BNB_TOKEN_TTL_MS = "600000";
      process.env.BNB_MAX_RATE_LIMIT_BUCKETS = "512";
      expect(() => loadConfig(BASE)).toThrow("BNB_MAX_RATE_LIMIT_BUCKETS");
      process.env.BNB_MAX_RATE_LIMIT_BUCKETS = "2048";
      process.env.BNB_ADMIN_MAX_BODY_BYTES = "1024";
      expect(() => loadConfig(BASE)).toThrow("BNB_ADMIN_MAX_BODY_BYTES");
      process.env.BNB_ADMIN_MAX_BODY_BYTES = "8192";
      const c = loadConfig(BASE);
      expect([c.tokenTtlMs, c.maxRateLimitBuckets, c.adminMaxBodyBytes]).toEqual([600_000, 2048, 8192]);
    } finally {
      for (const [n, v] of previous) {
        if (v === undefined) delete process.env[n];
        else process.env[n] = v;
      }
    }
  });

  test("the configured admin body cap is enforced before any admin handler runs", async () => {
    const server = new GameServer({
      ...BASE,
      adminPort: 0,
      shopPort: 0,
      guildIconPort: 0,
      dbPath: ":memory:",
      adminMaxBodyBytes: 4096,
    });
    await server.start();
    try {
      const port = server.ports.adminPort;
      const big = await fetch(`http://127.0.0.1:${port}/api/stats`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "x".repeat(5000),
      });
      expect(big.status).toBe(413);
    } finally {
      server.stop();
    }
  });
});

const SECOND_PASS_ENV = [
  "BNB_MAX_UNVERIFIED_RABBIT_IDS_PER_ROOM",
  "BNB_SURVIVAL_DEFAULT_LIVES",
  "BNB_RATE_WINDOW_AUTH_MS",
  "BNB_RATE_WINDOW_SHOP_TOKEN_MS",
  "BNB_RATE_WINDOW_CHAT_MS",
  "BNB_RATE_WINDOW_REPORT_MS",
  "BNB_RATE_WINDOW_QUEST_MS",
  "BNB_RATE_WINDOW_GAME_MS",
  "BNB_RATE_QUEST_QUERY_PER_SESSION",
  "BNB_RATE_STAGE_CLEAR_MAP_PER_SESSION",
  "BNB_RATE_NPC_STATE_PER_SESSION",
  "BNB_RATE_NPC_SCRIPT_PER_SESSION",
  "BNB_RATE_NPC_AI_PER_SESSION",
  "BNB_RATE_NPC_BOSS_PER_SESSION",
  "BNB_RATE_ADMIN_AUTH_FAILURE_PER_IP",
  "BNB_MAX_TCP_QUEUED_BYTES_PER_SESSION",
  "BNB_RETENTION_SWEEP_INTERVAL_MS",
  "BNB_MAX_INVENTORY_ITEMS_PER_CHARACTER",
  "BNB_FIELD_ENCRYPTION_REQUIRED",
  "BNB_FIELD_ENCRYPTION_KEY",
] as const;

/** Runs `fn` with exactly the given variables set (undefined = unset) and every other second-pass knob cleared. */
function withSecondPassEnv<T>(values: Record<string, string | undefined>, fn: () => T): T {
  const merged: Record<string, string | undefined> = Object.fromEntries(SECOND_PASS_ENV.map((n) => [n, undefined]));
  Object.assign(merged, values);
  const previous = new Map<string, string | undefined>(Object.keys(merged).map((n) => [n, process.env[n]]));
  try {
    for (const [n, v] of Object.entries(merged)) {
      if (v === undefined) delete process.env[n];
      else process.env[n] = v;
    }
    return fn();
  } finally {
    for (const [n, v] of previous) {
      if (v === undefined) delete process.env[n];
      else process.env[n] = v;
    }
  }
}

describe("Second-pass abuse, queue, retention, bag, and encryption knobs", () => {
  const servers: GameServer[] = [];
  afterEach(() => {
    for (const s of servers.splice(0)) s.stop();
  });

  test("defaults equal the values previously hard-coded at each use site", () => {
    withSecondPassEnv({}, () => {
      const c = loadConfig(BASE);
      expect(c.rateLimits).toMatchObject({
        questQueryPerSession: 20,
        stageClearMapPerSession: 5,
        npcStatePerSession: 60,
        npcScriptPerSession: 30,
        npcAiPerSession: 60,
        npcBossPerSession: 60,
        adminAuthFailurePerIp: 20,
      });
      expect(c.rateLimitWindows).toEqual({
        authWindowMs: 900_000,
        shopTokenWindowMs: 900_000,
        chatWindowMs: 60_000,
        reportWindowMs: 60_000,
        questWindowMs: 60_000,
        gameWindowMs: 1_000,
      });
      expect(DEFAULT_RATE_LIMIT_WINDOWS.gameWindowMs).toBe(1_000);
      expect([c.maxSessionQueuedBytes, c.retentionSweepIntervalMs, c.economy.maxInventoryItemsPerCharacter]).toEqual([
        1_048_576,
        3_600_000,
        400,
      ]);
      expect(c.fieldEncryptionRequired).toBe(false);
      expect(DEFAULT_MAX_SESSION_QUEUED_BYTES).toBe(1_048_576);
      expect(DEFAULT_RETENTION_SWEEP_INTERVAL_MS).toBe(3_600_000);
    });
  });

  test("configured values are applied and the economy cap is read from the environment", () => {
    withSecondPassEnv(
      {
        BNB_RATE_WINDOW_QUEST_MS: "30000",
        BNB_RATE_QUEST_QUERY_PER_SESSION: "5",
        BNB_RATE_ADMIN_AUTH_FAILURE_PER_IP: "7",
        BNB_MAX_TCP_QUEUED_BYTES_PER_SESSION: "262144",
        BNB_RETENTION_SWEEP_INTERVAL_MS: "120000",
        BNB_MAX_INVENTORY_ITEMS_PER_CHARACTER: "120",
      },
      () => {
        const c = loadConfig(BASE);
        expect([c.rateLimitWindows.questWindowMs, c.rateLimits.questQueryPerSession, c.rateLimits.adminAuthFailurePerIp]).toEqual([
          30_000, 5, 7,
        ]);
        expect([c.maxSessionQueuedBytes, c.retentionSweepIntervalMs, c.economy.maxInventoryItemsPerCharacter]).toEqual([
          262_144, 120_000, 120,
        ]);
      },
    );
  });

  test("malformed or out-of-range second-pass values fail at startup, naming the variable", () => {
    const cases: Array<[Record<string, string>, string]> = [
      [{ BNB_RATE_WINDOW_GAME_MS: "999" }, "BNB_RATE_WINDOW_GAME_MS"],
      [{ BNB_RATE_WINDOW_AUTH_MS: "86400001" }, "BNB_RATE_WINDOW_AUTH_MS"],
      [{ BNB_RATE_ADMIN_AUTH_FAILURE_PER_IP: "0" }, "BNB_RATE_ADMIN_AUTH_FAILURE_PER_IP"],
      [{ BNB_RATE_NPC_AI_PER_SESSION: "1e2" }, "BNB_RATE_NPC_AI_PER_SESSION"],
      [{ BNB_MAX_TCP_QUEUED_BYTES_PER_SESSION: "1000" }, "BNB_MAX_TCP_QUEUED_BYTES_PER_SESSION"],
      [{ BNB_RETENTION_SWEEP_INTERVAL_MS: "30000" }, "BNB_RETENTION_SWEEP_INTERVAL_MS"],
      [{ BNB_MAX_INVENTORY_ITEMS_PER_CHARACTER: "401" }, "BNB_MAX_INVENTORY_ITEMS_PER_CHARACTER"],
      [{ BNB_MAX_INVENTORY_ITEMS_PER_CHARACTER: "0" }, "BNB_MAX_INVENTORY_ITEMS_PER_CHARACTER"],
      [{ BNB_FIELD_ENCRYPTION_REQUIRED: "yes" }, "BNB_FIELD_ENCRYPTION_REQUIRED"],
      [{ BNB_FIELD_ENCRYPTION_REQUIRED: "true" }, "BNB_FIELD_ENCRYPTION_KEY"],
    ];
    for (const [env, message] of cases) {
      withSecondPassEnv(env, () => {
        expect(() => loadConfig(BASE)).toThrow(message);
      });
    }
    // A key that satisfies the requirement is accepted.
    withSecondPassEnv({ BNB_FIELD_ENCRYPTION_REQUIRED: "true", BNB_FIELD_ENCRYPTION_KEY: "ab".repeat(32) }, () => {
      expect(loadConfig(BASE).fieldEncryptionRequired).toBe(true);
    });
  });

  test("the per-session TCP queue budget is injected: a small budget closes a slow peer sooner", () => {
    const slowSocket = () => ({ remoteAddress: "127.0.0.1", write: () => 0, end: () => {} });
    const packet = PacketWriter.base(C2S_OP.CLIENT_CHECKSUM_REPORT).raw(new Uint8Array(16));
    const drive = (maxQueuedBytes?: number): ClientSession => {
      const session = new ClientSession(7, "channel", slowSocket() as never, { onFrame() {}, onClose() {} }, maxQueuedBytes);
      for (let i = 0; i < 20 && !session.closed; i++) session.sendPacket(packet);
      return session;
    };
    const roomy = drive(undefined);
    const tight = drive(200);
    try {
      expect([roomy.closed, tight.closed]).toEqual([false, true]);
    } finally {
      roomy.close();
      tight.close();
    }
  });

  test("the bag cap comes from economy policy and the wire-safe ceiling stays 400", () => {
    const store = new GameStore(":memory:", false, 10, {
      economy: { ...DEFAULT_ECONOMY_POLICY, maxInventoryItemsPerCharacter: 2 },
    });
    try {
      const sn = store.createAccountWithCharacter("bagCfgUser", "pw", "BagCfg").characters[0]!.sn;
      // A new character already holds starter rows; the cap counts them, so measure remaining room from the real count.
      const used = store.getInventory(sn).length;
      expect([store.hasInventoryCapacity(sn, 2 - used), store.hasInventoryCapacity(sn, 3 - used)]).toEqual([true, false]);
    } finally {
      store.close();
    }
    expect(MAX_INVENTORY_ITEMS_PER_CHARACTER).toBe(400);
    expect(resolveEconomyPolicy({ BNB_MAX_INVENTORY_ITEMS_PER_CHARACTER: "120" }).maxInventoryItemsPerCharacter).toBe(120);
  });

  test("the Admin API locks out a source IP after the configured failed-token count, then recovers when the window slides", async () => {
    const token = "t".repeat(32);
    const server = new GameServer({
      ...BASE,
      adminPort: 0,
      shopPort: 0,
      guildIconPort: 0,
      dbPath: ":memory:",
      adminToken: token,
      rateLimits: { ...DEFAULT_RATE_LIMITS, adminAuthFailurePerIp: 3 },
      rateLimitWindows: { ...DEFAULT_RATE_LIMIT_WINDOWS, authWindowMs: 1_500 },
    });
    servers.push(server);
    await server.start();
    const url = `http://127.0.0.1:${server.ports.adminPort}/api/audit`;
    const status = (authorization?: string): Promise<number> =>
      fetch(url, { headers: authorization ? { authorization } : {} }).then((r) => r.status);

    expect([await status("Bearer wrong"), await status("Bearer wrong"), await status("Bearer wrong")]).toEqual([401, 401, 401]);
    // The fourth attempt is refused before token comparison, and the correct token is refused too while locked out.
    expect(await status("Bearer wrong")).toBe(429);
    expect(await status(`Bearer ${token}`)).toBe(429);
    await Bun.sleep(1_700);
    expect(await status(`Bearer ${token}`)).toBe(200);
  });
});

describe("Rabbit-tracking cap knob, audit-target scrubbing, and personal-data coverage", () => {
  const servers: GameServer[] = [];
  afterEach(() => {
    for (const s of servers.splice(0)) s.stop();
  });

  test("rabbit-tracking cap defaults to 512, accepts 16..4096, and rejects anything else", () => {
    withSecondPassEnv({}, () => expect(loadConfig(BASE).maxUnverifiedRabbitIdsPerRoom).toBe(512));
    withSecondPassEnv({ BNB_MAX_UNVERIFIED_RABBIT_IDS_PER_ROOM: "16" }, () =>
      expect(loadConfig(BASE).maxUnverifiedRabbitIdsPerRoom).toBe(16),
    );
    withSecondPassEnv({ BNB_MAX_UNVERIFIED_RABBIT_IDS_PER_ROOM: "4096" }, () =>
      expect(loadConfig(BASE).maxUnverifiedRabbitIdsPerRoom).toBe(4096),
    );
    for (const bad of ["15", "4097", "1e3", "x"]) {
      withSecondPassEnv({ BNB_MAX_UNVERIFIED_RABBIT_IDS_PER_ROOM: bad }, () =>
        expect(() => loadConfig(BASE)).toThrow("BNB_MAX_UNVERIFIED_RABBIT_IDS_PER_ROOM"),
      );
    }
  });

  test("the configured rabbit cap is the value the running RoomManager enforces", async () => {
    let server!: GameServer;
    withSecondPassEnv({ BNB_MAX_UNVERIFIED_RABBIT_IDS_PER_ROOM: "16" }, () => {
      server = new GameServer({ ...BASE, adminPort: -1, shopPort: 0, guildIconPort: 0, dbPath: ":memory:" });
    });
    servers.push(server);
    await server.start();
    expect(server.rooms.maxUnverifiedRabbitIdsPerRoom).toBe(16);
  });

  test("the configurable item-period ceiling matches the store and admin ceiling (3650 days)", () => {
    expect(MAX_SHOP_PERIOD_DAYS).toBe(3650);
    withSecondPassEnv({ BNB_DEFAULT_ITEM_PERIOD_DAYS: "3650" }, () =>
      expect(loadConfig(BASE).economy.defaultItemPeriodDays).toBe(3650),
    );
    withSecondPassEnv({ BNB_DEFAULT_ITEM_PERIOD_DAYS: "3651" }, () =>
      expect(() => loadConfig(BASE)).toThrow("BNB_DEFAULT_ITEM_PERIOD_DAYS"),
    );
  });

  test("survival initial lives default to 3, accept 1..99, and reject anything else", () => {
    withSecondPassEnv({}, () => expect(loadConfig(BASE).survivalDefaultLives).toBe(3));
    withSecondPassEnv({ BNB_SURVIVAL_DEFAULT_LIVES: "1" }, () => expect(loadConfig(BASE).survivalDefaultLives).toBe(1));
    withSecondPassEnv({ BNB_SURVIVAL_DEFAULT_LIVES: "99" }, () => expect(loadConfig(BASE).survivalDefaultLives).toBe(99));
    for (const bad of ["0", "100", "1e1", "x"]) {
      withSecondPassEnv({ BNB_SURVIVAL_DEFAULT_LIVES: bad }, () =>
        expect(() => loadConfig(BASE)).toThrow("BNB_SURVIVAL_DEFAULT_LIVES"),
      );
    }
  });

  test("the configured survival lives are the value a new survival room starts with", async () => {
    let server!: GameServer;
    withSecondPassEnv({ BNB_SURVIVAL_DEFAULT_LIVES: "5" }, () => {
      server = new GameServer({ ...BASE, adminPort: -1, shopPort: 0, guildIconPort: 0, dbPath: ":memory:" });
    });
    servers.push(server);
    await server.start();
    expect(server.rooms.survivalDefaultLives).toBe(5);
  });

  test("admin audit rows store a masked remote address when BNB_ADMIN_AUDIT_IP_MODE=masked", async () => {
    const server = new GameServer({
      ...BASE,
      adminPort: 0,
      shopPort: 0,
      guildIconPort: 0,
      dbPath: ":memory:",
      adminAuditIpMode: "masked",
    });
    servers.push(server);
    await server.start();
    const base = `http://127.0.0.1:${server.ports.adminPort}`;
    const write = await fetch(`${base}/api/grant`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ charId: "NOPE-NOT-A-CHAR", deltaLucci: 1, itemId: 5001 }),
    });
    expect(write.status).toBeGreaterThanOrEqual(400);
    const store = (server as unknown as { store: GameStore }).store;
    const rows = store.listAdminAudit(10);
    expect(rows.length).toBeGreaterThan(0);
    for (const row of rows) expect(row.remote_ip).toBe("127.0.0.0");
  });

  test("admin /api/grant on a full bag returns 409 and changes no Lucci or bag contents", async () => {
    const server = new GameServer({ ...BASE, adminPort: 0, shopPort: 0, guildIconPort: 0, dbPath: ":memory:" });
    servers.push(server);
    await server.start();
    const store = (server as unknown as { store: GameStore }).store;
    const ch = store.createAccountWithCharacter("grantFull", "pw", "GrantFull").characters[0]!;
    while (store.getInventory(ch.sn).length < MAX_INVENTORY_ITEMS_PER_CHARACTER) {
      store.grantItemToChar(ch.sn, 5001, 1, 0);
    }
    const lucciBefore = store.getCharacterBySn(ch.sn)!.lucci;
    const res = await fetch(`http://127.0.0.1:${server.ports.adminPort}/api/grant`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ charId: ch.char_id, deltaLucci: 500, itemId: 5001 }),
    });
    expect(res.status).toBe(409);
    expect(store.getCharacterBySn(ch.sn)!.lucci).toBe(lucciBefore);
    expect(store.getInventory(ch.sn)).toHaveLength(MAX_INVENTORY_ITEMS_PER_CHARACTER);
  });

  test("deleting an account clears a guild notice its character wrote and keeps operator notices", () => {
    const store = new GameStore(":memory:");
    try {
      const writer = store.createAccountWithCharacter("noticeWriter", "pw", "NoticeWriter").characters[0]!;
      store.createAccountWithCharacter("noticeOther", "pw", "NoticeOther");
      const writerAccount = store.getAccountByUsername("noticeWriter")!;
      const guildByWriter = store.createGuild("NoticeGuildA");
      store.setGuildNotice(guildByWriter.id, "written by a player", writer.char_id);
      const guildByOperator = store.createGuild("NoticeGuildB");
      store.setGuildNotice(guildByOperator.id, "operator announcement");

      expect(store.deleteAccount(writerAccount.id)).toEqual({ ok: true, characters: 1 });

      const a = store.getGuild(guildByWriter.id)!;
      expect(a.notice).toBe("");
      expect(a.notice_author_char_id).toBe("");
      const b = store.getGuild(guildByOperator.id)!;
      expect(b.notice).toBe("operator announcement");
    } finally {
      store.close();
    }
  });

  test("a notice written by a character of another account survives an unrelated account deletion", () => {
    const store = new GameStore(":memory:");
    try {
      const keeper = store.createAccountWithCharacter("noticeKeeper", "pw", "NoticeKeeper").characters[0]!;
      store.createAccountWithCharacter("noticeRemoved", "pw", "NoticeRemoved");
      const removedAccount = store.getAccountByUsername("noticeRemoved")!;
      const guild = store.createGuild("NoticeGuildC");
      store.setGuildNotice(guild.id, "kept", keeper.char_id);

      expect(store.deleteAccount(removedAccount.id)).toEqual({ ok: true, characters: 1 });

      expect(store.getGuild(guild.id)!.notice).toBe("kept");
      expect(store.getGuild(guild.id)!.notice_author_char_id).toBe(keeper.char_id);
    } finally {
      store.close();
    }
  });

  test("deleting an account replaces admin-audit targets that name it and keeps the audit row", () => {
    const store = new GameStore(":memory:");
    try {
      const a = store.createAccountWithCharacter("auditA", "pw", "AuditA").characters[0]!;
      store.createAccountWithCharacter("auditB", "pw", "AuditB");
      const accA = store.getAccountByUsername("auditA")!;
      store.recordAdminAudit({ remoteIp: "198.51.100.7", method: "POST", route: "/api/ban", status: 200, target: "auditA" });
      store.recordAdminAudit({ remoteIp: "198.51.100.7", method: "POST", route: "/api/hackban", status: 200, target: a.char_id });
      store.recordAdminAudit({ remoteIp: "198.51.100.7", method: "POST", route: "/api/mute", status: 200, target: "auditB" });

      expect(store.deleteAccount(accA.id)).toEqual({ ok: true, characters: 1 });

      const rows = store
        .listAdminAudit(10)
        .sort((x, y) => x.id - y.id)
        .map((r) => [r.route, r.status, r.remote_ip, r.target]);
      expect(rows).toEqual([
        ["/api/ban", 200, "198.51.100.7", "(deleted)"],
        ["/api/hackban", 200, "198.51.100.7", "(deleted)"],
        ["/api/mute", 200, "198.51.100.7", "auditB"],
      ]);
    } finally {
      store.close();
    }
  });

  test("every text column in the schema has a reviewed personal-data policy (unreviewed new columns fail)", () => {
    const store = new GameStore(":memory:");
    try {
      const POLICY: Record<string, string> = {
        "accounts.username": "account row: deleted with the account",
        "accounts.password_hash": "account row: deleted with the account",
        "accounts.ssn": "account row: deleted with the account",
        "accounts.email": "account row: deleted with the account",
        "characters.char_id": "character: deleted via accounts FK cascade",
        "characters.nick": "character: deleted via accounts FK cascade",
        "characters.title": "character: deleted via accounts FK cascade",
        "characters.intro": "character: deleted via accounts FK cascade",
        "characters.real_name": "character: deleted via accounts FK cascade",
        "characters.profile_comment": "character: deleted via accounts FK cascade",
        "inventory.meta": "character: deleted via characters FK cascade",
        "friends.memo": "character: deleted via characters FK cascade",
        "couples.message": "character: deleted via characters FK cascade",
        "couples.bio": "character: deleted via characters FK cascade",
        "player_reports.reason": "reporter character cascades; reports naming a deleted target are removed",
        "player_reports.target_id": "rows naming a deleted character are removed",
        "memos.from_id": "rows naming a deleted character are removed",
        "memos.to_id": "rows naming a deleted character are removed",
        "memos.body": "rows naming a deleted character are removed",
        "match_history.players_json": "charId entries replaced with (deleted); outcomes kept for totals",
        "admin_audit.target": "identifier naming the deleted account replaced with (deleted)",
        "admin_audit.remote_ip": "operator-side record; no account identifier",
        "admin_audit.method": "operator-side record; no account identifier",
        "admin_audit.route": "operator-side record; no account identifier",
        "guilds.name": "not personal: guild label with no account link",
        "guilds.icon_blob": "not personal: guild icon",
        "guilds.notice": "player-written notice: cleared on deletion of its author (guilds.notice_author_char_id); operator-written and pre-migration notices have no author link and are kept",
        "guilds.notice_author_char_id": "author link: cleared with the notice when its author account is deleted",
        "shop_catalog.name": "not personal: catalog data",
        "reward_pool_items.label": "not personal: reward configuration",
        "reward_pool_items.pool_name": "not personal: reward configuration",
        "coupons.code": "not personal: coupon code (shared by design)",
        "coupon_claims.code": "not personal: coupon code (shared by design)",
      };
      const tables = store.db
        .query<{ name: string }, []>("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .all();
      const seen = new Set<string>();
      const unclassified: string[] = [];
      for (const { name } of tables) {
        const cols = store.db.query<{ name: string; type: string }, []>(`PRAGMA table_info(${name})`).all();
        for (const col of cols) {
          if (!/TEXT|BLOB|^$/i.test(col.type)) continue;
          const key = `${name}.${col.name}`;
          seen.add(key);
          if (!(key in POLICY)) unclassified.push(key);
        }
      }
      const stale = Object.keys(POLICY).filter((key) => !seen.has(key));
      expect(unclassified).toEqual([]);
      expect(stale).toEqual([]);
    } finally {
      store.close();
    }
  });
});

