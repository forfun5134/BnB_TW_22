import { closeSync, existsSync, fstatSync, openSync, readSync, writeFileSync } from "node:fs";
import type { TCPSocketListener } from "bun";
import {
  assertAdminAccessConfig,
  type ServerConfig,
  ipv4ToUint32Net,
  loadConfig,
  resolveChannelEntries,
  unverifiedUdpSettingWarnings,
} from "../config.ts";
import { parseFieldEncryptionKey } from "../db/fieldCrypto.ts";
import { GameStore, MAX_INVENTORY_ITEMS_PER_CHARACTER } from "../db/store.ts";
import { buildDynMapEntries, loadFxGameData, loadFxIdxMaps } from "../protocol/fxidx.ts";
import { EXCHANGE_ACTION, STAGE_ID } from "../protocol/opcodes.ts";
import {
  buildChannelListSmartStream,
  buildDynMapInfoSmartStream,
  buildEmptyDynImgSmartStream,
  buildEmptyPackageMapSmartStream,
  buildMultiSvrSmartStream,
  buildSsi1File,
  MAX_SSI1_FILE_BYTES,
  parseSsi1File,
  CHANNEL_NO_LIMIT_MAX,
} from "../protocol/smartstream.ts";
import { type AdminServerHandle, startAdminServer } from "./admin.ts";
import { PacketRouter } from "./handlers.ts";
import { buildShopCatalogBytes } from "./handlers/context.ts";
import { ensureFxShopCatalog } from "./shop-fx-catalog.ts";
import { RoomManager } from "./rooms.ts";
import { ClientSession, bumpSessionIndexGeneration, normalizeRemoteIp } from "./session.ts";
import type { AuthTokenEntry, SessionRole, SmartDataCache } from "./types.ts";
import { type UdpEndpoints, startUdpServers } from "./udp.ts";

type ListenerPort = readonly [name: string, port: number];

function assertUniqueListenerPorts(protocol: "TCP" | "UDP", bindings: ListenerPort[]): void {
  const namesByPort = new Map<number, string>();
  for (const [name, port] of bindings) {
    if (port === 0) continue; // Port zero asks the OS for an independent ephemeral port.
    const existingName = namesByPort.get(port);
    if (existingName) {
      throw new Error(`Port conflict: ${protocol} port ${port} is assigned to both ${existingName} and ${name}.`);
    }
    namesByPort.set(port, name);
  }
}

function resolveUdpListenerPort(configuredPort: number, tcpPort: number, name: string): number {
  if (configuredPort !== 0) return configuredPort;
  if (tcpPort >= 65535) {
    throw new Error(`Cannot derive ${name}: the operating system assigned TCP port ${tcpPort}, which has no valid +1 UDP port.`);
  }
  return tcpPort + 1;
}

function assertNoDuplicateConfiguredListenerPorts(config: ServerConfig): void {
  const tcpBindings: ListenerPort[] = [
    ["loginPort", config.loginPort],
    ["gamePort", config.gamePort],
    ["shopPort", config.shopPort],
    ["guildIconPort", config.guildIconPort],
  ];
  if (config.adminPort >= 0) tcpBindings.push(["adminPort", config.adminPort]);
  assertUniqueListenerPorts("TCP", tcpBindings);
  assertUniqueListenerPorts("UDP", [
    ["udpProbePort", config.udpProbePort],
    ["udpRelayPort", config.udpRelayPort],
  ]);
}

const warnedAssetFallbacks = new Set<string>();

function warnAssetFallback(filePath: string, reason: string): void {
  const key = `${filePath}:${reason}`;
  if (warnedAssetFallbacks.has(key)) return;
  warnedAssetFallbacks.add(key);
  console.warn(`[assets] ${filePath}: ${reason}; using an empty SmartStream fallback`);
}

function readBoundedFile(filePath: string, maxBytes: number, label: string): Uint8Array {
  const fd = openSync(filePath, "r");
  try {
    const size = fstatSync(fd).size;
    if (!Number.isSafeInteger(size) || size < 0 || size > maxBytes) {
      throw new RangeError(`${label} file size ${size} exceeds local limit ${maxBytes}`);
    }
    const bytes = Buffer.allocUnsafe(size);
    let total = 0;
    while (total < size) {
      const read = readSync(fd, bytes, total, size - total, total);
      if (read <= 0) throw new Error(`Unexpected EOF while reading ${label}`);
      total += read;
    }
    return bytes;
  } finally {
    closeSync(fd);
  }
}

function loadOptionalSsi1SmartStream(filePath: string): Uint8Array {
  if (!existsSync(filePath)) {
    warnAssetFallback(filePath, "resource is missing");
    return buildEmptyPackageMapSmartStream();
  }
  try {
    return parseSsi1File(readBoundedFile(filePath, MAX_SSI1_FILE_BYTES, "ssi1")).smartStream;
  } catch (error) {
    warnAssetFallback(filePath, `resource could not be parsed (${String(error)})`);
    return buildEmptyPackageMapSmartStream();
  }
}

export function buildMultiSvrBytes(config: Pick<ServerConfig, "serverGroupName" | "publicIp">, loginPort: number): Uint8Array {
  return buildMultiSvrSmartStream(
    [{ name: config.serverGroupName, desc: "BnB TW v22", attr: 0 }],
    [{ ipNet: ipv4ToUint32Net(config.publicIp), port: loginPort, groupIdx: 0 }],
    0,
  );
}

export function buildMultiSvrSsi1File(
  config: Pick<ServerConfig, "serverGroupName" | "publicIp"> & { loginPort: number },
): Uint8Array {
  return buildSsi1File(buildMultiSvrBytes(config, config.loginPort));
}

function buildChannelListBytes(config: ServerConfig): Uint8Array {
  return buildChannelListSmartStream(
    resolveChannelEntries(config).map((ch) => ({
      name: ch.name,
      maxUsers: ch.maxUsers,
      channelKind: ch.channelKind, // Normal channel (`!sub_59DC29()` -> `CAStage`, auto-focused on Tab 0 via `sub_56CE10`)
      chType: ch.chType,
      communityTag: 0,
      restrictionFlags: 0,
      tabIndex: ch.tabIndex,
      minGrade: 0,
      maxGrade: CHANNEL_NO_LIMIT_MAX,
      minLevel: 0,
      maxLevel: CHANNEL_NO_LIMIT_MAX,
    })),
  );
}

function loadWorkspaceSmartData(config: ServerConfig, store: GameStore): SmartDataCache {
  const maps = loadFxIdxMaps();
  const fxGameData = loadFxGameData();
  if (fxGameData) {
    // List every ItemAttr item in the shop before fxstock is built (existing rows are kept).
    const shopFx = ensureFxShopCatalog(store, fxGameData);
    if (shopFx.skipped.length > 0) console.warn(`[shop] ${shopFx.skipped.length} ItemAttr kinds have no Fx asset and were not listed`);
    if (shopFx.repriced > 0) console.warn(`[shop] re-priced ${shopFx.repriced} placeholder rows to the current default price`);
  }
  return {
    csysstr: loadOptionalSsi1SmartStream("csysstr.ssd"),
    filterstr: loadOptionalSsi1SmartStream("filterstr.ssd"),
    stringtable: loadOptionalSsi1SmartStream("stringtable.ini"),
    fxstock: buildShopCatalogBytes(store),
    packagemap: buildEmptyPackageMapSmartStream(),
    multisvr: buildMultiSvrBytes(config, config.loginPort),
    dynimg: buildEmptyDynImgSmartStream(),
    dynmapinfo: buildDynMapInfoSmartStream(buildDynMapEntries(maps, fxGameData)),
    channelList: buildChannelListBytes(config),
    maps,
    fxGameData,
  };
}

export class GameServer {
  public readonly config: ServerConfig;
  public readonly store: GameStore;
  public readonly smartData: SmartDataCache;
  public readonly rooms: RoomManager;
  public readonly router: PacketRouter;

  private readonly sessions = new Map<number, ClientSession>();
  private readonly tokens = new Map<number, AuthTokenEntry>();
  private pendingTcpWriteBytes = 0;
  private nextSessionId = 1;
  private startedAt = Date.now();

  private loginListener: TCPSocketListener<ClientSession> | null = null;
  private gameListener: TCPSocketListener<ClientSession> | null = null;
  private shopListener: TCPSocketListener<ClientSession> | null = null;
  private guildIconListener: TCPSocketListener<ClientSession> | null = null;
  private udpEndpoints: UdpEndpoints | null = null;
  private adminHandle: AdminServerHandle | null = null;
  private idleSweepTimer: ReturnType<typeof setInterval> | null = null;
  private retentionTimer: ReturnType<typeof setInterval> | null = null;
  private startAttempted = false;
  private stopped = false;

  constructor(overrides: Partial<ServerConfig> = {}) {
    this.config = loadConfig(overrides);
    this.store = new GameStore(this.config.dbPath, this.config.seedDevelopmentData, this.config.passwordHashCost, {
      fieldKey: parseFieldEncryptionKey(this.config.fieldEncryptionKey),
      economy: this.config.economy,
    });
    const plaintextFields = this.store.countPlaintextAccountFields();
    if (plaintextFields > 0) {
      console.warn(`[security] ${plaintextFields} account row(s) hold plaintext SSN/email; set BNB_FIELD_ENCRYPTION_KEY to seal them`);
    } else if (
      !this.config.fieldEncryptionKey &&
      (this.store.db
        .query<{ n: number }, []>("SELECT COUNT(*) AS n FROM accounts WHERE ssn != '' OR email != ''")
        .get()?.n ?? 0) > 0
    ) {
      console.warn("[security] accounts store SSN/email in plaintext because BNB_FIELD_ENCRYPTION_KEY is unset");
    }
    this.smartData = loadWorkspaceSmartData(this.config, this.store);
    this.rooms = new RoomManager(
      this.store,
      () =>
        Array.from(this.sessions.values()).filter(
          (s) =>
            s.role === "channel" &&
            !s.channelEntryRevoked &&
            s.stage === STAGE_ID.LOBBY &&
            s.roomSn === null,
        ),
      (id) => this.sessions.get(id),
      () => this.smartData.maps,
      () => ({
        publicIp: this.config.publicIp,
        udpRelayPort: this.ports.udpRelayPort,
        udpRelayMode: this.config.udpRelayMode,
      }),
      () => this.smartData.fxGameData ?? null,
      (s) => this.router.redirectToStage(s, STAGE_ID.LOBBY),
      (sess) => this.udpEndpoints?.getSessionEndpoint(sess.id) ?? null,
      (sessionId) => this.udpEndpoints?.evictSession(sessionId),
    );
    this.rooms.matchInitDelayMs = this.config.matchInitDelayMs;
    this.rooms.kartFinishLap = this.config.kartFinishLap;
    this.rooms.economy = this.config.economy;
    this.rooms.kartMinProgressIntervalMs = this.config.kartMinProgressIntervalMs;
    this.rooms.stageClearRespawnDelayMs = this.config.stageClearRespawnDelayMs;
    Object.assign(this.rooms, this.config.roomTimers);
    this.rooms.maxUnverifiedRabbitIdsPerRoom = this.config.maxUnverifiedRabbitIdsPerRoom;
    this.rooms.survivalRespawnDelayMs = this.config.survivalRespawnDelayMs;
    this.rooms.survivalDefaultLives = this.config.survivalDefaultLives;
    this.router = new PacketRouter({
      config: this.config,
      store: this.store,
      smartData: this.smartData,
      rooms: this.rooms,
      tokens: this.tokens,
      getAllSessions: () => this.sessions.values(),
      getActiveChannelCount: (channelEntryIndex, excludingSessionIds) =>
        Array.from(this.sessions.values()).filter(
          (s) =>
            s.role === "channel" &&
            !s.closed &&
            !s.channelEntryRevoked &&
            s.activeChar !== null &&
            (channelEntryIndex === undefined || s.channelEntryIndex === channelEntryIndex) &&
            !excludingSessionIds?.has(s.id),
        ).length,
      getPortInfo: () => this.ports,
    });
  }

  get ports(): {
    loginPort: number;
    gamePort: number;
    shopPort: number;
    guildIconPort: number;
    udpProbePort: number;
    udpRelayPort: number;
    adminPort: number | null;
  } {
    return {
      loginPort: this.loginListener?.port ?? this.config.loginPort,
      gamePort: this.gameListener?.port ?? this.config.gamePort,
      shopPort: this.shopListener?.port ?? this.config.shopPort,
      guildIconPort: this.guildIconListener?.port ?? this.config.guildIconPort,
      udpProbePort: this.udpEndpoints?.probePort ?? this.config.udpProbePort,
      udpRelayPort: this.udpEndpoints?.relayPort ?? this.config.udpRelayPort,
      adminPort: this.adminHandle ? this.adminHandle.port : null,
    };
  }

  refreshShopCatalog(): void {
    this.smartData.fxstock = buildShopCatalogBytes(this.store);
  }

  /** Builds a `CA.exe`-compatible `multisvr.ssd` (`ssi1`) targeting this server's `publicIp:loginPort`. */
  buildMultiSvrSsi1(): Uint8Array {
    return buildSsi1File(this.smartData.multisvr);
  }

  /** Writes `multisvr.ssd` (or a custom path) so `CA.exe` connects straight to this server. */
  writeMultiSvrFile(filePath = "multisvr.ssd"): string {
    writeFileSync(filePath, this.buildMultiSvrSsi1());
    return filePath;
  }

  private adjustPendingTcpWriteBytes(deltaBytes: number): boolean {
    if (!Number.isSafeInteger(deltaBytes)) return false;
    if (deltaBytes > 0 && this.pendingTcpWriteBytes + deltaBytes > this.config.maxTcpQueuedBytes) return false;
    const next = this.pendingTcpWriteBytes + deltaBytes;
    if (next < 0) {
      console.error(`[tcp] application write-queue accounting underflow: ${this.pendingTcpWriteBytes} + ${deltaBytes}`);
      this.pendingTcpWriteBytes = 0;
      return false;
    }
    this.pendingTcpWriteBytes = next;
    return true;
  }

  /** True when `rawAddr` already holds `maxTcpSessionsPerIp` active sessions (0 disables the cap). */
  private isOverPerIpTcpCap(rawAddr: string | undefined): boolean {
    const limit = this.config.maxTcpSessionsPerIp;
    if (limit === 0) return false;
    const ip = normalizeRemoteIp(rawAddr);
    let count = 0;
    for (const s of this.sessions.values()) {
      if (s.remoteIp === ip && ++count >= limit) return true;
    }
    return false;
  }

  private createTcpServer(role: SessionRole, port: number): TCPSocketListener<ClientSession> {
    return Bun.listen<ClientSession>({
      hostname: this.config.bindHost,
      port,
      socket: {
        open: (socket) => {
          const overGlobalCap = this.sessions.size >= this.config.maxTcpSessions;
          const overPerIpCap = this.isOverPerIpTcpCap(socket.remoteAddress);
          if (overGlobalCap || overPerIpCap) {
            // Application admission caps shared by login, channel, shop, and GuildIcon listeners.
            try {
              socket.end();
            } catch {
              // A peer can close while the over-cap socket is being rejected.
            }
            return;
          }
          const sess = new ClientSession(this.nextSessionId++, role, socket, {
            onFrame: (s, frame) => this.router.dispatch(s, frame),
            onPendingTcpWriteBytesChange: (deltaBytes) => this.adjustPendingTcpWriteBytes(deltaBytes),
            onClose: (s) => {
              if (s.exchange) {
                this.router.cleanupExchange(s, EXCHANGE_ACTION.LEAVE_11);
              }
              if (s.roomSn !== null) {
                this.rooms.leaveRoom(s, 0);
              }
              this.router.clearPendingSocialRequests(s);
              this.router.clearSessionRateLimits(s.id);
              this.udpEndpoints?.evictSession(s.id);
              this.sessions.delete(s.id);
              bumpSessionIndexGeneration();
            },
          }, this.config.maxSessionQueuedBytes);
          socket.data = sess;
          this.sessions.set(sess.id, sess);
          bumpSessionIndexGeneration();
          sess.sendGreeting();
        },
        data: (socket, data) => {
          socket.data?.handleData(data);
        },
        drain: (socket) => {
          socket.data?.handleDrain();
        },
        close: (socket) => {
          socket.data?.handleClose();
        },
        error: (socket, err) => {
          console.error(`[tcp:${role}/${socket.data?.id ?? "?"}] socket error:`, err);
          socket.data?.handleClose();
        },
      },
    });
  }

  async start(): Promise<void> {
    if (this.stopped) throw new Error("GameServer has already been stopped and cannot be restarted.");
    if (this.startAttempted) throw new Error("GameServer.start() may only be called once.");
    this.startAttempted = true;
    try {
      assertAdminAccessConfig(this.config);
      assertNoDuplicateConfiguredListenerPorts(this.config);
      this.loginListener = this.createTcpServer("login", this.config.loginPort);
      this.gameListener = this.createTcpServer("channel", this.config.gamePort);
      this.shopListener = this.createTcpServer("shop", this.config.shopPort);
      this.guildIconListener = this.createTcpServer("guildicon", this.config.guildIconPort);

      this.smartData.multisvr = buildMultiSvrBytes(this.config, this.ports.loginPort);

      // CA.exe always targets TCP + 1. When TCP asked the OS for an ephemeral port, derive
      // the corresponding UDP port from the actual bound TCP port rather than choosing a
      // second unrelated ephemeral port.
      const udpProbePort = resolveUdpListenerPort(this.config.udpProbePort, this.ports.loginPort, "udpProbePort");
      const udpRelayPort = resolveUdpListenerPort(this.config.udpRelayPort, this.ports.gamePort, "udpRelayPort");
      assertUniqueListenerPorts("UDP", [
        ["udpProbePort", udpProbePort],
        ["udpRelayPort", udpRelayPort],
      ]);

      this.startedAt = Date.now();
      this.udpEndpoints = await startUdpServers({
        bindHost: this.config.bindHost,
        probePort: udpProbePort,
        relayPort: udpRelayPort,
        getSessions: () => this.sessions.values(),
        rooms: this.rooms,
        protection: {
          maxFramesPerDatagram: this.config.udpMaxFramesPerDatagram,
          relayFramesPerSecond: this.config.udpRelayFramesPerSecond,
          relayBurstFrames: this.config.udpRelayBurstFrames,
          sourcePacketsPerSecond: this.config.udpSourcePacketsPerSecond,
          sourceBytesPerSecond: this.config.udpSourceBytesPerSecond,
          sourceFramesPerSecond: this.config.udpSourceFramesPerSecond,
          globalPacketsPerSecond: this.config.udpGlobalPacketsPerSecond,
          globalBytesPerSecond: this.config.udpGlobalBytesPerSecond,
          globalFramesPerSecond: this.config.udpGlobalFramesPerSecond,
          endpointIdleTimeoutMs: this.config.udpEndpointIdleTimeoutMs,
          endpointRebindIdleMs: this.config.udpEndpointRebindIdleMs,
          maxTrackedSources: this.config.udpMaxTrackedSources,
          bucketBurstSeconds: this.config.udpBucketBurstSeconds,
          endpointSweepMs: this.config.udpEndpointSweepMs,
          endpointSweepMinMs: this.config.udpEndpointSweepMinMs,
          endpointSweepMaxMs: this.config.udpEndpointSweepMaxMs,
        },
        legacyIpPortRelay: this.config.udpLegacyIpPortRelay,
      });
      for (const warning of unverifiedUdpSettingWarnings(this.config)) console.warn(warning);

      this.adminHandle = startAdminServer({
        config: this.config,
        store: this.store,
        rooms: this.rooms,
        startedAt: this.startedAt,
        getAllSessions: () => this.sessions.values(),
        getPorts: () => this.ports,
        getUdpStats: () => this.udpEndpoints?.getStats() ?? null,
        refreshShopCatalog: () => this.refreshShopCatalog(),
      });

      if (this.config.idleSessionTimeoutMs > 0) {
        const intervalMs = Math.min(30_000, Math.max(25, Math.floor(this.config.idleSessionTimeoutMs / 2)));
        this.idleSweepTimer = setInterval(() => {
          this.sweepIdleSessions();
        }, intervalMs);
        this.idleSweepTimer.unref?.();
      }

      const overCap = this.store.listCharactersOverInventoryCap();
      if (overCap.length > 0) {
        console.warn(
          `[inventory] ${overCap.length} character(s) exceed the ${this.config.economy.maxInventoryItemsPerCharacter}-item bag cap; ` +
            `new items are refused until they drop below it: ${overCap
              .map((c) => `${c.char_id}=${c.items}`)
              .join(", ")}`,
        );
      }

      const retention = {
        memoDays: this.config.memoRetentionDays,
        reportDays: this.config.reportRetentionDays,
        matchHistoryDays: this.config.matchHistoryRetentionDays,
        adminAuditDays: this.config.adminAuditRetentionDays,
      };
      if (
        retention.memoDays > 0 ||
        retention.reportDays > 0 ||
        retention.matchHistoryDays > 0 ||
        retention.adminAuditDays > 0
      ) {
        // Operator opt-in only: with all windows at 0 (the default) nothing is deleted.
        const runRetentionSweep = (): void => {
          try {
            const purged = this.store.purgeExpiredRecords(retention);
            if (purged.memos + purged.reports + purged.matches + purged.audits > 0) {
              console.log(
                `[retention] purged memos=${purged.memos} reports=${purged.reports} matches=${purged.matches} audits=${purged.audits}`,
              );
            }
          } catch (err) {
            console.error("[retention] sweep failed:", err);
          }
        };
        runRetentionSweep();
        this.retentionTimer = setInterval(runRetentionSweep, this.config.retentionSweepIntervalMs);
        this.retentionTimer.unref?.();
      }
    } catch (error) {
      // A failed startup is atomic from the caller's perspective: release every listener
      // opened earlier in this method before propagating the original bind/config error.
      this.stop();
      throw error;
    }
  }

  sweepIdleSessions(nowMs = Date.now()): number {
    const timeoutMs = this.config.idleSessionTimeoutMs;
    if (timeoutMs <= 0) return 0;
    let swept = 0;
    for (const sess of Array.from(this.sessions.values())) {
      if (!sess.closed && nowMs - sess.lastFrameAtMs >= timeoutMs) {
        sess.close();
        swept++;
      }
    }
    return swept;
  }

  stop(): void {
    if (this.stopped) return;
    this.stopped = true;
    if (this.idleSweepTimer) {
      clearInterval(this.idleSweepTimer);
      this.idleSweepTimer = null;
    }
    if (this.retentionTimer) {
      clearInterval(this.retentionTimer);
      this.retentionTimer = null;
    }
    this.adminHandle?.stop();
    this.adminHandle = null;
    for (const sess of Array.from(this.sessions.values())) {
      sess.close();
    }
    this.sessions.clear();
    this.tokens.clear();
    this.rooms.clearAll();
    this.loginListener?.stop(true);
    this.gameListener?.stop(true);
    this.shopListener?.stop(true);
    this.guildIconListener?.stop(true);
    this.udpEndpoints?.stop();
    this.loginListener = null;
    this.gameListener = null;
    this.shopListener = null;
    this.guildIconListener = null;
    this.udpEndpoints = null;
    this.store.close();
  }
}
