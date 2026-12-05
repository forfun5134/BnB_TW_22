import { existsSync, readFileSync, writeFileSync } from "node:fs";
import type { TCPSocketListener } from "bun";
import { assertAdminAccessConfig, type ServerConfig, ipv4ToUint32Net, loadConfig, resolveChannelEntries } from "../config.ts";
import { GameStore } from "../db/store.ts";
import { loadFxGameData, loadFxIdxMaps } from "../protocol/fxidx.ts";
import { EXCHANGE_ACTION, STAGE_ID } from "../protocol/opcodes.ts";
import {
  buildChannelListSmartStream,
  buildEmptyDynImgSmartStream,
  buildEmptyPackageMapSmartStream,
  buildMultiSvrSmartStream,
  buildSsi1File,
  parseSsi1File,
} from "../protocol/smartstream.ts";
import { type AdminServerHandle, startAdminServer } from "./admin.ts";
import { PacketRouter } from "./handlers.ts";
import { buildShopCatalogBytes } from "./handlers/context.ts";
import { RoomManager } from "./rooms.ts";
import { ClientSession } from "./session.ts";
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

function loadOptionalSsi1SmartStream(filePath: string): Uint8Array {
  if (!existsSync(filePath)) return buildEmptyPackageMapSmartStream();
  try {
    return parseSsi1File(readFileSync(filePath)).smartStream;
  } catch {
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
      maxGrade: 250,
      minLevel: 0,
      maxLevel: 250,
    })),
  );
}

function loadWorkspaceSmartData(config: ServerConfig, store: GameStore): SmartDataCache {
  return {
    csysstr: loadOptionalSsi1SmartStream("csysstr.ssd"),
    filterstr: loadOptionalSsi1SmartStream("filterstr.ssd"),
    stringtable: loadOptionalSsi1SmartStream("stringtable.ini"),
    fxstock: buildShopCatalogBytes(store),
    packagemap: buildEmptyPackageMapSmartStream(),
    multisvr: buildMultiSvrBytes(config, config.loginPort),
    dynimg: buildEmptyDynImgSmartStream(),
    channelList: buildChannelListBytes(config),
    maps: loadFxIdxMaps(),
    fxGameData: loadFxGameData(),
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
  private nextSessionId = 1;
  private startedAt = Date.now();

  private loginListener: TCPSocketListener<ClientSession> | null = null;
  private gameListener: TCPSocketListener<ClientSession> | null = null;
  private shopListener: TCPSocketListener<ClientSession> | null = null;
  private guildIconListener: TCPSocketListener<ClientSession> | null = null;
  private udpEndpoints: UdpEndpoints | null = null;
  private adminHandle: AdminServerHandle | null = null;
  private idleSweepTimer: ReturnType<typeof setInterval> | null = null;

  constructor(overrides: Partial<ServerConfig> = {}) {
    this.config = loadConfig(overrides);
    this.store = new GameStore(this.config.dbPath);
    this.smartData = loadWorkspaceSmartData(this.config, this.store);
    this.rooms = new RoomManager(
      this.store,
      () => Array.from(this.sessions.values()).filter((s) => s.role === "channel" && s.stage === STAGE_ID.LOBBY && s.roomSn === null),
      (id) => this.sessions.get(id),
      () => this.smartData.maps,
      () => ({ publicIp: this.config.publicIp, udpRelayPort: this.ports.udpRelayPort }),
      () => this.smartData.fxGameData ?? null,
      (s) => this.router.redirectToStage(s, STAGE_ID.LOBBY),
    );
    this.router = new PacketRouter({
      config: this.config,
      store: this.store,
      smartData: this.smartData,
      rooms: this.rooms,
      tokens: this.tokens,
      getAllSessions: () => this.sessions.values(),
      getActiveChannelCount: () =>
        Array.from(this.sessions.values()).filter((s) => s.role === "channel" && s.activeChar !== null).length,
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

  private createTcpServer(role: SessionRole, port: number): TCPSocketListener<ClientSession> {
    return Bun.listen<ClientSession>({
      hostname: this.config.bindHost,
      port,
      socket: {
        open: (socket) => {
          const sess = new ClientSession(this.nextSessionId++, role, socket, {
            onFrame: (s, frame) => this.router.dispatch(s, frame),
            onClose: (s) => {
              if (s.exchange) {
                this.router.cleanupExchange(s, EXCHANGE_ACTION.LEAVE_11);
              }
              if (s.roomSn !== null) {
                this.rooms.leaveRoom(s, 0);
              }
              this.udpEndpoints?.evictSession(s.id);
              this.sessions.delete(s.id);
            },
          });
          socket.data = sess;
          this.sessions.set(sess.id, sess);
          sess.sendGreeting();
        },
        data: (socket, data) => {
          socket.data.handleData(data);
        },
        close: (socket) => {
          socket.data.handleClose();
        },
        error: (socket, err) => {
          console.error(`[tcp:${role}/${socket.data?.id ?? "?"}] socket error:`, err);
          socket.data?.handleClose();
        },
      },
    });
  }

  async start(): Promise<void> {
    assertAdminAccessConfig(this.config);
    assertNoDuplicateConfiguredListenerPorts(this.config);
    this.loginListener = this.createTcpServer("login", this.config.loginPort);
    this.gameListener = this.createTcpServer("channel", this.config.gamePort);
    this.shopListener = this.createTcpServer("shop", this.config.shopPort);
    this.guildIconListener = this.createTcpServer("guildicon", this.config.guildIconPort);

    this.smartData.multisvr = buildMultiSvrBytes(this.config, this.ports.loginPort);

    this.startedAt = Date.now();
    this.udpEndpoints = await startUdpServers({
      bindHost: this.config.bindHost,
      probePort: this.config.udpProbePort,
      relayPort: this.config.udpRelayPort,
      getSessions: () => this.sessions.values(),
      rooms: this.rooms,
    });

    this.adminHandle = startAdminServer({
      config: this.config,
      store: this.store,
      rooms: this.rooms,
      startedAt: this.startedAt,
      getAllSessions: () => this.sessions.values(),
      getPorts: () => this.ports,
      refreshShopCatalog: () => this.refreshShopCatalog(),
    });

    if (this.config.idleSessionTimeoutMs > 0) {
      const intervalMs = Math.min(30_000, Math.max(25, Math.floor(this.config.idleSessionTimeoutMs / 2)));
      this.idleSweepTimer = setInterval(() => {
        this.sweepIdleSessions();
      }, intervalMs);
      this.idleSweepTimer.unref?.();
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
    if (this.idleSweepTimer) {
      clearInterval(this.idleSweepTimer);
      this.idleSweepTimer = null;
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
