import { DEFAULT_UDP_PROTECTION, ipv4ToUint32, uint32ToIpv4 } from "../config.ts";
import {
  decodeMtudpFramesPrefix,
  encodeMtudpFrames,
  unwrapMtudpRelay,
} from "../protocol/mtudp.ts";
import { MTUDP_CONTROL, ROOM_SLOT_COUNT, ROOM_STATE_FLAG } from "../protocol/opcodes.ts";
import type { RoomManager } from "./rooms.ts";
import { type ClientSession, getSessionIndexGeneration, normalizeRemoteIp } from "./session.ts";

export interface UdpServerProtection {
  maxFramesPerDatagram: number;
  relayFramesPerSecond: number;
  relayBurstFrames: number;
  sourcePacketsPerSecond: number;
  sourceBytesPerSecond: number;
  sourceFramesPerSecond: number;
  globalPacketsPerSecond: number;
  globalBytesPerSecond: number;
  globalFramesPerSecond: number;
  endpointIdleTimeoutMs: number;
  endpointRebindIdleMs: number;
  maxTrackedSources: number;
  /** Token-bucket burst capacity, as a number of seconds of the configured rate (1..60). */
  bucketBurstSeconds: number;
  /** Endpoint lease sweep interval in ms; 0 selects the automatic idle/4 clamped to [endpointSweepMinMs, endpointSweepMaxMs]. */
  endpointSweepMs: number;
  /** Lower clamp for the automatic sweep cadence (100..3600000). */
  endpointSweepMinMs: number;
  /** Upper clamp for the automatic sweep cadence (100..3600000, >= endpointSweepMinMs). */
  endpointSweepMaxMs: number;
}

/** Largest wire size of one MTUDP sub-frame: 1 length byte + 254 payload bytes + 1 CRC byte. */
const MTUDP_MAX_SUBFRAME_BYTES = 256;
/** Upper bound for any UDP protection value: far above every documented limit, safely inside JS integers. */
const UDP_PROTECTION_VALUE_MAX = 1_000_000_000;
/** Monotonic clock for every lease, migration, and rate decision (immune to wall-clock steps). */
const monotonicNowMs = (): number => performance.now();

export interface UdpServerStats {
  datagramsReceived: number;
  rateLimitedDatagrams: number;
  invalidSourceDatagrams: number;
  oversizedDatagrams: number;
  malformedDatagrams: number;
  framesAccepted: number;
  relayedFrames: number;
  relayFrameBudgetDrops: number;
  endpointBindings: number;
  endpointBindRejected: number;
  endpointIdleExpirations: number;
  controlReplies: number;
  callbackErrors: number;
  activeEndpoints: number;
  trackedSourceAddresses: number;
  relayBudgetSessions: number;
  socketErrors: number;
  sendErrors: number;
  sendRejected: number;
  sendFailures: number;
  /** Relay frames forwarded through the legacy [u32 dst_ip][u32 dst_port] header (unverified format). */
  legacyRelayFrames: number;
  /** Frames that reached the end of dispatch with no handler (not relay, probe, ack, hole-punch, or encapsulated relay). */
  unhandledFrames: number;
  /** Relay frames refused because the claimed sender or destination failed ownership or room checks. */
  relayRejectedFrames: number;
  malformedSubFrames: number;
  /** Zero length bytes skipped as no-op sub-frames, matching CA.exe's walk (not counted as malformed). */
  zeroLengthSubFrameBytes: number;
  frameLimitDatagrams: number;
  endpointMigrations: number;
  /** Scope and error code of the most recent swallowed transport/callback error (no addresses, no payloads). */
  lastErrorScope: string | null;
  lastErrorCode: string | null;
}

export interface UdpEndpoints {
  probePort: number;
  relayPort: number;
  evictSession: (sessionId: number) => void;
  getSessionEndpoint: (sessionId: number) => { ipHostOrder: number; port: number } | null;
  getStats: () => UdpServerStats;
  stop: () => void;
}

type TokenBucket = { tokens: number; updatedAtMs: number };
type IngressBuckets = { packets: TokenBucket; bytes: TokenBucket; frames: TokenBucket };
type IncomingDatagram = { addr: string; ingress: IngressBuckets; frames: Uint8Array[] };


function validateProtection(protection: UdpServerProtection): void {
  for (const [name, value] of Object.entries(protection)) {
    if (!Number.isSafeInteger(value) || value < 0 || value > UDP_PROTECTION_VALUE_MAX) {
      throw new Error(`Invalid UDP protection value ${name}: ${value}`);
    }
  }
  if (protection.maxFramesPerDatagram < 1 || protection.maxFramesPerDatagram > 255) {
    throw new Error("UDP maxFramesPerDatagram must be in 1..255");
  }
  if (protection.maxTrackedSources < 1 || protection.maxTrackedSources > 1_000_000) {
    throw new Error("UDP maxTrackedSources must be in 1..1000000");
  }
  if (protection.endpointIdleTimeoutMs > 2_147_483_647) {
    throw new Error("UDP endpointIdleTimeoutMs must be in 0..2147483647");
  }
  if (protection.endpointRebindIdleMs > 3_600_000) {
    throw new Error("UDP endpointRebindIdleMs must be in 0..3600000");
  }
  if (protection.bucketBurstSeconds < 1 || protection.bucketBurstSeconds > 60) {
    throw new Error("UDP bucketBurstSeconds must be in 1..60");
  }
  if (protection.endpointSweepMs !== 0 && (protection.endpointSweepMs < 100 || protection.endpointSweepMs > 3_600_000)) {
    throw new Error("UDP endpointSweepMs must be 0 (automatic) or in 100..3600000");
  }
  for (const [label, value] of [["endpointSweepMinMs", protection.endpointSweepMinMs], ["endpointSweepMaxMs", protection.endpointSweepMaxMs]] as const) {
    if (value < 100 || value > 3_600_000) throw new Error(`UDP ${label} must be in 100..3600000`);
  }
  if (protection.endpointSweepMinMs > protection.endpointSweepMaxMs) {
    throw new Error("UDP endpointSweepMinMs must not exceed endpointSweepMaxMs");
  }
  if ((protection.relayFramesPerSecond === 0) !== (protection.relayBurstFrames === 0)) {
    throw new Error("UDP relay rate and burst must both be zero or both be positive");
  }
}

function makeTokenBucket(ratePerSecond: number, burstSeconds: number): TokenBucket {
  return { tokens: ratePerSecond * burstSeconds, updatedAtMs: monotonicNowMs() };
}

function consumeTokenBucket(
  bucket: TokenBucket,
  ratePerSecond: number,
  cost: number,
  nowMs: number,
  burstSeconds: number,
): boolean {
  // A zero rate disables this individual limiter (relay rate/burst zero is handled separately as relay-off).
  if (ratePerSecond === 0) return true;
  // Capacity is at least one request's cost; otherwise a datagram larger than the burst could never be admitted.
  const capacity = Math.max(ratePerSecond * burstSeconds, cost);
  const available = Math.min(
    capacity,
    bucket.tokens + Math.max(0, nowMs - bucket.updatedAtMs) * ratePerSecond / 1000,
  );
  bucket.updatedAtMs = nowMs;
  if (available < cost) {
    bucket.tokens = available;
    return false;
  }
  bucket.tokens = available - cost;
  return true;
}

export function canonicalUdpIpv4(rawAddr: unknown): string | undefined {
  if (typeof rawAddr !== "string" || rawAddr.length === 0) return undefined;
  const lower = rawAddr.toLowerCase();
  // Bun may report an IPv4 peer in IPv4-mapped IPv6 notation. Native IPv6 endpoints
  // cannot be represented by CA.exe's IPv4 MTUDP fields and are deliberately rejected.
  const candidate = lower.startsWith("::ffff:") ? rawAddr.slice(7) : rawAddr;
  try {
    return uint32ToIpv4(ipv4ToUint32(candidate));
  } catch {
    return undefined;
  }
}

function normalizedHostForComparison(addr: string): string {
  const normalized = normalizeRemoteIp(addr);
  try {
    return uint32ToIpv4(ipv4ToUint32(normalized));
  } catch {
    return normalized.toLowerCase();
  }
}

/** Record the last UDP error scope and a short code (never the message or stack) for `/api/udp`. */
export function recordUdpError(
  stats: Pick<UdpServerStats, "lastErrorScope" | "lastErrorCode">,
  scope: string,
  error: unknown,
): void {
  stats.lastErrorScope = scope;
  const info = error as { code?: unknown; name?: unknown } | null;
  stats.lastErrorCode =
    typeof info?.code === "string" ? info.code : typeof info?.name === "string" ? info.name : "unknown";
}

/**
 * Bun reports an ICMP "port unreachable" from an earlier datagram as ECONNREFUSED (Linux) or ECONNRESET
 * (Windows, WSAECONNRESET) on a later send from the same socket, even when that send targets a live peer.
 * The failed send was not queued, so one immediate retry delivers it. Any remaining failure is counted and
 * dropped; a single bad peer must not abort the relay loop that serves the other members of a room.
 */
export function sendDatagramWithRetry(
  socket: Pick<Bun.udp.Socket<"buffer">, "send">,
  bytes: Uint8Array,
  port: number,
  host: string,
  stats: Pick<UdpServerStats, "sendErrors" | "sendRejected" | "sendFailures" | "lastErrorScope" | "lastErrorCode">,
): boolean {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      if (socket.send(bytes, port, host)) return true;
      stats.sendRejected++;
      return false;
    } catch (error) {
      stats.sendErrors++;
      recordUdpError(stats, "send", error);
      const code = (error as { code?: unknown } | null)?.code;
      if (code !== "ECONNREFUSED" && code !== "ECONNRESET") break;
    }
  }
  stats.sendFailures++;
  return false;
}

export async function startUdpServers(opts: {
  bindHost: string;
  probePort: number;
  relayPort: number;
  getSessions: () => Iterable<ClientSession>;
  rooms: RoomManager;
  protection?: Partial<UdpServerProtection>;
  /** Accept the unverified `[u32 dst_ip][u32 dst_port]` relay header (default false, opt-in; see PROTOCOL_SPEC 3.8). */
  legacyIpPortRelay?: boolean;
}): Promise<UdpEndpoints> {
  const protection: UdpServerProtection = {
    maxFramesPerDatagram: opts.protection?.maxFramesPerDatagram ?? DEFAULT_UDP_PROTECTION.maxFramesPerDatagram,
    relayFramesPerSecond: opts.protection?.relayFramesPerSecond ?? DEFAULT_UDP_PROTECTION.relayFramesPerSecond,
    relayBurstFrames: opts.protection?.relayBurstFrames ?? DEFAULT_UDP_PROTECTION.relayBurstFrames,
    sourcePacketsPerSecond: opts.protection?.sourcePacketsPerSecond ?? DEFAULT_UDP_PROTECTION.sourcePacketsPerSecond,
    sourceBytesPerSecond: opts.protection?.sourceBytesPerSecond ?? DEFAULT_UDP_PROTECTION.sourceBytesPerSecond,
    sourceFramesPerSecond: opts.protection?.sourceFramesPerSecond ?? DEFAULT_UDP_PROTECTION.sourceFramesPerSecond,
    globalPacketsPerSecond: opts.protection?.globalPacketsPerSecond ?? DEFAULT_UDP_PROTECTION.globalPacketsPerSecond,
    globalBytesPerSecond: opts.protection?.globalBytesPerSecond ?? DEFAULT_UDP_PROTECTION.globalBytesPerSecond,
    globalFramesPerSecond: opts.protection?.globalFramesPerSecond ?? DEFAULT_UDP_PROTECTION.globalFramesPerSecond,
    endpointIdleTimeoutMs: opts.protection?.endpointIdleTimeoutMs ?? DEFAULT_UDP_PROTECTION.endpointIdleTimeoutMs,
    endpointRebindIdleMs: opts.protection?.endpointRebindIdleMs ?? DEFAULT_UDP_PROTECTION.endpointRebindIdleMs,
    maxTrackedSources: opts.protection?.maxTrackedSources ?? DEFAULT_UDP_PROTECTION.maxTrackedSources,
    bucketBurstSeconds: opts.protection?.bucketBurstSeconds ?? DEFAULT_UDP_PROTECTION.bucketBurstSeconds,
    endpointSweepMs: opts.protection?.endpointSweepMs ?? DEFAULT_UDP_PROTECTION.endpointSweepMs,
    endpointSweepMinMs: opts.protection?.endpointSweepMinMs ?? DEFAULT_UDP_PROTECTION.endpointSweepMinMs,
    endpointSweepMaxMs: opts.protection?.endpointSweepMaxMs ?? DEFAULT_UDP_PROTECTION.endpointSweepMaxMs,
  };
  validateProtection(protection);

  const endpointToSession = new Map<string, ClientSession>();
  const endpointKeyBySession = new Map<number, string>();
  const relayFrameBudgetBySession = new Map<number, TokenBucket>();
  const sourceIngressByIp = new Map<string, IngressBuckets>();
  const burst = protection.bucketBurstSeconds;
  const consumeBucket = (bucket: TokenBucket, ratePerSecond: number, cost: number, nowMs: number): boolean =>
    consumeTokenBucket(bucket, ratePerSecond, cost, nowMs, burst);
  const globalIngress: IngressBuckets = {
    packets: makeTokenBucket(protection.globalPacketsPerSecond, burst),
    bytes: makeTokenBucket(protection.globalBytesPerSecond, burst),
    frames: makeTokenBucket(protection.globalFramesPerSecond, burst),
  };
  const stats: UdpServerStats = {
    datagramsReceived: 0,
    rateLimitedDatagrams: 0,
    invalidSourceDatagrams: 0,
    oversizedDatagrams: 0,
    malformedDatagrams: 0,
    framesAccepted: 0,
    relayedFrames: 0,
    relayFrameBudgetDrops: 0,
    endpointBindings: 0,
    endpointBindRejected: 0,
    endpointIdleExpirations: 0,
    controlReplies: 0,
    callbackErrors: 0,
    activeEndpoints: 0,
    trackedSourceAddresses: 0,
    relayBudgetSessions: 0,
    socketErrors: 0,
    sendErrors: 0,
    sendRejected: 0,
    sendFailures: 0,
    legacyRelayFrames: 0,
    unhandledFrames: 0,
    relayRejectedFrames: 0,
    malformedSubFrames: 0,
    zeroLengthSubFrameBytes: 0,
    frameLimitDatagrams: 0,
    endpointMigrations: 0,
    lastErrorScope: null,
    lastErrorCode: null,
  };

  const recordError = (scope: string, error: unknown): void => recordUdpError(stats, scope, error);

  const sendDatagram = (socket: Bun.udp.Socket<"buffer">, bytes: Uint8Array, port: number, host: string): boolean =>
    sendDatagramWithRetry(socket, bytes, port, host, stats);

  const createIngressBuckets = (): IngressBuckets => ({
    packets: makeTokenBucket(protection.sourcePacketsPerSecond, burst),
    bytes: makeTokenBucket(protection.sourceBytesPerSecond, burst),
    frames: makeTokenBucket(protection.sourceFramesPerSecond, burst),
  });

  const getSourceIngressBuckets = (addr: string): IngressBuckets => {
    const current = sourceIngressByIp.get(addr);
    if (current) {
      // Map insertion order acts as a small LRU so spoofed address churn cannot grow this state unbounded.
      sourceIngressByIp.delete(addr);
      sourceIngressByIp.set(addr, current);
      return current;
    }
    if (sourceIngressByIp.size >= protection.maxTrackedSources) {
      const oldest = sourceIngressByIp.keys().next().value;
      if (oldest !== undefined) sourceIngressByIp.delete(oldest);
    }
    const created = createIngressBuckets();
    sourceIngressByIp.set(addr, created);
    return created;
  };

  const clearUdpEndpoint = (sess: ClientSession): boolean => {
    let changed =
      sess.udpIp !== null ||
      sess.udpPort !== null ||
      sess.udpLastActivityAtMs !== null ||
      sess.udpLastActivityMonoMs !== null;
    for (const [key, owner] of endpointToSession.entries()) {
      if (owner.id === sess.id) {
        endpointToSession.delete(key);
        changed = true;
      }
    }
    endpointKeyBySession.delete(sess.id);
    relayFrameBudgetBySession.delete(sess.id);
    sess.udpIp = null;
    sess.udpPort = null;
    sess.udpLastActivityAtMs = null;
    sess.udpLastActivityMonoMs = null;
    return changed;
  };

  const expireSessionIfIdle = (sess: ClientSession, nowMs = monotonicNowMs()): boolean => {
    if (protection.endpointIdleTimeoutMs <= 0) return false;
    const hasEndpointClaim =
      sess.udpIp !== null ||
      sess.udpPort !== null ||
      sess.udpLastActivityAtMs !== null ||
      endpointKeyBySession.has(sess.id);
    if (!hasEndpointClaim) return false;
    const room = sess.roomSn === null ? undefined : opts.rooms.getRoomForSession(sess, sess.roomSn);
    // S2C 135 is a full CGameStage initialization handler in CA.exe, not a safe live
    // endpoint-table patch. Keep published endpoints pinned until match end/room leave.
    if (!sess.closed && room?.stateFlag === ROOM_STATE_FLAG.PLAYING && room.matchInitialized) {
      return false;
    }
    if (
      sess.udpLastActivityMonoMs !== null &&
      nowMs - sess.udpLastActivityMonoMs < protection.endpointIdleTimeoutMs
    ) {
      return false;
    }
    const changed = clearUdpEndpoint(sess);
    if (changed) stats.endpointIdleExpirations++;
    return changed;
  };

  const expireInactiveEndpoints = (nowMs = monotonicNowMs()): void => {
    if (protection.endpointIdleTimeoutMs <= 0) return;
    const visited = new Set<number>();
    for (const sess of opts.getSessions()) {
      visited.add(sess.id);
      if (sess.closed) {
        clearUdpEndpoint(sess);
        continue;
      }
      expireSessionIfIdle(sess, nowMs);
    }
    for (const sess of endpointToSession.values()) {
      if (visited.has(sess.id)) continue;
      if (sess.closed) clearUdpEndpoint(sess);
      else expireSessionIfIdle(sess, nowMs);
    }
  };

  const sessionOwnsUdpEndpoint = (sess: ClientSession, expectedKey?: string): boolean => {
    if (
      sess.closed ||
      sess.udpIp === null ||
      sess.udpPort === null ||
      sess.udpLastActivityAtMs === null
    ) {
      return false;
    }
    const cachedKey = `${uint32ToIpv4(sess.udpIp)}:${sess.udpPort}`;
    return (
      (expectedKey === undefined || expectedKey === cachedKey) &&
      endpointKeyBySession.get(sess.id) === cachedKey &&
      endpointToSession.get(cachedKey)?.id === sess.id
    );
  };

  const touchBoundEndpoint = (sess: ClientSession, expectedKey: string): boolean => {
    if (!sessionOwnsUdpEndpoint(sess, expectedKey)) return false;
    sess.udpLastActivityAtMs = Date.now();
    sess.udpLastActivityMonoMs = monotonicNowMs();
    return true;
  };

  // endpointToSession owners are always mirrored in endpointKeyBySession (bind/clear/evict update both), so the
  // reverse map alone decides whether a Session already holds an endpoint.
  const sessionIsUnbound = (sess: ClientSession): boolean =>
    !sess.closed &&
    sess.udpIp === null &&
    sess.udpPort === null &&
    sess.udpLastActivityAtMs === null &&
    !endpointKeyBySession.has(sess.id);

  const consumeRelayFrameBudget = (sessionId: number): boolean => {
    if (protection.relayFramesPerSecond === 0 || protection.relayBurstFrames === 0) return false;
    const now = monotonicNowMs();
    let bucket = relayFrameBudgetBySession.get(sessionId);
    if (!bucket) {
      bucket = { tokens: protection.relayBurstFrames, updatedAtMs: now };
      relayFrameBudgetBySession.set(sessionId, bucket);
    }
    const available = Math.min(
      protection.relayBurstFrames,
      bucket.tokens + Math.max(0, now - bucket.updatedAtMs) * protection.relayFramesPerSecond / 1000,
    );
    const allowed = available >= 1;
    bucket.tokens = allowed ? available - 1 : available;
    bucket.updatedAtMs = now;
    return allowed;
  };

  // Lookup indexes over the Session set. They are rebuilt only when the Session generation moves
  // (membership, character, room, or liveness change), so a relay datagram costs O(1) lookups in steady state
  // instead of a scan of every connected Session. Index buckets never own Session state; they only point at it.
  type SessionIndex = {
    generation: number;
    byId: Map<number, ClientSession>;
    byCharSn: Map<number, ClientSession[]>;
    byHost: Map<string, ClientSession[]>;
    byRoom: Map<number, ClientSession[]>;
  };
  let sessionIndex: SessionIndex | null = null;
  const pushIndexed = <K,>(map: Map<K, ClientSession[]>, key: K, sess: ClientSession): void => {
    const bucket = map.get(key);
    if (bucket) bucket.push(sess);
    else map.set(key, [sess]);
  };
  const sessionIndexNow = (): SessionIndex => {
    const generation = getSessionIndexGeneration();
    if (sessionIndex && sessionIndex.generation === generation) return sessionIndex;
    const next: SessionIndex = {
      generation,
      byId: new Map(),
      byCharSn: new Map(),
      byHost: new Map(),
      byRoom: new Map(),
    };
    for (const sess of opts.getSessions()) {
      next.byId.set(sess.id, sess);
      if (sess.closed) continue;
      pushIndexed(next.byHost, normalizedHostForComparison(sess.remoteIp), sess);
      if (sess.role !== "channel") continue;
      const serials = new Set<number>();
      if (sess.activeChar) serials.add(sess.activeChar.sn);
      for (const character of sess.localChars) serials.add(character.sn);
      for (const sn of serials) pushIndexed(next.byCharSn, sn, sess);
      if (sess.roomSn !== null) pushIndexed(next.byRoom, sess.roomSn, sess);
    }
    sessionIndex = next;
    return next;
  };

  const findSessionByCharSn = (charSn: number): ClientSession | undefined => {
    if (charSn <= 0) return undefined;
    const claimants = sessionIndexNow().byCharSn.get(charSn);
    if (!claimants || claimants.length === 0) return undefined;
    // A client-visible character serial is not an unambiguous Session credential if two live
    // Sessions claim it (each bucket holds distinct Sessions). Refuse rather than pick one.
    return claimants.length === 1 ? claimants[0] : undefined;
  };

  const bindUdpEndpoint = (sess: ClientSession, addr: string, port: number): boolean => {
    if (sess.closed || !Number.isInteger(port) || port < 1 || port > 65535) {
      stats.endpointBindRejected++;
      return false;
    }
    let ip: number;
    try {
      ip = ipv4ToUint32(addr);
    } catch {
      stats.endpointBindRejected++;
      return false;
    }
    const key = `${uint32ToIpv4(ip)}:${port}`;

    if (sessionOwnsUdpEndpoint(sess, key)) {
      touchBoundEndpoint(sess, key);
      return true;
    }

    // Endpoint registration is bind-once while live. The visible match-entry tuple is useful
    // for first registration but is not a secret and cannot authenticate NAT port migration.
    if (!sessionIsUnbound(sess)) {
      stats.endpointBindRejected++;
      return false;
    }

    let currentOwner = endpointToSession.get(key);
    if (currentOwner && currentOwner.id !== sess.id) {
      expireSessionIfIdle(currentOwner);
      currentOwner = endpointToSession.get(key);
      if (currentOwner && currentOwner.id !== sess.id) {
        const ownerRoom = currentOwner.roomSn === null ? undefined : opts.rooms.getRoomForSession(currentOwner, currentOwner.roomSn);
        if (!currentOwner.closed && ownerRoom) {
          stats.endpointBindRejected++;
          return false;
        }
        clearUdpEndpoint(currentOwner);
      }
    } else if (currentOwner?.id === sess.id) {
      // A forward-map-only claim is inconsistent with the Session/reverse-map cache; fail closed.
      stats.endpointBindRejected++;
      return false;
    }

    sess.udpIp = ip;
    sess.udpPort = port;
    sess.udpLastActivityAtMs = Date.now();
    sess.udpLastActivityMonoMs = monotonicNowMs();
    endpointToSession.set(key, sess);
    endpointKeyBySession.set(sess.id, key);
    stats.endpointBindings++;
    return true;
  };

  // NAT port migration. A Session whose bound endpoint has been silent for `endpointRebindIdleMs` may move to a
  // new port of the SAME IPv4 host, and only after the caller has already proven room ownership
  // (a relay sender in the same room with a unique candidate, or the match-entry tuple). Hole-punches never migrate. Same-host is the trust boundary:
  // the visible match-entry tuple is never accepted from another host. A live endpoint never migrates.
  const endpointIsRebindable = (sess: ClientSession, addr: string, nowMs = monotonicNowMs()): boolean => {
    if (protection.endpointRebindIdleMs <= 0) return false;
    if (sess.closed || sess.role !== "channel" || sess.udpIp === null || sess.udpPort === null) return false;
    if (sess.udpLastActivityMonoMs === null) return false;
    if (nowMs - sess.udpLastActivityMonoMs < protection.endpointRebindIdleMs) return false;
    if (!endpointKeyBySession.has(sess.id)) return false;
    return isSameHost(uint32ToIpv4(sess.udpIp), addr);
  };

  const migrateIdleEndpoint = (sess: ClientSession, addr: string, port: number): boolean => {
    if (!endpointIsRebindable(sess, addr)) return false;
    let ip: number;
    try {
      ip = ipv4ToUint32(addr);
    } catch {
      return false;
    }
    const newKey = `${uint32ToIpv4(ip)}:${port}`;
    if (endpointKeyBySession.get(sess.id) === newKey) return false;
    let owner = endpointToSession.get(newKey);
    if (owner && owner.id !== sess.id) {
      expireSessionIfIdle(owner);
      owner = endpointToSession.get(newKey);
      if (owner && owner.id !== sess.id) {
        stats.endpointBindRejected++;
        return false;
      }
    }
    clearUdpEndpoint(sess);
    if (!bindUdpEndpoint(sess, addr, port)) return false;
    stats.endpointMigrations++;
    return true;
  };

  // Unbound Sessions bind as before; an already-bound Session may only move via the idle-migration rule.
  const registerEndpoint = (sess: ClientSession, addr: string, port: number): boolean => {
    if (sessionIsUnbound(sess) || sessionOwnsUdpEndpoint(sess, `${addr}:${port}`)) {
      return bindUdpEndpoint(sess, addr, port);
    }
    return migrateIdleEndpoint(sess, addr, port);
  };

  const sessionHasLocalCharacter = (sess: ClientSession, charSn: number): boolean =>
    sess.activeChars.some((character) => character.sn === charSn);

  const sessionOwnsSlot = (sess: ClientSession, slotIdx: number): boolean => {
    if (sess.roomSn === null || slotIdx < 0 || slotIdx >= ROOM_SLOT_COUNT) return false;
    const room = opts.rooms.getRoomForSession(sess, sess.roomSn);
    const slot = room?.slots[slotIdx];
    return slot?.sessionId === sess.id && slot.charSn !== null && sessionHasLocalCharacter(sess, slot.charSn);
  };

  const sessionOccupiesRoom = (sess: ClientSession, roomSn: number): boolean => {
    if (sess.roomSn !== roomSn) return false;
    const room = opts.rooms.getRoomForSession(sess, roomSn);
    return room?.slots.some((slot) =>
      slot.sessionId === sess.id &&
      slot.charSn !== null &&
      sessionHasLocalCharacter(sess, slot.charSn)
    ) ?? false;
  };

  const sessionOwnsCharacterSlot = (sess: ClientSession, charSn: number): boolean => {
    if (sess.roomSn === null || !sessionHasLocalCharacter(sess, charSn)) return false;
    const room = opts.rooms.getRoomForSession(sess, sess.roomSn);
    return room?.slots.some((slot) => slot.sessionId === sess.id && slot.charSn === charSn) ?? false;
  };

  const isSameHost = (a: string, b: string): boolean =>
    normalizedHostForComparison(a) === normalizedHostForComparison(b);

  const admitDatagram = (rawAddr: unknown, buf: Uint8Array): { addr: string; ingress: IngressBuckets } | undefined => {
    stats.datagramsReceived++;
    const addr = canonicalUdpIpv4(rawAddr);
    if (!addr) {
      stats.invalidSourceDatagrams++;
      return undefined;
    }
    const maxDatagramBytes = protection.maxFramesPerDatagram * MTUDP_MAX_SUBFRAME_BYTES;
    if (buf.byteLength > maxDatagramBytes) {
      stats.oversizedDatagrams++;
      return undefined;
    }

    const ingress = getSourceIngressBuckets(addr);
    const now = monotonicNowMs();
    const sourceAllowed =
      consumeBucket(ingress.packets, protection.sourcePacketsPerSecond, 1, now) &&
      consumeBucket(ingress.bytes, protection.sourceBytesPerSecond, Math.max(1, buf.byteLength), now);
    if (!sourceAllowed) {
      stats.rateLimitedDatagrams++;
      return undefined;
    }
    const globalAllowed =
      consumeBucket(globalIngress.packets, protection.globalPacketsPerSecond, 1, now) &&
      consumeBucket(globalIngress.bytes, protection.globalBytesPerSecond, Math.max(1, buf.byteLength), now);
    if (!globalAllowed) {
      stats.rateLimitedDatagrams++;
      return undefined;
    }
    return { addr, ingress };
  };

  const decodeIncomingDatagram = (rawAddr: unknown, buf: Uint8Array): IncomingDatagram | undefined => {
    const source = admitDatagram(rawAddr, buf);
    if (!source) return undefined;
    // CA.exe keeps every sub-frame that validated before the first bad one; match that, and count the rest.
    const decoded = decodeMtudpFramesPrefix(buf, protection.maxFramesPerDatagram);
    const frames = decoded.frames;
    if (decoded.stopReason === "malformed") {
      stats.malformedSubFrames++;
      if (frames.length === 0) {
        stats.malformedDatagrams++;
        return undefined;
      }
    }
    stats.zeroLengthSubFrameBytes += decoded.zeroLengthBytes;
    if (decoded.frameLimitReached) stats.frameLimitDatagrams++;
    const now = monotonicNowMs();
    const sourceFramesAllowed = consumeBucket(
      source.ingress.frames,
      protection.sourceFramesPerSecond,
      frames.length,
      now,
    );
    if (!sourceFramesAllowed) {
      stats.rateLimitedDatagrams++;
      return undefined;
    }
    const globalFramesAllowed = consumeBucket(
      globalIngress.frames,
      protection.globalFramesPerSecond,
      frames.length,
      now,
    );
    if (!globalFramesAllowed) {
      stats.rateLimitedDatagrams++;
      return undefined;
    }
    stats.framesAccepted += frames.length;
    return { addr: source.addr, ingress: source.ingress, frames };
  };

  const parseHolePunchSlot = (frame: Uint8Array): number | undefined => {
    // CA.exe sends [00, subtype 00|01, slot]. Do not accept the old two-byte test shorthand.
    if (
      frame.length === 3 &&
      frame[0] === MTUDP_CONTROL.HOLE_PUNCH_PREFIX &&
      (frame[1] === 0x00 || frame[1] === 0x01) &&
      frame[2]! < ROOM_SLOT_COUNT
    ) {
      return frame[2];
    }
    return undefined;
  };

  // CA.exe `CUDPPeerClient::sub_5EC195` / `sub_5EC1FF` send `[00, 00|01, n]` to a peer's candidate endpoints, where
  // `n` is the peer's own slot index (`CUDPPeerClient+124`, written by `sub_5ECD63` as `n7`). The third byte therefore
  // names the TARGET, not the sender, so it cannot identify who sent the datagram. A hole-punch never binds or
  // migrates a Session; it only refreshes the lease of a source that is already bound to a live Session.
  const acknowledgeHolePunch = (addr: string, port: number): void => {
    const endpointKey = `${addr}:${port}`;
    let owner = endpointToSession.get(endpointKey);
    if (owner) {
      expireSessionIfIdle(owner);
      owner = endpointToSession.get(endpointKey);
    }
    if (owner && !owner.closed && owner.role === "channel" && sessionOwnsUdpEndpoint(owner, endpointKey)) {
      touchBoundEndpoint(owner, endpointKey);
    }
  };

  // A frame whose first 16 bits are 0x0001 can be either a match-entry sync or a server relay whose sender serial
  // starts with those bits (AUTOINCREMENT serials reach 0x10000 after 65536 characters). When its sender field
  // names a Session that is bound to this exact endpoint and owns that character, the frame is a relay and must
  // not be reinterpreted as a sync that could rebind some other character.
  const claimsBoundRelaySender = (frame: Uint8Array, key: string): boolean => {
    if (frame.length <= 8) return false;
    const senderSn = new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getUint32(0, false);
    const sender = findSessionByCharSn(senderSn);
    return sender !== undefined && sessionOwnsUdpEndpoint(sender, key) && sessionOwnsCharacterSlot(sender, senderSn);
  };

  const findOrBindAuthorizedRelaySender = (
    targetIp: number,
    targetPort: number,
    sourceAddr: string,
    sourcePort: number,
  ): ClientSession | undefined => {
    const targetKey = `${uint32ToIpv4(targetIp)}:${targetPort}`;
    let targetSess = endpointToSession.get(targetKey);
    if (targetSess) {
      expireSessionIfIdle(targetSess);
      targetSess = endpointToSession.get(targetKey);
    }
    if (
      !targetSess ||
      targetSess.closed ||
      targetSess.role !== "channel" ||
      !sessionOwnsUdpEndpoint(targetSess, targetKey) ||
      targetSess.roomSn === null
    ) {
      return undefined;
    }
    const targetRoom = opts.rooms.getRoomForSession(targetSess, targetSess.roomSn);
    if (
      !targetRoom ||
      targetRoom.stateFlag !== ROOM_STATE_FLAG.PLAYING ||
      !sessionOccupiesRoom(targetSess, targetSess.roomSn)
    ) {
      return undefined;
    }

    const sourceKey = `${sourceAddr}:${sourcePort}`;
    let boundSender = endpointToSession.get(sourceKey);
    if (boundSender) {
      expireSessionIfIdle(boundSender);
      boundSender = endpointToSession.get(sourceKey);
    }
    if (boundSender) {
      if (
        boundSender.closed ||
        boundSender.role !== "channel" ||
        !sessionOwnsUdpEndpoint(boundSender, sourceKey) ||
        boundSender.id === targetSess.id ||
        boundSender.roomSn !== targetSess.roomSn ||
        !sessionOccupiesRoom(boundSender, targetSess.roomSn)
      ) {
        return undefined;
      }
      touchBoundEndpoint(boundSender, sourceKey);
      return boundSender;
    }

    const possibleSenders: ClientSession[] = [];
    const migratableSenders: ClientSession[] = [];
    const nowMs = monotonicNowMs();
    for (const sess of sessionIndexNow().byHost.get(normalizedHostForComparison(sourceAddr)) ?? []) {
      if (sess.closed || sess.role !== "channel" || sess.id === targetSess.id) {
        continue;
      }
      expireSessionIfIdle(sess);
      if (sessionIsUnbound(sess)) possibleSenders.push(sess);
      else if (endpointIsRebindable(sess, sourceAddr, nowMs)) migratableSenders.push(sess);
    }
    // A bound same-host Session in another room is not a candidate for this unbound source port.
    // Migration is considered only when no unbound same-host Session exists.
    const candidate = possibleSenders.length === 1 ? possibleSenders[0] : undefined;
    const migrating =
      possibleSenders.length === 0 && migratableSenders.length === 1 ? migratableSenders[0] : undefined;
    const chosen = candidate ?? migrating;
    if (
      !chosen ||
      chosen.roomSn !== targetSess.roomSn ||
      !sessionOccupiesRoom(chosen, targetSess.roomSn) ||
      !(candidate ? bindUdpEndpoint(chosen, sourceAddr, sourcePort) : migrateIdleEndpoint(chosen, sourceAddr, sourcePort))
    ) {
      return undefined;
    }
    const chosenKey = `${sourceAddr}:${sourcePort}`;
    return endpointToSession.get(chosenKey)?.id === chosen.id && sessionOwnsUdpEndpoint(chosen, chosenKey)
      ? chosen
      : undefined;
  };

  const forwardEncapsulatedRelay = (
    socket: Bun.udp.Socket<"buffer">,
    frame: Uint8Array,
    addr: string,
    port: number,
  ): void => {
    const key = `${addr}:${port}`;
    let sender = endpointToSession.get(key);
    if (sender) {
      expireSessionIfIdle(sender);
      sender = endpointToSession.get(key);
    }
    const senderSlot = frame[1]!;

    let senderSession = sender && !sender.closed && sender.role === "channel" && sender.roomSn !== null ? sender : undefined;
    if (senderSession && (!sessionOwnsUdpEndpoint(senderSession, key) || !sessionOwnsSlot(senderSession, senderSlot))) {
      stats.relayRejectedFrames++;
      return;
    }
    let room = senderSession && senderSession.roomSn !== null
      ? opts.rooms.getRoomForSession(senderSession, senderSession.roomSn)
      : undefined;
    if (!room) {
      const matches: ClientSession[] = [];
      for (const sess of sessionIndexNow().byHost.get(normalizedHostForComparison(addr)) ?? []) {
        if (sess.closed || sess.role !== "channel" || !sessionOwnsSlot(sess, senderSlot)) continue;
        expireSessionIfIdle(sess);
        if (sessionIsUnbound(sess)) matches.push(sess);
      }
      // Encapsulated payloads carry only a room slot. An unmatched endpoint may bind only
      // the unique same-host Session that has no live endpoint yet.
      if (matches.length === 1 && matches[0]!.roomSn !== null && bindUdpEndpoint(matches[0]!, addr, port)) {
        senderSession = matches[0]!;
        room = opts.rooms.getRoomForSession(matches[0]!, matches[0]!.roomSn!);
      }
    }
    if (
      !room ||
      room.stateFlag !== ROOM_STATE_FLAG.PLAYING ||
      !senderSession ||
      !sessionOwnsUdpEndpoint(senderSession, key) ||
      !sessionOwnsSlot(senderSession, senderSlot)
    ) {
      stats.relayRejectedFrames++;
      return;
    }
    touchBoundEndpoint(senderSession, key);
    if (!consumeRelayFrameBudget(senderSession.id)) {
      stats.relayFrameBudgetDrops++;
      return;
    }

    const out = encodeMtudpFrames([frame]);
    const senderSessionId = senderSession.id;
    const byId = new Map<number, ClientSession>();
    for (const sess of sessionIndexNow().byRoom.get(room.roomSn) ?? []) {
      if (sess.closed || sess.role !== "channel") continue;
      expireSessionIfIdle(sess);
      if (
        sessionOccupiesRoom(sess, room.roomSn) &&
        sessionOwnsUdpEndpoint(sess)
      ) {
        byId.set(sess.id, sess);
      }
    }

    const sentPeers = new Set<number>();
    for (const slot of room.slots) {
      if (
        slot.sessionId === null ||
        slot.charSn === null ||
        slot.slotIndex === senderSlot ||
        slot.sessionId === senderSessionId ||
        sentPeers.has(slot.sessionId)
      ) {
        continue;
      }
      const peer = byId.get(slot.sessionId);
      if (
        peer &&
        peer.roomSn === room.roomSn &&
        sessionOwnsCharacterSlot(peer, slot.charSn) &&
        peer.udpIp !== null &&
        peer.udpPort !== null
      ) {
        sentPeers.add(peer.id);
        if (sendDatagram(socket, out, peer.udpPort, uint32ToIpv4(peer.udpIp))) stats.relayedFrames++;
      }
    }
  };

  const probeSocket = await Bun.udpSocket({
    hostname: opts.bindHost,
    port: opts.probePort,
    socket: {
      error(...args: unknown[]) {
        // Bun 1.4.5 passes the error object itself as the first argument (not `(socket, error)`), e.g.
        // Error{code: "ECONNREFUSED", syscall: "recv"}. ICMP refusals and other transport errors are counted here.
        stats.socketErrors++;
        recordError("socket", args.find((arg) => arg instanceof Error) ?? args[args.length - 1]);
      },
      data(socket, buf, port, rawAddr) {
        try {
          const incoming = decodeIncomingDatagram(rawAddr, buf);
          if (!incoming) return;
          for (const frame of incoming.frames) {
            if (
              frame.length === MTUDP_CONTROL.NAT_PROBE_REQUEST.length &&
              frame[0] === MTUDP_CONTROL.NAT_PROBE_REQUEST[0] &&
              frame[1] === MTUDP_CONTROL.NAT_PROBE_REQUEST[1]
            ) {
              if (sendDatagram(socket, encodeMtudpFrames([MTUDP_CONTROL.NAT_PROBE_RESPONSE]), port, incoming.addr)) stats.controlReplies++;
            }
          }
        } catch (error) {
          stats.callbackErrors++;
          recordError("callback", error);
        }
      },
    },
  });

  const relaySocket = await Promise.resolve().then(() => Bun.udpSocket({
    hostname: opts.bindHost,
    port: opts.relayPort,
    socket: {
      error(...args: unknown[]) {
        // Bun 1.4.5 passes the error object itself as the first argument (not `(socket, error)`), e.g.
        // Error{code: "ECONNREFUSED", syscall: "recv"}. ICMP refusals and other transport errors are counted here.
        stats.socketErrors++;
        recordError("socket", args.find((arg) => arg instanceof Error) ?? args[args.length - 1]);
      },
      data(socket, buf, port, rawAddr) {
        try {
          const incoming = decodeIncomingDatagram(rawAddr, buf);
          if (!incoming) return;
          const addr = incoming.addr;
          const key = `${addr}:${port}`;
          for (const frame of incoming.frames) {
            if (frame.length === 0) continue;

            // Keepalive [0x04]: refresh only an endpoint already owned by this exact source.
            if (frame.length === 1 && frame[0] === MTUDP_CONTROL.KEEPALIVE_ACK) {
              let existing = endpointToSession.get(key);
              if (existing) {
                expireSessionIfIdle(existing);
                existing = endpointToSession.get(key);
              }
              if (existing && !existing.closed) touchBoundEndpoint(existing, key);
              if (sendDatagram(socket, encodeMtudpFrames([MTUDP_CONTROL.KEEPALIVE_ACK_FRAME]), port, addr)) stats.controlReplies++;
              continue;
            }

            // The login NAT probe is exactly [0x00, 0x05]. Do not consume longer payloads;
            // canonical hole-punch messages use three bytes and validate their subtype below.
            if (
              frame.length === MTUDP_CONTROL.NAT_PROBE_REQUEST.length &&
              frame[0] === MTUDP_CONTROL.NAT_PROBE_REQUEST[0] &&
              frame[1] === MTUDP_CONTROL.NAT_PROBE_REQUEST[1]
            ) {
              if (sendDatagram(socket, encodeMtudpFrames([MTUDP_CONTROL.NAT_PROBE_RESPONSE]), port, addr)) stats.controlReplies++;
              continue;
            }

            // CA.exe CGameStage::sub_4ED400 sync prefix ([u16 BE=1][u32 BE charSn][u16 BE roomIdx][u32 BE roomKey]...)
            // The visible tuple permits first binding only; once a Session has a live endpoint, it cannot migrate by replay.
            let matchEntryPrefix = false;
            if (frame.length >= 12) {
              const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
              if (
                view.getUint16(0, false) === MTUDP_CONTROL.MATCH_ENTRY_SYNC_U16_BE &&
                !claimsBoundRelaySender(frame, key)
              ) {
                matchEntryPrefix = true;
                const charSn = view.getUint32(2, false);
                const roomIdx = view.getUint16(6, false);
                const roomKey = view.getUint32(8, false);
                const sess = findSessionByCharSn(charSn);
                if (sess) expireSessionIfIdle(sess);
                const rm = sess?.roomSn !== null && sess?.roomSn !== undefined
                  ? opts.rooms.getRoomForSession(sess, sess.roomSn)
                  : undefined;
                const ownsCharacterSlot = sess !== undefined && sessionOwnsCharacterSlot(sess, charSn);
                const canRegisterEndpoint = sess !== undefined && (
                  sessionOwnsUdpEndpoint(sess, key) ||
                  sessionIsUnbound(sess) ||
                  endpointIsRebindable(sess, addr)
                );
                if (
                  sess &&
                  sess.role === "channel" &&
                  ownsCharacterSlot &&
                  canRegisterEndpoint &&
                  isSameHost(sess.remoteIp, addr) &&
                  rm &&
                  rm.stateFlag === ROOM_STATE_FLAG.PLAYING &&
                  rm.roomIdx === roomIdx &&
                  rm.roomKey === roomKey &&
                  registerEndpoint(sess, addr, port)
                ) {
                  if (sendDatagram(socket, encodeMtudpFrames([MTUDP_CONTROL.KEEPALIVE_ACK_FRAME]), port, addr)) stats.controlReplies++;
                  opts.rooms.markPlayerLoaded(sess);
                  continue;
                }
              }
            }

            // 8-byte server relay must be considered before slot controls because sender charSn may start with 00/01.
            if (frame.length > 8) {
              try {
                const { dstIp: field0, dstPort: field1, innerPayload } = unwrapMtudpRelay(frame);
                const sender = findSessionByCharSn(field0);
                if (sender && isSameHost(sender.remoteIp, addr)) {
                  // The wrapped char serial is visible identity, not endpoint authentication.
                  if (
                    sender.roomSn === null ||
                    !sessionOwnsCharacterSlot(sender, field0) ||
                    !sessionOwnsUdpEndpoint(sender, key)
                  ) {
                    stats.relayRejectedFrames++;
                    continue;
                  }
                  touchBoundEndpoint(sender, key);
                  const senderRoom = opts.rooms.getRoomForSession(sender, sender.roomSn);
                  const dest = findSessionByCharSn(field1);
                  if (
                    senderRoom?.stateFlag === ROOM_STATE_FLAG.PLAYING &&
                    dest &&
                    dest.id !== sender.id &&
                    dest.roomSn === sender.roomSn &&
                    sessionOwnsCharacterSlot(dest, field1) &&
                    dest.udpIp !== null &&
                    dest.udpPort !== null &&
                    sessionOwnsUdpEndpoint(dest) &&
                    consumeRelayFrameBudget(sender.id)
                  ) {
                    if (sendDatagram(socket, encodeMtudpFrames([innerPayload]), dest.udpPort, uint32ToIpv4(dest.udpIp))) stats.relayedFrames++;
                  } else if (
                    senderRoom?.stateFlag === ROOM_STATE_FLAG.PLAYING &&
                    dest &&
                    dest.id !== sender.id &&
                    dest.roomSn === sender.roomSn &&
                    sessionOwnsCharacterSlot(dest, field1) &&
                    dest.udpIp !== null &&
                    dest.udpPort !== null &&
                    sessionOwnsUdpEndpoint(dest)
                  ) {
                    stats.relayFrameBudgetDrops++;
                  } else {
                    stats.relayRejectedFrames++;
                  }
                  continue;
                }
                if (
                  opts.legacyIpPortRelay === true &&
                  frame[0] !== MTUDP_CONTROL.PEER_RELAY_PREFIX &&
                  field1 > 0 &&
                  field1 <= 65535 &&
                  field0 !== 0
                ) {
                  const relaySender = findOrBindAuthorizedRelaySender(field0, field1, addr, port);
                  if (relaySender) {
                    if (consumeRelayFrameBudget(relaySender.id)) {
                      if (sendDatagram(socket, encodeMtudpFrames([innerPayload]), field1, uint32ToIpv4(field0))) {
                        stats.relayedFrames++;
                        stats.legacyRelayFrames++;
                      }
                    } else {
                      stats.relayFrameBudgetDrops++;
                    }
                    continue;
                  }
                }
              } catch {
                // Fall through only when this was not a valid/authorized server relay wrapper.
              }
            }
            // Never reinterpret an invalid BE match-entry candidate as a slot-based P2P control.
            if (matchEntryPrefix) continue;

            // Ladder UDP check [0x05, 0x00]; server-relay parsing above has priority for high charSn prefixes.
            if (
              frame.length >= 2 &&
              frame[0] === MTUDP_CONTROL.LADDER_CHECK_PROBE[0] &&
              frame[1] === MTUDP_CONTROL.LADDER_CHECK_PROBE[1]
            ) {
              if (sendDatagram(socket, encodeMtudpFrames([MTUDP_CONTROL.LADDER_CHECK_PROBE]), port, addr)) stats.controlReplies++;
              continue;
            }

            const holePunchSlot = parseHolePunchSlot(frame);
            if (holePunchSlot !== undefined && holePunchSlot < ROOM_SLOT_COUNT) {
              acknowledgeHolePunch(addr, port);
              if (sendDatagram(socket, encodeMtudpFrames([MTUDP_CONTROL.KEEPALIVE_ACK_FRAME]), port, addr)) stats.controlReplies++;
              continue;
            }

            // Encapsulated relay [0x01, senderSlot, ...rawGameUdpPayload]
            if (frame[0] === MTUDP_CONTROL.PEER_RELAY_PREFIX && frame.length >= 4) {
              forwardEncapsulatedRelay(socket, frame, addr, port);
            } else {
              stats.unhandledFrames++;
            }
          }
        } catch (error) {
          stats.callbackErrors++;
          recordError("callback", error);
        }
      },
    },
  })).catch((error) => {
    probeSocket.close();
    throw error;
  });

  let stopped = false;
  const endpointSweepTimer = protection.endpointIdleTimeoutMs > 0
    ? setInterval(() => {
        try {
          expireInactiveEndpoints();
        } catch (error) {
          stats.callbackErrors++;
          recordError("callback", error);
        }
      }, protection.endpointSweepMs > 0
        ? protection.endpointSweepMs
        : Math.min(protection.endpointSweepMaxMs, Math.max(protection.endpointSweepMinMs, Math.floor(protection.endpointIdleTimeoutMs / 4))))
    : null;
  endpointSweepTimer?.unref?.();

  return {
    probePort: probeSocket.port,
    relayPort: relaySocket.port,
    evictSession(sessionId: number) {
      const staleOwners = new Map<number, ClientSession>();
      for (const sess of opts.getSessions()) {
        if (sess.id === sessionId || sess.closed) staleOwners.set(sess.id, sess);
      }
      for (const sess of endpointToSession.values()) {
        if (sess.id === sessionId || sess.closed) staleOwners.set(sess.id, sess);
      }
      for (const sess of staleOwners.values()) clearUdpEndpoint(sess);
      for (const [key, sess] of endpointToSession.entries()) {
        if (sess.id === sessionId || sess.closed) endpointToSession.delete(key);
      }
      endpointKeyBySession.delete(sessionId);
      relayFrameBudgetBySession.delete(sessionId);
    },
    getSessionEndpoint(sessionId: number) {
      if (stopped) return null;
      const sess = sessionIndexNow().byId.get(sessionId);
      if (!sess || sess.closed) return null;
      expireSessionIfIdle(sess);
      if (!sessionOwnsUdpEndpoint(sess)) return null;
      return { ipHostOrder: sess.udpIp!, port: sess.udpPort! };
    },
    getStats() {
      expireInactiveEndpoints();
      return {
        ...stats,
        activeEndpoints: endpointToSession.size,
        trackedSourceAddresses: sourceIngressByIp.size,
        relayBudgetSessions: relayFrameBudgetBySession.size,
      };
    },
    stop() {
      if (stopped) return;
      stopped = true;
      if (endpointSweepTimer) clearInterval(endpointSweepTimer);
      const sessionsToClear = new Map<number, ClientSession>();
      for (const sess of opts.getSessions()) sessionsToClear.set(sess.id, sess);
      for (const sess of endpointToSession.values()) sessionsToClear.set(sess.id, sess);
      for (const sess of sessionsToClear.values()) {
        sess.udpIp = null;
        sess.udpPort = null;
        sess.udpLastActivityAtMs = null;
        sess.udpLastActivityMonoMs = null;
      }
      endpointToSession.clear();
      endpointKeyBySession.clear();
      relayFrameBudgetBySession.clear();
      sourceIngressByIp.clear();
      probeSocket.close();
      relaySocket.close();
    },
  };
}
