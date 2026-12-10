import { DEFAULT_UDP_PROTECTION, ipv4ToUint32, uint32ToIpv4 } from "../config.ts";
import {
  decodeMtudpFrames,
  encodeMtudpFrames,
  unwrapMtudpRelay,
} from "../protocol/mtudp.ts";
import { MTUDP_CONTROL, ROOM_STATE_FLAG } from "../protocol/opcodes.ts";
import type { RoomManager } from "./rooms.ts";
import { type ClientSession, normalizeRemoteIp } from "./session.ts";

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
}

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

const MAX_RATE_LIMIT_SOURCE_ADDRESSES = 4096;
const UDP_GAME_ROOM_SLOT_COUNT = 8;

function validateProtection(protection: UdpServerProtection): void {
  for (const [name, value] of Object.entries(protection)) {
    if (!Number.isSafeInteger(value) || value < 0 || value > 1_000_000_000) {
      throw new Error(`Invalid UDP protection value ${name}: ${value}`);
    }
  }
  if (protection.maxFramesPerDatagram < 1 || protection.maxFramesPerDatagram > 255) {
    throw new Error("UDP maxFramesPerDatagram must be in 1..255");
  }
  if (protection.endpointIdleTimeoutMs > 2_147_483_647) {
    throw new Error("UDP endpointIdleTimeoutMs must be in 0..2147483647");
  }
  if ((protection.relayFramesPerSecond === 0) !== (protection.relayBurstFrames === 0)) {
    throw new Error("UDP relay rate and burst must both be zero or both be positive");
  }
}

function makeTokenBucket(ratePerSecond: number): TokenBucket {
  return { tokens: ratePerSecond * 2, updatedAtMs: performance.now() };
}

function consumeTokenBucket(
  bucket: TokenBucket,
  ratePerSecond: number,
  cost: number,
  nowMs: number,
): boolean {
  // A zero rate disables this individual limiter (relay rate/burst zero is handled separately as relay-off).
  if (ratePerSecond === 0) return true;
  const capacity = ratePerSecond * 2;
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

export async function startUdpServers(opts: {
  bindHost: string;
  probePort: number;
  relayPort: number;
  getSessions: () => Iterable<ClientSession>;
  rooms: RoomManager;
  protection?: Partial<UdpServerProtection>;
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
  };
  validateProtection(protection);

  const endpointToSession = new Map<string, ClientSession>();
  const endpointKeyBySession = new Map<number, string>();
  const relayFrameBudgetBySession = new Map<number, TokenBucket>();
  const sourceIngressByIp = new Map<string, IngressBuckets>();
  const globalIngress: IngressBuckets = {
    packets: makeTokenBucket(protection.globalPacketsPerSecond),
    bytes: makeTokenBucket(protection.globalBytesPerSecond),
    frames: makeTokenBucket(protection.globalFramesPerSecond),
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
  };

  const createIngressBuckets = (): IngressBuckets => ({
    packets: makeTokenBucket(protection.sourcePacketsPerSecond),
    bytes: makeTokenBucket(protection.sourceBytesPerSecond),
    frames: makeTokenBucket(protection.sourceFramesPerSecond),
  });

  const getSourceIngressBuckets = (addr: string): IngressBuckets => {
    const current = sourceIngressByIp.get(addr);
    if (current) {
      // Map insertion order acts as a small LRU so spoofed address churn cannot grow this state unbounded.
      sourceIngressByIp.delete(addr);
      sourceIngressByIp.set(addr, current);
      return current;
    }
    if (sourceIngressByIp.size >= MAX_RATE_LIMIT_SOURCE_ADDRESSES) {
      const oldest = sourceIngressByIp.keys().next().value;
      if (oldest !== undefined) sourceIngressByIp.delete(oldest);
    }
    const created = createIngressBuckets();
    sourceIngressByIp.set(addr, created);
    return created;
  };

  const endpointOwnerIds = (): Set<number> =>
    new Set(Array.from(endpointToSession.values(), (owner) => owner.id));

  const clearUdpEndpoint = (sess: ClientSession): boolean => {
    let changed = sess.udpIp !== null || sess.udpPort !== null || sess.udpLastActivityAtMs !== null;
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
    return changed;
  };

  const expireSessionIfIdle = (sess: ClientSession, nowMs = Date.now()): boolean => {
    if (protection.endpointIdleTimeoutMs <= 0) return false;
    const hasEndpointClaim =
      sess.udpIp !== null ||
      sess.udpPort !== null ||
      sess.udpLastActivityAtMs !== null ||
      endpointKeyBySession.has(sess.id) ||
      Array.from(endpointToSession.values()).some((owner) => owner.id === sess.id);
    if (!hasEndpointClaim) return false;
    const room = sess.roomSn === null ? undefined : opts.rooms.getRoomForSession(sess, sess.roomSn);
    // S2C 135 is a full CGameStage initialization handler in CA.exe, not a safe live
    // endpoint-table patch. Keep published endpoints pinned until match end/room leave.
    if (!sess.closed && room?.stateFlag === ROOM_STATE_FLAG.PLAYING && room.matchInitialized) {
      return false;
    }
    if (
      sess.udpLastActivityAtMs !== null &&
      nowMs - sess.udpLastActivityAtMs < protection.endpointIdleTimeoutMs
    ) {
      return false;
    }
    const changed = clearUdpEndpoint(sess);
    if (changed) stats.endpointIdleExpirations++;
    return changed;
  };

  const expireInactiveEndpoints = (nowMs = Date.now()): void => {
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
    return true;
  };

  const sessionIsUnbound = (sess: ClientSession, mappedOwnerIds: ReadonlySet<number>): boolean =>
    !sess.closed &&
    sess.udpIp === null &&
    sess.udpPort === null &&
    sess.udpLastActivityAtMs === null &&
    !endpointKeyBySession.has(sess.id) &&
    !mappedOwnerIds.has(sess.id);

  const consumeRelayFrameBudget = (sessionId: number): boolean => {
    if (protection.relayFramesPerSecond === 0 || protection.relayBurstFrames === 0) return false;
    const now = performance.now();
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

  const findSessionByCharSn = (charSn: number): ClientSession | undefined => {
    if (charSn <= 0) return undefined;
    let match: ClientSession | undefined;
    for (const sess of opts.getSessions()) {
      if (sess.closed || sess.role !== "channel") continue;
      if (sess.activeChar?.sn !== charSn && !sess.localChars.some((character) => character.sn === charSn)) continue;
      // A client-visible character serial is not an unambiguous Session credential if two live
      // Sessions claim it. Refuse the whole identity instead of selecting iteration order.
      if (match && match.id !== sess.id) return undefined;
      match = sess;
    }
    return match;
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
    const mappedOwnerIds = endpointOwnerIds();
    if (!sessionIsUnbound(sess, mappedOwnerIds)) {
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
    endpointToSession.set(key, sess);
    endpointKeyBySession.set(sess.id, key);
    stats.endpointBindings++;
    return true;
  };

  const sessionHasLocalCharacter = (sess: ClientSession, charSn: number): boolean =>
    sess.activeChars.some((character) => character.sn === charSn);

  const sessionOwnsSlot = (sess: ClientSession, slotIdx: number): boolean => {
    if (sess.roomSn === null || slotIdx < 0 || slotIdx >= UDP_GAME_ROOM_SLOT_COUNT) return false;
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
    const maxDatagramBytes = protection.maxFramesPerDatagram * 256;
    if (buf.byteLength > maxDatagramBytes) {
      stats.oversizedDatagrams++;
      return undefined;
    }

    const ingress = getSourceIngressBuckets(addr);
    const now = performance.now();
    const sourceAllowed =
      consumeTokenBucket(ingress.packets, protection.sourcePacketsPerSecond, 1, now) &&
      consumeTokenBucket(ingress.bytes, protection.sourceBytesPerSecond, Math.max(1, buf.byteLength), now);
    if (!sourceAllowed) {
      stats.rateLimitedDatagrams++;
      return undefined;
    }
    const globalAllowed =
      consumeTokenBucket(globalIngress.packets, protection.globalPacketsPerSecond, 1, now) &&
      consumeTokenBucket(globalIngress.bytes, protection.globalBytesPerSecond, Math.max(1, buf.byteLength), now);
    if (!globalAllowed) {
      stats.rateLimitedDatagrams++;
      return undefined;
    }
    return { addr, ingress };
  };

  const decodeIncomingDatagram = (rawAddr: unknown, buf: Uint8Array): IncomingDatagram | undefined => {
    const source = admitDatagram(rawAddr, buf);
    if (!source) return undefined;
    let frames: Uint8Array[];
    try {
      frames = decodeMtudpFrames(buf, protection.maxFramesPerDatagram);
    } catch {
      stats.malformedDatagrams++;
      return undefined;
    }
    const now = performance.now();
    const sourceFramesAllowed = consumeTokenBucket(
      source.ingress.frames,
      protection.sourceFramesPerSecond,
      frames.length,
      now,
    );
    if (!sourceFramesAllowed) {
      stats.rateLimitedDatagrams++;
      return undefined;
    }
    const globalFramesAllowed = consumeTokenBucket(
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
      frame[2]! < UDP_GAME_ROOM_SLOT_COUNT
    ) {
      return frame[2];
    }
    return undefined;
  };

  const bindHolePunchSession = (slot: number, addr: string, port: number): void => {
    if (slot < 0 || slot >= UDP_GAME_ROOM_SLOT_COUNT) return;
    const endpointKey = `${addr}:${port}`;
    let existing = endpointToSession.get(endpointKey);
    if (existing) {
      expireSessionIfIdle(existing);
      existing = endpointToSession.get(endpointKey);
    }
    if (existing && !existing.closed && existing.role === "channel" && sessionOwnsSlot(existing, slot)) {
      touchBoundEndpoint(existing, endpointKey);
      return;
    }

    const matches: ClientSession[] = [];
    for (const sess of opts.getSessions()) {
      if (sess.closed || sess.role !== "channel" || !sessionOwnsSlot(sess, slot) || !isSameHost(sess.remoteIp, addr)) {
        continue;
      }
      expireSessionIfIdle(sess);
      matches.push(sess);
    }
    // CA.exe's canonical 3-byte form carries only a slot, not a character or room identity.
    // It can bind only the unique same-host Session that is currently unbound; it never migrates
    // a live binding to another UDP port.
    const mappedOwnerIds = endpointOwnerIds();
    const unbound = matches.filter((sess) => sessionIsUnbound(sess, mappedOwnerIds));
    if (unbound.length === 1) bindUdpEndpoint(unbound[0]!, addr, port);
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
    for (const sess of opts.getSessions()) {
      if (
        sess.closed ||
        sess.role !== "channel" ||
        sess.id === targetSess.id ||
        !isSameHost(sess.remoteIp, sourceAddr)
      ) {
        continue;
      }
      expireSessionIfIdle(sess);
      if (sessionIsUnbound(sess, endpointOwnerIds())) possibleSenders.push(sess);
    }
    // A bound same-host Session in another room is not a candidate for this unbound source port.
    const candidate = possibleSenders.length === 1 ? possibleSenders[0] : undefined;
    if (
      !candidate ||
      candidate.roomSn !== targetSess.roomSn ||
      !sessionOccupiesRoom(candidate, targetSess.roomSn) ||
      !bindUdpEndpoint(candidate, sourceAddr, sourcePort)
    ) {
      return undefined;
    }
    const candidateKey = `${sourceAddr}:${sourcePort}`;
    return endpointToSession.get(candidateKey)?.id === candidate.id &&
      sessionOwnsUdpEndpoint(candidate, candidateKey)
      ? candidate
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
      return;
    }
    let room = senderSession && senderSession.roomSn !== null
      ? opts.rooms.getRoomForSession(senderSession, senderSession.roomSn)
      : undefined;
    if (!room) {
      const matches: ClientSession[] = [];
      for (const sess of opts.getSessions()) {
        if (sess.closed || sess.role !== "channel" || !sessionOwnsSlot(sess, senderSlot)) continue;
        if (!isSameHost(sess.remoteIp, addr)) continue;
        expireSessionIfIdle(sess);
        if (sessionIsUnbound(sess, endpointOwnerIds())) matches.push(sess);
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
    for (const sess of opts.getSessions()) {
      if (sess.closed || sess.role !== "channel" || sess.roomSn !== room.roomSn) continue;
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
        socket.send(out, peer.udpPort, uint32ToIpv4(peer.udpIp));
        stats.relayedFrames++;
      }
    }
  };

  const probeSocket = await Bun.udpSocket({
    hostname: opts.bindHost,
    port: opts.probePort,
    socket: {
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
              socket.send(encodeMtudpFrames([MTUDP_CONTROL.NAT_PROBE_RESPONSE]), port, incoming.addr);
              stats.controlReplies++;
            }
          }
        } catch {
          stats.callbackErrors++;
        }
      },
    },
  });

  const relaySocket = await Promise.resolve().then(() => Bun.udpSocket({
    hostname: opts.bindHost,
    port: opts.relayPort,
    socket: {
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
              socket.send(encodeMtudpFrames([MTUDP_CONTROL.KEEPALIVE_ACK_FRAME]), port, addr);
              stats.controlReplies++;
              continue;
            }

            // The login NAT probe is exactly [0x00, 0x05]. Do not consume longer payloads;
            // canonical hole-punch messages use three bytes and validate their subtype below.
            if (
              frame.length === MTUDP_CONTROL.NAT_PROBE_REQUEST.length &&
              frame[0] === MTUDP_CONTROL.NAT_PROBE_REQUEST[0] &&
              frame[1] === MTUDP_CONTROL.NAT_PROBE_REQUEST[1]
            ) {
              socket.send(encodeMtudpFrames([MTUDP_CONTROL.NAT_PROBE_RESPONSE]), port, addr);
              stats.controlReplies++;
              continue;
            }

            // CA.exe CGameStage::sub_4ED400 sync prefix ([u16 BE=1][u32 BE charSn][u16 BE roomIdx][u32 BE roomKey]...)
            // The visible tuple permits first binding only; once a Session has a live endpoint, it cannot migrate by replay.
            let matchEntryPrefix = false;
            if (frame.length >= 12) {
              const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
              if (view.getUint16(0, false) === MTUDP_CONTROL.MATCH_ENTRY_SYNC_U16_BE) {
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
                  sessionIsUnbound(sess, endpointOwnerIds())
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
                  bindUdpEndpoint(sess, addr, port)
                ) {
                  socket.send(encodeMtudpFrames([MTUDP_CONTROL.KEEPALIVE_ACK_FRAME]), port, addr);
                  stats.controlReplies++;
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
                    socket.send(encodeMtudpFrames([innerPayload]), dest.udpPort, uint32ToIpv4(dest.udpIp));
                    stats.relayedFrames++;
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
                  }
                  continue;
                }
                if (
                  frame[0] !== MTUDP_CONTROL.PEER_RELAY_PREFIX &&
                  field1 > 0 &&
                  field1 <= 65535 &&
                  field0 !== 0
                ) {
                  const relaySender = findOrBindAuthorizedRelaySender(field0, field1, addr, port);
                  if (relaySender) {
                    if (consumeRelayFrameBudget(relaySender.id)) {
                      socket.send(encodeMtudpFrames([innerPayload]), field1, uint32ToIpv4(field0));
                      stats.relayedFrames++;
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
              socket.send(encodeMtudpFrames([MTUDP_CONTROL.LADDER_CHECK_PROBE]), port, addr);
              stats.controlReplies++;
              continue;
            }

            const holePunchSlot = parseHolePunchSlot(frame);
            if (holePunchSlot !== undefined && holePunchSlot < UDP_GAME_ROOM_SLOT_COUNT) {
              bindHolePunchSession(holePunchSlot, addr, port);
              socket.send(encodeMtudpFrames([MTUDP_CONTROL.KEEPALIVE_ACK_FRAME]), port, addr);
              stats.controlReplies++;
              continue;
            }

            // Encapsulated relay [0x01, senderSlot, ...rawGameUdpPayload]
            if (frame[0] === MTUDP_CONTROL.PEER_RELAY_PREFIX && frame.length >= 4) {
              forwardEncapsulatedRelay(socket, frame, addr, port);
            }
          }
        } catch {
          stats.callbackErrors++;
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
        } catch {
          stats.callbackErrors++;
        }
      }, Math.min(30_000, Math.max(250, Math.floor(protection.endpointIdleTimeoutMs / 4))))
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
      const sess = Array.from(opts.getSessions()).find((candidate) => candidate.id === sessionId);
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
