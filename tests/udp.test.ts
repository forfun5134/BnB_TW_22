import { describe, expect, test } from "bun:test";
import {
  DEFAULT_MATCH_INIT_DELAY_MS,
  DEFAULT_UDP_PROTECTION,
  ipv4ToUint32,
  loadConfig,
  publicIpSettingWarnings,
  unverifiedUdpSettingWarnings,
} from "../src/config.ts";
import { GameStore } from "../src/db/store.ts";
import { ccrc8 } from "../src/protocol/crc.ts";
import { decodeMtudpFrames, decodeMtudpFramesPrefix, encodeMtudpFrames, wrapMtudpRelay } from "../src/protocol/mtudp.ts";
import { MTUDP_CONTROL, ROOM_MODE, ROOM_STATE_FLAG, S2C_OP, STAGE_ID } from "../src/protocol/opcodes.ts";
import { PacketReader } from "../src/protocol/packet.ts";
import { GameServer } from "../src/server/app.ts";
import { RoomManager, fallbackSlotEndpoint } from "../src/server/rooms.ts";
import { ClientSession, getSessionIndexGeneration } from "../src/server/session.ts";
import { canonicalUdpIpv4, sendDatagramWithRetry, startUdpServers, type UdpEndpoints } from "../src/server/udp.ts";

/** CA.exe server-relay wrapper: [u32 BE sender charSn][u32 BE destination charSn][payload]. */
function charSnRelay(senderSn: number, destSn: number, payload: Uint8Array): Uint8Array {
  const frame = new Uint8Array(8 + payload.length);
  const view = new DataView(frame.buffer);
  view.setUint32(0, senderSn, false);
  view.setUint32(4, destSn, false);
  frame.set(payload, 8);
  return frame;
}

function matchEntry(charSn: number, roomIdx: number, roomKey: number): Uint8Array {
  const frame = new Uint8Array(12);
  const view = new DataView(frame.buffer);
  view.setUint16(0, MTUDP_CONTROL.MATCH_ENTRY_SYNC_U16_BE, false);
  view.setUint32(2, charSn, false);
  view.setUint16(6, roomIdx, false);
  view.setUint32(8, roomKey, false);
  return encodeMtudpFrames([frame]);
}

function readS2C135Slot(packet: Uint8Array, wantedSlot: number): {
  relayPort: number;
  endpoints: Array<{ ipHostOrder: number; port: number }> | null;
} {
  const reader = new PacketReader(packet, 3);
  if (reader.u16() !== S2C_OP.GAME_INIT_SYNC) throw new Error("Not an S2C 135 packet");
  reader.u32(); // match seed
  reader.u32();
  reader.u32();
  reader.u32();
  reader.u32();
  reader.u8();
  reader.u32(); // relay IP
  const relayPort = reader.u16();
  reader.u8(); // relay mode

  for (let slot = 0; slot < 10; slot++) {
    const present = reader.u8() !== 0;
    if (!present) {
      if (slot === wantedSlot) return { relayPort, endpoints: null };
      continue;
    }
    const endpoints = Array.from({ length: 3 }, () => ({ ipHostOrder: reader.u32(), port: reader.u16() }));
    if (slot === wantedSlot) return { relayPort, endpoints };
  }
  throw new RangeError(`S2C 135 slot ${wantedSlot} is outside the table`);
}

async function makeAckClient(hostname = "127.0.0.1") {
  const ackWaiters: Array<() => void> = [];
  let ackCount = 0;
  const receivedFrames: Uint8Array[] = [];
  const socket = await Bun.udpSocket({
    hostname,
    port: 0,
    socket: {
      data(_socket, buf) {
        for (const frame of decodeMtudpFrames(buf)) {
          receivedFrames.push(frame);
          if (frame.length === 1 && frame[0] === MTUDP_CONTROL.KEEPALIVE_ACK_FRAME[0]) {
            ackCount++;
            ackWaiters.shift()?.();
          }
        }
      },
    },
  });
  return {
    socket,
    receivedFrames,
    getAckCount: () => ackCount,
    waitForAck(): Promise<void> {
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("Timed out waiting for UDP control reply")), 1_000);
        ackWaiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    },
  };
}

function createSession(
  id: number,
  bundle: ReturnType<GameStore["createAccountWithCharacter"]>,
  sessions: Map<number, ClientSession>,
  sentPackets: Map<number, Uint8Array[]>,
  remoteAddress = "127.0.0.1",
): ClientSession {
  const sess = new ClientSession(
    id,
    "channel",
    { remoteAddress, write: () => 0, end: () => {} } as never,
    { onFrame() {}, onClose() {} },
  );
  sess.account = bundle.account;
  sess.characters = bundle.characters;
  sess.localChars = bundle.characters;
  sess.activeChar = bundle.characters[0]!;
  sess.stage = STAGE_ID.LOBBY;
  sentPackets.set(id, []);
  sess.sendPacket = (packet) => {
    sentPackets.get(id)!.push(Uint8Array.from(packet.toUint8Array()));
  };
  sessions.set(id, sess);
  return sess;
}

function matchInitPackets(sentPackets: Uint8Array[] | undefined): Uint8Array[] {
  return (sentPackets ?? []).filter((packet) => {
    const reader = new PacketReader(packet, 3);
    return reader.u16() === S2C_OP.GAME_INIT_SYNC;
  });
}

describe("UDP ingress, endpoint ownership and listener lifecycle", () => {
  test("UDP source parsing fails closed for missing/native-IPv6 addresses and normalizes IPv4-mapped sources", () => {
    expect(canonicalUdpIpv4(undefined)).toBeUndefined();
    expect(canonicalUdpIpv4(null)).toBeUndefined();
    expect(canonicalUdpIpv4(127)).toBeUndefined();
    expect(canonicalUdpIpv4("")).toBeUndefined();
    expect(canonicalUdpIpv4("invalid-source")).toBeUndefined();
    expect(canonicalUdpIpv4("::1")).toBeUndefined();
    expect(canonicalUdpIpv4("2001:db8::1")).toBeUndefined();
    expect(canonicalUdpIpv4("192.0.2.18")).toBe("192.0.2.18");
    expect(canonicalUdpIpv4("::ffff:192.0.2.18")).toBe("192.0.2.18");
  });

  test("UDP protection defaults are configurable, bounded, and zero semantics are explicit", () => {
    const config = loadConfig({
      bindHost: "127.0.0.1",
      publicIp: "127.0.0.1",
      loginPort: 0,
      gamePort: 0,
      udpProbePort: 0,
      udpRelayPort: 0,
      udpMaxFramesPerDatagram: DEFAULT_UDP_PROTECTION.maxFramesPerDatagram,
      udpRelayFramesPerSecond: DEFAULT_UDP_PROTECTION.relayFramesPerSecond,
      udpRelayBurstFrames: DEFAULT_UDP_PROTECTION.relayBurstFrames,
      udpSourcePacketsPerSecond: DEFAULT_UDP_PROTECTION.sourcePacketsPerSecond,
      udpSourceBytesPerSecond: DEFAULT_UDP_PROTECTION.sourceBytesPerSecond,
      udpSourceFramesPerSecond: DEFAULT_UDP_PROTECTION.sourceFramesPerSecond,
      udpGlobalPacketsPerSecond: DEFAULT_UDP_PROTECTION.globalPacketsPerSecond,
      udpGlobalBytesPerSecond: DEFAULT_UDP_PROTECTION.globalBytesPerSecond,
      udpGlobalFramesPerSecond: DEFAULT_UDP_PROTECTION.globalFramesPerSecond,
      udpEndpointIdleTimeoutMs: DEFAULT_UDP_PROTECTION.endpointIdleTimeoutMs,
      matchInitDelayMs: DEFAULT_MATCH_INIT_DELAY_MS,
    });
    expect([
      config.udpMaxFramesPerDatagram,
      config.udpRelayFramesPerSecond,
      config.udpRelayBurstFrames,
      config.udpSourcePacketsPerSecond,
      config.udpSourceBytesPerSecond,
      config.udpSourceFramesPerSecond,
      config.udpGlobalPacketsPerSecond,
      config.udpGlobalBytesPerSecond,
      config.udpGlobalFramesPerSecond,
      config.udpEndpointIdleTimeoutMs,
      config.matchInitDelayMs,
    ]).toEqual([64, 256, 512, 2000, 4_194_304, 8192, 10_000, 33_554_432, 100_000, 300_000, 250]);

    const disabledLimits = loadConfig({ udpSourcePacketsPerSecond: 0, udpGlobalBytesPerSecond: 0 });
    expect([disabledLimits.udpSourcePacketsPerSecond, disabledLimits.udpGlobalBytesPerSecond]).toEqual([0, 0]);
    const relayOff = loadConfig({ udpRelayFramesPerSecond: 0, udpRelayBurstFrames: 0 });
    expect([relayOff.udpRelayFramesPerSecond, relayOff.udpRelayBurstFrames]).toEqual([0, 0]);
    expect(() => loadConfig({ udpMaxFramesPerDatagram: 0 })).toThrow(/expected 1\.\.255/);
    expect(() => loadConfig({ udpRelayFramesPerSecond: 0 })).toThrow(/must both be zero or both be positive/);
    expect(() => loadConfig({ udpEndpointIdleTimeoutMs: 2_147_483_648 })).toThrow(/expected 0\.\.2147483647/);
  });

  test("per-source datagram limits cover control frames, not only relay payloads", async () => {
    const store = new GameStore(":memory:");
    const rooms = new RoomManager(store, () => [], () => undefined);
    const udp = await startUdpServers({
      bindHost: "127.0.0.1",
      probePort: 0,
      relayPort: 0,
      getSessions: () => [],
      rooms,
      protection: { sourcePacketsPerSecond: 1 },
    });
    let ackCount = 0;
    const gotTwoAcks = Promise.withResolvers<void>();
    const client = await Bun.udpSocket({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        data(_socket, buf) {
          for (const frame of decodeMtudpFrames(buf)) {
            if (frame.length === 1 && frame[0] === MTUDP_CONTROL.KEEPALIVE_ACK_FRAME[0]) {
              ackCount++;
              if (ackCount === 2) gotTwoAcks.resolve();
            }
          }
        },
      },
    });
    try {
      for (let i = 0; i < 8; i++) {
        client.send(encodeMtudpFrames([MTUDP_CONTROL.KEEPALIVE_ACK_FRAME]), udp.relayPort, "127.0.0.1");
      }
      await gotTwoAcks.promise;
      await Bun.sleep(30);
      expect(ackCount).toBe(2);
      const stats = udp.getStats();
      expect(stats.datagramsReceived).toBe(8);
      expect(stats.rateLimitedDatagrams).toBe(6);
      expect(stats.controlReplies).toBe(2);
    } finally {
      client.close();
      udp.stop();
      store.close();
    }
  });

  test("global datagram budget is shared across distinct IPv4 source addresses", async () => {
    const store = new GameStore(":memory:");
    const rooms = new RoomManager(store, () => [], () => undefined);
    const udp = await startUdpServers({
      bindHost: "127.0.0.1",
      probePort: 0,
      relayPort: 0,
      getSessions: () => [],
      rooms,
      protection: {
        sourcePacketsPerSecond: 0,
        sourceBytesPerSecond: 0,
        sourceFramesPerSecond: 0,
        globalPacketsPerSecond: 1,
        globalBytesPerSecond: 0,
        globalFramesPerSecond: 0,
      },
    });
    const clients: Array<Awaited<ReturnType<typeof makeAckClient>>> = [];
    try {
      clients.push(await makeAckClient("127.0.0.1"));
      clients.push(await makeAckClient("127.0.0.2"));
      const wire = encodeMtudpFrames([MTUDP_CONTROL.KEEPALIVE_ACK_FRAME]);
      for (let i = 0; i < 3; i++) {
        clients[0]!.socket.send(wire, udp.relayPort, "127.0.0.1");
        clients[1]!.socket.send(wire, udp.relayPort, "127.0.0.1");
      }
      await Bun.sleep(40);
      expect(clients[0]!.getAckCount() + clients[1]!.getAckCount()).toBe(2);
      expect(udp.getStats()).toMatchObject({
        datagramsReceived: 6,
        rateLimitedDatagrams: 4,
        controlReplies: 2,
        trackedSourceAddresses: 2,
      });
    } finally {
      for (const client of clients) client.socket.close();
      udp.stop();
      store.close();
    }
  });

  test("S2C 135 fallback publishes the server relay for an unbound member, never the member's own TCP address", async () => {
    const serverIp = ipv4ToUint32("198.51.100.7");
    expect(fallbackSlotEndpoint(serverIp, 27021)).toEqual({ ipHostOrder: serverIp, port: 27021 });

    const store = new GameStore(":memory:");
    const accountA = store.createAccountWithCharacter("udpFbA", "pw", "UdpFbA");
    const accountB = store.createAccountWithCharacter("udpFbB", "pw", "UdpFbB");
    const sessions = new Map<number, ClientSession>();
    const sentPackets = new Map<number, Uint8Array[]>();
    // Members connect from 127.0.0.2 / 127.0.0.3 while the operator advertises 198.51.100.7 (public IP).
    const sA = createSession(1, accountA, sessions, sentPackets, "127.0.0.2");
    const sB = createSession(2, accountB, sessions, sentPackets, "127.0.0.3");
    const rooms = new RoomManager(
      store,
      () => [],
      (id) => sessions.get(id),
      undefined,
      () => ({ publicIp: "198.51.100.7", udpRelayPort: 27021 }),
      undefined,
      undefined,
      () => null,
      undefined,
    );
    rooms.matchInitDelayMs = 25;
    rooms.matchReturnDelayMs = 0;
    rooms.roundTimeSec = 0;
    try {
      const room = rooms.createRoom(sA, { title: "UdpFallback", password: "", mode: ROOM_MODE.NORMAL, maxPlayers: 2 })!;
      expect(rooms.joinRoom(sB, room, "").ok).toBe(true);
      rooms.setReady(sB, true);
      expect(rooms.startMatch(sA)).toBe(true);
      await Bun.sleep(60);
      const init = matchInitPackets(sentPackets.get(sA.id));
      expect(init).toHaveLength(1);
      for (const slot of [0, 1]) {
        const endpoints = readS2C135Slot(init[0]!, slot).endpoints!;
        for (const endpoint of endpoints) {
          expect(endpoint).toEqual({ ipHostOrder: serverIp, port: 27021 });
        }
        expect(endpoints.some((endpoint) => endpoint.ipHostOrder === ipv4ToUint32("127.0.0.2") || endpoint.ipHostOrder === ipv4ToUint32("127.0.0.3"))).toBe(false);
      }
    } finally {
      rooms.forceEndMatch(rooms.getRoomForSession(sA, sA.roomSn!)!, 0);
      store.close();
    }
  });

  test("endpoint leases and NAT migration use a monotonic clock, so wall-clock steps neither pin nor expire endpoints", async () => {
    const store = new GameStore(":memory:");
    const realDateNow = Date.now;
    try {
      const { accountA, accountB, rooms, room, sessions } = await setupPlayingPair(store, "udpMono");
      const snA = accountA.characters[0]!.sn;
      const snB = accountB.characters[0]!.sn;
      const udp = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        getSessions: () => sessions.values(),
        rooms,
        protection: { endpointRebindIdleMs: 80 },
      });
      const uA = await makeAckClient();
      const uB = await makeAckClient();
      const uA2 = await makeAckClient();
      try {
        await bindMatchEntry(uA, snA, room, udp.relayPort);
        await bindMatchEntry(uB, snB, room, udp.relayPort);

        // Wall clock jumps one hour FORWARD. The binding is live (monotonic idle ~0 ms), so it must not migrate.
        Date.now = () => realDateNow() + 3_600_000;
        uA2.socket.send(matchEntry(snA, room.roomIdx, room.roomKey), udp.relayPort, "127.0.0.1");
        await Bun.sleep(30);
        expect(udp.getStats().endpointMigrations).toBe(0);

        // Wall clock jumps one hour BACKWARD while real idle time passes. Migration must still proceed.
        Date.now = () => realDateNow() - 3_600_000;
        await Bun.sleep(120);
        await bindMatchEntry(uA2, snA, room, udp.relayPort);
        expect(udp.getStats().endpointMigrations).toBe(1);
      } finally {
        Date.now = realDateNow;
        uA.socket.close();
        uB.socket.close();
        uA2.socket.close();
        udp.stop();
        rooms.forceEndMatch(room, 0);
      }
    } finally {
      Date.now = realDateNow;
      store.close();
    }
  });

  test("a hole-punch wrapped in the server relay header is forwarded verbatim and acknowledged to nobody", async () => {
    // CA.exe CUDPPeer::sub_5EC374 wraps every peer send, hole-punch included, in the 8-byte charSn header when relay is on.
    const store = new GameStore(":memory:");
    try {
      const { accountA, accountB, rooms, room, sessions } = await setupPlayingPair(store, "udpHpRel");
      const snA = accountA.characters[0]!.sn;
      const snB = accountB.characters[0]!.sn;
      const udp = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        getSessions: () => sessions.values(),
        rooms,
      });
      const uA = await makeAckClient();
      const uB = await makeAckClient();
      try {
        await bindMatchEntry(uA, snA, room, udp.relayPort);
        await bindMatchEntry(uB, snB, room, udp.relayPort);
        const acksBefore = uA.getAckCount();
        const holePunch = new Uint8Array([0x00, 0x01, 0x01]);
        uA.socket.send(encodeMtudpFrames([charSnRelay(snA, snB, holePunch)]), udp.relayPort, "127.0.0.1");
        await Bun.sleep(40);
        expect(uB.receivedFrames).toContainEqual(holePunch);
        // The relayed copy is not a direct hole-punch: the sender gets no ack from the relay path.
        expect(uA.getAckCount()).toBe(acksBefore);
      } finally {
        uA.socket.close();
        uB.socket.close();
        udp.stop();
        rooms.forceEndMatch(room, 0);
      }
    } finally {
      store.close();
    }
  });

  test("frames no UDP handler claims are counted as unhandled, while recognised probes are not", async () => {
    const store = new GameStore(":memory:");
    const rooms = new RoomManager(store, () => [], () => undefined);
    const udp = await startUdpServers({
      bindHost: "127.0.0.1",
      probePort: 0,
      relayPort: 0,
      getSessions: () => [],
      rooms,
    });
    const client = await makeAckClient();
    try {
      const before = udp.getStats().unhandledFrames;
      client.socket.send(encodeMtudpFrames([new Uint8Array([0x02, 0x00])]), udp.relayPort, "127.0.0.1");
      await Bun.sleep(40);
      expect(udp.getStats().unhandledFrames).toBe(before + 1);
      client.socket.send(encodeMtudpFrames([MTUDP_CONTROL.LADDER_CHECK_PROBE]), udp.relayPort, "127.0.0.1");
      await Bun.sleep(40);
      expect(udp.getStats().unhandledFrames).toBe(before + 1);
    } finally {
      client.socket.close();
      udp.stop();
      store.close();
    }
  });

  test("a closed Session leaves the relay indexes immediately and its character serial stops routing", async () => {
    const store = new GameStore(":memory:");
    try {
      const { accountA, accountB, rooms, room, sessions, sB } = await setupPlayingPair(store, "udpIdx");
      const snA = accountA.characters[0]!.sn;
      const snB = accountB.characters[0]!.sn;
      const udp = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        getSessions: () => sessions.values(),
        rooms,
      });
      const uA = await makeAckClient();
      const uB = await makeAckClient();
      try {
        await bindMatchEntry(uA, snA, room, udp.relayPort);
        await bindMatchEntry(uB, snB, room, udp.relayPort);
        const inner = new Uint8Array([0x02, 0x00, 0x7e, 0x71]);
        uA.socket.send(encodeMtudpFrames([charSnRelay(snA, snB, inner)]), udp.relayPort, "127.0.0.1");
        await Bun.sleep(40);
        expect(uB.receivedFrames.filter((frame) => frame[3] === 0x71)).toEqual([inner]);

        // Closing B flips its liveness; the next relay to B's serial must find nothing and be counted.
        sB.closed = true;
        const rejectedBefore = udp.getStats().relayRejectedFrames;
        const delivered = uB.receivedFrames.length;
        uA.socket.send(encodeMtudpFrames([charSnRelay(snA, snB, inner)]), udp.relayPort, "127.0.0.1");
        await Bun.sleep(40);
        expect(uB.receivedFrames.length).toBe(delivered);
        expect(udp.getStats().relayRejectedFrames).toBe(rejectedBefore + 1);
      } finally {
        uA.socket.close();
        uB.socket.close();
        udp.stop();
        rooms.forceEndMatch(room, 0);
      }
    } finally {
      store.close();
    }
  });

  test("maxTrackedSources evicts the least-recently-seen source, which then starts with a fresh rate budget", async () => {
    const store = new GameStore(":memory:");
    const rooms = new RoomManager(store, () => [], () => undefined);
    const udp = await startUdpServers({
      bindHost: "127.0.0.1",
      probePort: 0,
      relayPort: 0,
      getSessions: () => [],
      rooms,
      protection: { maxTrackedSources: 1, sourcePacketsPerSecond: 1 },
    });
    const probe = encodeMtudpFrames([MTUDP_CONTROL.NAT_PROBE_REQUEST]);
    const sourceA = await Bun.udpSocket({ hostname: "127.0.0.2", port: 0, socket: { data() {} } });
    const sourceB = await Bun.udpSocket({ hostname: "127.0.0.3", port: 0, socket: { data() {} } });
    try {
      // Source A has a 2-packet burst at 1 packet/s: the third immediate probe is rate-limited.
      for (let i = 0; i < 3; i++) sourceA.send(probe, udp.probePort, "127.0.0.1");
      await Bun.sleep(30);
      expect(udp.getStats().controlReplies).toBe(2);
      expect(udp.getStats().rateLimitedDatagrams).toBe(1);

      // Source B evicts A from the one-entry table.
      sourceB.send(probe, udp.probePort, "127.0.0.1");
      await Bun.sleep(30);
      expect(udp.getStats().trackedSourceAddresses).toBe(1);
      expect(udp.getStats().controlReplies).toBe(3);

      // A returns with a fresh bucket; had it kept its drained bucket, this probe would be refused.
      sourceA.send(probe, udp.probePort, "127.0.0.1");
      await Bun.sleep(30);
      expect(udp.getStats().controlReplies).toBe(4);
      expect(udp.getStats().rateLimitedDatagrams).toBe(1);
      expect(udp.getStats().trackedSourceAddresses).toBe(1);
    } finally {
      sourceA.close();
      sourceB.close();
      udp.stop();
      store.close();
    }
  });

  test("an idle-expired owner's relay frame whose header also parses as a match-entry cannot bind an unbound character to its port", async () => {
    const store = new GameStore(":memory:");
    try {
      const { sA, sB, rooms, room, sessions } = await setupPlayingPair(store, "udpAmb");
      // AUTOINCREMENT serials pass 0x10000 after 65536 characters, so a relay sender may start with 0x0001.
      // Test-only room index 5 and serials 0x0001_0005 (sender A) / 0x0005_0005 (destination B, unbound):
      // bytes 0..11 of A's relay frame then spell a valid match-entry naming B with the live roomKey.
      // Only an idle-expired owner lets the match-entry path evict A's port, which is the window the guard closes.
      const roomIdx = 5;
      (room as { roomIdx: number }).roomIdx = roomIdx;
      const senderSn = 0x0001_0000 | roomIdx;
      const destSn = (roomIdx << 16) | roomIdx;
      for (const [sess, sn] of [[sA, senderSn], [sB, destSn]] as const) {
        const character = { ...sess.localChars[0]!, sn };
        sess.localChars = [character];
        sess.activeChar = character;
        room.slots[sess.roomSlot!]!.charSn = sn;
      }
      const udp = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        getSessions: () => sessions.values(),
        rooms,
        protection: { endpointIdleTimeoutMs: 30 },
      });
      const uA = await makeAckClient();
      try {
        await bindMatchEntry(uA, senderSn, room, udp.relayPort);
        expect(sA.udpPort).toBe(uA.socket.port);
        expect(sB.udpPort).not.toBe(uA.socket.port);
        await Bun.sleep(60);

        // [u32 sender][u32 destination][u32 roomKey][inner payload]; sent from A's (now idle) bound endpoint.
        const inner = new Uint8Array([0x02, 0x00, 0x7e, 0x81]);
        const frame = new Uint8Array(12 + inner.length);
        const view = new DataView(frame.buffer);
        view.setUint32(0, senderSn, false);
        view.setUint32(4, destSn, false);
        view.setUint32(8, room.roomKey, false);
        frame.set(inner, 12);
        uA.socket.send(encodeMtudpFrames([frame]), udp.relayPort, "127.0.0.1");
        await Bun.sleep(40);

        // The replayed header must not bind B to A's port.
        expect(sB.udpPort).not.toBe(uA.socket.port);
      } finally {
        uA.socket.close();
        udp.stop();
        rooms.forceEndMatch(room, 0);
      }
    } finally {
      store.close();
    }
  });

  async function setupPlayingPair(store: GameStore, tag: string) {
    const accountA = store.createAccountWithCharacter(`${tag}A`, "pw", `${tag}A`);
    const accountB = store.createAccountWithCharacter(`${tag}B`, "pw", `${tag}B`);
    const sessions = new Map<number, ClientSession>();
    const sentPackets = new Map<number, Uint8Array[]>();
    const sA = createSession(1, accountA, sessions, sentPackets);
    const sB = createSession(2, accountB, sessions, sentPackets);
    const rooms = new RoomManager(store, () => [], (id) => sessions.get(id));
    rooms.matchInitDelayMs = 60_000;
    rooms.roundTimeSec = 0;
    const room = rooms.createRoom(sA, { title: tag, password: "", mode: ROOM_MODE.NORMAL, maxPlayers: 2 })!;
    expect(rooms.joinRoom(sB, room, "").ok).toBe(true);
    rooms.setReady(sB, true);
    expect(rooms.startMatch(sA)).toBe(true);
    return { accountA, accountB, sA, sB, rooms, room, sessions };
  }

  async function bindMatchEntry(
    client: Awaited<ReturnType<typeof makeAckClient>>,
    charSn: number,
    room: { roomIdx: number; roomKey: number },
    relayPort: number,
  ): Promise<void> {
    const ack = client.waitForAck();
    client.socket.send(matchEntry(charSn, room.roomIdx, room.roomKey), relayPort, "127.0.0.1");
    await ack;
  }

  test("an idle-bound endpoint migrates to a new same-host port only after endpointRebindIdleMs; the old port loses relay rights", async () => {
    const store = new GameStore(":memory:");
    try {
      const { accountA, accountB, rooms, room, sessions } = await setupPlayingPair(store, "udpMigA");
      const snA = accountA.characters[0]!.sn;
      const snB = accountB.characters[0]!.sn;
      const udp = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        legacyIpPortRelay: true,
        getSessions: () => sessions.values(),
        rooms,
        protection: { endpointRebindIdleMs: 80 },
      });
      const uA = await makeAckClient();
      const uB = await makeAckClient();
      const uA2 = await makeAckClient();
      try {
        await bindMatchEntry(uA, snA, room, udp.relayPort);
        await bindMatchEntry(uB, snB, room, udp.relayPort);

        // Not idle yet: the new port is refused and nothing moves.
        uA2.socket.send(matchEntry(snA, room.roomIdx, room.roomKey), udp.relayPort, "127.0.0.1");
        await Bun.sleep(30);
        expect(udp.getStats().endpointMigrations).toBe(0);

        // Idle past the threshold: the same tuple from the same host now migrates the binding.
        await Bun.sleep(120);
        await bindMatchEntry(uA2, snA, room, udp.relayPort);
        expect(udp.getStats().endpointMigrations).toBe(1);

        // Relay from the new port reaches the peer.
        const inner = new Uint8Array([0x02, 0x00, 0x7e, 0x61]);
        uA2.socket.send(encodeMtudpFrames([wrapMtudpRelay(ipv4ToUint32("127.0.0.1"), uB.socket.port, inner)]), udp.relayPort, "127.0.0.1");
        await Bun.sleep(60);
        expect(uB.receivedFrames.filter((frame) => frame[3] === 0x61)).toEqual([inner]);

        // The retired port has no relay right any more.
        const delivered = uB.receivedFrames.length;
        uA.socket.send(encodeMtudpFrames([wrapMtudpRelay(ipv4ToUint32("127.0.0.1"), uB.socket.port, inner)]), udp.relayPort, "127.0.0.1");
        await Bun.sleep(60);
        expect(uB.receivedFrames.length).toBe(delivered);
      } finally {
        uA.socket.close();
        uB.socket.close();
        uA2.socket.close();
        udp.stop();
        rooms.forceEndMatch(room, 0);
      }
    } finally {
      store.close();
    }
  });

  test("a hole-punch never binds or migrates a Session; only a same-host match-entry migrates an idle binding, and only when the threshold allows", async () => {
    for (const endpointRebindIdleMs of [80, 0]) {
      const store = new GameStore(":memory:");
      try {
        const { accountA, accountB, sA, rooms, room, sessions } = await setupPlayingPair(store, `udpHp${endpointRebindIdleMs}`);
        const slotA = room.slots.findIndex((slot) => slot.sessionId === sA.id);
        expect(slotA).toBeGreaterThanOrEqual(0);
        const udp = await startUdpServers({
          bindHost: "127.0.0.1",
          probePort: 0,
          relayPort: 0,
          getSessions: () => sessions.values(),
          rooms,
          protection: { endpointRebindIdleMs },
        });
        const uA = await makeAckClient();
        const uB = await makeAckClient();
        const uA2 = await makeAckClient();
        // Linux routes the whole 127/8 block to loopback; a second loopback address is a distinct source host.
        const uForeign = await makeAckClient("127.0.0.2");
        try {
          await bindMatchEntry(uA, accountA.characters[0]!.sn, room, udp.relayPort);
          await bindMatchEntry(uB, accountB.characters[0]!.sn, room, udp.relayPort);
          await Bun.sleep(120);

          // CA.exe's [00, 00, n] names the target peer's slot, so it cannot identify a sender. Even an idle, same-host
          // hole-punch is acknowledged but never moves the binding (sA stays on its original port).
          const ackFromA2 = uA2.waitForAck();
          uA2.socket.send(encodeMtudpFrames([new Uint8Array([0x00, 0x00, slotA])]), udp.relayPort, "127.0.0.1");
          await ackFromA2;
          uForeign.socket.send(encodeMtudpFrames([new Uint8Array([0x00, 0x00, slotA])]), udp.relayPort, "127.0.0.1");
          await Bun.sleep(30);
          expect(sA.udpPort).toBe(uA.socket.port);
          expect(udp.getStats().endpointMigrations).toBe(0);

          // A match-entry from the same host and a new port is the only migration path. Its tuple is public, so the
          // threshold is the sole gate: enabled (80 ms) migrates after idle, disabled (0) never does.
          await Bun.sleep(100);
          uA2.socket.send(matchEntry(accountA.characters[0]!.sn, room.roomIdx, room.roomKey), udp.relayPort, "127.0.0.1");
          await Bun.sleep(40);
          expect(udp.getStats().endpointMigrations).toBe(endpointRebindIdleMs > 0 ? 1 : 0);
          expect(sA.udpPort).toBe(endpointRebindIdleMs > 0 ? uA2.socket.port : uA.socket.port);
        } finally {
          uA.socket.close();
          uB.socket.close();
          uA2.socket.close();
          uForeign.socket.close();
          udp.stop();
          rooms.forceEndMatch(room, 0);
        }
      } finally {
        store.close();
      }
    }
  });

  test("a corrupted sub-frame stops decoding but keeps the earlier valid sub-frames, as CA.exe does", async () => {
    const store = new GameStore(":memory:");
    const rooms = new RoomManager(store, () => [], () => undefined);
    const udp = await startUdpServers({ bindHost: "127.0.0.1", probePort: 0, relayPort: 0, getSessions: () => [], rooms });
    const client = await makeAckClient();
    try {
      const keepalive = MTUDP_CONTROL.KEEPALIVE_ACK_FRAME;
      const good = encodeMtudpFrames([keepalive, keepalive]);
      const corrupt = encodeMtudpFrames([keepalive]);
      corrupt[corrupt.length - 1]! ^= 0xff; // invalidate this sub-frame's CRC byte
      const datagram = new Uint8Array(good.length + corrupt.length + encodeMtudpFrames([keepalive]).length);
      datagram.set(good, 0);
      datagram.set(corrupt, good.length);
      datagram.set(encodeMtudpFrames([keepalive]), good.length + corrupt.length);
      client.socket.send(datagram, udp.relayPort, "127.0.0.1");
      await Bun.sleep(40);
      // Two valid sub-frames are processed; the corrupt one stops decoding, so the trailing valid one is not.
      expect(client.getAckCount()).toBe(2);
      expect(udp.getStats()).toMatchObject({ malformedSubFrames: 1, malformedDatagrams: 0, framesAccepted: 2 });
    } finally {
      client.socket.close();
      udp.stop();
      store.close();
    }
  });

  test("a zero length byte is a no-op skip in CA.exe's walk, so later valid sub-frames are still processed", async () => {
    const store = new GameStore(":memory:");
    const rooms = new RoomManager(store, () => [], () => undefined);
    const udp = await startUdpServers({ bindHost: "127.0.0.1", probePort: 0, relayPort: 0, getSessions: () => [], rooms });
    const client = await makeAckClient();
    try {
      const keepalive = MTUDP_CONTROL.KEEPALIVE_ACK_FRAME;
      const valid = encodeMtudpFrames([keepalive]);
      const datagram = Uint8Array.from([0x00, ...valid]);
      client.socket.send(datagram, udp.relayPort, "127.0.0.1");
      await Bun.sleep(40);
      // Before this change the zero byte ended the walk and the keepalive after it was lost.
      expect(client.getAckCount()).toBe(1);
      expect(udp.getStats()).toMatchObject({
        zeroLengthSubFrameBytes: 1,
        malformedSubFrames: 0,
        malformedDatagrams: 0,
        framesAccepted: 1,
      });
    } finally {
      client.socket.close();
      udp.stop();
      store.close();
    }
  });

  test("MTUDP prefix walker skips zero bytes, stops only on truncation or CRC, and never counts zeros toward the frame cap", () => {
    const keepalive = MTUDP_CONTROL.KEEPALIVE_ACK_FRAME;
    const one = encodeMtudpFrames([keepalive]);
    const mixed = decodeMtudpFramesPrefix(Uint8Array.from([0, 0, ...one, 0, ...encodeMtudpFrames([keepalive, keepalive])]));
    expect(mixed.frames).toHaveLength(3);
    expect(mixed.zeroLengthBytes).toBe(3);
    expect(mixed.stopReason).toBeUndefined();

    // Truncated trailing sub-frame after a zero byte: earlier frames kept, decoding stops as malformed.
    const truncated = decodeMtudpFramesPrefix(Uint8Array.from([0, ...one, 0, one[0]!]));
    expect(truncated.frames).toHaveLength(1);
    expect(truncated.stopReason).toBe("malformed");

    // CRC failure after a zero byte also stops, and keeps the earlier valid frame.
    const badCrc = Uint8Array.from([0, ...one, 0, ...one]);
    badCrc[badCrc.length - 1]! ^= 0xff;
    const crcStop = decodeMtudpFramesPrefix(badCrc);
    expect(crcStop.frames).toHaveLength(1);
    expect(crcStop.stopReason).toBe("malformed");

    // Zero bytes do not consume the per-datagram frame cap.
    const capped = decodeMtudpFramesPrefix(Uint8Array.from([0, ...one, 0, ...one]), 1);
    expect(capped.frames).toHaveLength(1);
    expect(capped.frameLimitReached).toBe(true);

    // The strict form still refuses to call a zero byte a clean datagram.
    expect(() => decodeMtudpFrames(Uint8Array.from([0, ...one]))).toThrow("zero-length");
  });

  test("per-datagram frame cap keeps the valid prefix, ignores excess frames, and source frame rate applies to controls", async () => {
    const store = new GameStore(":memory:");
    const rooms = new RoomManager(store, () => [], () => undefined);
    const udp = await startUdpServers({
      bindHost: "127.0.0.1",
      probePort: 0,
      relayPort: 0,
      getSessions: () => [],
      rooms,
      protection: {
        maxFramesPerDatagram: 1,
        sourcePacketsPerSecond: 0,
        sourceBytesPerSecond: 0,
        sourceFramesPerSecond: 1,
        globalPacketsPerSecond: 0,
        globalBytesPerSecond: 0,
        globalFramesPerSecond: 0,
      },
    });
    const client = await makeAckClient();
    try {
      const keepalive = MTUDP_CONTROL.KEEPALIVE_ACK_FRAME;
      client.socket.send(encodeMtudpFrames([keepalive, keepalive]), udp.relayPort, "127.0.0.1");
      for (let i = 0; i < 3; i++) {
        client.socket.send(encodeMtudpFrames([keepalive]), udp.relayPort, "127.0.0.1");
      }
      await Bun.sleep(40);
      expect(client.getAckCount()).toBe(2);
      // The 2-frame datagram keeps its first frame (CA.exe prefix semantics) and counts the excess.
      expect(udp.getStats()).toMatchObject({
        datagramsReceived: 4,
        malformedDatagrams: 0,
        frameLimitDatagrams: 1,
        framesAccepted: 2,
        rateLimitedDatagrams: 2,
        controlReplies: 2,
      });
    } finally {
      client.socket.close();
      udp.stop();
      store.close();
    }
  });

  test("canonical hole-punch, endpoint lease, match snapshot, relay budget, and eviction stay consistent", async () => {
    const store = new GameStore(":memory:");
    try {
      const accountA = store.createAccountWithCharacter("udpLeaseA", "pw", "UdpLeaseA");
      const accountB = store.createAccountWithCharacter("udpLeaseB", "pw", "UdpLeaseB");
      const sessions = new Map<number, ClientSession>();
      const sentPackets = new Map<number, Uint8Array[]>();
      const sA = createSession(1, accountA, sessions, sentPackets);
      const sB = createSession(2, accountB, sessions, sentPackets);
      let udpEndpoints: UdpEndpoints | null = null;
      const rooms = new RoomManager(
        store,
        () => [],
        (id) => sessions.get(id),
        undefined,
        () => ({ publicIp: "127.0.0.1", udpRelayPort: udpEndpoints?.relayPort ?? 27021 }),
        undefined,
        undefined,
        (sess) => udpEndpoints?.getSessionEndpoint(sess.id) ?? null,
        (sessionId) => udpEndpoints?.evictSession(sessionId),
      );
      rooms.matchInitDelayMs = 600;
      rooms.matchReturnDelayMs = 0;
      rooms.roundTimeSec = 0;
      const room = rooms.createRoom(sA, { title: "UdpLease", password: "", mode: ROOM_MODE.NORMAL, maxPlayers: 2 })!;
      expect(rooms.joinRoom(sB, room, "").ok).toBe(true);

      udpEndpoints = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        getSessions: () => sessions.values(),
        rooms,
        protection: { endpointIdleTimeoutMs: 1000, relayFramesPerSecond: 1, relayBurstFrames: 1 },
      });
      const udp = udpEndpoints;
      const uA1 = await makeAckClient();
      const uA2 = await makeAckClient();
      const uB1 = await makeAckClient();
      const uB2 = await makeAckClient();
      try {
        // Noncanonical two-byte shorthand, unknown subtype, and invalid slot must not bind.
        for (const bad of [
          new Uint8Array([0x00, 0x00]),
          new Uint8Array([0x00, 0x02, 0x00]),
          new Uint8Array([0x00, 0x00, 0x08]),
        ]) {
          uA1.socket.send(encodeMtudpFrames([bad]), udp.relayPort, "127.0.0.1");
        }
        await Bun.sleep(25);
        expect(sA.udpPort).toBeNull();
        expect(uA1.getAckCount()).toBe(0);
        expect(udp.getStats().endpointBindings).toBe(0);

        // Both CA.exe forms are acknowledged but never bind: the third byte names the target peer, not the sender.
        const ackOne = uA1.waitForAck();
        uA1.socket.send(encodeMtudpFrames([new Uint8Array([0x00, 0x00, 0x00])]), udp.relayPort, "127.0.0.1");
        await ackOne;
        const ackTwo = uB1.waitForAck();
        uB1.socket.send(encodeMtudpFrames([new Uint8Array([0x00, 0x01, 0x01])]), udp.relayPort, "127.0.0.1");
        await ackTwo;
        expect([sA.udpPort, sB.udpPort]).toEqual([null, null]);
        expect(udp.getStats().endpointBindings).toBe(0);

        // A match-entry binds once the room is PLAYING. Its ack also marks the player loaded, and when every member is
        // loaded the one-shot S2C 135 snapshot is built immediately. So A is bound first, its lease is aged, and only then
        // does B's match-entry complete the load set and trigger the snapshot.
        rooms.setReady(sB, true);
        expect(rooms.startMatch(sA)).toBe(true);
        const bindA = uA1.waitForAck();
        uA1.socket.send(matchEntry(accountA.characters[0]!.sn, room.roomIdx, room.roomKey), udp.relayPort, "127.0.0.1");
        await bindA;
        expect(sA.udpPort).toBe(uA1.socket.port);
        expect(room.matchInitialized).toBe(false);

        // A stale endpoint expires as the S2C 135 snapshot is built, before publication pins it.
        sA.udpLastActivityMonoMs = performance.now() - 2000;
        const bindB = uB1.waitForAck();
        uB1.socket.send(matchEntry(accountB.characters[0]!.sn, room.roomIdx, room.roomKey), udp.relayPort, "127.0.0.1");
        await bindB;
        await Bun.sleep(20);
        expect(room.matchInitialized).toBe(true);
        expect(udp.getStats().endpointIdleExpirations).toBe(1);
        expect([sA.udpIp, sA.udpPort]).toEqual([null, null]);
        expect(sB.udpPort).toBe(uB1.socket.port);
        const firstMatchInit = matchInitPackets(sentPackets.get(sA.id));
        expect(firstMatchInit).toHaveLength(1);
        const firstTableA = readS2C135Slot(firstMatchInit[0]!, 0);
        expect(firstTableA.relayPort).toBe(udp.relayPort);
        expect(firstTableA.endpoints?.[0]).toEqual({ ipHostOrder: ipv4ToUint32("127.0.0.1"), port: udp.relayPort });
        expect(readS2C135Slot(firstMatchInit[0]!, 1).endpoints?.[0]?.port).toBe(uB1.socket.port);

        // A late first bind uses the already-published relay snapshot; never resend full-init S2C 135 mid-match.
        const lateAck = uA1.waitForAck();
        uA1.socket.send(matchEntry(accountA.characters[0]!.sn, room.roomIdx, room.roomKey), udp.relayPort, "127.0.0.1");
        await lateAck;
        expect(sA.udpPort).toBe(uA1.socket.port);
        expect(matchInitPackets(sentPackets.get(sA.id))).toHaveLength(1);

        // A visible room tuple from the same IP cannot migrate this live Session to a new source port.
        const alternatePortAckCount = uA2.getAckCount();
        uA2.socket.send(matchEntry(accountA.characters[0]!.sn, room.roomIdx, room.roomKey), udp.relayPort, "127.0.0.1");
        await Bun.sleep(25);
        expect(sA.udpPort).toBe(uA1.socket.port);
        expect(uA2.getAckCount()).toBe(alternatePortAckCount);
        expect(matchInitPackets(sentPackets.get(sA.id))).toHaveLength(1);

        const oldActivity = performance.now() - 100;
        sA.udpLastActivityMonoMs = oldActivity;
        const keepaliveAck = uA1.waitForAck();
        uA1.socket.send(encodeMtudpFrames([MTUDP_CONTROL.KEEPALIVE_ACK_FRAME]), udp.relayPort, "127.0.0.1");
        await keepaliveAck;
        expect(sA.udpLastActivityMonoMs).toBeGreaterThan(oldActivity);

        // Once published, a live match pin prevents the lease from expiring an endpoint in the S2C 135 snapshot.
        sA.udpLastActivityMonoMs = performance.now() - 5000;
        const pinnedStats = udp.getStats();
        expect(sA.udpPort).toBe(uA1.socket.port);
        expect(pinnedStats.endpointIdleExpirations).toBe(1);
        expect(matchInitPackets(sentPackets.get(sA.id))).toHaveLength(1);

        // Ending the match evicts every member endpoint, allowing fresh ports in the next match.
        rooms.forceEndMatch(room, 0);
        expect([sA.udpIp, sA.udpPort, sA.udpLastActivityAtMs, sA.udpLastActivityMonoMs]).toEqual([null, null, null, null]);
        expect([sB.udpIp, sB.udpPort, sB.udpLastActivityAtMs, sB.udpLastActivityMonoMs]).toEqual([null, null, null, null]);
        expect(udp.getStats().activeEndpoints).toBe(0);

        rooms.matchInitDelayMs = 2000;
        rooms.setReady(sB, true);
        expect(rooms.startMatch(sA)).toBe(true);
        const nextAckA = uA2.waitForAck();
        const nextAckB = uB2.waitForAck();
        uA2.socket.send(matchEntry(accountA.characters[0]!.sn, room.roomIdx, room.roomKey), udp.relayPort, "127.0.0.1");
        uB2.socket.send(matchEntry(accountB.characters[0]!.sn, room.roomIdx, room.roomKey), udp.relayPort, "127.0.0.1");
        await Promise.all([nextAckA, nextAckB]);
        expect(room.matchInitialized).toBe(true);
        const secondMatchInit = matchInitPackets(sentPackets.get(sA.id));
        expect(secondMatchInit).toHaveLength(2);
        expect(readS2C135Slot(secondMatchInit[1]!, 0).endpoints?.[0]).toEqual({
          ipHostOrder: ipv4ToUint32("127.0.0.1"),
          port: uA2.socket.port,
        });
        expect(readS2C135Slot(secondMatchInit[1]!, 1).endpoints?.[0]).toEqual({
          ipHostOrder: ipv4ToUint32("127.0.0.1"),
          port: uB2.socket.port,
        });

        // Each sender Session gets its own burst budget; this new match starts with one relay frame.
        const relayPayload = new Uint8Array([0x01, 0x00, 0xaa, 0xbb]);
        const relayWire = encodeMtudpFrames([relayPayload]);
        for (let i = 0; i < 3; i++) uA2.socket.send(relayWire, udp.relayPort, "127.0.0.1");
        await Bun.sleep(30);
        expect(uB2.receivedFrames.filter((frame) => frame[0] === 0x01)).toEqual([relayPayload]);
        expect(udp.getStats()).toMatchObject({ relayedFrames: 1, relayFrameBudgetDrops: 2, relayBudgetSessions: 1 });
        rooms.forceEndMatch(room, 0);
        expect(udp.getStats()).toMatchObject({ activeEndpoints: 0, relayBudgetSessions: 0 });
      } finally {
        uA1.socket.close();
        uA2.socket.close();
        uB1.socket.close();
        uB2.socket.close();
        if (room.stateFlag === ROOM_STATE_FLAG.PLAYING) rooms.forceEndMatch(room, 0);
        udp.stop();
      }
    } finally {
      store.close();
    }
  });

  test("a dead peer endpoint (ICMP refused) cannot stop relay delivery to later live peers in the room", async () => {
    const store = new GameStore(":memory:");
    try {
      const accounts = ["udpDeadA", "udpDeadB", "udpDeadC"].map((name) =>
        store.createAccountWithCharacter(name, "pw", name.replace("udp", "Udp")),
      );
      const [accountA, accountB, accountC] = accounts as [typeof accounts[0], typeof accounts[0], typeof accounts[0]];
      const sessions = new Map<number, ClientSession>();
      const sentPackets = new Map<number, Uint8Array[]>();
      const sA = createSession(1, accountA, sessions, sentPackets);
      const sB = createSession(2, accountB, sessions, sentPackets);
      const sC = createSession(3, accountC, sessions, sentPackets);
      const rooms = new RoomManager(store, () => [], (id) => sessions.get(id));
      rooms.matchInitDelayMs = 25;
      rooms.matchReturnDelayMs = 0;
      rooms.roundTimeSec = 0;
      const room = rooms.createRoom(sA, { title: "UdpDead", password: "", mode: ROOM_MODE.NORMAL, maxPlayers: 3 })!;
      expect(rooms.joinRoom(sB, room, "").ok).toBe(true);
      expect(rooms.joinRoom(sC, room, "").ok).toBe(true);
      rooms.setReady(sB, true);
      rooms.setReady(sC, true);
      expect(rooms.startMatch(sA)).toBe(true);

      const udp = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        getSessions: () => sessions.values(),
        rooms,
      });
      const uA = await makeAckClient();
      const uB = await makeAckClient();
      const uC = await makeAckClient();
      try {
        for (const [client, account] of [[uA, accountA], [uB, accountB], [uC, accountC]] as const) {
          const ack = client.waitForAck();
          client.socket.send(matchEntry(account.characters[0]!.sn, room.roomIdx, room.roomKey), udp.relayPort, "127.0.0.1");
          await ack;
        }
        // B's endpoint stays published in the S2C 135 snapshot, but its process has gone away.
        uB.socket.close();

        const payloads: Uint8Array[] = [];
        for (let i = 0; i < 6; i++) {
          const payload = new Uint8Array([0x01, 0x00, 0xc0, i]);
          payloads.push(payload);
          uA.socket.send(encodeMtudpFrames([payload]), udp.relayPort, "127.0.0.1");
          await Bun.sleep(40);
        }
        await Bun.sleep(50);
        const delivered = uC.receivedFrames.filter((frame) => frame[0] === 0x01 && frame[2] === 0xc0);
        expect(delivered).toEqual(payloads);
        expect(udp.getStats().callbackErrors).toBe(0);
        // The swallowed ICMP refusal is attributed to the send path with its error code, never to a payload or address.
        if (udp.getStats().sendErrors + udp.getStats().socketErrors > 0) {
          // Either the send path or the socket error callback may record the refusal last.
          expect(["send", "socket"]).toContain(udp.getStats().lastErrorScope!);
          expect(udp.getStats().lastErrorCode).toMatch(/^ECONN(REFUSED|RESET)$/);
        }
      } finally {
        uA.socket.close();
        uC.socket.close();
        udp.stop();
        rooms.forceEndMatch(room, 0);
      }
    } finally {
      store.close();
    }
  });

  test("a datagram costing more than twice the source byte rate is admitted after refill, not rejected forever", async () => {
    const store = new GameStore(":memory:");
    const rooms = new RoomManager(store, () => [], () => undefined);
    // Burst capacity would be 200 bytes; one 70-frame keepalive datagram (3 wire bytes per frame) is 210 bytes.
    const udp = await startUdpServers({
      bindHost: "127.0.0.1",
      probePort: 0,
      relayPort: 0,
      getSessions: () => [],
      rooms,
      protection: { sourceBytesPerSecond: 100, maxFramesPerDatagram: 80 },
    });
    const client = await makeAckClient();
    try {
      const datagram = encodeMtudpFrames(Array.from({ length: 70 }, () => MTUDP_CONTROL.KEEPALIVE_ACK_FRAME));
      expect(datagram.length).toBe(210);
      client.socket.send(datagram, udp.relayPort, "127.0.0.1");
      await Bun.sleep(40);
      expect(udp.getStats().rateLimitedDatagrams).toBe(1);
      expect(client.getAckCount()).toBe(0);

      await Bun.sleep(700);
      client.socket.send(datagram, udp.relayPort, "127.0.0.1");
      await Bun.sleep(80);
      expect(client.getAckCount()).toBe(70);
      expect(udp.getStats().rateLimitedDatagrams).toBe(1);
    } finally {
      client.socket.close();
      udp.stop();
      store.close();
    }
  });

  test("legacy [u32 dst_ip][u32 dst_port] relay is forwarded only when the operator has not disabled it", async () => {
    for (const legacyIpPortRelay of [true, false]) {
      const store = new GameStore(":memory:");
      try {
        const accountA = store.createAccountWithCharacter(`udpLegA${legacyIpPortRelay}`, "pw", `UdpLegA${legacyIpPortRelay}`);
        const accountB = store.createAccountWithCharacter(`udpLegB${legacyIpPortRelay}`, "pw", `UdpLegB${legacyIpPortRelay}`);
        const sessions = new Map<number, ClientSession>();
        const sentPackets = new Map<number, Uint8Array[]>();
        const sA = createSession(1, accountA, sessions, sentPackets);
        const sB = createSession(2, accountB, sessions, sentPackets);
        const rooms = new RoomManager(store, () => [], (id) => sessions.get(id));
        rooms.matchInitDelayMs = 60_000;
        rooms.roundTimeSec = 0;
        const room = rooms.createRoom(sA, { title: "UdpLegacy", password: "", mode: ROOM_MODE.NORMAL, maxPlayers: 2 })!;
        expect(rooms.joinRoom(sB, room, "").ok).toBe(true);
        rooms.setReady(sB, true);
        expect(rooms.startMatch(sA)).toBe(true);

        const udp = await startUdpServers({
          bindHost: "127.0.0.1",
          probePort: 0,
          relayPort: 0,
          getSessions: () => sessions.values(),
          rooms,
          legacyIpPortRelay,
        });
        const uA = await makeAckClient();
        const uB = await makeAckClient();
        try {
          for (const [client, account] of [[uA, accountA], [uB, accountB]] as const) {
            const ack = client.waitForAck();
            client.socket.send(matchEntry(account.characters[0]!.sn, room.roomIdx, room.roomKey), udp.relayPort, "127.0.0.1");
            await ack;
          }
          const inner = new Uint8Array([0x02, 0x00, 0x7e, 0x7f]);
          const legacy = wrapMtudpRelay(ipv4ToUint32("127.0.0.1"), uB.socket.port, inner);
          uA.socket.send(encodeMtudpFrames([legacy]), udp.relayPort, "127.0.0.1");
          await Bun.sleep(60);
          const delivered = uB.receivedFrames.filter((frame) => frame[0] === 0x02 && frame[2] === 0x7e);
          expect(delivered).toEqual(legacyIpPortRelay ? [inner] : []);
          // Operators can see whether the unverified legacy header is still in use before disabling it.
          expect(udp.getStats().legacyRelayFrames).toBe(legacyIpPortRelay ? 1 : 0);
        } finally {
          uA.socket.close();
          uB.socket.close();
          udp.stop();
          rooms.forceEndMatch(room, 0);
        }
      } finally {
        store.close();
      }
    }
  });

  test("CRC8 sub-frame table equals the CA.exe derivation (sub_668EF0: 8 GF(2^8) doublings modulo 0x107)", () => {
    for (let i = 0; i < 256; i++) {
      let v = 2 * i;
      if ((i & 0x80) !== 0) v ^= 0x107;
      for (let k = 0; k < 6; k++) v = (v & 0x80) === 0 ? 2 * v : (2 * v) ^ 0x107;
      const expected = (v & 0x80) === 0 ? 2 * v : (2 * v) ^ 0x107;
      expect(ccrc8(0, Uint8Array.of(i))).toBe(expected);
    }
  });

  test("legacy [dst_ip][dst_port] relay only reaches a bound endpoint of the sender's own PLAYING room", async () => {
    const store = new GameStore(":memory:");
    try {
      const accounts = ["A", "B", "C", "D"].map((tag) =>
        store.createAccountWithCharacter(`udpLegDest${tag}`, "pw", `UdpLegDest${tag}`),
      );
      const [accountA, accountB, accountC, accountD] = accounts as [typeof accounts[0], typeof accounts[0], typeof accounts[0], typeof accounts[0]];
      const sessions = new Map<number, ClientSession>();
      const sentPackets = new Map<number, Uint8Array[]>();
      const sA = createSession(1, accountA, sessions, sentPackets);
      const sB = createSession(2, accountB, sessions, sentPackets);
      const sC = createSession(3, accountC, sessions, sentPackets);
      const sD = createSession(4, accountD, sessions, sentPackets);
      const rooms = new RoomManager(store, () => [], (id) => sessions.get(id));
      rooms.matchInitDelayMs = 60_000;
      rooms.roundTimeSec = 0;
      const room1 = rooms.createRoom(sA, { title: "LegDest1", password: "", mode: ROOM_MODE.NORMAL, maxPlayers: 2 })!;
      expect(rooms.joinRoom(sB, room1, "").ok).toBe(true);
      rooms.setReady(sB, true);
      expect(rooms.startMatch(sA)).toBe(true);
      const room2 = rooms.createRoom(sC, { title: "LegDest2", password: "", mode: ROOM_MODE.NORMAL, maxPlayers: 2 })!;
      expect(rooms.joinRoom(sD, room2, "").ok).toBe(true);
      rooms.setReady(sD, true);
      expect(rooms.startMatch(sC)).toBe(true);

      const udp = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        legacyIpPortRelay: true,
        getSessions: () => sessions.values(),
        rooms,
      });
      const uA = await makeAckClient();
      const uB = await makeAckClient();
      const uC = await makeAckClient();
      const uUnbound = await makeAckClient();
      try {
        await bindMatchEntry(uA, accountA.characters[0]!.sn, room1, udp.relayPort);
        await bindMatchEntry(uB, accountB.characters[0]!.sn, room1, udp.relayPort);
        await bindMatchEntry(uC, accountC.characters[0]!.sn, room2, udp.relayPort);
        // uUnbound never sends a match-entry, so its port is not a relay destination.

        const send = async (marker: number, dstPort: number) => {
          const inner = new Uint8Array([0x02, 0x00, marker, 0x81]);
          uA.socket.send(encodeMtudpFrames([wrapMtudpRelay(ipv4ToUint32("127.0.0.1"), dstPort, inner)]), udp.relayPort, "127.0.0.1");
          await Bun.sleep(40);
          return inner;
        };
        const seen = (client: typeof uA, marker: number) =>
          client.receivedFrames.filter((frame) => frame[0] === 0x02 && frame[2] === marker);

        // Positive control: a same-room bound member is reachable, so the negatives below are not vacuous.
        const toB = await send(0x71, uB.socket.port);
        expect(seen(uB, 0x71)).toEqual([toB]);
        expect(udp.getStats().legacyRelayFrames).toBe(1);

        // Unbound port inside the network: refused.
        await send(0x72, uUnbound.socket.port);
        expect(seen(uUnbound, 0x72)).toEqual([]);

        // Bound member of a different PLAYING room: refused.
        await send(0x73, uC.socket.port);
        expect(seen(uC, 0x73)).toEqual([]);
        expect(udp.getStats().legacyRelayFrames).toBe(1);
      } finally {
        uA.socket.close();
        uB.socket.close();
        uC.socket.close();
        uUnbound.socket.close();
        udp.stop();
        rooms.forceEndMatch(room1, 0);
        rooms.forceEndMatch(room2, 0);
      }
    } finally {
      store.close();
    }
  });

  test("operator warnings flag each enabled unverified UDP setting and stay silent at the verified defaults", () => {
    const verified = { udpLegacyIpPortRelay: false, udpRelayMode: 0, udpEndpointRebindIdleMs: 0 };
    expect(unverifiedUdpSettingWarnings(verified)).toEqual([]);
    expect(publicIpSettingWarnings("127.0.0.1")).toHaveLength(1);
    expect(publicIpSettingWarnings("127.10.0.9")[0]).toContain("redirected to themselves");
    expect(publicIpSettingWarnings("0.0.0.0")).toHaveLength(1);
    expect(publicIpSettingWarnings("203.0.113.7")).toEqual([]);
    expect(unverifiedUdpSettingWarnings({ ...verified, udpLegacyIpPortRelay: true })).toHaveLength(1);
    expect(unverifiedUdpSettingWarnings({ ...verified, udpRelayMode: 7 })[0]).toContain("7000 ms");
    expect(unverifiedUdpSettingWarnings({ ...verified, udpEndpointRebindIdleMs: 10_000 })[0]).toContain("not authentication");
    expect(unverifiedUdpSettingWarnings({ udpLegacyIpPortRelay: true, udpRelayMode: 1, udpEndpointRebindIdleMs: 1 })).toHaveLength(3);
  });

  test("S2C 135 relay_mode is bounded to 0..65 so the client's 1000 x mode fits its 16-bit field", () => {
    const name = "BNB_UDP_RELAY_MODE";
    const previous = process.env[name];
    const base = { bindHost: "127.0.0.1", publicIp: "127.0.0.1", loginPort: 0, gamePort: 0, udpProbePort: 0, udpRelayPort: 0 };
    try {
      delete process.env[name];
      expect(loadConfig(base).udpRelayMode).toBe(0);
      process.env[name] = "65";
      expect(loadConfig(base).udpRelayMode).toBe(65);
      expect(65 * 1000).toBeLessThanOrEqual(0xffff);
      // 66 * 1000 = 66000 wraps to 464 in CA.exe's u16 peer field, so it must be refused.
      process.env[name] = "66";
      expect(() => loadConfig(base)).toThrow(name);
      expect((66 * 1000) & 0xffff).toBe(464);
      process.env[name] = "256";
      expect(() => loadConfig(base)).toThrow(name);
    } finally {
      if (previous === undefined) delete process.env[name];
      else process.env[name] = previous;
    }
  });

  test("endpoint rebind idle threshold parses strictly, defaults to 10000 ms, and 0 disables migration", () => {
    const name = "BNB_UDP_ENDPOINT_REBIND_IDLE_MS";
    const previous = process.env[name];
    const base = { bindHost: "127.0.0.1", publicIp: "127.0.0.1", loginPort: 0, gamePort: 0, udpProbePort: 0, udpRelayPort: 0 };
    try {
      delete process.env[name];
      expect(loadConfig(base).udpEndpointRebindIdleMs).toBe(10_000);
      process.env[name] = "0";
      expect(loadConfig(base).udpEndpointRebindIdleMs).toBe(0);
      process.env[name] = "3600001";
      expect(() => loadConfig(base)).toThrow(name);
      process.env[name] = "1e4";
      expect(() => loadConfig(base)).toThrow(name);
      process.env[name] = "0x10";
      expect(() => loadConfig(base)).toThrow(name);
      process.env[name] = " 2500 ";
      expect(loadConfig(base).udpEndpointRebindIdleMs).toBe(2500);
    } finally {
      if (previous === undefined) delete process.env[name];
      else process.env[name] = previous;
    }
  });

  test("UDP tracked-source cap and legacy relay toggle parse strictly and keep documented defaults", () => {
    const names = ["BNB_UDP_LEGACY_IP_PORT_RELAY", "BNB_UDP_MAX_TRACKED_SOURCES"] as const;
    const previous = new Map<string, string | undefined>(names.map((name) => [name, process.env[name]]));
    try {
      for (const name of names) delete process.env[name];
      const defaults = loadConfig({ bindHost: "127.0.0.1", publicIp: "127.0.0.1", loginPort: 0, gamePort: 0, udpProbePort: 0, udpRelayPort: 0 });
      expect([defaults.udpLegacyIpPortRelay, defaults.udpMaxTrackedSources]).toEqual([false, 4096]);
      process.env.BNB_UDP_LEGACY_IP_PORT_RELAY = "false";
      process.env.BNB_UDP_MAX_TRACKED_SOURCES = "128";
      const configured = loadConfig({ bindHost: "127.0.0.1", publicIp: "127.0.0.1", loginPort: 0, gamePort: 0, udpProbePort: 0, udpRelayPort: 0 });
      expect([configured.udpLegacyIpPortRelay, configured.udpMaxTrackedSources]).toEqual([false, 128]);
      process.env.BNB_UDP_LEGACY_IP_PORT_RELAY = "no";
      expect(() => loadConfig()).toThrow("BNB_UDP_LEGACY_IP_PORT_RELAY");
      process.env.BNB_UDP_LEGACY_IP_PORT_RELAY = "true";
      process.env.BNB_UDP_MAX_TRACKED_SOURCES = "0";
      expect(() => loadConfig()).toThrow("BNB_UDP_MAX_TRACKED_SOURCES");
    } finally {
      for (const [name, value] of previous) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
  });

  test("closing a Session bumps the UDP lookup-index generation, so a stale index cannot keep serving it", async () => {
    // Mutation M4 (removing this bump) passed the whole suite before this test: the lookup sites re-check `closed`.
    // The bump is the invariant that keeps the character-serial index honest, so it is asserted directly here.
    const store = new GameStore(":memory:");
    try {
      const account = store.createAccountWithCharacter("udpGenClose", "pw", "UdpGenClose");
      const sessions = new Map<number, ClientSession>();
      const sentPackets = new Map<number, Uint8Array[]>();
      const sess = createSession(41, account, sessions, sentPackets);
      const before = getSessionIndexGeneration();
      sess.closed = true;
      expect(getSessionIndexGeneration()).toBeGreaterThan(before);
      const afterClose = getSessionIndexGeneration();
      sess.closed = true;
      expect(getSessionIndexGeneration()).toBeGreaterThan(afterClose);
    } finally {
      store.close();
    }
  });

  test("token-bucket burst and endpoint sweep knobs parse strictly and keep their documented defaults", () => {
    const names = ["BNB_UDP_BUCKET_BURST_SECONDS", "BNB_UDP_ENDPOINT_SWEEP_MS"] as const;
    const previous = new Map<string, string | undefined>(names.map((name) => [name, process.env[name]]));
    const base = { bindHost: "127.0.0.1", publicIp: "127.0.0.1", loginPort: 0, gamePort: 0, udpProbePort: 0, udpRelayPort: 0 };
    try {
      for (const name of names) delete process.env[name];
      const defaults = loadConfig(base);
      expect([defaults.udpBucketBurstSeconds, defaults.udpEndpointSweepMs]).toEqual([2, 0]);
      process.env.BNB_UDP_BUCKET_BURST_SECONDS = "5";
      process.env.BNB_UDP_ENDPOINT_SWEEP_MS = "1000";
      const configured = loadConfig(base);
      expect([configured.udpBucketBurstSeconds, configured.udpEndpointSweepMs]).toEqual([5, 1000]);
      for (const bad of ["0", "61", "2.5", "1e1"]) {
        process.env.BNB_UDP_BUCKET_BURST_SECONDS = bad;
        expect(() => loadConfig(base)).toThrow("BNB_UDP_BUCKET_BURST_SECONDS");
      }
      process.env.BNB_UDP_BUCKET_BURST_SECONDS = "2";
      for (const bad of ["50", "3600001"]) {
        process.env.BNB_UDP_ENDPOINT_SWEEP_MS = bad;
        expect(() => loadConfig(base)).toThrow("BNB_UDP_ENDPOINT_SWEEP_MS");
      }
      process.env.BNB_UDP_ENDPOINT_SWEEP_MS = "0";
      expect(loadConfig(base).udpEndpointSweepMs).toBe(0);
    } finally {
      for (const [name, value] of previous) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
  });

  test("the configured token-bucket burst bounds how many datagrams a source may send at once", async () => {
    const limitsWith = async (burstSeconds: number | undefined): Promise<{ acks: number; limited: number }> => {
      const store = new GameStore(":memory:");
      const rooms = new RoomManager(store, () => [], () => undefined);
      const udp = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        getSessions: () => [],
        rooms,
        protection: {
          sourcePacketsPerSecond: 2,
          sourceBytesPerSecond: 0,
          sourceFramesPerSecond: 0,
          globalPacketsPerSecond: 0,
          globalBytesPerSecond: 0,
          globalFramesPerSecond: 0,
          ...(burstSeconds === undefined ? {} : { bucketBurstSeconds: burstSeconds }),
        },
      });
      const client = await makeAckClient();
      try {
        for (let i = 0; i < 5; i++) client.socket.send(encodeMtudpFrames([MTUDP_CONTROL.KEEPALIVE_ACK_FRAME]), udp.relayPort, "127.0.0.1");
        await Bun.sleep(60);
        const stats = udp.getStats();
        return { acks: client.getAckCount(), limited: stats.rateLimitedDatagrams };
      } finally {
        client.socket.close();
        udp.stop();
        store.close();
      }
    };
    // 2 packets/s with a 1-second burst admits 2; the documented 2-second default admits 4.
    expect(await limitsWith(1)).toEqual({ acks: 2, limited: 3 });
    expect(await limitsWith(undefined)).toEqual({ acks: 4, limited: 1 });
  });

  test("duplicate live character-serial claims fail closed instead of choosing an arbitrary Session", async () => {
    const store = new GameStore(":memory:");
    try {
      const accountA = store.createAccountWithCharacter("udpDupA", "pw", "UdpDupA");
      const accountB = store.createAccountWithCharacter("udpDupB", "pw", "UdpDupB");
      const sessions = new Map<number, ClientSession>();
      const sentPackets = new Map<number, Uint8Array[]>();
      const sA = createSession(1, accountA, sessions, sentPackets);
      const sB = createSession(2, accountB, sessions, sentPackets);
      const duplicate = createSession(3, accountA, sessions, sentPackets);
      const rooms = new RoomManager(store, () => [], (id) => sessions.get(id));
      rooms.matchInitDelayMs = 60_000;
      const room = rooms.createRoom(sA, { title: "UdpDupSN", password: "", mode: ROOM_MODE.NORMAL, maxPlayers: 2 })!;
      expect(rooms.joinRoom(sB, room, "").ok).toBe(true);
      rooms.setReady(sB, true);
      expect(rooms.startMatch(sA)).toBe(true);

      const udp = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        getSessions: () => sessions.values(),
        rooms,
      });
      const source = await makeAckClient();
      try {
        source.socket.send(
          matchEntry(accountA.characters[0]!.sn, room.roomIdx, room.roomKey),
          udp.relayPort,
          "127.0.0.1",
        );
        await Bun.sleep(25);
        expect(duplicate.activeChar?.sn).toBe(sA.activeChar?.sn);
        expect(sA.udpPort).toBeNull();
        expect(sB.udpPort).toBeNull();
        expect(udp.getStats().endpointBindings).toBe(0);
      } finally {
        source.socket.close();
        udp.stop();
        rooms.forceEndMatch(room, 0);
      }
    } finally {
      store.close();
    }
  });

  test("ephemeral TCP listeners derive the CA.exe UDP destination as actual TCP port plus one", async () => {
    const server = new GameServer({
      bindHost: "127.0.0.1",
      publicIp: "127.0.0.1",
      loginPort: 0,
      gamePort: 0,
      shopPort: 0,
      guildIconPort: 0,
      udpProbePort: 0,
      udpRelayPort: 0,
      adminPort: -1,
      dbPath: ":memory:",
    });
    try {
      await server.start();
      expect(server.ports.loginPort).toBeGreaterThan(0);
      expect(server.ports.gamePort).toBeGreaterThan(0);
      expect(server.ports.udpProbePort).toBe(server.ports.loginPort + 1);
      expect(server.ports.udpRelayPort).toBe(server.ports.gamePort + 1);
    } finally {
      server.stop();
    }
  });

  test("UDP relay bind failure rolls back the already-started TCP and probe listeners", async () => {
    const takeTcpPorts = () => {
      const reservations = Array.from({ length: 4 }, () =>
        Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } }),
      );
      const ports = reservations.map((listener) => listener.port);
      for (const listener of reservations) listener.stop(true);
      return ports;
    };

    let tcpPorts: number[] = [];
    for (let attempt = 0; attempt < 20; attempt++) {
      const candidate = takeTcpPorts();
      try {
        const probeCheck = await Bun.udpSocket({ hostname: "127.0.0.1", port: candidate[0]! + 1, socket: { data() {} } });
        probeCheck.close();
        tcpPorts = candidate;
        break;
      } catch {
        // A TCP ephemeral port may have a UDP +1 collision; try a fresh port set.
      }
    }
    expect(tcpPorts).toHaveLength(4);

    const heldUdp: Array<{ port: number; close: () => void }> = [];
    let occupiedRelayPort = 0;
    for (let attempt = 0; attempt < 20; attempt++) {
      const reservation = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
      if (reservation.port === tcpPorts[0]! + 1) {
        reservation.close();
        continue;
      }
      heldUdp.push(reservation);
      occupiedRelayPort = reservation.port;
      break;
    }
    expect(occupiedRelayPort).toBeGreaterThan(0);

    const server = new GameServer({
      bindHost: "127.0.0.1",
      publicIp: "127.0.0.1",
      loginPort: tcpPorts[0]!,
      gamePort: tcpPorts[1]!,
      shopPort: tcpPorts[2]!,
      guildIconPort: tcpPorts[3]!,
      udpProbePort: 0,
      udpRelayPort: occupiedRelayPort,
      adminPort: -1,
      dbPath: ":memory:",
    });
    const reboundTcp: Array<{ stop: (closeActiveConnections?: boolean) => void }> = [];
    let reboundProbe: { port: number; close: () => void } | null = null;
    try {
      let startupFailed = false;
      try {
        await server.start();
      } catch {
        startupFailed = true;
      }
      expect(startupFailed).toBe(true);
      for (const reservation of heldUdp) reservation.close();

      for (const port of tcpPorts) {
        reboundTcp.push(Bun.listen({ hostname: "127.0.0.1", port, socket: { data() {} } }));
      }
      const releasedProbe = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: tcpPorts[0]! + 1,
        socket: { data() {} },
      });
      reboundProbe = releasedProbe;
      expect(reboundTcp).toHaveLength(4);
      expect(releasedProbe.port).toBe(tcpPorts[0]! + 1);
    } finally {
      server.stop();
      for (const reservation of heldUdp) {
        try {
          reservation.close();
        } catch {}
      }
      for (const listener of reboundTcp) listener.stop(true);
      reboundProbe?.close();
    }
  });
});

describe("UDP send retry classification (cross-platform logic; Windows behavior itself is unverified)", () => {
  type Step = boolean | Error;
  const fakeSocket = (script: Step[]) => {
    const calls: Array<{ port: number; host: string }> = [];
    return {
      calls,
      send(_bytes: Uint8Array, port: number, host: string): boolean {
        calls.push({ port, host });
        const next = script.shift() ?? true;
        if (next instanceof Error) throw next;
        return next;
      },
    };
  };
  const coded = (code: string): Error => Object.assign(new Error(`${code} from send`), { code });
  const freshStats = () => ({
    sendErrors: 0,
    sendRejected: 0,
    sendFailures: 0,
    lastErrorScope: null as string | null,
    lastErrorCode: null as string | null,
  });
  const payload = new Uint8Array([1, 2, 3]);

  test("ECONNRESET (Windows) on the first attempt is retried once and the datagram is delivered", () => {
    const socket = fakeSocket([coded("ECONNRESET"), true]);
    const stats = freshStats();
    expect(sendDatagramWithRetry(socket, payload, 7000, "203.0.113.5", stats)).toBe(true);
    expect(socket.calls).toEqual([
      { port: 7000, host: "203.0.113.5" },
      { port: 7000, host: "203.0.113.5" },
    ]);
    expect(stats).toEqual({ sendErrors: 1, sendRejected: 0, sendFailures: 0, lastErrorScope: "send", lastErrorCode: "ECONNRESET" });
  });

  test("ECONNREFUSED (Linux) on the first attempt is retried once and the datagram is delivered", () => {
    const socket = fakeSocket([coded("ECONNREFUSED"), true]);
    const stats = freshStats();
    expect(sendDatagramWithRetry(socket, payload, 7000, "203.0.113.5", stats)).toBe(true);
    expect(socket.calls).toHaveLength(2);
    expect(stats.sendErrors).toBe(1);
    expect(stats.sendFailures).toBe(0);
  });

  test("a second consecutive reset is counted once as a failure and never loops", () => {
    const socket = fakeSocket([coded("ECONNRESET"), coded("ECONNRESET"), true]);
    const stats = freshStats();
    expect(sendDatagramWithRetry(socket, payload, 7000, "203.0.113.5", stats)).toBe(false);
    expect(socket.calls).toHaveLength(2);
    expect(stats.sendErrors).toBe(2);
    expect(stats.sendFailures).toBe(1);
  });

  test("other error codes are not retried and record the code", () => {
    const socket = fakeSocket([coded("EPERM"), true]);
    const stats = freshStats();
    expect(sendDatagramWithRetry(socket, payload, 7000, "203.0.113.5", stats)).toBe(false);
    expect(socket.calls).toHaveLength(1);
    expect(stats).toEqual({ sendErrors: 1, sendRejected: 0, sendFailures: 1, lastErrorScope: "send", lastErrorCode: "EPERM" });
  });

  test("an error without a code records its name and is not retried", () => {
    const socket = fakeSocket([new Error("boom"), true]);
    const stats = freshStats();
    expect(sendDatagramWithRetry(socket, payload, 7000, "203.0.113.5", stats)).toBe(false);
    expect(socket.calls).toHaveLength(1);
    expect(stats.lastErrorCode).toBe("Error");
  });

  test("a send that returns false is a rejection, not an error, and is not retried", () => {
    const socket = fakeSocket([false, true]);
    const stats = freshStats();
    expect(sendDatagramWithRetry(socket, payload, 7000, "203.0.113.5", stats)).toBe(false);
    expect(socket.calls).toHaveLength(1);
    expect(stats).toEqual({ sendErrors: 0, sendRejected: 1, sendFailures: 0, lastErrorScope: null, lastErrorCode: null });
  });
});

