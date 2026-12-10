import { describe, expect, test } from "bun:test";
import {
  DEFAULT_MATCH_INIT_DELAY_MS,
  DEFAULT_UDP_PROTECTION,
  ipv4ToUint32,
  loadConfig,
} from "../src/config.ts";
import { GameStore } from "../src/db/store.ts";
import { decodeMtudpFrames, encodeMtudpFrames } from "../src/protocol/mtudp.ts";
import { MTUDP_CONTROL, ROOM_MODE, ROOM_STATE_FLAG, S2C_OP, STAGE_ID } from "../src/protocol/opcodes.ts";
import { PacketReader } from "../src/protocol/packet.ts";
import { GameServer } from "../src/server/app.ts";
import { RoomManager } from "../src/server/rooms.ts";
import { ClientSession } from "../src/server/session.ts";
import { canonicalUdpIpv4, startUdpServers, type UdpEndpoints } from "../src/server/udp.ts";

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
): ClientSession {
  const sess = new ClientSession(
    id,
    "channel",
    { remoteAddress: "127.0.0.1", write: () => 0, end: () => {} } as never,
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

  test("per-datagram frame cap rejects excess frames and source frame rate applies to controls", async () => {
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
      expect(udp.getStats()).toMatchObject({
        datagramsReceived: 4,
        malformedDatagrams: 1,
        framesAccepted: 2,
        rateLimitedDatagrams: 1,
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
      rooms.matchInitDelayMs = 25;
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

        // Both CA.exe forms are accepted and select the explicit slot byte.
        const firstAck = uA1.waitForAck();
        uA1.socket.send(encodeMtudpFrames([new Uint8Array([0x00, 0x00, 0x00])]), udp.relayPort, "127.0.0.1");
        await firstAck;
        const secondAck = uB1.waitForAck();
        uB1.socket.send(encodeMtudpFrames([new Uint8Array([0x00, 0x01, 0x01])]), udp.relayPort, "127.0.0.1");
        await secondAck;
        expect([sA.udpPort, sB.udpPort]).toEqual([uA1.socket.port, uB1.socket.port]);

        // A stale endpoint expires as the first S2C 135 snapshot is built, before publication pins it.
        sA.udpLastActivityAtMs = Date.now() - 2000;

        rooms.setReady(sB, true);
        expect(rooms.startMatch(sA)).toBe(true);
        await Bun.sleep(60);
        expect(room.matchInitialized).toBe(true);
        expect(udp.getStats().endpointIdleExpirations).toBe(1);
        expect([sA.udpIp, sA.udpPort]).toEqual([null, null]);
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

        const oldActivity = Date.now() - 100;
        sA.udpLastActivityAtMs = oldActivity;
        const keepaliveAck = uA1.waitForAck();
        uA1.socket.send(encodeMtudpFrames([MTUDP_CONTROL.KEEPALIVE_ACK_FRAME]), udp.relayPort, "127.0.0.1");
        await keepaliveAck;
        expect(sA.udpLastActivityAtMs).toBeGreaterThan(oldActivity);

        // Once published, a live match pin prevents the lease from expiring an endpoint in the S2C 135 snapshot.
        sA.udpLastActivityAtMs = Date.now() - 5000;
        const pinnedStats = udp.getStats();
        expect(sA.udpPort).toBe(uA1.socket.port);
        expect(pinnedStats.endpointIdleExpirations).toBe(1);
        expect(matchInitPackets(sentPackets.get(sA.id))).toHaveLength(1);

        // Ending the match evicts every member endpoint, allowing fresh ports in the next match.
        rooms.forceEndMatch(room, 0);
        expect([sA.udpIp, sA.udpPort, sA.udpLastActivityAtMs]).toEqual([null, null, null]);
        expect([sB.udpIp, sB.udpPort, sB.udpLastActivityAtMs]).toEqual([null, null, null]);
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
