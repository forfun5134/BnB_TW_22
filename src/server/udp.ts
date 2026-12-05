import { ipv4ToUint32, uint32ToIpv4 } from "../config.ts";
import {
  decodeMtudpFrames,
  encodeMtudpFrames,
  unwrapMtudpRelay,
} from "../protocol/mtudp.ts";
import { MTUDP_CONTROL, ROOM_STATE_FLAG } from "../protocol/opcodes.ts";
import type { RoomManager } from "./rooms.ts";
import { type ClientSession, normalizeRemoteIp } from "./session.ts";

export interface UdpEndpoints {
  probePort: number;
  relayPort: number;
  evictSession: (sessionId: number) => void;
  stop: () => void;
}

export async function startUdpServers(opts: {
  bindHost: string;
  probePort: number;
  relayPort: number;
  getSessions: () => Iterable<ClientSession>;
  rooms: RoomManager;
}): Promise<UdpEndpoints> {
  const endpointToSession = new Map<string, ClientSession>();

  const findSessionByCharSn = (charSn: number): ClientSession | undefined => {
    if (charSn <= 0) return undefined;
    for (const s of opts.getSessions()) {
      if (s.closed || s.role !== "channel") continue;
      if (s.activeChar?.sn === charSn || s.localChars.some((c) => c.sn === charSn)) {
        return s;
      }
    }
    return undefined;
  };

  const bindUdpEndpoint = (sess: ClientSession, addr: string, port: number): void => {
    const key = `${addr}:${port}`;
    for (const [k, s] of endpointToSession.entries()) {
      if (s.id === sess.id && k !== key) {
        endpointToSession.delete(k);
      }
    }
    sess.udpIp = ipv4ToUint32(addr);
    sess.udpPort = port;
    endpointToSession.set(key, sess);
  };

  const sessionOwnsSlot = (s: ClientSession, slotIdx: number): boolean => {
    if (s.roomSn === null) return false;
    if (s.roomSlot === slotIdx) return true;
    const rm = opts.rooms.getRoom(s.roomSn);
    return rm !== undefined && rm.slots[slotIdx]?.sessionId === s.id;
  };

  const isSameHost = (a: string, b: string): boolean => {
    if (a === b) return true;
    const isLoopA = a === "127.0.0.1" || a === "::1";
    const isLoopB = b === "127.0.0.1" || b === "::1";
    return isLoopA && isLoopB;
  };

  const isAuthorizedRelayTarget = (
    targetIp: number,
    targetPort: number,
    sourceAddr: string,
    sourcePort: number,
  ): boolean => {
    let targetSess: ClientSession | undefined;
    for (const s of opts.getSessions()) {
      if (!s.closed && s.role === "channel" && s.udpIp === targetIp && s.udpPort === targetPort) {
        targetSess = s;
        break;
      }
    }
    if (!targetSess || targetSess.roomSn === null) return false;

    const boundSender = endpointToSession.get(`${sourceAddr}:${sourcePort}`);
    if (boundSender) {
      return !boundSender.closed && boundSender.id !== targetSess.id && boundSender.roomSn === targetSess.roomSn;
    }

    for (const s of opts.getSessions()) {
      if (
        !s.closed &&
        s.role === "channel" &&
        s.id !== targetSess.id &&
        s.roomSn === targetSess.roomSn &&
        isSameHost(s.remoteIp, sourceAddr)
      ) {
        return true;
      }
    }
    return false;
  };

  const bindHolePunchSession = (slot: number, addr: string, port: number): void => {
    const existing = endpointToSession.get(`${addr}:${port}`);
    if (existing && !existing.closed && existing.role === "channel" && sessionOwnsSlot(existing, slot)) {
      bindUdpEndpoint(existing, addr, port);
      return;
    }
    const matches: ClientSession[] = [];
    for (const s of opts.getSessions()) {
      if (!s.closed && s.role === "channel" && sessionOwnsSlot(s, slot) && isSameHost(s.remoteIp, addr)) {
        matches.push(s);
      }
    }
    const unbound = matches.filter((s) => s.udpPort === null);
    if (unbound.length === 1) {
      bindUdpEndpoint(unbound[0]!, addr, port);
      return;
    }
    for (const s of matches) {
      bindUdpEndpoint(s, addr, port);
    }
  };

  const forwardEncapsulatedRelay = (
    socket: Bun.udp.Socket<"buffer">,
    frame: Uint8Array,
    addr: string,
    port: number,
  ): void => {
    const key = `${addr}:${port}`;
    const sender = endpointToSession.get(key);
    const senderSlot = frame[1]!;

    let senderSession = sender && !sender.closed && sender.roomSn !== null ? sender : undefined;
    if (senderSession && !sessionOwnsSlot(senderSession, senderSlot)) {
      return;
    }
    let room = senderSession?.roomSn ? opts.rooms.getRoom(senderSession.roomSn) : undefined;
    if (!room) {
      const matches: ClientSession[] = [];
      for (const s of opts.getSessions()) {
        if (s.closed || s.role !== "channel" || !sessionOwnsSlot(s, senderSlot)) continue;
        if (isSameHost(s.remoteIp, addr)) {
          matches.push(s);
        }
      }
      const unbound = matches.filter((s) => s.udpPort === null);
      const hostMatch = unbound.length === 1 ? unbound[0] : matches[0];
      if (hostMatch && hostMatch.roomSn !== null) {
        bindUdpEndpoint(hostMatch, addr, port);
        senderSession = hostMatch;
        room = opts.rooms.getRoom(hostMatch.roomSn);
      }
    }
    if (!room) return;

    const out = encodeMtudpFrames([frame]);
    const senderSessionId = senderSession?.id ?? null;
    const byId = new Map<number, ClientSession>();
    for (const s of opts.getSessions()) {
      if (!s.closed && s.udpIp !== null && s.udpPort !== null) {
        byId.set(s.id, s);
      }
    }

    const sentPeers = new Set<number>();
    for (const slot of room.slots) {
      if (
        slot.sessionId === null ||
        slot.slotIndex === senderSlot ||
        slot.sessionId === senderSessionId ||
        sentPeers.has(slot.sessionId)
      ) {
        continue;
      }
      const peer = byId.get(slot.sessionId);
      if (peer && peer.udpIp !== null && peer.udpPort !== null) {
        sentPeers.add(peer.id);
        socket.send(out, peer.udpPort, uint32ToIpv4(peer.udpIp));
      }
    }
  };

  const probeSocket = await Bun.udpSocket({
    hostname: opts.bindHost,
    port: opts.probePort,
    socket: {
      data(socket, buf, port, rawAddr) {
        try {
          for (const f of decodeMtudpFrames(buf)) {
            if (
              f.length >= 2 &&
              f[0] === MTUDP_CONTROL.NAT_PROBE_REQUEST[0] &&
              f[1] === MTUDP_CONTROL.NAT_PROBE_REQUEST[1]
            ) {
              socket.send(encodeMtudpFrames([MTUDP_CONTROL.NAT_PROBE_RESPONSE]), port, rawAddr);
            }
          }
        } catch {
          // Ignore malformed UDP noise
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
          const addr = normalizeRemoteIp(rawAddr);
          const key = `${addr}:${port}`;
          for (const frame of decodeMtudpFrames(buf)) {
            if (frame.length === 0) continue;

            // Keepalive [0x04]
            if (frame.length === 1 && frame[0] === MTUDP_CONTROL.KEEPALIVE_ACK) {
              const existing = endpointToSession.get(key);
              if (existing && !existing.closed) bindUdpEndpoint(existing, addr, port);
              socket.send(encodeMtudpFrames([MTUDP_CONTROL.KEEPALIVE_ACK_FRAME]), port, rawAddr);
              continue;
            }

            // Probe [0x00, 0x05] & Ladder/NAT UDP check [0x05, 0x00]
            if (
              frame.length >= 2 &&
              frame.length <= 4 &&
              frame[0] === MTUDP_CONTROL.NAT_PROBE_REQUEST[0] &&
              frame[1] === MTUDP_CONTROL.NAT_PROBE_REQUEST[1]
            ) {
              socket.send(encodeMtudpFrames([MTUDP_CONTROL.NAT_PROBE_RESPONSE]), port, rawAddr);
              continue;
            }
            if (
              frame.length >= 2 &&
              frame[0] === MTUDP_CONTROL.LADDER_CHECK_PROBE[0] &&
              frame[1] === MTUDP_CONTROL.LADDER_CHECK_PROBE[1]
            ) {
              socket.send(encodeMtudpFrames([MTUDP_CONTROL.LADDER_CHECK_PROBE]), port, rawAddr);
              continue;
            }

            // CA.exe `CGameStage::sub_4ED400` server sync ([u16 BE=1][u32 BE charSn][u16 BE roomIdx][u32 BE roomKey]...)
            // via `sub_669020`/`sub_669030`, with LE fallback retained for legacy harnesses.
            if (frame.length >= 12) {
              const fb = Buffer.from(frame.buffer, frame.byteOffset, frame.byteLength);
              const tag = fb.readUInt16BE(0);
              if (
                tag === MTUDP_CONTROL.MATCH_ENTRY_SYNC_U16_BE ||
                tag === MTUDP_CONTROL.MATCH_ENTRY_SYNC_U16_LE
              ) {
                const isBe = tag === MTUDP_CONTROL.MATCH_ENTRY_SYNC_U16_BE;
                const charSn = isBe ? fb.readUInt32BE(2) : fb.readUInt32LE(2);
                const roomIdx = isBe ? fb.readUInt16BE(6) : fb.readUInt16LE(6);
                const roomKey = isBe ? fb.readUInt32BE(8) : fb.readUInt32LE(8);
                const sess = findSessionByCharSn(charSn);
                const rm = sess?.roomSn !== null && sess?.roomSn !== undefined ? opts.rooms.getRoom(sess.roomSn) : undefined;
                if (
                  sess &&
                  isSameHost(sess.remoteIp, addr) &&
                  rm &&
                  rm.stateFlag === ROOM_STATE_FLAG.PLAYING &&
                  rm.roomIdx === roomIdx &&
                  rm.roomKey === roomKey
                ) {
                  bindUdpEndpoint(sess, addr, port);
                  socket.send(encodeMtudpFrames([MTUDP_CONTROL.KEEPALIVE_ACK_FRAME]), port, rawAddr);
                  opts.rooms.markPlayerLoaded(sess);
                  continue;
                }
              }
            }

            // 8-byte Server Relay MUST run BEFORE [0x00]/[0x01] because charSn (`u32 BE`) can start with 0x00 or 0x01!
            if (frame.length > 8) {
              try {
                const { dstIp: field0, dstPort: field1, innerPayload } = unwrapMtudpRelay(frame);
                const sender = findSessionByCharSn(field0);
                if (sender && isSameHost(sender.remoteIp, addr)) {
                  if (sender.roomSn === null) continue;
                  bindUdpEndpoint(sender, addr, port);
                  const dest = findSessionByCharSn(field1);
                  if (
                    dest &&
                    dest.id !== sender.id &&
                    dest.roomSn === sender.roomSn &&
                    dest.udpIp !== null &&
                    dest.udpPort !== null
                  ) {
                    socket.send(encodeMtudpFrames([innerPayload]), dest.udpPort, uint32ToIpv4(dest.udpIp));
                  }
                  continue;
                }
                if (
                  frame[0] !== MTUDP_CONTROL.PEER_RELAY_PREFIX &&
                  field1 > 0 &&
                  field1 <= 65535 &&
                  field0 !== 0 &&
                  isAuthorizedRelayTarget(field0, field1, addr, port)
                ) {
                  socket.send(encodeMtudpFrames([innerPayload]), field1, uint32ToIpv4(field0));
                  continue;
                }
              } catch {
                // fall through if not valid relay wrapper
              }
            }

            // P2P Registration / Hole Punch control ([0x00, slot] or [0x00, 0x00|0x01, slot])
            if (frame[0] === MTUDP_CONTROL.HOLE_PUNCH_PREFIX && frame.length <= 4) {
              const slot = frame.length === 2 ? frame[1]! : frame.length >= 3 ? frame[2]! : -1;
              if (slot >= 0) bindHolePunchSession(slot, addr, port);
              socket.send(encodeMtudpFrames([MTUDP_CONTROL.KEEPALIVE_ACK_FRAME]), port, rawAddr);
              continue;
            }

            // Encapsulated relay [0x01, senderSlot, ...rawGameUdpPayload]
            if (frame[0] === MTUDP_CONTROL.PEER_RELAY_PREFIX && frame.length >= 4) {
              forwardEncapsulatedRelay(socket, frame, addr, port);
            }
          }
        } catch {
          // Ignore malformed UDP frame
        }
      },
    },
  })).catch((error) => {
    probeSocket.close();
    throw error;
  });

  return {
    probePort: probeSocket.port,
    relayPort: relaySocket.port,
    evictSession(sessionId: number) {
      for (const [k, s] of endpointToSession.entries()) {
        if (s.id === sessionId || s.closed) {
          endpointToSession.delete(k);
        }
      }
    },
    stop() {
      endpointToSession.clear();
      probeSocket.close();
      relaySocket.close();
    },
  };
}
