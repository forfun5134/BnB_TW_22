import type { Socket } from "bun";
import type { AccountRow, CharacterRow } from "../db/store.ts";
import { SOCKET_CONSTANTS } from "../protocol/cipher.ts";
import { CHANNEL_TYPE, CONNECT_OP, S2C_OP, STAGE_ID, type StageId } from "../protocol/opcodes.ts";
import { type DecodedFrame, PacketWriter, TcpFrameDecoder, encodeTcpFrame } from "../protocol/packet.ts";
import type { ExchangeSessionState, SessionRole } from "./types.ts";

/** Account fields needed by a live socket; credentials and recovery PII are deliberately excluded. */
export type SessionAccountRow = Pick<
  AccountRow,
  "id" | "username" | "banned_until" | "muted_until" | "pcbang" | "cash" | "auth_flag" | "created_at"
>;

export function toSessionAccount(account: SessionAccountRow): SessionAccountRow {
  return {
    id: account.id,
    username: account.username,
    banned_until: account.banned_until,
    muted_until: account.muted_until,
    pcbang: account.pcbang,
    cash: account.cash,
    auth_flag: account.auth_flag,
    created_at: account.created_at,
  };
}

export interface SessionPacketCallback {
  onFrame: (session: ClientSession, frame: DecodedFrame) => void;
  onClose: (session: ClientSession) => void;
  /** Reserve/release bytes in a process-wide output-queue budget; false rejects a positive reservation. */
  onPendingTcpWriteBytesChange?: (deltaBytes: number) => boolean;
}

/** Bound application-level buffering for a TCP peer that does not drain its socket. */
export const MAX_QUEUED_TCP_WRITE_BYTES_PER_SESSION = 1_048_576;

/**
 * Generation counter for every Session field that UDP lookup indexes depend on: the Session set itself
 * (bumped by the TCP accept/close wiring), characters, room membership, and liveness. Readers rebuild their
 * index only when the value moves, so steady-state relay traffic does not rescan every Session per datagram.
 */
let sessionIndexGeneration = 0;

export function bumpSessionIndexGeneration(): void {
  sessionIndexGeneration++;
}

export function getSessionIndexGeneration(): number {
  return sessionIndexGeneration;
}

/**
 * Canonical remote address string for per-IP caps, audit rows, and the IP echoed in S2C greetings.
 * A socket with no remote address (already closed) yields "" rather than being attributed to loopback:
 * "127.0.0.1" would merge unknown peers with real local clients under one per-IP cap.
 */
export function normalizeRemoteIp(rawAddr: string | undefined): string {
  if (!rawAddr) return "";
  if (rawAddr.startsWith("::ffff:")) return rawAddr.slice(7);
  if (rawAddr === "::1") return "127.0.0.1";
  return rawAddr;
}

export class ClientSession {
  public readonly id: number;
  public readonly role: SessionRole;
  /** 0..15 seed used only for the initial degree-0 greeting's byte0/S-Box row. */
  public readonly greetingSeedByte: number;
  /** u32 greeting field; the static CA.exe path indicates it becomes the active post-greeting header seed. */
  public readonly sockKey: number;
  public readonly remoteIp: string;
  public readonly connectedAtMs: number;
  public lastFrameAtMs: number;
  public lastKeepaliveAtMs: number | null = null;
  public socket: Socket<ClientSession> | null;

  public stage: StageId;
  public sendKey: number = SOCKET_CONSTANTS.INIT_KEY;
  public readonly decoder: TcpFrameDecoder;

  public account: SessionAccountRow | null = null;
  public characters: CharacterRow[] = [];
  private _localChars: CharacterRow[] = [];
  private _activeChar: CharacterRow | null = null;
  get localChars(): CharacterRow[] {
    return this._localChars;
  }
  set localChars(value: CharacterRow[]) {
    this._localChars = value;
    bumpSessionIndexGeneration();
  }
  get activeChar(): CharacterRow | null {
    return this._activeChar;
  }
  set activeChar(value: CharacterRow | null) {
    this._activeChar = value;
    bumpSessionIndexGeneration();
  }
  public activeSlot = 0;
  /** Expiring one-shot duplicate-login grant; credential tags are keyed HMACs, never raw passwords or hashes. */
  public pendingForceLogin: {
    primaryAccountId: number;
    primaryUsername: string;
    primaryCredentialTag: string;
    cnt: number;
    secondaryAccountId?: number;
    secondaryCredentialTag?: string;
    expiresAtMs: number;
  } | null = null;
  public pendingCoupleProposal: {
    proposerSessionId: number;
    proposerSn: number;
    proposerCharId: string;
    proposerNick: string;
    proposerSlot: number;
    recipientSn: number;
    recipientSlot: number;
    expiresAtMs: number;
  } | null = null;
  public pendingExchangeInvite: {
    fromSessionId: number;
    fromCharSn: number;
    fromCharId: string;
    fromNick: string;
    expiresAtMs: number;
  } | null = null;
  public exchange: ExchangeSessionState | null = null;

  private _roomSn: number | null = null;
  get roomSn(): number | null {
    return this._roomSn;
  }
  set roomSn(value: number | null) {
    this._roomSn = value;
    bumpSessionIndexGeneration();
  }
  public roomSlot: number | null = null;
  public udpIp: number | null = null;
  public udpPort: number | null = null;
  /** Wall-clock timestamp of the last UDP datagram accepted from the bound endpoint (for admin display only). */
  public udpLastActivityAtMs: number | null = null;
  /** Monotonic (performance.now) timestamp of the same event; all lease and migration decisions use this. */
  public udpLastActivityMonoMs: number | null = null;
  public pendingPing: { seq: number; token: string; sentAtMs: number; sentTick: number } | null = null;
  public lastPingRttMs: number | null = null;
  public lastGameTiming: [number, number, number, number, number] | null = null;
  public readonly p2pDirectPeers = new Set<number>();
  public lastTelemetry332: number | null = null;
  public lastTelemetry333: number | null = null;
  public lastDesyncReport: { targetSlot: number; charSn: number; code: number; atMs: number } | null = null;
  public readonly premiumStatusBySlot = new Map<number, boolean>();
  public slotHoldBusy = false;
  public pendingShopExit = false;
  public inShop = false;
  public channelType: number = CHANNEL_TYPE.LADDER_SOLO;
  /** Configured channel-entry selected by C2S 5; distinct from channelType when entries share a type. */
  public channelEntryIndex: number | null = null;
  /** Revoked while the client is at Select Server; only a valid re-entry path restores channel actions. */
  public channelEntryRevoked = false;
  /** Native same-channel Lobby resume (C2S 296/301) is allowed only after a successful C2S 6. */
  public channelResumeAllowed = false;
  public shopModalState = 0;
  /** Peer whisper gate (S2C 24 when false). No native packet sets it false: C2S 71 is the exchange selection index. */
  public whisperEnabled = true;
  public clientSettingsMask = 0;
  public accountAckReceived = false;
  public crashDumpBytes = 0;
  public pendingRankNotices: Array<{
    charId: string;
    newGrade: number;
    prevGrade: number;
    delta: number;
    direction: number;
  }> = [];
  private _closed = false;
  get closed(): boolean {
    return this._closed;
  }
  set closed(value: boolean) {
    this._closed = value;
    bumpSessionIndexGeneration();
  }

  queueRankNotice(notice: {
    charId: string;
    newGrade: number;
    prevGrade: number;
    delta: number;
    direction: number;
  }): void {
    const existing = this.pendingRankNotices.find((n) => n.charId === notice.charId);
    if (existing) {
      existing.newGrade = notice.newGrade;
      existing.delta = existing.newGrade - existing.prevGrade;
      existing.direction = existing.delta > 0 ? 1 : existing.delta < 0 ? -1 : 0;
      if (existing.direction === 0) {
        this.pendingRankNotices = this.pendingRankNotices.filter((n) => n.charId !== notice.charId);
      }
      return;
    }
    if (notice.direction !== 0) {
      this.pendingRankNotices.push({ ...notice });
    }
  }

  get activeChars(): CharacterRow[] {
    if (this.localChars.length > 0) return this.localChars;
    return this.activeChar ? [this.activeChar] : [];
  }

  updateCachedChar(updated: CharacterRow): void {
    const cIdx = this.characters.findIndex((c) => c.sn === updated.sn);
    if (cIdx >= 0) this.characters[cIdx] = updated;
    const lIdx = this.localChars.findIndex((c) => c.sn === updated.sn);
    if (lIdx >= 0) this.localChars[lIdx] = updated;
    if (this.activeChar?.sn === updated.sn) {
      this.activeChar = updated;
    }
  }

  private readonly callbacks: SessionPacketCallback;
  private readonly pendingTcpWrites: Uint8Array[] = [];
  private pendingTcpWriteBytes = 0;
  private readonly maxQueuedBytes: number;

  constructor(
    id: number,
    role: SessionRole,
    socket: Socket<ClientSession>,
    callbacks: SessionPacketCallback,
    maxQueuedBytes: number = MAX_QUEUED_TCP_WRITE_BYTES_PER_SESSION,
  ) {
    this.id = id;
    this.maxQueuedBytes = maxQueuedBytes;
    this.role = role;
    this.socket = socket;
    this.callbacks = callbacks;
    this.greetingSeedByte = (id * 7 + 3) & 0x0f;
    this.sockKey = ((0x424e0000 | (id & 0xffff)) >>> 0);
    this.remoteIp = normalizeRemoteIp(socket.remoteAddress);
    const now = Date.now();
    this.connectedAtMs = now;
    this.lastFrameAtMs = now;
    this.stage = role === "shop" ? STAGE_ID.SHOP : STAGE_ID.LOGIN;
    this.inShop = role === "shop";
    this.channelType = CHANNEL_TYPE.LADDER_SOLO;
    this.decoder = new TcpFrameDecoder({
      isServerSide: true,
      // Static callsite/vtable analysis maps the greeting u32 setter to CPacketSocket::sub_699A10.
      seedByte: this.sockKey,
      initialKey: SOCKET_CONSTANTS.INIT_KEY,
      degree: 2,
      isConnect: false,
    });
  }

  /** Greeting packet (deg 0, no stream cipher/CRC; opcode-0 S-Box maps to 0): Base 0 for GuildIcon/Shop, Connect 0 otherwise. */
  sendGreeting(): void {
    if (this.role === "guildicon") {
      const w = PacketWriter.base(S2C_OP.GUILD_ICON_HELLO_OR_STAGE_HOOK, 0)
        .u16(SOCKET_CONSTANTS.CLIENT_VERSION)
        .u16(SOCKET_CONSTANTS.CLIENT_VERSION)
        .u32(this.sockKey)
        .str(this.remoteIp);
      this.sendRawFrame(w.toUint8Array(), 0, false, this.greetingSeedByte);
      return;
    }
    if (this.role === "shop") {
      const w = PacketWriter.base(S2C_OP.GUILD_ICON_HELLO_OR_STAGE_HOOK, 0)
        .u16(SOCKET_CONSTANTS.CLIENT_VERSION)
        .u16(SOCKET_CONSTANTS.CLIENT_VERSION)
        .u32(this.sockKey)
        .str(this.remoteIp)
        .u8(11);
      this.sendRawFrame(w.toUint8Array(), 0, false, this.greetingSeedByte);
      return;
    }
    const w = PacketWriter.connect(CONNECT_OP.SERVER_HELLO, 0)
      .u16(SOCKET_CONSTANTS.CLIENT_VERSION)
      .u16(SOCKET_CONSTANTS.CLIENT_VERSION)
      .u32(this.sockKey)
      .str(this.remoteIp)
      .u8(0);
    this.sendRawFrame(w.toUint8Array(), 0, true, this.greetingSeedByte);
  }

  /** Standard Base deg=3 encrypted S2C packet */
  sendPacket(writer: PacketWriter): void {
    if (this.closed || !this.socket) return;
    this.sendRawFrame(writer.toUint8Array(), writer.degree, false);
  }

  private sendRawFrame(
    payload: Uint8Array,
    degree: 0 | 1 | 2 | 3,
    isConnect: boolean,
    headerSeed: number = this.sockKey,
  ): void {
    if (this.closed || !this.socket) return;
    const frame = encodeTcpFrame(payload, {
      degree,
      seedByte: headerSeed,
      rollingKey: this.sendKey,
      direction: "server-to-client",
      isConnect,
    });
    this.sendKey = (this.sendKey + SOCKET_CONSTANTS.KEY_STEP) >>> 0;
    this.writeFrameOrQueue(frame);
  }

  private queueTcpWrite(bytes: Uint8Array): void {
    if (bytes.byteLength === 0) return;
    if (
      this.pendingTcpWriteBytes + bytes.byteLength > this.maxQueuedBytes ||
      this.callbacks.onPendingTcpWriteBytesChange?.(bytes.byteLength) === false
    ) {
      // A slow peer must not exceed either the per-session or process-wide memory budget.
      this.close();
      return;
    }
    this.pendingTcpWrites.push(bytes);
    this.pendingTcpWriteBytes += bytes.byteLength;
  }

  private writeFrameOrQueue(frame: Uint8Array): void {
    const socket = this.socket;
    if (this.closed || !socket) return;
    if (this.pendingTcpWrites.length > 0) {
      this.queueTcpWrite(frame);
      return;
    }
    let rawWritten: unknown;
    try {
      rawWritten = socket.write(frame);
    } catch {
      this.close();
      return;
    }
    // Bun returns a byte count. Treat non-number test doubles as full writes for compatibility;
    // production sockets are type-checked against Bun.Socket and always return a number.
    const written = typeof rawWritten === "number" ? rawWritten : frame.byteLength;
    if (!Number.isSafeInteger(written) || written < 0 || written > frame.byteLength) {
      this.close();
      return;
    }
    if (written < frame.byteLength) {
      // Copy only the unsent tail so a small queued remainder does not retain a whole large frame.
      this.queueTcpWrite(Uint8Array.from(frame.subarray(written)));
    }
  }

  /** Called by Bun when the socket can accept more bytes after a partial write. */
  handleDrain(): void {
    if (this.closed || !this.socket) return;
    while (this.pendingTcpWrites.length > 0) {
      const current = this.pendingTcpWrites[0]!;
      let rawWritten: unknown;
      try {
        rawWritten = this.socket.write(current);
      } catch {
        this.close();
        return;
      }
      const written = typeof rawWritten === "number" ? rawWritten : current.byteLength;
      if (!Number.isSafeInteger(written) || written < 0 || written > current.byteLength) {
        this.close();
        return;
      }
      if (written === 0) return;
      this.pendingTcpWriteBytes -= written;
      this.callbacks.onPendingTcpWriteBytesChange?.(-written);
      if (written === current.byteLength) {
        this.pendingTcpWrites.shift();
        continue;
      }
      this.pendingTcpWrites[0] = Uint8Array.from(current.subarray(written));
      return;
    }
  }

  handleData(data: Uint8Array): void {
    if (this.closed) return;
    try {
      const frames = this.decoder.push(data);
      if (frames.length > 0) {
        this.lastFrameAtMs = Date.now();
      }
      for (const frame of frames) {
        if (this.closed) break;
        this.callbacks.onFrame(this, frame);
      }
    } catch (err) {
      console.error(`[session:${this.id}/${this.role}] frame decode error:`, err);
      this.close();
    }
  }

  handleClose(): void {
    if (this.closed) return;
    this.closed = true;
    this.socket = null;
    if (this.pendingTcpWriteBytes > 0) {
      this.callbacks.onPendingTcpWriteBytesChange?.(-this.pendingTcpWriteBytes);
    }
    this.pendingTcpWrites.length = 0;
    this.pendingTcpWriteBytes = 0;
    this.callbacks.onClose(this);
  }

  close(): void {
    if (this.closed) return;
    const sock = this.socket;
    this.handleClose();
    try {
      sock?.end();
    } catch {
      // ignore socket close race
    }
  }
}
