import type { Socket } from "bun";
import type { AccountRow, CharacterRow } from "../db/store.ts";
import { SOCKET_CONSTANTS } from "../protocol/cipher.ts";
import { CHANNEL_TYPE, CONNECT_OP, S2C_OP, STAGE_ID, type StageId } from "../protocol/opcodes.ts";
import { type DecodedFrame, PacketWriter, TcpFrameDecoder, encodeTcpFrame } from "../protocol/packet.ts";
import type { ExchangeSessionState, SessionRole } from "./types.ts";

export interface SessionPacketCallback {
  onFrame: (session: ClientSession, frame: DecodedFrame) => void;
  onClose: (session: ClientSession) => void;
}

export function normalizeRemoteIp(rawAddr: string | undefined): string {
  if (!rawAddr) return "127.0.0.1";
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

  public account: AccountRow | null = null;
  public characters: CharacterRow[] = [];
  public localChars: CharacterRow[] = [];
  public activeChar: CharacterRow | null = null;
  public activeSlot = 0;
  public pendingForceLogin: {
    username: string;
    password: string;
    cnt: number;
    secondUsername?: string;
    secondPassword?: string;
  } | null = null;
  public pendingCoupleProposal: {
    proposerSessionId: number;
    proposerSn: number;
    proposerCharId: string;
    proposerNick: string;
    proposerSlot: number;
    recipientSn: number;
    recipientSlot: number;
  } | null = null;
  public pendingExchangeInvite: {
    fromSessionId: number;
    fromCharSn: number;
    fromCharId: string;
    fromNick: string;
  } | null = null;
  public exchange: ExchangeSessionState | null = null;

  public roomSn: number | null = null;
  public roomSlot: number | null = null;
  public udpIp: number | null = null;
  public udpPort: number | null = null;
  /** Wall-clock timestamp of the last UDP datagram accepted from the bound endpoint. */
  public udpLastActivityAtMs: number | null = null;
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
  public shopModalState = 0;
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
  public closed = false;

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

  constructor(
    id: number,
    role: SessionRole,
    socket: Socket<ClientSession>,
    callbacks: SessionPacketCallback,
  ) {
    this.id = id;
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
    this.socket.write(frame);
  }

  handleData(data: Uint8Array): void {
    if (this.closed) return;
    try {
      const frames = this.decoder.push(data);
      if (frames.length > 0) {
        this.lastFrameAtMs = Date.now();
      }
      for (const frame of frames) {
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
