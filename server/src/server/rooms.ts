import { randomInt } from "node:crypto";
import {
  DEFAULT_MATCH_INIT_DELAY_MS,
  DEFAULT_UDP_RELAY_PORT,
  ipv4ToUint32,
  ipv4ToUint32Net,
} from "../config.ts";
import type { GameStore } from "../db/store.ts";
import { DEFAULT_ECONOMY_POLICY, type EconomyPolicy } from "../config.ts";
import {
  DEFAULT_TW_MAP_ID,
  type FxBomberStatCaps,
  type FxGameData,
  getBomberStatCaps,
  getMapSpawnCount,
  resolveGroupMapIds,
  resolveTwMapPath,
  simulateMatchItemTable,
  TILE_BOARD_COLS,
  TILE_BOARD_ROWS,
} from "../protocol/fxidx.ts";
import {
  BAN_CHIEF_OR_START_WARN,
  CHANNEL_TYPE,
  DYNAMIC_ITEM_INDEX,
  GAME_EVENT_SUB_OP,
  GAME_RESULT_NICE_BANNER,
  GAME_RESULT_OUTCOME,
  GAME_RESULT_SLOT_TYPE,
  GAME_RESULT_WIN_TEAM,
  MATCH_RETURN_TYPE,
  PRACTICE_AI_DELTA,
  RABBIT_CATCH_SUB_OP,
  ROOM_MODE,
  ROOM_SLOT_COUNT,
  ROOM_STATE_FLAG,
  S2C_OP,
  SLOT_AVATAR_FLAG,
  SLOT_LEAVE_REASON,
  SLOT_MASK_CLOSED,
  STAGE_CLEAR_SUB_MODE,
  STAGE_ID,
  START_STATUS,
  SURVIVAL_DEFAULT_LIVES,
  TIMEBOMB_SUB_OP,
  VOTE_KICK_STATUS,
} from "../protocol/opcodes.ts";
import { PacketWriter } from "../protocol/packet.ts";
import {
  buildS2C82RoomAdded,
  buildS2C84RoomReplace,
  buildS2C85RoomDelta,
  buildS2C86RoomRemoved,
  buildS2C93RoomInfoChanged,
  buildS2C102SlotJoin,
  buildS2C103SlotLeave,
  buildS2C104SlotAvatar,
  buildS2C105SlotTeam,
  buildS2C106SlotCharacter,
  buildS2C107SlotMask,
  buildS2C108PracticeAi,
  buildS2C109MapChange,
  buildS2C110VoteKickAsk,
  buildS2C111VoteKickResult,
  buildS2C112StartStatus,
  buildS2C113MatchStart,
  buildS2C114RoomTitle,
  buildS2C116StartCountdown,
  buildS2C117BanCauseNoChief,
  buildS2C125RelayPeer,
  buildS2C135GameInit,
  buildS2C136SlotReady,
  buildS2C144Eliminate,
  buildS2C148MatchEnd,
  buildS2C149NpcAction,
  buildS2C150StageClearMapPrompt,
  buildS2C152SurvivalAlert,
  buildS2C153MatchReturn,
  buildS2C155RabbitCatchScores,
  buildS2C158RebirthToGhost,
  buildS2C159SurvivalScore,
  buildS2C160StageClearResurrect,
  buildS2C161StageClearRescue,
  buildS2C164HurryUpSync,
  buildS2C165NpcScriptEvent,
  buildS2C166SubStageLoad,
  buildS2C176SyncObjOwner,
  buildS2C182ReadyPrompt,
  buildS2C183Timebomb,
  buildS2C184AdminControlRoom,
  buildS2C266StageClearPrompt,
  type MatchEndSlotResult,
} from "./packets.ts";
import type { ClientSession } from "./session.ts";
import type { IntegrityWarningEntry, RoomSlotState, RoomState } from "./types.ts";


function makeAvatarState(
  open: boolean,
  isHost: boolean,
  readyOrStateBit: number,
  charId = 1,
  colorId = 1,
): RoomSlotState["avatar"] {
  const rawByte0 =
    (open ? SLOT_AVATAR_FLAG.OPEN : SLOT_AVATAR_FLAG.CLOSED) |
    (isHost ? SLOT_AVATAR_FLAG.HOST : 0) |
    (readyOrStateBit ? SLOT_AVATAR_FLAG.READY : 0);
  return { open, isHost, readyOrStateBit, rawByte0, charId, colorId };
}

function syncAvatarFlags(slot: RoomSlotState, isHost: boolean, readyOrStateBit: number): void {
  slot.avatar.open = slot.open;
  slot.avatar.isHost = isHost;
  slot.avatar.readyOrStateBit = readyOrStateBit;
  slot.avatar.rawByte0 =
    (slot.open ? SLOT_AVATAR_FLAG.OPEN : SLOT_AVATAR_FLAG.CLOSED) |
    (isHost ? SLOT_AVATAR_FLAG.HOST : 0) |
    (readyOrStateBit ? SLOT_AVATAR_FLAG.READY : 0);
}

/**
 * Endpoint published for a slot whose client has no live UDP binding yet. Peers must address the server's
 * relay socket (public IP + relay port) so relayed frames arrive from that source; the member's own TCP
 * address is never a relay destination. Returns the host-order IPv4 used by the S2C 135 peer table.
 */
/**
 * 房間密碼的唯一正規化規則（建立、更新、加入三處共用）。
 * 上限維持歷史行為 32 字元（既有 "Pass 45" 測試鎖定）。客戶端實際輸入上限未證實（見 OPEN_ITEMS 7.19），
 * 因此不改成其他數字。過去的缺陷是：建立與更新截為 32，但加入以未截斷輸入比對，超過 32 字元的密碼無法進房。
 * 現在三處一律先截斷再比較，故只有前 32 字元有效。
 */
export const ROOM_PASSWORD_MAX_CHARS = 32;

/** 每房間保留的完整性警告筆數（本地記憶體政策，最新在前）。 */
export const MAX_INTEGRITY_WARNINGS_PER_ROOM = 100;
/** 管理端／查詢預設回傳筆數（本地政策）。 */
export const DEFAULT_INTEGRITY_WARNING_LIST_LIMIT = 50;

/** Knuth 乘法雜湊常數（2^32 / φ）。roomKey 由伺服器本地產生、客戶端回傳；不是秘密，也不是認證 token。 */
export const ROOM_KEY_HASH_MULTIPLIER = 2654435761;

/**
 * 由 roomSn 推導 32 位元 roomKey（非零）。使用 `Math.imul` 做真正的 32 位元乘法；
 * 舊寫法 `roomSn * 2654435761` 在 roomSn 超過約 340 萬後會超出 2^53，浮點數失真。
 */
export function deriveRoomKey(roomSn: number): number {
  return (Math.imul(roomSn, ROOM_KEY_HASH_MULTIPLIER | 0) >>> 0) || 1;
}
export function normalizeRoomPassword(password: string): string {
  return password.slice(0, ROOM_PASSWORD_MAX_CHARS);
}

export function fallbackSlotEndpoint(
  serverIpHostOrder: number,
  relayPort: number,
): { ipHostOrder: number; port: number } {
  return { ipHostOrder: serverIpHostOrder, port: relayPort };
}

export class RoomManager {
  public matchInitDelayMs = DEFAULT_MATCH_INIT_DELAY_MS;
  public matchReturnDelayMs = 3500;
  public voteKickTimeoutMs = 15_000;
  public roundTimeSec = 180;
  public suddenDeathSec = 150;
  public timebombFuseMs = 5_000;
  // C2S 119 object IDs are client-asserted; keep cosmetic holder tracking bounded per room (BNB_MAX_UNVERIFIED_RABBIT_IDS_PER_ROOM).
  public maxUnverifiedRabbitIdsPerRoom = 512;
  public hostIdleWarnDelayMs = 45_000;
  public hostIdleGraceMs = 15_000;
  public kartFinishLap: number | null = null;
  public economy: EconomyPolicy = DEFAULT_ECONOMY_POLICY;
  public kartMinProgressIntervalMs = 1000;
  public stageClearRespawnDelayMs = 3000;
  public survivalRespawnDelayMs = 1000;
  // Initial lives per player in Survival (BNB_SURVIVAL_DEFAULT_LIVES; default 3 is server policy, not client-verified).
  public survivalDefaultLives = SURVIVAL_DEFAULT_LIVES;
  private nextRoomSn = 1000;
  private readonly rooms = new Map<number, RoomState>(); // roomSn -> RoomState
  private readonly byIdx = new Map<number, RoomState>(); // roomIdx -> RoomState
  private readonly usedIdx = new Set<number>();
  private readonly integrityWarnings: IntegrityWarningEntry[] = [];
  private readonly roomTimers = new WeakMap<
    RoomState,
    {
      initTimer?: ReturnType<typeof setTimeout>;
      returnTimer?: ReturnType<typeof setTimeout>;
      voteKickTimer?: ReturnType<typeof setTimeout>;
      roundTimer?: ReturnType<typeof setTimeout>;
      timebombTimer?: ReturnType<typeof setTimeout>;
      hostIdleWarnTimer?: ReturnType<typeof setTimeout>;
      hostIdleGraceTimer?: ReturnType<typeof setTimeout>;
    }
  >();

  addIntegrityWarning(entry: IntegrityWarningEntry): void {
    this.integrityWarnings.unshift(entry);
    if (this.integrityWarnings.length > MAX_INTEGRITY_WARNINGS_PER_ROOM) {
      this.integrityWarnings.length = MAX_INTEGRITY_WARNINGS_PER_ROOM;
    }
  }

  private warnUntrustedEvent(sess: ClientSession, message: string, severity = 1): void {
    this.addIntegrityWarning({
      atMs: Date.now(),
      username: sess.account?.username ?? "",
      charId: sess.activeChar?.char_id ?? "",
      severity,
      message,
    });
  }

  /**
   * NPC/script packets have no server-verified objective authority. Only the active room host may relay them
   * outside StageClear; NPC AI can still emit game-affecting client events such as S2C 138 bomb placement.
   */
  authorizeNpcEvent(sess: ClientSession, eventKind: string): boolean {
    if (sess.roomSn === null || sess.roomSlot === null) return false;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    const slot = rm?.slots[sess.roomSlot];
    if (
      !rm ||
      rm.stateFlag !== ROOM_STATE_FLAG.PLAYING ||
      rm.mode === ROOM_MODE.STAGE_CLEAR ||
      sess.roomSlot !== rm.hostSlot ||
      !slot ||
      slot.sessionId !== sess.id ||
      slot.charSn === null
    ) {
      this.warnUntrustedEvent(sess, `BLOCKED_UNVERIFIED_NPC_EVENT:${eventKind},room=${sess.roomSn}`, 2);
      return false;
    }
    return true;
  }

  listIntegrityWarnings(limit = DEFAULT_INTEGRITY_WARNING_LIST_LIMIT): IntegrityWarningEntry[] {
    return this.integrityWarnings.slice(0, Math.max(0, limit));
  }

  private clearVoteKickTimer(rm: RoomState): void {
    const t = this.roomTimers.get(rm);
    if (!t?.voteKickTimer) return;
    clearTimeout(t.voteKickTimer);
    t.voteKickTimer = undefined;
  }

  private clearTimebombTimer(rm: RoomState): void {
    const t = this.roomTimers.get(rm);
    if (!t?.timebombTimer) return;
    clearTimeout(t.timebombTimer);
    t.timebombTimer = undefined;
  }

  private clearRoundTimer(rm: RoomState): void {
    const t = this.roomTimers.get(rm);
    if (!t?.roundTimer) return;
    clearTimeout(t.roundTimer);
    t.roundTimer = undefined;
  }

  private clearHostIdleTimer(rm: RoomState): void {
    const t = this.roomTimers.get(rm);
    if (!t) return;
    if (t.hostIdleWarnTimer) {
      clearTimeout(t.hostIdleWarnTimer);
      t.hostIdleWarnTimer = undefined;
    }
    if (t.hostIdleGraceTimer) {
      clearTimeout(t.hostIdleGraceTimer);
      t.hostIdleGraceTimer = undefined;
    }
  }

  private clearRoomTimers(rm: RoomState): void {
    const t = this.roomTimers.get(rm);
    if (!t) return;
    if (t.initTimer) clearTimeout(t.initTimer);
    if (t.returnTimer) clearTimeout(t.returnTimer);
    if (t.voteKickTimer) clearTimeout(t.voteKickTimer);
    if (t.roundTimer) clearTimeout(t.roundTimer);
    if (t.timebombTimer) clearTimeout(t.timebombTimer);
    if (t.hostIdleWarnTimer) clearTimeout(t.hostIdleWarnTimer);
    if (t.hostIdleGraceTimer) clearTimeout(t.hostIdleGraceTimer);
    this.roomTimers.delete(rm);
  }

  constructor(
    private readonly store: GameStore,
    private readonly getLobbySessions: () => ClientSession[],
    private readonly getSessionById: (id: number) => ClientSession | undefined,
    private readonly getMaps: () => readonly string[] = () => [],
    // Standalone fallback only; GameServer injects the configured relay endpoint.
    private readonly getNetInfo: () => { publicIp: string; udpRelayPort: number; udpRelayMode?: number } = () => ({
      publicIp: "127.0.0.1",
      udpRelayPort: DEFAULT_UDP_RELAY_PORT,
      udpRelayMode: 0,
    }),
    private readonly getFxGameData: () => FxGameData | null = () => null,
    private readonly onEvictToLobby?: (sess: ClientSession) => void,
    /** Production supplies the live UDP map check; standalone RoomManager tests may use Session fields. */
    private readonly getUdpEndpoint?: (sess: ClientSession) => { ipHostOrder: number; port: number } | null,
    private readonly evictUdpSession?: (sessionId: number) => void,
  ) {}

  // ─── Room Lifecycle ────────────────────────────────────────────────────────

  listRooms(channelEntryIndex?: number): RoomState[] {
    return Array.from(this.rooms.values())
      .filter((room) => channelEntryIndex === undefined || room.channelEntryIndex === channelEntryIndex)
      .sort((a, b) => a.roomIdx - b.roomIdx);
  }

  private sessionChannelEntryIndex(session: ClientSession): number {
    return session.channelEntryIndex ?? 0;
  }

  private roomBelongsToSessionChannel(room: RoomState, session: ClientSession): boolean {
    // Login, Shop, unauthenticated, and explicitly exited channel sockets may otherwise
    // alias entry 0 or retain a stale index. Room visibility/membership is only for an active entry.
    return (
      session.role === "channel" &&
      !session.channelEntryRevoked &&
      session.activeChar !== null &&
      room.channelEntryIndex === this.sessionChannelEntryIndex(session)
    );
  }

  getRoomForSession(session: ClientSession, roomSn: number): RoomState | undefined {
    const room = this.rooms.get(roomSn);
    return room && this.roomBelongsToSessionChannel(room, session) ? room : undefined;
  }

  getRoomByIdxForSession(session: ClientSession, roomIdx: number): RoomState | undefined {
    const room = this.byIdx.get(roomIdx);
    return room && this.roomBelongsToSessionChannel(room, session) ? room : undefined;
  }

  /** Resolve eligible numeric map indices for `mode` / `channelType` from `Attr/MapGroup`. */
  getModeMapPool(mode: number, channelType?: number): number[] {
    const maps = this.getMaps();
    if (maps.length === 0) return [];
    const fx = this.getFxGameData();
    if (fx) {
      if (mode === ROOM_MODE.PRACTICE) {
        const practiceIds = resolveGroupMapIds(fx, "PraticeMapGroup", maps);
        if (practiceIds.length > 0) return practiceIds;
      }
      if (channelType === CHANNEL_TYPE.LADDER_SOLO) {
        const ladderIds = resolveGroupMapIds(fx, "LadderMapGroup", maps);
        if (ladderIds.length > 0) return ladderIds;
      }
      if (mode === ROOM_MODE.SURVIVAL) {
        const rebirthIds = resolveGroupMapIds(fx, "ReBirthMapGroup", maps);
        if (rebirthIds.length > 0) return rebirthIds;
      }
    }
    return maps.map((_, idx) => idx);
  }

  /** Pick a random map ID from the mode/channel `Attr/MapGroup` pool (`DEFAULT_TW_MAP_ID` when maps empty). */
  pickRandomMapId(mode: number, channelType?: number): number {
    const pool = this.getModeMapPool(mode, channelType);
    if (pool.length === 0) return DEFAULT_TW_MAP_ID;
    return pool[randomInt(pool.length)]!;
  }

  /** Return parsed `Attr/BomberAttr` stat caps for a room slot's current character. */
  getSlotBomberCaps(charId: number): FxBomberStatCaps | null {
    return getBomberStatCaps(this.getFxGameData(), charId);
  }

  clearAll(): void {
    for (const rm of this.rooms.values()) {
      this.clearRoomTimers(rm);
    }
    this.rooms.clear();
    this.byIdx.clear();
    this.usedIdx.clear();
  }

  getRoom(roomSn: number): RoomState | undefined {
    return this.rooms.get(roomSn);
  }

  getRoomByIdx(roomIdx: number): RoomState | undefined {
    return this.byIdx.get(roomIdx);
  }

  private allocRoomIdx(): number {
    for (let i = 0; i < 65535; i++) {
      if (!this.usedIdx.has(i)) {
        this.usedIdx.add(i);
        return i;
      }
    }
    throw new Error("Exhausted roomIdx space");
  }

  private createSlots(chars: Array<{ sn: number; char_type: number; char_color: number }>, sessionId: number): RoomSlotState[] {
    const slots: RoomSlotState[] = [];
    for (let i = 0; i < ROOM_SLOT_COUNT; i++) {
      const ch = chars[i];
      if (ch) {
        const isHost = i === 0;
        slots.push({
          slotIndex: i,
          open: true,
          sessionId,
          charSn: ch.sn,
          ready: true,
          team: 0,
          avatar: makeAvatarState(true, isHost, isHost ? 0 : 1, ch.char_type, ch.char_color),
          loaded: false,
          alive: true,
        });
      } else {
        slots.push({
          slotIndex: i,
          open: true,
          sessionId: null,
          charSn: null,
          ready: false,
          team: i % 2,
          avatar: makeAvatarState(true, false, 0, 1, 1),
          loaded: false,
          alive: false,
        });
      }
    }
    return slots;
  }

  broadcastRoom(rm: RoomState, build: () => PacketWriter, excludeSessionId?: number): void {
    const sent = new Set<number>();
    for (const slot of rm.slots) {
      if (slot.sessionId === null || slot.sessionId === excludeSessionId || sent.has(slot.sessionId)) continue;
      const peer = this.getSessionById(slot.sessionId);
      if (!peer || !this.roomBelongsToSessionChannel(rm, peer)) continue;
      sent.add(slot.sessionId);
      peer.sendPacket(build());
    }
  }

  private isCaptainSlot(rm: RoomState, slot: RoomSlotState): boolean {
    if (rm.mode !== ROOM_MODE.CAPTAIN || slot.charSn === null) return false;
    const color = slot.avatar.colorId & 0x1f;
    const first = rm.slots.find((s) => s.charSn !== null && (s.avatar.colorId & 0x1f) === color);
    return first?.slotIndex === slot.slotIndex;
  }

  private slotSide(rm: RoomState, slot: RoomSlotState): number {
    if (rm.mode === ROOM_MODE.STAGE_CLEAR) return 0; // StageClear PvE co-op: all human players share side 0
    return rm.mode === ROOM_MODE.PRACTICE ? slot.team : slot.avatar.colorId & 0x1f;
  }

  private syncCaptainFlags(rm: RoomState): void {
    for (const s of rm.slots) {
      if (s.charSn === null) continue;
      const isHost = s.slotIndex === rm.hostSlot;
      this.broadcastSlotAvatar(rm, s, isHost, !isHost && s.ready);
    }
  }

  private broadcastSlotAvatar(rm: RoomState, slot: RoomSlotState, isHost: boolean, ready: boolean): void {
    const extra =
      rm.mode === ROOM_MODE.CAPTAIN
        ? this.isCaptainSlot(rm, slot)
          ? 1
          : 0
        : rm.mode === ROOM_MODE.PRACTICE
          ? 0
          : slot.team;
    this.broadcastRoom(rm, () =>
      buildS2C104SlotAvatar(
        slot.slotIndex,
        ready,
        slot.avatar.charId,
        slot.avatar.colorId,
        extra,
        slot.open,
        undefined,
        isHost,
      ),
    );
  }

  private buildSlotJoinPacket(rm: RoomState, slot: RoomSlotState): PacketWriter | null {
    if (slot.charSn === null) return null;
    const ch = this.store.getCharacterBySn(slot.charSn);
    if (!ch) return null;
    const cpl = this.store.getCouple(ch.sn);
    const inv = this.store.getInventory(ch.sn);
    const slotState = rm.mode === ROOM_MODE.CAPTAIN ? (this.isCaptainSlot(rm, slot) ? 1 : 0) : 1;
    return buildS2C102SlotJoin(
      slot.slotIndex,
      ch,
      {
        ready: slot.ready,
        charId: slot.avatar.charId,
        colorId: slot.avatar.colorId,
        isHost: slot.slotIndex === rm.hostSlot,
        slotState,
      },
      true,
      cpl ? { partnerNick: cpl.partner_nick, ringLevel: cpl.ring_level } : null,
      inv,
    );
  }

  broadcastLobby(build: () => PacketWriter, excludeSessionId?: number, channelEntryIndex?: number): void {
    // This API carries room-scoped deltas only. An omitted channel would turn a local room
    // update into a cross-channel broadcast, so fail closed instead of treating it as global.
    if (channelEntryIndex === undefined) return;
    for (const sess of this.getLobbySessions()) {
      if (
        sess.id === excludeSessionId ||
        sess.role !== "channel" ||
        sess.channelEntryRevoked ||
        sess.activeChar === null ||
        this.sessionChannelEntryIndex(sess) !== channelEntryIndex
      ) {
        continue;
      }
      sess.sendPacket(build());
    }
  }

  syncLobbyListTo(session: ClientSession): void {
    if (session.role !== "channel" || session.channelEntryRevoked || session.activeChar === null) return;
    for (const rm of this.listRooms(this.sessionChannelEntryIndex(session))) {
      if (rm.mode === ROOM_MODE.PRACTICE) continue; // Practice rooms are private to CPrepareStagePractice (stage 19)
      session.sendPacket(buildS2C82RoomAdded(rm));
    }
  }

  createRoom(
    host: ClientSession,
    opts: {
      title: string;
      password: string;
      mannerFlag?: boolean;
      mode: number;
      mapId?: number;
      maxPlayers?: number;
      ruleFlags?: number;
      itemMode?: number;
    },
  ): RoomState | null {
    if (host.role !== "channel" || host.channelEntryRevoked || !host.activeChar || host.roomSn !== null) return null;

    const roomSn = this.nextRoomSn++;
    const roomIdx = this.allocRoomIdx();
    const hostChars = host.activeChars;
    const validMode = Number.isInteger(opts.mode) && opts.mode >= 0 && opts.mode <= ROOM_MODE.PRACTICE
      ? opts.mode
      : ROOM_MODE.NORMAL;
    const maps = this.getMaps();
    const rawMapId = opts.mapId ?? DEFAULT_TW_MAP_ID;
    const validMapId =
      rawMapId === 0xffff || maps.length === 0 || (Number.isInteger(rawMapId) && rawMapId >= 0 && rawMapId < maps.length)
        ? rawMapId
        : DEFAULT_TW_MAP_ID;
    const requestedMax = Math.max(2, Math.min(8, opts.maxPlayers ?? 8));
    const cleanTitle = (opts.title || `${host.activeChar.nick}'s Room`).slice(0, 120);
    const cleanPassword = normalizeRoomPassword(opts.password);
    const rm: RoomState = {
      roomSn,
      roomIdx,
      channelEntryIndex: this.sessionChannelEntryIndex(host),
      title: cleanTitle,
      password: cleanPassword,
      mannerFlag: opts.mannerFlag ?? Boolean(cleanPassword),
      mode: validMode,
      mapSub: 0,
      mapId: validMapId,
      stateFlag: ROOM_STATE_FLAG.WAITING,
      requestedMaxPlayers: requestedMax,
      maxPlayers: Math.min(requestedMax, this.mapPlayerCap(validMapId)),
      ruleFlags: opts.ruleFlags ?? 0,
      itemMode: opts.itemMode ?? 1,
      hostSlot: 0,
      roomKey: deriveRoomKey(roomSn),
      nextBombId: 1,
      slots: this.createSlots(hostChars, host.id),
      matchStartMs: null,
      matchInitialized: false,
      hasUnverifiedClientDeath: false,
    };

    if (validMode === ROOM_MODE.PRACTICE && hostChars.length < 2) {
      // Practice mode (`CPrepareStagePractice`): default AI bot in slot 1 at Lv.1 (slot open w/ AI, distinct color)
      const hostColor = rm.slots[0]?.avatar.colorId ?? 1;
      const botSlot = rm.slots[1]!;
      botSlot.open = true;
      botSlot.team = 1;
      botSlot.aiLevel = 1;
      botSlot.avatar = makeAvatarState(true, false, 0, 1, hostColor === 1 ? 2 : 1);
    }

    this.rooms.set(roomSn, rm);
    this.byIdx.set(roomIdx, rm);

    if (validMode !== ROOM_MODE.PRACTICE) {
      // Ensure creator knows roomIdx in lobby room table before entering Prepare!
      host.sendPacket(buildS2C82RoomAdded(rm));
      this.broadcastLobby(() => buildS2C82RoomAdded(rm), host.id, rm.channelEntryIndex);
    }

    host.roomSn = roomSn;
    host.roomSlot = 0;
    host.stage = validMode === ROOM_MODE.PRACTICE ? STAGE_ID.PREPARE_PRACTICE : STAGE_ID.PREPARE;

    return rm;
  }

  private pickDistinctColor(rm: RoomState, preferredColor: number, assignedTeam: number): number {
    const used = new Set(
      rm.slots
        .filter((s) => s.charSn !== null || (rm.mode === ROOM_MODE.PRACTICE && (s.aiLevel ?? 0) > 0))
        .map((s) => s.avatar.colorId & 0x1f),
    );
    const pref = preferredColor & 0x1f;
    if (rm.mode === ROOM_MODE.BULA || rm.mode === ROOM_MODE.CAPTAIN) {
      if (!used.has(pref) && pref % 2 === assignedTeam) return pref;
      for (let c = 0; c < 8; c++) {
        if (c % 2 === assignedTeam && !used.has(c)) return c;
      }
      for (let c = 0; c < 8; c++) {
        if (c % 2 === assignedTeam) return c;
      }
    }
    if (!used.has(pref)) return pref;
    for (let c = 0; c < 8; c++) {
      if (!used.has(c)) return c;
    }
    return pref;
  }

  joinRoom(
    guest: ClientSession,
    rm: RoomState,
    password = "",
  ): { ok: true; slotIndex: number } | { ok: false; err: 1 | 2 } {
    if (!guest.activeChar || guest.roomSn !== null || !this.roomBelongsToSessionChannel(rm, guest)) {
      return { ok: false, err: 2 };
    }
    if (rm.password.length > 0 && rm.password !== normalizeRoomPassword(password)) return { ok: false, err: 1 };
    if (rm.stateFlag !== ROOM_STATE_FLAG.WAITING) return { ok: false, err: 2 };

    const joinChars = guest.activeChars;
    const curCount = rm.slots.filter((s) => s.charSn !== null).length;
    if (curCount + joinChars.length > rm.maxPlayers) return { ok: false, err: 2 };

    const emptyOpen = rm.slots.filter((s) => s.open && s.charSn === null);
    const nonAiOpen = rm.mode === ROOM_MODE.PRACTICE ? emptyOpen.filter((s) => (s.aiLevel ?? 0) <= 0) : emptyOpen;
    const freeSlots = nonAiOpen.length >= joinChars.length ? nonAiOpen : emptyOpen;
    if (freeSlots.length < joinChars.length) return { ok: false, err: 2 };

    // Co-op StageClear (14) places all players on team 0; Team mode (>= 2) balances into 0/1; Normal/FFA (< 2) assigns distinct team IDs
    let assignedTeam: number;
    if (rm.mode === ROOM_MODE.STAGE_CLEAR) {
      assignedTeam = 0;
    } else if (rm.mode >= ROOM_MODE.BULA) {
      const occ = rm.slots.filter((s) => s.charSn !== null);
      const t0 = occ.filter((s) => s.team === 0).length;
      const t1 = occ.filter((s) => s.team === 1).length;
      assignedTeam = t0 <= t1 ? 0 : 1;
    } else {
      assignedTeam = freeSlots[0]!.slotIndex;
    }

    for (let i = 0; i < joinChars.length; i++) {
      const ch = joinChars[i]!;
      const freeSlot = freeSlots[i]!;
      const colorId = this.pickDistinctColor(rm, ch.char_color, assignedTeam);
      freeSlot.sessionId = guest.id;
      freeSlot.charSn = ch.sn;
      freeSlot.aiLevel = undefined;
      freeSlot.ready = false;
      freeSlot.team = assignedTeam;
      freeSlot.loaded = false;
      freeSlot.alive = true;
      freeSlot.avatar = makeAvatarState(true, false, 0, ch.char_type, colorId);
    }

    guest.roomSn = rm.roomSn;
    guest.roomSlot = freeSlots[0]!.slotIndex;
    guest.stage = rm.mode === ROOM_MODE.PRACTICE ? STAGE_ID.PREPARE_PRACTICE : STAGE_ID.PREPARE;
    this.syncHostIdleTimer(rm);

    return { ok: true, slotIndex: freeSlots[0]!.slotIndex };
  }

  sendRoomMembersToJoiner(joiner: ClientSession, rm: RoomState, notifyPeers = true): void {
    if (joiner.roomSn !== rm.roomSn || !this.roomBelongsToSessionChannel(rm, joiner)) return;
    for (const slot of rm.slots) {
      const pkt = this.buildSlotJoinPacket(rm, slot);
      if (pkt) joiner.sendPacket(pkt);
      else if (slot.charSn === null && !slot.open) {
        joiner.sendPacket(buildS2C107SlotMask(((slot.slotIndex & 0x0f) << 4) | SLOT_MASK_CLOSED.CLOSED));
      }
    }

    if (rm.mode !== ROOM_MODE.PRACTICE && (rm.mapId !== DEFAULT_TW_MAP_ID || rm.ruleFlags !== 0)) {
      joiner.sendPacket(buildS2C109MapChange(rm.mapId, rm.ruleFlags));
    }

    if (rm.mode === ROOM_MODE.PRACTICE) {
      for (const slot of rm.slots) {
        if (slot.charSn === null && slot.open && (slot.aiLevel ?? 0) > 0) {
          joiner.sendPacket(
            buildS2C104SlotAvatar(
              slot.slotIndex,
              false,
              slot.avatar.charId,
              slot.avatar.colorId,
              1,
              true,
              slot.aiLevel ?? 1,
            ),
          );
        }
      }
    }

    if (notifyPeers) {
      for (const slot of rm.slots) {
        if (slot.sessionId !== joiner.id) continue;
        if (this.buildSlotJoinPacket(rm, slot)) {
          this.broadcastRoom(rm, () => this.buildSlotJoinPacket(rm, slot)!, joiner.id);
        }
      }

      if (rm.mode !== ROOM_MODE.PRACTICE) {
        const newCount = rm.slots.filter((s) => s.charSn !== null).length;
        this.broadcastLobby(() => buildS2C85RoomDelta(rm.roomIdx, { roomSn: rm.roomSn, curPlayers: newCount }), undefined, rm.channelEntryIndex);
      }
    }
  }

  leaveRoom(sess: ClientSession, isBan: number = SLOT_LEAVE_REASON.LEFT): void {
    if (sess.roomSn === null || sess.roomSlot === null) return;
    // A UDP endpoint is scoped to the current room membership; clear it before the slot is vacated.
    this.evictUdpSession?.(sess.id);
    const rm = this.rooms.get(sess.roomSn);
    const sessId = sess.id;

    sess.roomSn = null;
    sess.roomSlot = null;
    sess.p2pDirectPeers.clear();
    sess.stage = STAGE_ID.LOBBY;

    if (!rm) return;
    const vacated: Array<{ slotIndex: number; charSn: number }> = [];
    for (const slotObj of rm.slots) {
      if (slotObj.sessionId === sessId) {
        vacated.push({ slotIndex: slotObj.slotIndex, charSn: slotObj.charSn ?? 0 });
        slotObj.sessionId = null;
        slotObj.charSn = null;
        slotObj.ready = false;
        slotObj.loaded = false;
        slotObj.alive = false;
        slotObj.avatar = makeAvatarState(slotObj.open, false, 0, 1, 1);
      }
    }

    const remaining = rm.slots.filter((s) => s.charSn !== null);
    if (remaining.length === 0) {
      this.clearRoomTimers(rm);
      if (isBan !== SLOT_LEAVE_REASON.LEFT) {
        for (const v of vacated) {
          sess.sendPacket(buildS2C103SlotLeave(v.slotIndex, v.charSn, isBan));
        }
      }
      this.rooms.delete(rm.roomSn);
      this.byIdx.delete(rm.roomIdx);
      this.usedIdx.delete(rm.roomIdx);
      if (rm.mode !== ROOM_MODE.PRACTICE) {
        this.broadcastLobby(() => buildS2C86RoomRemoved(rm.roomIdx, rm.roomSn), undefined, rm.channelEntryIndex);
      }
      return;
    }

    const promotedSlots: RoomSlotState[] = [];
    if (vacated.some((v) => v.slotIndex === rm.hostSlot)) {
      const nextHost = remaining[0]!;
      rm.hostSlot = nextHost.slotIndex;
      for (const rs of remaining) {
        if (rs.sessionId === nextHost.sessionId) {
          const isHost = rs.slotIndex === nextHost.slotIndex;
          rs.ready = true;
          syncAvatarFlags(rs, isHost, isHost ? 0 : 1);
          promotedSlots.push(rs);
        }
      }
    }

    for (const v of vacated) {
      if (isBan !== SLOT_LEAVE_REASON.LEFT) {
        sess.sendPacket(buildS2C103SlotLeave(v.slotIndex, v.charSn, isBan));
      }
      this.broadcastRoom(rm, () => buildS2C103SlotLeave(v.slotIndex, v.charSn, isBan));
    }
    if (rm.activeVoteKick) {
      const vk = rm.activeVoteKick;
      if (vacated.some((v) => v.charSn === vk.targetSn) || vk.requesterSessionId === sessId) {
        this.clearVoteKickTimer(rm);
        rm.activeVoteKick = null;
      } else if (vk.voters.includes(sessId)) {
        vk.voters = vk.voters.filter((id) => id !== sessId);
        vk.votes.delete(sessId);
        if (vk.voters.length === 0) {
          this.clearVoteKickTimer(rm);
          this.getSessionById(vk.requesterSessionId)?.sendPacket(
            buildS2C111VoteKickResult(VOTE_KICK_STATUS.CANNOT_BAN, vk.targetNick),
          );
          rm.activeVoteKick = null;
        }
      }
    }
    for (const ps of promotedSlots) {
      const isHost = ps.slotIndex === rm.hostSlot;
      this.broadcastSlotAvatar(rm, ps, isHost, !isHost && ps.ready);
    }
    if (rm.mode === ROOM_MODE.CAPTAIN) {
      this.syncCaptainFlags(rm);
    }
    if (rm.mode !== ROOM_MODE.PRACTICE) {
      this.broadcastLobby(
        () => buildS2C85RoomDelta(rm.roomIdx, { roomSn: rm.roomSn, curPlayers: remaining.length }),
        undefined,
        rm.channelEntryIndex,
      );
    }

    if (rm.stateFlag === ROOM_STATE_FLAG.PLAYING) {
      if (rm.syncObjOwners && rm.syncObjOwners.size > 0 && remaining.length > 0) {
        const vacatedSlots = new Set(vacated.map((v) => v.slotIndex));
        const fallbackOwner = rm.hostSlot;
        for (const [objId, ownerSlot] of rm.syncObjOwners) {
          if (vacatedSlots.has(ownerSlot)) {
            rm.syncObjOwners.set(objId, fallbackOwner);
            this.broadcastRoom(rm, () => buildS2C176SyncObjOwner(objId, fallbackOwner));
          }
        }
      }
      this.checkAndFinalizeMatch(rm);
      if (
        rm.stateFlag === ROOM_STATE_FLAG.PLAYING &&
        rm.timebombPhase === "determined" &&
        vacated.some((v) => v.slotIndex === rm.timebombHolderSlot)
      ) {
        this.clearTimebombTimer(rm);
        rm.timebombHolderSlot = null;
        rm.timebombPhase = "determining";
        this.broadcastRoom(rm, () => buildS2C183Timebomb(TIMEBOMB_SUB_OP.DETERMINING));
      }
      if (
        rm.stateFlag === ROOM_STATE_FLAG.PLAYING &&
        !rm.matchInitialized &&
        remaining.length > 0 &&
        remaining.every((s) => s.loaded)
      ) {
        this.broadcastMatchReady(rm);
      }
    }
    this.syncHostIdleTimer(rm);
  }

  private syncHostIdleTimer(rm: RoomState, reset = false): void {
    if (
      rm.stateFlag !== ROOM_STATE_FLAG.WAITING ||
      rm.mode === ROOM_MODE.PRACTICE ||
      this.hostIdleWarnDelayMs <= 0 ||
      this.hostIdleGraceMs <= 0
    ) {
      this.clearHostIdleTimer(rm);
      return;
    }
    const hostSlot = rm.slots[rm.hostSlot];
    const hostSessionId = hostSlot?.sessionId ?? null;
    if (hostSessionId === null) {
      this.clearHostIdleTimer(rm);
      return;
    }
    const guestSlots = rm.slots.filter((s) => s.charSn !== null && s.sessionId !== hostSessionId);
    if (guestSlots.length === 0 || guestSlots.some((s) => !s.ready)) {
      this.clearHostIdleTimer(rm);
      return;
    }
    const existing = this.roomTimers.get(rm);
    if (!reset && (existing?.hostIdleWarnTimer || existing?.hostIdleGraceTimer)) {
      return;
    }
    this.clearHostIdleTimer(rm);
    const warnSecs = Math.max(1, Math.ceil(this.hostIdleGraceMs / 1000));
    const warnTimer = setTimeout(() => {
      const cur = this.roomTimers.get(rm);
      if (cur) cur.hostIdleWarnTimer = undefined;
      if (this.rooms.get(rm.roomSn) !== rm || rm.stateFlag !== ROOM_STATE_FLAG.WAITING) return;
      const curHostSid = rm.slots[rm.hostSlot]?.sessionId ?? null;
      const hostSess = curHostSid !== null ? this.getSessionById(curHostSid) : undefined;
      if (!hostSess || hostSess.closed) return;
      const guests = rm.slots.filter((s) => s.charSn !== null && s.sessionId !== curHostSid);
      if (guests.length === 0 || guests.some((s) => !s.ready)) return;
      hostSess.sendPacket(buildS2C116StartCountdown(BAN_CHIEF_OR_START_WARN.BAN_CHIEF_WARNING, warnSecs));
      const graceTimer = setTimeout(() => {
        const cur2 = this.roomTimers.get(rm);
        if (cur2) cur2.hostIdleGraceTimer = undefined;
        if (this.rooms.get(rm.roomSn) !== rm || rm.stateFlag !== ROOM_STATE_FLAG.WAITING) return;
        const kickHostSid = rm.slots[rm.hostSlot]?.sessionId ?? null;
        if (kickHostSid === null || kickHostSid !== curHostSid) return;
        const targetHost = this.getSessionById(kickHostSid);
        if (!targetHost || targetHost.closed) return;
        const remGuests = rm.slots.filter((s) => s.charSn !== null && s.sessionId !== kickHostSid);
        if (remGuests.length === 0 || remGuests.some((s) => !s.ready)) return;
        targetHost.sendPacket(buildS2C116StartCountdown(BAN_CHIEF_OR_START_WARN.BAN_CHIEF_NOT_START));
        this.leaveRoom(targetHost, SLOT_LEAVE_REASON.KICKED);
        this.onEvictToLobby?.(targetHost);
      }, this.hostIdleGraceMs);
      graceTimer.unref?.();
      const next = this.roomTimers.get(rm) ?? {};
      next.hostIdleGraceTimer = graceTimer;
      this.roomTimers.set(rm, next);
    }, this.hostIdleWarnDelayMs);
    warnTimer.unref?.();
    const t = this.roomTimers.get(rm) ?? {};
    t.hostIdleWarnTimer = warnTimer;
    this.roomTimers.set(rm, t);
  }

  // ─── Prepare Stage Actions ─────────────────────────────────────────────────

  setReady(sess: ClientSession, ready: boolean): void {
    if (sess.roomSn === null || sess.roomSlot === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.WAITING) return;
    for (const slot of rm.slots) {
      if (slot.sessionId !== sess.id || slot.charSn === null) continue;
      const isHost = slot.slotIndex === rm.hostSlot;
      slot.ready = isHost ? true : ready;
      syncAvatarFlags(slot, isHost, !isHost && ready ? 1 : 0);
      this.broadcastSlotAvatar(rm, slot, isHost, !isHost && ready);
    }
    this.syncHostIdleTimer(rm);
  }

  /** C2S 88 (`sub_4D2A67`) -> S2C 105 (`sub_4D4434`): Color (and team/captain in team modes) select */
  setColorAndTeam(sess: ClientSession, packed: number): void {
    if (sess.roomSn === null || sess.roomSlot === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.WAITING) return;
    const localIdx = (packed >> 4) & 0x0f;
    const colorId = packed & 0x0f;
    const mySlots = rm.slots.filter((s) => s.sessionId === sess.id && s.charSn !== null);
    const slot = mySlots[localIdx] ?? rm.slots[sess.roomSlot];
    if (!slot || slot.charSn === null) return;
    slot.avatar.colorId = colorId;
    if (rm.mode >= ROOM_MODE.BULA && rm.mode !== ROOM_MODE.STAGE_CLEAR) {
      slot.team = colorId % 2;
    }
    const extra = rm.mode === ROOM_MODE.CAPTAIN ? (this.isCaptainSlot(rm, slot) ? 1 : 0) : slot.team;
    this.broadcastRoom(rm, () => buildS2C105SlotTeam(slot.slotIndex, slot.avatar.colorId, extra));
    if (rm.mode === ROOM_MODE.CAPTAIN) {
      this.syncCaptainFlags(rm);
    }
    if (slot.slotIndex === rm.hostSlot) this.syncHostIdleTimer(rm, true);
  }

  /** C2S 89 (`sub_4D2AFD` / Practice `sub_4D0813`) -> S2C 106 (`sub_4D35DA` / `sub_4D089D`): Character select */
  setCharacter(sess: ClientSession, localSlot: number, charId: number): void {
    if (sess.roomSn === null || sess.roomSlot === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.WAITING) return;
    if (rm.mode === ROOM_MODE.PRACTICE && rm.hostSlot === sess.roomSlot) {
      const aiSlot = rm.slots[localSlot];
      if (aiSlot && aiSlot.charSn === null && aiSlot.open && (aiSlot.aiLevel ?? 0) > 0) {
        aiSlot.avatar.charId = charId & 0x3f;
        this.broadcastRoom(rm, () => buildS2C106SlotCharacter(aiSlot.slotIndex, aiSlot.avatar.charId, aiSlot.avatar.colorId));
        return;
      }
    }
    const mySlots = rm.slots.filter((s) => s.sessionId === sess.id && s.charSn !== null);
    const slot = mySlots[localSlot] ?? rm.slots[sess.roomSlot];
    if (!slot || slot.charSn === null) return;
    slot.avatar.charId = charId & 0x3f;
    this.broadcastRoom(rm, () => buildS2C106SlotCharacter(slot.slotIndex, slot.avatar.charId, slot.avatar.colorId));
    if (slot.slotIndex === rm.hostSlot) this.syncHostIdleTimer(rm, true);
  }

  /** Sync C2S 73 / C2S 103 character selection into any active WAITING room slot. */
  syncCharacterTypeInRoom(charSn: number, charType: number): void {
    for (const rm of this.rooms.values()) {
      if (rm.stateFlag !== ROOM_STATE_FLAG.WAITING) continue;
      for (const slot of rm.slots) {
        if (slot.charSn === charSn) {
          slot.avatar.charId = charType & 0x3f;
          this.broadcastRoom(rm, () => buildS2C106SlotCharacter(slot.slotIndex, slot.avatar.charId, slot.avatar.colorId));
        }
      }
    }
  }

  /** C2S 90 (`sub_4D2BB8`) -> S2C 107 (`sub_4D2888` / `CPrepareStagePractice::sub_4D0B76`): 0=OPEN (AI on in Practice), 1=CLOSED */
  setSlotOpenState(sess: ClientSession, packed: number): void {
    if (sess.roomSn === null || sess.roomSlot === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.WAITING || rm.hostSlot !== sess.roomSlot) return;
    const targetSlot = (packed >> 4) & 0x0f;
    const open = (packed & 0x0f) === SLOT_MASK_CLOSED.OPEN;
    const slot = rm.slots[targetSlot];
    if (!slot || slot.charSn !== null) return;
    slot.open = open;
    slot.avatar.open = open;
    slot.avatar.rawByte0 =
      (slot.avatar.rawByte0 & 0xfe) | (open ? SLOT_AVATAR_FLAG.OPEN : SLOT_AVATAR_FLAG.CLOSED);
    if (rm.mode === ROOM_MODE.PRACTICE) {
      slot.aiLevel = open ? (slot.aiLevel ?? 1) : undefined;
      if (open) {
        slot.team = 1;
        const hostColor = rm.slots[rm.hostSlot]?.avatar.colorId ?? 1;
        if ((slot.avatar.colorId & 0x1f) === (hostColor & 0x1f)) {
          slot.avatar.colorId = this.pickDistinctColor(rm, hostColor === 1 ? 2 : 1, 1);
        }
      }
    }
    const wirePacked = ((targetSlot & 0x0f) << 4) | (slot.open ? SLOT_MASK_CLOSED.OPEN : SLOT_MASK_CLOSED.CLOSED);
    const practiceAi = rm.mode === ROOM_MODE.PRACTICE && slot.open ? (slot.aiLevel ?? 1) : undefined;
    this.broadcastRoom(rm, () => buildS2C107SlotMask(wirePacked, practiceAi));
    this.syncHostIdleTimer(rm, true);
  }

  /** C2S 96 (`CPrepareStagePractice::sub_4D0627`) -> S2C 108 (`sub_4D05C1`): Practice AI slot level adjust */
  setPracticeAi(sess: ClientSession, slotIdx: number, dir: number): void {
    if (sess.roomSn === null || sess.roomSlot === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.WAITING || rm.hostSlot !== sess.roomSlot) return;
    const slot = rm.slots[slotIdx];
    if (!slot || slot.charSn !== null) return;
    const cur = slot.aiLevel ?? 1;
    const next = Math.max(1, Math.min(31, cur + (dir !== PRACTICE_AI_DELTA.DECREASE ? 1 : -1)));
    slot.aiLevel = next;
    this.broadcastRoom(rm, () => buildS2C108PracticeAi(slotIdx, next));
  }

  /**
   * Player capacity of a map = BMD spawn-point count (`.bmd` +20). The native client stores it at CGameMapInfoList
   * record +36 (`sub_4E8597` stack slot `v44` → `sub_4E7EE5` `this+36 = a2[9]`), and `sub_4D453A` refuses the match
   * with error 4 "玩家人數已超過地圖限制" when seated players exceed it (`sub_4DE7FC` reads +36). BMD maxPlayers
   * (+4) is a different field (`sub_4E7D4A`, +40). Clamped to the room range 2..8; 0xffff and unknown maps keep 8.
   */
  private mapPlayerCap(mapId: number): number {
    const maps = this.getMaps();
    if (mapId === 0xffff || mapId < 0 || mapId >= maps.length) return 8;
    const mapPath = resolveTwMapPath(mapId, maps);
    return Math.max(2, Math.min(8, getMapSpawnCount(this.getFxGameData(), mapPath)));
  }

  setMap(sess: ClientSession, mapId: number, flags: number): void {
    if (sess.roomSn === null || sess.roomSlot === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.WAITING || rm.hostSlot !== sess.roomSlot) return;
    const maps = this.getMaps();
    if (mapId !== 0xffff && maps.length > 0 && (mapId < 0 || mapId >= maps.length)) return;
    // Refuse a map that cannot seat the people already in the room; otherwise the match could never start.
    const cap = this.mapPlayerCap(mapId);
    const seated = rm.slots.filter((s) => s.charSn !== null).length;
    if (seated > cap) return;
    rm.mapId = mapId;
    rm.ruleFlags = flags;
    const nextMax = Math.min(rm.requestedMaxPlayers, cap);
    const capChanged = nextMax !== rm.maxPlayers;
    rm.maxPlayers = nextMax;
    this.broadcastRoom(rm, () => buildS2C109MapChange(mapId, flags));
    if (rm.mode !== ROOM_MODE.PRACTICE) {
      this.broadcastLobby(
        () => buildS2C85RoomDelta(rm.roomIdx, { roomSn: rm.roomSn, mapId, ruleFlags: flags, ...(capChanged ? { maxPlayers: nextMax } : {}) }),
        undefined,
        rm.channelEntryIndex,
      );
    }
    this.syncHostIdleTimer(rm, true);
  }

  setTitle(sess: ClientSession, title: string): void {
    if (sess.roomSn === null || sess.roomSlot === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.WAITING || rm.hostSlot !== sess.roomSlot) return;
    const cleanTitle = title.slice(0, 120);
    rm.title = cleanTitle;
    this.broadcastRoom(rm, () => buildS2C114RoomTitle(cleanTitle));
    if (rm.mode !== ROOM_MODE.PRACTICE) {
      this.broadcastLobby(
        () => buildS2C85RoomDelta(rm.roomIdx, { roomSn: rm.roomSn, title: cleanTitle }),
        undefined,
        rm.channelEntryIndex,
      );
    }
    this.syncHostIdleTimer(rm, true);
  }

  /** C2S 84 (`CPrepareStage::sub_4D688D`/`sub_4D696C`: title, pw, mannerFlag, mode) -> S2C 93 + Lobby S2C 84 */
  updateSettings(
    sess: ClientSession,
    opts: { title: string; password: string; mannerFlag?: boolean; mode?: number },
  ): void {
    if (sess.roomSn === null || sess.roomSlot === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.WAITING || rm.hostSlot !== sess.roomSlot) return;
    const prevMode = rm.mode;
    if (opts.title.length > 0) rm.title = opts.title.slice(0, 120);
    rm.password = normalizeRoomPassword(opts.password);
    if (
      opts.mode !== undefined &&
      Number.isInteger(opts.mode) &&
      opts.mode >= 0 &&
      opts.mode <= ROOM_MODE.PRACTICE &&
      (opts.mode !== ROOM_MODE.PRACTICE || prevMode === ROOM_MODE.PRACTICE)
    ) {
      rm.mode = opts.mode;
    }
    rm.mannerFlag = opts.mannerFlag ?? rm.password.length > 0;
    if (rm.mode !== prevMode) {
      for (const s of rm.slots) {
        if (s.charSn !== null) {
          if (rm.mode === ROOM_MODE.STAGE_CLEAR) {
            s.team = 0;
          } else if (rm.mode >= ROOM_MODE.BULA) {
            s.team = s.avatar.colorId % 2;
          } else {
            s.team = s.slotIndex;
          }
        } else if (prevMode === ROOM_MODE.PRACTICE && rm.mode !== ROOM_MODE.PRACTICE) {
          s.aiLevel = undefined;
          s.team = s.slotIndex % 2;
        }
      }
    }
    this.broadcastRoom(rm, () =>
      buildS2C93RoomInfoChanged(rm.title, rm.password, rm.mannerFlag, rm.mode),
    );
    if (rm.mode === ROOM_MODE.CAPTAIN || prevMode === ROOM_MODE.CAPTAIN) {
      this.syncCaptainFlags(rm);
    }
    if (rm.mode !== ROOM_MODE.PRACTICE) {
      this.broadcastLobby(() => buildS2C84RoomReplace(rm), undefined, rm.channelEntryIndex);
    }
    this.syncHostIdleTimer(rm, true);
  }

  private hasSpecialKickItem(charSn: number, kind: "superchief" | "banreflex"): boolean {
    const nowMs = Date.now();
    const inv = this.store.getInventory(charSn);
    const re = kind === "superchief" ? /superchief|超級房長/i : /banreflex|防踢/i;
    return inv.some((it) => {
      if (it.slot_type !== 2 || it.qty <= 0 || (it.expires_at_ms !== 0 && it.expires_at_ms <= nowMs)) {
        return false;
      }
      const catalogName = this.store.getShopItem(it.item_id)?.name ?? "";
      return re.test(catalogName) || re.test(it.meta);
    });
  }

  /** C2S 91 (`sub_4D898A`): Host direct kick (`S2C 103`), SuperChief kick, or non-host vote-kick (`S2C 110`/`111`). */
  requestKickOrVote(requester: ClientSession, targetSn: number, hasSuperChief = false): ClientSession | null {
    if (requester.roomSn === null || requester.roomSlot === null) return null;
    const rm = this.getRoomForSession(requester, requester.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.WAITING) return null;
    const victimSlot = rm.slots.find((s) => s.charSn === targetSn);
    if (!victimSlot || victimSlot.sessionId === null || victimSlot.sessionId === requester.id) return null;
    const victim = this.getSessionById(victimSlot.sessionId);
    if (!victim || !victim.activeChar) return null;

    const targetChar = victim.localChars.find((c) => c.sn === victimSlot.charSn) ?? victim.activeChar;
    const targetNick = targetChar.nick;
    const canSuperKick =
      hasSuperChief && requester.activeChars.some((c) => this.hasSpecialKickItem(c.sn, "superchief"));
    const victimHasBanReflex =
      this.hasSpecialKickItem(targetChar.sn, "banreflex") ||
      this.hasSpecialKickItem(victim.activeChar.sn, "banreflex");

    if (rm.hostSlot === requester.roomSlot) {
      if (!canSuperKick && victimHasBanReflex) {
        this.broadcastRoom(rm, () => buildS2C111VoteKickResult(VOTE_KICK_STATUS.BAN_REFLECT, targetNick));
        return null;
      }
      this.leaveRoom(victim, SLOT_LEAVE_REASON.KICKED);
      return victim;
    }

    if (canSuperKick) {
      if (victimHasBanReflex) {
        this.broadcastRoom(rm, () => buildS2C111VoteKickResult(VOTE_KICK_STATUS.BAN_REFLECT, targetNick));
        return null;
      }
      this.leaveRoom(victim, SLOT_LEAVE_REASON.KICKED);
      return victim;
    }

    if (rm.activeVoteKick) {
      requester.sendPacket(buildS2C111VoteKickResult(VOTE_KICK_STATUS.PROCESS_BAN_MSG));
      return null;
    }

    const voters: number[] = [];
    const seen = new Set<number>([requester.id, victim.id]);
    for (const s of rm.slots) {
      if (s.charSn === null || s.sessionId === null || seen.has(s.sessionId)) continue;
      seen.add(s.sessionId);
      voters.push(s.sessionId);
    }

    if (voters.length === 0) {
      requester.sendPacket(buildS2C111VoteKickResult(VOTE_KICK_STATUS.CANNOT_BAN, targetNick));
      return null;
    }

    rm.activeVoteKick = {
      targetSn,
      targetNick,
      requesterSessionId: requester.id,
      voters,
      votes: new Map(),
    };
    this.clearVoteKickTimer(rm);
    const voteKickTimer = setTimeout(() => {
      if (this.rooms.get(rm.roomSn) !== rm || !rm.activeVoteKick) return;
      const expired = rm.activeVoteKick;
      rm.activeVoteKick = null;
      this.clearVoteKickTimer(rm);
      const notifyIds = new Set<number>([expired.requesterSessionId, ...expired.voters]);
      for (const sid of notifyIds) {
        this.getSessionById(sid)?.sendPacket(buildS2C111VoteKickResult(VOTE_KICK_STATUS.CANNOT_BAN, expired.targetNick));
      }
    }, Math.max(50, this.voteKickTimeoutMs));
    voteKickTimer.unref?.();
    const curTimers = this.roomTimers.get(rm) ?? {};
    curTimers.voteKickTimer = voteKickTimer;
    this.roomTimers.set(rm, curTimers);

    requester.sendPacket(buildS2C111VoteKickResult(VOTE_KICK_STATUS.SEND_BAN_MSG));
    const requesterNick = requester.activeChar?.nick ?? "";
    for (const voterId of voters) {
      this.getSessionById(voterId)?.sendPacket(buildS2C110VoteKickAsk(targetSn, requesterNick));
    }
    return null;
  }

  /** C2S 92 (`sub_4D54B1` / `CAskBanPlayerDialog`): submit vote-kick ballot and resolve majority. */
  submitVoteKick(voter: ClientSession, targetSn: number, agree: boolean): ClientSession | null {
    if (voter.roomSn === null) return null;
    const rm = this.getRoomForSession(voter, voter.roomSn);
    if (!rm || !rm.activeVoteKick) return null;
    const vk = rm.activeVoteKick;
    if (vk.targetSn !== targetSn || !vk.voters.includes(voter.id)) return null;

    vk.votes.set(voter.id, agree);
    const total = 1 + vk.voters.length; // requester counts as 1 yes
    let yesCount = 1;
    let noCount = 0;
    for (const v of vk.votes.values()) {
      if (v) yesCount++;
      else noCount++;
    }

    if (yesCount > total / 2) {
      this.clearVoteKickTimer(rm);
      rm.activeVoteKick = null;
      const victimSlot = rm.slots.find((s) => s.charSn === vk.targetSn);
      const victim = victimSlot?.sessionId !== null && victimSlot?.sessionId !== undefined
        ? this.getSessionById(victimSlot.sessionId)
        : undefined;
      if (
        victim &&
        (this.hasSpecialKickItem(vk.targetSn, "banreflex") ||
          (victim.activeChar !== null && this.hasSpecialKickItem(victim.activeChar.sn, "banreflex")))
      ) {
        this.broadcastRoom(rm, () => buildS2C111VoteKickResult(VOTE_KICK_STATUS.BAN_REFLECT, vk.targetNick));
        return null;
      }
      if (victim) {
        this.leaveRoom(victim, SLOT_LEAVE_REASON.VOTE_KICKED);
      }
      this.broadcastRoom(rm, () => buildS2C111VoteKickResult(VOTE_KICK_STATUS.BAN_USER, vk.targetNick));
      return victim ?? null;
    }

    const maxPossibleYes = total - noCount;
    if (maxPossibleYes <= total / 2 || vk.votes.size >= vk.voters.length) {
      this.clearVoteKickTimer(rm);
      rm.activeVoteKick = null;
      const notifyIds = new Set<number>([vk.requesterSessionId, ...vk.voters]);
      for (const sid of notifyIds) {
        this.getSessionById(sid)?.sendPacket(buildS2C111VoteKickResult(VOTE_KICK_STATUS.CANNOT_BAN, vk.targetNick));
      }
    }
    return null;
  }

  // ─── Match Lifecycle & Game Modes ──────────────────────────────────────────

  startMatch(sess: ClientSession, chosenMapId?: number): boolean {
    if (sess.roomSn === null || sess.roomSlot === null) return false;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.WAITING) return false;
    if (rm.hostSlot !== sess.roomSlot) {
      sess.sendPacket(buildS2C117BanCauseNoChief());
      return false;
    }

    const occupied = rm.slots.filter((s) => s.charSn !== null);
    if (occupied.length === 0) return false;

    const hostSessionId = rm.slots[rm.hostSlot]?.sessionId ?? null;
    // Require all remote non-host players ready when >= 2 players (2P companion shares host Start)
    const unready = occupied.find(
      (s) => s.slotIndex !== rm.hostSlot && s.sessionId !== hostSessionId && !s.ready,
    );
    if (unready) {
      sess.sendPacket(buildS2C112StartStatus(START_STATUS.ALL_MUST_READY));
      return false;
    }

    if (chosenMapId === 0xffff) {
      rm.mapId = 0xffff;
    } else if (chosenMapId !== undefined && Number.isInteger(chosenMapId) && chosenMapId >= 0) {
      const maps = this.getMaps();
      if (maps.length === 0 || chosenMapId < maps.length) {
        rm.mapId = chosenMapId;
      }
    }
    if (rm.mapId === 0xffff) {
      rm.mapId = this.pickRandomMapId(rm.mode, sess.channelType);
    }

    this.clearVoteKickTimer(rm);
    rm.activeVoteKick = null;
    rm.stateFlag = ROOM_STATE_FLAG.PLAYING;
    rm.pickedItemIdxs = new Set();
    rm.itemKindByIdx = undefined;
    rm.nextDynamicItemIdx = undefined;
    rm.nextBombId = 1;
    rm.nextSyncObjId = 1;
    rm.syncObjOwners = new Map();
    rm.timebombPhase = "idle";
    rm.timebombHolderSlot = null;
    rm.bulaOwners = new Map();
    rm.npcStates = new Map();
    rm.survivalState =
      rm.mode === ROOM_MODE.SURVIVAL
        ? { livesBySlot: new Map(), killsBySlot: new Map(), scoresBySlot: new Map(), deadAtMsBySlot: new Map() }
        : undefined;
    rm.rabbitState =
      rm.mode === ROOM_MODE.RABBIT_CATCH
        ? { holderByRabbitId: new Map(), scoresBySlot: new Map(), teamScores: [0, 0] }
        : undefined;
    rm.stageClearState =
      rm.mode === ROOM_MODE.STAGE_CLEAR
        ? {
            stage: 1,
            wave: 0,
            tiles: [],
            livesUsedBySlot: new Map(),
            respawnAtMsBySlot: new Map(),
            finishReady: false,
          }
        : undefined;
    rm.kartState = rm.mode === ROOM_MODE.KART ? { progressBySlot: new Map() } : undefined;
    rm.matchStartMs = Date.now();
    rm.matchInitialized = false;
    rm.hasUnverifiedClientDeath = false;
    for (const s of rm.slots) {
      if (s.charSn !== null) {
        s.loaded = false;
        s.alive = true;
        if (rm.survivalState) {
          rm.survivalState.livesBySlot.set(s.slotIndex, this.survivalDefaultLives);
          rm.survivalState.killsBySlot.set(s.slotIndex, 0);
          rm.survivalState.scoresBySlot.set(s.slotIndex, 0);
        }
        const member = s.sessionId !== null ? this.getSessionById(s.sessionId) : undefined;
        if (member) {
          member.stage = STAGE_ID.GAME;
          member.p2pDirectPeers.clear();
        }
      } else if (rm.mode === ROOM_MODE.PRACTICE && (s.aiLevel ?? 0) > 0) {
        s.alive = true;
      }
    }

    const mapPath = resolveTwMapPath(rm.mapId, this.getMaps());
    const fxData = this.getFxGameData();
    const mapSpawnCount = getMapSpawnCount(fxData, mapPath);
    rm.itemKindByIdx = fxData ? simulateMatchItemTable(fxData, mapPath, rm.roomKey, rm.mode === ROOM_MODE.PRACTICE) : new Map();
    rm.nextDynamicItemIdx = DYNAMIC_ITEM_INDEX.START;
    const slotData = rm.slots.map((s) => {
      const ch = s.charSn !== null ? (this.store.getCharacterBySn(s.charSn) ?? null) : null;
      const cpl = ch ? this.store.getCouple(ch.sn) : null;
      const invItems = ch ? this.store.getInventory(ch.sn) : [];
      return {
        slotIndex: s.slotIndex,
        open: s.open,
        isHost: s.slotIndex === rm.hostSlot,
        char: ch,
        team: s.team,
        avatarCharId: s.avatar.charId,
        avatarColorId: s.avatar.colorId,
        readyBit: s.ready ? 1 : 0,
        coupleNick: cpl?.partner_nick ?? "",
        coupleVal: cpl?.ring_level ?? 0,
        invItems,
        aiLevel: s.aiLevel,
      };
    });

    this.broadcastRoom(rm, () => buildS2C112StartStatus(START_STATUS.STARTING));
    this.broadcastRoom(rm, () => buildS2C113MatchStart(rm, mapPath, slotData, false, mapSpawnCount));
    if (rm.mode !== ROOM_MODE.PRACTICE) {
      this.broadcastLobby(
        () =>
          buildS2C85RoomDelta(rm.roomIdx, {
            roomSn: rm.roomSn,
            stateFlag: ROOM_STATE_FLAG.PLAYING,
            mapId: rm.mapId,
          }),
        undefined,
        rm.channelEntryIndex,
      );
    }
    // CA.exe CGameStage (`sub_4D9F8A` -> `sub_4F61B4`) never sends C2S 127 on map load and blocks in `sub_4F5658`
    // until S2C 135 arrives; emit S2C 135/136/137 via `matchInitDelayMs` fallback if UDP/C2S 127 hasn't triggered it.
    this.clearRoomTimers(rm);
    const initTimer = setTimeout(() => {
      if (this.rooms.get(rm.roomSn) === rm && rm.stateFlag === ROOM_STATE_FLAG.PLAYING && !rm.matchInitialized) {
        this.broadcastMatchReady(rm);
      }
    }, this.matchInitDelayMs);
    initTimer.unref?.();
    this.roomTimers.set(rm, { initTimer });
    return true;
  }

  private broadcastMatchReady(rm: RoomState): void {
    if (rm.matchInitialized) return;
    // Resolve/expire stale endpoints while the one-shot S2C 135 snapshot is being built;
    // pin them only after that snapshot has actually been published.
    this.broadcastMatchEndpointTable(rm, (Date.now() ^ rm.roomKey) >>> 0);
    rm.matchInitialized = true;
    for (const s of rm.slots) {
      if (s.charSn !== null) {
        s.loaded = true;
        this.broadcastRoom(rm, () => buildS2C136SlotReady(s.slotIndex));
      }
    }
    // Broadcast empty load spawn ack so clients immediately enter interactive tick
    this.broadcastRoom(rm, () => PacketWriter.base(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE).u8(0));
    if (rm.mode === ROOM_MODE.SURVIVAL && rm.survivalState) {
      const mapSpawnCount = getMapSpawnCount(
        this.getFxGameData(),
        resolveTwMapPath(rm.mapId, this.getMaps()),
      );
      for (const s of rm.slots) {
        if (s.charSn !== null) {
          this.broadcastRoom(rm, () =>
            buildS2C159SurvivalScore(s.slotIndex, s.slotIndex % Math.max(1, mapSpawnCount), 0),
          );
        }
      }
    } else if (rm.mode === ROOM_MODE.STAGE_CLEAR) {
      this.broadcastRoom(rm, () => buildS2C150StageClearMapPrompt());
      this.broadcastRoom(rm, () => buildS2C182ReadyPrompt());
    }

    this.clearRoundTimer(rm);
    if (this.roundTimeSec > 0) {
      const roundTimer = setTimeout(() => {
        const cur = this.roomTimers.get(rm);
        if (cur) cur.roundTimer = undefined;
        this.handleRoundTimeout(rm);
      }, Math.max(10, Math.round(this.roundTimeSec * 1000)));
      roundTimer.unref?.();
      const curTimers = this.roomTimers.get(rm) ?? {};
      curTimers.roundTimer = roundTimer;
      this.roomTimers.set(rm, curTimers);
    }
  }

  /** S2C 135 is a one-shot CGameStage initializer; do not resend it as a live endpoint patch. */
  private broadcastMatchEndpointTable(rm: RoomState, matchSeed: number): void {
    const net = this.getNetInfo();
    const relayIpNet = ipv4ToUint32Net(net.publicIp);
    const fallbackIpHostOrder = ipv4ToUint32(net.publicIp);
    const slotEndpoints = rm.slots.map((slot) => {
      if (slot.charSn === null || slot.sessionId === null) return null;
      const member = this.getSessionById(slot.sessionId);
      let endpoint = member
        ? this.getUdpEndpoint
          ? this.getUdpEndpoint(member)
          : member.udpIp !== null && member.udpPort !== null
            ? { ipHostOrder: member.udpIp, port: member.udpPort }
            : null
        : null;
      if (
        !endpoint ||
        !Number.isInteger(endpoint.ipHostOrder) ||
        endpoint.ipHostOrder < 0 ||
        endpoint.ipHostOrder > 0xffff_ffff ||
        !Number.isInteger(endpoint.port) ||
        endpoint.port < 1 ||
        endpoint.port > 65535
      ) {
        endpoint = fallbackSlotEndpoint(fallbackIpHostOrder, net.udpRelayPort);
      }
      return endpoint;
    });
    this.broadcastRoom(rm, () =>
      buildS2C135GameInit(
        matchSeed,
        this.roundTimeSec,
        this.suddenDeathSec,
        relayIpNet,
        net.udpRelayPort,
        // CA.exe stores 1000 x relay_mode per peer and echoes the raw byte in C2S 147; its meaning is unverified.
        net.udpRelayMode ?? 0,
        slotEndpoints,
      ),
    );
  }

  private handleRoundTimeout(rm: RoomState): void {
    if (this.rooms.get(rm.roomSn) !== rm || rm.stateFlag !== ROOM_STATE_FLAG.PLAYING) return;
    if (rm.mode === ROOM_MODE.RABBIT_CATCH) {
      const [t0, t1] = rm.rabbitState?.teamScores ?? [0, 0];
      if (t0 > t1) {
        this.finalizeMatch(rm, 0);
      } else if (t1 > t0) {
        this.finalizeMatch(rm, 1);
      } else {
        this.finalizeMatch(rm, GAME_RESULT_WIN_TEAM.DRAW_SENTINEL);
      }
      return;
    }
    if (rm.mode === ROOM_MODE.STAGE_CLEAR) {
      this.finalizeMatch(rm, GAME_RESULT_WIN_TEAM.MONSTER_DEFEAT);
      return;
    }
    const occupied = rm.slots.filter(
      (s) => s.charSn !== null || (rm.mode === ROOM_MODE.PRACTICE && (s.aiLevel ?? 0) > 0),
    );
    const alive = occupied.filter((s) =>
      rm.mode === ROOM_MODE.SURVIVAL && rm.survivalState
        ? (rm.survivalState.livesBySlot.get(s.slotIndex) ?? 0) > 0
        : s.alive,
    );
    const aliveSides = new Set(alive.map((s) => this.slotSide(rm, s)));
    if (alive.length > 0 && aliveSides.size === 1) {
      const winner = alive[0]!;
      this.finalizeMatch(rm, winner.team, this.slotSide(rm, winner));
      return;
    }
    this.finalizeMatch(rm, GAME_RESULT_WIN_TEAM.DRAW_SENTINEL);
  }

  markPlayerLoaded(sess: ClientSession): void {
    if (sess.roomSn === null || sess.roomSlot === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.PLAYING) return;
    for (const s of rm.slots) {
      if (s.sessionId === sess.id && s.charSn !== null) {
        s.loaded = true;
      }
    }

    const occupied = rm.slots.filter((s) => s.charSn !== null);
    if (occupied.every((s) => s.loaded)) {
      this.broadcastMatchReady(rm);
    } else if (rm.matchInitialized) {
      for (const s of rm.slots) {
        if (s.sessionId === sess.id && s.charSn !== null) {
          this.broadcastRoom(rm, () => buildS2C136SlotReady(s.slotIndex));
        }
      }
    }
  }

  requestRelayPeer(sess: ClientSession, peerSlot: number): void {
    if (sess.role !== "channel" || sess.roomSn === null || sess.roomSlot === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.PLAYING) return;
    const ownSlot = rm.slots[sess.roomSlot];
    const targetSlot = rm.slots[peerSlot];
    if (
      !ownSlot ||
      ownSlot.sessionId !== sess.id ||
      ownSlot.charSn === null ||
      !targetSlot ||
      targetSlot.sessionId === null ||
      targetSlot.sessionId === sess.id ||
      targetSlot.charSn === null
    ) {
      return;
    }
    sess.sendPacket(buildS2C125RelayPeer(peerSlot));
  }

  /**
   * Applies a client-reported C2S 113 elimination only to a slot owned by that session.
   * Practice-room owners may also report their AI slots; remote timebomb deaths use the
   * separate server-only path below.
   */
  reportPlayerDeath(
    sess: ClientSession,
    victimSlot: number,
    opts?: {
      tx?: number;
      ty?: number;
      drops?: Array<{ row: number; col: number; itemKind: number }>;
    },
  ): void {
    if (sess.roomSn === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.PLAYING) return;
    const slot = rm.slots[victimSlot];
    if (!slot || (slot.charSn === null && !(rm.mode === ROOM_MODE.PRACTICE && (slot.aiLevel ?? 0) > 0))) return;
    const ownsVictim = slot.sessionId === sess.id;
    const ownsPracticeAi =
      rm.mode === ROOM_MODE.PRACTICE &&
      (slot.aiLevel ?? 0) > 0 &&
      rm.slots[rm.hostSlot]?.sessionId === sess.id;
    if (!ownsVictim && !ownsPracticeAi) return;
    if (!slot.alive) return;
    // This event is intentionally still relayed for gameplay visuals, but cannot be verified against server-side HP/collision.
    // Any accepted client death claim can affect elimination/lives and match outcome, so fail closed for all persistent settlement.
    rm.hasUnverifiedClientDeath = true;
    this.applyPlayerDeath(rm, sess, victimSlot, { ...opts, killerSlot: 0xff });
  }

  /** Server-generated death path (for example, the timebomb fuse); never exposed to packet handlers. */
  private reportPlayerDeathFromServer(sess: ClientSession, victimSlot: number): void {
    if (sess.roomSn === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.PLAYING) return;
    this.applyPlayerDeath(rm, sess, victimSlot);
  }

  private applyPlayerDeath(
    rm: RoomState,
    sess: ClientSession,
    victimSlot: number,
    opts?: {
      killerSlot?: number;
      tx?: number;
      ty?: number;
      drops?: Array<{ row: number; col: number; itemKind: number }>;
    },
  ): void {
    const slot = rm.slots[victimSlot];
    if (!slot || (slot.charSn === null && !(rm.mode === ROOM_MODE.PRACTICE && (slot.aiLevel ?? 0) > 0))) return;
    if (!slot.alive) return;
    const rawKiller = opts?.killerSlot;
    const killerSlot =
      rawKiller !== undefined
        ? rawKiller < rm.slots.length && rm.slots[rawKiller]?.charSn !== null
          ? rawKiller
          : 0xff
        : (sess.roomSlot ?? victimSlot);
    const tx = opts?.tx ?? 0;
    const ty = opts?.ty ?? 0;
    const drops = opts?.drops ?? [];

    if (rm.mode === ROOM_MODE.SURVIVAL && rm.survivalState) {
      const prevLives = rm.survivalState.livesBySlot.get(victimSlot) ?? this.survivalDefaultLives;
      const nextLives = Math.max(0, prevLives - 1);
      const deathAtMs = Date.now();
      rm.survivalState.livesBySlot.set(victimSlot, nextLives);
      rm.survivalState.deadAtMsBySlot.set(victimSlot, deathAtMs);
      const validKiller = killerSlot < rm.slots.length && killerSlot !== victimSlot && rm.slots[killerSlot]?.charSn !== null;
      if (validKiller) {
        rm.survivalState.killsBySlot.set(killerSlot, (rm.survivalState.killsBySlot.get(killerSlot) ?? 0) + 1);
        rm.survivalState.scoresBySlot.set(killerSlot, (rm.survivalState.scoresBySlot.get(killerSlot) ?? 0) + 1);
      }
      const killerKills = validKiller ? (rm.survivalState.killsBySlot.get(killerSlot) ?? 0) : 0;
      const killerScore = validKiller ? (rm.survivalState.scoresBySlot.get(killerSlot) ?? 0) : 0;
      const mapSpawnCount = getMapSpawnCount(
        this.getFxGameData(),
        resolveTwMapPath(rm.mapId, this.getMaps()),
      );
      const respawnSpot = victimSlot % Math.max(1, mapSpawnCount);
      const deadElapsedMs = nextLives > 0 ? Math.max(1, rm.matchStartMs ? Date.now() - rm.matchStartMs : 1) : 0;
      slot.alive = false;

      this.broadcastRoom(rm, () => buildS2C144Eliminate(victimSlot, killerSlot, tx, ty, drops));
      this.broadcastRoom(rm, () =>
        buildS2C152SurvivalAlert(victimSlot, killerSlot, nextLives, killerKills, killerScore),
      );
      this.broadcastRoom(rm, () => buildS2C159SurvivalScore(victimSlot, respawnSpot, deadElapsedMs));
      if (nextLives === 0) {
        this.broadcastRoom(rm, () => buildS2C158RebirthToGhost(victimSlot));
        this.checkAndFinalizeMatch(rm);
        if (
          rm.stateFlag === ROOM_STATE_FLAG.PLAYING &&
          rm.timebombPhase === "determined" &&
          rm.timebombHolderSlot === victimSlot
        ) {
          this.clearTimebombTimer(rm);
          rm.timebombHolderSlot = null;
          rm.timebombPhase = "determining";
          this.broadcastRoom(rm, () => buildS2C183Timebomb(TIMEBOMB_SUB_OP.DETERMINING));
        }
      }
      return;
    }

    slot.alive = false;
    if (rm.mode === ROOM_MODE.STAGE_CLEAR && rm.stageClearState) {
      rm.stageClearState.respawnAtMsBySlot.set(victimSlot, Date.now() + this.stageClearRespawnDelayMs);
    }

    this.broadcastRoom(rm, () => buildS2C144Eliminate(victimSlot, killerSlot, tx, ty, drops));
    this.checkAndFinalizeMatch(rm);
    if (
      rm.stateFlag === ROOM_STATE_FLAG.PLAYING &&
      rm.timebombPhase === "determined" &&
      rm.timebombHolderSlot === victimSlot
    ) {
      this.clearTimebombTimer(rm);
      rm.timebombHolderSlot = null;
      rm.timebombPhase = "determining";
      this.broadcastRoom(rm, () => buildS2C183Timebomb(TIMEBOMB_SUB_OP.DETERMINING));
    }
  }

  /** `C2S 144`: accept a locally owned respawn only after a server-observed death and cooldown. */
  handleRespawnEvent(sess: ClientSession, targetSlot: number): void {
    if (sess.roomSn === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.PLAYING) return;
    const slot = rm.slots[targetSlot];
    if (!slot || slot.sessionId !== sess.id || slot.charSn === null || slot.alive) return;
    const now = Date.now();

    if (rm.mode === ROOM_MODE.SURVIVAL && rm.survivalState) {
      const lives = rm.survivalState.livesBySlot.get(targetSlot) ?? 0;
      const deadAtMs = rm.survivalState.deadAtMsBySlot.get(targetSlot);
      if (lives <= 0 || deadAtMs === undefined || now - deadAtMs < this.survivalRespawnDelayMs) return;
      rm.survivalState.deadAtMsBySlot.delete(targetSlot);
      slot.alive = true;
      return;
    }

    if (rm.mode === ROOM_MODE.STAGE_CLEAR && rm.stageClearState) {
      const respawnAtMs = rm.stageClearState.respawnAtMsBySlot.get(targetSlot);
      if (respawnAtMs === undefined || now < respawnAtMs) return;
      rm.stageClearState.respawnAtMsBySlot.delete(targetSlot);
      rm.stageClearState.livesUsedBySlot.set(
        targetSlot,
        (rm.stageClearState.livesUsedBySlot.get(targetSlot) ?? 0) + 1,
      );
      slot.alive = true;
    }
  }

  /** `C2S 128` in Kart mode is client telemetry: accept only monotonic, throttled progress for an owned slot. */
  handleKartProgress(sess: ClientSession, localSlot: number, lap: number, checkpoint: number): void {
    if (sess.roomSn === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.PLAYING || rm.mode !== ROOM_MODE.KART) return;

    const ownedSlots = rm.slots.filter((s) => s.sessionId === sess.id && s.charSn !== null);
    const roomSlot =
      localSlot >= 0 && localSlot < rm.slots.length && rm.slots[localSlot]?.sessionId === sess.id
        ? localSlot
        : ownedSlots.length === 1
          ? ownedSlots[0]!.slotIndex
          : ownedSlots[localSlot]?.slotIndex;
    const slotObj = roomSlot === undefined ? undefined : rm.slots[roomSlot];
    if (!slotObj || slotObj.sessionId !== sess.id || slotObj.charSn === null) {
      this.warnUntrustedEvent(sess, `BLOCKED_KART_PROGRESS_SLOT:room=${rm.roomSn},claimed=${localSlot}`);
      return;
    }
    const maxLap = this.kartFinishLap ?? 50;
    if (!Number.isInteger(lap) || lap < 0 || lap > maxLap || !Number.isInteger(checkpoint) || checkpoint < 0 || checkpoint > 255) {
      this.warnUntrustedEvent(sess, `BLOCKED_KART_PROGRESS_RANGE:room=${rm.roomSn},lap=${lap},checkpoint=${checkpoint}`);
      return;
    }

    const ks = rm.kartState ??= { progressBySlot: new Map() };
    const previous = ks.progressBySlot.get(roomSlot);
    const now = Date.now();
    if (previous) {
      if (now - previous.updatedAtMs < this.kartMinProgressIntervalMs) {
        this.warnUntrustedEvent(sess, `BLOCKED_KART_PROGRESS_RATE:room=${rm.roomSn},slot=${roomSlot}`);
        return;
      }
      const regressed = lap < previous.lap || (lap === previous.lap && checkpoint < previous.checkpoint);
      const jumped = lap > previous.lap + 1;
      if (regressed || jumped || (lap === previous.lap && checkpoint === previous.checkpoint)) {
        this.warnUntrustedEvent(sess, `BLOCKED_KART_PROGRESS_SEQUENCE:room=${rm.roomSn},slot=${roomSlot}`);
        return;
      }
    } else if (lap > 1) {
      this.warnUntrustedEvent(sess, `BLOCKED_KART_PROGRESS_INITIAL_LAP:room=${rm.roomSn},slot=${roomSlot},lap=${lap}`);
      return;
    }

    ks.progressBySlot.set(roomSlot, { lap, checkpoint, updatedAtMs: now, rank: 1 });
    const ranked = rm.slots
      .filter((s) => s.charSn !== null)
      .map((s) => {
        const p = ks.progressBySlot.get(s.slotIndex) ?? { lap: 0, checkpoint: 0, updatedAtMs: Number.MAX_SAFE_INTEGER, rank: 1 };
        return { slotIndex: s.slotIndex, ...p };
      })
      .sort((a, b) => b.lap - a.lap || b.checkpoint - a.checkpoint || a.updatedAtMs - b.updatedAtMs || a.slotIndex - b.slotIndex);

    const slotStates: Array<{ val: number; sub: number }> = Array.from({ length: 8 }, () => ({ val: 0, sub: 0 }));
    for (let i = 0; i < ranked.length; i++) {
      const current = ranked[i]!;
      const progress = ks.progressBySlot.get(current.slotIndex);
      if (progress) progress.rank = i + 1;
      slotStates[current.slotIndex] = { val: i + 1, sub: current.lap };
    }
    this.broadcastRoom(rm, () => buildS2C164HurryUpSync(0, slotStates));
  }

  /** C2S 127 is not a free Kart finish; finishes are disabled without an explicitly configured lap target. */
  handleKartFinish(sess: ClientSession, claimedSlot: number): boolean {
    if (sess.roomSn === null) return false;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.PLAYING || rm.mode !== ROOM_MODE.KART) return false;
    const ownedSlots = rm.slots.filter((candidate) => candidate.sessionId === sess.id && candidate.charSn !== null);
    const roomSlot =
      claimedSlot >= 0 && claimedSlot < rm.slots.length && rm.slots[claimedSlot]?.sessionId === sess.id
        ? claimedSlot
        : ownedSlots.length === 1
          ? ownedSlots[0]!.slotIndex
          : ownedSlots[claimedSlot]?.slotIndex;
    const slot = roomSlot === undefined ? undefined : rm.slots[roomSlot];
    if (roomSlot === undefined || !slot || slot.sessionId !== sess.id || slot.charSn === null) {
      this.warnUntrustedEvent(sess, `BLOCKED_KART_FINISH_SLOT:room=${rm.roomSn},claimed=${claimedSlot}`);
      return false;
    }
    const finishLap = this.kartFinishLap;
    const progress = rm.kartState?.progressBySlot.get(roomSlot);
    const minimumDurationMs = finishLap === null ? Number.POSITIVE_INFINITY : finishLap * this.kartMinProgressIntervalMs;
    const elapsedMs = rm.matchStartMs === null ? 0 : Date.now() - rm.matchStartMs;
    if (finishLap === null || !progress || progress.lap < finishLap || elapsedMs < minimumDurationMs) {
      this.warnUntrustedEvent(sess, `BLOCKED_KART_EARLY_FINISH:room=${rm.roomSn},slot=${claimedSlot}`);
      return false;
    }
    const leader = rm.slots
      .filter((candidate) => candidate.charSn !== null)
      .map((candidate) => ({ slot: candidate, progress: rm.kartState?.progressBySlot.get(candidate.slotIndex) }))
      .sort((a, b) => (b.progress?.lap ?? 0) - (a.progress?.lap ?? 0) || (b.progress?.checkpoint ?? 0) - (a.progress?.checkpoint ?? 0))[0];
    if (!leader || !leader.progress || leader.progress.lap < finishLap) {
      this.warnUntrustedEvent(sess, `BLOCKED_KART_NO_SERVER_LEADER:room=${rm.roomSn}`);
      return false;
    }
    this.forceEndMatch(rm, leader.slot.team);
    return true;
  }

  handleStageClearMapInfo(
    sess: ClientSession,
    s1: number,
    s2: number,
    tiles: Array<{ row: number; col: number }>,
  ): void {
    if (sess.roomSn === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.PLAYING || rm.mode !== ROOM_MODE.STAGE_CLEAR) return;
    if (sess.roomSlot !== rm.hostSlot || !rm.stageClearState || tiles.length > 256 || tiles.some((t) => t.row < 0 || t.row >= TILE_BOARD_ROWS || t.col < 0 || t.col >= TILE_BOARD_COLS)) {
      this.warnUntrustedEvent(sess, `BLOCKED_STAGE_CLEAR_MAP_SYNC:room=${rm.roomSn}`);
      return;
    }
    rm.stageClearState.tiles = tiles.map((tile) => ({ ...tile }));
    this.broadcastRoom(rm, () => buildS2C165NpcScriptEvent(sess.roomSlot!, s1, s2));
  }

  /**
   * C2S 128 StageClear currently carries a client assertion, not a server-verifiable objective result.
   * Keep the mode closed rather than inventing a wave sequence or allowing the host to mint progress.
   */
  handleStageClearProgress(sess: ClientSession, action: number, _param1: number, _param2: number): void {
    if (sess.roomSn === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.PLAYING || rm.mode !== ROOM_MODE.STAGE_CLEAR) return;
    this.warnUntrustedEvent(sess, `BLOCKED_UNVERIFIED_STAGE_CLEAR_WAVE:room=${rm.roomSn},action=${action}`, 2);
  }

  handleStageClearState(sess: ClientSession, subOp: number, _val: number, isReadyStage130: boolean): void {
    if (sess.roomSn === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.PLAYING || rm.mode !== ROOM_MODE.STAGE_CLEAR || !rm.stageClearState) return;
    const callerSlot = sess.roomSlot;
    const slot = callerSlot === null ? undefined : rm.slots[callerSlot];
    if (callerSlot === null || !slot || slot.sessionId !== sess.id || slot.charSn === null) return;

    if (!isReadyStage130) {
      const respawnAtMs = rm.stageClearState.respawnAtMsBySlot.get(callerSlot);
      if (slot.alive || respawnAtMs === undefined || Date.now() < respawnAtMs) {
        this.warnUntrustedEvent(sess, `BLOCKED_STAGE_CLEAR_RESPAWN:room=${rm.roomSn},slot=${callerSlot}`);
        return;
      }
      rm.stageClearState.respawnAtMsBySlot.delete(callerSlot);
      rm.stageClearState.livesUsedBySlot.set(
        callerSlot,
        (rm.stageClearState.livesUsedBySlot.get(callerSlot) ?? 0) + 1,
      );
      slot.alive = true;
      this.broadcastRoom(rm, () => buildS2C160StageClearResurrect(callerSlot, subOp, this.stageClearRespawnDelayMs));
      return;
    }

    // CA.exe `sub_4F574C` (`S2C 166`) sends `C2S 130(1)` as a substage load-ready ACK.
    // Value zero is never a client-authorized match finish.
    if (subOp !== 1) {
      this.warnUntrustedEvent(sess, `BLOCKED_STAGE_CLEAR_READY_CODE:room=${rm.roomSn},value=${subOp}`);
      return;
    }
    for (const owned of rm.slots) {
      if (owned.sessionId === sess.id && owned.charSn !== null && !owned.loaded) {
        owned.loaded = true;
        this.broadcastRoom(rm, () => buildS2C136SlotReady(owned.slotIndex));
      }
    }
    const occupied = rm.slots.filter((s) => s.charSn !== null);
    if (occupied.length > 0 && occupied.every((s) => s.loaded)) {
      this.broadcastRoom(rm, () => PacketWriter.base(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE).u8(0));
    }
  }

  /**
   * Validate/charge a rescue synchronously, then return its state-update callback. The game handler
   * broadcasts the matching S2C 144 event before invoking the callback, preserving native packet order.
   */
  prepareRescueEvent(
    sess: ClientSession,
    subOp: number,
    targetSlot: number,
    gx: number,
    gy: number,
    itemId = 0,
    rescuerSlotOverride?: number,
  ): (() => void) | null {
    if (sess.roomSn === null) return null;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.PLAYING) return null;
    const target = rm.slots[targetSlot];
    if (!target || target.charSn === null) return null;

    const rescuerSlot = rescuerSlotOverride ?? sess.roomSlot ?? targetSlot;
    const rescuer = rm.slots[rescuerSlot];
    if (!rescuer || rescuer.sessionId !== sess.id || rescuer.charSn === null) return null;
    if (rescuerSlot === targetSlot || target.alive) return null;

    if (subOp === GAME_EVENT_SUB_OP.COUPLE_NEEDLE) {
      if (itemId <= 0) return null;
      const couple = this.store.getCouple(rescuer.charSn);
      if (!couple || couple.partner_sn !== target.charSn) return null;
      if (!this.store.consumeItemByItemId(rescuer.charSn, itemId)) return null;
    } else if (subOp === GAME_EVENT_SUB_OP.RESCUE_COIN) {
      if (rm.mode !== ROOM_MODE.STAGE_CLEAR) return null;
      if (itemId > 0 && !this.store.consumeItemByItemId(rescuer.charSn, itemId)) return null;
    } else if (
      (subOp !== GAME_EVENT_SUB_OP.RESCUE_TEAMMATE && subOp !== GAME_EVENT_SUB_OP.RESCUE_BUBBLE) ||
      rm.mode !== ROOM_MODE.STAGE_CLEAR
    ) {
      return null;
    }

    return () => {
      if (subOp === GAME_EVENT_SUB_OP.RESCUE_COIN || subOp === GAME_EVENT_SUB_OP.COUPLE_NEEDLE) {
        target.alive = true;
        rm.stageClearState?.respawnAtMsBySlot.delete(targetSlot);
        if (rm.mode === ROOM_MODE.STAGE_CLEAR || subOp === GAME_EVENT_SUB_OP.RESCUE_COIN) {
          this.broadcastRoom(rm, () => buildS2C160StageClearResurrect(targetSlot, 1, this.stageClearRespawnDelayMs));
        }
        return;
      }

      if (rm.mode === ROOM_MODE.STAGE_CLEAR) {
        target.alive = true;
        rm.stageClearState?.respawnAtMsBySlot.delete(targetSlot);
        this.broadcastRoom(rm, () => buildS2C161StageClearRescue(rescuerSlot, targetSlot, gx, gy, this.stageClearRespawnDelayMs));
      }
    };
  }

  handleRabbitAction(
    sess: ClientSession,
    subOp: number,
    objId: number,
    val1: number,
    gx: number,
    gy: number,
  ): void {
    if (sess.roomSn === null || sess.roomSlot === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.PLAYING || rm.mode !== ROOM_MODE.RABBIT_CATCH) return;
    const callerSlot = sess.roomSlot;
    const slotObj = rm.slots[callerSlot];
    if (!slotObj || slotObj.sessionId !== sess.id || slotObj.charSn === null) return;
    if (!Number.isInteger(objId) || objId <= 0 || objId > 0xffff) {
      this.warnUntrustedEvent(sess, `BLOCKED_RABBIT_OBJECT_ID:room=${rm.roomSn},id=${objId}`);
      return;
    }
    const st = (rm.rabbitState ??= { holderByRabbitId: new Map(), scoresBySlot: new Map(), teamScores: [0, 0] });
    const teamId = slotObj.team & 1;

    switch (subOp) {
      case RABBIT_CATCH_SUB_OP.CATCH: {
        if (val1 === 0xffff || val1 === 0xffffffff || val1 < 0) {
          st.holderByRabbitId.delete(objId);
          this.broadcastRoom(rm, () => buildS2C149NpcAction(objId, 2, gx, gy));
          return;
        }
        // C2S 119 has no server-issued rabbit/entity proof. Keep only bounded cosmetic ownership; never score a claim.
        if (
          !st.holderByRabbitId.has(objId) &&
          st.holderByRabbitId.size >= this.maxUnverifiedRabbitIdsPerRoom
        ) {
          this.warnUntrustedEvent(sess, `BLOCKED_RABBIT_TRACKING_CAP:room=${rm.roomSn}`);
          return;
        }
        st.holderByRabbitId.set(objId, callerSlot);
        this.broadcastRoom(rm, () => buildS2C149NpcAction(objId, RABBIT_CATCH_SUB_OP.CATCH, gx, gy));
        this.broadcastRoom(rm, () => buildS2C155RabbitCatchScores(callerSlot, st.teamScores[teamId] ?? 0, subOp, teamId, st.scoresBySlot.get(callerSlot) ?? 0));
        return;
      }
      case RABBIT_CATCH_SUB_OP.HOP:
      case RABBIT_CATCH_SUB_OP.STEER: {
        this.broadcastRoom(rm, () => buildS2C149NpcAction(objId, subOp, gx, gy));
        return;
      }
      case RABBIT_CATCH_SUB_OP.DESPAWN: {
        st.holderByRabbitId.delete(objId);
        this.broadcastRoom(rm, () => buildS2C149NpcAction(objId, 2, gx, gy));
        return;
      }
      case RABBIT_CATCH_SUB_OP.GOAL: {
        if (st.holderByRabbitId.get(objId) !== callerSlot) {
          this.warnUntrustedEvent(sess, `BLOCKED_UNOWNED_RABBIT_GOAL:room=${rm.roomSn},id=${objId}`);
          return;
        }
        st.holderByRabbitId.delete(objId);
        // Score remains server-owned and unchanged until rabbit spawn/goal events can be authenticated.
        this.broadcastRoom(rm, () => buildS2C149NpcAction(objId, subOp, gx, gy));
        this.broadcastRoom(rm, () => buildS2C155RabbitCatchScores(callerSlot, st.teamScores[teamId] ?? 0, subOp, teamId, st.scoresBySlot.get(callerSlot) ?? 0));
        return;
      }
      default:
        return;
    }
  }

  handleNpcAction(
    sess: ClientSession,
    objId: number,
    state: number,
    x: number,
    y: number,
    scriptP1?: number,
    scriptP2?: number,
  ): void {
    if (sess.roomSn === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || !this.authorizeNpcEvent(sess, "npc-action")) return;
    if (
      !Number.isInteger(objId) || objId < 0 || objId > 0xffff ||
      !Number.isInteger(state) || state < 0 || state > 0xff ||
      !Number.isInteger(x) || x < 0 || x > 0xffff ||
      !Number.isInteger(y) || y < 0 || y > 0xffff
    ) {
      this.warnUntrustedEvent(sess, `BLOCKED_NPC_ACTION_RANGE:room=${rm.roomSn}`);
      return;
    }
    if (!rm.npcStates) rm.npcStates = new Map();
    if (rm.npcStates.has(objId) || rm.npcStates.size < 256) {
      rm.npcStates.set(objId, { state, x, y });
    }
    this.broadcastRoom(rm, () => buildS2C149NpcAction(objId, state, x, y));
    if (scriptP1 !== undefined && scriptP2 !== undefined) {
      this.broadcastRoom(rm, () => buildS2C165NpcScriptEvent(sess.roomSlot ?? 0, scriptP1, scriptP2));
    }
  }

  private scheduleTimebombFuse(rm: RoomState): void {
    this.clearTimebombTimer(rm);
    if (this.timebombFuseMs <= 0) return;
    const fuseTimer = setTimeout(() => {
      const cur = this.roomTimers.get(rm);
      if (cur) cur.timebombTimer = undefined;
      if (
        this.rooms.get(rm.roomSn) !== rm ||
        rm.stateFlag !== ROOM_STATE_FLAG.PLAYING ||
        rm.timebombPhase !== "determined" ||
        rm.timebombHolderSlot === null ||
        rm.timebombHolderSlot === undefined
      ) {
        return;
      }
      const holderSlot: number = rm.timebombHolderSlot;
      const slot = rm.slots[holderSlot];
      const holderSess = slot?.sessionId !== null && slot?.sessionId !== undefined
        ? this.getSessionById(slot.sessionId)
        : undefined;
      const hostSid = rm.slots[rm.hostSlot]?.sessionId;
      const fallbackSid = rm.slots.find((s) => s.sessionId !== null)?.sessionId;
      const actorSess =
        holderSess ??
        (hostSid !== null && hostSid !== undefined ? this.getSessionById(hostSid) : undefined) ??
        (fallbackSid !== null && fallbackSid !== undefined ? this.getSessionById(fallbackSid) : undefined);

      if (slot && slot.alive && actorSess) {
        this.reportPlayerDeathFromServer(actorSess, holderSlot);
        if (
          this.rooms.get(rm.roomSn) === rm &&
          rm.stateFlag === ROOM_STATE_FLAG.PLAYING &&
          rm.timebombPhase === "determined"
        ) {
          rm.timebombHolderSlot = null;
          rm.timebombPhase = "determining";
          this.broadcastRoom(rm, () => buildS2C183Timebomb(TIMEBOMB_SUB_OP.DETERMINING));
        }
        return;
      }
      rm.timebombHolderSlot = null;
      rm.timebombPhase = "determining";
      this.broadcastRoom(rm, () => buildS2C183Timebomb(TIMEBOMB_SUB_OP.DETERMINING));
    }, this.timebombFuseMs);
    fuseTimer.unref?.();
    const curTimers = this.roomTimers.get(rm) ?? {};
    curTimers.timebombTimer = fuseTimer;
    this.roomTimers.set(rm, curTimers);
  }

  /**
   * Timebomb FSM (`CTimebombComponent` `C2S 146` -> `PTimebombServer` `S2C 183`):
   *  - subOp 1 (`CTimebombNondetermined` 20s): idle -> determining (`S2C 183(1)`)
   *  - subOp 2 (`CTimebombDetermining` 3s): determining -> determined (`S2C 183(2, holderSlot)`)
   *  - subOp 3 (`u8 targetSlot`) / 5 (`u32 targetSlot`): transfer holder (`S2C 183(3, targetSlot)`)
   *  - subOp 4 (`sub_50AA67`/`50B7D0` blast/gone): determined -> determining (`S2C 183(1)`)
   */
  handleTimebombEvent(sess: ClientSession, subOp: number, targetSlot?: number): void {
    if (sess.roomSn === null) return;
    const rm = this.getRoomForSession(sess, sess.roomSn);
    if (!rm || rm.stateFlag !== ROOM_STATE_FLAG.PLAYING || rm.mode !== ROOM_MODE.TIMEBOMB) return;

    const aliveSlots = rm.slots.filter((s) => s.charSn !== null && s.alive);
    if (aliveSlots.length === 0 || !aliveSlots.some((s) => s.sessionId === sess.id)) return;

    const phase = rm.timebombPhase ?? "idle";
    switch (subOp) {
      case TIMEBOMB_SUB_OP.DETERMINING: {
        if (phase !== "idle") return;
        this.clearTimebombTimer(rm);
        rm.timebombPhase = "determining";
        rm.timebombHolderSlot = null;
        this.broadcastRoom(rm, () => buildS2C183Timebomb(TIMEBOMB_SUB_OP.DETERMINING));
        return;
      }
      case TIMEBOMB_SUB_OP.SET_HOLDER_2: {
        if (phase !== "determining") return;
        const picked = aliveSlots[randomInt(aliveSlots.length)]!.slotIndex;
        rm.timebombPhase = "determined";
        rm.timebombHolderSlot = picked;
        this.broadcastRoom(rm, () => buildS2C183Timebomb(TIMEBOMB_SUB_OP.SET_HOLDER_2, picked));
        this.scheduleTimebombFuse(rm);
        return;
      }
      case TIMEBOMB_SUB_OP.PASS_HOLDER:
      case TIMEBOMB_SUB_OP.PASS_HOLDER_U32: {
        if (phase !== "determined" || targetSlot === undefined) return;
        const target = rm.slots[targetSlot];
        if (!target || target.charSn === null || !target.alive) return;
        if (rm.timebombHolderSlot === targetSlot) return;
        rm.timebombHolderSlot = targetSlot;
        this.broadcastRoom(rm, () => buildS2C183Timebomb(TIMEBOMB_SUB_OP.PASS_HOLDER, targetSlot));
        this.scheduleTimebombFuse(rm);
        return;
      }
      case TIMEBOMB_SUB_OP.BLAST_EXPIRED: {
        if (phase !== "determined") return;
        this.clearTimebombTimer(rm);
        rm.timebombPhase = "determining";
        rm.timebombHolderSlot = null;
        this.broadcastRoom(rm, () => buildS2C183Timebomb(TIMEBOMB_SUB_OP.DETERMINING));
        return;
      }
      default:
        return;
    }
  }

  forceEndMatch(rm: RoomState, winTeam = 0): void {
    if (rm.stateFlag !== ROOM_STATE_FLAG.PLAYING) return;
    this.finalizeMatch(rm, winTeam);
  }

  private checkAndFinalizeMatch(rm: RoomState): void {
    if (rm.stateFlag !== ROOM_STATE_FLAG.PLAYING) return;
    const occupied = rm.slots.filter(
      (s) => s.charSn !== null || (rm.mode === ROOM_MODE.PRACTICE && (s.aiLevel ?? 0) > 0),
    );
    if (occupied.length <= 1) {
      // Single-player test / Monster (StageClear mode 14) room: end when explicitly triggered or solo player died
      if (occupied.length === 1 && !occupied[0]!.alive) {
        this.finalizeMatch(
          rm,
          rm.mode === ROOM_MODE.STAGE_CLEAR ? GAME_RESULT_WIN_TEAM.MONSTER_DEFEAT : occupied[0]!.team,
        );
      }
      return;
    }

    const alive = occupied.filter((s) =>
      rm.mode === ROOM_MODE.SURVIVAL && rm.survivalState
        ? (rm.survivalState.livesBySlot.get(s.slotIndex) ?? 0) > 0
        : s.alive,
    );
    if (rm.mode === ROOM_MODE.STAGE_CLEAR) {
      if (alive.length === 0) {
        this.finalizeMatch(rm, GAME_RESULT_WIN_TEAM.MONSTER_DEFEAT);
      }
      return;
    }
    if (rm.mode === ROOM_MODE.CAPTAIN) {
      const captains = occupied.filter((s) => this.isCaptainSlot(rm, s));
      if (captains.length >= 2) {
        const deadCaptains = captains.filter((s) => !s.alive);
        if (deadCaptains.length > 0) {
          const aliveCaptains = captains.filter((s) => s.alive);
          if (aliveCaptains.length === 0) {
            this.finalizeMatch(rm, GAME_RESULT_WIN_TEAM.DRAW_SENTINEL);
          } else if (aliveCaptains.length === 1) {
            const winCap = aliveCaptains[0]!;
            this.finalizeMatch(rm, winCap.team, this.slotSide(rm, winCap));
          }
          return;
        }
      }
    }
    const aliveSides = new Set(alive.map((s) => this.slotSide(rm, s)));
    if (alive.length === 0) {
      this.finalizeMatch(rm, GAME_RESULT_WIN_TEAM.DRAW_SENTINEL);
    } else if (aliveSides.size <= 1) {
      const winner = alive[0]!;
      this.finalizeMatch(rm, winner.team, this.slotSide(rm, winner));
    }
  }

  /** Allocate an unused nonzero u16 SyncGameObject ID (`C2S 136 -> S2C 175`). */
  allocateSyncObjId(rm: RoomState): number | null {
    const owners = rm.syncObjOwners ?? new Map<number, number>();
    let candidate = (rm.nextSyncObjId ?? 1) & 0xffff || 1;
    for (let scanned = 0; scanned < 0xffff; scanned++) {
      const id = candidate;
      candidate = id >= 0xffff ? 1 : id + 1;
      if (owners.has(id)) continue;
      rm.nextSyncObjId = candidate;
      return id;
    }
    return null;
  }

  /**
   * Reserve dynamic item indices atomically for runtime spawns (`C2S 131/132/133 -> S2C 151/170/180`).
   * Live entries are never overwritten on wrap; only an unused index or one whose pickup claim was
   * accepted by this server may be recycled. That claim is still client-reported, not position proof.
   * Returning null leaves both maps and the cursor unchanged.
   */
  allocateDynamicItemIdxs(rm: RoomState, itemKinds: readonly number[]): number[] | null {
    if (itemKinds.length === 0) return [];

    const itemKindByIdx = rm.itemKindByIdx ?? new Map<number, number>();
    const pickedItemIdxs = rm.pickedItemIdxs ?? new Set<number>();
    const capacity = DYNAMIC_ITEM_INDEX.END - DYNAMIC_ITEM_INDEX.START;
    if (itemKinds.length > capacity) return null;

    let candidate = rm.nextDynamicItemIdx ?? DYNAMIC_ITEM_INDEX.START;
    if (
      !Number.isInteger(candidate) ||
      candidate < DYNAMIC_ITEM_INDEX.START ||
      candidate >= DYNAMIC_ITEM_INDEX.END
    ) {
      candidate = DYNAMIC_ITEM_INDEX.START;
    }

    const indices: number[] = [];
    for (let scanned = 0; scanned < capacity && indices.length < itemKinds.length; scanned++) {
      const wireIdx = candidate;
      candidate = wireIdx + 1 >= DYNAMIC_ITEM_INDEX.END ? DYNAMIC_ITEM_INDEX.START : wireIdx + 1;
      if (itemKindByIdx.has(wireIdx) && !pickedItemIdxs.has(wireIdx)) continue;
      indices.push(wireIdx);
    }
    if (indices.length !== itemKinds.length) return null;

    for (let i = 0; i < indices.length; i++) {
      const wireIdx = indices[i]!;
      itemKindByIdx.set(wireIdx, itemKinds[i]! & 0xff);
      pickedItemIdxs.delete(wireIdx);
    }
    rm.itemKindByIdx = itemKindByIdx;
    rm.pickedItemIdxs = pickedItemIdxs;
    rm.nextDynamicItemIdx = candidate;
    return indices;
  }

  /** Allocate one dynamic item index, or null when every wire index still has a live item. */
  allocateDynamicItemIdx(rm: RoomState, itemKind: number): number | null {
    return this.allocateDynamicItemIdxs(rm, [itemKind])?.[0] ?? null;
  }

  private finalizeMatch(rm: RoomState, winTeam: number, winSide?: number): void {
    const durationMs = rm.matchStartMs ? Math.max(0, Date.now() - rm.matchStartMs) : 0;
    const hasUnverifiedClientDeath = rm.hasUnverifiedClientDeath;
    rm.stateFlag = ROOM_STATE_FLAG.WAITING;
    rm.matchStartMs = null;
    rm.matchInitialized = false;
    const udpSessionIds = new Set(rm.slots.map((slot) => slot.sessionId).filter((id): id is number => id !== null));
    for (const sessionId of udpSessionIds) this.evictUdpSession?.(sessionId);
    rm.pickedItemIdxs = undefined;
    rm.itemKindByIdx = undefined;
    rm.nextDynamicItemIdx = undefined;
    rm.syncObjOwners = undefined;
    rm.timebombPhase = "idle";
    rm.timebombHolderSlot = null;
    rm.bulaOwners = undefined;
    rm.npcStates = undefined;
    rm.survivalState = undefined;
    rm.rabbitState = undefined;
    rm.stageClearState = undefined;
    rm.kartState = undefined;
    rm.hasUnverifiedClientDeath = false;
    rm.nextSyncObjId = 1;

    const slotResults: MatchEndSlotResult[] = [];
    const historyPlayers: Array<{ slot: number; charId: string; outcome: string }> = [];

    const isDraw = winTeam === GAME_RESULT_WIN_TEAM.DRAW_SENTINEL;

    for (const s of rm.slots) {
      const isWinner = !isDraw && (winSide !== undefined ? this.slotSide(rm, s) === winSide : s.team === winTeam);
      if (s.charSn === null) {
        if (rm.mode === ROOM_MODE.PRACTICE && (s.aiLevel ?? 0) > 0) {
          s.alive = true;
          const aiOutcome = isDraw
            ? GAME_RESULT_OUTCOME.DRAW
            : isWinner
              ? GAME_RESULT_OUTCOME.WIN
              : GAME_RESULT_OUTCOME.LOSE;
          slotResults.push({ slot: s.slotIndex, type: GAME_RESULT_SLOT_TYPE.AI, outcome: aiOutcome });
        } else {
          slotResults.push({ slot: s.slotIndex, type: GAME_RESULT_SLOT_TYPE.EMPTY });
        }
        continue;
      }

      const outcome: "win" | "draw" | "loss" = isDraw ? "draw" : isWinner ? "win" : "loss";
      const rewards = this.economy.matchRewards;
      const deltaLucci = hasUnverifiedClientDeath
        ? 0
        : outcome === "win"
          ? rewards.winLucci
          : outcome === "draw"
            ? rewards.drawLucci
            : rewards.lossLucci;
      const deltaExp = hasUnverifiedClientDeath
        ? 0
        : outcome === "win"
          ? rewards.winExp
          : outcome === "draw"
            ? rewards.drawExp
            : rewards.lossExp;
      const prevGrade = this.store.getCharacterBySn(s.charSn)?.rank_flag ?? 0;
      const updated = hasUnverifiedClientDeath
        ? this.store.getCharacterBySn(s.charSn)
        : this.store.recordMatchResult(s.charSn, outcome, deltaLucci, deltaExp);
      if (updated && !hasUnverifiedClientDeath) {
        historyPlayers.push({ slot: s.slotIndex, charId: updated.char_id, outcome });
      }

      const member = s.sessionId !== null ? this.getSessionById(s.sessionId) : undefined;
      if (member && updated) {
        member.updateCachedChar(updated);
        if (!hasUnverifiedClientDeath && updated.rank_flag !== prevGrade) {
          member.queueRankNotice({
            charId: updated.char_id,
            newGrade: updated.rank_flag,
            prevGrade,
            delta: updated.rank_flag - prevGrade,
            direction: updated.rank_flag > prevGrade ? 1 : -1,
          });
        }
      }

      const captainFlag = rm.mode === ROOM_MODE.CAPTAIN && this.isCaptainSlot(rm, s) ? 1 : 0;
      const hostSessionId = rm.slots[rm.hostSlot]?.sessionId ?? null;
      const isHost = s.slotIndex === rm.hostSlot;
      const isHost2P = hostSessionId !== null && s.sessionId === hostSessionId;
      s.ready = isHost || isHost2P;
      syncAvatarFlags(s, isHost, !isHost && s.ready ? 1 : 0);
      s.loaded = false;
      s.alive = true;

      slotResults.push({
        slot: s.slotIndex,
        type: GAME_RESULT_SLOT_TYPE.HUMAN,
        sn: s.charSn,
        outcome:
          outcome === "win"
            ? GAME_RESULT_OUTCOME.WIN
            : outcome === "loss"
              ? GAME_RESULT_OUTCOME.LOSE
              : GAME_RESULT_OUTCOME.DRAW,
        wp: 0,
        grade: Math.min(6, updated?.rank_flag ?? 0),
        exp: deltaExp,
        expBarPct: Math.min(999, Math.floor((((updated?.exp ?? deltaExp) % this.economy.expPerLevel) * 999) / this.economy.expPerLevel)),
        guildPt: 0,
        bonusFlags: 0,
        expBonusCheck: 0,
        lucci: deltaLucci,
        captainFlag,
        niceBanner: GAME_RESULT_NICE_BANNER.NONE,
      });
    }

    if (!hasUnverifiedClientDeath) {
      this.store.recordMatchHistory(
        rm.mapId,
        rm.mode,
        isDraw ? GAME_RESULT_WIN_TEAM.DRAW_SENTINEL : winTeam,
        durationMs,
        historyPlayers,
      );
    }
    this.broadcastRoom(rm, () =>
      buildS2C148MatchEnd(0, isDraw ? GAME_RESULT_WIN_TEAM.DRAW_ZERO : winTeam, slotResults, rm.mode),
    );
    if (rm.mode !== ROOM_MODE.PRACTICE) {
      this.broadcastLobby(
        () => buildS2C85RoomDelta(rm.roomIdx, { roomSn: rm.roomSn, stateFlag: ROOM_STATE_FLAG.WAITING }),
        undefined,
        rm.channelEntryIndex,
      );
    }

    // CA.exe CGameStage::sub_4F672F case 153 (`sub_4F2D1A`): S2C 153 transitions back to stage 19 (Practice) or 12 (Prepare)
    this.clearRoomTimers(rm);
    const sendReturn = () => {
      if (this.rooms.get(rm.roomSn) !== rm || rm.stateFlag !== ROOM_STATE_FLAG.WAITING) return;
      const returnType =
        rm.mode === ROOM_MODE.PRACTICE ? MATCH_RETURN_TYPE.PREPARE_PRACTICE : MATCH_RETURN_TYPE.PREPARE;
      for (const s of rm.slots) {
        if (s.sessionId === null) continue;
        const member = this.getSessionById(s.sessionId);
        if (member && member.roomSn === rm.roomSn && member.stage === STAGE_ID.GAME) {
          member.stage = rm.mode === ROOM_MODE.PRACTICE ? STAGE_ID.PREPARE_PRACTICE : STAGE_ID.PREPARE;
        }
      }
      this.broadcastRoom(rm, () => buildS2C153MatchReturn(returnType, rm.mannerFlag ? 1 : 0));
      this.syncHostIdleTimer(rm);
    };
    if (this.matchReturnDelayMs <= 0) {
      sendReturn();
    } else {
      const returnTimer = setTimeout(sendReturn, this.matchReturnDelayMs);
      returnTimer.unref?.();
      this.roomTimers.set(rm, { returnTimer });
    }
  }

  /** `C2S 104` (`CAdminPopupDlg`): GM closes/evicts a room, notifies members via `S2C 184`, and returns them to Lobby. */
  adminCloseRoom(rm: RoomState, msgCode: number): ClientSession[] {
    const members: ClientSession[] = [];
    const seen = new Set<number>();
    for (const s of rm.slots) {
      if (s.sessionId === null || seen.has(s.sessionId)) continue;
      seen.add(s.sessionId);
      const member = this.getSessionById(s.sessionId);
      if (member) members.push(member);
    }
    this.clearRoomTimers(rm);
    for (const member of members) {
      member.sendPacket(buildS2C184AdminControlRoom(msgCode));
      this.leaveRoom(member, SLOT_LEAVE_REASON.KICKED);
    }
    if (this.rooms.has(rm.roomSn)) {
      this.rooms.delete(rm.roomSn);
      this.byIdx.delete(rm.roomIdx);
      this.usedIdx.delete(rm.roomIdx);
      if (rm.mode !== ROOM_MODE.PRACTICE) {
        this.broadcastLobby(() => buildS2C86RoomRemoved(rm.roomIdx, rm.roomSn), undefined, rm.channelEntryIndex);
      }
    }
    return members;
  }
}
