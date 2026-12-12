import { DEFAULT_TW_MAP_ID } from "../../protocol/fxidx.ts";
import {
  ADMIN_ROOM_ACTION,
  ADMIN_ROOM_MSG,
  AUTH_FLAG_MASK,
  C2S_OP,
  CHANNEL_TYPE,
  CREATE_ROOM_RESULT,
  JOIN_ROOM_RESULT,
  PRACTICE_CREATE_RESULT,
  QUICK_JOIN_RESULT,
  ROOM_INVITE_KIND,
  ROOM_MODE,
  ROOM_STATE_FLAG,
  SLOT_LEAVE_REASON,
  STAGE_ID,
  WHISPER_ERR,
} from "../../protocol/opcodes.ts";
import type { PacketReader } from "../../protocol/packet.ts";
import {
  buildS2C19EnterSuccess,
  buildS2C21Chat,
  buildS2C23Whisper,
  buildS2C24WhisperError,
  buildS2C25RoomInvite,
  buildS2C49System,
  buildS2C77Speaker,
  buildS2C79CreateRoomResult,
  buildS2C80JoinRoomResult,
  buildS2C81QuickJoinResult,
  buildS2C83RoomDetail,
  buildS2C85RoomDelta,
  buildS2C88PracticeResult,
  buildS2C106SlotCharacter,
  buildS2C109MapChange,
  buildS2C114RoomTitle,
  buildS2C115SlotEquip,
  buildS2C121SlotAccessoryList,
  buildS2C184AdminControlRoom,
  buildS2C198CashUpdate,
} from "../packets.ts";
import type { ClientSession } from "../session.ts";
import type { RoomState } from "../types.ts";
import { type RouterRuntime, toStageId } from "./context.ts";
import { executeGmCommand } from "./shop.ts";

/** Local per-packet cap for ROOM_QUICK_ACCESSORY_SYNC entries (not a client-side maximum; see OPEN_ITEMS 1.43). */
const MAX_QUICK_ACCESSORY_ENTRIES = 32;
/** 建房封包標題／密碼的位元組解析上限（本地政策；密碼有效前 32 字元另見 rooms.ts）。 */
const MAX_ROOM_TITLE_PARSE_BYTES = 120;
const MAX_ROOM_PASSWORD_PARSE_BYTES = 64;

const LOBBY_ACTIVITY_OPS = new Set<number>([
  C2S_OP.GLOBAL_OR_COMMAND_CHAT,
  C2S_OP.STAGE_CHAT,
  C2S_OP.QUERY_ROOM_DETAIL,
  C2S_OP.SPEAKER_MEGAPHONE_SEND,
  C2S_OP.CREATE_ROOM,
  C2S_OP.JOIN_ROOM,
  C2S_OP.QUICK_JOIN_ROOM,
  C2S_OP.FOLLOW_USER_INTO_ROOM,
  C2S_OP.CREATE_PRACTICE_ROOM,
  C2S_OP.PREVIEW_ROOM_INFO,
]);

function broadcastScopedChat(rt: RouterRuntime, session: ClientSession, line: string, teamOnly = false): void {
  if (session.role !== "channel" && session.role !== "shop") return;
  if (session.roomSn !== null) {
    const rm = rt.ctx.rooms.getRoomForSession(session, session.roomSn);
    if (!rm) return;
    if (teamOnly) {
      const myTeams = new Set(
        rm.slots.filter((s) => s.sessionId === session.id && s.charSn !== null).map((s) => s.team),
      );
      if (myTeams.size > 0 && rm.slots.some((s) => s.charSn !== null && !myTeams.has(s.team))) {
        const sent = new Set<number>();
        for (const s of rm.slots) {
          if (s.sessionId !== null && myTeams.has(s.team) && !sent.has(s.sessionId)) {
            sent.add(s.sessionId);
            rt.getSessionById(s.sessionId)?.sendPacket(buildS2C21Chat(line, 0));
          }
        }
        return;
      }
    }
    rt.ctx.rooms.broadcastRoom(rm, () => buildS2C21Chat(line, 0));
    return;
  }
  for (const peer of rt.getOnlineCharSessions()) {
    if (
      peer.roomSn === null &&
      (peer.channelEntryIndex ?? 0) === (session.channelEntryIndex ?? 0)
    ) {
      peer.sendPacket(buildS2C21Chat(line, 0));
    }
  }
}

function handleWhisper(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if ((session.role !== "channel" && session.role !== "shop") || !session.activeChar) return;
  if (rt.isSessionMuted(session)) {
    session.sendPacket(buildS2C49System("您目前處於禁言狀態，無法發言"));
    return;
  }
  const target = r.str();
  const msg = r.str().slice(0, 256);
  if (!rt.allowChatMessage(session)) return;
  const peer = rt.findOnlineByChar(target);
  const sameChannel =
    peer !== undefined && (peer.channelEntryIndex ?? 0) === (session.channelEntryIndex ?? 0);
  if (peer?.activeChar && sameChannel) {
    if (!peer.whisperEnabled) {
      session.sendPacket(buildS2C24WhisperError(target, WHISPER_ERR.NOT_IN_SAME_CHANNEL));
      return;
    }
    peer.sendPacket(buildS2C23Whisper(session.activeChar.nick, msg));
    session.sendPacket(buildS2C49System(`[私訊給 ${peer.activeChar.nick}]: ${msg}`));
    return;
  }
  session.sendPacket(buildS2C24WhisperError(target, WHISPER_ERR.NOT_IN_SAME_CHANNEL));
}

function handleRoomInvite(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if (session.role !== "channel") return;
  // Native senders (C2S 21): `u16 u32 str u8` (004B4F83, 0055AAF0) or `u16 u32 str` (004DB16C, 005E9F86).
  // The room index and sn are not used (the session's own room is authoritative). Other lengths are rejected whole.
  if (r.remaining < 6) return;
  r.u16();
  r.u32();
  const targetIdRaw = r.tryStr();
  if (targetIdRaw === null) return;
  if (!r.hasExactly(0) && !r.hasExactly(1)) return;
  const targetId = targetIdRaw;
  const inviteKind: 0 | 1 =
    r.hasExactly(1) && r.u8() === ROOM_INVITE_KIND.GUILD ? ROOM_INVITE_KIND.GUILD : ROOM_INVITE_KIND.NORMAL;
  const isSelf =
    targetId.length === 0 ||
    session.activeChars.some((c) => c.char_id === targetId || c.nick === targetId);
  if (session.roomSn !== null && session.activeChar && !isSelf) {
    const rm = rt.ctx.rooms.getRoomForSession(session, session.roomSn);
    const peer = rm ? rt.findOnlineByChar(targetId) : undefined;
    if (
      rm &&
      peer?.activeChar &&
      (peer.channelEntryIndex ?? 0) === (session.channelEntryIndex ?? 0)
    ) {
      const isExchangeChannel = session.channelType === CHANNEL_TYPE.EXCHANGE_MARKET;
      peer.sendPacket(
        buildS2C25RoomInvite(rm.roomIdx, rm.roomSn, session.activeChar.nick, rm.password, 0, inviteKind, isExchangeChannel),
      );
    }
    return;
  }
  rt.redirectToStage(session, STAGE_ID.LOBBY);
}

function completeRoomJoin(rt: RouterRuntime, session: ClientSession, rm: RoomState | undefined, pw: string): void {
  if (!rm) {
    session.sendPacket(buildS2C80JoinRoomResult(JOIN_ROOM_RESULT.CANT_JOIN_ROOM));
    return;
  }
  const res = rt.ctx.rooms.joinRoom(session, rm, pw);
  if (!res.ok) {
    session.sendPacket(buildS2C80JoinRoomResult(res.err));
    return;
  }
  session.sendPacket(buildS2C80JoinRoomResult(JOIN_ROOM_RESULT.OK, rm.roomIdx, rm.mode));
  rt.ctx.rooms.sendRoomMembersToJoiner(session, rm);
}

type CreateRoomFields = {
  title: string;
  pw: string;
  mannerFlag: boolean | undefined;
  mode: number;
  maxPlayers: number;
  ruleFlags: number;
  /** Selected map index from the Ladder/Normal u32 tail (undefined = server default map). */
  mapId?: number;
};

/**
 * Ladder/Normal u32 tail = the map selected in the map list, not rule flags. Ladder sends `sub_4DF1D3(this+15)`, the
 * selected list position (`sub_4DE5E4` / `sub_4DE545`). Normal sends the per-mode selection (`sub_4CCDBC`). Mission
 * sends a constant 0 and keeps the default map. 0 means "no selection"; 0xffff keeps its random-map meaning; any other
 * out-of-range index falls back to the default map inside `createRoom`.
 */
function selectedMapFromTail(tail: number): number | undefined {
  return tail === 0 ? undefined : tail;
}

/**
 * Standard lobby layouts with two strings (CA.exe senders, attribution by PyClassInformer):
 *   Ladder  `CLadderLobbyStrategy::sub_4CB60D`:   str title, str pw, u8 n2, u8 cnt, cnt×slot, u32 selectedMap
 *   Mission `CMissionLobbyStrategy::sub_4CC28E`:  str title, str pw, u8 n2, u8 cnt, cnt×slot, u8 mode(0), u32 0
 *   Normal  `CNormalLobbyStrategy::sub_4CD379`:   str title, str pw, u8 n2, u8 cnt, cnt×slot, u8 mode, u32 selectedMap
 * `n2` drives the manner flag. Mission and Normal share the 5-byte tail, so they are not told apart by bytes.
 * Returns null without consuming when the body is not exactly one of these.
 */
// Native slot codes in the C2S 75 lobby list (CA.exe `sub_4CAC9F` L182166, X1 `sub_4CB60D` L182613): each byte is
// `sub_4879BC(…) & 7` (0..7) or the constant 12 when the slot is not open. Other values never occur natively.
function isNativeLobbySlotCode(code: number): boolean {
  return code <= 7 || code === 12;
}

function tryStandardLobbyCreateRoom(r: PacketReader): CreateRoomFields | null {
  const mark = r.mark();
  const fail = (): null => {
    r.reset(mark);
    return null;
  };
  // Length prefixes are checked against the parse caps before reading (raw byte lengths, as before).
  if (r.remaining < 2 || r.peekU16At(0) > MAX_ROOM_TITLE_PARSE_BYTES) return fail();
  const title = r.tryStr();
  if (title === null) return fail();
  if (r.remaining < 2 || r.peekU16At(0) > MAX_ROOM_PASSWORD_PARSE_BYTES) return fail();
  const pw = r.tryStr();
  if (pw === null) return fail();
  if (r.remaining < 2) return fail();
  const subFlag = r.u8();
  const cnt = r.u8();
  if (r.remaining < cnt) return fail();
  for (let i = 0; i < cnt; i++) if (!isNativeLobbySlotCode(r.peekU8At(i))) return fail();
  r.skip(cnt);
  if (r.hasExactly(4)) {
    // Ladder: 4-byte tail (u32 selected map).
    const mapId = selectedMapFromTail(r.u32());
    return { title, pw, mannerFlag: Boolean(pw), mode: ROOM_MODE.NORMAL, maxPlayers: 8, ruleFlags: 0, mapId };
  }
  if (r.hasExactly(5)) {
    // Mission (mode byte 0, map tail 0) or Normal (mode byte from the dialog): 5-byte tail (u8 mode, u32 selected map).
    const mode = r.u8();
    const mapId = selectedMapFromTail(r.u32());
    return { title, pw, mannerFlag: subFlag !== 0, mode, maxPlayers: 8, ruleFlags: 0, mapId };
  }
  return fail();
}

/**
 * Exchange lobby layout (native `CExchangeLobbyStrategy::sub_4CAC9F`):
 *   u8 flag (0 or 1), str title, [str pw iff flag≠0], u8 cnt, cnt×u8, [u8 selIdx iff flag≠0]
 * The trailing u8 is the selected entry index of the exchange selection dialog (`sub_4CAB0D` result, written to
 * `this+12`), not a room capacity; the room keeps 8 slots. `flag` is the password toggle only. Returns null on any other body.
 */
function tryExchangeLobbyCreateRoom(r: PacketReader): CreateRoomFields | null {
  const mark = r.mark();
  const fail = (): null => {
    r.reset(mark);
    return null;
  };
  if (r.remaining < 1) return fail();
  const flag = r.u8();
  if (flag > 1) return fail();
  const title = r.tryStr();
  if (title === null) return fail();
  let pw = "";
  if (flag !== 0) {
    const p = r.tryStr();
    if (p === null) return fail();
    pw = p;
  }
  if (r.remaining < 1) return fail();
  const cnt = r.u8();
  if (r.remaining < cnt) return fail();
  for (let i = 0; i < cnt; i++) if (!isNativeLobbySlotCode(r.peekU8At(i))) return fail();
  r.skip(cnt);
  if (flag !== 0) {
    if (!r.hasExactly(1)) return fail();
    r.u8(); // selIdx: consumed, not applied (see doc above)
  } else if (!r.hasExactly(0)) {
    return fail();
  }
  return { title, pw, mannerFlag: undefined, mode: ROOM_MODE.NORMAL, maxPlayers: 8, ruleFlags: 0 };
}

function handleCreateRoom(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  // Exactly one native layout must match the whole body; otherwise the packet is dropped before any side effect.
  const fields = tryStandardLobbyCreateRoom(r) ?? tryExchangeLobbyCreateRoom(r);
  if (!fields) return;
  const { title, pw, mannerFlag, mode, maxPlayers, ruleFlags, mapId } = fields;

  const rm = rt.ctx.rooms.createRoom(session, { title, password: pw, mannerFlag, mode, maxPlayers, ruleFlags, mapId });
  if (!rm) {
    session.sendPacket(buildS2C79CreateRoomResult(CREATE_ROOM_RESULT.SAME_ROOM_EXIST));
    return;
  }
  session.sendPacket(
    buildS2C79CreateRoomResult(CREATE_ROOM_RESULT.OK, rm.roomIdx, rm.roomSn, rm.itemMode, rm.mode, 0),
  );
  rt.ctx.rooms.sendRoomMembersToJoiner(session, rm);
}

// Native JOIN_ROOM (C2S 76) tail after `u16 roomIdx, u32 roomSn`, exactly one of:
//   hasPw=0 (004C7D37, L180093): u8 0, u8 cnt, cnt*u8          (cnt is 1 or 2; the TW build sends cnt=1)
//   hasPw=1 (004C4D93, L177598): u8 1, str pw, u8 cnt, cnt*u8
// The tail must end exactly where the native layout ends. Any other shape, including the empty payload, is rejected
// as a whole packet (returns null) and never joins the room with a guessed password.
function parseJoinRoomPassword(r: PacketReader): string | null {
  if (r.remaining < 2) return null;
  const first = r.peekU8();
  if (first === 0) {
    const cnt = r.peekU8At(1);
    if ((cnt !== 1 && cnt !== 2) || r.remaining !== 2 + cnt) return null;
    r.skip(2 + cnt);
    return "";
  }
  if (first === 1) {
    r.u8();
    const pw = r.tryStr();
    if (pw === null || r.remaining < 1) return null;
    const cnt = r.peekU8();
    if (r.remaining !== 1 + cnt) return null;
    r.skip(1 + cnt);
    return pw;
  }
  return null;
}

function handleJoinRoom(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  const roomIdx = r.u16();
  const roomSn = r.u32();
  const pw = parseJoinRoomPassword(r);
  if (pw === null) return;
  const rm =
    rt.ctx.rooms.getRoomForSession(session, roomSn) ??
    rt.ctx.rooms.getRoomByIdxForSession(session, roomIdx);
  completeRoomJoin(rt, session, rm, pw);
}

function handleQuickJoin(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  // Native sender (C2S 77, 004C83BA L180198-L180208): `u8 count, count x u8, u8 filter` (count is written first, from
  // the same sub_5D949D value that sizes the vector). Any other length, including the former empty-payload lobby sync,
  // is rejected as a whole packet.
  if (r.remaining < 2) return;
  const localCnt = r.u8();
  if (!r.hasExactly(localCnt + 1)) return;
  r.skip(localCnt);
  const filterMode = r.u8();
  const candidate = rt.ctx.rooms.listRooms(session.channelEntryIndex ?? 0).find((rm) => {
    if (rm.mode === ROOM_MODE.PRACTICE || rm.stateFlag !== ROOM_STATE_FLAG.WAITING || rm.password.length > 0) {
      return false;
    }
    if (!rm.slots.some((s) => s.open && s.charSn === null)) return false;
    return filterMode === ROOM_MODE.STAGE_CLEAR
      ? rm.mode === ROOM_MODE.STAGE_CLEAR
      : rm.mode !== ROOM_MODE.STAGE_CLEAR;
  });
  if (!candidate) {
    session.sendPacket(buildS2C81QuickJoinResult(QUICK_JOIN_RESULT.NO_EMPTY_SLOT));
    return;
  }
  const res = rt.ctx.rooms.joinRoom(session, candidate);
  if (!res.ok) {
    session.sendPacket(buildS2C81QuickJoinResult(QUICK_JOIN_RESULT.NO_EMPTY_SLOT));
    return;
  }
  session.sendPacket(
    buildS2C81QuickJoinResult(QUICK_JOIN_RESULT.OK, candidate.roomIdx, candidate.roomSn, candidate.mode, 0),
  );
  rt.ctx.rooms.sendRoomMembersToJoiner(session, candidate);
}

function handlePracticeRoom(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if (!session.activeChar || session.roomSn !== null) {
    session.sendPacket(buildS2C88PracticeResult(PRACTICE_CREATE_RESULT.CANT_CREATE_ROOM));
    return;
  }
  // Native sender CA.exe 004CCCE2 (CNormalLobbyStrategy::sub_4CCCE2, single sender of C2S 81):
  //   `u8 count`, `count` x u8 slot codes (each `sub_4879BC & 7` or 12), then one `u32` (`sub_695670`, the
  //   value returned by `sub_4DF1D3`, a client state integer whose meaning is unverified). The u32 is always sent.
  // Any other length is dropped whole, before any room is created.
  if (r.remaining < 1) return;
  const localCnt = r.u8();
  if (!r.hasExactly(localCnt + 4)) return;
  for (let i = 0; i < localCnt; i++) if (!isNativeLobbySlotCode(r.peekU8At(i))) return;
  r.skip(localCnt);
  r.u32();
  const rm = rt.ctx.rooms.createRoom(session, {
    title: `${session.activeChar.nick} Practice`,
    password: "",
    mode: ROOM_MODE.PRACTICE,
  });
  if (!rm) {
    session.sendPacket(buildS2C88PracticeResult(PRACTICE_CREATE_RESULT.CANT_CREATE_ROOM));
    return;
  }
  session.sendPacket(buildS2C88PracticeResult(PRACTICE_CREATE_RESULT.OK, rm.roomIdx, rm.roomSn));
  rt.ctx.rooms.sendRoomMembersToJoiner(session, rm);
}

function handleReturnFromShop(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  // Native senders (C2S 82, 00536E2E L280916 and 0057271B L330264) write exactly `u16 u32`; other lengths are rejected whole.
  if (!r.hasExactly(6)) return;
  session.inShop = false;
  session.pendingShopExit = false;
  const firstU16 = r.u16();
  const secondU32 = r.u32();
  const returnRoom =
    secondU32 > 0
      ? (rt.ctx.rooms.getRoomForSession(session, secondU32) ??
        (session.roomSn !== null ? rt.ctx.rooms.getRoomByIdxForSession(session, firstU16) : undefined))
      : undefined;
  if (returnRoom && session.roomSn === returnRoom.roomSn) {
    session.stage = returnRoom.mode === ROOM_MODE.PRACTICE ? STAGE_ID.PREPARE_PRACTICE : STAGE_ID.PREPARE;
    if (session.account) {
      const accIds = new Set(session.activeChars.map((c) => c.account_id));
      for (const accId of accIds) {
        rt.syncOnlineChannelAccount(accId, false);
      }
    }
    const myUpdatedSlots = [];
    for (const s of returnRoom.slots) {
      if (s.sessionId === session.id && s.charSn !== null) {
        const freshChar = rt.ctx.store.getCharacterBySn(s.charSn);
        if (freshChar) s.avatar.charId = freshChar.char_type;
        myUpdatedSlots.push(s);
      }
    }
    rt.ctx.rooms.sendRoomMembersToJoiner(session, returnRoom, false);
    if (returnRoom.mode === ROOM_MODE.PRACTICE || (returnRoom.mapId === DEFAULT_TW_MAP_ID && returnRoom.ruleFlags === 0)) {
      session.sendPacket(buildS2C109MapChange(returnRoom.mapId, returnRoom.ruleFlags));
    }
    session.sendPacket(buildS2C114RoomTitle(returnRoom.title));
    if (session.account) {
      rt.sendSessionInventory(session);
      session.sendPacket(buildS2C198CashUpdate(session.account.cash, 0));
      session.sendPacket(buildS2C19EnterSuccess(session.activeChars, session.account));
    }
    const hasOtherRoomMember = returnRoom.slots.some((s) => s.sessionId !== null && s.sessionId !== session.id);
    if (hasOtherRoomMember) {
      for (const s of myUpdatedSlots) {
        if (s.charSn === null) continue;
        const freshChar = rt.ctx.store.getCharacterBySn(s.charSn);
        if (!freshChar) continue;
        const inv = rt.ctx.store.getInventory(freshChar.sn);
        const accList: Array<[number, number, number]> = [
          [12, 1, freshChar.equip_1],
          [12, 2, freshChar.equip_2],
          [12, 3, freshChar.equip_3],
        ];
        const seenClothSlots = new Set<number>([1, 2, 3]);
        for (const it of inv) {
          if (it.equipped === 0 || it.item_id <= 0) continue;
          if (
            it.slot_type === 4 ||
            it.slot_type === 5 ||
            it.slot_type === 6 ||
            it.slot_type === 10 ||
            it.slot_type === 19
          ) {
            accList.push([it.slot_type, it.part_slot, it.item_id]);
          } else if (it.slot_type === 12 || (it.slot_type !== 1 && !seenClothSlots.has(it.part_slot))) {
            accList.push([12, it.part_slot, it.item_id]);
            seenClothSlots.add(it.part_slot);
          }
        }
        rt.ctx.rooms.broadcastRoom(
          returnRoom,
          () => buildS2C106SlotCharacter(s.slotIndex, s.avatar.charId, s.avatar.colorId),
          session.id,
        );
        rt.ctx.rooms.broadcastRoom(
          returnRoom,
          () => buildS2C121SlotAccessoryList(s.slotIndex, accList),
          session.id,
        );
      }
    }
    return;
  }
  rt.redirectToStage(session, toStageId(firstU16), true);
}

export function handleLobbyPacket(rt: RouterRuntime, session: ClientSession, op: number, r: PacketReader): boolean {
  if (LOBBY_ACTIVITY_OPS.has(op)) {
    rt.ensureLobbyStageIfChannelSelect(session);
  }
  switch (op) {
    case C2S_OP.GLOBAL_OR_COMMAND_CHAT: {
      if ((session.role !== "channel" && session.role !== "shop") || !session.activeChar) return true;
      if (rt.isSessionMuted(session)) {
        session.sendPacket(buildS2C49System("您目前處於禁言狀態，無法發言"));
        return true;
      }
      const text = r.str();
      if (!rt.allowChatMessage(session)) return true;
      if (executeGmCommand(rt, session, text, "", true)) return true;
      broadcastScopedChat(rt, session, `${session.activeChar.nick} : ${text.slice(0, 256)}`);
      return true;
    }

    case C2S_OP.TEAM_CHAT: {
      if ((session.role !== "channel" && session.role !== "shop") || !session.activeChar) return true;
      if (rt.isSessionMuted(session)) {
        session.sendPacket(buildS2C49System("您目前處於禁言狀態，無法發言"));
        return true;
      }
      const text = r.str();
      if (!rt.allowChatMessage(session)) return true;
      broadcastScopedChat(rt, session, `${session.activeChar.nick} : ${text.slice(0, 256)}`, true);
      return true;
    }

    case C2S_OP.WHISPER_CHAT:
      handleWhisper(rt, session, r);
      return true;

    case C2S_OP.INVITE_USER_TO_ROOM_OR_EXCHANGE:
      handleRoomInvite(rt, session, r);
      return true;

    case C2S_OP.STAGE_CHAT: {
      if ((session.role !== "channel" && session.role !== "shop") || !session.activeChar) return true;
      if (rt.isSessionMuted(session)) {
        session.sendPacket(buildS2C49System("您目前處於禁言狀態，無法發言"));
        return true;
      }
      const localSlot = r.u8();
      const text = r.str();
      const sender = session.localChars[localSlot];
      if (!sender || !rt.allowChatMessage(session)) return true;
      if (executeGmCommand(rt, session, text, "", true)) return true;
      broadcastScopedChat(rt, session, `${sender.nick} : ${text.slice(0, 256)}`);
      return true;
    }

    case C2S_OP.QUERY_ROOM_DETAIL: {
      if (r.remaining < 6) return true;
      const roomIdx = r.u16();
      const roomSn = r.u32();
      const rm =
        (roomSn > 0 ? rt.ctx.rooms.getRoomForSession(session, roomSn) : undefined) ??
        rt.ctx.rooms.getRoomByIdxForSession(session, roomIdx) ??
        null;
      const slotCount = session.channelType === CHANNEL_TYPE.EXCHANGE_MARKET ? 12 : 8; // `CNormalLobbyStrategy` / `CMissionLobbyStrategy` loop 8 (`12` on chType=128 ExchangeLobby)
      session.sendPacket(
        buildS2C83RoomDetail(rm, (sn) => rt.ctx.store.getCharacterBySn(sn), slotCount),
      );
      return true;
    }

    case C2S_OP.SPEAKER_MEGAPHONE_SEND: {
      if (
        (session.role !== "channel" && session.role !== "shop") ||
        !session.activeChar ||
        r.remaining < 4
      ) {
        return true;
      }
      if (rt.isSessionMuted(session)) {
        session.sendPacket(buildS2C49System("您目前處於禁言狀態，無法發言"));
        return true;
      }
      const localSlot = r.u8();
      const speakerType = r.u8();
      const text = r.str().slice(0, 200);
      const senderChar = session.localChars[localSlot];
      if (!senderChar || !rt.allowChatMessage(session)) return true;
      if (!rt.ctx.store.consumeSpeakerItem(senderChar.sn, speakerType)) {
        return true;
      }
      rt.sendSessionInventory(session);
      const line = `${senderChar.nick} : ${text}`;
      for (const peer of rt.getOnlineCharSessions()) {
        peer.sendPacket(buildS2C77Speaker(speakerType, line));
      }
      return true;
    }

    case C2S_OP.CREATE_ROOM:
      handleCreateRoom(rt, session, r);
      return true;

    case C2S_OP.JOIN_ROOM:
      handleJoinRoom(rt, session, r);
      return true;

    case C2S_OP.QUICK_JOIN_ROOM:
      handleQuickJoin(rt, session, r);
      return true;

    case C2S_OP.LEAVE_ROOM: {
      if (session.exchange !== null) {
        rt.cleanupExchange(session);
      }
      if (session.roomSn !== null) {
        rt.ctx.rooms.leaveRoom(session, SLOT_LEAVE_REASON.LEFT);
      } else if (session.role === "channel") {
        session.stage = STAGE_ID.LOBBY;
      }
      if (session.role === "channel" && session.activeChar) {
        for (const accId of new Set(session.activeChars.map((c) => c.account_id))) {
          rt.syncOnlineChannelAccount(accId, false);
        }
        rt.ctx.rooms.syncLobbyListTo(session);
        rt.flushPendingRankNotices(session);
      }
      return true;
    }

    case C2S_OP.FOLLOW_USER_INTO_ROOM: {
      // Native sender (C2S 79, CA.exe sub_4C070B, CA.exe.c L173640-L173670, single sender): `str target`, `u8 a3`,
      // `u8 cnt`, `cnt` x u8 slot codes (each `sub_4879BC & 7` or 12), `u8 a4`, then `u32` (`sub_4DF1D3` state).
      // Any other length is dropped whole before the follow lookup.
      const target = r.tryStr();
      if (target === null || r.remaining < 2) return true;
      r.u8();
      const slotCnt = r.u8();
      if (!r.hasExactly(slotCnt + 1 + 4)) return true;
      for (let i = 0; i < slotCnt; i++) if (!isNativeLobbySlotCode(r.peekU8At(i))) return true;
      r.skip(slotCnt);
      r.u8();
      r.u32();
      const targetPeer = rt.findOnlineByChar(target);
      const sameChannel =
        targetPeer !== undefined &&
        (targetPeer.channelEntryIndex ?? 0) === (session.channelEntryIndex ?? 0);
      const rm = sameChannel && targetPeer?.roomSn
        ? rt.ctx.rooms.getRoomForSession(session, targetPeer.roomSn)
        : undefined;
      if (rm?.mode === ROOM_MODE.PRACTICE) {
        session.sendPacket(buildS2C80JoinRoomResult(JOIN_ROOM_RESULT.CANT_JOIN_ROOM));
        return true;
      }
      completeRoomJoin(rt, session, rm, "");
      return true;
    }

    case C2S_OP.CREATE_PRACTICE_ROOM:
      handlePracticeRoom(rt, session, r);
      return true;

    case C2S_OP.RETURN_FROM_SHOP_OR_MARKET:
      handleReturnFromShop(rt, session, r);
      return true;

    case C2S_OP.UPDATE_ROOM_SETTINGS: {
      if (!session.activeChar || session.roomSn === null) return true;
      // Native senders (C2S 84: 004D688D L192213 writes `str str u8 u8`; 004D696C writes `str str`). Any other
      // remainder after the two strings is rejected as a whole packet; the former optional single-byte reads were not native.
      const title = r.tryStr();
      const password = title === null ? null : r.tryStr();
      if (title === null || password === null) return true;
      if (!r.hasExactly(0) && !r.hasExactly(2)) return true;
      const hasModeBytes = r.hasExactly(2);
      const mannerFlag = hasModeBytes ? r.u8() !== 0 : undefined;
      const mode = hasModeBytes ? r.u8() : undefined;
      rt.ctx.rooms.updateSettings(session, { title, password, mannerFlag, mode });
      return true;
    }

    case C2S_OP.TOGGLE_READY_STATE:
      if (r.remaining < 1) return true;
      rt.ctx.rooms.setReady(session, r.u8() !== 0);
      return true;

    case C2S_OP.CHANGE_ROOM_MAP: {
      // Native sender (C2S 87): 004B247D writes `u16`; 004D1E59 writes `u16 u32`. Other lengths are rejected whole.
      if (!r.hasExactly(2) && !r.hasExactly(6)) return true;
      const mapId = r.u16();
      // After the length guard the remainder is 0 (u16 form) or 4 (u16 u32 form); exact, not optional.
      const flags = r.hasExactly(4) ? r.u32() : 0;
      rt.ctx.rooms.setMap(session, mapId, flags);
      return true;
    }

    case C2S_OP.SELECT_SLOT_COLOR_TEAM:
      if (r.remaining < 1) return true;
      rt.ctx.rooms.setColorAndTeam(session, r.u8());
      return true;

    case C2S_OP.SELECT_SLOT_CHARACTER: {
      // Native sender (C2S 89) writes exactly u8 localSlot, u8 charId.
      if (r.remaining !== 2) return true;
      const localSlot = r.u8();
      const charId = r.u8();
      rt.ctx.rooms.setCharacter(session, localSlot, charId);
      return true;
    }

    case C2S_OP.TOGGLE_SLOT_OPEN_MASK:
      if (r.remaining < 1) return true;
      rt.ctx.rooms.setSlotOpenState(session, r.u8());
      return true;

    case C2S_OP.KICK_ROOM_PLAYER: {
      // Native sender (C2S 91) writes exactly u32 targetSn, u8 hasSuperChief.
      if (session.roomSn === null || r.remaining !== 5) return true;
      const targetSn = r.u32();
      const hasSuperChief = r.u8() !== 0;
      const kicked = rt.ctx.rooms.requestKickOrVote(session, targetSn, hasSuperChief);
      if (kicked) {
        rt.redirectToStage(kicked, STAGE_ID.LOBBY);
      }
      return true;
    }

    case C2S_OP.VOTE_KICK_ACK: {
      if (session.roomSn === null || r.remaining < 5) return true;
      const targetSn = r.u32();
      const agree = r.u8() !== 0;
      const kicked = rt.ctx.rooms.submitVoteKick(session, targetSn, agree);
      if (kicked) {
        rt.redirectToStage(kicked, STAGE_ID.LOBBY);
      }
      return true;
    }

    case C2S_OP.START_MATCH_REQUEST: {
      let chosenMapId: number | undefined;
      if (r.remaining >= 13) {
        const reqMap = r.u32();
        r.u32(); // subMapId (`sub_4DDB1E`)
        r.u8();
        const origMap = r.u32();
        if (reqMap !== origMap) chosenMapId = reqMap;
      }
      rt.ctx.rooms.startMatch(session, chosenMapId);
      return true;
    }

    case C2S_OP.CHANGE_ROOM_TITLE_OR_EXCHANGE_CHAT: {
      if (r.remaining < 2) return true;
      const text = r.str();
      if (session.exchange && session.activeChar) {
        if (rt.isSessionMuted(session)) {
          session.sendPacket(buildS2C49System("您目前處於禁言狀態，無法發言"));
          return true;
        }
        if (!rt.allowChatMessage(session)) return true;
        const partner = rt.getSessionById(session.exchange.partnerSessionId);
        const pkt = () => buildS2C21Chat(`${session.activeChar!.nick} : ${text.slice(0, 256)}`, 0);
        session.sendPacket(pkt());
        partner?.sendPacket(pkt());
        return true;
      }
      rt.ctx.rooms.setTitle(session, text);
      return true;
    }

    case C2S_OP.ROOM_SLOT_EQUIP_SYNC: {
      if (r.remaining < 5) return true;
      const localIdx = r.u8();
      const slotType = r.u8();
      const partSlot = r.u8();
      const itemId = r.u16();
      if (session.exchange) {
        const partner = rt.getSessionById(session.exchange.partnerSessionId);
        const pkt = () => buildS2C115SlotEquip(session.exchange!.mySlot, slotType, 1, partSlot, itemId);
        session.sendPacket(pkt());
        partner?.sendPacket(pkt());
        return true;
      }
      if (session.roomSn === null) return true;
      const rm = rt.ctx.rooms.getRoomForSession(session, session.roomSn);
      if (!rm) return true;
      const targetSlot = rt.resolveRoomSlot(rm, session, localIdx);
      rt.ctx.rooms.broadcastRoom(rm, () => buildS2C115SlotEquip(targetSlot, slotType, 1, partSlot, itemId, 0));
      return true;
    }

    case C2S_OP.ADJUST_PRACTICE_AI_LEVEL: {
      if (session.roomSn === null || r.remaining < 2) return true;
      const slotIdx = r.u8();
      const dir = r.u8();
      rt.ctx.rooms.setPracticeAi(session, slotIdx, dir);
      return true;
    }

    case C2S_OP.STAGE_SLOT_HOLD_FLAG: {
      // Native sender (C2S 98) writes exactly one u8.
      if (r.remaining !== 1) return true;
      const busy = r.u8() !== 0;
      session.slotHoldBusy = busy;
      if (!busy && session.pendingShopExit) {
        session.pendingShopExit = false;
        let targetStage: ReturnType<typeof toStageId> = STAGE_ID.LOBBY;
        if (session.roomSn !== null) {
          const rm = rt.ctx.rooms.getRoomForSession(session, session.roomSn);
          targetStage = rm?.mode === ROOM_MODE.PRACTICE ? STAGE_ID.PREPARE_PRACTICE : STAGE_ID.PREPARE;
        }
        rt.redirectToStage(session, targetStage);
      }
      return true;
    }

    case C2S_OP.PREPARE_CHAR_SELECT_SYNC_ACK:
      return true;

    case C2S_OP.ROOM_QUICK_ACCESSORY_SYNC: {
      if (session.roomSn === null || r.remaining < 3) return true;
      const rm = rt.ctx.rooms.getRoomForSession(session, session.roomSn);
      if (!rm) return true;
      const localIdx = r.u8();
      const cnt = r.u16();
      // CA.exe sub_4B24F6 writes `u16 (bytes / 12)` with no fixed maximum; MAX_QUICK_ACCESSORY_ENTRIES is a
      // local cap. An over-cap or length-mismatched packet is dropped whole, never applied as a truncated prefix.
      if (cnt > MAX_QUICK_ACCESSORY_ENTRIES || r.remaining !== cnt * 12) return true;
      const items: Array<[number, number, number]> = [];
      for (let i = 0; i < cnt; i++) {
        items.push([r.u32(), r.u32(), r.u32()]);
      }
      const targetSlot = rt.resolveRoomSlot(rm, session, localIdx);
      rt.ctx.rooms.broadcastRoom(rm, () => buildS2C121SlotAccessoryList(targetSlot, items));
      return true;
    }

    case C2S_OP.PREVIEW_ROOM_INFO: {
      if (r.remaining < 6) return true;
      const roomIdx = r.u16();
      const roomSn = r.u32();
      const rm =
        (roomSn > 0 ? rt.ctx.rooms.getRoomForSession(session, roomSn) : undefined) ??
        rt.ctx.rooms.getRoomByIdxForSession(session, roomIdx);
      if (r.remaining >= 1) {
        const action = r.u8();
        const isGm = ((session.account?.auth_flag ?? 0) & AUTH_FLAG_MASK.GM) !== 0;
        if (!isGm || !rm) {
          session.sendPacket(buildS2C184AdminControlRoom(ADMIN_ROOM_MSG.NONE));
          return true;
        }
        const msgCode =
          action === ADMIN_ROOM_ACTION.BANG_POK
            ? ADMIN_ROOM_MSG.FRAUD_LOCK
            : action === ADMIN_ROOM_ACTION.TRICK
              ? ADMIN_ROOM_MSG.DISRUPTION_LOCK
              : ADMIN_ROOM_MSG.RULE_VIOLATION_KICK;
        const closedTitle = rm.title;
        const closedMembers = rt.ctx.rooms.adminCloseRoom(rm, msgCode);
        for (const member of closedMembers) {
          rt.redirectToStage(member, STAGE_ID.LOBBY);
        }
        if (!closedMembers.some((m) => m.id === session.id)) {
          session.sendPacket(buildS2C184AdminControlRoom(msgCode));
        }
        session.sendPacket(buildS2C49System(`已強制關閉房間「${closedTitle}」(代碼 ${msgCode})`));
        return true;
      }
      if (rm) {
        session.sendPacket(
          buildS2C85RoomDelta(rm.roomIdx, {
            roomSn: rm.roomSn,
            curPlayers: rm.slots.filter((s) => s.charSn !== null).length,
            mapId: rm.mapId,
            stateFlag: rm.stateFlag,
            itemMode: rm.itemMode,
          }),
        );
      }
      return true;
    }

    case C2S_OP.NEXON_CLUB_OR_COMPAT_SPEAKER:
      // Native CNexonClubDlg submits an ID and club secret in the same string layout as the
      // historical compat-speaker shim. No verified discriminator exists; consume without
      // parsing, echoing, logging, or broadcasting. Native speaker items use C2S 72.
      return true;

    default:
      return false;
  }
}
