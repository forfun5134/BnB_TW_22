import { randomInt } from "node:crypto";
import type { CharacterRow, InventoryRow } from "../../db/store.ts";
import {
  BAN_CHIEF_OR_START_WARN,
  GAME_RESULT_NICE_BANNER,
  GAME_RESULT_OUTCOME,
  GAME_RESULT_SLOT_TYPE,
  MATCH_RETURN_TYPE,
  ROOM_MODE,
  ROOM_STATE_FLAG,
  S2C_OP,
  SLOT_AVATAR_FLAG,
  SLOT_LEAVE_REASON,
  VOTE_KICK_STATUS,
} from "../../protocol/opcodes.ts";
import { PacketWriter } from "../../protocol/packet.ts";
import {
  type RoomDeltaFields,
  type RoomWireInfo,
  type SetPlayerPacketData,
  writePlayerPacket,
  writeRoomDelta,
  writeRoomInfo,
  writeRoomInfoLite,
  writeSetPlayerPacket,
  writeSlotAccessoryPacket,
} from "../../protocol/structs.ts";
import type { RoomState } from "../types.ts";
import { buildCharacterAccessory, extractIdDecoItemId, toPlayerPacket } from "./social.ts";

/** S2C 79 — Create Room Result (`sub_4C3F09` -> `CNormalLobbyStrategy::sub_4CCE53`) */
import { wireCount } from "../../protocol/packet.ts";
export function buildS2C79CreateRoomResult(
  code: number,
  roomIdx = 0,
  roomSn = 0,
  itemMode = 1,
  specialRoomType = 0,
  observerFlag = 0,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.CREATE_ROOM_RESULT).u8(code);
  if (code === 0) {
    w.u16(roomIdx).u32(roomSn).u8(itemMode).u8(specialRoomType).u8(observerFlag);
  }
  return w;
}

/** S2C 80 — Join Room Result (`sub_4C77C2` -> `sub_4CCBF9` + `sub_4C455D`: byte4 is `specialRoomType`, NOT slotIndex) */
export function buildS2C80JoinRoomResult(
  err: number,
  roomIdx = 0,
  specialRoomType = 0,
  observerFlag = 0,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.JOIN_ROOM_RESULT).u8(err);
  if (err === 0) {
    w.u8(observerFlag).u16(roomIdx).u8(specialRoomType);
  }
  return w;
}

/** S2C 83 — Room Detail Info Popup (`CLobbyStage::sub_4C3DEB` -> `CRoomDetailInfoDialog` on `C2S 67`) */
export function buildS2C83RoomDetail(
  rm: RoomState | null,
  getChar: (sn: number) => CharacterRow | null | undefined,
  slotCount = 8,
): PacketWriter {
  if (!rm) {
    return PacketWriter.base(S2C_OP.LOBBY_ROOM_DETAIL).u8(0); // "NotValidRoomInfo"
  }
  const w = PacketWriter.base(S2C_OP.LOBBY_ROOM_DETAIL).u8(1);
  for (let i = 0; i < slotCount; i++) {
    const slot = rm.slots[i];
    const ch = slot && slot.charSn !== null ? getChar(slot.charSn) : undefined;
    if (!slot || !ch) {
      w.u8(0);
      continue;
    }
    w.u8(1)
      .u8(slot.avatar.charId)
      .str(ch.nick)
      .u16(ch.level)
      .u8(Math.min(6, ch.rank_flag))
      .u8(ch.guild_id ? 1 : 0);
  }
  const elapsedMs =
    rm.stateFlag === ROOM_STATE_FLAG.PLAYING && rm.matchStartMs ? Math.max(0, Date.now() - rm.matchStartMs) : 0;
  return w.u32(elapsedMs);
}

/** S2C 81 — Quick Join Result (`sub_4C4635` -> `sub_4CCBF9` + `sub_4C455D`) */
export function buildS2C81QuickJoinResult(
  err: number,
  roomIdx = 0,
  roomSn = 0,
  specialRoomType = 0,
  observerFlag = 0,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.QUICK_JOIN_RESULT).u8(err);
  if (err === 0) {
    w.u16(roomIdx).u32(roomSn).u8(specialRoomType).u8(observerFlag);
  }
  return w;
}

/** S2C 82 — Room Added / Initial Room List Entry (`sub_4C1E57`) */
export function buildS2C82RoomAdded(rm: RoomState): PacketWriter {
  const info: RoomWireInfo = {
    roomSn: rm.roomSn,
    title: rm.title,
    mode: rm.mode,
    mapSub: rm.mapSub,
    stateFlag: rm.stateFlag,
    mapId: rm.mapId,
    curPlayers: rm.slots.filter((s) => s.charSn !== null).length,
    maxPlayers: rm.maxPlayers,
    hasPw: rm.password.length > 0 ? 1 : 0,
    ruleFlags: rm.ruleFlags,
    itemMode: rm.itemMode,
  };
  const w = PacketWriter.base(S2C_OP.LOBBY_ROOM_ADDED).u16(rm.roomIdx);
  writeRoomInfo(w, info);
  return w;
}

/** S2C 84 — Room Replace/Update (`sub_4C1E90`) */
export function buildS2C84RoomReplace(rm: RoomState): PacketWriter {
  const w = PacketWriter.base(S2C_OP.LOBBY_ROOM_UPDATED).u16(rm.roomIdx);
  writeRoomInfoLite(w, {
    roomSn: rm.roomSn,
    title: rm.title,
    mode: rm.mode,
    mapSub: rm.mapSub,
    curPlayers: rm.slots.filter((s) => s.charSn !== null).length,
    maxPlayers: rm.maxPlayers,
    hasPw: rm.password.length > 0 ? 1 : 0,
    ruleFlags: rm.ruleFlags,
    itemMode: rm.itemMode,
  });
  return w;
}

/** S2C 85 — Room Delta (`sub_4C3ED0`) */
export function buildS2C85RoomDelta(roomIdx: number, delta: RoomDeltaFields): PacketWriter {
  const w = PacketWriter.base(S2C_OP.LOBBY_ROOM_DELTA).u16(roomIdx);
  writeRoomDelta(w, delta);
  return w;
}

/** S2C 86 — Room Removed (`sub_4C2722`) */
export function buildS2C86RoomRemoved(roomIdx: number, roomSn: number): PacketWriter {
  return PacketWriter.base(S2C_OP.LOBBY_ROOM_REMOVED).u16(roomIdx).u32(roomSn);
}

/** S2C 88 — Practice Room Result (`sub_4C4B28` -> `CNormalLobbyStrategy::sub_4CCC2D` stage 19) */
export function buildS2C88PracticeResult(err: number, roomIdx = 0, roomSn = 0): PacketWriter {
  const w = PacketWriter.base(S2C_OP.PRACTICE_ROOM_RESULT).u8(err);
  if (err === 0) {
    w.u16(roomIdx).u32(roomSn);
  }
  return w;
}

/** S2C 93 — Room Settings Updated (`CPrepareStage::sub_4DA6E0` -> `sub_4D6BC2` / `sub_4D6A35`) */
export function buildS2C93RoomInfoChanged(
  title: string,
  password: string,
  mannerFlag = password.length > 0,
  mode = 0,
  isLadder = false,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.ROOM_INFO_CHANGED).str(title).str(password);
  if (!isLadder) {
    w.u8(mannerFlag ? 1 : 0).u8(mode);
  }
  return w;
}

/** S2C 99 — Stage Redirect (`sub_4B9D81` / `sub_536E2E`) */
export function buildS2C99StageRedirect(stageId: number): PacketWriter {
  return PacketWriter.base(S2C_OP.STAGE_REDIRECT).u16(stageId);
}

/** S2C 102 — Player Join Slot (`CSetPlayerPacket` + `CSlotAccessoryPacket` in Prepare) */
export function buildS2C102SlotJoin(
  slot: number,
  ch: CharacterRow,
  avatar: { ready: boolean; charId: number; colorId: number; isHost?: boolean; slotState?: number },
  includeAccessory: boolean,
  couple?: { partnerNick: string; ringLevel: number } | null,
  invItems: InventoryRow[] = [],
): PacketWriter {
  const isHost = Boolean(avatar.isHost);
  const data: SetPlayerPacketData = {
    slot,
    userSn: ch.sn,
    hasExt: 0,
    localIdx: 0,
    slotState: avatar.slotState ?? 1,
    unk: 0,
    avatar3b: {
      open: true,
      isHost,
      readyOrStateBit: !isHost && avatar.ready ? 1 : 0,
      rawByte0: (isHost ? SLOT_AVATAR_FLAG.HOST : 0) | (!isHost && avatar.ready ? SLOT_AVATAR_FLAG.READY : 0),
      charId: avatar.charId,
      colorId: avatar.colorId,
    },
    player: toPlayerPacket(ch, 0, { idDecoItemId: extractIdDecoItemId(invItems) }),
    guildId: ch.guild_id ?? 0,
    coupleFlag: couple ? 1 : 0,
    coupleNick: couple?.partnerNick ?? "",
    coupleVal: couple?.ringLevel ?? 0,
  };
  const w = PacketWriter.base(S2C_OP.ROOM_SLOT_JOIN);
  writeSetPlayerPacket(w, data, true);
  if (includeAccessory) {
    writeSlotAccessoryPacket(w, buildCharacterAccessory(ch, invItems));
  }
  return w;
}

/** S2C 103 (CShopStageNew) — Shop character preset sync (`sub_53660B`: u8 slot, u32 charSn) */
export function buildS2C103ShopSync(slot: number, charSn: number): PacketWriter {
  return PacketWriter.base(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC).u8(slot).u32(charSn);
}

/** S2C 103 — Player Left Slot (`CSessionStage::sub_4B789B` + `CPrepareStage::sub_4D4154`: u8 slot, u32 sn, u8 isBan) */
export function buildS2C103SlotLeave(slot: number, sn: number, isBan: number = SLOT_LEAVE_REASON.LEFT): PacketWriter {
  return PacketWriter.base(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC).u8(slot).u32(sn).u8(isBan);
}

/** S2C 104 — Slot Avatar 3B update (`CPrepareStage::sub_4D9D08` / `CPrepareStagePractice::sub_4D0980`) */
export function buildS2C104SlotAvatar(
  slot: number,
  ready: boolean,
  charId: number,
  colorId: number,
  extra = 0,
  open = true,
  practiceAiLevel?: number,
  isHost = false,
): PacketWriter {
  const byte0 =
    (open ? SLOT_AVATAR_FLAG.OPEN : SLOT_AVATAR_FLAG.CLOSED) |
    (isHost ? SLOT_AVATAR_FLAG.HOST : 0) |
    (!isHost && ready ? SLOT_AVATAR_FLAG.READY : 0);
  const w = PacketWriter.base(S2C_OP.ROOM_SLOT_AVATAR)
    .u8(slot)
    .buffer(new Uint8Array([byte0, charId & 0x3f, colorId & 0x1f]))
    .u8(extra);
  if (extra !== 0 && practiceAiLevel !== undefined) w.u16(practiceAiLevel);
  return w;
}

/** S2C 105 — Slot Color & Team update (`CPrepareStage::sub_4D4434`) */
export function buildS2C105SlotTeam(
  slot: number,
  colorId: number,
  team: number,
  slot2?: number,
  team2?: number,
): PacketWriter {
  const byte0 = ((slot & 0x0f) << 4) | (colorId & 0x0f);
  const byte2 =
    slot2 !== undefined && team2 !== undefined ? ((slot2 & 0x0f) << 4) | (team2 & 0x0f) : 0xff;
  return PacketWriter.base(S2C_OP.ROOM_SLOT_COLOR_TEAM).u8(byte0).u8(team & 0xff).u8(byte2);
}

/** S2C 106 — Slot Character (`CPrepareStage::sub_4D35DA`: u8 slot, u8 charId, u8 colorId) */
export function buildS2C106SlotCharacter(slot: number, charId: number, colorId: number): PacketWriter {
  return PacketWriter.base(S2C_OP.ROOM_SLOT_CHARACTER).u8(slot).u8(charId).u8(colorId);
}

/** S2C 107 — Slot Open/Close Mask (`CPrepareStage::sub_4D2888` / `CPrepareStagePractice::sub_4D0B76`) */
export function buildS2C107SlotMask(packed: number, practiceExtraU16?: number): PacketWriter {
  const w = PacketWriter.base(S2C_OP.ROOM_SLOT_OPEN_MASK).u8(packed);
  if (practiceExtraU16 !== undefined && (packed & 0x0f) === 0) w.u16(practiceExtraU16);
  return w;
}

/** S2C 108 — Practice Room AI Level Update (`CPrepareStagePractice::sub_4D05C1`) */
export function buildS2C108PracticeAi(slot: number, aiLevel: number): PacketWriter {
  return PacketWriter.base(S2C_OP.PRACTICE_AI_LEVEL).u8(slot).u16(aiLevel);
}

/** S2C 109 — Room Map Change (`sub_4D27E4`) */
export function buildS2C109MapChange(mapId: number, flags: number): PacketWriter {
  return PacketWriter.base(S2C_OP.ROOM_MAP_CHANGE).u16(mapId).u32(flags);
}

/** S2C 110 — Vote-Kick Ballot Prompt (`CPrepareStage::sub_4D54B1`: u32 targetSn, str requesterNick -> `"BanAgree"`) */
export function buildS2C110VoteKickAsk(targetSn: number, requesterNick: string): PacketWriter {
  return PacketWriter.base(S2C_OP.ROOM_VOTE_KICK_PROMPT).u32(targetSn).str(requesterNick);
}

/** S2C 111 — Vote-Kick Status/Outcome (`CPrepareStage::sub_4DCA51`: u8 status[, str targetNick]) */
export function buildS2C111VoteKickResult(status: number, targetNick = ""): PacketWriter {
  const w = PacketWriter.base(S2C_OP.ROOM_VOTE_KICK_STATUS).u8(status);
  if (
    status === VOTE_KICK_STATUS.BAN_USER ||
    status === VOTE_KICK_STATUS.CANNOT_BAN ||
    status === VOTE_KICK_STATUS.BAN_REFLECT
  ) {
    w.str(targetNick);
  }
  return w;
}

/** S2C 112 — Room Start Check (`sub_4D9F26`) */
export function buildS2C112StartStatus(status: number): PacketWriter {
  return PacketWriter.base(S2C_OP.ROOM_START_STATUS).u8(status);
}

/** S2C 113 — Start Match & Transition to Stage 13 (`CPrepareStage::sub_4D9F8A`, TW `feat 15=1`) */
export function buildS2C113MatchStart(
  rm: RoomState,
  mapHash: string,
  slotData: Array<{
    slotIndex: number;
    open: boolean;
    isHost?: boolean;
    char: CharacterRow | null;
    team: number;
    avatarCharId: number;
    avatarColorId: number;
    readyBit: number;
    coupleNick?: string;
    coupleVal?: number;
    invItems?: InventoryRow[];
    aiLevel?: number;
    spawnSpot?: number;
  }>,
  isLadder = false,
  mapSpawnCount = 8,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.GAME_START_MATCH);

  // `CA.exe` `sub_4D9F8A`: 8-slot array is ONLY read on Ladder channels (`sub_59DC29() != 0`)
  if (isLadder) {
    const bySlot = new Map(slotData.map((s) => [s.slotIndex, s]));
    for (let i = 0; i < 8; i++) {
      const s = bySlot.get(i);
      if (!s || !s.char) {
        w.u8(1).buffer(new Uint8Array([s?.open ? SLOT_AVATAR_FLAG.OPEN : SLOT_AVATAR_FLAG.CLOSED, 0, 0]));
        continue;
      }
      const ch = s.char;
      const byte0 =
        (s.open ? SLOT_AVATAR_FLAG.OPEN : SLOT_AVATAR_FLAG.CLOSED) |
        (s.isHost ? SLOT_AVATAR_FLAG.HOST : 0) |
        (!s.isHost && s.readyBit !== 0 ? SLOT_AVATAR_FLAG.READY : 0);
      w.u8(0).u32(ch.sn);
      writePlayerPacket(w, toPlayerPacket(ch, 0, { idDecoItemId: extractIdDecoItemId(s.invItems ?? []) }));
      w.buffer(new Uint8Array([byte0, s.avatarCharId & 0x3f, s.avatarColorId & 0x1f]));
      w.u8(s.team);
      w.str(s.coupleNick ?? "").u32(s.coupleVal ?? 0); // TW feat 15=1
      writeSlotAccessoryPacket(w, buildCharacterAccessory(ch, s.invItems));
    }
  }

  // `CPrepareStage::sub_4D2A35` / `CPrepareStagePractice::sub_4D0CDA` + `sub_4F5263`:
  // Every occupied human slot (plus active Practice AI slots) MUST have a spawn entry,
  // `resolvedCharId` must stay within `Attr/BomberAttr` (`0..10`; `12` Random resolves to `0..7`),
  // and `spawnSpot` must stay within `0 .. mapSpawnCount - 1`.
  const safeSpawnCount = Math.max(1, Math.min(8, mapSpawnCount));
  const spawnEntries = slotData.filter(
    (s) => s.char !== null || (rm.mode === ROOM_MODE.PRACTICE && (s.aiLevel ?? 0) > 0 && s.open),
  );

  w.u32(rm.roomKey)
    .u16(rm.mapId)
    .str(mapHash)
    .u32(0) // !sub_4DD5CF() ignored u32
    .u8(rm.mode)
    .u8(rm.itemMode)
    .u8(wireCount(spawnEntries.length, 0xff, "spawnEntries.length"));

  for (let i = 0; i < spawnEntries.length; i++) {
    const s = spawnEntries[i]!;
    const rawCharId = s.avatarCharId & 0x3f;
    const resolvedCharId = rawCharId <= 10 ? rawCharId : randomInt(8);
    const resolvedColorId = s.avatarColorId & 0x1f;
    const spawnSpot = (s.spawnSpot !== undefined ? s.spawnSpot : i) % safeSpawnCount;
    w.u8(s.slotIndex & 0x07)
      .u8(spawnSpot & 0xff)
      .u8(resolvedCharId)
      .u8(resolvedColorId)
      .u8(0)
      .i32(-1);
  }

  return w.u8(0); // hasExtraStream = 0
}

/** S2C 114 — Room Title Change (`sub_4D56AA`) */
export function buildS2C114RoomTitle(title: string): PacketWriter {
  return PacketWriter.base(S2C_OP.ROOM_TITLE_CHANGE).str(title);
}

/** S2C 115 — Quick-Slot / Equip Change Broadcast (`CPrepareStage::sub_4D2190` 7B vs `CExchangeStage::sub_557A68` 6B) */
export function buildS2C115SlotEquip(
  roomSlot: number,
  slotType: number,
  flag: number,
  partSlot: number,
  itemId: number,
  extra?: number,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.ROOM_SLOT_EQUIP_SYNC)
    .u8(roomSlot)
    .u8(slotType)
    .u8(flag)
    .u8(partSlot)
    .u16(itemId);
  if (extra !== undefined) w.u8(extra);
  return w;
}

/** S2C 116 — Start Countdown / Ban-Chief Warning (`sub_4D573D`) */
export function buildS2C116StartCountdown(code: number, seconds = 0): PacketWriter {
  const w = PacketWriter.base(S2C_OP.ROOM_BAN_CHIEF_OR_START_WARN).u8(code);
  if (
    code === BAN_CHIEF_OR_START_WARN.BAN_CHIEF_WARNING ||
    code === BAN_CHIEF_OR_START_WARN.BAN_CHIEF_ODD_SLOT_WARNING
  ) {
    w.u16(seconds);
  }
  return w;
}

/** S2C 121 — In-Room Quick-Slot Accessory Table (`sub_4B4780` -> `sub_4B4722`) */
export function buildS2C121SlotAccessoryList(
  roomSlot: number,
  items: Array<[number, number, number]>,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.ROOM_QUICK_ACCESSORY_LIST).u8(roomSlot).u16(wireCount(items.length, 0xffff, "items.length"));
  for (const [a, b, c] of items) {
    w.u32(a).u32(b).u32(c);
  }
  return w;
}

export interface MatchEndSlotResult {
  slot: number;
  type: 0 | 1 | 2; // 0 empty, 1 human, 2 AI
  sn?: number;
  outcome?: number; // 0=win, 1=perfect, 2=lose, 3=draw
  wp?: number; // +9 i32: WP delta (`v8[38]`, KR only)
  grade?: number; // +13 u8: tier/grade 0..6 (`v8[196]`, must be < 7u)
  exp?: number; // +14 i32: TW EXP delta (`v8[51]`)
  rankCh?: number; // alias for grade when grade is omitted
  expBarPct?: number; // +18/+20 u16: 0..999 bar fill (`v8[39]`/`v8[40]`)
  guildPt?: number; // +22 u16: guild points (`v8[41]`)
  bonusFlags?: number; // +26 u16: bonus icon mask (`v8[45]`: 0x20/0x40/0x100/0x200)
  expBonusCheck?: number; // +28 u16: extra exp bonus check (`v89`)
  lucci?: number; // +30 i32: TW Lucci delta (`v8[50]`)
  bonusExp?: number; // legacy fallback for +30 when lucci is omitted
  captainFlag?: number; // `CGOGameResultCaptain::sub_4FE874`: next Captain flag (`0`/`1`)
  niceBanner?: number; // trailing u8: 0=none, 1=NiceKill, 2=NiceWin, 3=NiceWinKil
}

/** S2C 148 — Match End & GameResult (`CGameStage::sub_4F2F8B` + `CGOGameResult::sub_455957` TW `nation=8`) */
export function buildS2C148MatchEnd(
  endReason: number,
  winTeam: number,
  slotResults: MatchEndSlotResult[],
  gameMode = 0,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.GAME_MATCH_END_RESULT)
    .u8(0) // mission
    .u8(0) // unk
    .u8(0) // mode=0 normal PvP
    .u8(winTeam)
    .u8(endReason);

  const bySlot = new Map(slotResults.map((r) => [r.slot, r]));
  const activeHumanSlots: number[] = [];

  for (let s = 0; s < 8; s++) {
    const r = bySlot.get(s);
    if (!r || r.type === GAME_RESULT_SLOT_TYPE.EMPTY) {
      w.u8(GAME_RESULT_SLOT_TYPE.EMPTY);
      continue;
    }
    if (r.type === GAME_RESULT_SLOT_TYPE.AI) {
      w.u8(GAME_RESULT_SLOT_TYPE.AI).u8(r.outcome ?? GAME_RESULT_OUTCOME.LOSE).u8(0).u8(0).u16(0);
      if (gameMode === ROOM_MODE.CAPTAIN) w.i32(-1); // `CGOGameResultCaptain::sub_4FE874`
      continue;
    }
    activeHumanSlots.push(s);
    const bar = Math.max(0, Math.min(999, r.expBarPct ?? 0));
    const grade = Math.min(6, r.grade ?? r.rankCh ?? 0);
    w.u8(GAME_RESULT_SLOT_TYPE.HUMAN)
      .u32(r.sn ?? 0)
      .u8(r.outcome ?? GAME_RESULT_OUTCOME.DRAW)
      .u8(0) // kills
      .u8(0) // saves
      .u8(0) // deaths
      .i32(r.wp ?? 0) // +9: WP delta (`v8[38]`)
      .u8(grade) // +13: tier grade < 7u (`v8[196]`)
      .i32(r.exp ?? 0) // +14: TW EXP delta (`v8[51]`)
      .u16(bar) // +18: exp bar % * 999 (`v8[39]`)
      .u16(bar) // +20: exp bar % * 999 (`v8[40]`)
      .u16(r.guildPt ?? 0) // +22: guild points (`v8[41]`)
      .u8(0) // +24: badge1
      .u8(0) // +25: TW feat 9
      .u16(r.bonusFlags ?? 0) // +26: bonus badge bitmask (`v8[45]`)
      .u16(r.expBonusCheck ?? 0) // +28: extra exp bonus check
      .i32(r.lucci ?? r.bonusExp ?? 0); // +30: TW Lucci delta (`v8[50]`)
    if (gameMode === ROOM_MODE.SURVIVAL) {
      w.u8(0).u8(0); // `CGOGameResultSurvival::sub_5088C4`
    } else if (gameMode === ROOM_MODE.CAPTAIN) {
      w.u8(r.captainFlag ?? 0).i32(-1); // `CGOGameResultCaptain::sub_4FE874`
    }
  }

  for (const s of activeHumanSlots) {
    const r = bySlot.get(s)!;
    w.u8(r.niceBanner ?? GAME_RESULT_NICE_BANNER.NONE);
  }
  return w;
}

/** S2C 124 — Room Start Restriction Notice (`CPrepareStage::sub_4D645F`: u8 code [0..3]) */
export function buildS2C124StartRestriction(code: number): PacketWriter {
  return PacketWriter.base(S2C_OP.ROOM_START_RESTRICTION).u8(code);
}

/** S2C 153 — Match End -> Return to Room Stage (`CGameStage::sub_4F2D1A`: u8 type, u8 unk; type=3 -> stage 19 Practice, else stage 12 Prepare) */
export function buildS2C153MatchReturn(type: number = MATCH_RETURN_TYPE.PREPARE, unk = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_RETURN_TO_ROOM).u8(type).u8(unk);
}

/** S2C 184 — Admin Room Control Notice (`sub_4B2BF3` / `sub_4D6E1B` / `sub_4F1D1B`: u8 code -> `"AdminControlRoom%d"`) */
export function buildS2C184AdminControlRoom(code: number): PacketWriter {
  return PacketWriter.base(S2C_OP.ADMIN_CONTROL_OR_GAME_STATE).u8(code);
}

/** S2C 231 — Prepare Stage Password Changed Notice (`CPrepareStage::sub_4D3FD6`: u8 ok) */
export function buildS2C231RoomPasswordChanged(ok: boolean): PacketWriter {
  return PacketWriter.base(S2C_OP.ROOM_PASSWORD_CHANGED).u8(ok ? 1 : 0);
}

/** S2C 29 — Lobby Event Notice Popup Dialog (`CLobbyStage::sub_4C5EB3 -> CEventNoticeDlg`: str title, str body, u16 unk, 8*u16 itemIds) */
export function buildS2C29EventNotice(title: string, body: string, itemIds: number[] = []): PacketWriter {
  const w = PacketWriter.base(S2C_OP.EVENT_NOTICE_DIALOG).str(title).str(body).u16(0);
  for (let i = 0; i < 8; i++) {
    w.u16((itemIds[i] ?? 0) & 0xffff);
  }
  return w;
}

/** S2C 117 — Action Denied: Not Room Chief (`CPrepareStage::sub_4D620D` -> `"BanCauseNoChief"`) */
export function buildS2C117BanCauseNoChief(): PacketWriter {
  return PacketWriter.base(S2C_OP.ROOM_BAN_CAUSE_NO_CHIEF);
}

/** S2C 118 — Ladder Queue Wait State (`CPrepareStage::sub_4D62E7` -> `"LadderWait"`) */
export function buildS2C118LadderWait(): PacketWriter {
  return PacketWriter.base(S2C_OP.LADDER_WAIT);
}

/** S2C 119 — Ladder Queue Cancelled (`CPrepareStage::sub_4D639F` -> `"LadderCancel"`) */
export function buildS2C119LadderCancel(): PacketWriter {
  return PacketWriter.base(S2C_OP.LADDER_CANCEL);
}

/** S2C 67 — Room Enter Cancel / Clear Loading Lock (`CLobbyStage::sub_4C192A`: empty) */
export function buildS2C67RoomEnterCancel(): PacketWriter {
  return PacketWriter.base(S2C_OP.ROOM_ENTER_CANCEL);
}

/** S2C 239 — Lobby Clear Room List Flag (`CLobbyStage::sub_4C12AD`: empty) */
export function buildS2C239LobbyClearList(): PacketWriter {
  return PacketWriter.base(S2C_OP.LOBBY_CLEAR_LIST);
}

/** S2C 241 — Ladder Rank Promotion / Demotion Notice (`CLobbyStage::sub_4C5FB4`: str charId, 7 * i32) */
export function buildS2C241LadderRankNotice(
  charId: string,
  newGrade: number,
  prevGrade: number,
  delta: number,
  direction: number,
  reward1 = 0,
  reward2 = 0,
  extra = 0,
): PacketWriter {
  return PacketWriter.base(S2C_OP.LADDER_RANK_NOTICE)
    .str(charId)
    .i32(newGrade)
    .i32(prevGrade)
    .i32(delta)
    .i32(direction)
    .i32(reward1)
    .i32(reward2)
    .i32(extra);
}

/** S2C 278 — UserMarket Expired Items Notice (`CLobbyStage::sub_4C5863`: str umId, u32 cnt, cnt * u32 itemSn) */
export function buildS2C278UmExpiredNotice(umId: string, itemSns: number[]): PacketWriter {
  const w = PacketWriter.base(S2C_OP.USER_MARKET_EXPIRED_NOTICE).str(umId).u32(itemSns.length >>> 0);
  for (const sn of itemSns) {
    w.u32(sn >>> 0);
  }
  return w;
}

/** S2C 279 — UserMarket Sold Items Notice (`CLobbyStage::sub_4C5AF3`: str umId, u32 cnt, cnt * [u32 itemSn, u32 price]) */
export function buildS2C279UmSoldNotice(
  umId: string,
  entries: Array<{ itemSn: number; price: number }>,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.USER_MARKET_SOLD_NOTICE).str(umId).u32(entries.length >>> 0);
  for (const e of entries) {
    w.u32(e.itemSn >>> 0).u32(e.price >>> 0);
  }
  return w;
}

/** S2C 15 — Guild User Only Notice (`CLobbyStage::sub_4C5DE7`: empty) */
export function buildS2C15GuildUserOnly(): PacketWriter {
  return PacketWriter.base(S2C_OP.GUILD_USER_ONLY_NOTICE);
}

/** S2C 87 — Guild Team Scores (`CPrepareStageGuild::sub_4CFA4F -> sub_4CF9D8`: u32 cnt, cnt * [u32 teamId, u32 wins, u32 losses]) */
export function buildS2C87GuildTeamScores(
  teams: Array<{ teamId: number; wins: number; losses: number }>,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.GUILD_TEAM_SCORES).u32(teams.length >>> 0);
  for (const t of teams) {
    w.u32(t.teamId >>> 0).u32(t.wins >>> 0).u32(t.losses >>> 0);
  }
  return w;
}
