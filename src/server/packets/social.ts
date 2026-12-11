import type { CharacterRow, InventoryRow, MemoRow, QuestRow } from "../../db/store.ts";
import {
  COUPLE_RESULT_CODE,
  EXCHANGE_EVENT,
  EXCHANGE_INVITE_RESP,
  FIND_USER_ROOM_NUM,
  FIND_USER_SERVER_KIND,
  ITEM_PART_SLOT,
  S2C_OP,
} from "../../protocol/opcodes.ts";
import { PacketWriter, writeSystemTime } from "../../protocol/packet.ts";
import {
  type PlayerPacketData,
  type SlotAccessoryData,
  writePlayerPacket,
  writeSlotAccessoryPacket,
} from "../../protocol/structs.ts";

import { wireCount } from "../../protocol/packet.ts";
export interface UserSimpleEntry {
  char: CharacterRow;
  isOnline?: boolean;
  guildIconVer?: number;
  levelIconItemId?: number;
  idDecoItemId?: number;
  roleFlag?: number;
}

export function extractIdDecoItemId(invItems: InventoryRow[] = []): number {
  return (
    invItems.find((i) => i.equipped !== 0 && i.slot_type === ITEM_PART_SLOT.ID_DECO_SLOT_TYPE && i.item_id > 0)
      ?.item_id ?? 0
  );
}

/** CUser::sub_4A42E8 (`S2C 102`, `S2C 113`) */
export function toPlayerPacket(
  c: CharacterRow,
  roleFlag = 0,
  opts?: { idDecoItemId?: number; levelIconItemId?: number },
): PlayerPacketData {
  return {
    charId: c.char_id,
    charType: c.char_type,
    charColor: Math.min(10, Math.max(0, c.rank_flag & 0xff)),
    level: c.rank_flag,
    rankFlag: c.level,
    wins: opts?.idDecoItemId ?? 0,
    draws: opts?.levelIconItemId ?? 0,
    losses: c.guild_id ?? 0,
    exp: roleFlag,
    genderOrFlags: c.gender,
    guildUnk: c.guild_id ?? 0,
    equip1: c.equip_1,
    equip2: c.equip_2,
    equip3: c.equip_3,
  };
}

/** UserSimpleInfo::sub_4A4FBD (`S2C 66`, `S2C 69`, `S2C 240`, `S2C 256`) */
export function toUserSimpleInfoPacket(entry: CharacterRow | UserSimpleEntry): PlayerPacketData {
  const e = "char" in entry ? entry : { char: entry };
  const c = e.char;
  return {
    charId: c.char_id,
    charType: e.isOnline === false ? 0 : 1,
    charColor: Math.min(10, Math.max(0, c.rank_flag & 0xff)),
    level: c.rank_flag,
    rankFlag: c.level,
    wins: e.idDecoItemId ?? 0,
    draws: e.levelIconItemId ?? 0,
    losses: c.guild_id ?? 0,
    exp: e.roleFlag ?? 0,
    genderOrFlags: c.gender,
    guildUnk: e.guildIconVer ?? 0,
    equip1: c.equip_1,
    equip2: c.equip_2,
    equip3: c.equip_3,
  };
}

export function buildCharacterAccessory(c: CharacterRow, invItems: InventoryRow[] = []): SlotAccessoryData {
  const bySlot = new Map<number, number>();
  if (c.equip_1 > 0) bySlot.set(1, c.equip_1);
  if (c.equip_2 > 0) bySlot.set(2, c.equip_2);
  if (c.equip_3 > 0) bySlot.set(3, c.equip_3);
  for (const it of invItems) {
    if (it.equipped !== 0 && it.item_id > 0 && !bySlot.has(it.part_slot)) {
      bySlot.set(it.part_slot, it.item_id);
    }
  }
  const equips = Array.from(bySlot.entries())
    .sort((a, b) => a[0] - b[0])
    .map(([partSlot, itemId]) => ({ partSlot, itemId }));
  return { equips, stocks: [], f1: 0, f2: 0, f3: 0, val33: 0, extras: [] };
}

/** S2C 58 — Gachapon / Basket Rare Prize Announcement (`sub_4A8537`: reads `boxItemId` -> `prizeItemId` in `CUserItemMan`) */
export function buildS2C58GachaBroadcast(
  boxItemId: number,
  prizeItemId: number,
  winnerNick: string,
  extra = "",
): PacketWriter {
  return PacketWriter.base(S2C_OP.RARE_PRIZE_BROADCAST).u32(boxItemId).u32(prizeItemId).str(winnerNick).str(extra);
}

/** S2C 66 — Friends / Guild user list (`sub_4A51B5`, reply to C2S 80 / C2S 296) */
export function buildS2C66Friends(ver: number, friends: Array<CharacterRow | UserSimpleEntry>): PacketWriter {
  const pageEntries = friends.slice(0, 11);
  const w = PacketWriter.base(S2C_OP.FRIEND_OR_GUILD_USER_LIST).u16(ver).u8(wireCount(pageEntries.length, 0xff, "pageEntries.length"));
  for (const f of pageEntries) writePlayerPacket(w, toUserSimpleInfoPacket(f));
  return w;
}

/** S2C 69 — Online user list (`sub_4A5114`, reply to C2S 64 / C2S 296) */
export function buildS2C69OnlineUsers(ver: number, users: Array<CharacterRow | UserSimpleEntry>): PacketWriter {
  const pageEntries = users.slice(0, 11);
  const w = PacketWriter.base(S2C_OP.ONLINE_USER_LIST).u16(ver).u8(wireCount(pageEntries.length, 0xff, "pageEntries.length"));
  for (const u of pageEntries) writePlayerPacket(w, toUserSimpleInfoPacket(u));
  return w;
}

/** S2C 240 — Top-3 Lobby User Banner (`sub_4A522B`) */
export function buildS2C240TopUsers(users: Array<CharacterRow | UserSimpleEntry>): PacketWriter {
  const top = users.slice(0, 3);
  const w = PacketWriter.base(S2C_OP.LOBBY_TOP_USERS).u8(wireCount(top.length, 0xff, "top.length"));
  for (const u of top) writePlayerPacket(w, toUserSimpleInfoPacket(u));
  return w;
}

export interface UserInfoCoupleData {
  ringLevel: number;
  partnerCharId: string;
  anniversaryDays: number;
  bio: string;
  message: string;
}

/** S2C 70 — PUserInfoResult (`sub_4368BF`, LE raw ints via sub_697640!) */
export function buildS2C70UserInfo(
  ok: boolean,
  c?: CharacterRow,
  guildName = "",
  couple?: UserInfoCoupleData | null,
  opts?: {
    isSelf?: boolean;
    channelIdx?: number;
    channelName?: string;
    roomIdx?: number;
    roomName?: string;
    expPerLevel?: number;
  },
): PacketWriter {
  if (!ok || !c) {
    return PacketWriter.base(S2C_OP.USER_INFO_RESULT).u32LE(0);
  }
  const w = PacketWriter.base(S2C_OP.USER_INFO_RESULT);
  const rawU8 = (v: number) => w.u8(v);
  const isSelf = opts?.isSelf ?? true;
  const publicFlag = c.profile_public !== undefined ? (c.profile_public ? 1 : 0) : 1;
  const canViewPrivate = isSelf || publicFlag === 1;
  const expStep = opts?.expPerLevel ?? 1000;
  const nextLevelExp = Math.max(expStep, c.exp + expStep);

  w.u32LE(1) // +36 ok != 0
    .u32LE(isSelf ? 1 : 0); // +28 isSelf (1 shows private fields)
  if (isSelf) rawU8(1); // +32 byte only read when +28 == 1 (`L52937`)
  w.str(canViewPrivate ? (c.real_name || c.nick.slice(0, 12)) : ""); // +68 realName; hide personal name on private peer profiles
  rawU8(canViewPrivate ? c.gender : 0); // +140 gender (`L52940`, 0=Male, 1=Female)
  w.str(canViewPrivate ? (c.intro ?? "") : ""); // +428 CProfileWnd 90-char intro
  w.str(canViewPrivate ? (c.profile_comment ?? "") : ""); // +404 location/comment
  rawU8(publicFlag); // +400 publicFlag (`L52943`, 0=Private, 1=Public)
  w.u32LE(c.wins) // +144
    .u32LE(c.draws) // +148
    .u32LE(c.losses) // +152
    .u32LE(c.exp) // +164
    .u32LE(nextLevelExp); // +168 (`L298479` "%d / %d")
  rawU8(c.level & 0xff); // +341
  w.u32LE(opts?.channelIdx ?? 0); // +344 channelIdx
  w.str(opts?.channelName ?? ""); // +348 channelName (`L298762`)
  w.u16LE(opts?.roomIdx ?? 0); // +372 roomIdx (`L298763`)
  w.str(opts?.roomName ?? c.title); // +376 roomName / title (`L298764`)
  w.u32LE(0); // +180 ladder WinPoints (`L298634`)
  rawU8(c.rank_flag & 0xff); // +184 ladder grade (`L298526`: 0=NoGrade, 1..10=1..10段)
  for (let i = 0; i < 7; i++) w.u32LE(0); // +188..+212 ladder wins/draws/losses/rank & extra
  for (let i = 0; i < 10; i++) {
    w.u32LE(0);
    rawU8(0);
    w.u32LE(0);
  }
  w.u32LE(c.wins).u32LE(c.losses); // +156, +160 monster/extra wins, losses
  w.str(""); // +452
  w.u16LE(0); // +476
  w.str(c.char_id) // +44 (`L295657`)
    .str(c.nick) // +92 (`L295732`, `L298765`)
    .str(guildName); // +116 (`L295792`, `L296259`)
  w.u32LE(0) // +172 guild points (`L295788`)
    .u32LE(0) // +176
    .u32LE(c.guild_id ?? 0) // +332 (`L296310`)
    .u32LE(0); // +336 (`L296311`)
  rawU8(0); // +340
  w.u32LE(1) // +480 has_record_stats (`sub_55764F`)
    .u32LE(c.wins)
    .u32LE(c.draws)
    .u32LE(c.losses)
    .u32LE(c.exp);
  w.u32LE(c.guild_id ?? 0); // +40 (`L298767`)
  if (couple) {
    w.u32LE(1); // +500 has_couple (`sub_53E87F`)
    rawU8(couple.ringLevel & 0xff);
    w.str(couple.partnerCharId);
    w.u32LE(couple.anniversaryDays);
    w.str(couple.bio);
    w.str(couple.message);
  } else {
    w.u32LE(0);
    rawU8(0);
    w.str("");
    w.u32LE(0);
    w.str("").str("");
  }
  return w;
}

/** S2C 71 — Find User Result (`CChatStage::sub_4ACB63` in response to `C2S 68`) */
export function buildS2C71FindUserResult(opts: {
  found: boolean;
  targetId?: string;
  serverKind?: number; // 0=offline, 1=login, 10=channel/room, 11=shop
  channelIdx?: number;
  serverName?: string;
  roomNum?: number; // 0xffff=lobby, 0xfffe=playing, >=0=roomIdx
  roomName?: string;
}): PacketWriter {
  if (!opts.found) {
    return PacketWriter.base(S2C_OP.FIND_USER_RESULT).u8(0);
  }
  return PacketWriter.base(S2C_OP.FIND_USER_RESULT)
    .u8(1)
    .str(opts.targetId ?? "")
    .u8(opts.serverKind ?? FIND_USER_SERVER_KIND.OFFLINE)
    .u32(opts.channelIdx ?? 0)
    .str(opts.serverName ?? "")
    .u16(opts.roomNum ?? FIND_USER_ROOM_NUM.IN_LOBBY)
    .str(opts.roomName ?? "");
}

/** S2C 73 — 1:1 Exchange Invite/Reply (`CChatStage::sub_4AF840`: 0=invite, 1=yes, 2=no, 5=noUser, 6=cantAsk, 8=busy, 9=2PUser) */
export function buildS2C73ExchangeInvite(op: number, charId: string, ignoreFlag = 0): PacketWriter {
  const w = PacketWriter.base(S2C_OP.EXCHANGE_INVITE_EVENT).u8(op).str(charId);
  if (op === EXCHANGE_INVITE_RESP.ASK_EXCHANGE) w.u8(ignoreFlag);
  return w;
}

/** S2C 77 — Speaker Banner Notice (`CChatStage::sub_4A9245`) */
export function buildS2C77Speaker(flag: number, text: string): PacketWriter {
  return PacketWriter.base(S2C_OP.SPEAKER_BANNER).u8(flag).str(text);
}

function writeStockContainer(
  w: PacketWriter,
  lucci: number,
  items: Array<{ itemSn: number; expiresAtMs: number }>,
): void {
  w.u32(lucci).u8(wireCount(items.length, 0xff, "items.length"));
  for (const it of items) {
    w.u32(it.itemSn);
    writeSystemTime(w, it.expiresAtMs);
  }
}

/** S2C 126 — Exchange Reset (`CExchangeStage` -> `sub_558918`) */
export function buildS2C126ExchangeReset(flag = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.EXCHANGE_UI_STATE).u8(flag);
}

/** S2C 127 — Exchange State Machine (`CExchangeStage::sub_559DCC`, act `1..18`) */
export function buildS2C127ExchangeState(
  act: number,
  charId = "",
  taxA = 0,
  taxB = 0,
  containers: Array<{ lucci: number; items: Array<{ itemSn: number; expiresAtMs: number }> }> = [],
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.EXCHANGE_EVENT).u8(act);
  if (
    act === EXCHANGE_EVENT.EX_UNLOCKED ||
    act === EXCHANGE_EVENT.CONFIRM ||
    act === EXCHANGE_EVENT.CANCELED ||
    act === EXCHANGE_EVENT.RESET ||
    act === EXCHANGE_EVENT.EXCHANGE_PRESSED ||
    act === EXCHANGE_EVENT.LEAVED ||
    act === EXCHANGE_EVENT.JOINED
  ) {
    w.str(charId);
  } else if (act === EXCHANGE_EVENT.COMMIT_EXCHANGE) {
    for (let i = 0; i < 2; i++) {
      const c = containers[i];
      writeStockContainer(w, c?.lucci ?? 0, c?.items ?? []);
    }
  } else if (act === EXCHANGE_EVENT.LUCCI_TAX) {
    w.str(charId).u32(taxA).u32(taxB);
  }
  return w;
}

/**
 * 交易欄位每側容量。CA.exe 的 `CExchangeStage` 交易側為 `CStockContainerView`，其建構子以 4 建立
 * `CStockContainer`（`this[6] = 4`）。S2C 128 讀取端 `sub_55D805`：若數量 > 容量，會清空容器且**不讀取後續條目**，
 * 造成封包錯位，因此伺服器不得送出或接受超過此值的條目。
 */
export const EXCHANGE_SIDE_CAPACITY = 4;

/** S2C 128 — Exchange Partner Offer Container Update (`CExchangeStage::sub_5578FF`) */
export function buildS2C128ExchangeContainer(
  slot: number,
  lucci: number,
  items: Array<{ itemSn: number; expiresAtMs: number }>,
): PacketWriter {
  if (items.length > EXCHANGE_SIDE_CAPACITY) {
    throw new RangeError(`Exchange offer exceeds client capacity ${EXCHANGE_SIDE_CAPACITY}: ${items.length}`);
  }
  const w = PacketWriter.base(S2C_OP.EXCHANGE_OFFER_CONTAINER).u8(slot);
  writeStockContainer(w, lucci, items);
  return w;
}

function writeSlotFanfareBody(
  w: PacketWriter,
  equips: Array<{ partSlot: number; itemId: number }>,
  effectItemId: number,
  charType: number,
): PacketWriter {
  const valid = equips.filter((e) => e.partSlot >= 0 && e.partSlot <= ITEM_PART_SLOT.MAX_EQUIP_PART_SLOT).slice(0, 255);
  w.u8(wireCount(valid.length, 0xff, "valid.length"));
  for (const eq of valid) {
    w.u8(eq.partSlot).u16(eq.itemId);
  }
  return w.u16(effectItemId).u8(charType).u16(0).u16(0);
}

/** S2C 220 — CUserPageDialog Target Avatar (`sub_544049` -> `sub_49D0A6`) */
export function buildS2C220UserAvatar(
  equips: Array<{ partSlot: number; itemId: number }>,
  effectItemId = 0,
  charType = 1,
): PacketWriter {
  return writeSlotFanfareBody(PacketWriter.base(S2C_OP.USER_PAGE_AVATAR), equips, effectItemId, charType);
}

/** S2C 221 — CCoupleWnd Partner Avatar & Record (`sub_53E0E5` -> `sub_49D0A6` + `u32 wins, u32 losses`) */
export function buildS2C221CoupleAvatar(
  equips: Array<{ partSlot: number; itemId: number }>,
  effectItemId = 0,
  charType = 1,
  wins = 0,
  losses = 0,
): PacketWriter {
  return writeSlotFanfareBody(PacketWriter.base(S2C_OP.COUPLE_PARTNER_AVATAR), equips, effectItemId, charType)
    .u32(wins)
    .u32(losses);
}

/** S2C 222 — CCoupleWnd Partner Couple Message (`sub_53EC90`: `str message`) */
export function buildS2C222CoupleMsg(message: string): PacketWriter {
  return PacketWriter.base(S2C_OP.COUPLE_PARTNER_MESSAGE).str(message);
}

/** S2C 224 — CMyPageDialog Profile Result (`sub_5493B7` -> `sub_546C6B`, TW `sub_5CEA88(23)==0`) */
export function buildS2C224MyPageResult(
  ok = true,
  intro = "",
  fxstockVer = 0,
  stringtableVer = 0,
  packagemapVer = 0,
  emblems: Array<{ slotIdx: number; emblemId: number; text: string }> = [],
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.MY_PAGE_PROFILE_RESULT).u8(ok ? 1 : 0);
  if (ok) {
    w.u32(fxstockVer)
      .u32(stringtableVer)
      .u32(packagemapVer)
      .str(intro)
      .i32(emblems.length);
    for (const em of emblems) {
      w.u8(em.slotIdx).u32(em.emblemId).str(em.text);
    }
  }
  return w;
}

/** S2C 242 — Memo action ack (`sub_4838E8`) */
export function buildS2C242MemoAck(code: number): PacketWriter {
  return PacketWriter.base(S2C_OP.MEMO_ACTION_ACK).u8(code);
}

/** S2C 243 — Memo inbox list (`sub_484465`, Taiwan UTC+8 local timestamp) */
export function buildS2C243MemoList(memos: MemoRow[]): PacketWriter {
  const w = PacketWriter.base(S2C_OP.MEMO_INBOX_LIST).u8(15).u8(wireCount(memos.length, 0xff, "memos.length"));
  for (const m of memos) {
    const d = new Date(m.sent_at + 8 * 3600_000);
    w.u32(m.id)
      .str(m.from_id)
      .str(m.body)
      .u16(d.getUTCMonth() + 1)
      .u16(d.getUTCDate())
      .u16(d.getUTCHours())
      .u16(d.getUTCMinutes())
      .u8(m.is_read);
  }
  return w;
}

/** S2C 248 — Quest Log Sync (`sub_4B9DB6` / `sub_552332` + `sub_5C649C`, 28B LE entries) */
export function buildS2C248QuestSync(localSlot: number, activeQuestId: number, entries: QuestRow[]): PacketWriter {
  const w = PacketWriter.base(S2C_OP.QUEST_LOG_SYNC).u8(localSlot).u32(activeQuestId).i32(entries.length);
  for (const q of entries) {
    w.u32LE(q.quest_id)
      .u32LE(q.log1)
      .u32LE(q.log2)
      .u32LE(q.log3)
      .u32LE(q.log4)
      .u32LE(q.log5)
      .u32LE(q.log6);
  }
  return w;
}

/** S2C 250 — Couple State Sync (`sub_5BBF91`, TW `feat 30=1`) */
export function buildS2C250CoupleSync(
  entries: Array<{
    hasCouple: boolean;
    ringLevel: number;
    partnerNick: string;
    anniversaryDays?: number;
    dateStr?: string;
  }>,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.COUPLE_STATE_SYNC).u8(wireCount(entries.length, 0xff, "entries.length"));
  for (const e of entries) {
    w.u8(e.hasCouple ? 1 : 0);
    if (e.hasCouple) {
      w.u8(e.ringLevel).str(e.partnerNick);
    }
    const anniv = e.anniversaryDays ?? 0;
    w.u16(anniv);
    if (anniv !== 0) {
      w.str(e.dateStr ?? "");
    }
  }
  return w;
}

/** S2C 251 — Couple Proposal Received (`sub_5BAA90`) */
export function buildS2C251CoupleProposal(
  localSlot: number,
  fromCharId: string,
  message: string,
  state = 1,
): PacketWriter {
  return PacketWriter.base(S2C_OP.COUPLE_PROPOSAL_RECEIVED).u8(localSlot).str(fromCharId).str(message).u8(state);
}

/** S2C 252 — Couple Result (`sub_5BBD3E`: status 12 = accepted!) */
export function buildS2C252CoupleResult(
  localSlot: number,
  status: number,
  partnerCharId: string,
  partnerNick: string,
  ringLevel = 1,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.COUPLE_RESULT).u8(localSlot).u8(status).str(partnerCharId).str(partnerNick);
  if (status === COUPLE_RESULT_CODE.ACCEPTED) w.u8(ringLevel);
  return w;
}

/** S2C 254 — Couple Divorce (`sub_5BC155`) */
export function buildS2C254CoupleDivorce(localSlot = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.COUPLE_DIVORCE_NOTICE).u8(localSlot);
}

/** S2C 244 — Single Memo Delete Ack (`sub_47F653`: u8 ok -> triggers C2S 298 inbox refresh) */
export function buildS2C244MemoDeleteAck(ok = true): PacketWriter {
  return PacketWriter.base(S2C_OP.MEMO_NOTIFY_244).u8(ok ? 1 : 0);
}

/** S2C 245 — Delete All Memos Ack (`sub_47F66A`: u8 ok -> triggers C2S 298 inbox refresh) */
export function buildS2C245MemoDeleteAck(ok = true): PacketWriter {
  return PacketWriter.base(S2C_OP.MEMO_NOTIFY_245).u8(ok ? 1 : 0);
}

/** S2C 256 — Per-local-player UserSimpleInfo Refresh (`sub_4B96F3` -> `sub_4A527F` -> `sub_4A4FBD`) */
export function buildS2C256GuildSync(
  entries: Array<{
    char: CharacterRow;
    guildIconVer?: number;
    idDecoItemId?: number;
    levelIconItemId?: number;
    val?: number;
    flag?: number;
  } | null>,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.LOCAL_USER_GUILD_SYNC);
  for (const e of entries) {
    if (!e) {
      w.u8(0);
      continue;
    }
    w.u8(1);
    writePlayerPacket(
      w,
      toUserSimpleInfoPacket({
        char: e.char,
        isOnline: true,
        guildIconVer: e.guildIconVer,
        idDecoItemId: e.idDecoItemId,
        levelIconItemId: e.levelIconItemId,
      }),
    );
    w.u32(e.val ?? e.char.guild_id ?? 0).u8(e.flag ?? 0);
  }
  return w;
}

/** S2C 246 — Messenger New Mail Flag (`CNMClientDlg::sub_5E369D`: u8 hasNewMail) */
export function buildS2C246NewMailFlag(hasNewMail: boolean): PacketWriter {
  return PacketWriter.base(S2C_OP.MESSENGER_FLAG_246).u8(hasNewMail ? 1 : 0);
}

/** S2C 72 — Interaction Invite Dispatch (`u8 op, str charId, u8 flag`) */
export function buildS2C72InteractionInvite(op = 0, charId = "", flag = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.INTERACTION_INVITE_DISPATCH)
    .u8(op & 0xff)
    .str(charId)
    .u8(flag & 0xff);
}

export type ChatSlotNoticePayload =
  | { kind: 0; message: string }
  | { kind: 1 | 3; pct: number }
  | { kind: 2 | 5 | 7; bonus: number; localSlot: number }
  | { kind: 4 | 6 }
  | { kind: 8; bonus: number; localSlot: number; bossName: string }
  | { kind: 9; bonus: number; localSlot: number };

/** S2C 120 — Chat / Match Slot Bonus Notice (`CChatStage::sub_4AA868`, sub-kinds `0..9`) */
export function buildS2C120ChatSlotNotice(payload: ChatSlotNoticePayload): PacketWriter {
  const w = PacketWriter.base(S2C_OP.CHAT_SLOT_NOTICE).u8(payload.kind & 0xff);
  switch (payload.kind) {
    case 0:
      return w.str(payload.message);
    case 1:
    case 3:
      return w.u16(payload.pct & 0xffff);
    case 2:
    case 5:
    case 7:
      return w.u16(payload.bonus & 0xffff).u8(payload.localSlot & 0xff);
    case 4:
    case 6:
      return w;
    case 8:
      return w
        .u16(payload.bonus & 0xffff)
        .u8(payload.localSlot & 0xff)
        .str(payload.bossName);
    case 9:
      return w.u16(payload.bonus & 0xffff).u16(payload.localSlot & 0xffff);
  }
}

/** S2C 129 — Exchange Participant Equip / Accessory Sync (`CExchangeStage::sub_55AA90`) */
export function buildS2C129ExchangeEquipList(slots: SlotAccessoryData[]): PacketWriter {
  const w = PacketWriter.base(S2C_OP.EXCHANGE_EQUIP_LIST);
  for (const acc of slots) {
    writeSlotAccessoryPacket(w, acc);
  }
  return w;
}

/** S2C 131 — Event 2004 Slot Notice (`CEvent2004Component::sub_4FF201 -> sub_4FF169`: str charId) */
export function buildS2C131Event2004Notice(charId: string): PacketWriter {
  return PacketWriter.base(S2C_OP.EVENT_2004_NOTICE).str(charId);
}
