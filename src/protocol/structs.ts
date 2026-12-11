import { ROOM_DELTA_MASK, SLOT_AVATAR_FLAG } from "./opcodes.ts";
import type { PacketReader, PacketWriter } from "./packet.ts";

/** Section 7 shared wire structures — checked against the tracked references/decompilation/CA.exe.c. */

import { wireCount } from "./packet.ts";
export interface SlotAvatar3B {
  open?: boolean; // bit 0 (byte[0] & 1): 0=open, 1=closed (`sub_4D0B76`, `sub_4D2888`, `sub_4D324D`)
  isHost?: boolean; // bit 1 (byte[0] & 2): 1=host, 0=guest (`sub_4DA4C9`, `sub_5A6AC3`, `sub_558347`)
  readyOrStateBit: number; // bits 2..4 ((byte[0] >> 2) & 7): 0=unready, 1 (0x04)=ready, 7 (0x1C)=inGame
  rawByte0: number;
  charId: number; // byte[1] & 0x3F
  colorId: number; // byte[2] & 0x1F
}

export function encodeSlotAvatar3B(v: SlotAvatar3B): Uint8Array {
  const closedBit = v.open !== undefined ? (v.open ? SLOT_AVATAR_FLAG.OPEN : SLOT_AVATAR_FLAG.CLOSED) : v.rawByte0 & 1;
  const hostBit = v.isHost !== undefined ? (v.isHost ? SLOT_AVATAR_FLAG.HOST : 0) : v.rawByte0 & 2;
  const stateBits = ((v.readyOrStateBit & 0x07) << 2) & SLOT_AVATAR_FLAG.IN_GAME;
  const byte0 = (v.rawByte0 & 0xe0) | closedBit | hostBit | stateBits;
  return new Uint8Array([byte0, v.charId & 0x3f, v.colorId & 0x1f]);
}

export function decodeSlotAvatar3B(raw: Uint8Array): SlotAvatar3B {
  const b0 = raw[0] ?? 0;
  const b1 = raw[1] ?? 0;
  const b2 = raw[2] ?? 0;
  return {
    open: (b0 & SLOT_AVATAR_FLAG.CLOSED) === 0,
    isHost: (b0 & SLOT_AVATAR_FLAG.HOST) !== 0,
    readyOrStateBit: (b0 >> 2) & 0x07,
    rawByte0: b0,
    charId: b1 & 0x3f,
    colorId: b2 & 0x1f,
  };
}

export interface PlayerPacketData {
  charId: string;
  charType: number;
  charColor: number;
  level: number;
  rankFlag: number;
  wins: number;
  draws: number;
  losses: number;
  exp: number;
  genderOrFlags: number;
  guildUnk: number;
  equip1: number;
  equip2: number;
  equip3: number;
}

/** sub_4A42E8 / sub_4A4FBD — 14 sequential fields */
export function writePlayerPacket(w: PacketWriter, p: PlayerPacketData): void {
  w.str(p.charId)
    .u8(p.charType)
    .u8(p.charColor)
    .u32(p.level)
    .u16(p.rankFlag)
    .u32(p.wins)
    .u32(p.draws)
    .u32(p.losses)
    .u32(p.exp)
    .u8(p.genderOrFlags)
    .u16(p.guildUnk)
    .u16(p.equip1)
    .u16(p.equip2)
    .u16(p.equip3);
}

export function readPlayerPacket(r: PacketReader): PlayerPacketData {
  return {
    charId: r.str(),
    charType: r.u8(),
    charColor: r.u8(),
    level: r.u32(),
    rankFlag: r.u16(),
    wins: r.u32(),
    draws: r.u32(),
    losses: r.u32(),
    exp: r.u32(),
    genderOrFlags: r.u8(),
    guildUnk: r.u16(),
    equip1: r.u16(),
    equip2: r.u16(),
    equip3: r.u16(),
  };
}

export interface SlotAccessoryData {
  equips: Array<{ partSlot: number; itemId: number }>;
  stocks: Array<{ a: number; b: number; c: number }>;
  f1: number;
  f2: number;
  f3: number;
  val33: number;
  extras: Array<{ a: number; b: number; c: number }>;
}

export interface SetPlayerPacketData {
  slot: number;
  userSn: number;
  hasExt: number;
  localIdx: number;
  slotState: number;
  unk: number;
  extVal?: number;
  avatar3b: SlotAvatar3B;
  player: PlayerPacketData;
  guildId: number;
  coupleFlag: number;
  // feat 15=true in TW (L53524)
  coupleNick?: string;
  coupleVal?: number;
}

/** sub_437337 — CSetPlayerPacket (with feat 15 TW fields) */
export function writeSetPlayerPacket(w: PacketWriter, p: SetPlayerPacketData, feat15 = true): void {
  w.u8(p.slot)
    .u32(p.userSn)
    .u8(p.hasExt)
    .u8(p.localIdx)
    .u8(p.slotState)
    .u8(p.unk);
  if (p.hasExt !== 0) {
    w.u8(p.extVal ?? 0);
  }
  w.buffer(encodeSlotAvatar3B(p.avatar3b));
  writePlayerPacket(w, p.player);
  w.u32(p.guildId).u8(p.coupleFlag);
  if (feat15) {
    w.str(p.coupleNick ?? "").u32(p.coupleVal ?? 0);
  }
}

export function readSetPlayerPacket(r: PacketReader, feat15 = true): SetPlayerPacketData {
  const slot = r.u8();
  const userSn = r.u32();
  const hasExt = r.u8();
  const localIdx = r.u8();
  const slotState = r.u8();
  const unk = r.u8();
  const extVal = hasExt !== 0 ? r.u8() : undefined;
  const avatar3b = decodeSlotAvatar3B(r.buffer(3));
  const player = readPlayerPacket(r);
  const guildId = r.u32();
  const coupleFlag = r.u8();
  let coupleNick: string | undefined;
  let coupleVal: number | undefined;
  if (feat15) {
    coupleNick = r.str();
    coupleVal = r.u32();
  }
  return {
    slot,
    userSn,
    hasExt,
    localIdx,
    slotState,
    unk,
    extVal,
    avatar3b,
    player,
    guildId,
    coupleFlag,
    coupleNick,
    coupleVal,
  };
}

/** sub_437484 — CSlotAccessoryPacket */
export function writeSlotAccessoryPacket(w: PacketWriter, a: SlotAccessoryData): void {
  w.u8(wireCount(a.equips.length, 0xff, "a.equips.length"));
  if (a.equips.length > 0) {
    w.u8(0);
    for (const eq of a.equips) {
      w.u8(eq.partSlot).u16(eq.itemId);
    }
  }
  w.u8(wireCount(a.stocks.length, 0xff, "a.stocks.length"));
  if (a.stocks.length > 0) {
    w.u8(0);
    for (const st of a.stocks) {
      w.u32(st.a).u32(st.b).u32(st.c);
    }
  }
  w.u8(a.f1).u8(a.f2).u8(a.f3).u32(a.val33);
  w.u8(wireCount(a.extras.length, 0xff, "a.extras.length"));
  for (const ex of a.extras) {
    w.u32(ex.a).u32(ex.b).u32(ex.c);
  }
}

export function readSlotAccessoryPacket(r: PacketReader): SlotAccessoryData {
  const equipCnt = r.u8();
  const equips: Array<{ partSlot: number; itemId: number }> = [];
  if (equipCnt > 0) {
    r.u8();
    for (let i = 0; i < equipCnt; i++) {
      equips.push({ partSlot: r.u8(), itemId: r.u16() });
    }
  }
  const stockCnt = r.u8();
  const stocks: Array<{ a: number; b: number; c: number }> = [];
  if (stockCnt > 0) {
    r.u8();
    for (let i = 0; i < stockCnt; i++) {
      stocks.push({ a: r.u32(), b: r.u32(), c: r.u32() });
    }
  }
  const f1 = r.u8();
  const f2 = r.u8();
  const f3 = r.u8();
  const val33 = r.u32();
  const extraCnt = r.u8();
  const extras: Array<{ a: number; b: number; c: number }> = [];
  for (let i = 0; i < extraCnt; i++) {
    extras.push({ a: r.u32(), b: r.u32(), c: r.u32() });
  }
  return { equips, stocks, f1, f2, f3, val33, extras };
}

export interface RoomWireInfo {
  roomSn: number;
  title: string;
  mode: number;
  mapSub: number;
  stateFlag: number;
  mapId: number;
  curPlayers: number;
  maxPlayers: number;
  hasPw: number;
  ruleFlags: number;
  itemMode: number;
}

/** sub_4C1B1B — Full RoomInfo (S2C 82) */
export function writeRoomInfo(w: PacketWriter, rm: RoomWireInfo): void {
  w.u32(rm.roomSn)
    .str(rm.title)
    .u8(rm.mode)
    .u8(rm.mapSub)
    .u8(rm.stateFlag)
    .u16(rm.mapId)
    .u8(rm.curPlayers)
    .u8(rm.maxPlayers)
    .u8(rm.hasPw)
    .u32(rm.ruleFlags)
    .u8(rm.itemMode);
}

export function readRoomInfo(r: PacketReader): RoomWireInfo {
  return {
    roomSn: r.u32(),
    title: r.str(),
    mode: r.u8(),
    mapSub: r.u8(),
    stateFlag: r.u8(),
    mapId: r.u16(),
    curPlayers: r.u8(),
    maxPlayers: r.u8(),
    hasPw: r.u8(),
    ruleFlags: r.u32(),
    itemMode: r.u8(),
  };
}

/** sub_4C1C0A — RoomInfoLite (S2C 84, omits stateFlag and mapId) */
export function writeRoomInfoLite(w: PacketWriter, rm: Omit<RoomWireInfo, "stateFlag" | "mapId">): void {
  w.u32(rm.roomSn)
    .str(rm.title)
    .u8(rm.mode)
    .u8(rm.mapSub)
    .u8(rm.curPlayers)
    .u8(rm.maxPlayers)
    .u8(rm.hasPw)
    .u32(rm.ruleFlags)
    .u8(rm.itemMode);
}

export interface RoomDeltaFields {
  roomSn: number;
  stateFlag?: number; // 0x01
  mapId?: number; // 0x02
  ruleFlags?: number; // 0x02
  curPlayers?: number; // 0x04
  maxPlayers?: number; // 0x08
  mode?: number; // 0x20 (NOTE: checked BEFORE 0x10!)
  title?: string; // 0x10
  itemMode?: number; // 0x40
  reset?: { title: string; mode: number; hasPw: number; mapSub: number }; // 0x80
}

/**
 * sub_4C32E4 — RoomDelta (S2C 85).
 * Strictly preserves CA.exe bit check order: 0x01, 0x02, 0x04, 0x08, 0x20, 0x10, 0x40, 0x80!
 */
export function writeRoomDelta(w: PacketWriter, d: RoomDeltaFields): void {
  let mask = 0;
  if (d.stateFlag !== undefined) mask |= ROOM_DELTA_MASK.STATE_FLAG;
  if (d.mapId !== undefined && d.ruleFlags !== undefined) mask |= ROOM_DELTA_MASK.MAP_AND_RULES;
  if (d.curPlayers !== undefined) mask |= ROOM_DELTA_MASK.CUR_PLAYERS;
  if (d.maxPlayers !== undefined) mask |= ROOM_DELTA_MASK.MAX_PLAYERS;
  if (d.title !== undefined) mask |= ROOM_DELTA_MASK.TITLE;
  if (d.mode !== undefined) mask |= ROOM_DELTA_MASK.MODE;
  if (d.itemMode !== undefined) mask |= ROOM_DELTA_MASK.ITEM_MODE;
  if (d.reset !== undefined) mask |= ROOM_DELTA_MASK.FULL_METADATA;

  w.u32(d.roomSn).u8(mask);
  if ((mask & ROOM_DELTA_MASK.STATE_FLAG) !== 0) w.u8(d.stateFlag!);
  if ((mask & ROOM_DELTA_MASK.MAP_AND_RULES) !== 0) w.u16(d.mapId!).u32(d.ruleFlags!);
  if ((mask & ROOM_DELTA_MASK.CUR_PLAYERS) !== 0) w.u8(d.curPlayers!);
  if ((mask & ROOM_DELTA_MASK.MAX_PLAYERS) !== 0) w.u8(d.maxPlayers!);
  if ((mask & ROOM_DELTA_MASK.MODE) !== 0) w.u8(d.mode!);
  if ((mask & ROOM_DELTA_MASK.TITLE) !== 0) w.str(d.title!);
  if ((mask & ROOM_DELTA_MASK.ITEM_MODE) !== 0) w.u8(d.itemMode!);
  if ((mask & ROOM_DELTA_MASK.FULL_METADATA) !== 0) {
    w.str(d.reset!.title).u8(d.reset!.mode).u8(d.reset!.hasPw).u8(d.reset!.mapSub);
  }
}

export function readRoomDelta(r: PacketReader): RoomDeltaFields {
  const roomSn = r.u32();
  const mask = r.u8();
  const out: RoomDeltaFields = { roomSn };
  if ((mask & ROOM_DELTA_MASK.STATE_FLAG) !== 0) out.stateFlag = r.u8();
  if ((mask & ROOM_DELTA_MASK.MAP_AND_RULES) !== 0) {
    out.mapId = r.u16();
    out.ruleFlags = r.u32();
  }
  if ((mask & ROOM_DELTA_MASK.CUR_PLAYERS) !== 0) out.curPlayers = r.u8();
  if ((mask & ROOM_DELTA_MASK.MAX_PLAYERS) !== 0) out.maxPlayers = r.u8();
  if ((mask & ROOM_DELTA_MASK.MODE) !== 0) out.mode = r.u8();
  if ((mask & ROOM_DELTA_MASK.TITLE) !== 0) out.title = r.str();
  if ((mask & ROOM_DELTA_MASK.ITEM_MODE) !== 0) out.itemMode = r.u8();
  if ((mask & ROOM_DELTA_MASK.FULL_METADATA) !== 0) {
    out.reset = {
      title: r.str(),
      mode: r.u8(),
      hasPw: r.u8(),
      mapSub: r.u8(),
    };
  }
  return out;
}

export interface InventoryItemWire {
  itemId: number; // +0 (`sub_594ECF` -> `sub_597E6F`)
  partSlot: number; // +84 (`255` = unequipped in bag, `0..23` = equipped slot)
  itemSn: number; // +96 (DB SN / aux)
  meta: string;
  expiresAtMs: number;
  qtyOrUses: number;
  equipFlag: number;
}

/** sub_594ECF — InventoryItem inside S2C 194 (expiresAtMs <= 0 -> OLE 100000.0 unlimited in CA.exe) */
export function writeInventoryItem(w: PacketWriter, it: InventoryItemWire): void {
  w.u32(it.itemId)
    .u8(it.partSlot)
    .u32(it.itemSn)
    .str(it.meta);
  if (it.expiresAtMs <= 0) {
    w.f64LE(100000.0);
  } else {
    w.oleDate(it.expiresAtMs);
  }
  w.u32(it.qtyOrUses).u8(it.equipFlag);
}

export function readInventoryItem(r: PacketReader): InventoryItemWire {
  return {
    itemId: r.u32(),
    partSlot: r.u8(),
    itemSn: r.u32(),
    meta: r.str(),
    expiresAtMs: r.oleDate(),
    qtyOrUses: r.u32(),
    equipFlag: r.u8(),
  };
}
