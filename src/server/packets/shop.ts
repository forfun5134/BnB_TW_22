import type { InventoryRow } from "../../db/store.ts";
import {
  COUPON_RESULT,
  ITEM_PART_SLOT,
  QMARK_RESULT_STATUS,
  RESELL_STATUS,
  S2C_OP,
  SHOP_BUY_RESULT,
} from "../../protocol/opcodes.ts";
import { PacketWriter } from "../../protocol/packet.ts";
import { writeInventoryItem } from "../../protocol/structs.ts";

/** S2C 193 — fxstock.ini (`sub_4B95B0`) */
import { wireCount } from "../../protocol/packet.ts";
export function buildS2C193ShopCatalog(smart: Uint8Array): PacketWriter {
  return PacketWriter.base(S2C_OP.SHOP_CATALOG_FXSTOCK).smartStream(smart);
}

/** S2C 194 — Inventory sync (`sub_4B963E` -> `sub_595272` -> `sub_594ECF`) */
export function buildS2C194Inventory(players: InventoryRow[][]): PacketWriter {
  const w = PacketWriter.base(S2C_OP.INVENTORY_SYNC).u8(wireCount(players.length, 0xff, "players.length"));
  for (const items of players) {
    w.u32(wireCount(items.length, 0xffffffff, "items.length"));
    for (const it of items) {
      writeInventoryItem(w, {
        itemId: it.item_id,
        partSlot: it.equipped ? (it.part_slot & 0xff) : ITEM_PART_SLOT.UNEQUIPPED,
        itemSn: it.sn,
        meta: it.meta,
        expiresAtMs: it.expires_at_ms,
        qtyOrUses: it.qty,
        equipFlag: it.equipped,
      });
    }
  }
  return w;
}

/** S2C 198 — Cash balance sync (`sub_53885C` / `sub_546BE3` -> `sub_5ED358`, TW `sub_5CDBF2(4)==0`) */
export function buildS2C198CashUpdate(newCash: number, status = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.CASH_BALANCE_UPDATE).u32(newCash).u8(status);
}

export interface PresentPromptPayload {
  stockSn: number;
  targetId: string;
  msg: string;
  extra?: string;
}

/** S2C 199 — Buy / Period / Action Result (`sub_5493D8` / `sub_5382EA` -> `sub_58EBFE`) */
export function buildS2C199EquipResult(
  errCode: number,
  presentPrompt?: string | PresentPromptPayload,
  nowMs = Date.now(),
  extraItemId = 0,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.SHOP_BUY_RESULT).u8(errCode);
  if (
    errCode === SHOP_BUY_RESULT.OK ||
    errCode === SHOP_BUY_RESULT.OK_EXTENDED ||
    errCode === SHOP_BUY_RESULT.OK_22
  ) {
    w.oleDate(nowMs);
  } else if (errCode === SHOP_BUY_RESULT.DUPLICATED_OR_PRESENT) {
    // `sub_58EBFE`: `!sub_58AD7E(a3, 1)` ("DuplicatedItem") reads 0 bytes;
    // `sub_58AD7E(a3, 1)` ("PresentFor1"/"PresentFor2") reads `[u32 stockSn, str targetId, str msg[, str]]`.
    if (presentPrompt && typeof presentPrompt === "object") {
      w.u32(presentPrompt.stockSn).str(presentPrompt.targetId).str(presentPrompt.msg);
      if (presentPrompt.extra !== undefined) w.str(presentPrompt.extra);
    }
  } else if (errCode === SHOP_BUY_RESULT.CANT_BUY_EXCEED || errCode === SHOP_BUY_RESULT.CANNOT_PRESENT_FOR) {
    w.u32(extraItemId);
  }
  return w;
}

/** S2C 200 — stringtable override (`sub_4B95F7`) */
export function buildS2C200StringTable(smart: Uint8Array): PacketWriter {
  return PacketWriter.base(S2C_OP.STRING_TABLE_SYNC).smartStream(smart);
}

/** S2C 204 — Coupon / Box Grant Result (`sub_53A6F1` & `sub_538B12`: TW `1` / `15` = success) */
export function buildS2C204BuyResult(
  status: number,
  granted: Array<{ sn?: number; itemId: number; periodDays?: number; qty: number }> = [],
  nowMs = Date.now(),
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.COUPON_OR_BOX_RESULT).u8(status);
  if (status !== COUPON_RESULT.OK_TW && status !== COUPON_RESULT.USE_ITEM_COUPON_OK_TW) return w;
  w.u32(wireCount(granted.length, 0xffffffff, "granted.length")).oleDate(nowMs);
  for (const g of granted) {
    w.u32(g.itemId).u32(g.qty).u32(g.periodDays ?? 0).u32(g.sn ?? 0);
  }
  return w;
}

/** S2C 48 (Lobby/Prepare stage) — Dedicated Shop Server Endpoint (`sub_529E8D` via `sub_4B9CED` / `sub_4B71A3`) */
export function buildS2C48ShopRedirect(
  ok: boolean,
  srvKey: number,
  ipHostOrder: number,
  portHostOrder: number,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.SHOP_REDIRECT).u8(ok ? 1 : 0);
  if (ok) {
    w.u8(1).u32(srvKey).u32(ipHostOrder).u16(portHostOrder);
  }
  return w;
}

/** S2C 210 — packagemap.ini (`sub_4B966A`) */
export function buildS2C210PackageMap(smart: Uint8Array): PacketWriter {
  return PacketWriter.base(S2C_OP.PACKAGE_MAP_SYNC).smartStream(smart);
}

/** S2C 211 — Cross-stage live Lucci delta update (`CStage::sub_4B987B` -> `sub_55D805` x2) */
export function buildS2C211LucciUpdate(prevLucci: number, newLucci: number): PacketWriter {
  return PacketWriter.base(S2C_OP.LUCCI_DELTA_SYNC).u32(prevLucci).u8(0).u32(newLucci).u8(0);
}

/** S2C 212 — Item Resell Result (`sub_546D3F` -> `sub_583E41` matches `CInvenItem+0` `itemId`) */
export function buildS2C212ResellResult(
  status: 0 | 1 | 2,
  itemName = "",
  itemId = 0,
  unk = 0,
  lucciGained = 0,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.INVENTORY_RESELL_RESULT).u8(status);
  if (status === RESELL_STATUS.OK) {
    w.str(itemName).u32(itemId).u32(unk).u32(lucciGained);
  }
  return w;
}

/** S2C 214 — QMark / Exchange Coupon Spin Result (`sub_5396F0`) */
export function buildS2C214QMarkResult(
  res:
    | { status: 0 }
    | { status: 1; itemSn: number; qmarkPoolId: number; unk?: number }
    | { status: 2; lucciGained: number; unk?: number },
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.QMARK_SPIN_RESULT).u32(res.status);
  if (res.status === QMARK_RESULT_STATUS.ITEM_WON) {
    w.u32(res.itemSn).u32(res.qmarkPoolId).u32(res.unk ?? 0);
  } else if (res.status === QMARK_RESULT_STATUS.LUCCI_WON) {
    w.u32(res.lucciGained).u32(res.unk ?? 0);
  }
  return w;
}

/** S2C 215 — Remove Item from Pending Shop Cart (`CShopStageNew::sub_53C550` -> `sub_58225F`) */
export function buildS2C215RemoveCartItem(itemSn: number): PacketWriter {
  return PacketWriter.base(S2C_OP.SHOP_REMOVE_CART_ITEM).u32(itemSn);
}

/** S2C 238 — Shop Gift / Present Result (`sub_537B1C` -> `sub_58EBFE`) */
export function buildS2C238PresentResult(
  msg: string,
  stockSn: number,
  nowMs = Date.now(),
  status: number = SHOP_BUY_RESULT.OK,
  presentPrompt?: PresentPromptPayload,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.SHOP_PRESENT_RESULT).str(msg).u32(stockSn).oleDate(nowMs).u8(status);
  if (
    status === SHOP_BUY_RESULT.OK ||
    status === SHOP_BUY_RESULT.OK_EXTENDED ||
    status === SHOP_BUY_RESULT.OK_22
  ) {
    w.oleDate(nowMs);
  } else if (status === SHOP_BUY_RESULT.DUPLICATED_OR_PRESENT) {
    if (presentPrompt) {
      w.u32(presentPrompt.stockSn).str(presentPrompt.targetId).str(presentPrompt.msg);
      if (presentPrompt.extra !== undefined) w.str(presentPrompt.extra);
    }
  } else if (status === SHOP_BUY_RESULT.CANT_BUY_EXCEED) {
    w.u32(0);
  } else if (status === SHOP_BUY_RESULT.CANNOT_PRESENT_FOR) {
    w.u32(stockSn);
  }
  return w;
}

/** S2C 255 — Gachapon Spin Result (`CShopStageNew::sub_53BBD8`, reply to C2S 307 / 312) */
export function buildS2C255GachaponResult(
  ok: boolean,
  coinSn = 0,
  msg = "",
  singleShopItemSmart?: Uint8Array,
  bonuses: Array<{ itemId: number; qty: number }> = [],
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.GACHAPON_RESULT).u8(ok ? 1 : 0);
  if (ok && singleShopItemSmart) {
    w.u32(coinSn).str(msg).smartStream(singleShopItemSmart);
    for (let i = 0; i < 4; i++) {
      const b = bonuses[i];
      w.u32(b?.itemId ?? 0).u32(b?.qty ?? 0);
    }
  }
  return w;
}

/** S2C 257 — Magic Basket / Gachapon Result (`sub_5C279C` -> `sub_5C23DB`, reply to C2S 312) */
export function buildS2C257BasketResult(
  ok: boolean,
  coinSn = 0,
  msg = "",
  singleShopItemSmart?: Uint8Array,
  extras: Array<{ itemId: number; qty: number }> = [],
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.MAGIC_BASKET_RESULT).u8(ok ? 1 : 0);
  if (ok && singleShopItemSmart) {
    w.u32(coinSn).str(msg).smartStream(singleShopItemSmart).u32(extras.length + 1);
    for (const ex of extras) {
      w.u32(ex.itemId).u32(ex.qty);
    }
  }
  return w;
}

/** S2C 258 — Magic Basket / Gachapon Prize Pool (`sub_5C261E`) */
export function buildS2C258BasketPool(
  pool: Array<{ slot: number; flag: number; itemId: number; label: string }>,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.MAGIC_BASKET_POOL).u32(wireCount(pool.length, 0xffffffff, "pool.length"));
  for (const p of pool) {
    w.u32(p.slot).u32(p.flag).u32(p.itemId).str(p.label);
  }
  return w;
}

/** S2C 259 — Magic Basket Contents Query (`sub_5C0289`, reply to C2S 314 / 315) */
export function buildS2C259BasketInfo(items: Array<{ itemId: number; qty: number }>): PacketWriter {
  const w = PacketWriter.base(S2C_OP.MAGIC_BASKET_CONTENTS).u32(wireCount(items.length, 0xffffffff, "items.length"));
  for (const it of items) {
    w.u32(it.itemId).u32(it.qty);
  }
  return w;
}

/** S2C 263 — Shop Mode & fxstock CRC (`CLobbyStage` L180360) */
export function buildS2C263ShopMode(singleServerMode: boolean, fxstockCrc: number): PacketWriter {
  return PacketWriter.base(S2C_OP.SHOP_MODE_AND_CRC).u8(singleServerMode ? 1 : 0).u32(fxstockCrc);
}

/** S2C 269 — UserMarket Availability (`sub_4BC642`: 0=unavailable) */
export function buildS2C269UserMarketStatus(ok: boolean): PacketWriter {
  return PacketWriter.base(S2C_OP.USER_MARKET_STATUS).u8(ok ? 1 : 0);
}

/** S2C 276 — Cash->Lucci Exchange Result (`CUserMarketStage::sub_57388F`: u16 status, u32 newLucci, u32 pending) */
export function buildS2C276ExchangeLucciResult(status: number, newLucci = 0, pending = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.EXCHANGE_LUCCI_RESULT).u16(status).u32(newLucci).u32(pending);
}

/** S2C 188 — Inventory Item Stat Update Table (`sub_4B9DAB` -> `sub_5953FE`) */
export function buildS2C188ItemStatTable(players: InventoryRow[][]): PacketWriter {
  const w = PacketWriter.base(S2C_OP.ITEM_STAT_TABLE).u8(wireCount(players.length, 0xff, "players.length"));
  for (const items of players) {
    w.u32(items.length >>> 0);
    for (const it of items) {
      writeInventoryItem(w, {
        itemId: it.item_id,
        partSlot: it.equipped ? (it.part_slot & 0xff) : ITEM_PART_SLOT.UNEQUIPPED,
        itemSn: it.sn,
        meta: it.meta,
        expiresAtMs: it.expires_at_ms,
        qtyOrUses: it.qty,
        equipFlag: it.equipped,
      });
    }
  }
  return w;
}

/** S2C 196 — Character Quick-Slot / Equip Lookup Table (`sub_4B9649` -> `sub_597040`: u8 playerCnt, playerCnt * 8 * [u32 itemId, str label]) */
export function buildS2C196CharEquipLookup(
  players: Array<Array<{ itemId: number; label: string }>>,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.CHAR_EQUIP_LOOKUP_TABLE).u8(wireCount(players.length, 0xff, "players.length"));
  for (const slots of players) {
    for (let i = 0; i < 8; i++) {
      const entry = slots[i];
      w.u32((entry?.itemId ?? 0) >>> 0).str(entry?.label ?? "");
    }
  }
  return w;
}

/** S2C 201 — Shop / Billing Popup Notice (`sub_58C8EA`: u8 flag, u32 key1, u32 key2) */
export function buildS2C201ShopPopupNotice(flag: number, key1 = 0, key2 = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.SHOP_POPUP_NOTICE)
    .u8(flag & 0xff)
    .u32(key1 >>> 0)
    .u32(key2 >>> 0);
}

/** S2C 202 — Shop / MyPage Status (`sub_547038`: u8 status, if status==2: u32 id, u32 val) */
export function buildS2C202ShopMyPageStatus(status: number, id = 0, val = 0): PacketWriter {
  const w = PacketWriter.base(S2C_OP.SHOP_MY_PAGE_STATUS).u8(status & 0xff);
  if ((status & 0xff) === 2) {
    w.u32(id >>> 0).u32(val >>> 0);
  }
  return w;
}

/** S2C 203 — Incremental Gift / Event Item Notification (`sub_5954D2`) */
export interface S2C203DeltaEntry {
  /** 200=Present, 201=EventGift, 202=JoinPresent, 203=ImperialPresent, 204=Silent */
  kind: number;
  itemId: number;
  qtyOrVal: number;
  isReceive: boolean;
  extra?: number;
  senderOrTarget: string;
  extraText?: string;
}

export function buildS2C203InventoryDelta(players: S2C203DeltaEntry[][]): PacketWriter {
  const w = PacketWriter.base(S2C_OP.INVENTORY_INCREMENTAL_DELTA).u8(wireCount(players.length, 0xff, "players.length"));
  for (const entries of players) {
    w.u8(wireCount(entries.length, 0xff, "entries.length"));
    for (const e of entries) {
      w.u8(e.kind & 0xff)
        .u32(e.itemId >>> 0)
        .u32(e.qtyOrVal >>> 0)
        .u8(e.isReceive ? 1 : 0)
        .u16((e.extra ?? 0) & 0xffff)
        .str(e.senderOrTarget)
        .str(e.extraText ?? "");
    }
  }
  return w;
}

/** S2C 262 — Shop / Preset Extra List (`sub_54466F` -> `sub_5935DC`: u32 cnt, cnt * [u8 slot, u32 val, str name]) */
export function buildS2C262ShopExtraList(entries: Array<{ slot: number; val: number; name: string }>): PacketWriter {
  const w = PacketWriter.base(S2C_OP.SHOP_EXTRA_LIST_262).u32(entries.length >>> 0);
  for (const e of entries) {
    w.u8(e.slot & 0xff).u32(e.val >>> 0).str(e.name);
  }
  return w;
}

export interface ItemTemplateEntry {
  itemId: number;
  itemType: number;
  name: string;
  paramA?: number;
  paramB?: number;
  paramC?: number;
  desc?: string;
  priceFlag?: number;
  subVal?: number;
  feat28Flag?: number;
}

function writeItemTemplateTable(
  opcode: number,
  entries: ItemTemplateEntry[],
  includeFeat28 = false,
): PacketWriter {
  const w = PacketWriter.base(opcode).u16(wireCount(entries.length, 0xffff, "entries.length"));
  for (const e of entries) {
    w.u32(e.itemId >>> 0)
      .u8(e.itemType & 0xff)
      .str(e.name)
      .u32((e.paramA ?? 0) >>> 0)
      .u32((e.paramB ?? 0) >>> 0)
      .u32((e.paramC ?? 0) >>> 0)
      .str(e.desc ?? "")
      .u16((e.priceFlag ?? 0) & 0xffff)
      .u8((e.subVal ?? 0) & 0xff);
    if (includeFeat28) {
      w.u8((e.feat28Flag ?? 0) & 0xff);
    }
  }
  return w;
}

/** S2C 63 — Default Item Table (`sub_5B2B2D -> sub_598BEC -> UserItem::sub_597611`) */
export function buildS2C63DefaultItemTable(
  entries: ItemTemplateEntry[],
  includeFeat28 = false,
): PacketWriter {
  return writeItemTemplateTable(S2C_OP.DEFAULT_ITEM_TABLE, entries, includeFeat28);
}

/** S2C 197 — Stage Item Template Table (`CStage::sub_4B9654 -> sub_598BEC -> UserItem::sub_597611`) */
export function buildS2C197ItemTemplateTable(
  entries: ItemTemplateEntry[],
  includeFeat28 = false,
): PacketWriter {
  return writeItemTemplateTable(S2C_OP.ITEM_TEMPLATE_TABLE_197, entries, includeFeat28);
}
