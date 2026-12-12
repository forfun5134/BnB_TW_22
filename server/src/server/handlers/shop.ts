import {
  accountRestrictionUntilMs,
  MAX_ACCOUNT_RESTRICTION_DAYS,
  MAX_ACCOUNT_RESTRICTION_MINUTES,
  MAX_CHARACTER_LEVEL,
  MAX_SHOP_ITEM_QTY,
  MAX_SHOP_PERIOD_DAYS,
  MAX_U32,
  temporaryAccountRestrictionUntilMs,
  type CharacterRow,
} from "../../db/store.ts";
import {
  AUTH_FLAG_MASK,
  C2S_OP,
  COUPON_RESULT,
  EQUIP_SYNC_OP,
  EXCHANGE_LUCCI_STATUS,
  BASKET_BOX_ITEM_ID,
  GACHAPON_BOX_ITEM_ID,
  ITEM_PART_SLOT,
  QMARK_RESULT_STATUS,
  RESELL_STATUS,
  ROOM_MODE,
  S2C_OP,
  SHOP_BUY_RESULT,
  STAGE_ID,
} from "../../protocol/opcodes.ts";
import { type PacketReader, PacketWriter } from "../../protocol/packet.ts";
import { smartStreamVersion } from "../../protocol/smartstream.ts";
import { traceShop } from "../shop-trace.ts";
import {
  buildS2C16ShopEnter,
  buildS2C17ForceDisconnect,
  buildS2C19EnterSuccess,
  buildS2C26Announcement,
  buildS2C49System,
  buildS2C50PermissionTable,
  buildS2C58GachaBroadcast,
  buildS2C103ShopSync,
  buildS2C185UserRestrict,
  buildS2C191BannedByHack,
  buildS2C193ShopCatalog,
  buildS2C198CashUpdate,
  buildS2C199EquipResult,
  buildS2C200StringTable,
  buildS2C203InventoryDelta,
  buildS2C204BuyResult,
  buildS2C205DynMapInfo,
  buildS2C207ChannelMode,
  buildS2C210PackageMap,
  buildS2C211LucciUpdate,
  buildS2C212ResellResult,
  buildS2C214QMarkResult,
  buildS2C235PremiumSlotSync,
  buildS2C238PresentResult,
  buildS2C241LadderRankNotice,
  buildS2C246NewMailFlag,
  buildS2C255GachaponResult,
  buildS2C257BasketResult,
  buildS2C259BasketInfo,
  buildS2C261LobbySync,
  buildS2C264SlotPercent,
  buildS2C269UserMarketStatus,
  buildS2C276ExchangeLucciResult,
  buildS2C289LadderRestrictStatus,
} from "../packets.ts";
import { toSessionAccount, type ClientSession } from "../session.ts";
import { type RouterRuntime, toStageId } from "./context.ts";

/** C2S 282 → S2C 205 reply budget per remote IP (the table is ~tens of KB). */
const DYNMAP_REQUEST_LIMIT = 30;
const DYNMAP_REQUEST_WINDOW_MS = 60_000;

const RESERVED_PRIVILEGE_META_RE = /(?:superchief|超級房長|banreflex|防踢)/i;
// Project resource caps, not CA.exe wire maxima; reject over-limit batches rather than applying a prefix.
// Local resource guard only; this is not an asserted CA.exe or official-server maximum.
const MAX_SHOP_AUTH_CHARS = 8;
const MAX_SHOP_CART_ENTRIES = 64;
const MAX_EQUIP_SYNC_PAIRS = 64;
const MAX_CUSTOM_META_UPDATES = 64;
const SHOP_MUTATION_OPS = new Set<number>([
  C2S_OP.MY_PAGE_AVATAR_OR_GUILD_REQ,
  C2S_OP.SHOP_BUY_ITEM,
  C2S_OP.INVENTORY_DELETE_ITEM,
  C2S_OP.EQUIP_BATCH_SYNC,
  C2S_OP.EQUIP_OR_UNEQUIP_ITEM,
  C2S_OP.SET_CUSTOM_ITEM_META_TEXT,
  C2S_OP.SHOP_GIFT_OR_PRESENT_ITEM,
  C2S_OP.REDEEM_COUPON,
  C2S_OP.INVENTORY_RESELL_ITEM,
  C2S_OP.QMARK_SPIN_DRAW,
  C2S_OP.USE_BOX_OR_ITEM_COUPON,
  C2S_OP.SHOP_CART_CHECKOUT_SAVE_FXITEM,
  C2S_OP.SHOP_BUY_ITEM_WITH_PASSWORD,
  C2S_OP.SHOP_SLOT_CONFIRM,
  C2S_OP.GACHAPON_SPIN,
  C2S_OP.MAGIC_BASKET_SPIN,
  C2S_OP.EXCHANGE_CASH_TO_LUCCI,
]);

function isReservedPrivilegeMetaText(text: string): boolean {
  return RESERVED_PRIVILEGE_META_RE.test(text);
}

function resolveItemOwner(
  rt: RouterRuntime,
  chars: CharacterRow[],
  idOrSn: number,
  preferChar?: CharacterRow,
): CharacterRow | undefined {
  const exact = chars.find((c) => rt.ctx.store.getInventoryItem(c.sn, idOrSn) !== null);
  if (exact) return exact;
  if (preferChar && rt.ctx.store.resolveInventoryItem(preferChar.sn, idOrSn) !== null) {
    return preferChar;
  }
  return chars.find((c) => rt.ctx.store.resolveInventoryItem(c.sn, idOrSn) !== null);
}

function resolveShopInventoryTarget(
  rt: RouterRuntime,
  session: ClientSession,
  first: number,
  second?: number,
): { targetChar: CharacterRow; idOrSn: number } {
  const active = session.activeChar!;
  const chars = session.activeChars;

  if (second === undefined) {
    return { targetChar: resolveItemOwner(rt, chars, first, active) ?? active, idOrSn: first };
  }

  // Exact DB `sn` checks first (`{ itemSn, localSlot }` or legacy `{ itemId, itemSn }`)
  if (second < session.localChars.length) {
    const slotChar = session.localChars[second]!;
    if (rt.ctx.store.getInventoryItem(slotChar.sn, first) !== null) {
      return { targetChar: slotChar, idOrSn: first };
    }
  }
  const secondSnOwner = chars.find((c) => rt.ctx.store.getInventoryItem(c.sn, second) !== null);
  if (secondSnOwner) {
    return { targetChar: secondSnOwner, idOrSn: second };
  }
  if (rt.ctx.store.getInventoryItem(active.sn, first) !== null) {
    return { targetChar: active, idOrSn: first };
  }

  // CA.exe `sub_58013E` (C2S 271, delete) sends `{ u32 itemIdOrStockSn, [str secPass if sub_5CEA88(26)], u32 bagIndex }`.
  // CA.exe `sub_58BFE0` (C2S 283, resell) sends `{ u32, u32 }` with no secPass branch (OPEN_ITEMS 10.9).
  // Check `activeChar`'s unequipped bag slot & `item_id` before falling back to `localChars[second]`!
  const unequipped = rt.ctx.store.getInventory(active.sn).filter((it) => it.equipped === 0);
  const bagMatch = unequipped[second];
  if (bagMatch && bagMatch.item_id === first) {
    return { targetChar: active, idOrSn: bagMatch.sn };
  }
  if (rt.ctx.store.resolveInventoryItem(active.sn, first) !== null) {
    return { targetChar: active, idOrSn: first };
  }
  if (second < session.localChars.length) {
    const slotChar = session.localChars[second]!;
    if (rt.ctx.store.resolveInventoryItem(slotChar.sn, first) !== null) {
      return { targetChar: slotChar, idOrSn: first };
    }
    return { targetChar: slotChar, idOrSn: first };
  }
  return { targetChar: resolveItemOwner(rt, chars, first, active) ?? active, idOrSn: first };
}

function pushShopLucciUpdate(
  rt: RouterRuntime,
  session: ClientSession,
  targetChar: CharacterRow,
  prevLucci: number,
  newLucci: number,
): void {
  if (newLucci === prevLucci) return;
  const isPrimary = (session.localChars[0]?.sn ?? session.activeChar?.sn) === targetChar.sn;
  if (isPrimary) {
    session.sendPacket(buildS2C211LucciUpdate(prevLucci, newLucci));
  } else {
    rt.refreshSessionCharState(session, targetChar.sn);
    session.sendPacket(buildS2C19EnterSuccess(session.activeChars, session.account));
  }
  if (session.role === "shop") {
    for (const peer of rt.ctx.getAllSessions()) {
      if (peer.closed || peer.role !== "channel") continue;
      const isLocal = peer.activeChar?.sn === targetChar.sn || peer.localChars.some((c) => c.sn === targetChar.sn);
      if (!isLocal) continue;
      rt.refreshSessionCharState(peer, targetChar.sn);
      if ((peer.localChars[0]?.sn ?? peer.activeChar?.sn) === targetChar.sn) {
        peer.sendPacket(buildS2C211LucciUpdate(prevLucci, newLucci));
      } else {
        peer.sendPacket(buildS2C19EnterSuccess(peer.activeChars, peer.account));
      }
    }
  }
}

function broadcastRareGacha(
  rt: RouterRuntime,
  boxItemId: number,
  prizeItemId: number,
  winnerNick: string,
  meta: string,
): void {
  for (const peer of rt.getOnlineCharSessions()) {
    peer.sendPacket(buildS2C58GachaBroadcast(boxItemId, prizeItemId, winnerNick, meta));
  }
}

function completeGachaSpin(
  rt: RouterRuntime,
  session: ClientSession,
  targetChar: CharacterRow,
  coinSn: number,
  buildSuccess: (
    singleSmart: Uint8Array,
    prize: { sn: number; item_id: number; qty: number; meta: string },
  ) => PacketWriter,
  buildFailure: () => PacketWriter,
  poolName: "gachapon" | "basket",
  boxItemId: number,
): void {
  const tokenItemId = poolName === "basket" ? rt.ctx.config.basketTokenItemId : rt.ctx.config.gachaponTokenItemId;
  const res = rt.ctx.store.drawGachapon(
    targetChar.sn,
    rt.ctx.store.listRewardPool(poolName),
    coinSn > 0 ? coinSn : undefined,
    tokenItemId,
  );
  if (!res.ok) {
    session.sendPacket(buildFailure());
    session.sendPacket(buildS2C198CashUpdate(session.account?.cash ?? 0, 1));
    return;
  }
  const freshTarget = rt.refreshSessionCharState(session, targetChar.sn) ?? targetChar;
  const singleSmart = rt.buildSingleShopItemBlob(res.prize.item_id, res.prize.meta, res.prize.sn);
  session.sendPacket(buildSuccess(singleSmart, res.prize));
  session.sendPacket(buildS2C198CashUpdate(session.account?.cash ?? 0, 0));
  rt.syncAfterInventoryChange(session, freshTarget.sn);
  if (res.isRare) {
    broadcastRareGacha(rt, boxItemId, res.prize.item_id, freshTarget.nick, res.prize.meta);
  }
}

function handleShopAuth(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  r.u8(); // mode
  const declaredCount = r.u8();
  if (declaredCount > MAX_SHOP_AUTH_CHARS) {
    traceShop(session, `C2S 38 dropped: count=${declaredCount} > max -> S2C 19 u8=1`);
    session.sendPacket(PacketWriter.base(S2C_OP.CHARACTER_INFO_SYNC).u8(1));
    return;
  }
  const cnt = declaredCount;
  // Native sender C2S 38 (CA.exe 00529D8E): `u8 mode, u8 count, count×(str, u32), u8 localSlot, u32 token`.
  // The trailer is written unconditionally, so a short body is malformed: drop it before any side effect.
  const entries: Array<{ id: string; sn: number }> = [];
  for (let i = 0; i < cnt; i++) {
    const id = r.tryStr();
    if (id === null || r.remaining < 4) {
      traceShop(session, `C2S 38 dropped silently: malformed entry ${i + 1}/${cnt} (no reply sent)`);
      return;
    }
    entries.push({ id, sn: r.u32() });
  }
  if (r.remaining !== 5) {
    traceShop(session, `C2S 38 dropped silently: trailer remaining=${r.remaining}, expected 5 (no reply sent)`);
    return;
  }
  const localSlot = r.u8();
  const token = r.u32();

  // C2S 38 is valid on a dedicated Shop socket only with its one-use ticket, or on an
  // already-authenticated channel socket's native in-place shop flow with token=0.
  // In particular, a fresh channel socket cannot fall back to a requested character in the database.
  if (
    (session.role !== "shop" && session.role !== "channel") ||
    (session.role === "shop" && token === 0) ||
    (session.role === "channel" && (token !== 0 || !rt.canEnterShop(session)))
  ) {
    traceShop(
      session,
      `C2S 38 rejected: role=${session.role} token=${token === 0 ? "0" : "nonzero"} canEnterShop=${session.role === "channel" ? (rt.canEnterShop(session) ? 1 : 0) : "n/a"} -> S2C 19 u8=1`,
    );
    session.sendPacket(PacketWriter.base(S2C_OP.CHARACTER_INFO_SYNC).u8(1));
    return;
  }
  traceShop(session, `C2S 38 parsed: role=${session.role} token=${token === 0 ? "0" : "nonzero"} entries=${entries.length} localSlot=${localSlot}`);

  const primary = entries[0] ?? { id: "", sn: 0 };
  let tokAllowedSns: Set<number> | null = null;
  if (token !== 0) {
    const tokenFailureKey = `shop-token-failure:ip:${session.remoteIp}`;
    if (
      session.role === "shop" &&
      rt.isRateLimitedAction(tokenFailureKey, rt.ctx.config.rateLimits.shopTokenFailurePerIp, rt.ctx.config.rateLimitWindows.shopTokenWindowMs)
    ) {
      session.sendPacket(PacketWriter.base(S2C_OP.CHARACTER_INFO_SYNC).u8(1));
      return;
    }
    const tok = rt.consumeValidToken(token, "shop", session.remoteIp);
    if (!tok) {
      traceShop(session, "C2S 38 ticket rejected (unknown, expired, consumed, wrong purpose, or IP mismatch) -> S2C 19 u8=1");
      if (session.role === "shop") {
        rt.allowRateLimitedAction(tokenFailureKey, rt.ctx.config.rateLimits.shopTokenFailurePerIp, rt.ctx.config.rateLimitWindows.shopTokenWindowMs);
      }
      session.sendPacket(PacketWriter.base(S2C_OP.CHARACTER_INFO_SYNC).u8(1));
      return;
    }
    const tokChar = rt.ctx.store.getCharacterBySn(tok.charSn);
    const tokAcc = rt.ctx.store.getAccountById(tok.accountId);
    if (!tokChar || !tokAcc) {
      traceShop(session, "C2S 38 ticket valid but character/account missing -> S2C 19 u8=1");
      session.sendPacket(PacketWriter.base(S2C_OP.CHARACTER_INFO_SYNC).u8(1));
      return;
    }
    tokAllowedSns = new Set([tok.charSn, ...(tok.authorizedCharSns ?? [])]);
    session.account = toSessionAccount(tokAcc);
    session.activeChar = tokChar;
    session.channelType = tok.channelType ?? rt.ctx.config.channelType;
    session.channelEntryIndex = tok.channelEntryIndex ?? null;
  }

  const requestedPrimary =
    (primary.sn > 0 ? rt.ctx.store.getCharacterBySn(primary.sn) : null) ??
    (primary.id ? rt.ctx.store.getCharacterByCharId(primary.id) : null);
  const hasRequestedPrimary = primary.sn > 0 || primary.id.length > 0;
  const ch =
    (session.role === "channel" && session.account
      ? session.localChars.find((c) => c.sn === primary.sn || c.char_id === primary.id) ??
        (!hasRequestedPrimary ? session.activeChar : null)
      : requestedPrimary ?? session.activeChar) ?? null;
  const acc = session.account ?? (ch ? rt.ctx.store.getAccountById(ch.account_id) : null);

  if (
    !ch ||
    !acc ||
    acc.banned_until > Date.now() ||
    (tokAllowedSns !== null &&
      ((!tokAllowedSns.has(ch.sn)) ||
        (hasRequestedPrimary && (!requestedPrimary || !tokAllowedSns.has(requestedPrimary.sn)))))
  ) {
    session.sendPacket(PacketWriter.base(S2C_OP.CHARACTER_INFO_SYNC).u8(1));
    return;
  }

  session.account = toSessionAccount(acc);
  session.characters = rt.ctx.store.getCharactersByAccount(acc.id);
  const existingLocalSns = new Set(session.localChars.map((c) => c.sn));
  const nowMs = Date.now();
  const localList = entries
    .map((e) => {
      const own =
        session.characters.find((c) => c.sn === e.sn || c.char_id === e.id) ??
        (e.id === ch.char_id ? ch : null);
      if (own) {
        const allowed = tokAllowedSns !== null ? tokAllowedSns.has(own.sn) : existingLocalSns.has(own.sn);
        return allowed ? own : null;
      }
      const cross =
        (e.sn > 0 ? rt.ctx.store.getCharacterBySn(e.sn) : null) ??
        (e.id ? rt.ctx.store.getCharacterByCharId(e.id) : null);
      if (!cross) return null;
      if (tokAllowedSns ? !tokAllowedSns.has(cross.sn) : !existingLocalSns.has(cross.sn)) return null;
      const crossAcc = rt.ctx.store.getAccountById(cross.account_id);
      if (!crossAcc || crossAcc.banned_until > nowMs) return null;
      return cross;
    })
    .filter((c): c is NonNullable<typeof c> => c !== null);
  const nextLocalChars = localList.length > 0 ? localList : [ch];
  if (localSlot >= nextLocalChars.length) {
    session.sendPacket(PacketWriter.base(S2C_OP.CHARACTER_INFO_SYNC).u8(1));
    return;
  }

  const seenSn = new Set(session.characters.map((c) => c.sn));
  for (const lc of localList) {
    if (!seenSn.has(lc.sn)) {
      seenSn.add(lc.sn);
      session.characters.push(lc);
    }
  }
  session.localChars = nextLocalChars;
  const purgedCount = session.localChars.reduce((acc, c) => acc + rt.ctx.store.purgeExpiredInventory(c.sn), 0);
  if (purgedCount > 0) {
    session.localChars = session.localChars.map((c) => rt.ctx.store.getCharacterBySn(c.sn) ?? c);
    session.characters = rt.ctx.store.getCharactersByAccount(acc.id);
  }
  session.activeSlot = localSlot;
  session.activeChar = session.localChars[localSlot]!;
  session.stage = STAGE_ID.SHOP;
  session.inShop = true;

  if (session.role === "shop") {
    session.sendPacket(buildS2C19EnterSuccess(session.localChars, acc));
    if ((acc.auth_flag & AUTH_FLAG_MASK.GM) !== 0) {
      session.sendPacket(buildS2C50PermissionTable());
    }
  }
  session.sendPacket(
    buildS2C16ShopEnter({
      localSlot,
      level: session.activeChar.level,
      wp: 0,
      lucci: session.activeChar.lucci,
      fxstockCrc: smartStreamVersion(rt.ctx.smartData.fxstock),
      stringtableCrc: smartStreamVersion(rt.ctx.smartData.stringtable),
      packagemapCrc: smartStreamVersion(rt.ctx.smartData.packagemap),
    }),
  );
  rt.sendItemTemplates(session);
  rt.sendSessionInventory(session);
  session.sendPacket(buildS2C193ShopCatalog(rt.ctx.smartData.fxstock));
  session.sendPacket(buildS2C198CashUpdate(acc.cash, 0));
}

function handleShopBuy(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  // Native C2S 270 (CA.exe sub_58B130 via sub_58EAEF): `u32 itemId, u32 opt` (8 bytes), then a tail chosen by the
  // catalog slot type: slot 38 appends `u32 targetIdOrSn`; slot 36 may append `str title` (title dialog returned 3);
  // other types append nothing. Any other length is non-native and is dropped whole before anything is charged.
  if (!session.account || !session.activeChar) {
    session.sendPacket(buildS2C199EquipResult(SHOP_BUY_RESULT.ERROR_BUYING_5));
    return;
  }
  if (r.remaining < 8) return;
  const itemId = r.u32();
  const opt = r.u32();
  let targetChar = session.activeChar;
  let qtyOrPeriod = 1;
  if (opt <= 1) {
    // CA.exe sub_58B130 writes `opt` as the target-character slot for this path; a missing slot is refused.
    // (OPEN_ITEMS 10.8: the meaning of opt >= 2 as a quantity is not verified natively.)
    const requestedChar = session.localChars[opt];
    if (!requestedChar) {
      session.sendPacket(buildS2C199EquipResult(SHOP_BUY_RESULT.ERROR_BUYING_5));
      session.sendPacket(buildS2C198CashUpdate(session.account.cash, 1));
      return;
    }
    targetChar = requestedChar;
  } else {
    qtyOrPeriod = opt;
  }
  if (!Number.isFinite(qtyOrPeriod) || qtyOrPeriod < 1 || qtyOrPeriod > 99) {
    session.sendPacket(buildS2C199EquipResult(SHOP_BUY_RESULT.ERROR_BUYING_5));
    session.sendPacket(buildS2C198CashUpdate(session.account.cash, 1));
    return;
  }

  // Validate the whole tail before any charge. A malformed tail drops the packet with no response.
  const boughtCatalog = rt.ctx.store.getShopItem(itemId);
  let periodChangerTargetSn: number | null = null;
  let titleText: string | null = null;
  if (boughtCatalog?.slot_type === 38) {
    // CA.exe `BuyItemPeriodChanger` (`L278421` / `L358055` / `L359417`): validates timed target (`item_id` or `sn`) BEFORE charging
    if (r.remaining !== 4) return;
    const targetIdOrSn = r.u32();
    const targetInv =
      targetIdOrSn > 0 ? rt.ctx.store.resolvePeriodChangerTarget(targetChar.sn, targetIdOrSn) : null;
    if (!targetInv) {
      session.sendPacket(buildS2C199EquipResult(SHOP_BUY_RESULT.ERROR_BUYING_5));
      session.sendPacket(buildS2C198CashUpdate(session.account.cash, 1));
      return;
    }
    periodChangerTargetSn = targetInv.sn;
  } else if (boughtCatalog?.slot_type === 36 && r.remaining !== 0) {
    const t = r.tryStr();
    if (t === null || r.remaining !== 0) return;
    titleText = t.slice(0, 64);
  } else if (r.remaining !== 0) {
    return;
  }

  const prevLucci = targetChar.lucci;
  const res = rt.ctx.store.buyShopItem(targetChar.account_id, targetChar.sn, itemId, qtyOrPeriod, session.account.id);
  if (!res.ok) {
    session.sendPacket(
      buildS2C199EquipResult(
        res.reason === "insufficient_funds" ? SHOP_BUY_RESULT.ERROR_BUYING : SHOP_BUY_RESULT.ERROR_BUYING_5,
      ),
    );
    session.sendPacket(buildS2C198CashUpdate(session.account.cash, 1));
    return;
  }

  if (titleText !== null) {
    if (titleText.length > 0 && !isReservedPrivilegeMetaText(titleText)) {
      rt.ctx.store.updateInventoryMeta(targetChar.sn, res.item.sn, titleText);
    }
  } else if (periodChangerTargetSn !== null) {
    if (rt.ctx.store.makeInventoryPermanent(targetChar.sn, periodChangerTargetSn)) {
      rt.ctx.store.deleteInventoryItem(targetChar.sn, res.item.sn);
    }
  }

  session.sendPacket(buildS2C199EquipResult(SHOP_BUY_RESULT.OK));
  session.sendPacket(buildS2C198CashUpdate(res.newCash, 0));
  rt.syncAfterInventoryChange(session, targetChar.sn);
  pushShopLucciUpdate(rt, session, targetChar, prevLucci, res.newLucci);
}

function handleEquipItem(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if (!session.activeChar) return;
  // Native senders (C2S 274: CA.exe 00541682, 00594F84, 005BA899 (same function also sends C2S 306), 005BBB54): `u8 slot, u8 equipSlot, u32 itemIdOrSn`,
  // with one `str` on some paths only. Any other length is dropped before any side effect.
  if (r.remaining < 6) return;
  const slot = r.u8();
  const equipSlot = r.u8();
  const itemIdOrSn = r.u32();
  let metaText: string | undefined;
  if (!r.hasExactly(0)) {
    const meta = r.tryStr();
    if (meta === null || !r.hasExactly(0)) return;
    metaText = meta.slice(0, 64);
  }

  const targetChar = session.localChars[slot];
  if (!targetChar) {
    rt.sendSessionInventory(session);
    return;
  }
  if (equipSlot === ITEM_PART_SLOT.UNEQUIPPED) {
    rt.ctx.store.unequipItem(targetChar.sn, itemIdOrSn);
  } else if (equipSlot <= ITEM_PART_SLOT.MAX_EQUIP_PART_SLOT) {
    if (itemIdOrSn !== 0) {
      const inv = rt.ctx.store.resolveInventoryItem(targetChar.sn, itemIdOrSn, false);
      if (inv && inv.expires_at_ms > 0 && inv.expires_at_ms <= Date.now()) {
        rt.sendSessionInventory(session);
        return;
      }
    }
    rt.ctx.store.equipItem(targetChar.sn, equipSlot, itemIdOrSn);
    if (itemIdOrSn !== 0 && metaText && metaText.length > 0 && !isReservedPrivilegeMetaText(metaText)) {
      rt.ctx.store.updateInventoryMeta(targetChar.sn, itemIdOrSn, metaText);
    }
  } else {
    rt.sendSessionInventory(session);
    return;
  }
  rt.syncAfterInventoryChange(session, targetChar.sn);
}

function handleShopCartBuy(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if (!session.account || !session.activeChar) {
    session.sendPacket(buildS2C204BuyResult(COUPON_RESULT.OK_KR));
    return;
  }
  const firstArg = r.u32();
  const declaredCount = r.u32();
  // Native C2S 288 is exactly `u32, u32 count, count x [u32,u32,u32]` (OPEN_ITEMS 10.9): trailing bytes are a mismatch too.
  if (declaredCount > MAX_SHOP_CART_ENTRIES || !r.hasExactly(declaredCount * 12)) {
    session.sendPacket(buildS2C204BuyResult(COUPON_RESULT.OK_KR));
    session.sendPacket(buildS2C198CashUpdate(session.account.cash, 1));
    return;
  }
  const rawEntries: Array<{ a: number; b: number; c: number }> = [];
  for (let i = 0; i < declaredCount; i++) {
    rawEntries.push({ a: r.u32(), b: r.u32(), c: r.u32() });
  }
  const targetChar = session.localChars[firstArg];
  // CA.exe `CShopStageNew::sub_53809C` (C2S 288) sends `u32 *(this+28166)` first, then `u32 count`, then
  // `count` x `[u32, u32, u32]` (`sub_58B7CE` record fields +2/+59/+74). The first field's meaning as a
  // local-character slot is NOT verified (OPEN_ITEMS 10.9), so the slot is checked, never trusted to
  // redirect checkout to the primary character.
  // Check ownership across `session.activeChars` BEFORE consulting `shop_catalog.item_id` so catalog IDs
  // colliding numerically with an inventory row `sn` are never misclassified as CartBuy purchases.
  const looksLikeSaveFxItem =
    rawEntries.length === 0 ||
    rawEntries.every((e) =>
      session.activeChars.some((c) => rt.ctx.store.getInventoryItem(c.sn, e.a) !== null),
    );
  if (looksLikeSaveFxItem) {
    if (targetChar) rt.syncAfterInventoryChange(session, targetChar.sn);
    return;
  }
  if (!targetChar) {
    session.sendPacket(buildS2C204BuyResult(COUPON_RESULT.OK_KR));
    session.sendPacket(buildS2C198CashUpdate(session.account.cash, 1));
    return;
  }

  const prevLucci = targetChar.lucci;
  const res = rt.ctx.store.buyShopCart(
    targetChar.account_id,
    targetChar.sn,
    rawEntries.map((e) => ({ itemId: e.a })),
    session.account.id,
  );
  if (!res.ok) {
    session.sendPacket(buildS2C204BuyResult(COUPON_RESULT.OK_KR));
    session.sendPacket(buildS2C198CashUpdate(session.account.cash, 1));
    return;
  }
  session.sendPacket(
    buildS2C204BuyResult(
      COUPON_RESULT.OK_TW,
      res.items.map((it) => ({
        sn: it.sn,
        itemId: it.item_id,
        periodDays: rt.ctx.store.getShopItem(it.item_id)?.period_days ?? rt.ctx.store.economy.defaultItemPeriodDays,
        qty: it.qty,
      })),
    ),
  );
  session.sendPacket(buildS2C198CashUpdate(res.newCash, 0));
  rt.syncAfterInventoryChange(session, targetChar.sn);
  pushShopLucciUpdate(rt, session, targetChar, prevLucci, res.newLucci);
}

function handleShopGift(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if (!session.account || !session.activeChar) {
    session.sendPacket(buildS2C238PresentResult("", 0, Date.now(), SHOP_BUY_RESULT.ERROR_BUYING));
    return;
  }
  // Native senders (C2S 279): `u32 str str u8` (0052C5A2, no KR gate) or `u32 str str str u8` (0058EBFE, or the
  // 0052C5A2 KR gate sub_5CDBD9(1)/(64) arm, which adds one str). The trailing u8 is always present natively, so a
  // missing u8 or any other length is rejected as a whole packet instead of defaulting.
  const stockSn = r.u32();
  const targetId = r.tryStr();
  const msgRaw = targetId === null ? null : r.tryStr();
  if (targetId === null || msgRaw === null) return;
  const msg = msgRaw.slice(0, 256);
  if (r.remaining > 1) {
    if (r.tryStr() === null) return; // optional third str (gate arm); must be fully present
  }
  if (!r.hasExactly(1)) return;
  const confirmFlag = r.u8(); // CA.exe trailing confirm flag (0=initial check, 1=confirmed)
  const isSelfBuy =
    targetId.trim().length === 0 || targetId === session.activeChar.char_id || targetId === session.activeChar.nick;
  const prevLucci = session.activeChar.lucci;
  if (isSelfBuy) {
    const res = rt.ctx.store.buyShopItem(
      session.activeChar.account_id,
      session.activeChar.sn,
      stockSn,
      1,
      session.account.id,
    );
    if (!res.ok) {
      session.sendPacket(buildS2C238PresentResult(msg, stockSn, Date.now(), SHOP_BUY_RESULT.ERROR_BUYING));
      session.sendPacket(buildS2C198CashUpdate(session.account.cash, 1));
      return;
    }
    session.sendPacket(buildS2C238PresentResult(msg, stockSn, Date.now(), SHOP_BUY_RESULT.OK));
    session.sendPacket(buildS2C198CashUpdate(res.newCash, 0));
    rt.syncAfterInventoryChange(session, session.activeChar.sn);
    pushShopLucciUpdate(rt, session, session.activeChar, prevLucci, res.newLucci);
    return;
  }

  if (confirmFlag === 0) {
    const recipient =
      rt.ctx.store.getCharacterByCharId(targetId) ?? rt.ctx.store.getCharacterByNick(targetId);
    const giftCat = rt.ctx.store.getShopItem(stockSn);
    if (recipient && giftCat && giftCat.slot_type !== 1 && rt.ctx.store.hasActiveOwnedItem(recipient.sn, stockSn)) {
      session.sendPacket(
        buildS2C238PresentResult(msg, stockSn, Date.now(), SHOP_BUY_RESULT.DUPLICATED_OR_PRESENT, {
          stockSn,
          targetId,
          msg,
        }),
      );
      return;
    }
  }

  const res = rt.ctx.store.giftShopItem(
    session.activeChar.account_id,
    session.activeChar.sn,
    session.account.id,
    stockSn,
    targetId,
    msg,
  );
  if (!res.ok) {
    const errCode =
      res.reason === "target_not_found" ? SHOP_BUY_RESULT.NOT_REGISTERED_USER : SHOP_BUY_RESULT.ERROR_BUYING;
    session.sendPacket(buildS2C238PresentResult(msg, stockSn, Date.now(), errCode));
    session.sendPacket(buildS2C198CashUpdate(session.account.cash, 1));
    return;
  }
  const hasLocalRecipient = session.localChars.some((c) => c.sn === res.recipientCharSn);
  session.sendPacket(buildS2C238PresentResult(msg, stockSn, Date.now(), SHOP_BUY_RESULT.OK));
  session.sendPacket(buildS2C198CashUpdate(res.newCash, 0));
  rt.syncAfterInventoryChange(
    session,
    hasLocalRecipient ? res.recipientCharSn : session.activeChar.sn,
    hasLocalRecipient,
  );
  pushShopLucciUpdate(rt, session, session.activeChar, prevLucci, res.newLucci);
  for (const peer of rt.ctx.getAllSessions()) {
    if (peer.closed || peer.id === session.id) continue;
    const ownsRecipient =
      peer.localChars.some((c) => c.sn === res.recipientCharSn) || peer.activeChar?.sn === res.recipientCharSn;
    if (!ownsRecipient) continue;
    rt.sendSessionInventory(peer);
    if (!hasLocalRecipient && peer.role === "channel") {
      peer.sendPacket(buildS2C246NewMailFlag(true));
    }
  }
}

function handleSyncEquips(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if (!session.activeChar) return;
  const op = r.u8(); // op (`EQUIP_SYNC_OP`: 0|1|2|4)
  const charSlot = r.u8();
  const targetChar = session.localChars[charSlot];
  if (!targetChar) {
    rt.sendSessionInventory(session);
    return;
  }
  const declaredCount = r.u16();
  if (declaredCount > MAX_EQUIP_SYNC_PAIRS || r.remaining < declaredCount * 5) {
    rt.sendSessionInventory(session);
    return;
  }
  const pairs: Array<{ partSlot: number; itemSn: number }> = [];
  for (let i = 0; i < declaredCount; i++) {
    pairs.push({ partSlot: r.u8(), itemSn: r.u32() });
  }
  const nowMs = Date.now();
  const validPairs = pairs.filter((p) => {
    if (p.partSlot === ITEM_PART_SLOT.UNEQUIPPED) return true;
    if (p.partSlot > ITEM_PART_SLOT.MAX_EQUIP_PART_SLOT) return false;
    if (p.itemSn === 0) return true;
    const inv = rt.ctx.store.resolveInventoryItem(targetChar.sn, p.itemSn, false);
    return !inv || inv.expires_at_ms === 0 || inv.expires_at_ms > nowMs;
  });
  rt.ctx.store.syncEquips(targetChar.sn, validPairs);
  // Note: `C2S 273 op=1|4` trailing bytes (`sub_5363A0` L280222, `sub_54467A` L291922) are
  // `{ u8 localPlayerCount (1|2), u8 shopExitFlag }`, NOT `charType` (`C2S 103` updates `charType`).
  if ((op === EQUIP_SYNC_OP.SAVE_AND_EXIT_1 || op === EQUIP_SYNC_OP.SAVE_AND_EXIT_4) && r.remaining >= 1) {
    if (r.remaining >= 2) r.u8(); // localPlayerCount (1|2)
    const shopExitFlag = r.u8();
    if (shopExitFlag === 1 && session.role === "channel") {
      session.pendingShopExit = true;
    }
  }
  rt.syncAfterInventoryChange(session, targetChar.sn);
}

function handleDeleteItem(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if (!session.activeChar || r.remaining < 4) return;
  const first = r.u32();
  // Native senders (C2S 271, 0058013E L342800-L342807): `u32 u32` (sub_5CEA88(26)==0) or `u32 str u32` (gate
  // sub_5CEA88(26)!=0, which inserts `str secPass`). The bag index u32 is always present, so any other length is
  // rejected as a whole packet. The string is read and discarded: no secondary-password store exists (OPEN_ITEMS 10.10).
  if (!r.hasExactly(4)) {
    if (r.tryStr() === null || !r.hasExactly(4)) return;
  }
  const second = r.u32();
  const { targetChar, idOrSn } = resolveShopInventoryTarget(rt, session, first, second);
  rt.ctx.store.deleteInventoryItem(targetChar.sn, idOrSn);
  rt.syncAfterInventoryChange(session, targetChar.sn);
}

function handleResellItem(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  // Native sender (C2S 283, 0058BFE0) writes exactly `u32 u32`; any other length is rejected as a whole packet.
  if (!session.activeChar || !r.hasExactly(8)) return;
  const first = r.u32();
  const second = r.u32();
  const { targetChar, idOrSn } = resolveShopInventoryTarget(rt, session, first, second);
  const prevLucci = targetChar.lucci;
  const res = rt.ctx.store.resellInventoryItem(targetChar.sn, idOrSn);
  if (!res.ok) {
    session.sendPacket(buildS2C212ResellResult(RESELL_STATUS.FAIL));
    return;
  }
  // `sub_546D3F` passes the u32 to `sub_583E41`, which searches `CInvenItem+0` (`item_id`), not DB `sn`
  session.sendPacket(buildS2C212ResellResult(RESELL_STATUS.OK, res.itemName, res.itemId, 0, res.lucciGained));
  session.sendPacket(buildS2C198CashUpdate(session.account?.cash ?? 0, 0));
  rt.syncAfterInventoryChange(session, targetChar.sn);
  pushShopLucciUpdate(rt, session, targetChar, prevLucci, res.newLucci);
}

function handleQMarkSpin(rt: RouterRuntime, session: ClientSession): void {
  // TW feat 23 is disabled and the corresponding `qmarksfn.ssd` resource is absent.
  // Fail closed unless an operator explicitly enables the feature; never award a free fallback payout.
  const tokenItemId = rt.ctx.config.qmarkTokenItemId;
  if (!session.activeChar || !rt.ctx.config.qmarkEnabled || tokenItemId === null) {
    session.sendPacket(buildS2C214QMarkResult({ status: QMARK_RESULT_STATUS.FAIL }));
    return;
  }
  for (const candidate of session.activeChars) {
    const prevLucci = rt.ctx.store.getCharacterBySn(candidate.sn)?.lucci ?? candidate.lucci;
    const res = rt.ctx.store.redeemQMark(candidate.sn, tokenItemId, rt.ctx.config.qmarkRewardLucci);
    if (!res.ok) continue;
    session.sendPacket(
      buildS2C214QMarkResult({ status: QMARK_RESULT_STATUS.LUCCI_WON, lucciGained: res.gained, unk: 0 }),
    );
    session.sendPacket(buildS2C198CashUpdate(res.acc.cash, 0));
    rt.syncAfterInventoryChange(session, res.ch.sn, true);
    pushShopLucciUpdate(rt, session, res.ch, prevLucci, res.ch.lucci);
    return;
  }
  session.sendPacket(buildS2C214QMarkResult({ status: QMARK_RESULT_STATUS.FAIL }));
}

function handleUseCouponBox(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if (!session.activeChar || r.remaining < 4) return;
  const itemSn = r.u32();
  for (const owner of session.activeChars) {
    if (!rt.ctx.store.resolveInventoryItem(owner.sn, itemSn)) continue;
    const result = rt.ctx.store.redeemItemCoupon(owner.sn, itemSn);
    if (!result.ok) break;
    session.sendPacket(
      buildS2C204BuyResult(COUPON_RESULT.USE_ITEM_COUPON_OK_TW, [
        {
          sn: result.reward.sn,
          itemId: result.reward.item_id,
          periodDays: result.rule.period_days,
          qty: result.reward.qty,
        },
      ]),
    );
    rt.syncAfterInventoryChange(session, owner.sn);
    return;
  }
  session.sendPacket(buildS2C204BuyResult(COUPON_RESULT.CANT_USE_TW));
}

function handleGachaDraw(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if (!session.activeChar) return;
  // Native sender (C2S 307, CA.exe 005C3330): exactly one u32. Other lengths are dropped before any side effect.
  if (!r.hasExactly(4)) return;
  const coinSn = r.u32();
  const chars = session.activeChars;
  const tokenItemId = rt.ctx.config.gachaponTokenItemId;
  const targetChar =
    (coinSn > 0 && tokenItemId !== null ? resolveItemOwner(rt, chars, coinSn, session.activeChar) : undefined) ??
    (tokenItemId !== null ? resolveItemOwner(rt, chars, tokenItemId, session.activeChar) : undefined) ??
    session.activeChar;
  completeGachaSpin(
    rt,
    session,
    targetChar,
    coinSn,
    (singleSmart, prize) => buildS2C255GachaponResult(true, coinSn, prize.meta, singleSmart, []),
    () => buildS2C255GachaponResult(false),
    "gachapon",
    GACHAPON_BOX_ITEM_ID, // the client announces this box id in S2C 58 for rare prizes
  );
}

function handleBasketSpin(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if (!session.activeChar) return;
  let localSlot: number | undefined;
  let coinSn = 0;
  let candidateFields: number[] = [];
  if (r.remaining >= 17) {
    localSlot = r.u8();
    const f1 = r.u32();
    const f2 = r.u32();
    const f3 = r.u32();
    r.u32();
    candidateFields = [f1, f2, f3];
    coinSn = f1;
  } else if (r.remaining >= 5) {
    localSlot = r.u8();
    coinSn = r.u32();
    candidateFields = [coinSn];
  } else if (r.remaining >= 4) {
    coinSn = r.u32();
    candidateFields = [coinSn];
  }
  const tokenItemId = rt.ctx.config.basketTokenItemId;
  const targetChar =
    localSlot !== undefined
      ? session.localChars[localSlot]
      : ((coinSn > 0 && tokenItemId !== null ? resolveItemOwner(rt, session.activeChars, coinSn, session.activeChar) : undefined) ??
        session.activeChar);
  if (!targetChar) {
    session.sendPacket(buildS2C257BasketResult(false));
    session.sendPacket(buildS2C198CashUpdate(session.account?.cash ?? 0, 1));
    return;
  }
  const matchedBySn =
    tokenItemId === null
      ? undefined
      : candidateFields.find((v) => v > 0 && rt.ctx.store.getInventoryItem(targetChar.sn, v)?.item_id === tokenItemId);
  const nowMs = Date.now();
  const matchedByItemId =
    matchedBySn === undefined && tokenItemId !== null
      ? candidateFields
          .filter((v) => v === tokenItemId)
          .map(
            (itemId) =>
              rt.ctx.store
                .getInventory(targetChar.sn)
                .find((inv) => inv.item_id === itemId && inv.qty > 0 && (inv.expires_at_ms === 0 || inv.expires_at_ms > nowMs)) ??
              null,
          )
          .find((inv) => inv !== null)
      : null;
  const consumeCoinSn = matchedBySn ?? matchedByItemId?.sn ?? 0;
  const replyEchoId = matchedBySn ?? matchedByItemId?.item_id ?? coinSn;
  completeGachaSpin(
    rt,
    session,
    targetChar,
    consumeCoinSn,
    (singleSmart, prize) =>
      buildS2C257BasketResult(true, replyEchoId, prize.meta, singleSmart, [{ itemId: prize.item_id, qty: prize.qty }]),
    () => buildS2C257BasketResult(false),
    "basket",
    BASKET_BOX_ITEM_ID,
  );
}

const KNOWN_GM_CHAT_VERBS = new Set([
  "sc",
  "kickoff",
  "notice",
  "announce",
  "all",
  "mute",
  "unmute",
  "ban",
  "unban",
  "lucci",
  "cash",
  "rank",
  "hackban",
  "grant",
  "slotpct",
  "who",
  "online",
]);

function parseGmRestrictionDays(raw: string | undefined, defaultDays: number): number | null {
  if (raw === undefined) return defaultDays;
  if (!/^[0-9]+$/.test(raw)) return null;
  const days = Number(raw);
  return Number.isSafeInteger(days) && days <= MAX_ACCOUNT_RESTRICTION_DAYS ? days : null;
}

function parseGmRestrictionMinutes(raw: string | undefined, defaultMinutes: number): number | null {
  if (raw === undefined) return defaultMinutes;
  if (!/^[0-9]+$/.test(raw)) return null;
  const minutes = Number(raw);
  return Number.isSafeInteger(minutes) && minutes <= MAX_ACCOUNT_RESTRICTION_MINUTES ? minutes : null;
}

/** Operator-typed decimal (digits only). Returns null instead of guessing, so `1e3`, `0x10`, `-1`, and `12abc` are refused. */
function parseOperatorDecimal(text: string): number | null {
  return /^\d+$/.test(text) ? Number(text) : null;
}

export function executeGmCommand(
  rt: RouterRuntime,
  session: ClientSession,
  rawCmd: string,
  rawArg = "",
  fromChat = false,
): boolean {
  // Native call sites are Chat/Game/Shop stages; a credential-only login socket must not
  // invoke privileged commands merely because authentication populated `activeChar`.
  if (
    (session.role !== "channel" && session.role !== "shop") ||
    !session.account ||
    !session.activeChar
  ) {
    return false;
  }
  let cmd = rawCmd.trim();
  let arg = rawArg.trim();
  if (!arg && cmd.includes(" ")) {
    const idx = cmd.search(/\s+/);
    arg = cmd.slice(idx).trim();
    cmd = cmd.slice(0, idx).trim();
  }
  const verb = cmd.replace(/^\//, "").toLowerCase();

  if (fromChat) {
    if (!cmd.startsWith("/") || !KNOWN_GM_CHAT_VERBS.has(verb)) return false;
    if ((session.account.auth_flag & AUTH_FLAG_MASK.GM) === 0) return false;
  }

  if (cmd === "/sc" && arg === "UpdateFxItem") {
    for (const c of session.activeChars) {
      rt.syncAfterInventoryChange(session, c.sn, false);
    }
    rt.sendSessionInventory(session);
    session.sendPacket(buildS2C198CashUpdate(session.account.cash, 0));
    return true;
  }

  if ((session.account.auth_flag & AUTH_FLAG_MASK.GM) === 0) {
    session.sendPacket(buildS2C49System("權限不足：僅 GM 可執行此指令"));
    return true;
  }

  switch (verb) {
    case "kickoff": {
      let kicked = 0;
      if (arg) {
        for (const peer of rt.ctx.getAllSessions()) {
          if (peer.closed) continue;
          const matched =
            peer.localChars.some((c) => c.char_id === arg || c.nick === arg) ||
            peer.activeChar?.char_id === arg ||
            peer.activeChar?.nick === arg ||
            peer.account?.username === arg;
          if (matched) {
            peer.sendPacket(buildS2C49System("您已被管理員強制下線"));
            peer.sendPacket(buildS2C17ForceDisconnect());
            peer.close();
            kicked++;
          }
        }
      }
      session.sendPacket(
        buildS2C49System(kicked > 0 ? `已踢除玩家 ${arg} (${kicked} 連線)` : `找不到在線玩家 ${arg}`),
      );
      return true;
    }

    case "notice":
    case "announce":
    case "all": {
      const cleanNotice = arg.slice(0, 512);
      if (!cleanNotice) return true;
      for (const peer of rt.getOnlineCharSessions()) {
        peer.sendPacket(buildS2C26Announcement(cleanNotice, false));
        peer.sendPacket(buildS2C49System(`[GM 公告] ${cleanNotice}`));
      }
      return true;
    }

    case "mute": {
      const [targetName = "", daysRaw] = arg.split(/\s+/);
      const targetChar =
        (targetName ? rt.ctx.store.getCharacterByCharId(targetName) : null) ??
        (targetName ? rt.ctx.store.getCharacterByNick(targetName) : null);
      const targetAcc = targetChar ? rt.ctx.store.getAccountById(targetChar.account_id) : null;
      if (!targetAcc) {
        session.sendPacket(buildS2C49System(`找不到角色 ${targetName}`));
        return true;
      }
      const days = parseGmRestrictionDays(daysRaw, 1);
      if (days === null) {
        session.sendPacket(buildS2C49System(`禁言天數須為 0..${MAX_ACCOUNT_RESTRICTION_DAYS} 的整數（0=永久）`));
        return true;
      }
      const untilMs = accountRestrictionUntilMs(days);
      rt.ctx.store.setAccountMute(targetAcc.username, untilMs);
      rt.syncAccountStateForSessions(targetAcc.id);
      const restrictDays = Math.min(255, Math.max(0, days));
      const noticeText = `[系統] 您已被管理員禁言 ${days > 0 ? `${days} 天` : "永久"}`;
      for (const peer of rt.ctx.getAllSessions()) {
        if (peer.closed) continue;
        if (peer.account?.id === targetAcc.id || peer.localChars.some((c) => c.account_id === targetAcc.id)) {
          peer.sendPacket(buildS2C49System(noticeText));
          peer.sendPacket(buildS2C185UserRestrict(1, restrictDays));
        }
      }
      session.sendPacket(buildS2C49System(`已禁言 ${targetChar!.char_id}`));
      return true;
    }

    case "unmute": {
      const targetName = arg.split(/\s+/)[0] ?? "";
      const targetChar =
        (targetName ? rt.ctx.store.getCharacterByCharId(targetName) : null) ??
        (targetName ? rt.ctx.store.getCharacterByNick(targetName) : null);
      const targetAcc = targetChar ? rt.ctx.store.getAccountById(targetChar.account_id) : null;
      if (!targetAcc) {
        session.sendPacket(buildS2C49System(`找不到角色 ${targetName}`));
        return true;
      }
      rt.ctx.store.setAccountMute(targetAcc.username, 0);
      rt.syncAccountStateForSessions(targetAcc.id);
      for (const peer of rt.ctx.getAllSessions()) {
        if (peer.closed) continue;
        if (peer.account?.id === targetAcc.id || peer.localChars.some((c) => c.account_id === targetAcc.id)) {
          peer.sendPacket(buildS2C49System("[系統] 您的禁言已解除"));
        }
      }
      session.sendPacket(buildS2C49System(`已解除 ${targetChar!.char_id} 的禁言`));
      return true;
    }

    case "ban": {
      const [targetName = "", daysRaw] = arg.split(/\s+/);
      const targetChar =
        (targetName ? rt.ctx.store.getCharacterByCharId(targetName) : null) ??
        (targetName ? rt.ctx.store.getCharacterByNick(targetName) : null);
      const targetAcc =
        (targetChar ? rt.ctx.store.getAccountById(targetChar.account_id) : null) ??
        (targetName ? rt.ctx.store.getAccountByUsername(targetName) : null);
      if (!targetAcc) {
        session.sendPacket(buildS2C49System(`找不到帳號 ${targetName}`));
        return true;
      }
      const days = parseGmRestrictionDays(daysRaw, 7);
      if (days === null) {
        session.sendPacket(buildS2C49System(`封鎖天數須為 0..${MAX_ACCOUNT_RESTRICTION_DAYS} 的整數（0=永久）`));
        return true;
      }
      const untilMs = accountRestrictionUntilMs(days);
      rt.ctx.store.setAccountBan(targetAcc.username, untilMs);
      for (const peer of rt.ctx.getAllSessions()) {
        if (peer.closed) continue;
        if (peer.account?.id === targetAcc.id || peer.localChars.some((c) => c.account_id === targetAcc.id)) {
          peer.sendPacket(buildS2C49System("帳號已被管理員封鎖"));
          peer.sendPacket(buildS2C17ForceDisconnect());
          peer.close();
        }
      }
      session.sendPacket(buildS2C49System(`已封鎖帳號 ${targetAcc.username}`));
      return true;
    }

    case "unban": {
      const targetName = arg.split(/\s+/)[0] ?? "";
      const targetChar =
        (targetName ? rt.ctx.store.getCharacterByCharId(targetName) : null) ??
        (targetName ? rt.ctx.store.getCharacterByNick(targetName) : null);
      const targetAcc =
        (targetChar ? rt.ctx.store.getAccountById(targetChar.account_id) : null) ??
        (targetName ? rt.ctx.store.getAccountByUsername(targetName) : null);
      if (!targetAcc) {
        session.sendPacket(buildS2C49System(`找不到帳號 ${targetName}`));
        return true;
      }
      rt.ctx.store.setAccountBan(targetAcc.username, 0);
      session.sendPacket(buildS2C49System(`已解除帳號封鎖 ${targetAcc.username}`));
      return true;
    }

    case "lucci":
    case "cash": {
      const parts = arg.split(/\s+/).filter(Boolean);
      let targetChar = session.activeChar;
      let amountRaw = parts[0];
      if (parts.length >= 2) {
        const lookedUp =
          rt.ctx.store.getCharacterByCharId(parts[0]!) ?? rt.ctx.store.getCharacterByNick(parts[0]!);
        if (!lookedUp) {
          session.sendPacket(buildS2C49System(`找不到角色 ${parts[0]}`));
          return true;
        }
        targetChar = lookedUp;
        amountRaw = parts[1];
      }
      const amount = Number.parseInt(amountRaw ?? "", 10);
      if (!Number.isSafeInteger(amount) || amount === 0) {
        session.sendPacket(buildS2C49System("金額格式錯誤"));
        return true;
      }
      const prevLucci = targetChar.lucci;
      const updated = rt.ctx.store.grantCurrency(
        targetChar.sn,
        verb === "lucci" ? amount : 0,
        verb === "cash" ? amount : 0,
      );
      if (updated) {
        rt.syncAccountStateForSessions(updated.acc.id);
        for (const peer of rt.ctx.getAllSessions()) {
          if (peer.closed) continue;
          const ownsAcc = peer.account?.id === updated.acc.id;
          const ownsChar = peer.localChars.some((c) => c.sn === updated.ch.sn) || peer.activeChar?.sn === updated.ch.sn;
          if (!ownsAcc && !ownsChar) continue;
          if (ownsChar) {
            rt.refreshSessionCharState(peer, updated.ch.sn);
            if (verb === "lucci") {
              const isPrimaryChar = (peer.localChars[0]?.sn ?? peer.activeChar?.sn) === updated.ch.sn;
              if (isPrimaryChar) {
                peer.sendPacket(buildS2C211LucciUpdate(prevLucci, updated.ch.lucci));
              } else {
                peer.sendPacket(buildS2C19EnterSuccess(peer.activeChars, peer.account));
              }
            }
          }
          if (ownsAcc) peer.sendPacket(buildS2C198CashUpdate(updated.acc.cash, 0));
        }
        session.sendPacket(
          buildS2C49System(`已調整 ${updated.ch.char_id} ${verb === "lucci" ? "Lucci" : "Cash"} (${amount})`),
        );
      }
      return true;
    }

    case "rank": {
      const [targetName = "", rankRaw = "", levelRaw] = arg.split(/\s+/);
      const rankFlag = Number.parseInt(rankRaw, 10);
      const level = levelRaw !== undefined ? Number.parseInt(levelRaw, 10) : undefined;
      if (
        !targetName ||
        !Number.isFinite(rankFlag) ||
        rankFlag < 0 ||
        rankFlag > 10 ||
        (level !== undefined && (!Number.isFinite(level) || level < 1 || level > MAX_CHARACTER_LEVEL))
      ) {
        session.sendPacket(buildS2C49System("格式：/rank <charId> <0..10> [level]"));
        return true;
      }
      const targetChar =
        rt.ctx.store.getCharacterByCharId(targetName) ?? rt.ctx.store.getCharacterByNick(targetName);
      if (!targetChar) {
        session.sendPacket(buildS2C49System(`找不到角色 ${targetName}`));
        return true;
      }
      const prevGrade = targetChar.rank_flag;
      const updated = rt.ctx.store.setCharacterRank(targetChar.sn, rankFlag, level);
      if (updated) {
        const delta = updated.rank_flag - prevGrade;
        const direction = delta > 0 ? 1 : delta < 0 ? -1 : 0;
        for (const peer of rt.ctx.getAllSessions()) {
          if (peer.closed) continue;
          const ownsChar =
            peer.activeChar?.sn === updated.sn ||
            peer.localChars.some((c) => c.sn === updated.sn) ||
            peer.characters.some((c) => c.sn === updated.sn);
          if (!ownsChar) continue;
          rt.refreshSessionCharState(peer, updated.sn);
          if (peer.role === "channel" && direction !== 0) {
            if (peer.stage === STAGE_ID.LOBBY) {
              peer.sendPacket(
                buildS2C241LadderRankNotice(updated.char_id, updated.rank_flag, prevGrade, delta, direction, 0, 0, 0),
              );
            } else {
              peer.queueRankNotice({
                charId: updated.char_id,
                newGrade: updated.rank_flag,
                prevGrade,
                delta,
                direction,
              });
            }
          }
        }
        session.sendPacket(buildS2C49System(`已設定 ${updated.char_id} 階級為 ${updated.rank_flag}`));
      }
      return true;
    }

    case "hackban": {
      const [targetName = "", minsRaw] = arg.split(/\s+/);
      if (!targetName) {
        session.sendPacket(buildS2C49System("格式：/hackban <target> [minutes]"));
        return true;
      }
      const mins = parseGmRestrictionMinutes(minsRaw, 0);
      if (mins === null) {
        session.sendPacket(
          buildS2C49System(`外掛處置分鐘須為 0..${MAX_ACCOUNT_RESTRICTION_MINUTES} 的整數（0=僅踢除）`),
        );
        return true;
      }
      const targetChar =
        rt.ctx.store.getCharacterByCharId(targetName) ?? rt.ctx.store.getCharacterByNick(targetName);
      const targetAcc = targetChar
        ? rt.ctx.store.getAccountById(targetChar.account_id)
        : rt.ctx.store.getAccountByUsername(targetName);
      const untilMs = temporaryAccountRestrictionUntilMs(mins * 60_000);
      if (untilMs > 0 && targetAcc) {
        rt.ctx.store.setAccountBan(targetAcc.username, untilMs);
      }
      let kicked = 0;
      for (const peer of rt.ctx.getAllSessions()) {
        if (peer.closed) continue;
        const matchedSlot = peer.localChars.findIndex((c) => c.char_id === targetName || c.nick === targetName);
        const matchedSession =
          matchedSlot >= 0 ||
          peer.activeChar?.char_id === targetName ||
          peer.activeChar?.nick === targetName ||
          peer.account?.username === targetName;
        if (matchedSession) {
          peer.sendPacket(buildS2C191BannedByHack(matchedSlot >= 0 ? matchedSlot : 0));
          peer.sendPacket(buildS2C17ForceDisconnect());
          peer.close();
          kicked++;
        }
      }
      session.sendPacket(buildS2C49System(`已執行 /hackban ${targetName} (踢除 ${kicked} 連線)`));
      return true;
    }

    case "grant": {
      const [targetName = "", itemRaw = "", qtyRaw, daysRaw] = arg.split(/\s+/);
      // Operator input is refused when invalid or out of range, never clamped (same bounds as /api/grant, which returns 400).
      // days = 0 is permanent (`calcExpiresAtMs`).
      const itemId = parseOperatorDecimal(itemRaw);
      const qty = qtyRaw === undefined ? 1 : parseOperatorDecimal(qtyRaw);
      const days =
        daysRaw === undefined ? rt.ctx.store.economy.defaultItemPeriodDays : parseOperatorDecimal(daysRaw);
      if (
        !targetName ||
        itemId === null ||
        itemId <= 0 ||
        itemId > MAX_U32 ||
        qty === null ||
        qty < 1 ||
        qty > MAX_SHOP_ITEM_QTY ||
        days === null ||
        days > MAX_SHOP_PERIOD_DAYS
      ) {
        session.sendPacket(
          buildS2C49System(
            `格式：/grant <charId> <itemId> [qty 1..${MAX_SHOP_ITEM_QTY}] [days 0..${MAX_SHOP_PERIOD_DAYS}，0 = 永久]`,
          ),
        );
        return true;
      }
      const targetChar =
        rt.ctx.store.getCharacterByCharId(targetName) ?? rt.ctx.store.getCharacterByNick(targetName);
      if (!targetChar) {
        session.sendPacket(buildS2C49System(`找不到角色 ${targetName}`));
        return true;
      }
      if (!rt.ctx.store.hasInventoryCapacity(targetChar.sn, 1)) {
        session.sendPacket(buildS2C49System(`${targetChar.nick} 的背包已滿，無法發放道具`));
        return true;
      }
      rt.ctx.store.grantItemToChar(targetChar.sn, itemId, qty, days);
      const needsCustomTemplate = !rt.ctx.store.getShopItem(itemId);
      for (const peer of rt.ctx.getAllSessions()) {
        if (peer.closed) continue;
        const ownsChar = peer.localChars.some((c) => c.sn === targetChar.sn) || peer.activeChar?.sn === targetChar.sn;
        if (!ownsChar) continue;
        if (needsCustomTemplate) rt.sendItemTemplates(peer, [{ itemId }]);
        rt.syncAfterInventoryChange(peer, targetChar.sn);
        if (peer.role === "channel") {
          peer.sendPacket(
            buildS2C203InventoryDelta(
              peer.activeChars.map((c) =>
                c.sn === targetChar.sn
                  ? [
                      {
                        kind: 201,
                        itemId,
                        qtyOrVal: qty,
                        isReceive: true,
                        senderOrTarget: `[GM] ${session.activeChar!.nick}`,
                      },
                    ]
                  : [],
              ),
            ),
          );
        }
      }
      session.sendPacket(buildS2C49System(`已發放道具 ${itemId}x${qty} 給 ${targetChar.char_id}`));
      return true;
    }

    case "slotpct": {
      const firstSp = arg.indexOf(" ");
      const slot = Number.parseInt(firstSp >= 0 ? arg.slice(0, firstSp) : arg, 10);
      const rest = firstSp >= 0 ? arg.slice(firstSp + 1).trim() : "";
      const secondSp = rest.indexOf(" ");
      const pct = Number.parseInt(secondSp >= 0 ? rest.slice(0, secondSp) : rest, 10);
      const msg = secondSp >= 0 ? rest.slice(secondSp + 1).trim().slice(0, 256) : "";
      if (!Number.isFinite(slot) || slot < 0 || slot > 7 || !Number.isFinite(pct) || pct < 0 || pct > 255) {
        session.sendPacket(buildS2C49System("格式：/slotpct <0..7> <0..255> [訊息]"));
        return true;
      }
      for (const peer of rt.getOnlineCharSessions()) {
        peer.sendPacket(buildS2C264SlotPercent(slot, pct, msg, false));
      }
      session.sendPacket(buildS2C49System(`已推播格位 ${slot} 加成 ${pct}%`));
      return true;
    }

    case "who":
    case "online": {
      const online = rt.getOnlineCharSessions().filter((s) => s.activeChar);
      const names = online
        .slice(0, 20)
        .map((s) => s.activeChar!.char_id)
        .join(", ");
      session.sendPacket(buildS2C49System(`線上人數：${online.length}${names ? ` (${names})` : ""}`));
      return true;
    }

    default:
      session.sendPacket(buildS2C49System(`未知 GM 指令：${cmd}`));
      return true;
  }
}

export function handleShopPacket(rt: RouterRuntime, session: ClientSession, op: number, r: PacketReader): boolean {
  if (SHOP_MUTATION_OPS.has(op) && !rt.canPerformShopMutation(session)) return true;
  switch (op) {
    case C2S_OP.SHOP_SERVER_AUTH:
      handleShopAuth(rt, session, r);
      return true;

    case C2S_OP.SET_PREMIUM_ITEM_STATUS: {
      // CA.exe `sub_5ED25A` writes two dwords; `CStage::sub_4B9D05` reads them with
      // two `sub_697580` calls. The slot is a local 0/1 index, not an unbounded map key.
      if (r.remaining < 8) return true;
      const localSlot = r.u32();
      const hasPremium = r.u32() !== 0;
      if (localSlot > 1) return true;
      session.premiumStatusBySlot.set(localSlot, hasPremium);
      // This is a client-reported per-connection status echo, not a server-side entitlement grant.
      session.sendPacket(buildS2C235PremiumSlotSync(localSlot, hasPremium ? 1 : 0));
      return true;
    }

    case C2S_OP.LOBBY_VERIFY_ACK:
      rt.ensureLobbyStageIfChannelSelect(session);
      return true;

    case C2S_OP.SERVER_PING_ECHO_REPLY: {
      // Native sender (C2S 320) writes exactly u32 sentTick, str token, u32 seq. Malformed replies are dropped whole.
      if (r.remaining < 4) return true;
      const sentTick = r.u32();
      const token = r.tryStr();
      if (token === null || r.remaining !== 4) return true;
      const seq = r.u32();
      if (
        session.pendingPing &&
        (session.pendingPing.seq === seq || seq === 0) &&
        (session.pendingPing.token === token || token === "")
      ) {
        session.lastPingRttMs = Math.max(0, Date.now() - session.pendingPing.sentAtMs);
        session.pendingPing = null;
      }
      void sentTick;
      return true;
    }

    // Native layouts below are exact (single send site each, CA.exe.c; see NATIVE_C2S_LAYOUTS.md).
    case C2S_OP.TELEMETRY_REPLY_332:
      if (r.remaining !== 4) return true; // `u32` (sub_4B8F3F)
      session.lastTelemetry332 = r.u32();
      return true;

    case C2S_OP.TELEMETRY_REPLY_333:
      if (r.remaining !== 4) return true; // `u32` (sub_4BAE58)
      session.lastTelemetry333 = r.u32();
      return true;

    case C2S_OP.USER_MARKET_CATEGORY_FILTER:
      if (r.remaining !== 5) return true; // `u8 u8 u16 u8` (sub_570B4D)
      r.u8();
      r.u8();
      r.u16();
      r.u8();
      session.sendPacket(buildS2C269UserMarketStatus(false));
      return true;

    case C2S_OP.USER_MARKET_CLAIM_ITEM:
      if (r.remaining !== 4) return true; // `u32` (sub_577C7E)
      r.u32();
      session.sendPacket(buildS2C269UserMarketStatus(false));
      return true;

    // BUY_OR_BID / CANCEL_LISTING: send-site layouts not yet verified (OPEN_ITEMS 23.x); kept lenient.
    case C2S_OP.USER_MARKET_BUY_OR_BID:
    case C2S_OP.USER_MARKET_CANCEL_LISTING:
      if (r.remaining >= 4) r.u32();
      session.sendPacket(buildS2C269UserMarketStatus(false));
      return true;

    case C2S_OP.LOBBY_CREATE_READY_ACK:
      rt.ensureLobbyStageIfChannelSelect(session);
      session.sendPacket(buildS2C207ChannelMode(0, smartStreamVersion(rt.ctx.smartData.dynmapinfo)));
      return true;

    case C2S_OP.CHANNEL_POST_SYNC_ACK:
      session.sendPacket(buildS2C289LadderRestrictStatus(0));
      return true;

    case C2S_OP.LOBBY_STAGE_ENTER_ACK:
      return true;

    case C2S_OP.QUICK_ACTION_ACK:
      // Empty C2S 282 = map-table cache miss/stale (`sub_4DD5D3`, sent after S2C 207 when `fxdynmapinfo.ssd`
      // is absent or its version differs). Answer with S2C 205 so the client can build its map list.
      if (rt.allowRateLimitedAction(`dynmap:ip:${session.remoteIp}`, DYNMAP_REQUEST_LIMIT, DYNMAP_REQUEST_WINDOW_MS)) {
        session.sendPacket(buildS2C205DynMapInfo(rt.ctx.smartData.dynmapinfo));
      }
      return true;

    case C2S_OP.CLOSE_GACHAPON_OR_BASKET_UI:
      session.shopModalState = 0;
      return true;

    case C2S_OP.SHOP_MODE_2_NOTIFY:
      session.shopModalState = 2;
      return true;

    case C2S_OP.SHOP_SLOT_CONFIRM: {
      if (!session.activeChar) return true;
      // Native sender (C2S 310) writes exactly one u8 (send site CA.exe 0058EBFE).
      if (r.remaining !== 1) return true;
      const localSlot = r.u8();
      const targetChar = session.localChars[localSlot];
      if (!targetChar) return true;
      const purged = rt.ctx.store.purgeExpiredInventory(targetChar.sn);
      if (purged > 0) {
        rt.syncAfterInventoryChange(session, targetChar.sn);
      }
      return true;
    }

    case C2S_OP.MY_PAGE_AVATAR_OR_GUILD_REQ: {
      if (!session.activeChar || r.remaining < 2) return true;
      const localSlot = r.u8();
      const charType = r.u8();
      if (charType > 12) return true;
      const target = session.localChars[localSlot];
      if (!target) return true;
      rt.updateCharTypeAndSyncRoom(session, target.sn, charType);
      return true;
    }

    case C2S_OP.REFRESH_INVENTORY:
    case C2S_OP.STAGE_EQUIP_REFRESH_ACK:
      rt.sendSessionInventory(session);
      return true;

    case C2S_OP.SHOP_OPEN_OR_TAB_READY:
    case C2S_OP.REFRESH_CASH_BALANCE:
      if (session.account) {
        session.sendPacket(buildS2C198CashUpdate(session.account.cash, 0));
      }
      return true;

    case C2S_OP.SHOP_BUY_ITEM:
      handleShopBuy(rt, session, r);
      return true;

    case C2S_OP.SHOP_BUY_ITEM_WITH_PASSWORD: {
      // Native sender CA.exe `sub_58B871` (via `sub_58EAEF`): `str password`, then the C2S 270 body `u32 itemId, u32 opt`.
      // The native path is gated by the Korean mask (`sub_5CDBF2`/`sub_5CDBD9`), so it is never sent in TW.
      // Any other length is dropped before the password check or any charge.
      const pw = r.tryStr();
      if (pw === null || !r.hasExactly(8)) return true;
      if (!session.account || !rt.ctx.store.verifyAccountPassword(session.account.id, pw)) {
        session.sendPacket(buildS2C199EquipResult(SHOP_BUY_RESULT.NEXON_PASS_MISMATCH));
        session.sendPacket(buildS2C198CashUpdate(session.account?.cash ?? 0, 1));
        return true;
      }
      handleShopBuy(rt, session, r);
      return true;
    }

    case C2S_OP.INVENTORY_DELETE_ITEM:
      handleDeleteItem(rt, session, r);
      return true;

    case C2S_OP.EQUIP_BATCH_SYNC:
      handleSyncEquips(rt, session, r);
      return true;

    case C2S_OP.EQUIP_OR_UNEQUIP_ITEM:
      handleEquipItem(rt, session, r);
      return true;

    case C2S_OP.SET_CUSTOM_ITEM_META_TEXT: {
      if (!session.activeChar || r.remaining < 2) return true;
      const localSlot = r.u8();
      const declaredCount = r.u8();
      const targetChar = session.localChars[localSlot];
      if (!targetChar || declaredCount > MAX_CUSTOM_META_UPDATES) return true;
      const updates: Array<{ itemSn: number; text: string }> = [];
      for (let i = 0; i < declaredCount; i++) {
        if (r.remaining < 6) return true;
        updates.push({ itemSn: r.u32(), text: r.str().slice(0, 64) });
      }
      let changed = false;
      for (const { itemSn, text } of updates) {
        if (isReservedPrivilegeMetaText(text)) continue;
        if (rt.ctx.store.updateInventoryMeta(targetChar.sn, itemSn, text)) changed = true;
      }
      if (changed) rt.syncAfterInventoryChange(session, targetChar.sn);
      return true;
    }

    case C2S_OP.REQUEST_SHOP_CATALOG_FXSTOCK:
      rt.sendItemTemplates(session);
      session.sendPacket(buildS2C193ShopCatalog(rt.ctx.smartData.fxstock));
      return true;

    case C2S_OP.REQUEST_STRING_TABLE:
      session.sendPacket(buildS2C200StringTable(rt.ctx.smartData.stringtable));
      return true;

    case C2S_OP.SHOP_GIFT_OR_PRESENT_ITEM:
      handleShopGift(rt, session, r);
      return true;

    case C2S_OP.REDEEM_COUPON: {
      // Native sender (C2S 280) writes exactly two strings (code, targetId).
      const code = r.str();
      if (r.remaining < 2) return true;
      const targetId = r.str();
      if (r.remaining !== 0) return true;
      rt.redeemCouponForSession(session, code, targetId);
      return true;
    }

    case C2S_OP.REQUEST_PACKAGE_MAP:
      session.sendPacket(buildS2C210PackageMap(rt.ctx.smartData.packagemap));
      return true;

    case C2S_OP.INVENTORY_RESELL_ITEM:
      handleResellItem(rt, session, r);
      return true;

    case C2S_OP.QMARK_SPIN_DRAW:
      handleQMarkSpin(rt, session);
      return true;

    case C2S_OP.USE_BOX_OR_ITEM_COUPON:
      handleUseCouponBox(rt, session, r);
      return true;

    case C2S_OP.SHOP_CART_CHECKOUT_SAVE_FXITEM:
      handleShopCartBuy(rt, session, r);
      return true;

    case C2S_OP.SHOP_ENTRY_SYNC_ACK: {
      // Native sender (C2S 295) writes exactly one u8.
      if (r.remaining !== 1) return true;
      if (!session.activeChar) return true;
      const localSlot = r.u8();
      const targetChar = session.localChars[localSlot];
      if (!targetChar) return true;
      rt.sendSessionInventory(session);
      if (session.inShop || session.role === "shop") {
        // `CShopStageNew::sub_53660B` (`L285378`) intercepts `S2C 103 { u8 slot, u32 charSn }` when inside Cash Shop
        session.sendPacket(buildS2C103ShopSync(localSlot, targetChar.sn));
      }
      return true;
    }

    case C2S_OP.GACHAPON_SPIN:
      handleGachaDraw(rt, session, r);
      return true;

    case C2S_OP.MAGIC_BASKET_SPIN:
      handleBasketSpin(rt, session, r);
      return true;

    case C2S_OP.MAGIC_BASKET_QUERY_POOL:
      rt.sendBasketPool(session);
      return true;

    case C2S_OP.MAGIC_BASKET_QUERY_CONTENTS:
    case C2S_OP.MAGIC_BASKET_QUERY_ITEM: {
      if (op === C2S_OP.MAGIC_BASKET_QUERY_ITEM && r.remaining !== 5) return true; // `u32 u8` (sub_5BF4F8)
      if (op === C2S_OP.MAGIC_BASKET_QUERY_ITEM) r.u32();
      if (r.remaining >= 1) r.u8();
      session.sendPacket(
        buildS2C259BasketInfo(
          rt.ctx.store.listRewardPool("basket").map((entry) => ({ itemId: entry.item_id, qty: entry.qty })),
        ),
      );
      return true;
    }

    case C2S_OP.SINGLE_SERVER_ENTER_SHOP: {
      // Native sender (C2S 316, CA.exe sub_529AFB branch A) writes exactly one u8.
      if (r.remaining !== 1) {
        traceShop(session, `C2S 316 dropped silently: remaining=${r.remaining}, expected 1 (no reply sent)`);
        return true;
      }
      const localSlot = r.u8();
      if (!rt.ctx.config.singleServerShopMode || !rt.canEnterShop(session) || !session.localChars[localSlot]) {
        traceShop(
          session,
          `C2S 316 slot=${localSlot} denied: singleServerShopMode=${rt.ctx.config.singleServerShopMode ? 1 : 0} canEnterShop=${rt.canEnterShop(session) ? 1 : 0} localChar=${session.localChars[localSlot] ? 1 : 0} -> S2C 261(0)`,
        );
        session.sendPacket(buildS2C261LobbySync(0));
        return true;
      }
      traceShop(session, `C2S 316 slot=${localSlot} accepted -> S2C 261(1)`);
      session.activeSlot = localSlot;
      session.inShop = true;
      session.sendPacket(buildS2C261LobbySync(1));
      return true;
    }

    case C2S_OP.LEAVE_SHOP: {
      // Native sender (C2S 317) writes exactly one u8; any other length is dropped before state changes.
      if (r.remaining !== 1) return true;
      session.pendingShopExit = false;
      session.inShop = false;
      const arg = r.u8();
      const channelPeer =
        session.role === "shop" && session.activeChar
          ? rt.findOnlineByCharSn(session.activeChar.sn, session.id)
          : undefined;
      const activeRoomSn = session.roomSn ?? channelPeer?.roomSn ?? null;
      let targetStage: ReturnType<typeof toStageId>;
      if (arg >= STAGE_ID.SELECT_SERVER) {
        targetStage = toStageId(arg);
      } else if (activeRoomSn !== null) {
        const roomOwner = session.roomSn === activeRoomSn ? session : channelPeer;
        const rm = roomOwner ? rt.ctx.rooms.getRoomForSession(roomOwner, activeRoomSn) : undefined;
        targetStage = rm?.mode === ROOM_MODE.PRACTICE ? STAGE_ID.PREPARE_PRACTICE : STAGE_ID.PREPARE;
      } else {
        targetStage = STAGE_ID.LOBBY;
      }
      rt.redirectToStage(session, targetStage);
      return true;
    }

    case C2S_OP.CHECK_USER_MARKET_AVAILABLE: {
      if (r.remaining !== 2) return true; // `u8 u8` (sub_4BAC7B)
      r.u8();
      r.u8();
      session.sendPacket(buildS2C269UserMarketStatus(false)); // UserMarket disabled in TW feat 28=0
      return true;
    }

    case C2S_OP.USER_MARKET_ENTER: {
      if (r.remaining !== 2) return true; // `u8 u8` (sub_5723F6)
      r.u8();
      r.u8();
      session.sendPacket(buildS2C269UserMarketStatus(false));
      return true;
    }

    case C2S_OP.USER_MARKET_LEAVE: {
      if (r.remaining !== 1) return true; // `u8` (sub_5722B3)
      r.u8();
      const channelPeer =
        session.role === "shop" && session.activeChar
          ? rt.findOnlineByCharSn(session.activeChar.sn, session.id)
          : undefined;
      const activeRoomSn = session.roomSn ?? channelPeer?.roomSn ?? null;
      let targetStage: ReturnType<typeof toStageId> = STAGE_ID.LOBBY;
      if (activeRoomSn !== null) {
        const roomOwner = session.roomSn === activeRoomSn ? session : channelPeer;
        const rm = roomOwner ? rt.ctx.rooms.getRoomForSession(roomOwner, activeRoomSn) : undefined;
        targetStage = rm?.mode === ROOM_MODE.PRACTICE ? STAGE_ID.PREPARE_PRACTICE : STAGE_ID.PREPARE;
      }
      rt.redirectToStage(session, targetStage);
      return true;
    }

    case C2S_OP.USER_MARKET_SEARCH: {
      if (r.remaining < 2) return true;
      r.str(); // `str u16 u8` (sub_56EF5B); the trailing part must match exactly
      if (r.remaining !== 3) return true;
      r.u16();
      r.u8();
      session.sendPacket(buildS2C269UserMarketStatus(false));
      return true;
    }

    case C2S_OP.EXCHANGE_CASH_TO_LUCCI: {
      if (!session.account || !session.activeChar || r.remaining < 5) return true;
      const localSlot = r.u8();
      const cashToSpend = r.u32();
      const targetChar = session.localChars[localSlot];
      if (!targetChar) {
        const curCash = rt.ctx.store.getAccountById(session.account.id)?.cash ?? session.account.cash;
        session.sendPacket(buildS2C198CashUpdate(curCash, 1));
        session.sendPacket(
          buildS2C276ExchangeLucciResult(
            EXCHANGE_LUCCI_STATUS.ERROR,
            rt.ctx.store.getCharacterBySn(session.activeChar.sn)?.lucci ?? session.activeChar.lucci,
            0,
          ),
        );
        return true;
      }
      const prevLucci = rt.ctx.store.getCharacterBySn(targetChar.sn)?.lucci ?? targetChar.lucci;
      const res = rt.ctx.store.exchangeCashForLucci(session.account.id, targetChar.sn, cashToSpend);
      if (!res.ok) {
        const curCash = rt.ctx.store.getAccountById(session.account.id)?.cash ?? session.account.cash;
        session.sendPacket(buildS2C198CashUpdate(curCash, 1));
        session.sendPacket(buildS2C276ExchangeLucciResult(EXCHANGE_LUCCI_STATUS.ERROR, prevLucci, 0));
        return true;
      }
      rt.syncAfterInventoryChange(session, targetChar.sn, false);
      session.sendPacket(buildS2C198CashUpdate(res.newCash, 0));
      session.sendPacket(buildS2C276ExchangeLucciResult(EXCHANGE_LUCCI_STATUS.OK, res.newLucci, 0));
      pushShopLucciUpdate(rt, session, targetChar, prevLucci, res.newLucci);
      return true;
    }

    case C2S_OP.GM_COMMAND: {
      if (
        (session.role !== "channel" && session.role !== "shop") ||
        !session.account ||
        !session.activeChar
      ) {
        return true;
      }
      // Native sender (C2S 337) writes exactly two strings (cmd, arg); a single-string form is malformed.
      if (r.remaining < 2) return true;
      const cmd = r.str();
      if (r.remaining < 2) return true;
      const arg = r.str();
      if (r.remaining !== 0) return true;
      if (!rt.allowChatMessage(session)) return true;
      executeGmCommand(rt, session, cmd, arg, false);
      return true;
    }

    default:
      return false;
  }
}
