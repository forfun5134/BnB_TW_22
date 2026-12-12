import { randomBytes } from "node:crypto";
import {
  DEFAULT_ECONOMY_POLICY,
  getC2S5ChannelIndex,
  resolveChannelEntries,
  type ServerConfig,
} from "../../config.ts";
import type { CharacterRow, GameStore, ShopCatalogRow } from "../../db/store.ts";
import { UNLISTED_SHOP_ITEM_IDS } from "../../db/store.ts";
import {
  BASKET_BOX_ITEM_ID,
  COUPON_RESULT,
  EXCHANGE_ACTION,
  GACHAPON_BOX_ITEM_ID,
  STAGE_ID,
  type StageId,
} from "../../protocol/opcodes.ts";
import {
  type ShopCatalogSmartEntry,
  buildShopCatalogSmartStream,
  buildSingleShopItemSmartStream,
  smartStreamVersion,
} from "../../protocol/smartstream.ts";
import {
  type ItemTemplateEntry,
  type UserSimpleEntry,
  buildS2C49System,
  buildS2C65GuildIconMeta,
  buildS2C66Friends,
  buildS2C69OnlineUsers,
  buildS2C99StageRedirect,
  buildS2C127ExchangeState,
  buildS2C194Inventory,
  buildS2C197ItemTemplateTable,
  buildS2C198CashUpdate,
  buildS2C204BuyResult,
  buildS2C240TopUsers,
  buildS2C241LadderRankNotice,
  buildS2C250CoupleSync,
  buildS2C256GuildSync,
  buildS2C258BasketPool,
  buildS2C260StageAck,
  extractIdDecoItemId,
} from "../packets.ts";
import type { RoomManager } from "../rooms.ts";
import { toSessionAccount, type ClientSession } from "../session.ts";
import type { AuthTokenEntry, RoomState, SmartDataCache } from "../types.ts";
import { fxShopAssetNameFor, fxShopKindFor } from "../shop-fx-catalog.ts";
import { nativeShopPlacement } from "../../protocol/shop-placement.ts";

/**
 * Client Fx asset name per item id. Every name here is an entry of the client resource index `Fx.idx`
 * (server/tests/item-fx-names.test.ts). `Item/CoinGold` is the LucciGold item (Fx item kind 60) and `Item/ItemNeedle_Bazzi`
 * is kind 103; the box and fallback assignments below are the server's own mapping, not a client-verified one.
 */
export const FX_ITEM_NAME_BY_ID: ReadonlyMap<number, string> = new Map([
  [1001, "Item/ItemNeedle_Bazzi"],
  [1002, "Item/Shield"],
  [1003, "Item/Dart"],
  [2001, "Icon/Set_defaulticon"],
  [2002, "Icon/Set_defaulticon"],
  [2003, "Icon/Set_defaulticon"],
  [GACHAPON_BOX_ITEM_ID, "Item/CoinGold"],
  [BASKET_BOX_ITEM_ID, "Item/Basket00"],
]);

/** Fallbacks by item type when the id has no entry in FX_ITEM_NAME_BY_ID. */
export const FX_FALLBACK_NAMES = {
  activeConsumable: "Item/ItemNeedle_Bazzi", // Fx.idx entry (Fx item kind 103)
  gachaponBox: "Item/CoinGold", // Fx.idx entry (Fx item kind 60, LucciGold)
  basketBox: "Item/Basket00",
  periodChanger: "Icon/Slot000",
  generic: "Icon/Set_defaulticon",
} as const;

export function toUserItemType(slotType?: number | null, itemId?: number): number {
  if (slotType === 1) return 2; // Active quickslot consumable (`sub_588833` LABEL_21, `sub_58525C` cat=7)
  if (slotType === 3 || (slotType === undefined && (itemId === GACHAPON_BOX_ITEM_ID || itemId === BASKET_BOX_ITEM_ID))) return 19; // Gacha/Basket token or box (`sub_588833` LABEL_25, `sub_4A8537`)
  if (slotType === 38) return 38; // Period Changer (`sub_588833` LABEL_27)
  return 15; // Avatar/Deco/Effect (`sub_588833` LABEL_27, `sub_5971F6` direct Fx key)
}

export function toUserItemTemplate(
  cat: ShopCatalogRow | null,
  itemId: number,
  fallbackName = "",
): ItemTemplateEntry {
  const itemType = toUserItemType(cat?.slot_type, itemId);
  const fxName =
    FX_ITEM_NAME_BY_ID.get(itemId) ??
    fxShopAssetNameFor(itemId) ??
    (itemType === 2
      ? FX_FALLBACK_NAMES.activeConsumable
      : itemType === 19
        ? itemId === BASKET_BOX_ITEM_ID
          ? FX_FALLBACK_NAMES.basketBox
          : FX_FALLBACK_NAMES.gachaponBox
        : itemType === 38
          ? FX_FALLBACK_NAMES.periodChanger
          : FX_FALLBACK_NAMES.generic);
  const desc = cat?.name ?? (fallbackName || `Item #${itemId}`);
  const isBasketBox = itemType === 19 && itemId === BASKET_BOX_ITEM_ID;
  return {
    itemId,
    itemType,
    name: fxName,
    paramA: itemType === 19 ? (isBasketBox ? 1 : 0) : 0, // `sub_4A8537`: 0=GachaponItemPrize%d, 1=BasketItemPrize%d
    paramB: itemType === 19 ? 1 : 0, // `sub_4A8537` + `sub_588833` paramB=1
    paramC: 0,
    desc,
    priceFlag: (cat?.price_cash ?? 0) > 0 ? 2 : 1,
    subVal: (cat?.part_slot ?? 0) & 0xff,
  };
}

export function buildCatalogItemTemplates(
  store: GameStore,
  extraItems: Array<{ itemId: number; fallbackName?: string }> = [],
): ItemTemplateEntry[] {
  const map = new Map<number, ItemTemplateEntry>();
  for (const cat of store.listShopItems()) {
    map.set(cat.item_id, toUserItemTemplate(cat, cat.item_id));
  }
  if (!map.has(BASKET_BOX_ITEM_ID)) {
    map.set(BASKET_BOX_ITEM_ID, toUserItemTemplate(null, BASKET_BOX_ITEM_ID, "驚喜蛋"));
  }
  for (const extra of extraItems) {
    if (extra.itemId > 0 && !map.has(extra.itemId)) {
      const cat = store.getShopItem(extra.itemId);
      map.set(extra.itemId, toUserItemTemplate(cat, extra.itemId, extra.fallbackName ?? ""));
    }
  }
  return Array.from(map.values()).sort((a, b) => a.itemId - b.itemId);
}

/**
 * One S2C 193 / S2C 255 record. ItemAttr-backed rows (`fxShopKindFor`) carry their real ItemAttr kind, because the
 * client derives the shop tab from that kind (`sub_588733`). Such a row keeps sale flags 0 when the client has a
 * tab for its kind; otherwise bit0 is set, which the client draws in tab 1 (項目 / 超值優惠) so the item still
 * appears. Rows without an ItemAttr kind (operator or fixture ids) keep the legacy item-type kind.
 */
export function toShopCatalogEntry(
  cat: ShopCatalogRow | null,
  itemId: number,
  fallbackName = "",
  stockSn?: number,
  defaultPeriodDays: number = DEFAULT_ECONOMY_POLICY.defaultItemPeriodDays,
): ShopCatalogSmartEntry {
  const name = cat?.name ?? fallbackName;
  const priceCash = cat?.price_cash ?? 0;
  const fxKind = fxShopKindFor(itemId);
  let kind = toUserItemType(cat?.slot_type, itemId);
  let tab = cat?.slot_type ?? 2;
  let subtab = cat?.part_slot ?? 0;
  let saleFlags = 1;
  if (fxKind !== undefined) {
    const tpl = toUserItemTemplate(cat, itemId);
    const placement = nativeShopPlacement(fxKind, 0, { paramA: tpl.paramA ?? 0, paramB: tpl.paramB ?? 0 });
    kind = fxKind;
    tab = placement?.top ?? 1;
    subtab = placement?.sub ?? 0;
    saleFlags = placement ? 0 : 1;
  }
  return {
    stockSn: stockSn ?? cat?.item_id ?? itemId,
    kind,
    name,
    tab,
    subtab,
    itemId,
    qtyOrDays: cat?.qty ?? 1,
    desc: `${name} (${cat?.period_days ?? defaultPeriodDays}天)`,
    priceLucci: cat?.price_lucci ?? 0,
    priceCash,
    payType: priceCash > 0 ? 2 : 1,
    saleFlags,
  };
}

export function buildShopCatalogBytes(store: GameStore, overrideItem?: ShopCatalogRow): Uint8Array {
  const catalog = store.listShopItems().filter((it) => !UNLISTED_SHOP_ITEM_IDS.has(it.item_id));
  if (overrideItem) {
    const index = catalog.findIndex((item) => item.item_id === overrideItem.item_id);
    if (index >= 0) catalog[index] = overrideItem;
    else catalog.push(overrideItem);
    catalog.sort((a, b) => a.item_id - b.item_id);
  }
  return buildShopCatalogSmartStream(
    catalog.map((it) => toShopCatalogEntry(it, it.item_id, "", undefined, store.economy.defaultItemPeriodDays)),
    true,
  );
}

export interface ServerRouterContext {
  config: ServerConfig;
  store: GameStore;
  smartData: SmartDataCache;
  rooms: RoomManager;
  tokens: Map<number, AuthTokenEntry>;
  getAllSessions: () => Iterable<ClientSession>;
  getActiveChannelCount: (channelEntryIndex?: number, excludingSessionIds?: ReadonlySet<number>) => number;
  getPortInfo: () => { loginPort: number; gamePort: number; shopPort: number; guildIconPort: number };
}

const RATE_LIMIT_BUCKET_SWEEP_INTERVAL_MS = 1_000;

export function toStageId(n: number): StageId {
  return n === STAGE_ID.BOOT ||
    n === STAGE_ID.LOGIN ||
    n === STAGE_ID.CREDIT ||
    n === STAGE_ID.SELECT_SERVER ||
    n === STAGE_ID.LOBBY ||
    n === STAGE_ID.PREPARE ||
    n === STAGE_ID.GAME ||
    n === STAGE_ID.SHOP ||
    n === STAGE_ID.CHATTING ||
    n === STAGE_ID.EXCHANGE ||
    n === STAGE_ID.PREPARE_PRACTICE ||
    n === STAGE_ID.USER_MARKET
    ? n
    : STAGE_ID.LOBBY;
}

interface RateLimitBucket {
  timestamps: number[];
  windowMs: number;
}

// Server-side anti-spam policy, not a CA.exe protocol timing rule. C2S chat/speaker packets
// can reach every online client, so cap accepted message events per account and source IP.

export class RouterRuntime {
  private readonly rateLimitBuckets = new Map<string, RateLimitBucket>();
  private lastRateLimitBucketSweepAtMs: number | null = null;

  constructor(public readonly ctx: ServerRouterContext) {}

  /** Authenticated channel stages from which the native client may open the Shop/Market UI. */
  canEnterShop(session: ClientSession): boolean {
    return (
      session.role === "channel" &&
      !session.channelEntryRevoked &&
      session.account !== null &&
      session.activeChar !== null &&
      (session.stage === STAGE_ID.LOBBY ||
        session.stage === STAGE_ID.PREPARE ||
        session.stage === STAGE_ID.PREPARE_PRACTICE)
    );
  }

  /**
   * Restrict persistent shop mutations to authenticated channel/shop sockets in non-conflicting
   * stages. Primary-socket lobby/prepare actions remain supported for the existing ShopOrPri path.
   */
  canPerformShopMutation(session: ClientSession): boolean {
    if (!session.account || !session.activeChar) return false;
    if (session.role === "shop") return session.stage === STAGE_ID.SHOP && session.inShop;
    if (session.role !== "channel" || session.channelEntryRevoked) return false;
    if (session.stage === STAGE_ID.SHOP) return session.inShop;
    return (
      session.stage === STAGE_ID.LOBBY ||
      session.stage === STAGE_ID.PREPARE ||
      session.stage === STAGE_ID.PREPARE_PRACTICE
    );
  }

  private sweepExpiredRateLimitBuckets(now: number): void {
    this.lastRateLimitBucketSweepAtMs = now;
    for (const [bucketKey, current] of this.rateLimitBuckets) {
      // Each limiter key owns its own sliding window; do not let this request's window
      // prematurely expire a different action's longer-lived buckets.
      const active = current.timestamps.filter((at) => now - at < current.windowMs);
      if (active.length === 0) this.rateLimitBuckets.delete(bucketKey);
      else if (active.length !== current.timestamps.length) {
        this.rateLimitBuckets.set(bucketKey, { ...current, timestamps: active });
      }
    }
  }

  /** In-memory sliding-window limiter shared by all TCP sessions handled by this server. */
  allowRateLimitedAction(key: string, limit: number, windowMs: number, now = Date.now()): boolean {
    let bucket = this.rateLimitBuckets.get(key);
    if (!bucket && this.rateLimitBuckets.size >= this.ctx.config.maxRateLimitBuckets) {
      this.sweepExpiredRateLimitBuckets(now);
      if (this.rateLimitBuckets.size >= this.ctx.config.maxRateLimitBuckets) return false;
    }
    const retained = (bucket?.timestamps ?? []).filter((at) => now - at < windowMs);
    if (retained.length >= limit) {
      this.rateLimitBuckets.set(key, { timestamps: retained, windowMs });
      return false;
    }
    retained.push(now);
    this.rateLimitBuckets.set(key, { timestamps: retained, windowMs });
    // Coalesce full-map pruning when callers create many distinct session/user keys.
    const shouldSweepBuckets =
      this.rateLimitBuckets.size > 4096 &&
      (this.lastRateLimitBucketSweepAtMs === null ||
        now - this.lastRateLimitBucketSweepAtMs >= RATE_LIMIT_BUCKET_SWEEP_INTERVAL_MS ||
        now < this.lastRateLimitBucketSweepAtMs);
    if (shouldSweepBuckets) this.sweepExpiredRateLimitBuckets(now);
    return true;
  }

  /** Check a limiter bucket without charging the action (useful for failure-only throttles). */
  isRateLimitedAction(key: string, limit: number, windowMs: number, now = Date.now()): boolean {
    const bucket = this.rateLimitBuckets.get(key);
    if (!bucket) {
      if (this.rateLimitBuckets.size < this.ctx.config.maxRateLimitBuckets) return false;
      this.sweepExpiredRateLimitBuckets(now);
      // If the limiter is saturated with active keys, reject unknown keys before they reach
      // expensive credential work; allowRateLimitedAction also refuses to exceed the hard cap.
      return this.rateLimitBuckets.size >= this.ctx.config.maxRateLimitBuckets;
    }
    const retained = bucket.timestamps.filter((at) => now - at < windowMs);
    if (retained.length === 0) {
      this.rateLimitBuckets.delete(key);
      return false;
    }
    this.rateLimitBuckets.set(key, { timestamps: retained, windowMs });
    return retained.length >= limit;
  }

  /**
   * Bound chat, memo, speaker, and whisper traffic across all sessions for an account and source IP.
   * 2P sessions charge every represented account so a second local character cannot bypass the cap.
   */
  allowChatMessage(session: ClientSession): boolean {
    const accountIds = new Set(
      [session.account?.id, session.activeChar?.account_id, ...session.localChars.map((c) => c.account_id)].filter(
        (id): id is number => id !== undefined && Number.isSafeInteger(id) && id > 0,
      ),
    );
    if (accountIds.size === 0) return false;

    const now = Date.now();
    const windowMs = this.ctx.config.rateLimitWindows.chatWindowMs;
    const ipAllowed = this.allowRateLimitedAction(
      `chat:ip:${session.remoteIp}`,
      this.ctx.config.rateLimits.chatPerIp,
      windowMs,
      now,
    );
    let accountsAllowed = true;
    if (ipAllowed) {
      for (const accountId of accountIds) {
        if (!this.allowRateLimitedAction(`chat:account:${accountId}`, this.ctx.config.rateLimits.chatPerAccount, windowMs, now)) {
          accountsAllowed = false;
        }
      }
    }

    if (ipAllowed && accountsAllowed) return true;
    // At most one rejection notice per IP per window avoids amplifying a continued flood.
    if (this.allowRateLimitedAction(`chat-notice:ip:${session.remoteIp}`, 1, windowMs, now)) {
      session.sendPacket(buildS2C49System("發言過於頻繁，請稍後再試"));
    }
    return false;
  }

  clearRateLimitedAction(key: string): void {
    this.rateLimitBuckets.delete(key);
  }

  /** Revoke outstanding one-use tickets tied to an account, including 2P-authorized character entries. */
  revokeTokensForAccount(accountId: number): number {
    if (!Number.isSafeInteger(accountId) || accountId <= 0) return 0;
    const accountCharSns = new Set(this.ctx.store.getCharactersByAccount(accountId).map((character) => character.sn));
    let revoked = 0;
    for (const [token, entry] of this.ctx.tokens) {
      const authorizesAccount =
        entry.accountId === accountId ||
        (entry.authorizedCharSns ?? [entry.charSn]).some((charSn) => accountCharSns.has(charSn));
      if (!authorizesAccount) continue;
      this.ctx.tokens.delete(token);
      revoked++;
    }
    return revoked;
  }

  /** Drop transient per-session buckets when the owning TCP connection closes. */
  clearSessionRateLimits(sessionId: number): void {
    for (const namespace of [
      "quest-query",
      "stage-clear-map",
      "npc-state",
      "npc-script",
      "npc-ai",
      "npc-boss",
      "game-item-spawn",
      "game-item-warning",
      "game-relay",
      "game-sync-create",
      "game-sync-destroy",
      "game-tile-destroy",
    ]) {
      this.rateLimitBuckets.delete(`${namespace}:${sessionId}`);
    }
  }

  pruneExpiredTokens(now = Date.now()): void {
    for (const [k, entry] of this.ctx.tokens.entries()) {
      if (now - entry.createdAt > this.ctx.config.tokenTtlMs) {
        this.ctx.tokens.delete(k);
      }
    }
  }

  issueToken(
    accountId: number,
    charSn: number,
    purpose: AuthTokenEntry["purpose"],
    sourceIp: string,
    authorizedCharSns: number[] = [charSn],
    channelType: number = this.ctx.config.channelType,
    channelEntryIndex?: number,
  ): number {
    const now = Date.now();
    this.pruneExpiredTokens(now);
    // A pending ticket is a one-use grant for one account/character/purpose/source-IP tuple.
    // Re-issuing C2S 5 or a shop redirect supersedes that same grant: channel entry already
    // consumed all matching tickets, and keeping older tickets only lets repeated requests
    // grow the in-memory map for the full five-minute TTL.
    for (const [existingToken, entry] of this.ctx.tokens) {
      if (
        entry.purpose === purpose &&
        entry.accountId === accountId &&
        entry.charSn === charSn &&
        entry.sourceIp === sourceIp
      ) {
        this.ctx.tokens.delete(existingToken);
      }
    }
    let token = 0;
    do {
      token = randomBytes(4).readUInt32BE(0);
    } while (token === 0 || this.ctx.tokens.has(token));
    const authSet = Array.from(new Set([charSn, ...authorizedCharSns].filter((sn) => sn > 0)));
    this.ctx.tokens.set(token, {
      token,
      accountId,
      charSn,
      authorizedCharSns: authSet,
      channelType,
      channelEntryIndex,
      purpose,
      sourceIp,
      createdAt: now,
    });
    return token;
  }

  consumeValidToken(
    token: number,
    purpose: AuthTokenEntry["purpose"],
    sourceIp: string,
  ): AuthTokenEntry | undefined {
    const entry = this.ctx.tokens.get(token);
    if (!entry) return undefined;
    if (Date.now() - entry.createdAt > this.ctx.config.tokenTtlMs) {
      this.ctx.tokens.delete(token);
      return undefined;
    }
    if (entry.purpose !== purpose || entry.sourceIp !== sourceIp) return undefined;
    this.ctx.tokens.delete(token);
    return entry;
  }

  /**
   * The examined native C2S 6 layouts carry character IDs/SNs plus variant-specific
   * values and integrity words; no opaque auth field has been verified. Until the
   * unknown per-character field is proven to be a ticket, bind a fresh C2S 5 selection
   * to character SN + source IP and consume all matching pending tickets on use.
   * This IP-bound fallback cannot distinguish different clients behind the same NAT.
   */
  consumePendingChannelToken(charSn: number, sourceIp: string): AuthTokenEntry | undefined {
    this.pruneExpiredTokens();
    const matches = Array.from(this.ctx.tokens.values())
      .filter((entry) => entry.purpose === "channel" && entry.charSn === charSn && entry.sourceIp === sourceIp)
      .sort((a, b) => b.createdAt - a.createdAt);
    const selected = matches[0];
    for (const entry of matches) this.ctx.tokens.delete(entry.token);
    return selected;
  }

  getOnlineCharSessions(): ClientSession[] {
    const list: ClientSession[] = [];
    for (const s of this.ctx.getAllSessions()) {
      if (
        !s.closed &&
        s.role === "channel" &&
        !s.channelEntryRevoked &&
        s.activeChar &&
        s.stage !== STAGE_ID.SELECT_SERVER
      ) {
        list.push(s);
      }
    }
    return list;
  }

  resolveSessionChannelEntryIndex(
    session: Pick<ClientSession, "channelType" | "channelEntryIndex">,
    channels = resolveChannelEntries(this.ctx.config),
  ): number | null {
    const index = session.channelEntryIndex;
    if (
      index !== null &&
      Number.isSafeInteger(index) &&
      index >= 0 &&
      index < channels.length &&
      channels[index]?.chType === session.channelType
    ) {
      return index;
    }

    // Missing or stale legacy metadata is safe to recover only if the channel type is unique.
    const matchingIndices = channels.flatMap((entry, entryIndex) =>
      entry.chType === session.channelType ? [entryIndex] : [],
    );
    return matchingIndices.length === 1 ? matchingIndices[0]! : null;
  }

  getSessionChannelLocation(
    session: Pick<ClientSession, "channelType" | "channelEntryIndex">,
  ): { entryIndex: number; channelIdx: number; channelName: string } | null {
    const channels = resolveChannelEntries(this.ctx.config);
    const entryIndex = this.resolveSessionChannelEntryIndex(session, channels);
    if (entryIndex === null) return null;
    const entry = channels[entryIndex]!;
    // S2C 70/71 report the same logical channel ordinal used by native C2S 5 selection.
    const channelIdx = getC2S5ChannelIndex(channels, entryIndex);
    if (channelIdx === null) return null;
    return { entryIndex, channelIdx, channelName: entry.name };
  }

  getSessionById(sessionId: number): ClientSession | undefined {
    for (const s of this.ctx.getAllSessions()) {
      if (s.id === sessionId && !s.closed) return s;
    }
    return undefined;
  }

  /** Remove in-memory couple/exchange invitations when either endpoint leaves its session. */
  clearPendingSocialRequests(session: ClientSession): void {
    session.pendingCoupleProposal = null;
    session.pendingExchangeInvite = null;
    for (const peer of this.ctx.getAllSessions()) {
      if (peer.id === session.id || peer.closed) continue;
      if (peer.pendingCoupleProposal?.proposerSessionId === session.id) peer.pendingCoupleProposal = null;
      if (peer.pendingExchangeInvite?.fromSessionId === session.id) peer.pendingExchangeInvite = null;
    }
  }

  findOnlineByChar(idOrNick: string, excludeSessionId?: number): ClientSession | undefined {
    for (const s of this.getOnlineCharSessions()) {
      if (s.id === excludeSessionId || !s.activeChar) continue;
      if (
        s.activeChar.char_id === idOrNick ||
        s.activeChar.nick === idOrNick ||
        s.localChars.some((c) => c.char_id === idOrNick || c.nick === idOrNick)
      ) {
        return s;
      }
    }
    return undefined;
  }

  findOnlineByCharSn(charSn: number, excludeSessionId?: number): ClientSession | undefined {
    for (const s of this.getOnlineCharSessions()) {
      if (s.id === excludeSessionId) continue;
      if (s.activeChar?.sn === charSn || s.localChars.some((c) => c.sn === charSn)) return s;
    }
    return undefined;
  }

  makeSimpleEntry(c: CharacterRow, isOnline = true): UserSimpleEntry {
    const guildIconVer = c.guild_id ? (this.ctx.store.getGuild(c.guild_id)?.icon_ver ?? 0) : 0;
    const idDecoItemId = extractIdDecoItemId(this.ctx.store.getInventory(c.sn));
    return { char: c, isOnline, guildIconVer, idDecoItemId };
  }

  sendOnlineUsers(session: ClientSession, page = 0): void {
    if (!session.account || !session.activeChar) {
      session.sendPacket(buildS2C69OnlineUsers(page, []));
      return;
    }
    const users = this.getOnlineCharSessions()
      .map((s) => (s.activeChar ? (this.ctx.store.getCharacterBySn(s.activeChar.sn) ?? s.activeChar) : null))
      .filter((c): c is NonNullable<typeof c> => c !== null);
    const slice = users.slice(page * 11, page * 11 + 11).map((c) => this.makeSimpleEntry(c, true));
    session.sendPacket(buildS2C69OnlineUsers(page, slice));
  }

  sendFriendsAndGuildList(session: ClientSession, page = 0): void {
    const ch = session.account && session.activeChar
      ? (this.ctx.store.getCharacterBySn(session.activeChar.sn) ?? session.activeChar)
      : null;
    if (!ch) {
      session.sendPacket(buildS2C66Friends(page, []));
      return;
    }
    const merged: CharacterRow[] = [];
    const seen = new Set<number>();
    for (const f of this.ctx.store.getFriends(ch.sn)) {
      if (!seen.has(f.sn)) {
        seen.add(f.sn);
        merged.push(f);
      }
    }
    if (ch.guild_id) {
      for (const gm of this.ctx.store.getGuildMembers(ch.guild_id)) {
        if (gm.sn !== ch.sn && !seen.has(gm.sn)) {
          seen.add(gm.sn);
          merged.push(gm);
        }
      }
    }
    const slice = merged
      .slice(page * 11, page * 11 + 11)
      .map((c) => this.makeSimpleEntry(c, this.findOnlineByCharSn(c.sn) !== undefined));
    session.sendPacket(buildS2C66Friends(page, slice));
  }

  sendTopUsers(session: ClientSession): void {
    if (!session.account || !session.activeChar) {
      session.sendPacket(buildS2C240TopUsers([]));
      return;
    }
    const users = this.getOnlineCharSessions()
      .map((s) => (s.activeChar ? (this.ctx.store.getCharacterBySn(s.activeChar.sn) ?? s.activeChar) : null))
      .filter((c): c is NonNullable<typeof c> => c !== null)
      .sort((a, b) => b.level - a.level || b.wins - a.wins)
      .slice(0, 3)
      .map((c) => this.makeSimpleEntry(c, true));
    session.sendPacket(buildS2C240TopUsers(users));
  }

  syncOnlineChannelAccount(accountId: number, pushPackets: boolean): void {
    for (const peer of this.ctx.getAllSessions()) {
      if (peer.closed || peer.role !== "channel") continue;
      const matchesAccount =
        peer.account?.id === accountId || peer.localChars.some((c) => c.account_id === accountId);
      if (!matchesAccount) continue;
      if (peer.account?.id === accountId) {
        const freshAcc = this.ctx.store.getAccountById(accountId);
        if (freshAcc) peer.account = toSessionAccount(freshAcc);
      }
      peer.characters = peer.characters.map((c) => this.ctx.store.getCharacterBySn(c.sn) ?? c);
      if (peer.account) {
        const seenSn = new Set(peer.characters.map((c) => c.sn));
        for (const ownChar of this.ctx.store.getCharactersByAccount(peer.account.id)) {
          if (!seenSn.has(ownChar.sn)) {
            seenSn.add(ownChar.sn);
            peer.characters.push(ownChar);
          }
        }
      }
      peer.localChars = peer.localChars.map((c) => this.ctx.store.getCharacterBySn(c.sn) ?? c);
      if (peer.activeChar) {
        peer.activeChar = this.ctx.store.getCharacterBySn(peer.activeChar.sn) ?? peer.activeChar;
      }
      if (pushPackets && peer.activeChar) {
        peer.sendPacket(buildS2C194Inventory(peer.activeChars.map((c) => this.ctx.store.getInventory(c.sn))));
        peer.sendPacket(buildS2C198CashUpdate(peer.account?.cash ?? 0, 0));
      }
    }
  }

  sendItemTemplates(session: ClientSession, extraItems: Array<{ itemId: number; fallbackName?: string }> = []): void {
    const ownedExtras: Array<{ itemId: number; fallbackName?: string }> = [...extraItems];
    for (const c of session.activeChars) {
      for (const inv of this.ctx.store.getInventory(c.sn)) {
        ownedExtras.push({ itemId: inv.item_id, fallbackName: inv.meta });
      }
    }
    const entries = buildCatalogItemTemplates(this.ctx.store, ownedExtras);
    // TW client `feat 28 = 0` (`sub_598BEC` reads no trailing `u8`)
    session.sendPacket(buildS2C197ItemTemplateTable(entries, false));
  }

  sendSessionInventory(session: ClientSession): void {
    if (!session.activeChar) return;
    for (const c of session.activeChars) {
      const fresh = this.ctx.store.getCharacterBySn(c.sn);
      if (fresh) session.updateCachedChar(fresh);
    }
    session.sendPacket(buildS2C194Inventory(session.activeChars.map((c) => this.ctx.store.getInventory(c.sn))));
  }

  refreshSessionCharState(session: ClientSession, charSn?: number) {
    let refreshed = null;
    if (charSn !== undefined) {
      refreshed = this.ctx.store.getCharacterBySn(charSn);
      if (refreshed) session.updateCachedChar(refreshed);
    }
    if (session.account) {
      const freshAccount = this.ctx.store.getAccountById(session.account.id);
      if (freshAccount) session.account = toSessionAccount(freshAccount);
    }
    return refreshed;
  }

  isSessionMuted(session: ClientSession): boolean {
    const now = Date.now();
    if (session.account) {
      const fresh = this.ctx.store.getAccountById(session.account.id);
      if (fresh) session.account = toSessionAccount(fresh);
      if (session.account.muted_until > now) return true;
    }
    for (const c of session.localChars) {
      if (c.account_id === session.account?.id) continue;
      const acc = this.ctx.store.getAccountById(c.account_id);
      if (acc && acc.muted_until > now) return true;
    }
    return false;
  }

  syncAccountStateForSessions(accountId: number): void {
    const fresh = this.ctx.store.getAccountById(accountId);
    if (!fresh) return;
    for (const peer of this.ctx.getAllSessions()) {
      if (!peer.closed && peer.account?.id === accountId) {
        peer.account = toSessionAccount(fresh);
      }
    }
  }

  syncAfterInventoryChange(session: ClientSession, charSn?: number, sendInventory = true): void {
    const fresh = this.refreshSessionCharState(session, charSn);
    if (sendInventory) this.sendSessionInventory(session);
    if (session.role === "shop") {
      const targetAccId = fresh?.account_id;
      const payerAccId = session.account?.id;
      if (targetAccId !== undefined) this.syncOnlineChannelAccount(targetAccId, false);
      if (payerAccId !== undefined && payerAccId !== targetAccId) {
        this.syncOnlineChannelAccount(payerAccId, false);
      }
    }
  }

  updateCharTypeAndSyncRoom(session: ClientSession, charSn: number, charType: number): void {
    const updated = this.ctx.store.updateCharacterType(charSn, charType);
    if (!updated) return;
    this.syncAfterInventoryChange(session, updated.sn, false);
    if (session.role === "shop") {
      this.syncOnlineChannelAccount(updated.account_id, false);
    }
    this.ctx.rooms.syncCharacterTypeInRoom(updated.sn, updated.char_type);
  }

  flushPendingRankNotices(session: ClientSession): void {
    if (session.role !== "channel" || session.stage !== STAGE_ID.LOBBY || session.pendingRankNotices.length === 0) {
      return;
    }
    const pending = session.pendingRankNotices;
    session.pendingRankNotices = [];
    for (const rn of pending) {
      session.sendPacket(
        buildS2C241LadderRankNotice(rn.charId, rn.newGrade, rn.prevGrade, rn.delta, rn.direction, 0, 0, 0),
      );
    }
  }

  redirectToStage(session: ClientSession, targetStage: StageId, sendStageAck = false): void {
    if (session.roomSn !== null && targetStage === STAGE_ID.LOBBY) {
      this.ctx.rooms.leaveRoom(session, 0);
    }
    const targetLeavesChannel =
      targetStage === STAGE_ID.BOOT ||
      targetStage === STAGE_ID.LOGIN ||
      targetStage === STAGE_ID.CREDIT ||
      targetStage === STAGE_ID.SELECT_SERVER;
    if (session.role === "channel" && targetLeavesChannel) {
      const allowSameChannelResume =
        targetStage === STAGE_ID.SELECT_SERVER && session.channelResumeAllowed;
      this.clearPendingSocialRequests(session);
      if (session.exchange !== null) this.cleanupExchange(session);
      if (session.roomSn !== null) this.ctx.rooms.leaveRoom(session, 0);
      session.channelEntryRevoked = true;
      session.channelResumeAllowed = allowSameChannelResume;
    }
    session.stage = targetStage;
    session.sendPacket(buildS2C99StageRedirect(targetStage));
    if (sendStageAck) session.sendPacket(buildS2C260StageAck(targetStage));
    if (targetStage === STAGE_ID.LOBBY) {
      for (const accId of new Set(session.activeChars.map((c) => c.account_id))) {
        this.syncOnlineChannelAccount(accId, false);
      }
      if (session.account) this.syncOnlineChannelAccount(session.account.id, true);
      this.ctx.rooms.syncLobbyListTo(session);
      this.flushPendingRankNotices(session);
    }
  }

  ensureLobbyStageIfChannelSelect(session: ClientSession): void {
    const canResume = !session.channelEntryRevoked || session.channelResumeAllowed;
    if (
      session.role === "channel" &&
      canResume &&
      session.account !== null &&
      session.activeChar !== null &&
      session.channelEntryIndex !== null &&
      session.stage === STAGE_ID.SELECT_SERVER &&
      session.roomSn === null &&
      session.exchange === null
    ) {
      session.channelEntryRevoked = false;
      session.stage = STAGE_ID.LOBBY;
    }
  }

  resolveRoomSlot(rm: RoomState, session: ClientSession, localOrRoomSlot: number): number {
    if (
      localOrRoomSlot >= 0 &&
      localOrRoomSlot < rm.slots.length &&
      rm.slots[localOrRoomSlot]?.sessionId === session.id
    ) {
      return localOrRoomSlot;
    }
    const mySlots = rm.slots.filter((s) => s.sessionId === session.id && s.charSn !== null);
    return mySlots[localOrRoomSlot]?.slotIndex ?? session.roomSlot ?? 0;
  }

  /** Resolve an explicit client slot reference to a session-owned room member, without a primary-slot fallback. */
  resolveOwnedRoomSlot(rm: RoomState, session: ClientSession, localOrRoomSlot: number): number | null {
    if (!Number.isInteger(localOrRoomSlot) || localOrRoomSlot < 0) return null;
    if (localOrRoomSlot < rm.slots.length) {
      const directSlot = rm.slots[localOrRoomSlot];
      if (directSlot?.sessionId === session.id && directSlot.charSn !== null) return directSlot.slotIndex;
    }
    const mySlots = rm.slots.filter((s) => s.sessionId === session.id && s.charSn !== null);
    return mySlots[localOrRoomSlot]?.slotIndex ?? null;
  }

  buildSingleShopItemBlob(itemId: number, fallbackName: string, stockSn?: number): Uint8Array {
    const cat = this.ctx.store.getShopItem(itemId);
    return buildSingleShopItemSmartStream(
      toShopCatalogEntry(cat, itemId, fallbackName, stockSn, this.ctx.store.economy.defaultItemPeriodDays),
    );
  }

  cleanupExchange(
    session: ClientSession,
    reasonAct:
      | typeof EXCHANGE_ACTION.LEAVE_6
      | typeof EXCHANGE_ACTION.LEAVE_11 = EXCHANGE_ACTION.LEAVE_11,
  ): void {
    const ex = session.exchange;
    if (!ex || !session.activeChar) {
      session.exchange = null;
      return;
    }
    const partner = this.getSessionById(ex.partnerSessionId);
    const charId = session.activeChar.char_id;
    session.exchange = null;
    if (session.stage === STAGE_ID.EXCHANGE) session.stage = STAGE_ID.LOBBY;
    if (partner && partner.exchange?.partnerSessionId === session.id) {
      partner.exchange = null;
      if (partner.stage === STAGE_ID.EXCHANGE) partner.stage = STAGE_ID.LOBBY;
      partner.sendPacket(buildS2C127ExchangeState(reasonAct, charId));
    }
  }

  redeemCouponForSession(session: ClientSession, code: string, targetId = ""): void {
    if (!session.account || !session.activeChar) {
      session.sendPacket(buildS2C204BuyResult(COUPON_RESULT.ERROR));
      return;
    }
    const cleanTarget = targetId.trim();
    let targetAccountId = session.account.id;
    let targetCharSn = session.activeChar.sn;
    if (cleanTarget.length > 0) {
      const recipient =
        this.ctx.store.getCharacterByCharId(cleanTarget) ?? this.ctx.store.getCharacterByNick(cleanTarget);
      if (!recipient) {
        session.sendPacket(buildS2C204BuyResult(COUPON_RESULT.INVALID_ID_TW));
        return;
      }
      targetAccountId = recipient.account_id;
      targetCharSn = recipient.sn;
    }
    const res = this.ctx.store.redeemCoupon(targetAccountId, targetCharSn, code);
    if (!res.ok) {
      session.sendPacket(buildS2C204BuyResult(res.code));
      return;
    }
    session.activeChar = this.ctx.store.getCharacterBySn(session.activeChar.sn)!;
    const freshAccount = this.ctx.store.getAccountById(session.account.id);
    if (freshAccount) session.account = toSessionAccount(freshAccount);
    const resItemCat = res.item ? this.ctx.store.getShopItem(res.item.item_id) : null;
    const granted = res.item
      ? [
          {
            sn: res.item.sn,
            itemId: res.item.item_id,
            periodDays: resItemCat?.period_days ?? this.ctx.store.economy.defaultItemPeriodDays,
            qty: res.item.qty,
          },
        ]
      : [];
    if (res.item && !this.ctx.store.getShopItem(res.item.item_id)) {
      this.sendItemTemplates(session, [{ itemId: res.item.item_id, fallbackName: res.item.meta }]);
    }
    session.sendPacket(buildS2C204BuyResult(COUPON_RESULT.OK_TW, granted));
    session.sendPacket(buildS2C198CashUpdate(session.account.cash, 0));
    if (targetAccountId !== session.account.id) {
      if (session.localChars.some((c) => c.sn === targetCharSn || c.account_id === targetAccountId)) {
        this.refreshSessionCharState(session, targetCharSn);
        this.sendSessionInventory(session);
      }
      for (const peer of this.ctx.getAllSessions()) {
        if (peer.closed || peer.id === session.id) continue;
        const ownsTarget =
          peer.account?.id === targetAccountId ||
          peer.localChars.some((c) => c.sn === targetCharSn || c.account_id === targetAccountId);
        if (!ownsTarget) continue;
        this.refreshSessionCharState(peer, targetCharSn);
        if (res.item && !this.ctx.store.getShopItem(res.item.item_id)) {
          this.sendItemTemplates(peer, [{ itemId: res.item.item_id, fallbackName: res.item.meta }]);
        }
        this.sendSessionInventory(peer);
        peer.sendPacket(buildS2C198CashUpdate(peer.account?.cash ?? 0, 0));
      }
    } else {
      this.syncAfterInventoryChange(session, targetCharSn);
    }
  }

  sendBasketPool(session: ClientSession): void {
    const pool = this.ctx.store.listRewardPool("basket").map((entry) => ({
      slot: entry.slot,
      flag: 1,
      itemId: entry.item_id,
      label: entry.label || this.ctx.store.getShopItem(entry.item_id)?.name || `Item #${entry.item_id}`,
    }));
    session.sendPacket(buildS2C258BasketPool(pool));
  }

  pushCoupleSync(session: ClientSession): void {
    const chars = session.activeChars;
    if (chars.length === 0) return;
    const now = Date.now();
    session.sendPacket(
      buildS2C250CoupleSync(
        chars.map((c) => {
          const cpl = this.ctx.store.getCouple(c.sn);
          if (!cpl) return { hasCouple: false, ringLevel: 0, partnerNick: "", anniversaryDays: 0 };
          const days = Math.floor(Math.max(0, now - cpl.created_at) / 86_400_000);
          return {
            hasCouple: true,
            ringLevel: cpl.ring_level,
            partnerNick: cpl.partner_char_id,
            anniversaryDays: days >= 100 && days % 100 === 0 ? days : 0,
            dateStr: new Date(cpl.created_at).toISOString().slice(0, 10),
          };
        }),
      ),
    );
  }

  pushGuildSync(session: ClientSession): void {
    const freshChars = session.activeChars.map((c) => this.ctx.store.getCharacterBySn(c.sn) ?? c);
    session.sendPacket(
      buildS2C256GuildSync(
        freshChars.map((c) => ({
          char: c,
          guildIconVer: c.guild_id ? (this.ctx.store.getGuild(c.guild_id)?.icon_ver ?? 0) : 0,
          idDecoItemId: extractIdDecoItemId(this.ctx.store.getInventory(c.sn)),
        })),
      ),
    );
    const seen = new Set<number>();
    for (const c of freshChars) {
      if (c.guild_id && !seen.has(c.guild_id)) {
        seen.add(c.guild_id);
        const g = this.ctx.store.getGuild(c.guild_id);
        if (g) session.sendPacket(buildS2C65GuildIconMeta(g.id, g.name, g.icon_ver));
      }
    }
  }
}

export { smartStreamVersion };
