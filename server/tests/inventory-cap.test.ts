import { describe, expect, test } from "bun:test";
import { encodeCP950 } from "../src/protocol/cp950.ts";
import {
  clampInventoryMeta,
  GameStore,
  MAX_INVENTORY_ITEMS_PER_CHARACTER,
  MAX_INVENTORY_META_BYTES,
} from "../src/db/store.ts";
import { encodeTcpFrame } from "../src/protocol/packet.ts";
import { buildS2C194Inventory } from "../src/server/packets/shop.ts";

const CAP = MAX_INVENTORY_ITEMS_PER_CHARACTER;
const SHOP_ITEM = 5001;
const TOKEN_ITEM = 3001;

function seedCatalog(store: GameStore): void {
  store.upsertShopItem({
    item_id: SHOP_ITEM,
    name: "Cap Test Item",
    slot_type: 2,
    part_slot: 0,
    price_lucci: 10,
    price_cash: 0,
    period_days: 0,
    qty: 1,
  });
}

function fillBag(store: GameStore, charSn: number, target = CAP): void {
  while (store.getInventory(charSn).length < target) {
    if (!store.grantItemToChar(charSn, SHOP_ITEM, 1, 0)) throw new Error("fill failed before cap");
  }
}

describe("per-character inventory cap (local policy)", () => {
  test("the combined admin grant moves no currency when the bag is full and both when there is room", () => {
    const store = new GameStore(":memory:");
    try {
      seedCatalog(store);
      const ch = store.createAccountWithCharacter("combinedGrant", "pw", "CombinedGrant").characters[0]!;
      const acct = store.getAccountByUsername("combinedGrant")!;
      fillBag(store, ch.sn);
      const before = { lucci: store.getCharacterBySn(ch.sn)!.lucci, cash: store.getAccountById(acct.id)!.cash };

      const refused = store.grantCurrencyAndItem({
        charSn: ch.sn, deltaLucci: 500, deltaCash: 70, itemId: SHOP_ITEM, qty: 1, periodDays: 30,
      });
      expect(refused).toEqual({ ok: false, reason: "bag_full" });
      expect(store.getCharacterBySn(ch.sn)!.lucci).toBe(before.lucci);
      expect(store.getAccountById(acct.id)!.cash).toBe(before.cash);
      expect(store.getInventory(ch.sn)).toHaveLength(CAP);

      // Currency-only grants are not blocked by a full bag.
      expect(store.grantCurrencyAndItem({ charSn: ch.sn, deltaLucci: 5, deltaCash: 0, itemId: 0, qty: 1, periodDays: 30 }).ok).toBe(true);

      // With room, currency and item are both applied.
      store.getInventory(ch.sn).slice(0, 1).forEach((row) => store.db.prepare("DELETE FROM inventory WHERE sn = ?").run(row.sn));
      const granted = store.grantCurrencyAndItem({
        charSn: ch.sn, deltaLucci: 500, deltaCash: 70, itemId: SHOP_ITEM, qty: 1, periodDays: 30,
      });
      expect(granted.ok).toBe(true);
      expect(store.getCharacterBySn(ch.sn)!.lucci).toBe(before.lucci + 5 + 500);
      expect(store.getAccountById(acct.id)!.cash).toBe(before.cash + 70);
      expect(store.getInventory(ch.sn)).toHaveLength(CAP);
    } finally {
      store.close();
    }
  });

  test("every grant path refuses a full bag before touching currency, tokens, or memos", () => {
    const store = new GameStore(":memory:");
    try {
      seedCatalog(store);
      const buyer = store.createAccountWithCharacter("capBuyer", "pw", "CapBuyer").characters[0]!;
      const acct = store.getAccountByUsername("capBuyer")!;
      const seller = store.createAccountWithCharacter("capSeller", "pw", "CapSeller").characters[0]!;
      const sellerAcct = store.getAccountByUsername("capSeller")!;

      expect(store.hasInventoryCapacity(buyer.sn, 1)).toBe(true);
      fillBag(store, buyer.sn);
      expect(store.getInventory(buyer.sn)).toHaveLength(CAP);
      expect(store.hasInventoryCapacity(buyer.sn, 1)).toBe(false);
      expect(store.hasInventoryCapacity(buyer.sn, 0)).toBe(true);

      // Direct grant: refused, no row added.
      expect(store.grantItemToChar(buyer.sn, SHOP_ITEM, 1, 0)).toBeNull();
      expect(store.getInventory(buyer.sn)).toHaveLength(CAP);

      // Single buy: refused, Lucci and Cash untouched.
      const lucciBefore = store.getCharacterBySn(buyer.sn)!.lucci;
      const cashBefore = store.getAccountById(acct.id)!.cash;
      expect(store.buyShopItem(acct.id, buyer.sn, SHOP_ITEM)).toMatchObject({ ok: false, reason: "bag_full" });
      expect(store.getCharacterBySn(buyer.sn)!.lucci).toBe(lucciBefore);
      expect(store.getAccountById(acct.id)!.cash).toBe(cashBefore);
      expect(store.getInventory(buyer.sn)).toHaveLength(CAP);

      // Cart: refused when any line would overflow.
      expect(store.buyShopCart(acct.id, buyer.sn, [{ itemId: SHOP_ITEM }])).toMatchObject({
        ok: false,
        reason: "bag_full",
      });
      expect(store.getCharacterBySn(buyer.sn)!.lucci).toBe(lucciBefore);

      // Gift to a full recipient: refused, sender not charged, no gift memo written.
      const sellerLucci = store.getCharacterBySn(seller.sn)!.lucci;
      const memosBefore = store.getMemoCount(buyer.char_id);
      expect(
        store.giftShopItem(sellerAcct.id, seller.sn, sellerAcct.id, SHOP_ITEM, buyer.char_id, "hi"),
      ).toMatchObject({ ok: false, reason: "bag_full" });
      expect(store.getCharacterBySn(seller.sn)!.lucci).toBe(sellerLucci);
      expect(store.getMemoCount(buyer.char_id)).toBe(memosBefore);

      // Coupon with an item reward: refused before the coupon is marked used or Lucci is credited.
      store.createCoupon({
        code: "CAPFULL",
        reward_item_id: SHOP_ITEM,
        reward_lucci: 500,
        reward_cash: 0,
        max_uses: 5,
        expires_at_ms: 0,
      });
      expect(store.redeemCoupon(acct.id, buyer.sn, "CAPFULL")).toMatchObject({ ok: false });
      expect(store.listCoupons().find((c) => c.code === "CAPFULL")?.uses).toBe(0);
      expect(store.getCharacterBySn(buyer.sn)!.lucci).toBe(lucciBefore);
    } finally {
      store.close();
    }
  });

  test("an exchange that would push either side over the cap moves nothing", () => {
    const store = new GameStore(":memory:");
    try {
      seedCatalog(store);
      const a = store.createAccountWithCharacter("capXA", "pw", "CapXA").characters[0]!;
      const b = store.createAccountWithCharacter("capXB", "pw", "CapXB").characters[0]!;
      const giver = store.grantItemToChar(a.sn, SHOP_ITEM, 1, 0)!;
      fillBag(store, b.sn);

      // B is full and would receive one row without giving one back.
      expect(store.transferExchangeAssets(a.sn, 0, [giver.sn], b.sn, 0, [])).toEqual({ ok: false });
      expect(store.getInventoryItem(a.sn, giver.sn)?.char_sn).toBe(a.sn);

      // A one-for-one swap leaves both counts unchanged, so it still succeeds.
      const bItem = store.getInventory(b.sn)[0]!;
      expect(store.transferExchangeAssets(a.sn, 0, [giver.sn], b.sn, 0, [bItem.sn])).toMatchObject({ ok: true });
    } finally {
      store.close();
    }
  });

  test("a single-unit gacha token frees its row, so a full bag can still draw a prize", () => {
    const store = new GameStore(":memory:");
    try {
      seedCatalog(store);
      const ch = store.createAccountWithCharacter("capGacha", "pw", "CapGacha").characters[0]!;
      const token = store.grantItemToChar(ch.sn, TOKEN_ITEM, 1, 0)!;
      fillBag(store, ch.sn);
      const lucciBefore = store.getCharacterBySn(ch.sn)!.lucci;

      const res = store.drawGachapon(ch.sn, [SHOP_ITEM], token.sn, TOKEN_ITEM);
      expect(res).toMatchObject({ ok: true });
      expect(store.getInventoryItem(ch.sn, token.sn)).toBeNull();
      expect(store.getInventory(ch.sn)).toHaveLength(CAP);
      expect(store.getCharacterBySn(ch.sn)!.lucci).toBe(lucciBefore);
    } finally {
      store.close();
    }
  });

  test("a full bag refuses a Lucci-paid gacha draw without consuming Lucci", () => {
    const store = new GameStore(":memory:");
    try {
      seedCatalog(store);
      const ch = store.createAccountWithCharacter("capGacha2", "pw", "CapGacha2").characters[0]!;
      fillBag(store, ch.sn);
      const lucciBefore = store.getCharacterBySn(ch.sn)!.lucci;
      expect(store.drawGachapon(ch.sn, [SHOP_ITEM], undefined, TOKEN_ITEM)).toMatchObject({
        ok: false,
        reason: "bag_full",
      });
      expect(store.getCharacterBySn(ch.sn)!.lucci).toBe(lucciBefore);
      expect(store.getInventory(ch.sn)).toHaveLength(CAP);
    } finally {
      store.close();
    }
  });

  test("item coupon: a single-unit coupon frees its row and succeeds; a stacked coupon needs one free slot", () => {
    const store = new GameStore(":memory:");
    try {
      seedCatalog(store);
      store.upsertShopItem({ item_id: 6001, name: "Cap Coupon", slot_type: 2, part_slot: 0, price_lucci: 0, price_cash: 0, period_days: 0, qty: 1 });
      const ch = store.createAccountWithCharacter("capItemCoupon", "pw", "CapItemCoupon").characters[0]!;
      const coupon = store.grantItemToChar(ch.sn, 6001, 1, 0)!;
      store.setItemCouponRule({ coupon_item_id: 6001, reward_item_id: SHOP_ITEM, reward_qty: 1, period_days: 0 });
      fillBag(store, ch.sn);
      expect(store.redeemItemCoupon(ch.sn, coupon.sn)).toMatchObject({ ok: true });
      expect(store.getInventory(ch.sn)).toHaveLength(CAP);

      // Free one slot to receive a stacked coupon (qty 2), which fills the bag again.
      const filler = store.getInventory(ch.sn).find((row) => row.item_id === SHOP_ITEM)!;
      expect(store.deleteInventoryItem(ch.sn, filler.sn)).toBe(true);
      const stacked = store.grantItemToChar(ch.sn, 6001, 2, 0)!;
      expect(store.getInventory(ch.sn)).toHaveLength(CAP);
      // Bag is full; a stacked coupon keeps its row and needs one new slot, so it is refused.
      expect(store.redeemItemCoupon(ch.sn, stacked.sn)).toEqual({ ok: false });
      expect(store.getInventoryItem(ch.sn, stacked.sn)?.qty).toBe(2);
    } finally {
      store.close();
    }
  });

  test("worst-case S2C 194 for two local characters at the cap still fits one TCP frame", () => {
    const meta = "字".repeat(64); // C2S 275 custom text: 64 chars x 2 CP950 bytes = 128 bytes
    const rows = (charSn: number) =>
      Array.from({ length: CAP }, (_, i) => ({
        sn: charSn * 10_000 + i + 1,
        char_sn: charSn,
        item_id: 1000 + i,
        slot_type: 2,
        meta,
        expires_at_ms: 0,
        qty: 1,
        equipped: 0,
        part_slot: 0,
      }));
    const body = buildS2C194Inventory([rows(1), rows(2)]);
    const frame = encodeTcpFrame(body.toUint8Array(), {
      degree: body.degree,
      seedByte: 0,
      rollingKey: 0,
      direction: "server-to-client",
    });
    expect(frame.length).toBeLessThanOrEqual(0x1fffe);
  });
});

describe("record retention and account deletion", () => {
  test("retention is opt-in: 0-day windows delete nothing, positive windows delete only expired rows", () => {
    const store = new GameStore(":memory:");
    try {
      const a = store.createAccountWithCharacter("retA", "pw", "RetA").characters[0]!;
      const b = store.createAccountWithCharacter("retB", "pw", "RetB").characters[0]!;
      store.sendMemo(a.char_id, b.char_id, "hello");
      store.recordPlayerReport(a.sn, b.char_id, 1, 0, "reason");
      store.recordMatchHistory(1, 0, 1, 1000, [{ slot: 0, charId: a.char_id, outcome: "win" }]);

      const later = Date.now() + 8 * 86_400_000;
      expect(store.purgeExpiredRecords({ memoDays: 0, reportDays: 0, matchHistoryDays: 0 }, later)).toEqual({
        memos: 0,
        reports: 0,
        audits: 0,
        matches: 0,
      });
      expect(store.purgeExpiredRecords({ memoDays: 7, reportDays: 0, matchHistoryDays: 0 }, later).memos).toBe(1);
      expect(store.purgeExpiredRecords({ memoDays: 0, reportDays: 7, matchHistoryDays: 0 }, later).reports).toBe(1);
      expect(store.purgeExpiredRecords({ memoDays: 0, reportDays: 0, matchHistoryDays: 7 }, later).matches).toBe(1);
      // A recent row survives a window longer than its age.
      store.recordMatchHistory(1, 0, 1, 1000, [{ slot: 0, charId: a.char_id, outcome: "win" }]);
      expect(store.purgeExpiredRecords({ memoDays: 0, reportDays: 0, matchHistoryDays: 7 }).matches).toBe(0);

      // Admin audit rows follow their own window; 0 keeps them forever.
      const auditAt = Date.now();
      store.recordAdminAudit({ remoteIp: "127.0.0.1", method: "POST", route: "/api/x", status: 200, target: "u", nowMs: auditAt });
      expect(store.purgeExpiredRecords({ memoDays: 0, reportDays: 0, matchHistoryDays: 0, adminAuditDays: 0 }, auditAt + 8 * 86_400_000).audits).toBe(0);
      expect(store.purgeExpiredRecords({ memoDays: 0, reportDays: 0, matchHistoryDays: 0, adminAuditDays: 7 }, auditAt + 8 * 86_400_000).audits).toBe(1);
    } finally {
      store.close();
    }
  });

  test("deleting an account removes its records and scrubs its match-history identity without touching others", () => {
    const store = new GameStore(":memory:");
    try {
      const a = store.createAccountWithCharacter("delA", "pw", "DelA").characters[0]!;
      const b = store.createAccountWithCharacter("delB", "pw", "DelB").characters[0]!;
      const accA = store.getAccountByUsername("delA")!;
      store.sendMemo(a.char_id, b.char_id, "from A");
      store.sendMemo(b.char_id, a.char_id, "to A");
      store.recordPlayerReport(b.sn, a.char_id, 1, 0, "report about A");
      store.recordMatchHistory(1, 0, 1, 1000, [
        { slot: 0, charId: a.char_id, outcome: "win" },
        { slot: 1, charId: b.char_id, outcome: "loss" },
      ]);

      expect(store.deleteAccount(accA.id)).toEqual({ ok: true, characters: 1 });
      expect(store.getAccountById(accA.id)).toBeNull();
      expect(store.getCharacterBySn(a.sn)).toBeNull();
      expect(store.getMemoCount(b.char_id)).toBe(0);
      expect(store.listPlayerReports().filter((r) => r.target_id === a.char_id)).toEqual([]);
      const [history] = store.listMatchHistory(1);
      const players = JSON.parse(history!.players_json) as Array<{ slot: number; charId: string; outcome: string }>;
      expect(players).toEqual([
        { slot: 0, charId: "(deleted)", outcome: "win" },
        { slot: 1, charId: b.char_id, outcome: "loss" },
      ]);
      expect(store.getCharacterBySn(b.sn)).not.toBeNull();
      expect(store.deleteAccount(accA.id)).toEqual({ ok: false, reason: "not_found" });
    } finally {
      store.close();
    }
  });
});

describe("inventory meta byte clamp", () => {
  test("clampInventoryMeta caps CP950 bytes without splitting characters", () => {
    expect(clampInventoryMeta("ab")).toBe("ab");
    const long = "字".repeat(200);
    const clamped = clampInventoryMeta(long);
    expect(encodeCP950(clamped).length).toBe(MAX_INVENTORY_META_BYTES);
    expect(clamped).toBe("字".repeat(MAX_INVENTORY_META_BYTES / 2));
    expect(clampInventoryMeta("a".repeat(300))).toHaveLength(MAX_INVENTORY_META_BYTES);
  });

  test("an overlong shop name is stored as clamped inventory meta on purchase and grant", () => {
    const store = new GameStore(":memory:");
    try {
      const longName = "名".repeat(300);
      store.upsertShopItem({ item_id: 7777, name: longName, slot_type: 2, part_slot: 0, price_lucci: 0, price_cash: 0, period_days: 0, qty: 1 });
      const ch = store.createAccountWithCharacter("metaClamp", "pw", "MetaClamp").characters[0]!;
      const granted = store.grantItemToChar(ch.sn, 7777, 1, 0)!;
      expect(encodeCP950(granted.meta).length).toBeLessThanOrEqual(MAX_INVENTORY_META_BYTES);
      expect(granted.meta.length).toBeGreaterThan(0);
    } finally {
      store.close();
    }
  });
});
