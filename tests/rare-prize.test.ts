import { describe, expect, test } from "bun:test";
import { GameStore } from "../src/db/store.ts";

// Rare prizes announce through S2C 58. Rarity is an explicit operator flag on each reward-pool entry; it is never
// inferred from item IDs. These tests use single-entry pools so the draw outcome is deterministic.

const PRIZE_ITEM = 5101;
const TOKEN_ITEM = 3001;

function setup(): { store: GameStore; charSn: number } {
  const store = new GameStore(":memory:");
  store.upsertShopItem({
    item_id: PRIZE_ITEM, name: "Rare Test Prize", slot_type: 2, part_slot: 0,
    price_lucci: 10, price_cash: 0, period_days: 0, qty: 1,
  });
  const ch = store.createAccountWithCharacter("rareDrawer", "pw", "RareDrawer").characters[0]!;
  store.grantItemToChar(ch.sn, TOKEN_ITEM, 5, 0);
  return { store, charSn: ch.sn };
}

describe("rare reward-pool prizes (operator flag)", () => {
  test("an entry is not rare unless the operator marks it", () => {
    const { store, charSn } = setup();
    try {
      store.replaceRewardPool("gachapon", [{ slot: 0, item_id: PRIZE_ITEM, qty: 1, weight: 1, label: "plain" }]);
      expect(store.listRewardPool("gachapon")[0]!.rare).toBe(0);
      const res = store.drawGachapon(charSn, undefined, undefined, TOKEN_ITEM);
      expect(res.ok).toBe(true);
      if (res.ok) expect(res.isRare).toBe(false);
    } finally {
      store.close();
    }
  });

  test("a marked entry reports isRare on the draw that selects it, and the flag survives a pool rewrite", () => {
    const { store, charSn } = setup();
    try {
      store.replaceRewardPool("gachapon", [{ slot: 0, item_id: PRIZE_ITEM, qty: 1, weight: 1, label: "star", rare: true }]);
      expect(store.listRewardPool("gachapon")[0]!.rare).toBe(1);
      const res = store.drawGachapon(charSn, undefined, undefined, TOKEN_ITEM);
      expect(res.ok).toBe(true);
      if (res.ok) expect(res.isRare).toBe(true);

      // Rewriting with the flag omitted clears it (rare is not sticky across operator edits).
      store.replaceRewardPool("gachapon", [{ slot: 0, item_id: PRIZE_ITEM, qty: 1, weight: 1, label: "star" }]);
      expect(store.listRewardPool("gachapon")[0]!.rare).toBe(0);
    } finally {
      store.close();
    }
  });

  test("only the selected entry decides isRare when the pool mixes rare and plain prizes", () => {
    const { store, charSn } = setup();
    try {
      store.replaceRewardPool("gachapon", [
        { slot: 0, item_id: PRIZE_ITEM, qty: 1, weight: 1, label: "plain" },
        { slot: 1, item_id: PRIZE_ITEM, qty: 1, weight: 1, label: "star", rare: true },
      ]);
      const seen = new Set<boolean>();
      for (let i = 0; i < 40 && seen.size < 2; i++) {
        const res = store.drawGachapon(charSn, undefined, undefined, TOKEN_ITEM);
        expect(res.ok).toBe(true);
        if (res.ok) seen.add(res.isRare);
      }
      expect([...seen].sort()).toEqual([false, true]);
    } finally {
      store.close();
    }
  });

  test("a non-boolean rare flag is rejected before any write", () => {
    const { store } = setup();
    try {
      store.replaceRewardPool("gachapon", [{ slot: 0, item_id: PRIZE_ITEM, qty: 1, weight: 1, label: "keep" }]);
      expect(() =>
        store.replaceRewardPool("gachapon", [
          { slot: 0, item_id: PRIZE_ITEM, qty: 1, weight: 1, label: "bad", rare: "yes" as unknown as boolean },
        ]),
      ).toThrow("Reward rare flag must be a boolean");
      expect(store.listRewardPool("gachapon").map((e) => e.label)).toEqual(["keep"]);
    } finally {
      store.close();
    }
  });
});
