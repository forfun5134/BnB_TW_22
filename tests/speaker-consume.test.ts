import { describe, expect, test } from "bun:test";
import { GameStore, MAX_SPEAKER_TYPE_WITH_BASE_TOKEN } from "../src/db/store";

// 大聲公扣款必須與客戶端一致。CA.exe `sub_4A3E36`（大聲公發送）第 51 行：
// `if ((unsigned)(speaker_type - 1) <= 4)` ⇒ speaker_type 1..5 會再扣一個基礎大聲公（part_slot 0）。

describe("speaker token consumption matches the client's speaker_type range", () => {
  test("the server's base-token range is the client's 1..5", () => {
    expect(MAX_SPEAKER_TYPE_WITH_BASE_TOKEN).toBe(5);
  });

  test("types 1..5 consume the typed speaker and one base speaker; 0 and 6 consume only what the lookup finds", () => {
    const store = new GameStore(":memory:");
    try {
      const BASE = 4000;
      const typedId = (t: number) => 4100 + t;
      store.upsertShopItem({ item_id: BASE, name: "大聲公", slot_type: 15, part_slot: 0, price_lucci: 0, price_cash: 0, period_days: 30, qty: 1 } as never);
      for (let t = 1; t <= 6; t++) {
        store.upsertShopItem({ item_id: typedId(t), name: `大聲公${t}`, slot_type: 15, part_slot: t, price_lucci: 0, price_cash: 0, period_days: 30, qty: 1 } as never);
      }
      const acc = store.createAccountWithCharacter("speakerUser", "pw", "Speaker User");
      const charSn = acc.characters[0]!.sn;
      const count = (itemId: number) =>
        store.getInventory(charSn).filter((r) => r.item_id === itemId).reduce((n, r) => n + r.qty, 0);

      for (let t = 1; t <= 5; t++) {
        store.grantItemToChar(charSn, typedId(t), 1, 30);
        store.grantItemToChar(charSn, BASE, 1, 30);
        expect(store.consumeSpeakerItem(charSn, t)).toBe(true);
        expect(count(typedId(t)), `typed ${t} consumed`).toBe(0);
        expect(count(BASE), `base consumed for type ${t}`).toBe(0);
      }

      // Type 6: no base token is consumed, even if one is held.
      store.grantItemToChar(charSn, typedId(6), 1, 30);
      store.grantItemToChar(charSn, BASE, 1, 30);
      expect(store.consumeSpeakerItem(charSn, 6)).toBe(true);
      expect(count(typedId(6))).toBe(0);
      expect(count(BASE)).toBe(1);
    } finally {
      store.close();
    }
  });
});
