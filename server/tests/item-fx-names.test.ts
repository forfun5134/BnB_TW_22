import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { BASKET_BOX_ITEM_ID, GACHAPON_BOX_ITEM_ID } from "../src/protocol/opcodes.ts";
import { parseFxIdxEntries } from "../src/protocol/fxidx.ts";
import { FX_FALLBACK_NAMES, FX_ITEM_NAME_BY_ID, toUserItemType } from "../src/server/handlers/context.ts";

// Item template names are client Fx asset keys. The authoritative local evidence is the client resource index
// `Fx.idx` (repository root): every asset key in use must be an entry in that index. (Earlier versions searched
// CA.exe for the base name, which is a weak substring check and wrongly reported CoinGold / ItemNeedle_Bazzi as
// unevidenced. Both are in Fx.idx: Item/CoinGold is the LucciGold item (kind 60), Item/ItemNeedle_Bazzi is kind 103.)

const FX_IDX_ENTRIES = parseFxIdxEntries(new Uint8Array(readFileSync(join(import.meta.dir, "..", "..", "Fx.idx"))));

describe("item Fx asset names", () => {
  const allNames = [...FX_ITEM_NAME_BY_ID.values(), ...Object.values(FX_FALLBACK_NAMES)];

  test("every Fx asset key in use is an entry of the client resource index Fx.idx", () => {
    const missing = [...new Set(allNames)].filter((name) => !FX_IDX_ENTRIES.has(name));
    expect(missing).toEqual([]);
  });

  test("the gachapon and basket box assets exist in Fx.idx", () => {
    expect(FX_IDX_ENTRIES.has("Item/CoinGold")).toBe(true);
    expect(FX_IDX_ENTRIES.has("Item/Basket00")).toBe(true);
  });

  test("the S2C 58 box IDs are fixed protocol constants, keyed in the Fx table and typed as itemType 19", () => {
    expect([GACHAPON_BOX_ITEM_ID, BASKET_BOX_ITEM_ID]).toEqual([3001, 3002]);
    expect(FX_ITEM_NAME_BY_ID.has(GACHAPON_BOX_ITEM_ID)).toBe(true);
    expect(FX_ITEM_NAME_BY_ID.has(BASKET_BOX_ITEM_ID)).toBe(true);
    expect(toUserItemType(undefined, GACHAPON_BOX_ITEM_ID)).toBe(19);
    expect(toUserItemType(undefined, BASKET_BOX_ITEM_ID)).toBe(19);
  });

  test("the Fx name table keeps its documented shape", () => {
    expect(FX_ITEM_NAME_BY_ID.get(3002)).toBe("Item/Basket00");
    expect(FX_ITEM_NAME_BY_ID.get(1002)).toBe("Item/Shield");
    expect(FX_FALLBACK_NAMES.generic).toBe("Icon/Set_defaulticon");
  });
});
