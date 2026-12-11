import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { BASKET_BOX_ITEM_ID, GACHAPON_BOX_ITEM_ID } from "../src/protocol/opcodes.ts";
import { FX_FALLBACK_NAMES, FX_ITEM_NAME_BY_ID, toUserItemType } from "../src/server/handlers/context.ts";

// Item template names are client Fx asset keys. The only local evidence is the client binary CA.exe (tracked at the
// repository root). Checking a base name ("CoinGold" from "Item/CoinGold") is weak evidence: a substring can occur by
// chance. A name with no match is an unverified assumption, and it must be listed here with the reason. The list must
// match exactly, so a stale entry or an unlisted gap fails the test.

const CLIENT_BINARY = readFileSync(join(import.meta.dir, "..", "CA.exe"));

const UNVERIFIED: Record<string, string> = {
  CoinGold: "not present in CA.exe, the decompilation, esfn.ssd, or any asset; kept as the previous behavior",
  ItemNeedle_Bazzi: "not present in CA.exe, the decompilation, or any asset; kept as the previous behavior",
};

function baseName(assetKey: string): string {
  return assetKey.slice(assetKey.indexOf("/") + 1);
}

describe("item Fx asset names", () => {
  const allNames = [...FX_ITEM_NAME_BY_ID.values(), ...Object.values(FX_FALLBACK_NAMES)];
  const bases = [...new Set(allNames.map(baseName))];

  test("the client binary contains the base name of every name not listed as unverified, and only those", () => {
    const missing = bases.filter((base) => !CLIENT_BINARY.includes(Buffer.from(base, "ascii")));
    expect(missing.sort()).toEqual(Object.keys(UNVERIFIED).sort());
  });

  test("every unverified name carries a reason", () => {
    for (const reason of Object.values(UNVERIFIED)) expect(reason.length).toBeGreaterThan(20);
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
