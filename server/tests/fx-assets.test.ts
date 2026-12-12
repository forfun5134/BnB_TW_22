import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { loadFxGameData } from "../src/protocol/fxidx.ts";
import { FALLBACK_FX_ITEM_KIND_COUNT } from "../src/server/handlers/game.ts";

// The repository ships the TW v22 Fx.idx/Fx.idd assets. These tests pin the hardcoded fallback to the real asset
// so the fallback cannot silently drift from the data it stands in for.
const root = join(import.meta.dir, "..", "..");

describe("bundled Fx assets", () => {
  test("the item-kind fallback equals the item count of the bundled Fx.idd", () => {
    const data = loadFxGameData(join(root, "Fx.idx"), join(root, "Fx.idd"));
    expect(data).not.toBeNull();
    const kinds = data!.items.map((item) => item.kind);
    expect(kinds.length).toBe(FALLBACK_FX_ITEM_KIND_COUNT);
    // Kinds are contiguous 0..N-1, so `kind < count` is a valid bounds check.
    expect([...kinds].sort((a, b) => a - b)).toEqual(Array.from({ length: kinds.length }, (_, i) => i));
  });
});
