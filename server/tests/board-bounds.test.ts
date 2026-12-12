import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { existsSync, readFileSync } from "node:fs";
import { TILE_BOARD_COLS, TILE_BOARD_ROWS, getMapBoardSize, loadFxGameData } from "../src/protocol/fxidx.ts";

// 圖格封包（放水球、道具、圖格、NPC 事件…）的 row/col 必須落在地圖的 13×15 棋盤內。
// 過去 game.ts 以 64 作為上限，等於接受棋盤外座標並廣播給其他玩家。
const root = join(import.meta.dir, "..", "..");
const assetsPresent = existsSync(join(root, "Fx.idx")) && existsSync(join(root, "Fx.idd"));

describe("tile board bounds", () => {
  test("the board constant is 13 rows x 15 columns (CBulaComponent's 15*row+col bitmap)", () => {
    expect([TILE_BOARD_ROWS, TILE_BOARD_COLS]).toEqual([13, 15]);
  });

  test.skipIf(!assetsPresent)("every TW v22 map's .bmd tile grid equals the board constant", () => {
    const data = loadFxGameData(join(root, "Fx.idx"), join(root, "Fx.idd"));
    expect(data).not.toBeNull();
    const maps = [...data!.entries.keys()].filter((k) => k.startsWith("Map/"));
    expect(maps.length).toBeGreaterThan(0);
    const mismatched: string[] = [];
    for (const m of maps) {
      const size = getMapBoardSize(data, m);
      if (!size || size.rows !== TILE_BOARD_ROWS || size.cols !== TILE_BOARD_COLS) mismatched.push(`${m}=${JSON.stringify(size)}`);
    }
    expect(mismatched).toEqual([]);
  });

  test("handlers/game.ts does not bound tile row/col with the old 64 literal (guard against regression)", () => {
    const src = readFileSync(join(root, "server/src/server/handlers/game.ts"), "utf8");
    const offenders = src
      .split("\n")
      .map((line, i) => ({ line, n: i + 1 }))
      .filter(({ line }) => /\b(row|col|r1|c1|r2|c2)\s*(>=|<)\s*64\b/.test(line));
    expect(offenders.map((o) => `${o.n}: ${o.line.trim()}`)).toEqual([]);
  });
});
