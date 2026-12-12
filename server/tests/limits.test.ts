import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, test } from "bun:test";
import { ADMIN_HTML } from "../src/server/adminHtml.ts";
import { MAX_ACCOUNT_RESTRICTION_MINUTES, MAX_CHARACTER_LEVEL } from "../src/db/store.ts";
import {
  MAX_ACCOUNT_NAME_CHARS,
  MAX_CHANNEL_ENTRIES,
  MAX_CHANNEL_NAME_CHARS,
  MAX_COUPON_CODE_CHARS,
  MAX_GI_TOKEN_CHARS,
  MAX_INTEGRITY_PROBE_STR_BYTES,
  MAX_PASSWORD_CHARS,
  MAX_REWARD_LABEL_CHARS,
} from "../src/limits.ts";
import { CHANNEL_NO_LIMIT_MAX } from "../src/protocol/smartstream.ts";
import { TILE_BOARD_COLS, TILE_BOARD_ROWS } from "../src/protocol/fxidx.ts";

describe("共用上限（server/src/limits.ts）", () => {
  test("數值與拆分前的既有行為一致（僅改為具名，不改行為）", () => {
    expect([MAX_ACCOUNT_NAME_CHARS, MAX_PASSWORD_CHARS, MAX_GI_TOKEN_CHARS]).toEqual([32, 64, 64]);
    expect([MAX_COUPON_CODE_CHARS, MAX_REWARD_LABEL_CHARS]).toEqual([64, 64]);
    expect([MAX_CHANNEL_NAME_CHARS, MAX_CHANNEL_ENTRIES, MAX_INTEGRITY_PROBE_STR_BYTES]).toEqual([64, 64, 64]);
  });
});

describe("頻道「不限制」等級／階級上限", () => {
  test("不小於角色等級上限，因此不會擋住任何合法角色", () => {
    expect(CHANNEL_NO_LIMIT_MAX).toBeGreaterThanOrEqual(MAX_CHARACTER_LEVEL);
    expect(CHANNEL_NO_LIMIT_MAX).toBe(255);
  });
});

describe("管理台 HTML 的分鐘上限來自伺服器常數", () => {
  test("原始碼不再寫死 5256000；渲染結果等於伺服器常數", () => {
    // 注意：渲染後的 HTML 含 5256000 是正確的（即常數值），因此檢查原始碼字面值。
    const source = readFileSync(join(import.meta.dir, "../src/server/adminHtml.ts"), "utf8");
    expect(source).not.toContain("5256000");
    expect(ADMIN_HTML).toContain(`max="${MAX_ACCOUNT_RESTRICTION_MINUTES}"`);
    expect(ADMIN_HTML).toContain(`最多 ${MAX_ACCOUNT_RESTRICTION_MINUTES}`);
  });
});

describe("階段清除圖格上限與地圖尺寸一致", () => {
  test("13 × 15 棋盤常數（與 319 張地圖資產核對，見 board-bounds.test.ts）", () => {
    expect([TILE_BOARD_ROWS, TILE_BOARD_COLS]).toEqual([13, 15]);
  });
});

describe("回歸守門：圖格與帳號上限不得回到寫死值", () => {
  test("rooms.ts 的階段清除圖格不再使用 64", () => {
    const rooms = readFileSync(join(import.meta.dir, "../src/server/rooms.ts"), "utf8");
    expect(rooms).not.toContain("t.row >= 64");
    expect(rooms).not.toContain("t.col >= 64");
    expect(rooms).toContain("t.row >= TILE_BOARD_ROWS");
  });
  test("store／auth 不再以字面值 32／64 判斷帳號與密碼長度", () => {
    for (const f of ["../src/db/store.ts", "../src/server/handlers/auth.ts"]) {
      const src = readFileSync(join(import.meta.dir, f), "utf8");
      expect(src).not.toMatch(/(cleanUser|username|cleanId|loginId)\.length > 32/);
      expect(src).not.toMatch(/(password|oldPw|newPw)\.length (> |<= )64/);
    }
  });
});

