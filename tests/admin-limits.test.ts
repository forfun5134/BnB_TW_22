import { afterEach, describe, expect, test } from "bun:test";
import { DEFAULT_ADMIN_MAX_GRANT_DELTA, loadConfig } from "../src/config.ts";
import {
  GameStore,
  MAX_ACCOUNT_RESTRICTION_MINUTES,
  MAX_CHARACTER_LEVEL,
  MAX_SHOP_ITEM_QTY,
  MAX_SHOP_PERIOD_DAYS,
  MAX_U32,
  MAX_U8,
} from "../src/db/store.ts";
import { GameServer } from "../src/server/app.ts";
import { ADMIN_HTML } from "../src/server/adminHtml.ts";
import { MAX_NOTICE_ID_CHARS, MAX_NOTICE_ID_LIST_ENTRIES } from "../src/server/packets/auth.ts";
import { DEFAULT_COUPON_DAYS, DEFAULT_COUPON_MAX_USES } from "../src/server/admin.ts";

// Admin API ceilings and the admin page: each limit is either a setting (BNB_ADMIN_MAX_GRANT_DELTA) or a named constant
// that the admin page's own input bounds must match. These tests fail if the page and the server drift apart.

const BASE = { bindHost: "127.0.0.1", publicIp: "127.0.0.1", loginPort: 0, gamePort: 0, udpProbePort: 0, udpRelayPort: 0 };

describe("admin page bounds match the server", () => {
  function maxAttr(id: string): number {
    const tag = ADMIN_HTML.match(new RegExp(`<input[^>]*id="${id}"[^>]*>`));
    expect(tag, `input #${id} exists`).not.toBeNull();
    const max = tag![0].match(/\smax="(\d+)"/);
    expect(max, `input #${id} has a max`).not.toBeNull();
    return Number(max![1]);
  }

  test("each numeric input's max equals the server's accepted maximum", () => {
    expect(maxAttr("spSlot")).toBe(7); // the server rejects slot > 7 (room slots are 0..7)
    expect(maxAttr("spPct")).toBe(MAX_U8);
    expect(maxAttr("rkFlag")).toBe(10); // rank flag 0..10
    expect(maxAttr("hbMins")).toBe(MAX_ACCOUNT_RESTRICTION_MINUTES);
    expect(maxAttr("mMins")).toBe(MAX_ACCOUNT_RESTRICTION_MINUTES);
    expect(maxAttr("bMins")).toBe(MAX_ACCOUNT_RESTRICTION_MINUTES);
    expect(maxAttr("couponRewardQty")).toBe(MAX_SHOP_ITEM_QTY);
    expect(maxAttr("couponPeriodDays")).toBe(MAX_SHOP_PERIOD_DAYS);
    expect(maxAttr("cMax")).toBe(MAX_U32);
    expect(maxAttr("cDays")).toBe(MAX_SHOP_PERIOD_DAYS);
    expect(maxAttr("rkLevel")).toBe(MAX_CHARACTER_LEVEL);
    for (const id of ["gItemId", "sId", "cItem", "couponItemId", "couponRewardItemId"]) expect(maxAttr(id)).toBe(MAX_U32);
    for (const id of ["sLucci", "sCash", "cCash"]) expect(maxAttr(id)).toBe(MAX_U32);
  });

  test("the reward-pool editor round-trips the rare flag, so loading and saving the pool cannot clear it", () => {
    // The save path omits `rare` only when the caller does; the server then writes 0. The loader must carry the flag.
    expect(ADMIN_HTML).toMatch(/rare: it\.rare === 1/);
    expect(ADMIN_HTML).toMatch(/"rare":false/);
  });

  test("fields whose ceiling is a runtime setting are bounded server-side only (documented)", () => {
    // gLucci/gCash follow BNB_ADMIN_MAX_GRANT_DELTA and cLucci follows economy.maxLucci; neither is known when the page is built.
    for (const id of ["gLucci", "gCash", "cLucci"]) {
      const tag = ADMIN_HTML.match(new RegExp(`<input[^>]*id="${id}"[^>]*>`));
      expect(tag, `input #${id} exists`).not.toBeNull();
      expect(tag![0]).not.toMatch(/\smax="/);
    }
  });

  test("the coupon form's displayed defaults equal the server defaults, and the form sends its days field", () => {
    const tag = ADMIN_HTML.match(/<input[^>]*id="cMax"[^>]*>/)![0];
    expect(tag).toMatch(new RegExp(`value="${DEFAULT_COUPON_MAX_USES}"`));
    const daysTag = ADMIN_HTML.match(/<input[^>]*id="cDays"[^>]*>/)![0];
    expect(daysTag).toMatch(new RegExp(`value="${DEFAULT_COUPON_DAYS}"`));
    expect(ADMIN_HTML).toMatch(/days: Number\(cDays\.value\)/);
    expect(ADMIN_HTML).not.toMatch(/days: 90\b/);
    expect(DEFAULT_COUPON_DAYS).toBeGreaterThanOrEqual(1);
    expect(DEFAULT_COUPON_DAYS).toBeLessThanOrEqual(MAX_SHOP_PERIOD_DAYS);
  });
});

describe("admin limits: settings and HTTP behavior", () => {
  const servers: GameServer[] = [];
  afterEach(() => {
    for (const s of servers.splice(0)) s.stop();
  });

  async function startAdmin(overrides: Record<string, unknown> = {}) {
    const server = new GameServer({ ...BASE, adminPort: 0, shopPort: 0, guildIconPort: 0, dbPath: ":memory:", ...overrides });
    servers.push(server);
    await server.start();
    const store = (server as unknown as { store: GameStore }).store;
    const ch = store.createAccountWithCharacter(`limit${servers.length}`, "pw", `Limit${servers.length}`).characters[0]!;
    const base = `http://127.0.0.1:${server.ports.adminPort}`;
    const post = (path: string, body: unknown) =>
      fetch(`${base}${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
    const get = (path: string) => fetch(`${base}${path}`);
    return { post, get, charId: ch.char_id, store };
  }

  test("the grant ceiling defaults to the former hard-coded value and is loaded from BNB_ADMIN_MAX_GRANT_DELTA", () => {
    expect(DEFAULT_ADMIN_MAX_GRANT_DELTA).toBe(100_000_000);
    expect(loadConfig(BASE).adminMaxGrantDelta).toBe(DEFAULT_ADMIN_MAX_GRANT_DELTA);
    const saved = process.env.BNB_ADMIN_MAX_GRANT_DELTA;
    try {
      process.env.BNB_ADMIN_MAX_GRANT_DELTA = "500";
      expect(loadConfig(BASE).adminMaxGrantDelta).toBe(500);
      process.env.BNB_ADMIN_MAX_GRANT_DELTA = "0";
      expect(() => loadConfig(BASE)).toThrow("BNB_ADMIN_MAX_GRANT_DELTA");
    } finally {
      if (saved === undefined) delete process.env.BNB_ADMIN_MAX_GRANT_DELTA;
      else process.env.BNB_ADMIN_MAX_GRANT_DELTA = saved;
    }
  });

  test("/api/grant refuses a delta above the configured ceiling and accepts one at the ceiling", async () => {
    const { post, charId } = await startAdmin({ adminMaxGrantDelta: 500 });
    expect((await post("/api/grant", { charId, deltaLucci: 501 })).status).toBe(400);
    expect((await post("/api/grant", { charId, deltaCash: -501 })).status).toBe(400);
    expect((await post("/api/grant", { charId, deltaLucci: 500 })).status).not.toBe(400);
  });

  test("/api/grant qty uses the shop quantity ceiling", async () => {
    const { post, charId } = await startAdmin();
    expect((await post("/api/grant", { charId, itemId: 5001, qty: MAX_SHOP_ITEM_QTY + 1 })).status).toBe(400);
  });

  test("notice_ids rejects over-limit lists and over-long ids instead of silently truncating them", async () => {
    const { post } = await startAdmin();
    const over = Array.from({ length: MAX_NOTICE_ID_LIST_ENTRIES + 1 }, (_, i) => `u${i}`);
    expect((await post("/api/notice_ids", { title: "t", ids: over })).status).toBe(400);
    expect((await post("/api/notice_ids", { title: "t", ids: ["a".repeat(MAX_NOTICE_ID_CHARS + 1)] })).status).toBe(400);
    expect((await post("/api/notice_ids", { title: "t", ids: over.slice(0, MAX_NOTICE_ID_LIST_ENTRIES) })).status).toBe(200);
    expect((await post("/api/notice_ids", { title: "t", ids: ["a".repeat(MAX_NOTICE_ID_CHARS)] })).status).toBe(200);
  });

  test("numeric strings must be plain decimal digits; JSON numbers still work", async () => {
    const { post, charId } = await startAdmin();
    expect((await post("/api/grant", { charId, deltaLucci: "1e3" })).status).toBe(400);
    expect((await post("/api/grant", { charId, deltaLucci: "0x10" })).status).toBe(400);
    expect((await post("/api/grant", { charId, deltaLucci: "5" })).status).not.toBe(400);
    expect((await post("/api/grant", { charId, deltaLucci: 5 })).status).not.toBe(400);
  });

  test("rank level above the level ceiling is rejected, not clamped; the ceiling itself is accepted", async () => {
    const { post, charId, store } = await startAdmin();
    expect((await post("/api/rank", { charId, rankFlag: 1, level: MAX_CHARACTER_LEVEL + 1 })).status).toBe(400);
    expect((await post("/api/rank", { charId, rankFlag: 1, level: 0 })).status).toBe(400);
    const ok = await post("/api/rank", { charId, rankFlag: 1, level: MAX_CHARACTER_LEVEL });
    expect(ok.status).toBe(200);
    const ch = store.getCharacterByCharId(charId)!;
    expect(ch.level).toBe(MAX_CHARACTER_LEVEL);
  });

  test("item coupon rule ids have the same unsigned 32-bit ceiling as the page", async () => {
    const { post } = await startAdmin();
    const tooBig = MAX_U32 + 1;
    expect((await post("/api/item-coupons", { action: "set", coupon_item_id: tooBig, reward_item_id: 5001, reward_qty: 1 })).status).toBe(400);
    expect((await post("/api/item-coupons", { action: "set", coupon_item_id: 3001, reward_item_id: tooBig, reward_qty: 1 })).status).toBe(400);
  });

  test("a reward pool saved through the editor's load-then-save path keeps its rare flags", async () => {
    const { post, get, store } = await startAdmin();
    store.upsertShopItem({
      item_id: 5201, name: "Round Trip Prize", slot_type: 2, part_slot: 0,
      price_lucci: 1, price_cash: 0, period_days: 0, qty: 1,
    });
    const seeded = await post("/api/reward-pools", {
      pool: "gachapon",
      items: [
        { slot: 0, item_id: 5201, qty: 1, weight: 1, label: "plain" },
        { slot: 1, item_id: 5201, qty: 1, weight: 1, label: "star", rare: true },
      ],
    });
    expect(seeded.status).toBe(200);
    // Mirror of the page's loadRewardPool() mapping, then saveRewardPool() posts the result unchanged.
    const loaded = ((await (await get("/api/reward-pools")).json()) as { gachapon: Array<Record<string, unknown>> }).gachapon;
    const editorItems = loaded.map((it) => ({
      slot: it.slot, item_id: it.item_id, qty: it.qty, weight: it.weight, label: it.label || "", rare: it.rare === 1,
    }));
    expect((await post("/api/reward-pools", { pool: "gachapon", items: editorItems })).status).toBe(200);
    const after = store.listRewardPool("gachapon");
    expect(after.map((e) => [e.label, e.rare])).toEqual([["plain", 0], ["star", 1]]);
  });

  test("coupon max_uses has an upper bound and defaults to the documented value", async () => {
    const { post } = await startAdmin();
    expect((await post("/api/coupons", { code: "TOOMANY", max_uses: MAX_U32 + 1 })).status).toBe(400);
    const ok = await post("/api/coupons", { code: "DEFAULTUSES" });
    expect(ok.status).toBe(200);
    const body = (await ok.json()) as { coupon: { max_uses: number } };
    expect(body.coupon.max_uses).toBe(DEFAULT_COUPON_MAX_USES);
  });
});
