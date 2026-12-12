import { describe, expect, test } from "bun:test";
import { DEFAULT_ECONOMY_POLICY, resolveEconomyPolicy, type EconomyPolicy } from "../src/config.ts";
import { GameStore } from "../src/db/store.ts";

describe("economy policy configuration", () => {
  test("unset environment reproduces the historical constants exactly", () => {
    expect(resolveEconomyPolicy({})).toEqual(DEFAULT_ECONOMY_POLICY);
    expect(DEFAULT_ECONOMY_POLICY).toMatchObject({
      maxLucci: 3_000_000,
      starterCash: 10_000,
      starterLucci: 100_000,
      cashToLucciRate: 100,
      noTokenDrawLucci: 1_000,
      sellPriceFloor: 100,
      sellPriceFallback: 500,
      expPerLevel: 1_000,
    });
    expect(DEFAULT_ECONOMY_POLICY.matchRewards).toEqual({
      winLucci: 300,
      drawLucci: 150,
      lossLucci: 75,
      winExp: 200,
      drawExp: 100,
      lossExp: 50,
    });
  });

  test("each knob parses strictly and rejects out-of-range or malformed values", () => {
    const parsed = resolveEconomyPolicy({
      BNB_MAX_LUCCI: "5000000",
      BNB_STARTER_LUCCI: "2500",
      BNB_CASH_TO_LUCCI_RATE: "250",
      BNB_EXP_PER_LEVEL: "500",
      BNB_MATCH_REWARDS: "400, 200, 0, 100, 50, 10",
    });
    expect(parsed.maxLucci).toBe(5_000_000);
    expect(parsed.starterLucci).toBe(2_500);
    expect(parsed.cashToLucciRate).toBe(250);
    expect(parsed.expPerLevel).toBe(500);
    expect(parsed.matchRewards).toEqual({ winLucci: 400, drawLucci: 200, lossLucci: 0, winExp: 100, drawExp: 50, lossExp: 10 });

    expect(() => resolveEconomyPolicy({ BNB_CASH_TO_LUCCI_RATE: "0" })).toThrow("BNB_CASH_TO_LUCCI_RATE");
    expect(() => resolveEconomyPolicy({ BNB_EXP_PER_LEVEL: "1.5" })).toThrow("BNB_EXP_PER_LEVEL");
    expect(() => resolveEconomyPolicy({ BNB_MAX_LUCCI: "1e6" })).toThrow("BNB_MAX_LUCCI");
    // Starting Lucci cannot exceed the configured ceiling.
    expect(() => resolveEconomyPolicy({ BNB_MAX_LUCCI: "1000", BNB_STARTER_LUCCI: "1001" })).toThrow("BNB_STARTER_LUCCI");
    expect(() => resolveEconomyPolicy({ BNB_MATCH_REWARDS: "1,2,3" })).toThrow("BNB_MATCH_REWARDS");
    expect(() => resolveEconomyPolicy({ BNB_MATCH_REWARDS: "1,2,3,4,5,-6" })).toThrow("BNB_MATCH_REWARDS");
  });

  test("store behaviour follows an injected policy (ceiling, starter assets, exchange rate, level step)", () => {
    const economy: EconomyPolicy = {
      ...DEFAULT_ECONOMY_POLICY,
      maxLucci: 10_000,
      starterCash: 777,
      starterLucci: 4_000,
      cashToLucciRate: 25,
      expPerLevel: 100,
    };
    const store = new GameStore(":memory:", false, 10, { economy });
    try {
      const made = store.createAccountWithCharacter("econUser", "pw", "EconUser");
      expect(store.getAccountById(made.account.id)!.cash).toBe(777);
      expect(made.characters[0]!.lucci).toBe(4_000);

      const exchanged = store.exchangeCashForLucci(made.account.id, made.characters[0]!.sn, 10);
      expect(exchanged).toEqual({ ok: true, newLucci: 4_250, newCash: 767 });

      // Ceiling: a 6,000 Lucci gain from 4,250 would exceed 10,000 and must be refused.
      expect(store.exchangeCashForLucci(made.account.id, made.characters[0]!.sn, 240).ok).toBe(false);
    } finally {
      store.close();
    }
  });

  test("default store still uses the historical 100:1 rate and 1,000-Lucci ceiling", () => {
    const store = new GameStore(":memory:", false, 10);
    try {
      expect(store.economy).toEqual(DEFAULT_ECONOMY_POLICY);
      const made = store.createAccountWithCharacter("defUser", "pw", "DefUser");
      expect(store.exchangeCashForLucci(made.account.id, made.characters[0]!.sn, 5)).toEqual({
        ok: true,
        newLucci: 100_000 + 500,
        newCash: 10_000 - 5,
      });
    } finally {
      store.close();
    }
  });
});

describe("item-validity and starter-expiry policy knobs", () => {
  const DAY = 86_400_000;
  const TOLERANCE_MS = 60_000;
  const expectDaysFromNow = (actualMs: number, days: number): void => {
    expect(Math.abs(actualMs - (Date.now() + days * DAY))).toBeLessThan(TOLERANCE_MS);
  };

  test("defaults equal the previously hard-coded 30 / 365 / 365 days and the knobs parse strictly", () => {
    expect(DEFAULT_ECONOMY_POLICY).toMatchObject({
      defaultItemPeriodDays: 30,
      starterItemPeriodDays: 365,
      starterCouponExpiryDays: 365,
    });
    const parsed = resolveEconomyPolicy({
      BNB_DEFAULT_ITEM_PERIOD_DAYS: "7",
      BNB_STARTER_ITEM_PERIOD_DAYS: "90",
      BNB_STARTER_COUPON_EXPIRY_DAYS: "14",
    });
    expect([parsed.defaultItemPeriodDays, parsed.starterItemPeriodDays, parsed.starterCouponExpiryDays]).toEqual([7, 90, 14]);
    for (const name of ["BNB_DEFAULT_ITEM_PERIOD_DAYS", "BNB_STARTER_ITEM_PERIOD_DAYS", "BNB_STARTER_COUPON_EXPIRY_DAYS"]) {
      for (const bad of ["0", "3651", "1.5", "x"]) {
        expect(() => resolveEconomyPolicy({ [name]: bad })).toThrow(name);
      }
    }
  });

  test("starter needle expiry follows the configured starter period for newly created characters", () => {
    const economy: EconomyPolicy = { ...DEFAULT_ECONOMY_POLICY, starterItemPeriodDays: 7 };
    const store = new GameStore(":memory:", false, 10, { economy });
    try {
      const { characters } = store.createAccountWithCharacter("ecoStarter", "pw", "EcoStarter");
      const needle = store.getInventory(characters[0]!.sn).find((row) => row.item_id === 1001);
      expect(needle).toBeDefined();
      expectDaysFromNow(needle!.expires_at_ms, 7);
    } finally {
      store.close();
    }
  });

  test("seeded starter coupons use the configured first-run expiry", () => {
    const economy: EconomyPolicy = { ...DEFAULT_ECONOMY_POLICY, starterCouponExpiryDays: 5 };
    const store = new GameStore(":memory:", true, 10, { economy });
    try {
      const coupon = store.db
        .query<{ expires_at_ms: number }, []>("SELECT expires_at_ms FROM coupons WHERE code = 'VIPCAP'")
        .get();
      expect(coupon).not.toBeNull();
      expectDaysFromNow(coupon!.expires_at_ms, 5);
    } finally {
      store.close();
    }
  });

  test("items missing from the shop catalog use the configured default period (coupon reward and /grant path)", () => {
    const economy: EconomyPolicy = { ...DEFAULT_ECONOMY_POLICY, defaultItemPeriodDays: 9 };
    const store = new GameStore(":memory:", false, 10, { economy });
    try {
      const { characters } = store.createAccountWithCharacter("ecoDefault", "pw", "EcoDefault");
      const account = store.getAccountByUsername("ecoDefault")!;
      const charSn = characters[0]!.sn;
      // Item 9999 is deliberately absent from the catalog.
      store.db
        .prepare("INSERT INTO coupons (code, reward_item_id, reward_lucci, reward_cash, max_uses, uses, expires_at_ms) VALUES ('ECODEF', 9999, 0, 0, 10, 0, 0)")
        .run();
      const redeemed = store.redeemCoupon(account.id, charSn, "ECODEF");
      expect(redeemed.ok).toBe(true);
      if (redeemed.ok) expectDaysFromNow(redeemed.item!.expires_at_ms, 9);

      const granted = store.grantItemToChar(charSn, 9999);
      expect(granted).not.toBeNull();
      expectDaysFromNow(granted!.expires_at_ms, 9);
    } finally {
      store.close();
    }
  });
});

