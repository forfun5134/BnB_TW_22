import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { PacketReader } from "../src/protocol/packet.ts";
import { EXCHANGE_SIDE_CAPACITY, buildS2C128ExchangeContainer } from "../src/server/packets/social.ts";
import { S2C_OP } from "../src/protocol/opcodes.ts";

const entries = (n: number) =>
  Array.from({ length: n }, (_, i) => ({ itemSn: 1000 + i, expiresAtMs: 0 }));

describe("交易欄位容量（客戶端 CStockContainerView 建構為 4）", () => {
  test("容量常數為 4，與反編譯 CStockContainer(this[6]=4) 一致", () => {
    expect(EXCHANGE_SIDE_CAPACITY).toBe(4);
  });

  test("S2C 128：容量內的條目可完整往返，讀取端不留殘餘位元組", () => {
    const bytes = buildS2C128ExchangeContainer(1, 5000, entries(EXCHANGE_SIDE_CAPACITY)).toUint8Array();
    const r = new PacketReader(bytes, 3);
    expect([r.u16(), r.u8(), r.u32(), r.u8()]).toEqual([S2C_OP.EXCHANGE_OFFER_CONTAINER, 1, 5000, 4]);
    for (let i = 0; i < 4; i++) {
      expect(r.u32()).toBe(1000 + i);
      r.skip(16); // SystemTime
    }
    expect(r.remaining).toBe(0);
  });

  test("超過容量的條目不會被寫出（否則客戶端清空容器且後續封包錯位）", () => {
    expect(() => buildS2C128ExchangeContainer(0, 0, entries(EXCHANGE_SIDE_CAPACITY + 1))).toThrow(RangeError);
  });

  test("handler 已改用容量常數，不再保留舊的 20 筆上限", () => {
    const src = readFileSync(join(import.meta.dir, "../src/server/handlers/social.ts"), "utf8");
    expect(src).not.toContain("MAX_EXCHANGE_OFFER_ITEMS");
    expect(src).toContain("declaredCount > EXCHANGE_SIDE_CAPACITY");
  });
});
