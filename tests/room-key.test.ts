import { describe, expect, test } from "bun:test";
import { deriveRoomKey } from "../src/server/rooms.ts";

/** 參考實作：BigInt 精確計算後取低 32 位元，與 `deriveRoomKey` 必須完全一致。 */
function referenceRoomKey(roomSn: number): number {
  const low = Number((BigInt(roomSn) * 2654435761n) & 0xffffffffn);
  return low || 1;
}

describe("roomKey 推導（deriveRoomKey）", () => {
  test("與 BigInt 精確參考值一致，含 roomSn 超過 2^53 精度門檻的情況", () => {
    // 門檻：roomSn * 2654435761 > 2^53 時，舊的浮點寫法會失真。
    const samples = [1000, 1001, 123456, 3_390_000, 4_000_000, 9_999_999, 2 ** 31 - 1];
    // 舊浮點寫法在這些 roomSn 會差 1（已實測：3500001 舊 2455579536，精確 2455579537）。
    for (const sn of [3_500_001, 3_500_003, 3_500_005]) {
      expect(deriveRoomKey(sn)).toBe(referenceRoomKey(sn));
    }
    for (const sn of samples) {
      expect(deriveRoomKey(sn)).toBe(referenceRoomKey(sn));
    }
  });

  test("結果恆為 u32 非零整數", () => {
    for (let sn = 1000; sn < 1100; sn++) {
      const k = deriveRoomKey(sn);
      expect(Number.isInteger(k)).toBe(true);
      expect(k).toBeGreaterThan(0);
      expect(k).toBeLessThanOrEqual(0xffffffff);
    }
  });

  test("相同 roomSn 推導結果穩定（同一房間的 roomKey 不會變）", () => {
    expect(deriveRoomKey(4_000_000)).toBe(deriveRoomKey(4_000_000));
  });
});
