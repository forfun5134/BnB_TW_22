import { describe, expect, test } from "bun:test";
import { wireCount } from "../src/protocol/packet.ts";
import { buildS2C167BonusStage, buildS2C173RleTileUpdate } from "../src/server/packets/game.ts";

describe("checked wire counts for length-prefixed lists", () => {
  test("wireCount accepts exact maxima and rejects overflow instead of truncating", () => {
    expect(wireCount(255, 0xff, "x")).toBe(255);
    expect(() => wireCount(256, 0xff, "x")).toThrow(RangeError);
    expect(() => wireCount(-1, 0xff, "x")).toThrow(RangeError);
    expect(() => wireCount(1.5, 0xff, "x")).toThrow(RangeError);
  });

  test("u8-count builders no longer emit a 256-entry list as a count of 0", () => {
    expect(() => buildS2C167BonusStage(0, Array.from({ length: 255 }, (_, i) => i & 0xff))).not.toThrow();
    expect(() => buildS2C167BonusStage(0, Array.from({ length: 256 }, () => 1))).toThrow(RangeError);
    expect(() =>
      buildS2C173RleTileUpdate(0, 0, 0, Array.from({ length: 256 }, () => ({ tileVal: 1, repeatLen: 1 }))),
    ).toThrow(RangeError);
  });
});
