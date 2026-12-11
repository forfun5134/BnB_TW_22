import { describe, expect, test } from "bun:test";
import { GameStore } from "../src/db/store";
import { RoomManager, ROOM_PASSWORD_MAX_CHARS, normalizeRoomPassword } from "../src/server/rooms";
import type { ClientSession } from "../src/server/session";
import { ROOM_MODE } from "../src/protocol/opcodes";

// 房間密碼：建立、更新、加入必須使用同一正規化規則。
// 過去建立/更新截為 32 字元、加入時以未截斷輸入比對，導致 33 字元以上的密碼無法進房。

function fakeSession(sn: number, nick: string): ClientSession {
  const chr = { sn, nick, id: nick } as unknown as ClientSession["activeChar"];
  const s = {
    id: sn,
    sessionId: sn,
    role: "channel",
    channelEntryIndex: 0,
    channelEntryRevoked: false,
    activeChar: chr,
    activeChars: [chr],
    roomSn: null,
    roomSlot: null,
    sendPacket: () => {},
    sendRaw: () => {},
  };
  return s as unknown as ClientSession;
}

describe("room password normalization", () => {
  test("one shared rule: capped at ROOM_PASSWORD_MAX_CHARS (historical 32) and idempotent", () => {
    expect(ROOM_PASSWORD_MAX_CHARS).toBe(32);
    expect(normalizeRoomPassword("")).toBe("");
    expect(normalizeRoomPassword("a".repeat(32))).toBe("a".repeat(32));
    expect(normalizeRoomPassword("a".repeat(40))).toBe("a".repeat(32));
    const once = normalizeRoomPassword("x".repeat(90));
    expect(normalizeRoomPassword(once)).toBe(once);
  });

  test("a room created with a long password can be joined with the same long input (create and join agree)", () => {
    const store = new GameStore(":memory:");
    try {
      const rooms = new RoomManager(store, () => [], () => undefined);
      const host = fakeSession(1001, "host");
      const guest = fakeSession(1002, "guest");
      const pw = "P".repeat(20) + "Q".repeat(20); // 40 chars: stored as its 32-char prefix
      const rm = rooms.createRoom(host, { title: "t", password: pw, mode: ROOM_MODE.NORMAL } as never)!;
      expect(rm.password).toBe(pw.slice(0, 32));
      const ok = rooms.joinRoom(guest, rm, pw);
      expect(ok.ok).toBe(true);
    } finally {
      store.close();
    }
  });

  test("only the first 32 characters are significant; a difference inside them is rejected", () => {
    const store = new GameStore(":memory:");
    try {
      const rooms = new RoomManager(store, () => [], () => undefined);
      const host = fakeSession(2001, "host");
      const pw = "A".repeat(32) + "B".repeat(8);
      const rm = rooms.createRoom(host, { title: "t", password: pw, mode: ROOM_MODE.NORMAL } as never)!;
      expect(rooms.joinRoom(fakeSession(2002, "g1"), rm, "").ok).toBe(false);
      expect(rooms.joinRoom(fakeSession(2003, "g2"), rm, "B".repeat(8)).ok).toBe(false);
      expect(rooms.joinRoom(fakeSession(2004, "g3"), rm, "A".repeat(31) + "C").ok).toBe(false);
      // Suffix beyond the significant prefix does not change the outcome (documented behavior).
      expect(rooms.joinRoom(fakeSession(2005, "g4"), rm, "A".repeat(32)).ok).toBe(true);
      expect(rooms.joinRoom(fakeSession(2006, "g5"), rm, pw).ok).toBe(true);
    } finally {
      store.close();
    }
  });

  test("updating the password in the lobby uses the same rule for later joins", () => {
    const store = new GameStore(":memory:");
    try {
      const rooms = new RoomManager(store, () => [], () => undefined);
      const host = fakeSession(3001, "host");
      const rm = rooms.createRoom(host, { title: "t", password: "", mode: ROOM_MODE.NORMAL } as never)!;
      host.roomSn = rm.roomSn;
      host.roomSlot = rm.hostSlot;
      const pw = "N".repeat(50);
      rooms.updateSettings(host, { title: "t", password: pw, mode: ROOM_MODE.NORMAL } as never);
      expect(rm.password).toBe(pw.slice(0, 32));
      expect(rooms.joinRoom(fakeSession(3002, "g"), rm, pw).ok).toBe(true);
    } finally {
      store.close();
    }
  });
});
