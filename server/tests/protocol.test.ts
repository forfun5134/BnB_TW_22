import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateSync } from "node:zlib";
import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import {
  DEFAULT_MAX_TCP_QUEUED_BYTES,
  DEFAULT_MAX_TCP_SESSIONS,
  DEFAULT_PASSWORD_HASH_COST,
  DEFAULT_UDP_RELAY_PORT,
  assertAdminAccessConfig,
  resolveAdminBindHost,
  assertAdminTlsConfig,
  isLoopbackBindHost,
  DEFAULT_ECONOMY_POLICY,
  loadConfig,
  ipv4ToUint32,
  ipv4ToUint32Net,
  uint32ToIpv4,
} from "../src/config.ts";
import {
  DEFAULT_MAX_RATE_LIMIT_BUCKETS as DEFAULT_MAX_RATE_LIMIT_BUCKETS_FOR_TESTS,
  DEFAULT_RATE_LIMIT_WINDOWS as DEFAULT_RATE_LIMIT_WINDOWS_FOR_TESTS,
  DEFAULT_RATE_LIMITS as DEFAULT_RATE_LIMITS_FOR_TESTS,
} from "../src/config.ts";
/** Minimal router context carrying the production default abuse limits (the real path always supplies them via loadConfig). */
function ctxWithDefaultRateLimits(): ServerRouterContext {
  return {
    config: {
      rateLimits: { ...DEFAULT_RATE_LIMITS_FOR_TESTS },
      rateLimitWindows: { ...DEFAULT_RATE_LIMIT_WINDOWS_FOR_TESTS },
      maxRateLimitBuckets: DEFAULT_MAX_RATE_LIMIT_BUCKETS_FOR_TESTS,
    },
  } as unknown as ServerRouterContext;
}
import {
  GameStore,
  MAX_CASH,
  MAX_LUCCI,
  MAX_SHOP_ITEM_QTY,
  MAX_SHOP_PERIOD_DAYS,
  MAX_U8,
  MAX_U16,
  MAX_U32,
  MAX_ACCOUNT_RESTRICTION_DAYS,
  MAX_ACCOUNT_RESTRICTION_MINUTES,
  PERMANENT_RESTRICTION_UNTIL_MS,
  accountRestrictionUntilMs,
  temporaryAccountRestrictionUntilMs,
  equipBagGroup,
} from "../src/db/store.ts";
import { initSchema } from "../src/db/schema.ts";
import { ADMIN_HTML } from "../src/server/adminHtml.ts";
import {
  ADMIN_ROOM_ACTION,
  ADMIN_ROOM_MSG,
  AUTH_FLAG_MASK,
  C2S_OP,
  C2S_OP_NAME,
  CHANNEL_TYPE,
  CONNECT_OP,
  DYNAMIC_ITEM_INDEX,
  EXCHANGE_LUCCI_STATUS,
  EXCHANGE_UI_STATE,
  GAME_DIAGNOSTIC_REASON,
  GAME_EVENT_SUB_OP,
  GM_PERMISSION_PROFILE_ID,
  LOGIN_RESULT,
  MTUDP_CONTROL,
  NPC_AI_ACTION,
  PASSWORD_RECOVERY_RESULT,
  RABBIT_CATCH_SUB_OP,
  REPORT_ACTION_CODE,
  ROOM_MODE,
  ROOM_MODE_NAME,
  ROOM_START_RESTRICTION,
  ROOM_STATE_FLAG,
  S2C_OP,
  S2C_OP_NAME,
  SHOP_BUY_RESULT,
  SLOT_LEAVE_REASON,
  STAGE_CLEAR_SUB_MODE,
  STAGE_ID,
  STAGE_ID_NAME,
  START_STATUS,
  SURVIVAL_DEFAULT_LIVES,
  TIMEBOMB_SUB_OP,
  UDP_OP,
  UDP_OP_NAME,
  VOTE_KICK_STATUS,
  formatC2SOp,
  formatS2COp,
} from "../src/protocol/opcodes.ts";
import { GameServer, buildMultiSvrSsi1File } from "../src/server/app.ts";
import { PacketRouter } from "../src/server/handlers.ts";
import { handleGamePacket } from "../src/server/handlers/game.ts";
import { FX_SHOP_ID_BASE, ensureFxShopCatalog, fxShopAssetNameFor } from "../src/server/shop-fx-catalog.ts";
import { RouterRuntime, buildCatalogItemTemplates, buildShopCatalogBytes, toShopCatalogEntry, type ServerRouterContext } from "../src/server/handlers/context.ts";
import { RoomManager } from "../src/server/rooms.ts";
import { ClientSession, MAX_QUEUED_TCP_WRITE_BYTES_PER_SESSION } from "../src/server/session.ts";
import type { AuthTokenEntry, SmartDataCache } from "../src/server/types.ts";
import { startUdpServers } from "../src/server/udp.ts";
import {
  SOCKET_CONSTANTS,
  computeWireByte0,
  decodeBufferMasked,
  decryptStream,
  encodeBufferMasked,
  encryptStream,
  recoverSeedFromWireByte0,
} from "../src/protocol/cipher.ts";
import { decodeCP950, encodeCP950 } from "../src/protocol/cp950.ts";
import { adler32, ccrc8, ccrc32 } from "../src/protocol/crc.ts";
import {
  DEFAULT_TW_MAP_ID,
  MAX_FX_BMD_CACHE_ENTRIES,
  MAX_FX_BMD_RULE_ENTRIES,
  MAX_FX_BMD_RULE_NAME_BYTES,
  MAX_FX_BMD_SPAWN_POINTS,
  MAX_FX_IDX_FILE_BYTES,
  MAX_FX_IDD_ENTRY_BYTES,
  assertFxIddEntrySize,
  parseBmdMap,
  parseFxIdxEntries,
  type FxGameData,
  getBomberAttr,
  getBomberStatCaps,
  getMapGroup,
  getMapSpawnCount,
  loadFxGameData,
  loadFxIdxMaps,
  resolveGroupMapIds,
  resolveTwMapPath,
} from "../src/protocol/fxidx.ts";
import { buildGuildIconI16, decodeGuildIconI16 } from "../src/protocol/guildicon.ts";
import {
  MTUDP_PROBE_REQUEST,
  MTUDP_PROBE_RESPONSE,
  decodeMtudpFrames,
  encodeMtudpFrames,
  unwrapMtudpRelay,
  wrapMtudpRelay,
} from "../src/protocol/mtudp.ts";
import {
  type PacketDegree,
  PacketReader,
  PacketTruncatedError,
  PacketWriter,
  TcpFrameDecoder,
  encodeTcpFrame,
  oleDateToUnixMs,
  readSystemTime,
  unixMsToOleDate,
  writeSystemTime,
} from "../src/protocol/packet.ts";
import { DECODE_SBOX, ENCODE_SBOX, sboxDecodeByte, sboxEncodeByte } from "../src/protocol/sboxes.ts";
import {
  SmartBodyReader,
  SmartBodyWriter,
  buildChannelListSmartStream,
  buildMultiSvrSmartStream,
  buildShopCatalogSmartStream,
  buildSingleShopItemSmartStream,
  buildSsi1File,
  buildSmartStream,
  MAX_SMART_STREAM_UNCOMPRESSED_BYTES,
  MAX_SSI1_FILE_BYTES,
  parseSsi1File,
  readChannelListSmartStream,
  readCurseFilterSmartStream,
  readMultiSvrSmartStream,
  readShopCatalogSmartStream,
  readSingleShopItemSmartStream,
  readStringTableSmartStream,
  readSysStringsSmartStream,
  smartStreamVersion,
  ssi1Checksum,
  unpackSmartStream,
} from "../src/protocol/smartstream.ts";
import {
  decodeSlotAvatar3B,
  encodeSlotAvatar3B,
  readInventoryItem,
  readPlayerPacket,
  readRoomDelta,
  readRoomInfo,
  readSetPlayerPacket,
  readSlotAccessoryPacket,
  writeInventoryItem,
  writePlayerPacket,
  writeRoomDelta,
  writeRoomInfo,
  writeSetPlayerPacket,
  writeSlotAccessoryPacket,
} from "../src/protocol/structs.ts";
import {
  buildS2C16ShopEnter,
  buildS2C18Keepalive,
  buildS2C25RoomInvite,
  buildS2C66Friends,
  buildS2C69OnlineUsers,
  buildS2C70UserInfo,
  buildS2C71FindUserResult,
  buildS2C93RoomInfoChanged,
  buildS2C110VoteKickAsk,
  buildS2C111VoteKickResult,
  buildS2C115SlotEquip,
  buildS2C137BombExplode,
  buildS2C138BombPlace,
  buildS2C139BombMove,
  buildS2C140BombChain,
  buildS2C141TrapBubble,
  buildS2C142TileDestroy,
  buildS2C145Dart,
  buildS2C146KickBomb,
  buildS2C148MatchEnd,
  buildS2C154BubblePop,
  buildS2C168TimingSync,
  buildS2C171ItemThrow,
  buildS2C181SpawnItem,
  buildS2C183Timebomb,
  buildS2C211LucciUpdate,
  buildS2C220UserAvatar,
  buildS2C221CoupleAvatar,
  buildS2C222CoupleMsg,
  buildS2C240TopUsers,
  buildS2C256GuildSync,
  toPlayerPacket,
  toUserSimpleInfoPacket,
} from "../src/server/packets.ts";

/** One 12-byte MtUdp match-entry (`u16 BE=1, u32 BE charSn, u16 BE roomIdx, u32 BE roomKey`) as a framed datagram. */
function matchEntryDatagram(charSn: number, roomIdx: number, roomKey: number): Uint8Array {
  const frame = new Uint8Array(12);
  const view = new DataView(frame.buffer);
  view.setUint16(0, MTUDP_CONTROL.MATCH_ENTRY_SYNC_U16_BE, false);
  view.setUint32(2, charSn, false);
  view.setUint16(6, roomIdx, false);
  view.setUint32(8, roomKey, false);
  return encodeMtudpFrames([frame]);
}

describe("SQLite schema migrations", () => {
  test("upgrades legacy tables once and preserves existing account data", () => {
    const db = new Database(":memory:");
    try {
      db.exec(`
        CREATE TABLE accounts (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          username TEXT NOT NULL UNIQUE,
          password_hash TEXT NOT NULL,
          banned_until INTEGER NOT NULL DEFAULT 0,
          pcbang INTEGER NOT NULL DEFAULT 0,
          cash INTEGER NOT NULL DEFAULT 10000,
          auth_flag INTEGER NOT NULL DEFAULT 1,
          created_at INTEGER NOT NULL
        );
        CREATE TABLE guilds (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL UNIQUE,
          icon_ver INTEGER NOT NULL DEFAULT 1,
          icon_blob BLOB,
          created_at INTEGER NOT NULL
        );
        CREATE TABLE characters (
          sn INTEGER PRIMARY KEY AUTOINCREMENT,
          account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
          slot INTEGER NOT NULL DEFAULT 0,
          guild_id INTEGER REFERENCES guilds(id) ON DELETE SET NULL,
          UNIQUE(account_id, slot)
        );
        CREATE TABLE couples (
          char_sn INTEGER PRIMARY KEY REFERENCES characters(sn) ON DELETE CASCADE,
          partner_sn INTEGER NOT NULL REFERENCES characters(sn) ON DELETE CASCADE,
          ring_level INTEGER NOT NULL DEFAULT 1,
          created_at INTEGER NOT NULL
        );
        INSERT INTO accounts (username, password_hash, created_at) VALUES ('legacy-user', 'hash', 1234);
      `);

      initSchema(db);
      initSchema(db); // Migration is repeatable after all columns exist.

      const columns = (table: string) =>
        db.query<{ name: string }, []>(`PRAGMA table_info("${table}")`).all().map((column) => column.name);
      expect(columns("accounts")).toEqual(expect.arrayContaining(["muted_until", "ssn", "email"]));
      expect(columns("guilds")).toContain("notice");
      expect(columns("characters")).toEqual(
        expect.arrayContaining(["intro", "real_name", "profile_comment", "profile_public"]),
      );
      expect(columns("couples")).toEqual(expect.arrayContaining(["message", "bio"]));
      expect(db.query<{ username: string; muted_until: number }, []>("SELECT username, muted_until FROM accounts").get()).toEqual({
        username: "legacy-user",
        muted_until: 0,
      });
    } finally {
      db.close();
    }
  });

  test("rolls back earlier migration columns when a later migration fails", () => {
    const db = new Database(":memory:");
    try {
      db.exec(`
        CREATE TABLE accounts (id INTEGER PRIMARY KEY);
        CREATE VIEW guilds AS SELECT 1 AS id;
      `);

      expect(() => initSchema(db)).toThrow("Cannot add a column to a view");
      const accountColumns = db.query<{ name: string }, []>('PRAGMA table_info("accounts")').all().map((column) => column.name);
      const createdTables = db.query<{ name: string }, []>(
        "SELECT name FROM sqlite_master WHERE type = 'table'",
      ).all().map((table) => table.name);
      expect(accountColumns).not.toContain("muted_until");
      expect(createdTables).not.toContain("characters");
    } finally {
      db.close();
    }
  });

  test("propagates unexpected migration errors instead of treating them as duplicate columns", () => {
    const db = new Database(":memory:");
    try {
      db.exec("CREATE VIEW accounts AS SELECT 1 AS id");
      expect(() => initSchema(db)).toThrow("Cannot add a column to a view");
    } finally {
      db.close();
    }
  });
});

describe("SQLite file permissions", () => {
  test("restricts database and existing WAL sidecars to the owner on POSIX", () => {
    if (process.platform === "win32") return; // Windows ACLs are outside POSIX chmod mode-bit coverage.
    const dir = mkdtempSync(join(tmpdir(), "bnb-sqlite-permissions-"));
    const dbDir = join(dir, "private");
    const newDbPath = join(dbDir, "new.sqlite");
    const store = new GameStore(newDbPath, false);
    try {
      expect(statSync(dbDir).mode & 0o777).toBe(0o700);
      for (const path of [newDbPath, `${newDbPath}-wal`, `${newDbPath}-shm`]) {
        if (existsSync(path)) expect(statSync(path).mode & 0o777).toBe(0o600);
      }

      const existingDbPath = join(dbDir, "existing.sqlite");
      writeFileSync(existingDbPath, "");
      chmodSync(existingDbPath, 0o644); // Existing permissive files must be restricted too, not only new DBs.
      const existingStore = new GameStore(existingDbPath, false);
      try {
        expect(statSync(existingDbPath).mode & 0o777).toBe(0o600);
      } finally {
        existingStore.close();
      }
    } finally {
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Protocol Crypto, S-Boxes, CRC & Framing", () => {
  test("S-boxes match verified CA.exe SHA-256 digests and 16x256 inverse property", () => {
    expect(ENCODE_SBOX.length).toBe(4096);
    expect(DECODE_SBOX.length).toBe(4096);
    const encHash = createHash("sha256").update(ENCODE_SBOX).digest("hex");
    const decHash = createHash("sha256").update(DECODE_SBOX).digest("hex");
    expect(encHash).toBe("6eee0700c7096c57a992b1cf787e06d2b661cfb0fd8871c481e089c3a55fabfe");
    expect(decHash).toBe("89a66b67ca44457bc782c85cffff41abb45930c723983fd03bd9f2bc20b331d7");
    // Cross-check the two 16x256 tables against the actual PE bytes at the VAs used by
    // sub_69A0E0/sub_69A100 (0x923D10/0x924D10), mapped to this image's raw offsets below.
    const caExe = readFileSync("CA.exe");
    expect(caExe.subarray(0x523d10, 0x523d10 + 4096)).toEqual(Buffer.from(ENCODE_SBOX));
    expect(caExe.subarray(0x524d10, 0x524d10 + 4096)).toEqual(Buffer.from(DECODE_SBOX));

    for (let row = 0; row < 16; row++) {
      expect(sboxEncodeByte(row, 0)).toBe(0);
      expect(sboxDecodeByte(row, 0)).toBe(0);
      for (let b = 0; b < 256; b++) {
        expect(sboxDecodeByte(row, sboxEncodeByte(row, b))).toBe(b);
      }
    }
  });

  test("CA.exe degree-0 S-Box wire vectors match Base and Connect C paths", () => {
    // Literal vectors transcribed from the CA.exe table bytes and the sub_695E20 / sub_6969F0
    // sender formulas (not generated by the TypeScript encoder). At seed 5, Base u16 0x1234
    // becomes encode(low=0x34), encode(high=0x12) = CA 26; Connect u8 0x34 becomes CA.
    const basePlain = new Uint8Array([0x12, 0x34, 0x56]);
    const baseWire = Buffer.from("04000003ca2656", "hex");
    expect(
      Buffer.from(
        encodeTcpFrame(basePlain, {
          degree: 0,
          seedByte: 5,
          rollingKey: 40,
          direction: "client-to-server",
        }),
      ),
    ).toEqual(baseWire);
    const baseDecoder = new TcpFrameDecoder({
      isServerSide: true,
      seedByte: 5,
      initialKey: 40,
      degree: 0,
      isConnect: false,
    });
    const [baseFrame] = baseDecoder.push(baseWire);
    expect(baseFrame!.opcode).toBe(0x1234);
    expect(Array.from(baseFrame!.payload)).toEqual(Array.from(basePlain));
    expect(baseDecoder.currentKey).toBe(43);

    const connectPlain = new Uint8Array([0x34, 0xaa]);
    const connectWire = Buffer.from("620002caaa", "hex");
    expect(
      Buffer.from(
        encodeTcpFrame(connectPlain, {
          degree: 0,
          seedByte: 5,
          rollingKey: 40,
          direction: "server-to-client",
          isConnect: true,
        }),
      ),
    ).toEqual(connectWire);
    const connectDecoder = new TcpFrameDecoder({ isServerSide: false, initialKey: 40, isConnect: true });
    const [connectFrame] = connectDecoder.push(connectWire);
    expect([connectFrame!.seedByte, connectFrame!.opcode]).toEqual([5, 0x34]);
    expect(Array.from(connectFrame!.payload)).toEqual(Array.from(connectPlain));
    expect(connectDecoder.currentKey).toBe(43);

    // C uses a4 = (rollingKey != 0), so the zero-key deg-0 branch bypasses both S-Box lookups.
    const keyZeroWire = Buffer.from("2c0000021234", "hex");
    expect(
      Buffer.from(
        encodeTcpFrame(new Uint8Array([0x12, 0x34]), {
          degree: 0,
          seedByte: 5,
          rollingKey: 0,
          direction: "client-to-server",
        }),
      ),
    ).toEqual(keyZeroWire);
    const keyZeroDecoder = new TcpFrameDecoder({
      isServerSide: true,
      seedByte: 5,
      initialKey: 0,
      degree: 0,
      isConnect: false,
    });
    expect(keyZeroDecoder.push(keyZeroWire)[0]!.opcode).toBe(0x1234);
  });

  test("CA.exe stream cipher and masked string buffer roundtrip on all alignment tails", () => {
    for (const len of [0, 1, 2, 3, 4, 5, 7, 13, 19, 64]) {
      const plain = new Uint8Array(len);
      for (let i = 0; i < len; i++) plain[i] = (i * 37 + 11) & 0xff;
      const enc = encryptStream(plain, 9);
      const dec = decryptStream(enc, 9);
      expect(Array.from(dec)).toEqual(Array.from(plain));

      const mEnc = encodeBufferMasked(plain);
      const mDec = decodeBufferMasked(mEnc);
      expect(Array.from(mDec)).toEqual(Array.from(plain));
    }

    // Known test vector check: CCRC8 over MTUDP probe "03 00 05" -> 0xA6, "03 00 02" -> 0xB3
    expect(ccrc8(0, new Uint8Array([0x03, 0x00, 0x05]))).toBe(0xa6);
    expect(ccrc8(0, new Uint8Array([0x03, 0x00, 0x02]))).toBe(0xb3);
    expect(ccrc32(5, new Uint8Array([1, 2, 3, 4, 5]))).toBe(0x32a2106a);
    // CCRC over an independent byte fixture confirms the full rolling-key init and no final XOR.
    expect(ccrc8(40, new Uint8Array([1, 2, 3, 4, 5]))).toBe(0xc1);
    expect(ccrc32(40, new Uint8Array([1, 2, 3, 4, 5]))).toBe(0x0f74856b);
    expect(ccrc32(40, new Uint8Array(0))).toBe(40);
    expect(ccrc8(0x128, new Uint8Array(0))).toBe(0x28);
  });

  test("CA.exe stream cipher fixed vectors cover C word chaining and every tail width", () => {
    // Expected ciphertexts are independent literals from sub_695B00/sub_695BA0's LE dword
    // recurrence, including its wrapped 0x63CAACE3 decrement and 1/2/3-byte tail path.
    const vectors = [
      { plain: "", cipher: "" },
      { plain: "01", cipher: "b5" },
      { plain: "0102", cipher: "b51f" },
      { plain: "010203", cipher: "b51f36" },
      { plain: "01020304", cipher: "b51f3657" },
      { plain: "0102030405", cipher: "b51f365704" },
      { plain: "01020304050607", cipher: "b51f3657040404" },
      { plain: "0102030405060708", cipher: "b51f3657d5746ee3" },
      { plain: "010203040506070809", cipher: "b51f3657d5746ee30c" },
      { plain: "0102030405060708090a0b0c", cipher: "b51f3657d5746ee3e2cf938f" },
    ];
    for (const { plain, cipher } of vectors) {
      const plainBytes = Buffer.from(plain, "hex");
      const cipherBytes = Buffer.from(cipher, "hex");
      expect(Buffer.from(encryptStream(plainBytes, 40)).toString("hex")).toBe(cipher);
      expect(Buffer.from(decryptStream(cipherBytes, 40)).toString("hex")).toBe(plain);
    }
  });

  test("Packet ReadBuffer/WriteBuffer masks degrees 1–3 and preserves chunk-boundary lengths", () => {
    const lengths = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 31, 32, 33];
    for (const degree of [0, 1, 2, 3] as const) {
      for (const len of lengths) {
        const plain = Uint8Array.from({ length: len }, (_, i) => (i * 37 + 11) & 0xff);
        const writer = new PacketWriter(degree).buffer(plain);
        const wire = writer.toUint8Array();
        const expectedWire = degree === 0 ? plain : encodeBufferMasked(plain);
        expect(Array.from(wire)).toEqual(Array.from(expectedWire));
        expect(Array.from(new PacketReader(wire, degree).buffer(len))).toEqual(Array.from(plain));
      }
    }

    // `.raw()` is deliberately a wire-byte passthrough; it must not be confused with CA WriteBuffer.
    const passthrough = new Uint8Array([0x01, 0x23, 0x45, 0x67, 0x89]);
    expect(Array.from(new PacketWriter(3).raw(passthrough).toUint8Array())).toEqual(Array.from(passthrough));
    expect(() => new PacketReader(new Uint8Array([0x01, 0x02, 0x03]), 3).buffer(4)).toThrow(PacketTruncatedError);
    expect(() => new PacketReader(new Uint8Array(0), 3).buffer(-1)).toThrow(RangeError);
    expect(() => new PacketReader(new Uint8Array(0), 3).buffer(1.5)).toThrow(RangeError);
    expect(() => new PacketWriter(3, 0)).toThrow(RangeError);
    expect(() => new PacketWriter(3, 1.5)).toThrow(RangeError);
    expect(() => new PacketWriter(4 as PacketDegree)).toThrow(RangeError);
    expect(() => encodeTcpFrame(new Uint8Array([0, 1]), {
      degree: 4 as PacketDegree,
      seedByte: 0,
      rollingKey: 40,
      direction: "client-to-server",
    })).toThrow(RangeError);

    const f64Plain = Buffer.allocUnsafe(8);
    f64Plain.writeDoubleLE(100000.25, 0);
    for (const degree of [0, 1, 2, 3] as const) {
      const writer = new PacketWriter(degree).u16LE(0x1234).u32LE(0x12345678).f64LE(100000.25);
      const wire = writer.toUint8Array();
      const u16Wire = degree === 0 ? new Uint8Array([0x34, 0x12]) : encodeBufferMasked(new Uint8Array([0x34, 0x12]));
      const u32Wire = degree === 0
        ? new Uint8Array([0x78, 0x56, 0x34, 0x12])
        : encodeBufferMasked(new Uint8Array([0x78, 0x56, 0x34, 0x12]));
      const f64Wire = degree === 0 ? f64Plain : encodeBufferMasked(f64Plain);
      expect(Array.from(wire.subarray(0, 2))).toEqual(Array.from(u16Wire));
      expect(Array.from(wire.subarray(2, 6))).toEqual(Array.from(u32Wire));
      expect(Array.from(wire.subarray(6, 14))).toEqual(Array.from(f64Wire));
      const reader = new PacketReader(wire, degree);
      expect([reader.u16LE(), reader.u32LE(), reader.f64LE()]).toEqual([0x1234, 0x12345678, 100000.25]);
    }
  });

  test("PacketWriter rejects values that cannot fit length-prefixed wire fields", () => {
    const maxText = "x".repeat(0xffff);
    const maxStringWire = new PacketWriter(0).str(maxText).toUint8Array();
    expect(maxStringWire.length).toBe(0xffff + 2);
    expect(new PacketReader(maxStringWire, 0).str()).toBe(maxText);

    // 32,767 two-byte CP950 characters plus one ASCII byte exercise the exact 65,535-byte limit.
    const maxCp950Text = `${"中".repeat(0x7fff)}x`;
    const maxCp950Wire = new PacketWriter(0).str(maxCp950Text).toUint8Array();
    expect(maxCp950Wire.length).toBe(0xffff + 2);
    expect(new PacketReader(maxCp950Wire, 0).str()).toBe(maxCp950Text);
    const maxEncryptedWire = new PacketWriter(0).encStr(maxCp950Text, 0x11223344).toUint8Array();
    expect(new PacketReader(maxEncryptedWire, 0).encStr(0x11223344)).toBe(maxCp950Text);

    const tooLongText = `${maxText}x`;
    const tooLongCp950Text = "中".repeat(0x8000);
    expect(() => new PacketWriter(0).str(tooLongText)).toThrow(/16-bit byte length/);
    expect(() => new PacketWriter(0).str(tooLongCp950Text)).toThrow(/16-bit byte length/);
    expect(() => new PacketWriter(0).encStr(tooLongText, 0x11223344)).toThrow(/16-bit byte length/);
    expect(() => new PacketWriter(0).encStr(tooLongCp950Text, 0x11223344)).toThrow(/16-bit byte length/);
    expect(() => PacketWriter.base(-1)).toThrow(/u16/);
    expect(() => PacketWriter.base(0x1_0000)).toThrow(/u16/);
    expect(() => PacketWriter.connect(-1)).toThrow(/u8/);
    expect(() => PacketWriter.connect(0x100)).toThrow(/u8/);

    const oversizedSmart = { length: 0x1_0000_0000 } as unknown as Uint8Array;
    expect(() => new PacketWriter(0).smartStream(oversizedSmart)).toThrow(/32-bit byte length/);
  });

  test("CA.exe TCP handshake, cipher, plaintext CRC and frame vectors match the decompilation", () => {
    const payload = new Uint8Array([0x12, 0x34, 0x56, 0x78, 0x9a]);
    const encryptedKey40 = new Uint8Array([0xa6, 0x29, 0x63, 0x2b, 0x88]);

    // sub_699AB0 receives S2C with base 102; sub_699B20 sends C2S with base 192.
    expect(computeWireByte0(5, 40, "server-to-client")).toBe(0x62);
    expect(computeWireByte0(5, 40, "client-to-server")).toBe(0x04);
    expect(computeWireByte0(5, 43, "server-to-client")).toBe(0x7d);
    expect(computeWireByte0(5, 43, "client-to-server")).toBe(0x07);
    expect(recoverSeedFromWireByte0(0x62, 40)).toBe(5);

    // Under the decompilation-derived C2S formula, seed=10/key=40 yields byte0=0x19.
    expect(computeWireByte0(10, 40, "client-to-server")).toBe(0x19);
    const seed10LoginPayload = new Uint8Array([0x00, 0x02]); // Raw frame-cipher fixture only; not a PacketWriter opcode payload.
    const seed10LoginFrame = encodeTcpFrame(seed10LoginPayload, {
      degree: 2,
      seedByte: 10,
      rollingKey: 40,
      direction: "client-to-server",
    });
    expect(seed10LoginFrame[0]).toBe(0x19);
    const seed10LoginDecoder = new TcpFrameDecoder({ isServerSide: true, seedByte: 10, initialKey: 40, degree: 2 });
    expect(Array.from(seed10LoginDecoder.push(seed10LoginFrame)[0]!.payload)).toEqual(Array.from(seed10LoginPayload));

    // Independent fixed vector transcribed from CA.exe's C2S Base-deg2 path:
    // sub_699B20 byte0, sub_669230 masked length, sub_695B00 stream cipher,
    // and sub_668F90 CRC8. It is a source-derived vector, not a packet capture.
    const caSeed10BootPayload = Buffer.from("a56996ca539596ca539596ca539596ca5395", "hex");
    const caSeed10BootFrame = Buffer.from("1900a57b1174a399278c6aefeec39f8b0b17d5270000ed", "hex");
    const bootWriterPayload = PacketWriter.base(C2S_OP.BOOT_RESOURCE_CRC_CHECK, 2)
      .u32(0)
      .u32(0)
      .u32(0)
      .u32(0)
      .toUint8Array();
    expect(Buffer.from(bootWriterPayload)).toEqual(caSeed10BootPayload);
    expect(
      Buffer.from(
        encodeTcpFrame(caSeed10BootPayload, {
          degree: 2,
          seedByte: 10,
          rollingKey: 40,
          direction: "client-to-server",
        }),
      ),
    ).toEqual(caSeed10BootFrame);

    // CA.exe's Base receive path reads length at +2 and does not read reserved byte[1].
    const caSeed10BootFrameWithReservedByte = Buffer.from(caSeed10BootFrame);
    caSeed10BootFrameWithReservedByte[1] = 0xa7;
    const caVectorDecoder = new TcpFrameDecoder({ isServerSide: true, seedByte: 10, initialKey: 40, degree: 2 });
    const caVectorDecoded = caVectorDecoder.push(caSeed10BootFrameWithReservedByte);
    expect(caVectorDecoded).toHaveLength(1);
    expect(Array.from(caVectorDecoded[0]!.payload)).toEqual(Array.from(caSeed10BootPayload));
    expect(caVectorDecoder.currentKey).toBe(43);

    // Base byte[1] is reserved for every degree, not only the C2S deg-2 boot frame above.
    for (const degree of [0, 1, 2, 3] as const) {
      const payload = PacketWriter.base(0x1234, degree).u32(0x99aabbcc).toUint8Array();
      const frame = Buffer.from(
        encodeTcpFrame(payload, {
          degree,
          seedByte: 10,
          rollingKey: 40,
          direction: "client-to-server",
        }),
      );
      expect(frame[1]).toBe(0); // Encoder always emits the canonical reserved value.
      frame[1] = 0xa7;

      const decoder = new TcpFrameDecoder({
        isServerSide: true,
        seedByte: 10,
        initialKey: 40,
        degree,
        isConnect: false,
      });
      const [decoded] = decoder.push(frame);
      expect(decoded?.opcode).toBe(0x1234);
      expect(Array.from(decoded!.payload)).toEqual(Array.from(payload));
      expect(decoder.currentKey).toBe(43);
    }

    // Exercise the real session wiring with the same independent C2S frame (not a TS encoder round-trip).
    const sessionWrites: Buffer[] = [];
    const sessionFrames: Array<{ opcode: number; seedByte: number; rollingKey: number; payload: Uint8Array }> = [];
    const sessionSock = {
      remoteAddress: "198.51.100.10",
      write: (chunk: Uint8Array) => {
        sessionWrites.push(Buffer.from(chunk));
        return true;
      },
      end: () => {},
    } as unknown as NonNullable<ClientSession["socket"]>;
    const seed10Session = new ClientSession(1, "login", sessionSock, {
      onFrame: (_session, frame) => sessionFrames.push(frame),
      onClose: () => {},
    });
    seed10Session.sendGreeting();
    expect(seed10Session.greetingSeedByte).toBe(10);
    expect(seed10Session.sockKey).toBe(0x424e0001);
    expect(computeWireByte0(seed10Session.sockKey, SOCKET_CONSTANTS.INIT_KEY, "client-to-server")).toBe(0x00);
    expect(computeWireByte0(seed10Session.sockKey, 43, "server-to-client")).toBe(0x79);
    const caSockKeyBootFrameWithReservedByte = Buffer.from(caSeed10BootFrameWithReservedByte);
    caSockKeyBootFrameWithReservedByte[0] = computeWireByte0(
      seed10Session.sockKey,
      SOCKET_CONSTANTS.INIT_KEY,
      "client-to-server",
    );
    expect(caSockKeyBootFrameWithReservedByte.toString("hex")).toBe(
      "00a7a57b1174a399278c6aefeec39f8b0b17d5270000ed",
    );
    expect(seed10Session.sendKey).toBe(43); // The Connect greeting consumes S2C key 40; next S2C frame uses 43.
    expect(sessionWrites[0]![0]).toBe(0x7f); // CA.exe recovers seed 10 from its S2C greeting byte0.
    // Full Connect deg-0 greeting bytes from the C layout: byte0, BE payload length, then op/version/key/IP/tag.
    expect(sessionWrites[0]!.toString("hex")).toBe(
      "7f00190000160016424e0001000d3139382e35312e3130302e313000",
    );
    expect(recoverSeedFromWireByte0(sessionWrites[0]![0]!, 40)).toBe(10);
    seed10Session.handleData(caSockKeyBootFrameWithReservedByte);
    expect(sessionFrames).toHaveLength(1);
    expect([sessionFrames[0]!.opcode, sessionFrames[0]!.seedByte, sessionFrames[0]!.rollingKey]).toEqual([
      0,
      seed10Session.sockKey,
      40,
    ]);
    expect(Array.from(sessionFrames[0]!.payload)).toEqual(Array.from(caSeed10BootPayload));
    expect(seed10Session.decoder.currentSeed).toBe(seed10Session.sockKey);
    expect(seed10Session.decoder.currentKey).toBe(43);

    // sub_695B00 / sub_695BA0 use the current directional rolling key, not seed_byte.
    expect(Array.from(encryptStream(payload, 40))).toEqual(Array.from(encryptedKey40));
    // sub_695E20 checks the plaintext source; sub_6963B0 checks its decrypted destination.
    expect(ccrc8(40, payload)).toBe(0xe6);
    expect(ccrc32(40, payload)).toBe(0x4432fef4);

    // Formula-derived fixed wire vectors (not CA.exe captures): Base deg2/deg1 C2S, Connect deg0 hello, Base deg3 S2C.
    const c2sDeg2 = Buffer.from("0400a56ca629632b88e6", "hex");
    expect(
      Array.from(
        encodeTcpFrame(payload, {
          degree: 2,
          seedByte: 5,
          rollingKey: 40,
          direction: "client-to-server",
        }),
      ),
    ).toEqual(Array.from(c2sDeg2));
    const c2sDeg2Decoder = new TcpFrameDecoder({ isServerSide: true, seedByte: 5, initialKey: 40, degree: 2 });
    const decodedC2sDeg2 = c2sDeg2Decoder.push(c2sDeg2);
    expect(Array.from(decodedC2sDeg2[0]!.payload)).toEqual(Array.from(payload));
    expect(c2sDeg2Decoder.currentKey).toBe(43);
    const badC2sDeg2 = Buffer.from(c2sDeg2);
    badC2sDeg2[badC2sDeg2.length - 1] = badC2sDeg2[badC2sDeg2.length - 1]! ^ 1;
    const badC2sDeg2Decoder = new TcpFrameDecoder({ isServerSide: true, seedByte: 5, initialKey: 40, degree: 2 });
    expect(() => badC2sDeg2Decoder.push(badC2sDeg2)).toThrow("CRC8 mismatch");
    expect(badC2sDeg2Decoder.currentKey).toBe(40);
    const wrongKeyDecoder = new TcpFrameDecoder({ isServerSide: true, seedByte: 5, initialKey: 43, degree: 2 });
    expect(() => wrongKeyDecoder.push(c2sDeg2)).toThrow("Rolling key mismatch");

    // Diagnostic-only synthetic wrong-header fixture; this is not a CA.exe packet capture.
    const diagnosticMismatchDecoder = new TcpFrameDecoder({ isServerSide: true, seedByte: 10, initialKey: 40, degree: 2 });
    expect(() => diagnosticMismatchDecoder.push(Buffer.from("00000000", "hex"))).toThrow(
      "Rolling key mismatch: expected 0x19 got 0x0 (seed=10, key=40, prefix=00 00 00 00)",
    );
    expect(diagnosticMismatchDecoder.currentKey).toBe(40);

    const c2sDeg1 = Buffer.from("0400a56ca629632b884432fef4", "hex");
    expect(
      Array.from(
        encodeTcpFrame(payload, {
          degree: 1,
          seedByte: 5,
          rollingKey: 40,
          direction: "client-to-server",
        }),
      ),
    ).toEqual(Array.from(c2sDeg1));
    const c2sDeg1Decoder = new TcpFrameDecoder({ isServerSide: true, seedByte: 5, initialKey: 40, degree: 1 });
    expect(Array.from(c2sDeg1Decoder.push(c2sDeg1)[0]!.payload)).toEqual(Array.from(payload));
    const badC2sDeg1 = Buffer.from(c2sDeg1);
    badC2sDeg1[badC2sDeg1.length - 1] = badC2sDeg1[badC2sDeg1.length - 1]! ^ 1;
    const badC2sDeg1Decoder = new TcpFrameDecoder({ isServerSide: true, seedByte: 5, initialKey: 40, degree: 1 });
    expect(() => badC2sDeg1Decoder.push(badC2sDeg1)).toThrow("CRC32 mismatch");

    const greeting = encodeTcpFrame(new Uint8Array([CONNECT_OP.SERVER_HELLO]), {
      degree: 0,
      seedByte: 5,
      rollingKey: 40,
      direction: "server-to-client",
      isConnect: true,
    });
    expect(Array.from(greeting)).toEqual([0x62, 0x00, 0x01, 0x00]);
    expect(() =>
      encodeTcpFrame(payload, {
        degree: 2,
        seedByte: 5,
        rollingKey: 40,
        direction: "server-to-client",
        isConnect: true,
      }),
    ).toThrow("Connect framing is only supported for the degree-0 initial greeting");

    const s2cDeg3 = Buffer.from("7d0096ca5390a529632b8840", "hex");
    expect(
      Array.from(
        encodeTcpFrame(payload, {
          degree: 3,
          seedByte: 5,
          rollingKey: 43,
          direction: "server-to-client",
        }),
      ),
    ).toEqual(Array.from(s2cDeg3));

    const s2cDecoder = new TcpFrameDecoder({ isServerSide: false, initialKey: 40, isConnect: true });
    const greetingFrames = s2cDecoder.push(Buffer.concat([greeting, s2cDeg3]));
    expect(greetingFrames).toHaveLength(1); // Pause before interpreting buffered post-greeting data.
    expect(greetingFrames[0]!.seedByte).toBe(5);
    s2cDecoder.setSeed(5);
    const s2cFrames = s2cDecoder.push(new Uint8Array(0));
    expect(s2cFrames).toHaveLength(1);
    expect(s2cFrames[0]!.rollingKey).toBe(43);
    expect(Array.from(s2cFrames[0]!.payload)).toEqual(Array.from(payload));
    expect(s2cDecoder.currentKey).toBe(46);

    const baseGreeting = encodeTcpFrame(new Uint8Array([0x00, 0x00]), {
      degree: 0,
      seedByte: 5,
      rollingKey: 40,
      direction: "server-to-client",
    });
    expect(Array.from(baseGreeting)).toEqual([0x62, 0x00, 0x00, 0x02, 0x00, 0x00]);
    const baseGreetingDecoder = new TcpFrameDecoder({ isServerSide: false, initialKey: 40, isConnect: false });
    const baseGreetingFrames = baseGreetingDecoder.push(Buffer.concat([baseGreeting, s2cDeg3]));
    expect(baseGreetingFrames.map((frame) => frame.degree)).toEqual([0]);
    expect(baseGreetingFrames[0]!.opcode).toBe(0);
    baseGreetingDecoder.setSeed(5);
    const basePostGreetingFrames = baseGreetingDecoder.push(new Uint8Array(0));
    expect(basePostGreetingFrames.map((frame) => frame.degree)).toEqual([3]);
    expect(basePostGreetingFrames[0]!.rollingKey).toBe(43);
    expect(Array.from(basePostGreetingFrames[0]!.payload)).toEqual(Array.from(payload));
    expect(baseGreetingDecoder.currentKey).toBe(46);

    // Full Shop Base-deg0 greeting (two versions, socket key, IP, then extension tag 11).
    const shopGreetingPayload = Buffer.from("000000160016424e000100093132372e302e302e310b", "hex");
    const shopGreeting = encodeTcpFrame(shopGreetingPayload, {
      degree: 0,
      seedByte: 5,
      rollingKey: 40,
      direction: "server-to-client",
    });
    expect(Buffer.from(shopGreeting).toString("hex")).toBe(
      "62000016000000160016424e000100093132372e302e302e310b",
    );
    const shopPostGreetingWire = encodeTcpFrame(payload, {
      degree: 3,
      seedByte: 0x424e0001,
      rollingKey: 43,
      direction: "server-to-client",
      isConnect: false,
    });
    expect(shopPostGreetingWire[0]).toBe(0x79);
    const shopGreetingDecoder = new TcpFrameDecoder({
      isServerSide: false,
      initialKey: 40,
      degree: 3,
      isConnect: false,
    });
    const shopGreetingFrames = shopGreetingDecoder.push(Buffer.concat([shopGreeting, shopPostGreetingWire]));
    expect(shopGreetingFrames.map((frame) => frame.degree)).toEqual([0]);
    const shopGreetingReader = new PacketReader(shopGreetingFrames[0]!.payload, 0);
    expect([shopGreetingReader.u16(), shopGreetingReader.u16(), shopGreetingReader.u16()]).toEqual([0, 22, 22]);
    const shopHeaderSeed = shopGreetingReader.u32();
    expect(shopHeaderSeed).toBe(0x424e0001);
    expect([shopGreetingReader.str(), shopGreetingReader.u8(), shopGreetingReader.remaining]).toEqual([
      "127.0.0.1",
      11,
      0,
    ]);
    shopGreetingDecoder.setSeed(shopHeaderSeed);
    const shopPostGreetingFrames = shopGreetingDecoder.push(new Uint8Array(0));
    expect(shopPostGreetingFrames.map((frame) => frame.degree)).toEqual([3]);
    expect(Array.from(shopPostGreetingFrames[0]!.payload)).toEqual(Array.from(payload));

    expect(() =>
      encodeTcpFrame(new Uint8Array(0), {
        degree: 0,
        seedByte: 5,
        rollingKey: 40,
        direction: "server-to-client",
      }),
    ).toThrow("payload must not be empty");
    const emptyBaseDecoder = new TcpFrameDecoder({ isServerSide: false, initialKey: 40, isConnect: false });
    expect(() => emptyBaseDecoder.push(Buffer.from("62000000", "hex"))).toThrow("payload must not be empty");

    const maxU16Payload = new Uint8Array(0xffff);
    for (const degree of [0, 1, 2] as const) {
      const maxU16Frame = encodeTcpFrame(maxU16Payload, {
        degree,
        seedByte: 5,
        rollingKey: 40,
        direction: "client-to-server",
      });
      const overhead = degree === 0 ? 4 : degree === 1 ? 8 : 5;
      expect(maxU16Frame.length).toBe(maxU16Payload.length + overhead);
      const maxU16Decoder = new TcpFrameDecoder({
        isServerSide: true,
        seedByte: 5,
        initialKey: 40,
        degree,
      });
      const decodedMaxU16 = maxU16Decoder.push(maxU16Frame);
      expect(decodedMaxU16).toHaveLength(1);
      expect(decodedMaxU16[0]!.payload.length).toBe(0xffff);
    }
    const oversizedU16Payload = new Uint8Array(0x10000);
    expect(() =>
      encodeTcpFrame(oversizedU16Payload, {
        degree: 2,
        seedByte: 5,
        rollingKey: 40,
        direction: "client-to-server",
      }),
    ).toThrow("16-bit length field");

    const maxBaseDeg3Payload = new Uint8Array(SOCKET_CONSTANTS.MAX_FRAME_SIZE - 7);
    const maxBaseDeg3Frame = encodeTcpFrame(maxBaseDeg3Payload, {
      degree: 3,
      seedByte: 5,
      rollingKey: 43,
      direction: "server-to-client",
    });
    expect(maxBaseDeg3Frame.length).toBe(SOCKET_CONSTANTS.MAX_FRAME_SIZE);
    const maxBaseDeg3Decoder = new TcpFrameDecoder({
      isServerSide: false,
      initialKey: 40,
      degree: 3,
      isConnect: false,
    });
    expect(maxBaseDeg3Decoder.push(baseGreeting)[0]!.degree).toBe(0);
    maxBaseDeg3Decoder.setSeed(5);
    const decodedMaxBaseDeg3 = maxBaseDeg3Decoder.push(maxBaseDeg3Frame);
    expect(decodedMaxBaseDeg3).toHaveLength(1);
    expect(decodedMaxBaseDeg3[0]!.payload.length).toBe(maxBaseDeg3Payload.length);
    expect(() =>
      encodeTcpFrame(new Uint8Array(maxBaseDeg3Payload.length + 1), {
        degree: 3,
        seedByte: 5,
        rollingKey: 43,
        direction: "server-to-client",
      }),
    ).toThrow("TCP frame too large");

    const oversizedBaseDeg3Header = Buffer.alloc(6);
    oversizedBaseDeg3Header[0] = 0x04; // C2S byte0 for seed 5 / rolling key 40
    oversizedBaseDeg3Header[1] = 0x00;
    const oversizedP = SOCKET_CONSTANTS.MAX_FRAME_SIZE - 7 + 1;
    oversizedBaseDeg3Header.writeUInt32BE((oversizedP ^ SOCKET_CONSTANTS.MASK_U32) >>> 0, 2);
    const oversizedDecoder = new TcpFrameDecoder({ isServerSide: true, seedByte: 5, initialKey: 40, degree: 3 });
    expect(() => oversizedDecoder.push(oversizedBaseDeg3Header)).toThrow("Frame too large");
  });

  test("CP950 / Big5 encoding roundtrips representable strings and replaces unsupported code points", () => {
    const samples = ["player1", "玩家一號", "快樂爆爆王", "自由頻道 1", "測試/房間#22"];
    for (const s of samples) {
      const bytes = encodeCP950(s);
      expect(decodeCP950(bytes)).toBe(s);
    }
    expect(Array.from(encodeCP950("🙂"))).toEqual([0x3f]);
    expect(decodeCP950(encodeCP950("A🙂B"))).toBe("A?B");
    expect(Array.from(encodeCP950("A\ud800B"))).toEqual([0x41, 0x3f, 0x42]);
  });

  test("Connect deg0 + Base deg1/deg2/deg3 framing handles rolling keys, chunking & coalescing", () => {
    const seed = 11;
    const w0 = computeWireByte0(seed, 40, "server-to-client");
    expect(recoverSeedFromWireByte0(w0, 40)).toBe(seed);

    const dec = new TcpFrameDecoder({ isServerSide: false, initialKey: 40, isConnect: true });
    const greetPayload = PacketWriter.connect(CONNECT_OP.SERVER_HELLO, 0)
      .u16(SOCKET_CONSTANTS.CLIENT_VERSION)
      .u16(SOCKET_CONSTANTS.CLIENT_VERSION)
      .u32(0x424e0001)
      .str("127.0.0.1")
      .u8(0)
      .toUint8Array();
    const greetFrame = encodeTcpFrame(greetPayload, { degree: 0, seedByte: seed, rollingKey: 40, direction: "server-to-client", isConnect: true });

    // Feed greeting 1 byte at a time
    for (let i = 0; i < greetFrame.length - 1; i++) {
      expect(dec.push(greetFrame.subarray(i, i + 1)).length).toBe(0);
    }
    const gFrames = dec.push(greetFrame.subarray(greetFrame.length - 1));
    expect(gFrames.length).toBe(1);
    expect(gFrames[0]!.opcode).toBe(CONNECT_OP.SERVER_HELLO);
    expect(dec.currentSeed).toBe(seed);
    expect(dec.currentKey).toBe(43);
    const greetingReader = new PacketReader(gFrames[0]!.payload, 0);
    greetingReader.u8();
    greetingReader.u16();
    greetingReader.u16();
    const sockKey = greetingReader.u32();
    expect(sockKey).toBe(0x424e0001);
    dec.setSeed(sockKey);
    expect(dec.currentSeed).toBe(sockKey);

    // The greeting's u32 sockKey becomes the active header seed for Base deg-3 frames.
    const p1 = PacketWriter.base(S2C_OP.LOGIN_RESULT, 3).u8(LOGIN_RESULT.OK).str("哈囉").toUint8Array();
    const p2 = PacketWriter.base(S2C_OP.CHAT_MESSAGE, 3).str("測試聊天").u8(0).toUint8Array();
    const f1 = encodeTcpFrame(p1, { degree: 3, seedByte: sockKey, rollingKey: 43, direction: "server-to-client", isConnect: false });
    const f2 = encodeTcpFrame(p2, { degree: 3, seedByte: sockKey, rollingKey: 46, direction: "server-to-client", isConnect: false });
    const coalesced = Buffer.concat([f1, f2]);
    const out = dec.push(coalesced);
    expect(out.length).toBe(2);
    expect(out[0]!.opcode).toBe(S2C_OP.LOGIN_RESULT);
    expect(out[1]!.opcode).toBe(S2C_OP.CHAT_MESSAGE);
    const r2 = new PacketReader(out[1]!.payload, 3);
    expect(r2.u16()).toBe(S2C_OP.CHAT_MESSAGE);
    expect(r2.str()).toBe("測試聊天");
    expect(r2.u8()).toBe(0);

    // Server side Base deg 2 decoder & Base deg 1 CRC32 check
    const srvDec = new TcpFrameDecoder({ isServerSide: true, seedByte: sockKey, initialKey: 40, degree: 2 });
    const c2s = PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
      .u8(1)
      .encStr("idTW", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
      .encStr("pwTW", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
      .buffer(new Uint8Array(16))
      .u32(0)
      .toUint8Array();
    const c2sWire = encodeTcpFrame(c2s, {
      degree: 2,
      seedByte: sockKey,
      rollingKey: 40,
      direction: "client-to-server",
    });
    const c2sParsed = srvDec.push(c2sWire);
    expect(c2sParsed.length).toBe(1);
    const c2sReader = new PacketReader(c2sParsed[0]!.payload, 2);
    expect(c2sReader.u16()).toBe(C2S_OP.LOGIN_REQUEST);
    expect(c2sReader.u8()).toBe(1);
    expect(c2sReader.encStr(SOCKET_CONSTANTS.ENC_STR_KEY_ID)).toBe("idTW");
    expect(c2sReader.encStr(SOCKET_CONSTANTS.ENC_STR_KEY_PW)).toBe("pwTW");

    // Degree 1 CRC32 verify
    const dec1 = new TcpFrameDecoder({ isServerSide: true, seedByte: 4, initialKey: 40, degree: 1 });
    const fDeg1 = encodeTcpFrame(PacketWriter.base(C2S_OP.CLIENT_CHECKSUM_REPORT, 1).u32(0x12345678).toUint8Array(), {
      degree: 1,
      seedByte: 4,
      rollingKey: 40,
      direction: "client-to-server",
    });
    const outDeg1 = dec1.push(fDeg1);
    expect(outDeg1[0]!.opcode).toBe(C2S_OP.CLIENT_CHECKSUM_REPORT);
  });

  test("Compressed SmartStream supports empty payloads and still enforces declared length", () => {
    const empty = buildSmartStream(new Uint8Array(), true);
    expect(unpackSmartStream(empty)).toEqual(new Uint8Array());
    expect(unpackSmartStream(buildSmartStream(new Uint8Array(), false))).toEqual(new Uint8Array());

    const mismatched = Buffer.from(buildSmartStream(new Uint8Array([1]), true));
    mismatched.writeUInt32LE(0, 6);
    expect(() => unpackSmartStream(mismatched)).toThrow(/decompressed len/);

    // CA.exe CISmartStream::SetBuffer (sub_6991E0): rem == 0 is an empty stream with no compFlag byte.
    const remZero = Buffer.from([0x18, 0, 0, 0, 0]);
    expect(unpackSmartStream(remZero)).toEqual(new Uint8Array());
    // compFlag 2 or above: the native reader sets no buffer for it, so it stays rejected.
    const badFlag = Buffer.from([0x18, 1, 0, 0, 0, 2]);
    expect(() => unpackSmartStream(badFlag)).toThrow(/Unsupported CISmartStream compFlag/);
  });

  test("SmartStream builders enforce the same 16 MiB uncompressed limit as unpack", () => {
    const atLimit = new Uint8Array(MAX_SMART_STREAM_UNCOMPRESSED_BYTES);
    const oversized = new Uint8Array(MAX_SMART_STREAM_UNCOMPRESSED_BYTES + 1);
    for (const compress of [false, true]) {
      const smartStream = buildSmartStream(atLimit, compress);
      const unpacked = unpackSmartStream(smartStream);
      expect(unpacked.byteLength).toBe(MAX_SMART_STREAM_UNCOMPRESSED_BYTES);
      expect(unpacked[0]).toBe(0);
      expect(unpacked[unpacked.length - 1]).toBe(0);
      expect(() => buildSmartStream(oversized, compress)).toThrow(RangeError);
    }
  });

  test("SmartStream writers and count prefixes fail closed before overflow", () => {
    const shopEntry = {
      stockSn: 1,
      kind: 2,
      name: "item",
      itemId: 1,
      qtyOrDays: 1,
      desc: "item",
      priceLucci: 0,
      priceCash: 0,
      payType: 1,
    };
    expect(() => buildShopCatalogSmartStream(new Array(0x1_0000).fill(shopEntry))).toThrow(/u16/);
    expect(() => buildChannelListSmartStream(new Array(0x1_0000).fill({ name: "ch", maxUsers: 1 }))).toThrow(/u16/);
    expect(() => buildMultiSvrSmartStream(new Array(0x100).fill({ name: "group", desc: "" }), [])).toThrow(/u8/);
    expect(() => buildMultiSvrSmartStream([], new Array(0x1_0000).fill({ ipNet: 0, port: 1, groupIdx: 0 }))).toThrow(/u16/);

    const writer = new SmartBodyWriter();
    expect(() => writer.str("x".repeat(MAX_SMART_STREAM_UNCOMPRESSED_BYTES))).toThrow(RangeError);
    expect(unpackSmartStream(writer.u8(7).toSmartStream(false))).toEqual(new Uint8Array([7]));
  });

  test("SSI1 and Fx.idx/Fx.idd enforce bounded local asset sizes before expensive work", () => {
    const oversizedSsi1 = { length: MAX_SSI1_FILE_BYTES + 1 } as unknown as Uint8Array;
    expect(() => parseSsi1File(oversizedSsi1)).toThrow(/local size limit/);
    expect(() => buildSsi1File(oversizedSsi1)).toThrow(/local file size limit/);

    const oversizedFxIdx = { byteLength: MAX_FX_IDX_FILE_BYTES + 1 } as unknown as Uint8Array;
    expect(() => parseFxIdxEntries(oversizedFxIdx)).toThrow(/local size limit/);
    expect(() => assertFxIddEntrySize(MAX_FX_IDD_ENTRY_BYTES + 1)).toThrow(/local limit/);
    expect(() => assertFxIddEntrySize(Number.NaN)).toThrow(/local limit/);
    expect(assertFxIddEntrySize(MAX_FX_IDD_ENTRY_BYTES)).toBeUndefined();
  });

  test("Real workspace SmartStream / ssi1 files parse, validate Adler32 & roundtrip", () => {
    const raw = readFileSync("stringtable.ini");
    const { adler, smartStream } = parseSsi1File(raw);
    expect(adler).toBe(0x4463b8c9);
    expect(ssi1Checksum(smartStream)).toBe(0x4463b8c9);
    expect(smartStreamVersion(smartStream)).toBe(0x6683b836); // CA.exe `sub_6984B0`: adler32(smartStream[5:], 0)
    const inflated = unpackSmartStream(smartStream);
    expect(inflated.length).toBe(9801);
    const parsedStrTable = readStringTableSmartStream(smartStream);
    expect(parsedStrTable.length).toBe(114);
    expect(parsedStrTable[0]!.text.length).toBeGreaterThan(0);

    const rebuiltSsi1 = buildSsi1File(buildSmartStream(inflated, true));
    const parsed2 = parseSsi1File(rebuiltSsi1);
    expect(unpackSmartStream(parsed2.smartStream)).toEqual(inflated);

    for (const [name, expectedFileAdler, expectedVersion] of [
      ["esfn.ssd", 0x4f120754, 0x491e0722],
      ["filterstr.ssd", 0x76064a25, 0x000e496d],
      ["csysstr.ssd", 0xc240d0ce, 0xe734d04f],
    ] as const) {
      const res = parseSsi1File(readFileSync(name));
      expect(res.adler).toBe(expectedFileAdler);
      expect(ssi1Checksum(res.smartStream)).toBe(expectedFileAdler);
      expect(smartStreamVersion(res.smartStream)).toBe(expectedVersion);
      expect(adler32(res.smartStream, 0)).toBe(expectedFileAdler);
    }

    // Real `csysstr.ssd` (`sub_5CFE6C`) & `filterstr.ssd` (`sub_5C89D7`) decode cleanly with u32LE string lengths (`sub_6997B0`)
    const sysStrings = readSysStringsSmartStream(parseSsi1File(readFileSync("csysstr.ssd")).smartStream);
    expect(sysStrings.length).toBe(5335);
    expect(sysStrings[0]!.key.length).toBeGreaterThan(0);
    const filterStrings = readCurseFilterSmartStream(parseSsi1File(readFileSync("filterstr.ssd")).smartStream);
    expect(filterStrings.length).toBe(30);

    // Populated fxstock.ini SmartStream roundtrip (`sub_593FF6` + `sub_588ED2`)
    const stockSmart = buildShopCatalogSmartStream(
      [
        {
          stockSn: 2001,
          kind: 2,
          name: "海盜帽",
          tab: 2,
          subtab: 1,
          itemId: 2001,
          qtyOrDays: 1,
          desc: "帥氣海盜帽",
          priceLucci: 3500,
          priceCash: 0,
          payType: 1,
          saleFlags: 1,
        },
        {
          stockSn: 3001,
          kind: 3,
          name: "水球造型",
          tab: 3,
          subtab: 2,
          itemId: 3001,
          qtyOrDays: 1,
          desc: "特效水球",
          priceLucci: 0,
          priceCash: 45,
          payType: 2,
          saleFlags: 1,
        },
      ],
      true,
    );
    const parsedStock = readShopCatalogSmartStream(stockSmart);
    expect(parsedStock.length).toBe(2);
    expect(parsedStock[0]!.name).toBe("海盜帽");
    expect(parsedStock[0]!.priceLucci).toBe(3500);
    expect(parsedStock[1]!.name).toBe("水球造型");
    expect(parsedStock[1]!.priceCash).toBe(45);
    expect(parsedStock[1]!.payType).toBe(2);

    // multisvr.ssd + channel2_??.ssd SmartStream roundtrip
    const multiSmart = buildMultiSvrSmartStream(
      [{ name: "Taiwan", desc: "BnB TW v22", attr: 0 }],
      [{ ipNet: ipv4ToUint32Net("127.0.0.1"), port: 27010, groupIdx: 0 }],
      0,
    );
    const parsedMulti = readMultiSvrSmartStream(multiSmart);
    expect(parsedMulti.groups[0]!.name).toBe("Taiwan");
    expect(parsedMulti.servers[0]!.port).toBe(27010);

    const multiSsi1 = buildMultiSvrSsi1File({ serverGroupName: "TW-BnB-v22", publicIp: "127.0.0.1", loginPort: 3838 });
    const parsedSsi1Multi = readMultiSvrSmartStream(parseSsi1File(multiSsi1).smartStream);
    expect(parsedSsi1Multi.groups[0]!.name).toBe("TW-BnB-v22");
    expect(parsedSsi1Multi.servers[0]!.ipNet).toBe(ipv4ToUint32Net("127.0.0.1"));
    expect(parsedSsi1Multi.servers[0]!.port).toBe(3838);

    const chSmart = buildChannelListSmartStream([
      {
        name: "自由頻道 1",
        maxUsers: 200,
        channelKind: 2,
        chType: 10,
        communityTag: 0,
        restrictionFlags: 0,
        tabIndex: 0,
        minGrade: 0,
        maxGrade: 250,
        minLevel: 0,
        maxLevel: 250,
      },
    ]);
    const parsedCh = readChannelListSmartStream(chSmart);
    expect(parsedCh.length).toBe(1);
    expect(parsedCh[0]!.name).toBe("自由頻道 1");
    expect(parsedCh[0]!.maxUsers).toBe(200);
    expect(parsedCh[0]!.channelKind).toBe(2);
    expect(parsedCh[0]!.chType).toBe(10);
    expect(parsedCh[0]!.tabIndex).toBe(0);
    expect(parsedCh[0]!.maxLevel).toBe(250);

    // Fx.idx Map/* extraction (`0x719CAB30`)
    const fxMaps = loadFxIdxMaps();
    expect(fxMaps.length).toBe(319);
    expect(resolveTwMapPath(0, fxMaps)).toBe("Bonus01");
    expect(resolveTwMapPath(18, fxMaps)).toBe("Camp01");
    expect(resolveTwMapPath(269, fxMaps)).toBe("Patrit01");
    expect(resolveTwMapPath(302, fxMaps)).toBe("Village10");
    expect(resolveTwMapPath(302, [])).toBe("Village10");
  });

  test("Missing Fx assets use the documented map and spawn-count fallbacks", () => {
    const dir = mkdtempSync(join(tmpdir(), "bnb-missing-fx-"));
    try {
      const missingIdx = join(dir, "Fx.idx");
      const missingIdd = join(dir, "Fx.idd");
      const maps = loadFxIdxMaps(missingIdx);
      const data = loadFxGameData(missingIdx, missingIdd);
      expect(maps).toEqual([]);
      expect(data).toBeNull();
      expect(resolveTwMapPath(0, maps)).toBe("Bonus01");
      expect(resolveTwMapPath(65_535, maps)).toBe("Village10");
      expect(getMapSpawnCount(data, "Village10")).toBe(8);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Shared CA.exe structs & MTUDP relay frames serialize/deserialize accurately", () => {
    const now = 1_760_000_000_000;
    const ole = unixMsToOleDate(now);
    expect(Math.abs(oleDateToUnixMs(ole) - now)).toBeLessThan(1);

    const w = new PacketWriter(3);
    writePlayerPacket(w, {
      charId: "p1",
      charType: 3,
      charColor: 2,
      level: 15,
      rankFlag: 1,
      wins: 10,
      draws: 2,
      losses: 3,
      exp: 4500,
      genderOrFlags: 0,
      guildUnk: 7,
      equip1: 2001,
      equip2: 0,
      equip3: 0,
    });
    writeSetPlayerPacket(
      w,
      {
        slot: 0,
        userSn: 42,
        hasExt: 1,
        localIdx: 0,
        slotState: 1,
        unk: 0,
        extVal: 9,
        avatar3b: { open: true, isHost: false, readyOrStateBit: 1, rawByte0: 0x04, charId: 3, colorId: 2 },
        player: {
          charId: "p1",
          charType: 3,
          charColor: 2,
          level: 15,
          rankFlag: 1,
          wins: 10,
          draws: 2,
          losses: 3,
          exp: 4500,
          genderOrFlags: 0,
          guildUnk: 7,
          equip1: 2001,
          equip2: 0,
          equip3: 0,
        },
        guildId: 7,
        coupleFlag: 1,
        coupleNick: "情侶",
        coupleVal: 88,
      },
      true,
    );
    writeSlotAccessoryPacket(w, {
      equips: [{ partSlot: 1, itemId: 2001 }],
      stocks: [{ a: 1, b: 2, c: 3 }],
      f1: 1,
      f2: 2,
      f3: 3,
      val33: 33,
      extras: [{ a: 7, b: 8, c: 9 }],
    });
    writeRoomInfo(w, {
      roomSn: 1001,
      title: "房間A",
      mode: 1,
      mapSub: 0,
      stateFlag: 0,
      mapId: 12,
      curPlayers: 2,
      maxPlayers: 8,
      hasPw: 1,
      ruleFlags: 0x0f,
      itemMode: 1,
    });
    // RoomDelta tests the subtle 0x20 (mode) BEFORE 0x10 (title) order!
    writeRoomDelta(w, {
      roomSn: 1001,
      curPlayers: 3,
      title: "新房名",
      mode: 5,
    });
    writeInventoryItem(w, {
      itemId: 2001,
      partSlot: 1,
      itemSn: 55,
      meta: "海盜帽",
      expiresAtMs: now,
      qtyOrUses: 1,
      equipFlag: 1,
    });

    const r = new PacketReader(w.toUint8Array(), 3);
    expect(readPlayerPacket(r).charId).toBe("p1");
    const sp = readSetPlayerPacket(r, true);
    expect(sp.extVal).toBe(9);
    expect(sp.coupleNick).toBe("情侶");
    expect(sp.avatar3b.open).toBe(true);
    expect(sp.avatar3b.isHost).toBe(false);
    expect(sp.avatar3b.readyOrStateBit).toBe(1);
    expect(sp.avatar3b.rawByte0).toBe(0x04);
    expect(Array.from(encodeSlotAvatar3B({ open: false, isHost: true, readyOrStateBit: 0, rawByte0: 0, charId: 5, colorId: 3 }))).toEqual([
      0x03, 5, 3,
    ]);
    expect(decodeSlotAvatar3B(new Uint8Array([0x02, 5, 3]))).toEqual({
      open: true,
      isHost: true,
      readyOrStateBit: 0,
      rawByte0: 0x02,
      charId: 5,
      colorId: 3,
    });
    const acc = readSlotAccessoryPacket(r);
    expect(acc.equips[0]!.itemId).toBe(2001);
    expect(readRoomInfo(r).title).toBe("房間A");
    const delta = readRoomDelta(r);
    expect(delta.mode).toBe(5);
    expect(delta.title).toBe("新房名");
    const item = readInventoryItem(r);
    expect(item.itemId).toBe(2001);
    expect(item.partSlot).toBe(1);
    expect(item.itemSn).toBe(55);
    expect(item.meta).toBe("海盜帽");
    expect(r.remaining).toBe(0);

    // MTUDP probe exact wire bytes check: req [03 00 05 A6], resp [03 00 02 B3]
    const probeWire = encodeMtudpFrames([MTUDP_PROBE_REQUEST]);
    expect(Array.from(probeWire)).toEqual([0x03, 0x00, 0x05, 0xa6]);
    expect(decodeMtudpFrames(probeWire)[0]).toEqual(MTUDP_PROBE_REQUEST);

    const replyWire = encodeMtudpFrames([MTUDP_PROBE_RESPONSE]);
    expect(Array.from(replyWire)).toEqual([0x03, 0x00, 0x02, 0xb3]);
    expect(decodeMtudpFrames(replyWire)[0]).toEqual(MTUDP_PROBE_RESPONSE);

    const batchedFrames = encodeMtudpFrames(Array.from({ length: 65 }, () => new Uint8Array([0x04])));
    expect(decodeMtudpFrames(batchedFrames)).toHaveLength(65);
    expect(decodeMtudpFrames(batchedFrames, 65)).toHaveLength(65);
    expect(() => decodeMtudpFrames(batchedFrames, 64)).toThrow("frame limit");

    const relayed = wrapMtudpRelay(0x7f000001, 27030, new Uint8Array([1, 2, 3]));
    const unwrapped = unwrapMtudpRelay(relayed);
    expect(unwrapped.dstIp).toBe(0x7f000001);
    expect(unwrapped.dstPort).toBe(27030);
    expect(Array.from(unwrapped.innerPayload)).toEqual([1, 2, 3]);
  });

  test("Typed S2C 70/183 keep raw little-endian integers and enforce Timebomb holder payloads", () => {
    const char = {
      sn: 1,
      account_id: 1,
      slot: 0,
      char_id: "wireUser",
      nick: "WireNick",
      gender: 1,
      char_type: 1,
      char_color: 0,
      lucci: 0,
      exp: 0x12345678,
      level: 10,
      rank_flag: 1,
      wins: 0x01020304,
      draws: 0x11223344,
      losses: 0x55667788,
      guild_id: 0x12345678,
      equip_1: 0,
      equip_2: 0,
      equip_3: 0,
      title: "",
      real_name: "Wire Real Name",
      intro: "Wire intro",
      profile_comment: "Wire comment",
      profile_public: 1,
    };
    const s70 = new PacketReader(
      buildS2C70UserInfo(true, char, "Wire Guild", null, { isSelf: false }).toUint8Array(),
      3,
    );
    expect(s70.u16()).toBe(S2C_OP.USER_INFO_RESULT);
    // `sub_436747 -> sub_697640` decodes generic buffers, so these raw LE dwords are degree-masked on wire.
    const statusAndSelfWire = s70.raw(8);
    expect(Array.from(statusAndSelfWire)).toEqual([0x96, 0xca, 0x53, 0x94, 0x96, 0xca, 0x53, 0x95]);
    expect(Array.from(decodeBufferMasked(statusAndSelfWire))).toEqual([1, 0, 0, 0, 0, 0, 0, 0]);
    expect([s70.str(), s70.u8(), s70.str(), s70.str(), s70.u8()]).toEqual([
      "Wire Real Name",
      1,
      "Wire intro",
      "Wire comment",
      1,
    ]);

    const privatePeer = new PacketReader(
      buildS2C70UserInfo(true, { ...char, real_name: "Private Legal Name", profile_public: 0 }, "", null, {
        isSelf: false,
      }).toUint8Array(),
      3,
    );
    privatePeer.u16();
    privatePeer.u32LE();
    privatePeer.u32LE();
    expect([privatePeer.str(), privatePeer.u8(), privatePeer.str(), privatePeer.str(), privatePeer.u8()]).toEqual([
      "", // Private real name is not disclosed to another player.
      0,
      "",
      "",
      0,
    ]);

    // These five u32LE values are generic raw buffers: each 4-byte memory word is XOR-masked and written BE.
    const statWire = s70.raw(20);
    expect(Array.from(statWire)).toEqual([
      0x97, 0xc8, 0x50, 0x91, // wins
      0x87, 0xe8, 0x60, 0xd1, // draws
      0xc3, 0xac, 0x24, 0x1d, // losses
      0x84, 0xfe, 0x05, 0xed, // exp
      0x84, 0xfe, 0x09, 0xf5, // nextExp = exp + 1000
    ]);
    expect(Array.from(decodeBufferMasked(statWire))).toEqual([
      0x04, 0x03, 0x02, 0x01,
      0x44, 0x33, 0x22, 0x11,
      0x88, 0x77, 0x66, 0x55,
      0x78, 0x56, 0x34, 0x12,
      0x60, 0x5a, 0x34, 0x12,
    ]);

    const timebombVectors: Array<{ subType: number; holderSlot?: number; wire: number[] }> = [
      { subType: TIMEBOMB_SUB_OP.DETERMINING, wire: [0x96, 0xca, 0x53, 0x94] },
      {
        subType: TIMEBOMB_SUB_OP.SET_HOLDER_2,
        holderSlot: 2,
        wire: [0x96, 0xca, 0x53, 0x97, 0x96, 0xca, 0x53, 0x97],
      },
      {
        subType: TIMEBOMB_SUB_OP.PASS_HOLDER,
        holderSlot: 7,
        wire: [0x96, 0xca, 0x53, 0x96, 0x96, 0xca, 0x53, 0x92],
      },
      { subType: TIMEBOMB_SUB_OP.BLAST_EXPIRED, wire: [0x96, 0xca, 0x53, 0x91] },
    ];
    for (const vector of timebombVectors) {
      const packet = buildS2C183Timebomb(vector.subType, vector.holderSlot).toUint8Array();
      const r = new PacketReader(packet, 3);
      expect(r.u16()).toBe(S2C_OP.TIMEBOMB_STATE);
      expect(Array.from(packet.subarray(2))).toEqual(vector.wire);
      expect(r.u32LE()).toBe(vector.subType);
      if (vector.holderSlot !== undefined) expect(r.u32LE()).toBe(vector.holderSlot);
      expect(r.remaining).toBe(0);
    }
    expect(() => buildS2C183Timebomb(TIMEBOMB_SUB_OP.SET_HOLDER_2)).toThrow(/requires holderSlot/);
    expect(() => buildS2C183Timebomb(TIMEBOMB_SUB_OP.PASS_HOLDER)).toThrow(/requires holderSlot/);
  });

  test("GuildIcon .i16 24-bit RLE codec & IPv4 byte-order helpers roundtrip", () => {
    expect(ipv4ToUint32("127.0.0.1")).toBe(0x7f000001);
    expect(ipv4ToUint32("::ffff:127.0.0.1")).toBe(0x7f000001);
    expect(ipv4ToUint32Net("127.0.0.1")).toBe(0x0100007f);
    expect(ipv4ToUint32Net("::ffff:10.20.30.40")).toBe(ipv4ToUint32Net("10.20.30.40"));
    expect(uint32ToIpv4(0x7f000001)).toBe("127.0.0.1");
    expect(() => ipv4ToUint32("::1")).toThrow();
    expect(() => ipv4ToUint32("127abc.0.0.1")).toThrow();
    expect(() => ipv4ToUint32("127.0.0.1:27015")).toThrow(); // Malformed IPv4-with-port fixture; not a deployment default.
    expect(() => ipv4ToUint32("256.0.0.1")).toThrow();

    const i16 = buildGuildIconI16(7);
    const decoded = decodeGuildIconI16(i16);
    expect(decoded.frameCount).toBe(1);
    expect(decoded.width).toBe(16);
    expect(decoded.height).toBe(16);
    expect(decoded.pixels.length).toBe(16 * 16 * 4);
    // Corner pixel (0,0) is transparent colorkey skip; center pixel (8,8) is opaque emblem
    expect(decoded.pixels[3]).toBe(0);
    const centerIdx = (8 * 16 + 8) * 4;
    expect(decoded.pixels[centerIdx + 3]).toBe(255);
  });

  test("Admin API requires a 32-character token beyond loopback", () => {
    const loopbackConfig = { adminPort: 8080, adminToken: "", bindHost: "127.0.0.1" };
    const publicConfig = { adminPort: 8080, adminToken: "", bindHost: "0.0.0.0" };
    expect(isLoopbackBindHost("127.0.0.1")).toBe(true);
    expect(isLoopbackBindHost("[::1]")).toBe(true);
    expect(isLoopbackBindHost("localhost")).toBe(true);
    expect(isLoopbackBindHost("0.0.0.0")).toBe(false);
    expect(() => assertAdminAccessConfig(loopbackConfig)).not.toThrow();
    expect(() => assertAdminAccessConfig({ ...publicConfig, adminToken: "gm-secret" })).toThrow("32");
    expect(() => assertAdminAccessConfig({ ...publicConfig, adminToken: "x".repeat(31) })).toThrow("32");
    expect(() => assertAdminAccessConfig({ ...publicConfig, adminToken: `${"x".repeat(15)} ${"x".repeat(16)}` })).toThrow("32");
    expect(() => assertAdminAccessConfig({ ...publicConfig, adminToken: `${"x".repeat(31)}!` })).toThrow("valid Bearer-token");
    expect(() => assertAdminAccessConfig({ ...publicConfig, adminToken: "x".repeat(32) })).not.toThrow();
    expect(() => assertAdminAccessConfig({ ...publicConfig, adminToken: "x".repeat(32), adminPort: -1 })).not.toThrow();
    // Zero-config: no token on a public bind is allowed; the admin is then loopback-only (see resolveAdminBindHost).
    expect(() => assertAdminAccessConfig(publicConfig)).not.toThrow();
    expect(resolveAdminBindHost(publicConfig)).toBe("127.0.0.1");
    expect(resolveAdminBindHost(loopbackConfig)).toBe("127.0.0.1");
    expect(resolveAdminBindHost({ bindHost: "0.0.0.0", adminToken: "x".repeat(32) })).toBe("0.0.0.0");
    expect(resolveAdminBindHost({ bindHost: "10.0.0.5", adminToken: "   " })).toBe("127.0.0.1");
    expect(resolveAdminBindHost({ bindHost: "127.0.0.1", adminToken: "x".repeat(32) })).toBe("127.0.0.1");
  });

  test("Admin HTML client script parses and escapes API-derived values before HTML rendering", () => {
    const script = /<script>([\s\S]*?)<\/script>/.exec(ADMIN_HTML)?.[1];
    expect(script).toBeTruthy();
    expect(() => new Function(script ?? "")).not.toThrow();
    expect(script?.match(/\.innerHTML\s*=/g)?.length).toBe(12);
    for (const escapedBinding of [
      "esc(rule.coupon_item_id)",
      "esc(rule.reward_item_id)",
      "esc(rule.reward_qty)",
      "esc(rule.period_days)",
      "esc(l)",
      "esc(v)",
      "esc(p.nick)",
      "esc(p.charId)",
      "esc(p.level)",
      "esc(p.lucci)",
      "esc(p.roomSn??'大廳')",
      "esc(p.lastPingRttMs)",
      "esc(uname)",
      "esc(rm.roomSn)",
      "esc(rm.title)",
      "esc(MODE_NAMES[rm.mode] ?? ('mode='+rm.mode))",
      "esc(rm.curPlayers)",
      "esc(rm.maxPlayers)",
      "esc(rm.mapId)",
      "esc(p2pCnt)",
      "esc(timingStr)",
      "esc(s.lastDesyncReport.code)",
      "esc(s.crashDumpBytes)",
      "esc(s.sessionId)",
      "esc(s.charId||'-')",
      "esc(s.accountUsername||'-')",
      "esc(s.role)",
      "esc(s.stage)",
      "esc(s.lastPingRttMs)",
      "esc(s.lastTelemetry332??'-')",
      "esc(s.lastTelemetry333??'-')",
      "esc(tgt)",
      "esc(fmtTime(rp.created_at))",
      "esc(rp.reporter_char_sn)",
      "esc(rp.target_id)",
      "esc(rp.action_code)",
      "esc(rp.period_days)",
      "esc(rp.reason)",
      "esc(fmtTime(w.atMs))",
      "esc((w.username||'-')+' / '+(w.charId||'-'))",
      "esc(w.severity)",
      "esc(w.message)",
      "esc(it.item_id)",
      "esc(it.name)",
      "esc(it.price_lucci)",
      "esc(it.price_cash)",
      "esc(it.period_days)",
      "esc(c.code)",
      "esc(c.reward_item_id||'-')",
      "esc(c.reward_lucci)",
      "esc(c.reward_cash)",
      "esc(c.uses)",
      "esc(c.max_uses)",
      "esc(g.id)",
      "esc(g.name)",
      "esc(g.icon_ver)",
      "esc(a.username)",
      "esc(a.cash)",
      "esc(m.id)",
      "esc(m.map_id)",
      "esc(m.win_team)",
      "esc(m.duration_ms)",
      "esc(m.players_json)",
    ]) {
      expect(script).toContain(escapedBinding);
    }
    expect(script).toContain("el.textContent = JSON.stringify(j, null, 2)");
    expect(script).toContain('data-challenge="ping" onclick="pingSession(this.dataset.tgt,this.dataset.challenge)"');
    expect(script).toContain('data-challenge="all" onclick="pingSession(this.dataset.tgt,this.dataset.challenge)"');
    expect(script).toContain("Ping + telemetry (265 + 281-284)");
  });

  test("Default TCP/UDP ports and multisvr match the CA.exe login default", () => {
    const portEnvNames = [
      "BNB_LOGIN_PORT",
      "BNB_GAME_PORT",
      "BNB_SHOP_PORT",
      "BNB_GUILD_ICON_PORT",
      "BNB_UDP_PROBE_PORT",
      "BNB_UDP_RELAY_PORT",
      "BNB_ADMIN_PORT",
    ];
    const previous = new Map<string, string | undefined>(portEnvNames.map((name) => [name, process.env[name]]));
    try {
      for (const name of portEnvNames) delete process.env[name];
      const config = loadConfig();
      expect(config.loginPort).toBe(3838);
      expect(config.udpProbePort).toBe(3839);
      expect(config.gamePort).toBe(27020);
      expect(config.udpRelayPort).toBe(27021);
      expect(config.shopPort).toBe(27025);
      expect(config.guildIconPort).toBe(27026);
      expect(config.adminPort).toBe(8080);

      const multiSsi1 = buildMultiSvrSsi1File({
        serverGroupName: config.serverGroupName,
        publicIp: config.publicIp,
        loginPort: config.loginPort,
      });
      const parsed = readMultiSvrSmartStream(parseSsi1File(multiSsi1).smartStream);
      expect(parsed.servers[0]!.port).toBe(config.loginPort);
    } finally {
      for (const [name, value] of previous) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
  });

  test("Security, retention, and economy env values load with documented defaults and reject bad input", () => {
    const names = [
      "BNB_MAX_TCP_SESSIONS_PER_IP",
      "BNB_ADMIN_TLS_CERT_FILE",
      "BNB_ADMIN_TLS_KEY_FILE",
      "BNB_MEMO_RETENTION_DAYS",
      "BNB_REPORT_RETENTION_DAYS",
      "BNB_MATCH_HISTORY_RETENTION_DAYS",
      "BNB_ADMIN_AUDIT_RETENTION_DAYS",
      "BNB_FIELD_ENCRYPTION_KEY",
      "BNB_MAX_LUCCI",
      "BNB_STARTER_CASH",
      "BNB_STARTER_LUCCI",
      "BNB_CASH_TO_LUCCI_RATE",
      "BNB_NO_TOKEN_DRAW_LUCCI",
      "BNB_SELL_PRICE_FLOOR",
      "BNB_SELL_PRICE_FALLBACK",
      "BNB_EXP_PER_LEVEL",
      "BNB_MATCH_REWARDS",
      "BNB_MATCH_RETURN_DELAY_MS",
      "BNB_VOTE_KICK_TIMEOUT_MS",
      "BNB_ROUND_TIME_SEC",
      "BNB_SUDDEN_DEATH_SEC",
      "BNB_TIMEBOMB_FUSE_MS",
      "BNB_HOST_IDLE_WARN_MS",
      "BNB_HOST_IDLE_GRACE_MS",
    ];
    const previous = new Map<string, string | undefined>(names.map((name) => [name, process.env[name]]));
    try {
      for (const name of names) delete process.env[name];
      const defaults = loadConfig();
      expect(defaults.maxTcpSessionsPerIp).toBe(256);
      expect(defaults.adminTlsCertFile).toBe("");
      expect(defaults.adminTlsKeyFile).toBe("");
      expect([defaults.memoRetentionDays, defaults.reportRetentionDays, defaults.matchHistoryRetentionDays, defaults.adminAuditRetentionDays]).toEqual([0, 0, 0, 0]);
      expect(defaults.fieldEncryptionKey).toBe("");
      expect(defaults.economy).toEqual(DEFAULT_ECONOMY_POLICY);
      expect(defaults.roomTimers).toEqual({
        matchReturnDelayMs: 3_500,
        voteKickTimeoutMs: 15_000,
        roundTimeSec: 180,
        suddenDeathSec: 150,
        timebombFuseMs: 5_000,
        hostIdleWarnDelayMs: 45_000,
        hostIdleGraceMs: 15_000,
      });

      const key = "ab".repeat(32);
      process.env.BNB_MAX_TCP_SESSIONS_PER_IP = "7";
      process.env.BNB_MEMO_RETENTION_DAYS = "30";
      process.env.BNB_ADMIN_AUDIT_RETENTION_DAYS = "90";
      process.env.BNB_FIELD_ENCRYPTION_KEY = key;
      process.env.BNB_MAX_LUCCI = "5000000";
      process.env.BNB_MATCH_REWARDS = "1,2,3,4,5,6";
      process.env.BNB_ROUND_TIME_SEC = "0";
      const configured = loadConfig();
      expect(configured.maxTcpSessionsPerIp).toBe(7);
      expect(configured.memoRetentionDays).toBe(30);
      expect(configured.adminAuditRetentionDays).toBe(90);
      expect(configured.fieldEncryptionKey).toBe(key);
      expect(configured.economy.maxLucci).toBe(5_000_000);
      expect(configured.economy.matchRewards).toEqual({ winLucci: 1, drawLucci: 2, lossLucci: 3, winExp: 4, drawExp: 5, lossExp: 6 });
      expect(configured.roomTimers.roundTimeSec).toBe(0);

      process.env.BNB_FIELD_ENCRYPTION_KEY = "not-hex";
      expect(() => loadConfig()).toThrow();
      process.env.BNB_FIELD_ENCRYPTION_KEY = "";
      process.env.BNB_ADMIN_AUDIT_RETENTION_DAYS = "3651";
      expect(() => loadConfig()).toThrow("BNB_ADMIN_AUDIT_RETENTION_DAYS");
      process.env.BNB_ADMIN_AUDIT_RETENTION_DAYS = "0";
      process.env.BNB_ADMIN_TLS_CERT_FILE = "/tmp/only-cert.pem";
      expect(() => assertAdminTlsConfig(loadConfig())).toThrow("BNB_ADMIN_TLS_CERT_FILE and BNB_ADMIN_TLS_KEY_FILE");
    } finally {
      for (const [name, value] of previous) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
  });

  test("Boolean and channel configuration env values are strict and fit their wire ranges", () => {
    const configEnvNames = [
      "BNB_REGISTRATION_ENABLED",
      "BNB_AUTO_REGISTER",
      "BNB_EMIT_MULTISVR",
      "BNB_SINGLE_SHOP",
      "BNB_CHANNEL_TYPE",
      "BNB_SEED_DEV_DATA",
    ];
    const previous = new Map<string, string | undefined>(configEnvNames.map((name) => [name, process.env[name]]));
    try {
      for (const name of configEnvNames) delete process.env[name];
      const defaults = loadConfig();
      expect([
        defaults.registrationEnabled,
        defaults.autoRegister,
        defaults.emitMultiSvr,
        defaults.singleServerShopMode,
        defaults.channelType,
        defaults.seedDevelopmentData,
      ]).toEqual([true, true, true, true, 10, false]);

      process.env.BNB_REGISTRATION_ENABLED = "false";
      process.env.BNB_AUTO_REGISTER = "true";
      process.env.BNB_EMIT_MULTISVR = "true";
      const registrationDisabled = loadConfig();
      expect([
        registrationDisabled.registrationEnabled,
        registrationDisabled.autoRegister,
        registrationDisabled.emitMultiSvr,
      ]).toEqual([false, false, true]);

      process.env.BNB_REGISTRATION_ENABLED = "true";
      process.env.BNB_AUTO_REGISTER = "false";
      process.env.BNB_SINGLE_SHOP = "true";
      process.env.BNB_CHANNEL_TYPE = "255";
      process.env.BNB_SEED_DEV_DATA = "true";
      const configured = loadConfig();
      expect([
        configured.registrationEnabled,
        configured.autoRegister,
        configured.emitMultiSvr,
        configured.singleServerShopMode,
        configured.channelType,
        configured.seedDevelopmentData,
      ]).toEqual([true, false, true, true, 255, true]);

      for (const [name, invalid] of [
        ["BNB_REGISTRATION_ENABLED", "False"],
        ["BNB_AUTO_REGISTER", "no"],
        ["BNB_AUTO_REGISTER", "False"],
        ["BNB_EMIT_MULTISVR", "1"],
        ["BNB_EMIT_MULTISVR", " false "],
        ["BNB_SINGLE_SHOP", "1"],
        ["BNB_SINGLE_SHOP", " false "],
        ["BNB_SEED_DEV_DATA", "False"],
      ] as const) {
        process.env.BNB_REGISTRATION_ENABLED = "true";
        process.env.BNB_AUTO_REGISTER = "true";
        process.env.BNB_EMIT_MULTISVR = "false";
        process.env.BNB_SINGLE_SHOP = "false";
        process.env.BNB_SEED_DEV_DATA = "false";
        process.env[name] = invalid;
        expect(() => loadConfig()).toThrow(`Invalid boolean in ${name}`);
      }

      process.env.BNB_REGISTRATION_ENABLED = "false";
      process.env.BNB_AUTO_REGISTER = "invalid";
      expect(() => loadConfig()).toThrow("Invalid boolean in BNB_AUTO_REGISTER");

      delete process.env.BNB_REGISTRATION_ENABLED;
      delete process.env.BNB_AUTO_REGISTER;
      delete process.env.BNB_EMIT_MULTISVR;
      delete process.env.BNB_SINGLE_SHOP;
      for (const invalid of ["-1", "256", "1.5", "not-a-number"]) {
        process.env.BNB_CHANNEL_TYPE = invalid;
        expect(() => loadConfig()).toThrow("BNB_CHANNEL_TYPE");
      }
      process.env.BNB_CHANNEL_TYPE = "10";
      expect(() => loadConfig({ channelType: 256 })).toThrow("BNB_CHANNEL_TYPE");
      expect(() => loadConfig({ maxPlayersPerChannel: 0 })).toThrow("maxPlayersPerChannel");
      expect(() => loadConfig({ maxPlayersPerChannel: 65_536 })).toThrow("maxPlayersPerChannel");
    } finally {
      for (const [name, value] of previous) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
  });

  test("Password hash work factor is configurable and bounded for the target runtime", () => {
    const previous = process.env.BNB_PASSWORD_HASH_COST;
    try {
      delete process.env.BNB_PASSWORD_HASH_COST;
      expect(loadConfig().passwordHashCost).toBe(DEFAULT_PASSWORD_HASH_COST);
      for (const cost of [10, 12, 15]) {
        process.env.BNB_PASSWORD_HASH_COST = String(cost);
        expect(loadConfig().passwordHashCost).toBe(cost);
      }
      for (const invalid of ["9", "16", "10.5", "NaN", "true"]) {
        process.env.BNB_PASSWORD_HASH_COST = invalid;
        expect(() => loadConfig()).toThrow("BNB_PASSWORD_HASH_COST");
      }
      expect(() => loadConfig({ passwordHashCost: 9 })).toThrow("BNB_PASSWORD_HASH_COST");
      expect(() => loadConfig({ passwordHashCost: 16 })).toThrow("BNB_PASSWORD_HASH_COST");
    } finally {
      if (previous === undefined) delete process.env.BNB_PASSWORD_HASH_COST;
      else process.env.BNB_PASSWORD_HASH_COST = previous;
    }
  });

  test("Per-IP TCP cap, admin TLS pair, and record-retention windows are bounded and fail closed", () => {
    const envNames = [
      "BNB_MAX_TCP_SESSIONS_PER_IP",
      "BNB_ADMIN_TLS_CERT_FILE",
      "BNB_ADMIN_TLS_KEY_FILE",
      "BNB_MEMO_RETENTION_DAYS",
      "BNB_REPORT_RETENTION_DAYS",
      "BNB_MATCH_HISTORY_RETENTION_DAYS",
    ];
    const previous = envNames.map((name) => [name, process.env[name]] as const);
    try {
      for (const name of envNames) delete process.env[name];
      const defaults = loadConfig();
      expect(defaults.maxTcpSessionsPerIp).toBe(256);
      expect(defaults.adminTlsCertFile).toBe("");
      expect(defaults.adminTlsKeyFile).toBe("");
      expect([defaults.memoRetentionDays, defaults.reportRetentionDays, defaults.matchHistoryRetentionDays]).toEqual([
        0, 0, 0,
      ]);

      process.env.BNB_MAX_TCP_SESSIONS_PER_IP = "0";
      expect(loadConfig().maxTcpSessionsPerIp).toBe(0);
      process.env.BNB_MAX_TCP_SESSIONS_PER_IP = "65536";
      expect(() => loadConfig()).toThrow("BNB_MAX_TCP_SESSIONS_PER_IP");
      delete process.env.BNB_MAX_TCP_SESSIONS_PER_IP;

      process.env.BNB_MEMO_RETENTION_DAYS = "3651";
      expect(() => loadConfig()).toThrow("BNB_MEMO_RETENTION_DAYS");
      process.env.BNB_MEMO_RETENTION_DAYS = "30";
      expect(loadConfig().memoRetentionDays).toBe(30);
      delete process.env.BNB_MEMO_RETENTION_DAYS;

      process.env.BNB_ADMIN_TLS_CERT_FILE = "/tmp/cert.pem";
      expect(loadConfig().adminTlsCertFile).toBe("/tmp/cert.pem");
      expect(() => assertAdminTlsConfig(loadConfig())).toThrow("must be set together");
      delete process.env.BNB_ADMIN_TLS_CERT_FILE;
    } finally {
      for (const [name, value] of previous) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
  });

  test("Process-wide TCP resource policies have bounded configurable defaults", () => {
    const previousSessions = process.env.BNB_MAX_TCP_SESSIONS;
    const previousQueuedBytes = process.env.BNB_MAX_TCP_QUEUED_BYTES;
    try {
      delete process.env.BNB_MAX_TCP_SESSIONS;
      delete process.env.BNB_MAX_TCP_QUEUED_BYTES;
      expect([loadConfig().maxTcpSessions, loadConfig().maxTcpQueuedBytes]).toEqual([
        DEFAULT_MAX_TCP_SESSIONS,
        DEFAULT_MAX_TCP_QUEUED_BYTES,
      ]);

      process.env.BNB_MAX_TCP_SESSIONS = "12";
      process.env.BNB_MAX_TCP_QUEUED_BYTES = "0";
      expect([loadConfig().maxTcpSessions, loadConfig().maxTcpQueuedBytes]).toEqual([12, 0]);
      expect(loadConfig({ maxTcpSessions: 7, maxTcpQueuedBytes: 4096 })).toMatchObject({
        maxTcpSessions: 7,
        maxTcpQueuedBytes: 4096,
      });

      for (const invalid of ["0", "65536", "1.5", "NaN"]) {
        process.env.BNB_MAX_TCP_SESSIONS = invalid;
        expect(() => loadConfig()).toThrow("BNB_MAX_TCP_SESSIONS");
      }
      process.env.BNB_MAX_TCP_SESSIONS = "12";
      for (const invalid of ["-1", "1073741825", "1.5", "NaN"]) {
        process.env.BNB_MAX_TCP_QUEUED_BYTES = invalid;
        expect(() => loadConfig()).toThrow("BNB_MAX_TCP_QUEUED_BYTES");
      }
    } finally {
      if (previousSessions === undefined) delete process.env.BNB_MAX_TCP_SESSIONS;
      else process.env.BNB_MAX_TCP_SESSIONS = previousSessions;
      if (previousQueuedBytes === undefined) delete process.env.BNB_MAX_TCP_QUEUED_BYTES;
      else process.env.BNB_MAX_TCP_QUEUED_BYTES = previousQueuedBytes;
    }
  });

  test("README and .env.example cover every runtime BNB_* environment variable", () => {
    const sourceFiles = [readFileSync("server/src/config.ts", "utf8"), readFileSync("server/src/index.ts", "utf8")];
    const runtimeEnvNames = new Set(
      sourceFiles.flatMap((source) => Array.from(source.matchAll(/\bBNB_[A-Z0-9_]+\b/g), (match) => match[0])),
    );
    const readme = readFileSync("README.md", "utf8");
    const documentedEnvNames = new Set(
      Array.from(readme.matchAll(/^\| `(BNB_[A-Z0-9_]+)` \|/gm), (match) => match[1]!),
    );
    const envExample = readFileSync("server/.env.example", "utf8");
    const exampleEnvNames = new Set(
      Array.from(envExample.matchAll(/^\s*#?\s*(BNB_[A-Z0-9_]+)\s*=/gm), (match) => match[1]!),
    );

    expect([...runtimeEnvNames].filter((name) => !documentedEnvNames.has(name)).sort()).toEqual([]);
    expect([...documentedEnvNames].filter((name) => !runtimeEnvNames.has(name)).sort()).toEqual([]);
    expect([...runtimeEnvNames].filter((name) => !exampleEnvNames.has(name)).sort()).toEqual([]);
    expect([...exampleEnvNames].filter((name) => !runtimeEnvNames.has(name)).sort()).toEqual([]);
  });

  test("README BNB_CHANNELS example parses and multi-channel tabs fail closed", () => {
    const previous = process.env.BNB_CHANNELS;
    try {
      const sample = /^BNB_CHANNELS='(.+)'$/m.exec(readFileSync("README.md", "utf8"));
      expect(sample).not.toBeNull();
      process.env.BNB_CHANNELS = sample![1]!;
      expect(loadConfig().channels).toEqual([
        { name: "自由頻道", chType: 18, maxUsers: 500, channelKind: 2, tabIndex: 0 },
        { name: "公會頻道", chType: 77, maxUsers: 200, channelKind: 2, tabIndex: 1 },
      ]);

      process.env.BNB_CHANNELS = JSON.stringify([
        { name: "主頻道", chType: 18 },
        { name: "副頻道", chType: 77 },
      ]);
      expect(() => loadConfig()).toThrow("explicit tabIndex");
    } finally {
      if (previous === undefined) delete process.env.BNB_CHANNELS;
      else process.env.BNB_CHANNELS = previous;
    }
  });

  test("Channel names are unique, representable and within the 31-byte CP950 wire limit", () => {
    const previousChannels = process.env.BNB_CHANNELS;
    const previousChannelName = process.env.BNB_CHANNEL_NAME;
    try {
      delete process.env.BNB_CHANNELS;
      delete process.env.BNB_CHANNEL_NAME;

      expect(loadConfig({ channelName: "A".repeat(31) }).channelName).toBe("A".repeat(31));
      expect(encodeCP950("頻".repeat(15)).byteLength).toBe(30);
      expect(loadConfig({ channelName: "頻".repeat(15) }).channelName).toBe("頻".repeat(15));
      expect(() => loadConfig({ channelName: "A".repeat(32) })).toThrow("at most 31 bytes");
      expect(() => loadConfig({ channelName: "頻".repeat(16) })).toThrow("at most 31 bytes");

      expect(() => loadConfig({ channelName: "自由🙂頻道" })).toThrow("not representable in CP950");
      expect(() =>
        loadConfig({
          channels: [
            { name: "Emoji😀", chType: 10, tabIndex: 0 },
            { name: "Emoji😁", chType: 11, tabIndex: 1 },
          ],
        }),
      ).toThrow("Duplicate channel name after CP950 encoding");
      expect(() =>
        loadConfig({
          channels: [
            { name: "same", chType: 10, tabIndex: 0 },
            { name: "same", chType: 11, tabIndex: 1 },
          ],
        }),
      ).toThrow("Duplicate channel name: same");
    } finally {
      if (previousChannels === undefined) delete process.env.BNB_CHANNELS;
      else process.env.BNB_CHANNELS = previousChannels;
      if (previousChannelName === undefined) delete process.env.BNB_CHANNEL_NAME;
      else process.env.BNB_CHANNEL_NAME = previousChannelName;
    }
  });

  test("QMark and Kart finish configuration stay fail-closed without explicit policy", () => {
    const configEnvNames = [
      "BNB_QMARK_ENABLED",
      "BNB_QMARK_TOKEN_ITEM_ID",
      "BNB_QMARK_REWARD_LUCCI",
      "BNB_KART_FINISH_LAP",
      "BNB_KART_MIN_PROGRESS_INTERVAL_MS",
      "BNB_IDLE_TIMEOUT_MS",
      "BNB_STAGE_CLEAR_RESPAWN_DELAY_MS",
      "BNB_SURVIVAL_RESPAWN_DELAY_MS",
    ];
    const previous = new Map<string, string | undefined>(configEnvNames.map((name) => [name, process.env[name]]));
    try {
      for (const name of configEnvNames) delete process.env[name];
      const defaults = loadConfig();
      expect([
        defaults.qmarkEnabled,
        defaults.qmarkTokenItemId,
        defaults.qmarkRewardLucci,
        defaults.kartFinishLap,
        defaults.kartMinProgressIntervalMs,
        defaults.stageClearRespawnDelayMs,
        defaults.survivalRespawnDelayMs,
      ]).toEqual([false, null, 2500, null, 1000, 3000, 1000]);

      expect(() => loadConfig({ qmarkEnabled: true })).toThrow("QMark requires an explicit token item ID");
      expect(() => loadConfig({ qmarkEnabled: true, qmarkTokenItemId: null })).toThrow(
        "QMark requires an explicit token item ID",
      );
      expect(() => loadConfig({ qmarkEnabled: true, qmarkTokenItemId: 0xffff_ffff, qmarkRewardLucci: 0 })).toThrow(
        "QMark requires an explicit token item ID and a positive reward",
      );
      // Parser-only sentinel for a non-null value; this does not assert or imply an official token ID.
      const explicitlyConfigured = loadConfig({ qmarkEnabled: true, qmarkTokenItemId: 0xffff_ffff, qmarkRewardLucci: 2500 });
      expect([explicitlyConfigured.qmarkEnabled, explicitlyConfigured.qmarkTokenItemId]).toEqual([true, 0xffff_ffff]);

      expect(() => loadConfig({ kartFinishLap: 0 })).toThrow("kartFinishLap must be null or an integer in 1..50");
      expect(() => loadConfig({ kartFinishLap: 51 })).toThrow("kartFinishLap must be null or an integer in 1..50");
      expect(loadConfig({ kartFinishLap: 4 }).kartFinishLap).toBe(4);

      expect(() => loadConfig({ kartMinProgressIntervalMs: 0 })).toThrow(/BNB_KART_MIN_PROGRESS_INTERVAL_MS.*expected 1\.\.2147483647/);
      expect(() => loadConfig({ idleSessionTimeoutMs: -1 })).toThrow(/BNB_IDLE_TIMEOUT_MS.*expected 0\.\.2147483647/);
      expect(() => loadConfig({ stageClearRespawnDelayMs: 2_147_483_648 })).toThrow(
        /BNB_STAGE_CLEAR_RESPAWN_DELAY_MS.*expected 0\.\.2147483647/,
      );
      expect(() => loadConfig({ survivalRespawnDelayMs: Number.NaN })).toThrow(/BNB_SURVIVAL_RESPAWN_DELAY_MS/);
      expect(
        loadConfig({ idleSessionTimeoutMs: 0, stageClearRespawnDelayMs: 0, survivalRespawnDelayMs: 0 }).idleSessionTimeoutMs,
      ).toBe(0);

      process.env.BNB_KART_MIN_PROGRESS_INTERVAL_MS = "0";
      expect(() => loadConfig()).toThrow(/BNB_KART_MIN_PROGRESS_INTERVAL_MS.*expected 1\.\.2147483647/);
      delete process.env.BNB_KART_MIN_PROGRESS_INTERVAL_MS;
    } finally {
      for (const [name, value] of previous) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
  });

  test("Derived UDP ports reject a TCP port whose plus-one value is out of range", () => {
    const probePort = process.env.BNB_UDP_PROBE_PORT;
    const relayPort = process.env.BNB_UDP_RELAY_PORT;
    try {
      delete process.env.BNB_UDP_PROBE_PORT;
      delete process.env.BNB_UDP_RELAY_PORT;
      expect(() => loadConfig({ loginPort: 65535 })).toThrow('Invalid port in BNB_UDP_PROBE_PORT: "65536"');
      expect(() => loadConfig({ gamePort: 65535 })).toThrow('Invalid port in BNB_UDP_RELAY_PORT: "65536"');
      expect(() => loadConfig({ loginPort: 65536 })).toThrow("Invalid port in BNB_LOGIN_PORT");
      expect(() => loadConfig({ loginPort: 65535, udpProbePort: 3839 })).toThrow(
        "CA.exe requires a valid BNB_LOGIN_PORT + 1 UDP port",
      );
      expect(() => loadConfig({ gamePort: 65535, udpRelayPort: 27021 })).toThrow(
        "CA.exe requires a valid BNB_GAME_PORT + 1 UDP port",
      );

      const ephemeral = loadConfig({ loginPort: 0, gamePort: 0 });
      expect([ephemeral.udpProbePort, ephemeral.udpRelayPort]).toEqual([0, 0]);
      const explicitUdp = loadConfig({ loginPort: 0, gamePort: 0, udpProbePort: 12345, udpRelayPort: 23456 });
      expect([explicitUdp.udpProbePort, explicitUdp.udpRelayPort]).toEqual([12345, 23456]);
    } finally {
      if (probePort === undefined) delete process.env.BNB_UDP_PROBE_PORT;
      else process.env.BNB_UDP_PROBE_PORT = probePort;
      if (relayPort === undefined) delete process.env.BNB_UDP_RELAY_PORT;
      else process.env.BNB_UDP_RELAY_PORT = relayPort;
    }
  });

  test("GameServer rejects duplicate TCP/UDP listener ports before binding", async () => {
    const captureStartError = async (server: GameServer): Promise<string> => {
      try {
        await server.start();
        return "";
      } catch (error) {
        return String(error);
      } finally {
        server.stop();
      }
    };

    const duplicateTcp = new GameServer({
      bindHost: "127.0.0.1",
      loginPort: 3838,
      gamePort: 3838,
      shopPort: 0,
      guildIconPort: 0,
      udpProbePort: 0,
      udpRelayPort: 0,
      adminPort: -1,
      dbPath: ":memory:",
    });
    expect(await captureStartError(duplicateTcp)).toContain(
      "Port conflict: TCP port 3838 is assigned to both loginPort and gamePort.",
    );

    const duplicateAdmin = new GameServer({
      bindHost: "127.0.0.1",
      loginPort: 3838,
      gamePort: 27020,
      shopPort: 27025,
      guildIconPort: 27026,
      adminPort: 27020,
      dbPath: ":memory:",
    });
    expect(await captureStartError(duplicateAdmin)).toContain(
      "Port conflict: TCP port 27020 is assigned to both gamePort and adminPort.",
    );

    const duplicateUdp = new GameServer({
      bindHost: "127.0.0.1",
      loginPort: 3838,
      gamePort: 27020,
      shopPort: 27025,
      guildIconPort: 27026,
      udpProbePort: 3839,
      udpRelayPort: 3839,
      adminPort: -1,
      dbPath: ":memory:",
    });
    expect(await captureStartError(duplicateUdp)).toContain(
      "Port conflict: UDP port 3839 is assigned to both udpProbePort and udpRelayPort.",
    );
  });

  test("UDP probe socket is released when the relay port cannot bind", () => {
    const storeUrl = new URL("../src/db/store.ts", import.meta.url).href;
    const roomsUrl = new URL("../src/server/rooms.ts", import.meta.url).href;
    const udpUrl = new URL("../src/server/udp.ts", import.meta.url).href;
    const childScript = `
      const { GameStore } = await import(${JSON.stringify(storeUrl)});
      const { RoomManager } = await import(${JSON.stringify(roomsUrl)});
      const { startUdpServers } = await import(${JSON.stringify(udpUrl)});
      const probeReservation = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
      const relayReservation = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
      const probePort = probeReservation.port;
      const relayPort = relayReservation.port;
      probeReservation.close();
      const store = new GameStore(":memory:");
      const rooms = new RoomManager(store, () => [], () => undefined);
      let relayBindFailed = false;
      try {
        await startUdpServers({ bindHost: "127.0.0.1", probePort, relayPort, getSessions: () => [], rooms });
      } catch {
        relayBindFailed = true;
      }
      let probePortCanRebind = false;
      try {
        const rebound = await Bun.udpSocket({ hostname: "127.0.0.1", port: probePort, socket: { data() {} } });
        probePortCanRebind = true;
        rebound.close();
      } catch {}
      relayReservation.close();
      store.close();
      console.log(JSON.stringify({ relayBindFailed, probePortCanRebind }));
      process.exit(0);
    `;
    const result = spawnSync(process.execPath, ["-e", childScript], {
      cwd: process.cwd(),
      encoding: "utf8",
      timeout: 5_000,
    });
    expect(result.error).toBeUndefined();
    expect(result.status).toBe(0);
    expect(JSON.parse(result.stdout.trim())).toEqual({ relayBindFailed: true, probePortCanRebind: true });
  });

  test("In-Game S2C 137..181 & GameResult S2C 148 exact CA.exe wire layouts", () => {
    // S2C 138 (`sub_4EC331`): plain and throw-flag (0x20) variants
    const w138a = buildS2C138BombPlace({
      slot: 1,
      tick: 12345,
      px: 2 * 40 + 20,
      py: 3 * 40 + 39,
      row: 3,
      col: 2,
      bombStyle: 4,
      flags: 0x01,
      bombId: 77,
      extra: 0,
      mode: 0,
    });
    const r138a = new PacketReader(w138a.toUint8Array(), 3);
    expect(r138a.u16()).toBe(138);
    expect(r138a.u8()).toBe(1);
    expect(r138a.u32()).toBe(12345);
    expect(r138a.u32()).toBe(100);
    expect(r138a.u32()).toBe(159);
    expect(r138a.u8()).toBe(3);
    expect(r138a.u8()).toBe(2);
    expect(r138a.u8()).toBe(4);
    expect(r138a.u8()).toBe(0x01);
    expect(r138a.u16()).toBe(77);
    expect(r138a.u16()).toBe(0);
    expect(r138a.u8()).toBe(0);
    expect(r138a.remaining).toBe(0);

    const w138b = buildS2C138BombPlace({
      slot: 0,
      tick: 99,
      px: 60,
      py: 79,
      row: 1,
      col: 1,
      bombStyle: 2,
      flags: 0x20,
      throwF1: 11,
      throwF2: 22,
      throwF3: 33,
      bombId: 88,
      extra: 555,
      mode: 0,
    });
    const r138b = new PacketReader(w138b.toUint8Array(), 3);
    r138b.u16();
    r138b.skip(16);
    expect(r138b.u8()).toBe(0x20);
    expect([r138b.u8(), r138b.u8(), r138b.u8()]).toEqual([11, 22, 33]);
    expect(r138b.u16()).toBe(88);
    expect(r138b.u16()).toBe(555);
    expect(r138b.u8()).toBe(0);
    expect(r138b.remaining).toBe(0);

    // S2C 139, 137, 140, 142, 145, 146, 154, 171, 181
    const r139 = new PacketReader(buildS2C139BombMove(2, 3, 77, 5, 6).toUint8Array(), 3);
    expect(r139.u16()).toBe(139);
    expect(r139.u8()).toBe(0x32);
    expect(r139.u16()).toBe(77);
    expect([r139.u8(), r139.u8()]).toEqual([5, 6]);
    expect(r139.remaining).toBe(0);

    const r137 = new PacketReader(buildS2C137BombExplode([{ bombId: 77, flag: 0, delayMs: 450 }]).toUint8Array(), 3);
    expect(r137.u16()).toBe(137);
    expect(r137.u8()).toBe(1);
    expect(r137.u16()).toBe(77);
    expect(r137.u8()).toBe(0);
    expect(r137.u32()).toBe(450);
    expect(r137.remaining).toBe(0);

    const r140 = new PacketReader(buildS2C140BombChain(1, 2, 3, 4, 5, 6).toUint8Array(), 3);
    expect(r140.u16()).toBe(140);
    expect([r140.u8(), r140.u8(), r140.u8(), r140.u8(), r140.u8(), r140.u8()]).toEqual([1, 2, 3, 4, 5, 6]);

    const r142 = new PacketReader(buildS2C142TileDestroy(1, 8, 9).toUint8Array(), 3);
    expect(r142.u16()).toBe(142);
    expect([r142.u8(), r142.u8(), r142.u8()]).toEqual([1, 8, 9]);

    const r145 = new PacketReader(buildS2C145Dart(0, 120, 200, 3, 99).toUint8Array(), 3);
    expect(r145.u16()).toBe(145);
    expect(r145.u8()).toBe(0);
    expect([r145.u16(), r145.u16(), r145.u8(), r145.u16()]).toEqual([120, 200, 3, 99]);

    const r146 = new PacketReader(buildS2C146KickBomb(2, 4, 7).toUint8Array(), 3);
    expect(r146.u16()).toBe(146);
    expect([r146.u8(), r146.u8(), r146.u8()]).toEqual([2, 4, 7]);

    const r154 = new PacketReader(buildS2C154BubblePop(4, 9, 2, 5).toUint8Array(), 3);
    expect(r154.u16()).toBe(154);
    expect([r154.u8(), r154.u8(), r154.u8()]).toEqual([4, 9, (2 << 4) | 5]);

    const r171 = new PacketReader(buildS2C171ItemThrow(1, 2, 7, 3, 4, 5, 6).toUint8Array(), 3);
    expect(r171.u16()).toBe(171);
    expect([r171.u8(), r171.u8(), r171.u8(), r171.u8(), r171.u8(), r171.u8()]).toEqual([
      (2 << 4) | 1,
      7,
      3,
      4,
      5,
      6,
    ]);

    const r181 = new PacketReader(buildS2C181SpawnItem(1, 9, 3, 8).toUint8Array(), 3);
    expect(r181.u16()).toBe(181);
    expect([r181.u8(), r181.u8(), r181.u8(), r181.u8()]).toEqual([1, 9, 3, 8]);

    // S2C 148 (`sub_4F2F8B` + `sub_455957`, TW `nation=8` feat 9=1)
    const w148 = buildS2C148MatchEnd(0, 0, [
      {
        slot: 0,
        type: 1,
        sn: 1001,
        outcome: 0,
        wp: 0,
        grade: 5,
        exp: 200,
        expBarPct: 640,
        guildPt: 10,
        bonusFlags: 0x40,
        expBonusCheck: 25,
        lucci: 300,
        niceBanner: 0,
      },
      {
        slot: 1,
        type: 1,
        sn: 1002,
        outcome: 2,
        wp: 0,
        grade: 3,
        exp: 50,
        expBarPct: 220,
        guildPt: 0,
        bonusFlags: 0,
        expBonusCheck: 0,
        lucci: 75,
        niceBanner: 0,
      },
      { slot: 2, type: 2 },
    ]);
    const r148 = new PacketReader(w148.toUint8Array(), 3);
    expect(r148.u16()).toBe(148);
    expect([r148.u8(), r148.u8(), r148.u8(), r148.u8(), r148.u8()]).toEqual([0, 0, 0, 0, 0]);
    for (let s = 0; s < 8; s++) {
      const t = r148.u8();
      if (s === 0 || s === 1) {
        expect(t).toBe(1);
        const sn = r148.u32();
        const outcome = r148.u8();
        r148.skip(3); // kills, saves, deaths are three individually masked u8 fields
        const wp = r148.i32();
        const grade = r148.u8();
        const exp = r148.i32();
        const bar1 = r148.u16();
        const bar2 = r148.u16();
        const guildPt = r148.u16();
        r148.u8(); // badge1
        r148.u8(); // tw feat 9
        const bonusFlags = r148.u16();
        const expBonusCheck = r148.u16();
        const lucci = r148.i32();
        if (s === 0) {
          expect([sn, outcome, wp, grade, exp, bar1, bar2, guildPt, bonusFlags, expBonusCheck, lucci]).toEqual([
            1001, 0, 0, 5, 200, 640, 640, 10, 0x40, 25, 300,
          ]);
        } else {
          expect([sn, outcome, wp, grade, exp, bar1, bar2, guildPt, bonusFlags, expBonusCheck, lucci]).toEqual([
            1002, 2, 0, 3, 50, 220, 220, 0, 0, 0, 75,
          ]);
        }
      } else if (s === 2) {
        expect(t).toBe(2);
        r148.skip(5); // AI result fields are typed u8/u16 values
      } else {
        expect(t).toBe(0);
      }
    }
    expect([r148.u8(), r148.u8()]).toEqual([0, 0]);
    expect(r148.remaining).toBe(0);

    // S2C 103 (`sub_4B789B` / `sub_4D4154`): strictly 6 bytes (u8 slot, u32 sn, u8 isBan)
    const { buildS2C103SlotLeave, buildS2C113MatchStart } =
      require("../src/server/packets.ts") as typeof import("../src/server/packets.ts");
    const r103 = new PacketReader(buildS2C103SlotLeave(0, 1001, 0).toUint8Array(), 3);
    expect(r103.u16()).toBe(103);
    expect([r103.u8(), r103.u32(), r103.u8()]).toEqual([0, 1001, 0]);
    expect(r103.remaining).toBe(0);

    // S2C 113 Normal (`sub_4D9F8A` `!sub_59DC29()`) vs Ladder (`isLadder = true`)
    const dummyRoom = {
      roomSn: 100,
      roomIdx: 0,
      channelEntryIndex: 0,
      title: "r",
      password: "",
      mannerFlag: false,
      mode: 1,
      mapSub: 0,
      mapId: 302,
      stateFlag: 1,
      maxPlayers: 8,
      requestedMaxPlayers: 8,
      ruleFlags: 0,
      itemMode: 1,
      hostSlot: 0,
      roomKey: 0xdeadbeef,
      nextBombId: 1,
      slots: [],
      matchStartMs: null,
      matchInitialized: false,
      hasUnverifiedClientDeath: false,
    };
    const r113Norm = new PacketReader(buildS2C113MatchStart(dummyRoom, "Village10", [], false).toUint8Array(), 3);
    expect(r113Norm.u16()).toBe(113);
    expect(r113Norm.u32()).toBe(0xdeadbeef);
    expect(r113Norm.u16()).toBe(302);
    expect(r113Norm.str()).toBe("Village10");
    expect([r113Norm.u32(), r113Norm.u8(), r113Norm.u8(), r113Norm.u8(), r113Norm.u8()]).toEqual([0, 1, 1, 0, 0]);
    expect(r113Norm.remaining).toBe(0);

    const r113Ladder = new PacketReader(buildS2C113MatchStart(dummyRoom, "Village10", [], true).toUint8Array(), 3);
    expect(r113Ladder.u16()).toBe(113);
    for (let i = 0; i < 8; i++) {
      expect(r113Ladder.u8()).toBe(1);
      r113Ladder.buffer(3);
    }
    expect(r113Ladder.u32()).toBe(0xdeadbeef);
  });

  test("S2C 135 CA.exe IP byte orders, multi-slot accessory equips & PacketReader peekU8At/peekU16At", () => {
    const { buildCharacterAccessory, buildS2C135GameInit } = require("../src/server/packets.ts") as typeof import("../src/server/packets.ts");
    const w135 = buildS2C135GameInit(0x11223344, 180, 150, ipv4ToUint32Net("10.20.30.40"), 27030, 0, [
      { ipHostOrder: ipv4ToUint32("192.168.1.55"), port: 14001 },
    ]);
    const r135 = new PacketReader(w135.toUint8Array(), 3);
    expect(r135.u16()).toBe(135);
    expect(r135.u32()).toBe(0x11223344);
    expect(r135.u32()).toBe(0);
    expect(r135.u32()).toBe(180);
    expect(r135.u32()).toBe(150);
    expect(r135.u32()).toBe(180);
    expect(r135.u8()).toBe(0);
    expect(r135.u32()).toBe(ipv4ToUint32Net("10.20.30.40"));
    expect(r135.u16()).toBe(27030);
    expect(r135.u8()).toBe(0);
    expect(r135.u8()).toBe(1);
    expect(r135.u32()).toBe(ipv4ToUint32("192.168.1.55"));
    expect(r135.u16()).toBe(14001);

    const acc = buildCharacterAccessory(
      {
        sn: 1,
        account_id: 1,
        slot: 0,
        char_id: "p1",
        nick: "p1",
        gender: 0,
        char_type: 1,
        char_color: 1,
        level: 1,
        rank_flag: 0,
        wins: 0,
        draws: 0,
        losses: 0,
        exp: 0,
        lucci: 0,
        guild_id: null,
        equip_1: 1001,
        equip_2: 0,
        equip_3: 0,
        title: "",
      },
      [
        { sn: 9, char_sn: 1, item_id: 5501, slot_type: 5, part_slot: 5, meta: "", expires_at_ms: 0, qty: 1, equipped: 1 },
      ],
    );
    expect(acc.equips).toEqual([
      { partSlot: 1, itemId: 1001 },
      { partSlot: 5, itemId: 5501 },
    ]);

    const wPeek = PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("Room1").str("").u8(0).u8(1).u8(1).u8(14).u32(0x12345678);
    const rPeek = new PacketReader(wPeek.toUint8Array(), 2);
    expect(rPeek.u16()).toBe(C2S_OP.CREATE_ROOM);
    expect(rPeek.peekU16At(0)).toBe(5);
    expect(rPeek.peekU16At(7)).toBe(0);
    expect(rPeek.peekU8At(9)).toBe(0);
    expect(rPeek.peekU8At(10)).toBe(1);
  });

  test("Fourth-Pass CA.exe Parity Codecs: SingleShopItem SmartStream, SYSTEMTIME, Exchange 73/126/127/128, Speaker 77, Shop/MyPage 199..259", () => {
    const packets = require("../src/server/packets.ts") as typeof import("../src/server/packets.ts");

    // SingleShopItem SmartStream (sub_5891E4 / sub_5915C1)
    const singleBlob = buildSingleShopItemSmartStream({
      stockSn: 777,
      kind: 2,
      name: "海盜帽",
      tab: 2,
      subtab: 2,
      itemId: 2002,
      qtyOrDays: 1,
      desc: "海盜帽 (30天)",
      priceLucci: 3500,
      priceCash: 0,
      payType: 1,
      saleFlags: 1,
    });
    const parsedSingle = readSingleShopItemSmartStream(singleBlob);
    expect(parsedSingle.stockSn).toBe(777);
    expect(parsedSingle.itemId).toBe(2002);
    expect(parsedSingle.name).toBe("海盜帽");
    expect(parsedSingle.priceLucci).toBe(3500);

    // 16-byte Win32 SYSTEMTIME roundtrip
    const ts = Date.UTC(2026, 11, 4, 15, 30, 45, 500);
    const wSys = PacketWriter.base(S2C_OP.MULTISVR_RESOURCE_SYNC, 2);
    writeSystemTime(wSys, ts);
    const rSys = new PacketReader(wSys.toUint8Array(), 2);
    rSys.u16();
    expect(readSystemTime(rSys)).toBe(ts);

    // S2C 73 Exchange invite vs S2C 77 Speaker
    const r73Inv = new PacketReader(packets.buildS2C73ExchangeInvite(0, "p1", 0).toUint8Array(), 3);
    expect(r73Inv.u16()).toBe(73);
    expect([r73Inv.u8(), r73Inv.str(), r73Inv.u8()]).toEqual([0, "p1", 0]);
    expect(r73Inv.remaining).toBe(0);

    const r77Sp = new PacketReader(packets.buildS2C77Speaker(2, "公告").toUint8Array(), 3);
    expect(r77Sp.u16()).toBe(77);
    expect([r77Sp.u8(), r77Sp.str()]).toEqual([2, "公告"]);
    expect(r77Sp.remaining).toBe(0);

    // S2C 126 / 127 / 128 Exchange
    const r126 = new PacketReader(packets.buildS2C126ExchangeReset(EXCHANGE_UI_STATE.READY).toUint8Array(), 3);
    expect([r126.u16(), r126.u8()]).toEqual([S2C_OP.EXCHANGE_UI_STATE, EXCHANGE_UI_STATE.READY]);

    const r128 = new PacketReader(
      packets.buildS2C128ExchangeContainer(0, 1234, [{ itemSn: 88, expiresAtMs: ts }]).toUint8Array(),
      3,
    );
    expect(r128.u16()).toBe(128);
    expect(r128.u8()).toBe(0);
    expect(r128.u32()).toBe(1234);
    expect(r128.u8()).toBe(1);
    expect(r128.u32()).toBe(88);
    expect(readSystemTime(r128)).toBe(ts);
    expect(r128.remaining).toBe(0);

    const r127 = new PacketReader(
      packets
        .buildS2C127ExchangeState(10, "", 0, 0, [
          { lucci: 100, items: [{ itemSn: 11, expiresAtMs: ts }] },
          { lucci: 200, items: [] },
        ])
        .toUint8Array(),
      3,
    );
    expect(r127.u16()).toBe(127);
    expect(r127.u8()).toBe(10);
    expect([r127.u32(), r127.u8(), r127.u32()]).toEqual([100, 1, 11]);
    expect(readSystemTime(r127)).toBe(ts);
    expect([r127.u32(), r127.u8()]).toEqual([200, 0]);
    expect(r127.remaining).toBe(0);

    // S2C 199 trailing oleDate on success (`0`/`2`/`22`), S2C 212, S2C 214, S2C 215, S2C 224, S2C 238, S2C 255, S2C 257, S2C 259
    const r199 = new PacketReader(packets.buildS2C199EquipResult(0, "", ts).toUint8Array(), 3);
    expect(r199.u16()).toBe(199);
    expect(r199.u8()).toBe(0);
    expect(Math.abs(r199.oleDate() - ts)).toBeLessThan(1500);
    expect(r199.remaining).toBe(0);

    const r212 = new PacketReader(packets.buildS2C212ResellResult(0, "經典水球造型", 99, 0, 1000).toUint8Array(), 3);
    expect(r212.u16()).toBe(212);
    expect([r212.u8(), r212.str(), r212.u32(), r212.u32(), r212.u32()]).toEqual([0, "經典水球造型", 99, 0, 1000]);
    expect(r212.remaining).toBe(0);

    const r214 = new PacketReader(packets.buildS2C214QMarkResult({ status: 2, lucciGained: 500 }).toUint8Array(), 3);
    expect(r214.u16()).toBe(214);
    expect([r214.u32(), r214.u32(), r214.u32()]).toEqual([2, 500, 0]);
    expect(r214.remaining).toBe(0);

    const r215 = new PacketReader(packets.buildS2C215RemoveCartItem(555).toUint8Array(), 3);
    expect([r215.u16(), r215.u32()]).toEqual([215, 555]);
    expect(r215.remaining).toBe(0);

    const r224 = new PacketReader(packets.buildS2C224MyPageResult(true, "我的介紹", 1, 2, 3).toUint8Array(), 3);
    expect(r224.u16()).toBe(224);
    expect([r224.u8(), r224.u32(), r224.u32(), r224.u32(), r224.str(), r224.i32()]).toEqual([1, 1, 2, 3, "我的介紹", 0]);
    expect(r224.remaining).toBe(0);

    const r238 = new PacketReader(packets.buildS2C238PresentResult("禮物!", 2001, ts, 0).toUint8Array(), 3);
    expect(r238.u16()).toBe(238);
    expect(r238.str()).toBe("禮物!");
    expect(r238.u32()).toBe(2001);
    r238.oleDate();
    expect(r238.u8()).toBe(0);
    r238.oleDate();
    expect(r238.remaining).toBe(0);

    const r255 = new PacketReader(packets.buildS2C255GachaponResult(true, 1, "中獎", singleBlob, []).toUint8Array(), 3);
    expect(r255.u16()).toBe(255);
    expect([r255.u8(), r255.u32(), r255.str()]).toEqual([1, 1, "中獎"]);
    expect(readSingleShopItemSmartStream(r255.smartStream()).itemId).toBe(2002);
    for (let i = 0; i < 8; i++) expect(r255.u32()).toBe(0);
    expect(r255.remaining).toBe(0);

    const r257 = new PacketReader(
      packets.buildS2C257BasketResult(true, 1, "籃子", singleBlob, [{ itemId: 2002, qty: 1 }]).toUint8Array(),
      3,
    );
    expect(r257.u16()).toBe(257);
    expect([r257.u8(), r257.u32(), r257.str()]).toEqual([1, 1, "籃子"]);
    expect(readSingleShopItemSmartStream(r257.smartStream()).itemId).toBe(2002);
    expect([r257.u32(), r257.u32(), r257.u32()]).toEqual([2, 2002, 1]);
    expect(r257.remaining).toBe(0);

    const r259 = new PacketReader(packets.buildS2C259BasketInfo([{ itemId: 2003, qty: 1 }]).toUint8Array(), 3);
    expect(r259.u16()).toBe(259);
    expect([r259.u32(), r259.u32(), r259.u32()]).toEqual([1, 2003, 1]);
    expect(r259.remaining).toBe(0);

    // S2C 250 (`sub_5BBF91`, TW feat 30=true: no duplicate u16 inside hasCouple, exactly one anniversaryDays u16 per slot)
    const r250 = new PacketReader(
      packets
        .buildS2C250CoupleSync([
          { hasCouple: true, ringLevel: 3, partnerNick: "伴侶A", anniversaryDays: 0 },
          { hasCouple: false, ringLevel: 0, partnerNick: "", anniversaryDays: 100, dateStr: "100天快樂" },
        ])
        .toUint8Array(),
      3,
    );
    expect(r250.u16()).toBe(250);
    expect(r250.u8()).toBe(2);
    expect([r250.u8(), r250.u8(), r250.str(), r250.u16()]).toEqual([1, 3, "伴侶A", 0]);
    expect([r250.u8(), r250.u16(), r250.str()]).toEqual([0, 100, "100天快樂"]);
    expect(r250.remaining).toBe(0);

    // S2C 23 (`sub_4A8727`), S2C 24 (`sub_4AE106`), S2C 49 (`sub_4ABB7B`), S2C 103 (`CShopStageNew::sub_53660B`)
    const r23 = new PacketReader(packets.buildS2C23Whisper("玩家一號", "安安").toUint8Array(), 3);
    expect(r23.u16()).toBe(23);
    expect(r23.str()).toBe("玩家一號 : 安安");
    expect(r23.remaining).toBe(0);

    const r24Err = new PacketReader(packets.buildS2C24WhisperError("offlineGuy", 0).toUint8Array(), 3);
    expect(r24Err.u16()).toBe(24);
    expect([r24Err.u8(), r24Err.str()]).toEqual([0, "offlineGuy"]);
    expect(r24Err.remaining).toBe(0);

    const r49 = new PacketReader(packets.buildS2C49System("[系統公告] 歡迎").toUint8Array(), 3);
    expect(r49.u16()).toBe(49);
    expect(r49.str()).toBe("[系統公告] 歡迎");
    expect(r49.remaining).toBe(0);

    const r103Shop = new PacketReader(packets.buildS2C103ShopSync(0, 42).toUint8Array(), 3);
    expect([r103Shop.u16(), r103Shop.u8(), r103Shop.u32()]).toEqual([S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC, 0, 42]);
    expect(r103Shop.remaining).toBe(0);

    const r62Ok = new PacketReader(packets.buildS2C62SsnResult(0).toUint8Array(), 3);
    expect([r62Ok.u16(), r62Ok.u8()]).toEqual([S2C_OP.SSN_CHECK_RESULT, 0]);
    expect(r62Ok.remaining).toBe(0);

    const r62Err = new PacketReader(packets.buildS2C62SsnResult(2).toUint8Array(), 3);
    expect([r62Err.u16(), r62Err.u8()]).toEqual([S2C_OP.SSN_CHECK_RESULT, 2]);
    expect(r62Err.remaining).toBe(0);
  });

  test("PacketRouter enforces 5-minute TOKEN_TTL_MS expiration and prunes stale tokens", () => {
    const store = new GameStore(":memory:");
    const acc = store.authenticateOrRegister("ttlUser", "ttlPw", true);
    expect(acc.ok).toBe(true);
    if (!acc.ok) return;

    // Legacy separate Shop TCP ticket path (C2S 37 -> S2C 48 ticket); the default is single-server mode.
    const cfg = loadConfig({ dbPath: ":memory:", singleServerShopMode: false });
    const emptyBuf = new Uint8Array(0);
    const smartData: SmartDataCache = {
      csysstr: emptyBuf,
      filterstr: emptyBuf,
      stringtable: emptyBuf,
      fxstock: emptyBuf,
      packagemap: emptyBuf,
      multisvr: emptyBuf,
      dynimg: emptyBuf,
      dynmapinfo: emptyBuf,
      channelList: buildChannelListSmartStream([
        {
          name: "ch0",
          maxUsers: 100,
          channelKind: 2,
          chType: 10,
          communityTag: 0,
          restrictionFlags: 0,
          tabIndex: 0,
          minGrade: 0,
          maxGrade: 250,
          minLevel: 0,
          maxLevel: 250,
        },
      ]),
      maps: [],
    };
    const tokens = new Map<number, AuthTokenEntry>();
    const sessions = new Map<number, ClientSession>();
    const rooms = new RoomManager(store, () => [], (id) => sessions.get(id));
    const router = new PacketRouter({
      config: cfg,
      store,
      smartData,
      rooms,
      tokens,
      getAllSessions: () => sessions.values(),
      getActiveChannelCount: () => 0,
      getPortInfo: () => ({ loginPort: 27000, gamePort: 27020, shopPort: 27025, guildIconPort: 27026 }),
    });

    const makeChannelSession = (id: number) => {
      const clientDec = new TcpFrameDecoder({
        isServerSide: false,
        initialKey: SOCKET_CONSTANTS.INIT_KEY,
        degree: 0,
        isConnect: true,
      });
      const outOps: number[] = [];
      const fakeSock = {
        remoteAddress: "127.0.0.1",
        write: (chunk: Uint8Array) => {
          for (const f of clientDec.push(new Uint8Array(chunk))) {
            outOps.push(new PacketReader(f.payload, f.degree).u16());
          }
          return chunk.length;
        },
        end: () => {},
      } as unknown as NonNullable<ClientSession["socket"]>;
      const sess = new ClientSession(id, "channel", fakeSock, { onFrame: () => {}, onClose: () => {} });
      sess.sendGreeting();
      clientDec.setSeed(sess.sockKey);
      clientDec.setDegree(3);
      outOps.length = 0;
      sessions.set(id, sess);
      return { sess, outOps };
    };

    // 1. Expired token (>5 min) is rejected on C2S 6 and evicted
    tokens.set(0x700001, {
      token: 0x700001,
      accountId: acc.account.id,
      charSn: acc.characters[0]!.sn,
      authorizedCharSns: [acc.characters[0]!.sn],
      channelType: 10,
      purpose: "channel",
      sourceIp: "127.0.0.1",
      createdAt: Date.now() - 6 * 60_000,
    });
    const sExpired = makeChannelSession(1);
    router.dispatch(sExpired.sess, {
      opcode: C2S_OP.ENTER_CHANNEL_AUTH,
      degree: 2,
      seedByte: sExpired.sess.sockKey,
      rollingKey: SOCKET_CONSTANTS.INIT_KEY,
      payload: PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
        .u8(1)
        .str(acc.characters[0]!.char_id)
        .u32(acc.characters[0]!.sn)
        .u8(0)
        .toUint8Array(),
    });
    expect(sExpired.outOps).toEqual([S2C_OP.CHANNEL_ERROR]); // ErrChannelAuth
    expect(tokens.has(0x700001)).toBe(false);

    // 2. Stale tokens are pruned when issuing a new token via C2S 5
    tokens.set(0x700002, {
      token: 0x700002,
      accountId: acc.account.id,
      charSn: acc.characters[0]!.sn,
      authorizedCharSns: [acc.characters[0]!.sn],
      channelType: 10,
      purpose: "channel",
      sourceIp: "127.0.0.1",
      createdAt: Date.now() - 10 * 60_000,
    });
    const sLogin = makeChannelSession(2);
    sLogin.sess.account = acc.account;
    sLogin.sess.activeChar = acc.characters[0]!;
    sLogin.sess.stage = STAGE_ID.SELECT_SERVER;
    router.dispatch(sLogin.sess, {
      opcode: C2S_OP.SELECT_CHANNEL_SERVER,
      degree: 2,
      seedByte: sLogin.sess.sockKey,
      rollingKey: SOCKET_CONSTANTS.INIT_KEY,
      payload: PacketWriter.base(C2S_OP.SELECT_CHANNEL_SERVER, 2).u8(10).u32(0).toUint8Array(),
    });
    expect(tokens.has(0x700002)).toBe(false);
    expect(tokens.size).toBe(1);

    // Repeated C2S 5 requests for the same account/character/IP must replace the pending
    // one-use ticket rather than grow the server's token map until the five-minute TTL.
    const firstChannelToken = Array.from(tokens.values())[0]!;
    router.dispatch(sLogin.sess, {
      opcode: C2S_OP.SELECT_CHANNEL_SERVER,
      degree: 2,
      seedByte: sLogin.sess.sockKey,
      rollingKey: SOCKET_CONSTANTS.INIT_KEY,
      payload: PacketWriter.base(C2S_OP.SELECT_CHANNEL_SERVER, 2).u8(10).u32(0).toUint8Array(),
    });
    expect(tokens.size).toBe(1);
    expect(Array.from(tokens.values())[0]!.token).not.toBe(firstChannelToken.token);

    // 3. A valid channel ticket authorizes the matching native character ID/SN pair once
    const freshToken = Array.from(tokens.values())[0]!;
    const sFresh = makeChannelSession(3);
    router.dispatch(sFresh.sess, {
      opcode: C2S_OP.ENTER_CHANNEL_AUTH,
      degree: 2,
      seedByte: sFresh.sess.sockKey,
      rollingKey: SOCKET_CONSTANTS.INIT_KEY,
      payload: PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
        .u8(1)
        .str(acc.characters[0]!.char_id)
        .u32(acc.characters[0]!.sn)
        .u8(0)
        .toUint8Array(),
    });
    expect(sFresh.outOps[0]).toBe(S2C_OP.CHARACTER_INFO_SYNC); // S2C 19 CUserDynamicInfo sync
    expect(tokens.has(freshToken.token)).toBe(false);

    // Repeated C2S 37 shop redirects also replace the same outstanding one-use token.
    const shopTransitionFrame = {
      opcode: C2S_OP.STAGE_TRANSITION_REQUEST,
      degree: 2 as const,
      seedByte: sFresh.sess.sockKey,
      rollingKey: SOCKET_CONSTANTS.INIT_KEY,
      payload: PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0).toUint8Array(), // native u8 + u32
    };
    router.dispatch(sFresh.sess, shopTransitionFrame);
    expect(tokens.size).toBe(1);
    const firstShopToken = Array.from(tokens.values())[0]!;
    expect(firstShopToken.purpose).toBe("shop");
    router.dispatch(sFresh.sess, shopTransitionFrame);
    expect(tokens.size).toBe(1);
    expect(Array.from(tokens.values())[0]!.token).not.toBe(firstShopToken.token);

    // 4. Invalid complete frames are contained and close only the offending connection.
    const sMissingOpcode = makeChannelSession(4);
    const sTruncatedBody = makeChannelSession(5);
    const origWarn = console.warn;
    console.warn = () => {};
    try {
      expect(
        router.dispatch(sMissingOpcode.sess, {
          opcode: C2S_OP.BOOT_RESOURCE_CRC_CHECK,
          degree: 2,
          seedByte: sMissingOpcode.sess.sockKey,
          rollingKey: SOCKET_CONSTANTS.INIT_KEY,
          payload: new Uint8Array([0]),
        }),
      ).toBe(true);
      expect(sMissingOpcode.sess.closed).toBe(true);
      expect(router.dispatch(sMissingOpcode.sess, {
        opcode: C2S_OP.BOOT_RESOURCE_CRC_CHECK,
        degree: 2,
        seedByte: sMissingOpcode.sess.sockKey,
        rollingKey: SOCKET_CONSTANTS.INIT_KEY,
        payload: PacketWriter.base(C2S_OP.BOOT_RESOURCE_CRC_CHECK, 2).toUint8Array(),
      })).toBe(false);

      expect(() =>
        router.dispatch(sTruncatedBody.sess, {
          opcode: C2S_OP.QUERY_USER_INFO,
          degree: 2,
          seedByte: sTruncatedBody.sess.sockKey,
          rollingKey: SOCKET_CONSTANTS.INIT_KEY,
          payload: PacketWriter.base(C2S_OP.QUERY_USER_INFO, 2).u16(5).toUint8Array(), // string declares five missing bytes
        }),
      ).not.toThrow();
      expect(sTruncatedBody.sess.closed).toBe(true);
      expect(sFresh.sess.closed).toBe(false);
    } finally {
      console.warn = origWarn;
    }

    // Only the PacketReader EOF subtype is treated as hostile truncation. A different
    // RangeError from application logic must reach the caller rather than be mislabeled.
    sFresh.sess.activeChar = acc.characters[0]!;
    const runtime = (router as unknown as { rt: RouterRuntime }).rt;
    const originalIsSessionMuted = runtime.isSessionMuted;
    runtime.isSessionMuted = () => {
      throw new RangeError("application invariant failed");
    };
    try {
      expect(() =>
        router.dispatch(sFresh.sess, {
          opcode: C2S_OP.GLOBAL_OR_COMMAND_CHAT,
          degree: 2,
          seedByte: sFresh.sess.sockKey,
          rollingKey: SOCKET_CONSTANTS.INIT_KEY,
          payload: PacketWriter.base(C2S_OP.GLOBAL_OR_COMMAND_CHAT, 2).str("hello").toUint8Array(),
        }),
      ).toThrow("application invariant failed");
    } finally {
      runtime.isSessionMuted = originalIsSessionMuted;
    }

    store.close();
  });

  test("Rate-limit bucket cleanup preserves each key's own sliding window", () => {
    const runtime = new RouterRuntime(ctxWithDefaultRateLimits());
    const startMs = 1_000_000;
    expect(runtime.allowRateLimitedAction("password-recovery:user", 1, 15 * 60_000, startMs)).toBe(true);

    const cleanupAtMs = startMs + 2_000;
    // Cross the 4096-bucket cleanup threshold with short-window keys. These must not evict
    // a still-live password-recovery entry just because this call uses a 1-second window.
    for (let i = 0; i < 4096; i++) {
      runtime.allowRateLimitedAction(`npc-state:${i}`, 1, 1_000, cleanupAtMs);
    }
    const runtimeState = runtime as unknown as { lastRateLimitBucketSweepAtMs: number | null };
    expect(runtimeState.lastRateLimitBucketSweepAtMs).toBe(cleanupAtMs);
    for (let i = 0; i < 16; i++) runtime.allowRateLimitedAction(`churn:${i}`, 1, 1_000, cleanupAtMs + 500);
    expect(runtimeState.lastRateLimitBucketSweepAtMs).toBe(cleanupAtMs); // not O(n) on every new key above the threshold
    expect(runtime.allowRateLimitedAction("password-recovery:user", 1, 15 * 60_000, cleanupAtMs)).toBe(false);
    expect(runtime.allowRateLimitedAction("npc-state:0", 1, 1_000, cleanupAtMs + 1_001)).toBe(true);
  });

  test("Game-relay opcodes share a per-session one-second cap and release it on disconnect", () => {
    const runtime = new RouterRuntime(ctxWithDefaultRateLimits());
    const session = { id: 42, closed: false, roomSn: null } as unknown as ClientSession;
    const makeReader = () => new PacketReader(new Uint8Array(11), 2);
    let handledCount = 0;
    for (let i = 0; i < 60; i++) {
      for (const op of [C2S_OP.GAME_PLACE_BOMB, C2S_OP.GAME_BOMB_MOVE_OR_PUSH]) {
        if (handleGamePacket(runtime, session, op, makeReader(), {} as never)) handledCount++;
      }
    }
    // A third opcode sees the same full bucket, rather than receiving its own per-op allowance.
    const overflowHandled = handleGamePacket(
      runtime,
      session,
      C2S_OP.GAME_BOMB_EXPLODE,
      new PacketReader(new Uint8Array(6), 2),
      {} as never,
    );
    const buckets = (runtime as unknown as { rateLimitBuckets: Map<string, { timestamps: number[] }> }).rateLimitBuckets;
    expect([handledCount, overflowHandled, buckets.get("game-relay:42")?.timestamps.length]).toEqual([120, true, 120]);
    runtime.clearSessionRateLimits(session.id);
    expect(buckets.has("game-relay:42")).toBe(false);
  });

  test("NPC state and NPC script limits read their configured per-session counts", () => {
    const ctx = {
      config: {
        rateLimits: { ...DEFAULT_RATE_LIMITS_FOR_TESTS, npcStatePerSession: 2, npcScriptPerSession: 3 },
        rateLimitWindows: { ...DEFAULT_RATE_LIMIT_WINDOWS_FOR_TESTS },
        maxRateLimitBuckets: DEFAULT_MAX_RATE_LIMIT_BUCKETS_FOR_TESTS,
      },
      rooms: { handleNpcAction: () => {} },
    } as unknown as ServerRouterContext;
    const runtime = new RouterRuntime(ctx);
    const session = { id: 77, closed: false, roomSn: null } as unknown as ClientSession;
    for (let i = 0; i < 5; i++) {
      handleGamePacket(runtime, session, C2S_OP.NPC_STATE_SYNC_115, new PacketReader(new Uint8Array(4), 2), {} as never);
    }
    for (let i = 0; i < 5; i++) {
      handleGamePacket(runtime, session, C2S_OP.NPC_ACTION_FLAG, new PacketReader(new Uint8Array(3), 2), {} as never);
    }
    const buckets = (runtime as unknown as { rateLimitBuckets: Map<string, { timestamps: number[] }> }).rateLimitBuckets;
    expect([buckets.get("npc-state:77")?.timestamps.length, buckets.get("npc-script:77")?.timestamps.length]).toEqual([2, 3]);
    runtime.clearSessionRateLimits(session.id);
    expect([buckets.has("npc-state:77"), buckets.has("npc-script:77")]).toEqual([false, false]);
  });

  test("Rate-limit bucket map has a hard ceiling and fails closed for new keys when saturated", () => {
    const runtime = new RouterRuntime(ctxWithDefaultRateLimits());
    const now = 2_000_000;
    let accepted = 0;
    for (let i = 0; i < 10_000; i++) {
      if (!runtime.allowRateLimitedAction(`source:${i}`, 1, 60_000, now)) break;
      accepted++;
    }
    const buckets = (runtime as unknown as { rateLimitBuckets: Map<string, unknown> }).rateLimitBuckets;
    expect(accepted).toBe(8_192);
    expect(buckets.size).toBe(8_192);
    expect(runtime.allowRateLimitedAction("source:overflow", 1, 60_000, now)).toBe(false);
    expect(runtime.isRateLimitedAction("login-failure:unknown-ip", 10, 15 * 60_000, now)).toBe(true);
    expect(buckets.size).toBe(8_192);
    expect(runtime.allowRateLimitedAction("source:after-expiry", 1, 60_000, now + 60_001)).toBe(true);
    expect(buckets.size).toBe(1);
  });

  test("Chat limiter shares the IP quota across accounts and charges every represented 2P account", () => {
    const makeSession = (accountId: number, remoteIp: string, localAccountIds = [accountId]) => ({
      account: { id: accountId },
      activeChar: { account_id: accountId },
      localChars: localAccountIds.map((id) => ({ account_id: id })),
      remoteIp,
      sendPacket: () => rejectedNoticeIps.push(remoteIp),
    }) as unknown as ClientSession;
    const rejectedNoticeIps: string[] = [];

    const ipRuntime = new RouterRuntime(ctxWithDefaultRateLimits());
    const acceptedAcrossAccounts = Array.from({ length: 600 }, (_, i) =>
      ipRuntime.allowChatMessage(makeSession(10_000 + i, "192.0.2.10")),
    );
    expect(acceptedAcrossAccounts.every(Boolean)).toBe(true);
    expect(ipRuntime.allowChatMessage(makeSession(20_000, "192.0.2.10"))).toBe(false);
    expect(ipRuntime.allowChatMessage(makeSession(20_001, "192.0.2.10"))).toBe(false);
    expect(rejectedNoticeIps).toEqual(["192.0.2.10"]);

    rejectedNoticeIps.length = 0;
    const twoPRuntime = new RouterRuntime(ctxWithDefaultRateLimits());
    const acceptedTwoP = Array.from({ length: 60 }, () =>
      twoPRuntime.allowChatMessage(makeSession(30_000, "192.0.2.20", [30_000, 30_001])),
    );
    expect(acceptedTwoP.every(Boolean)).toBe(true);
    // The secondary local account was charged by the 2P session even though it did not send itself.
    expect(twoPRuntime.allowChatMessage(makeSession(30_001, "192.0.2.21"))).toBe(false);
    expect(rejectedNoticeIps).toEqual(["192.0.2.21"]);
  });

  test("ClientSession stops dispatching coalesced frames after a handler closes the socket", () => {
    const socket = { remoteAddress: "127.0.0.1", write: () => 0, end: () => {} } as unknown as NonNullable<
      ClientSession["socket"]
    >;
    let handledFrames = 0;
    let session!: ClientSession;
    session = new ClientSession(919, "login", socket, {
      onFrame: () => {
        handledFrames++;
        session.close();
      },
      onClose: () => {},
    });
    const payload = PacketWriter.base(C2S_OP.CLIENT_CHECKSUM_REPORT, 2).u32(0).toUint8Array();
    const first = encodeTcpFrame(payload, {
      degree: 2,
      seedByte: session.sockKey,
      rollingKey: SOCKET_CONSTANTS.INIT_KEY,
      direction: "client-to-server",
      isConnect: false,
    });
    const second = encodeTcpFrame(payload, {
      degree: 2,
      seedByte: session.sockKey,
      rollingKey: SOCKET_CONSTANTS.INIT_KEY + SOCKET_CONSTANTS.KEY_STEP,
      direction: "client-to-server",
      isConnect: false,
    });
    session.handleData(Buffer.concat([first, second]));
    expect([handledFrames, session.closed]).toEqual([1, true]);
  });

  test("ClientSession preserves frame order across partial TCP writes and bounds slow-peer buffering", () => {
    let maxWrite = 3;
    const wireChunks: Buffer[] = [];
    const socket = {
      remoteAddress: "127.0.0.1",
      write: (chunk: Uint8Array) => {
        const written = Math.min(maxWrite, chunk.byteLength);
        wireChunks.push(Buffer.from(chunk.subarray(0, written)));
        return written;
      },
      end: () => {},
    } as unknown as NonNullable<ClientSession["socket"]>;
    const session = new ClientSession(920, "channel", socket, { onFrame: () => {}, onClose: () => {} });
    const packetA = PacketWriter.base(C2S_OP.CLIENT_CHECKSUM_REPORT).u32(0x12345678);
    const packetB = PacketWriter.base(C2S_OP.KEEPALIVE_PING).u32(0x90abcdef);
    session.sendPacket(packetA);
    session.sendPacket(packetB);
    expect(wireChunks.length).toBe(1); // Second frame queues behind the partially written first frame.
    expect(session.sendKey).toBe(SOCKET_CONSTANTS.INIT_KEY + 2 * SOCKET_CONSTANTS.KEY_STEP);

    const expectedA = encodeTcpFrame(packetA.toUint8Array(), {
      degree: packetA.degree,
      seedByte: session.sockKey,
      rollingKey: SOCKET_CONSTANTS.INIT_KEY,
      direction: "server-to-client",
      isConnect: false,
    });
    const expectedB = encodeTcpFrame(packetB.toUint8Array(), {
      degree: packetB.degree,
      seedByte: session.sockKey,
      rollingKey: SOCKET_CONSTANTS.INIT_KEY + SOCKET_CONSTANTS.KEY_STEP,
      direction: "server-to-client",
      isConnect: false,
    });
    maxWrite = Number.MAX_SAFE_INTEGER;
    session.handleDrain();
    expect(Buffer.concat(wireChunks)).toEqual(Buffer.concat([Buffer.from(expectedA), Buffer.from(expectedB)]));
    expect((session as unknown as { pendingTcpWriteBytes: number }).pendingTcpWriteBytes).toBe(0);

    let ended = 0;
    const slowSocket = {
      remoteAddress: "127.0.0.1",
      write: () => 0,
      end: () => ended++,
    } as unknown as NonNullable<ClientSession["socket"]>;
    const slowSession = new ClientSession(921, "channel", slowSocket, { onFrame: () => {}, onClose: () => {} });
    const largePacket = PacketWriter.base(C2S_OP.CLIENT_CHECKSUM_REPORT).raw(new Uint8Array(120_000));
    let queuedFrames = 0;
    while (!slowSession.closed && queuedFrames < 16) {
      slowSession.sendPacket(largePacket);
      queuedFrames++;
    }
    expect([slowSession.closed, ended, queuedFrames]).toEqual([true, 1, 9]);
    expect(MAX_QUEUED_TCP_WRITE_BYTES_PER_SESSION).toBe(1_048_576);
    expect((slowSession as unknown as { pendingTcpWriteBytes: number }).pendingTcpWriteBytes).toBe(0);
  });

  test("ClientSession reserves and releases bytes from a shared TCP queue budget", () => {
    const maxAggregateBytes = 100;
    let aggregateBytes = 0;
    const onPendingTcpWriteBytesChange = (delta: number) => {
      if (delta > 0 && aggregateBytes + delta > maxAggregateBytes) return false;
      aggregateBytes += delta;
      return true;
    };
    const slowSocket = () =>
      ({
        remoteAddress: "127.0.0.1",
        write: () => 0,
        end: () => {},
      }) as unknown as NonNullable<ClientSession["socket"]>;
    const sessions: ClientSession[] = [];
    const packet = PacketWriter.base(C2S_OP.CLIENT_CHECKSUM_REPORT).raw(new Uint8Array(16));

    for (let id = 1_000; id < 1_020; id++) {
      const session = new ClientSession(id, "channel", slowSocket(), {
        onFrame: () => {},
        onClose: () => {},
        onPendingTcpWriteBytesChange,
      });
      sessions.push(session);
      session.sendPacket(packet);
      if (session.closed) break;
      expect(aggregateBytes).toBeLessThanOrEqual(maxAggregateBytes);
    }
    expect([sessions.at(-1)!.closed, aggregateBytes > 0, aggregateBytes <= maxAggregateBytes]).toEqual([
      true,
      true,
      true,
    ]);

    for (const session of sessions) session.close();
    expect(aggregateBytes).toBe(0);
  });

  test("Closing a session removes only its transient per-session rate-limit buckets", () => {
    const runtime = new RouterRuntime(ctxWithDefaultRateLimits());
    const now = 5_000_000;
    for (const key of ["quest-query:12", "npc-state:12", "npc-ai:12", "npc-state:120"]) {
      expect(runtime.allowRateLimitedAction(key, 1, 60_000, now)).toBe(true);
    }

    runtime.clearSessionRateLimits(12);
    expect(runtime.isRateLimitedAction("quest-query:12", 1, 60_000, now)).toBe(false);
    expect(runtime.isRateLimitedAction("npc-state:12", 1, 60_000, now)).toBe(false);
    expect(runtime.isRateLimitedAction("npc-ai:12", 1, 60_000, now)).toBe(false);
    expect(runtime.isRateLimitedAction("npc-state:120", 1, 60_000, now)).toBe(true);
  });

  test("UdpEndpoints.evictSession clears stale endpoint map so [0x01, slot] fallback rebinds matching remoteIp", async () => {
    const store = new GameStore(":memory:");
    const acc1 = store.authenticateOrRegister("udpU1", "pw", true);
    const acc2 = store.authenticateOrRegister("udpU2", "pw", true);
    const accPeer = store.authenticateOrRegister("udpPeer", "pw", true);
    if (!acc1.ok || !acc2.ok || !accPeer.ok) throw new Error("seed failed");

    const sessions = new Map<number, ClientSession>();
    const rooms = new RoomManager(store, () => [], (id) => sessions.get(id));
    const noopSock = (ip: string) =>
      ({ remoteAddress: ip, write: () => 0, end: () => {} }) as unknown as NonNullable<ClientSession["socket"]>;
    const cb = { onFrame: () => {}, onClose: () => {} };

    const sOld = new ClientSession(1, "channel", noopSock("127.0.0.1"), cb);
    sOld.account = acc1.account;
    sOld.activeChar = acc1.characters[0]!;
    sOld.localChars = [acc1.characters[0]!];
    sessions.set(1, sOld);

    const sPeer = new ClientSession(2, "channel", noopSock("127.0.0.1"), cb);
    sPeer.account = accPeer.account;
    sPeer.activeChar = accPeer.characters[0]!;
    sPeer.localChars = [accPeer.characters[0]!];
    sessions.set(2, sPeer);

    const rm = rooms.createRoom(sOld, { title: "udpTest", password: "", mode: 0, maxPlayers: 2 });
    expect(rm).not.toBeNull();
    if (!rm) return;
    const joined = rooms.joinRoom(sPeer, rm, "");
    expect(joined.ok).toBe(true);
    rooms.matchInitDelayMs = 60_000;
    rooms.setReady(sPeer, true);
    expect(rooms.startMatch(sOld)).toBe(true);

    const udp = await startUdpServers({
      bindHost: "127.0.0.1",
      probePort: 0,
      relayPort: 0,
      getSessions: () => sessions.values(),
      rooms,
    });
    let udpStopped = false;

    const receivedAtPeer: Uint8Array[] = [];
    const senderGotAck = Promise.withResolvers<void>();
    const peerGotAck = Promise.withResolvers<void>();
    const peerGotRelay = Promise.withResolvers<void>();

    const senderSock = await Bun.udpSocket({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        data(_sock, buf) {
          if (decodeMtudpFrames(buf).length > 0) senderGotAck.resolve();
        },
      },
    });
    const peerSock = await Bun.udpSocket({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        data(_sock, buf) {
          for (const f of decodeMtudpFrames(buf)) {
            if (f[0] === MTUDP_CONTROL.KEEPALIVE_ACK_FRAME[0]) {
              peerGotAck.resolve();
              continue;
            }
            receivedAtPeer.push(f);
            peerGotRelay.resolve();
          }
        },
      },
    });

    try {
      // Bind peerSock to sPeer through the same authenticated slot registration used by clients.
      peerSock.send(matchEntryDatagram(accPeer.characters[0]!.sn, rm.roomIdx, rm.roomKey), udp.relayPort, "127.0.0.1");
      await peerGotAck.promise;
      expect(sPeer.udpPort).toBe(peerSock.port);

      // Bind senderSock port -> sOld
      senderSock.send(matchEntryDatagram(acc1.characters[0]!.sn, rm.roomIdx, rm.roomKey), udp.relayPort, "127.0.0.1");
      await senderGotAck.promise;
      expect(sOld.udpPort).toBe(senderSock.port);

      // Evict sOld and replace slot 0 with sNew on same IP 127.0.0.1
      sOld.closed = true;
      sessions.delete(sOld.id);
      udp.evictSession(sOld.id);
      expect(sOld.udpIp).toBeNull();
      expect(sOld.udpPort).toBeNull();

      const sNew = new ClientSession(3, "channel", noopSock("127.0.0.1"), cb);
      sNew.account = acc2.account;
      sNew.activeChar = acc2.characters[0]!;
      sNew.localChars = [acc2.characters[0]!];
      sNew.roomSn = rm.roomSn;
      sNew.roomSlot = 0;
      rm.slots[0]!.sessionId = sNew.id;
      rm.slots[0]!.charSn = acc2.characters[0]!.sn;
      sessions.set(3, sNew);

      // Sending [0x01, 0x00, 0xca, 0xfe] must bypass stale sOld mapping and match sNew by remoteIp!
      senderSock.send(encodeMtudpFrames([new Uint8Array([0x01, 0x00, 0xca, 0xfe])]), udp.relayPort, "127.0.0.1");
      await peerGotRelay.promise;
      expect(Array.from(receivedAtPeer[0]!)).toEqual([0x01, 0x00, 0xca, 0xfe]);
      expect(sNew.udpPort).toBe(senderSock.port);

      // Eviction clears cached endpoint fields even if the map entry was already missing.
      const staleCacheOnly = new ClientSession(4, "channel", noopSock("127.0.0.1"), cb);
      staleCacheOnly.udpIp = ipv4ToUint32("127.0.0.1");
      staleCacheOnly.udpPort = 12345;
      sessions.set(staleCacheOnly.id, staleCacheOnly);
      udp.evictSession(staleCacheOnly.id);
      expect(staleCacheOnly.udpIp).toBeNull();
      expect(staleCacheOnly.udpPort).toBeNull();

      staleCacheOnly.udpIp = ipv4ToUint32("127.0.0.1");
      staleCacheOnly.udpPort = 12345;
      udp.stop();
      udpStopped = true;
      expect(staleCacheOnly.udpIp).toBeNull();
      expect(staleCacheOnly.udpPort).toBeNull();
      expect(sNew.udpIp).toBeNull();
      expect(sNew.udpPort).toBeNull();
      expect(sPeer.udpIp).toBeNull();
      expect(sPeer.udpPort).toBeNull();
    } finally {
      senderSock.close();
      peerSock.close();
      if (!udpStopped) udp.stop();
      rooms.forceEndMatch(rm, 0);
      store.close();
    }
  });

  test("CA.exe TW Shop/Lobby/Invite Wire Builders (S2C 16, 18, 25, 93)", () => {
    const p16 = buildS2C16ShopEnter({
      localSlot: 0,
      lucci: 12345,
      fxstockCrc: 0x11223344,
      stringtableCrc: 0x55667788,
      packagemapCrc: 0x99aabbcc,
      shopNotice: "歡迎光臨商店",
      emblems: [{ slotIdx: 0, emblemId: 7, text: "HOT" }],
    }).toUint8Array();
    const r16 = new PacketReader(p16, 3);
    expect([r16.u16(), r16.u8(), r16.u8(), r16.u32(), r16.u32()]).toEqual([
      S2C_OP.SHOP_ENTER_INFO,
      0,
      0,
      0,
      12345,
    ]);
    expect([r16.u32(), r16.u32(), r16.u32()]).toEqual([0x11223344, 0x55667788, 0x99aabbcc]);
    expect(r16.str()).toBe("歡迎光臨商店");
    expect([r16.i32(), r16.u8(), r16.u32(), r16.str(), r16.remaining]).toEqual([1, 0, 7, "HOT", 0]);

    const p18 = buildS2C18Keepalive(0x01020304, 42).toUint8Array();
    const r18 = new PacketReader(p18, 3);
    expect([r18.u16(), r18.u32(), r18.u32(), r18.remaining]).toEqual([S2C_OP.KEEPALIVE_PONG, 0x01020304, 42, 0]);

    // S2C 25 (`sub_4C7D37`) ALWAYS writes `str password` even when password is empty!
    // Normal channel (`sub_59DBD9() !== 128`, default): omits `u8 inviteKind` and `u8 chIdx`.
    const p25Normal = buildS2C25RoomInvite(3, 999, "房主", "").toUint8Array();
    const r25Normal = new PacketReader(p25Normal, 3);
    expect([r25Normal.u16(), r25Normal.u16(), r25Normal.u32(), r25Normal.str(), r25Normal.str(), r25Normal.remaining]).toEqual([
      S2C_OP.ROOM_INVITE_RECEIVED,
      3,
      999,
      "房主",
      "",
      0,
    ]);
    // Exchange channel (`sub_59DBD9() === 128`, `isExchangeChannel = true`): includes `u8 inviteKind` and `u8 chIdx`.
    const p25 = buildS2C25RoomInvite(3, 999, "房主", "", 2, 1, true).toUint8Array();
    const r25 = new PacketReader(p25, 3);
    expect([r25.u16(), r25.u16(), r25.u32(), r25.str(), r25.u8(), r25.str(), r25.u8(), r25.remaining]).toEqual([
      S2C_OP.ROOM_INVITE_RECEIVED,
      3,
      999,
      "房主",
      1,
      "",
      2,
      0,
    ]);

    const p93 = buildS2C93RoomInfoChanged("新標題", "123", true, ROOM_MODE.TIMEBOMB, false).toUint8Array();
    const r93 = new PacketReader(p93, 3);
    expect([r93.u16(), r93.str(), r93.str(), r93.u8(), r93.u8(), r93.remaining]).toEqual([
      S2C_OP.ROOM_INFO_CHANGED,
      "新標題",
      "123",
      1,
      ROOM_MODE.TIMEBOMB,
      0,
    ]);

    const { loadConfig } = require("../src/config.ts") as typeof import("../src/config.ts");
    const cfg = loadConfig({ loginPort: 3838, gamePort: 27020 });
    expect(cfg.udpProbePort).toBe(3839);
    expect(cfg.udpRelayPort).toBe(27021);

    const { buildS2C136SlotReady, buildS2C276ExchangeLucciResult } = require("../src/server/packets.ts") as typeof import("../src/server/packets.ts");
    const r136 = new PacketReader(buildS2C136SlotReady(3).toUint8Array(), 3);
    expect([r136.u16(), r136.u8(), r136.remaining]).toEqual([S2C_OP.GAME_SLOT_LOAD_READY, 3, 0]);

    const r276 = new PacketReader(
      buildS2C276ExchangeLucciResult(EXCHANGE_LUCCI_STATUS.OK, 125000, 0).toUint8Array(),
      3,
    );
    expect([r276.u16(), r276.u16(), r276.u32(), r276.u32(), r276.remaining]).toEqual([
      S2C_OP.EXCHANGE_LUCCI_RESULT,
      EXCHANGE_LUCCI_STATUS.OK,
      125000,
      0,
      0,
    ]);
  });

  test("Permanent account restrictions use a Date-safe sentinel and reject invalid durations", () => {
    const nowMs = Date.UTC(2026, 0, 1);
    expect(accountRestrictionUntilMs(0, nowMs)).toBe(PERMANENT_RESTRICTION_UNTIL_MS);
    expect(accountRestrictionUntilMs(1, nowMs)).toBe(nowMs + 86_400_000);
    expect(accountRestrictionUntilMs(MAX_ACCOUNT_RESTRICTION_DAYS, nowMs)).toBe(
      nowMs + MAX_ACCOUNT_RESTRICTION_DAYS * 86_400_000,
    );
    expect(MAX_ACCOUNT_RESTRICTION_MINUTES).toBe(MAX_ACCOUNT_RESTRICTION_DAYS * 24 * 60);
    expect(temporaryAccountRestrictionUntilMs(0, nowMs)).toBe(0);
    expect(temporaryAccountRestrictionUntilMs(60_000, nowMs)).toBe(nowMs + 60_000);
    expect(temporaryAccountRestrictionUntilMs(MAX_ACCOUNT_RESTRICTION_MINUTES * 60_000, nowMs)).toBe(
      nowMs + MAX_ACCOUNT_RESTRICTION_MINUTES * 60_000,
    );
    expect(() => temporaryAccountRestrictionUntilMs(-1, nowMs)).toThrow(RangeError);
    expect(() => temporaryAccountRestrictionUntilMs(1.5, nowMs)).toThrow(RangeError);
    expect(new Date(PERMANENT_RESTRICTION_UNTIL_MS + 8 * 3_600_000).toISOString().slice(0, 10)).toBe("9999-12-31");
    expect(() => accountRestrictionUntilMs(-1, nowMs)).toThrow(RangeError);
    expect(() => accountRestrictionUntilMs(1.5, nowMs)).toThrow(RangeError);
    expect(() => accountRestrictionUntilMs(MAX_ACCOUNT_RESTRICTION_DAYS + 1, nowMs)).toThrow(RangeError);

    const store = new GameStore(":memory:");
    try {
      const account = store.createAccountWithCharacter("restrictionBounds", "pw", "Restriction Bounds");
      expect(store.setAccountBan(account.account.username, -1)).toBe(false);
      expect(store.setAccountMute(account.account.username, Number.NaN)).toBe(false);
      expect(store.setAccountBan(account.account.username, PERMANENT_RESTRICTION_UNTIL_MS + 1)).toBe(false);
      expect(store.setAccountMute(account.account.username, Number.MAX_SAFE_INTEGER)).toBe(false);
      expect(store.setAccountBan(account.account.username, PERMANENT_RESTRICTION_UNTIL_MS)).toBe(true);
      expect(store.getAccountById(account.account.id)!.banned_until).toBe(PERMANENT_RESTRICTION_UNTIL_MS);
      expect(store.authenticateOrRegister(account.account.username, "pw", false)).toEqual({
        ok: false,
        code: LOGIN_RESULT.BANNED_UNTIL,
        bannedUntil: PERMANENT_RESTRICTION_UNTIL_MS,
      });
    } finally {
      store.close();
    }
  });

  test("GameStore Atomic Equip/Delete/Exchange/Gift Invariants", () => {
    const store = new GameStore(":memory:");
    try {
      const a = store.createAccountWithCharacter("invUserA", "pw1", "道具測試A");
      const b = store.createAccountWithCharacter("invUserB", "pw2", "道具測試B");
      const chA = a.characters[0]!;
      const chB = b.characters[0]!;

      const hatA = store.grantItemToChar(chA.sn, 2002, 1, 30)!;
      expect(store.equipItem(chA.sn, 2, hatA.sn).ok).toBe(true);
      expect(store.getCharacterBySn(chA.sn)!.equip_2).toBe(2002);

      // Failed equip lookup must NOT clear existing equipped item in slot 2!
      expect(store.equipItem(chA.sn, 2, 9999999).ok).toBe(false);
      expect(store.getInventoryItem(chA.sn, hatA.sn)!.equipped).toBe(1);
      expect(store.getCharacterBySn(chA.sn)!.equip_2).toBe(2002);

      // Trading away an equipped item clears sender's equip_2 + sets equipped=0 on recipient
      const xfer = store.transferExchangeAssets(chA.sn, 100, [hatA.sn], chB.sn, 0, []);
      expect(xfer.ok).toBe(true);
      expect(store.getCharacterBySn(chA.sn)!.equip_2).toBe(0);
      expect(store.getInventoryItem(chB.sn, hatA.sn)!.equipped).toBe(0);

      // Deleting an equipped item even with part_slot=0 clears matching equip_X atomically
      const skinB = store.grantItemToChar(chB.sn, 2001, 1, 30)!;
      store.equipItem(chB.sn, 1, skinB.sn);
      store.db.prepare("UPDATE inventory SET part_slot = 0 WHERE sn = ?").run(skinB.sn);
      expect(store.deleteInventoryItem(chB.sn, skinB.sn)).toBe(true);
      expect(store.getCharacterBySn(chB.sn)!.equip_1).toBe(0);

      // Store boundaries reject a claimed sender-account mismatch without partial writes.
      const cashBeforeMismatch = store.getAccountById(a.account.id)!.cash;
      const lucciBeforeMismatch = store.getCharacterBySn(chB.sn)!.lucci;
      const inventoryBeforeMismatch = store.getInventory(chA.sn).length;
      const memosBeforeMismatch = store.getMemos(chA.char_id).length;
      const mismatchedGift = store.giftShopItem(a.account.id, chB.sn, a.account.id, 2001, chA.char_id, "must not commit");
      expect(mismatchedGift).toMatchObject({ ok: false, reason: "not_found" });
      expect(store.getAccountById(a.account.id)!.cash).toBe(cashBeforeMismatch);
      expect(store.getCharacterBySn(chB.sn)!.lucci).toBe(lucciBeforeMismatch);
      expect(store.getInventory(chA.sn).length).toBe(inventoryBeforeMismatch);
      expect(store.getMemos(chA.char_id).length).toBe(memosBeforeMismatch);

      // Gift by recipient nick resolves properly
      const gift = store.giftShopItem(a.account.id, chA.sn, a.account.id, 2001, "道具測試B", "by nick");
      expect(gift.ok).toBe(true);
      if (gift.ok) expect(gift.recipientCharSn).toBe(chB.sn);

      // A server-authorized 2P character may use the session's primary payer, while inventory stays bound to sender.
      const payerCashBefore = store.getAccountById(a.account.id)!.cash;
      const secondaryLucciBefore = store.getCharacterBySn(chB.sn)!.lucci;
      const secondaryGift = store.giftShopItem(b.account.id, chB.sn, a.account.id, 2003, chA.char_id, "2P payer");
      expect(secondaryGift).toMatchObject({ ok: true, newCash: payerCashBefore - 100, newLucci: secondaryLucciBefore });
      expect(store.getInventory(chA.sn).some((item) => item.item_id === 2003)).toBe(true);
    } finally {
      store.close();
    }
  });

  test("Cash grants and coupon redemption stay within the native u32 balance range", () => {
    const store = new GameStore(":memory:");
    try {
      const account = store.createAccountWithCharacter("cashCapUser", "pw", "Cash Cap");
      const char = account.characters[0]!;
      const maxed = store.grantCurrency(char.sn, 0, Number.MAX_SAFE_INTEGER)!;
      expect(maxed.acc.cash).toBe(MAX_CASH);
      expect(store.grantCurrency(char.sn, Number.MAX_SAFE_INTEGER + 1, 0)).toBeNull();
      const { buildS2C198CashUpdate } = require("../src/server/packets/shop.ts") as typeof import("../src/server/packets/shop.ts");
      const maxCashPacket = new PacketReader(buildS2C198CashUpdate(maxed.acc.cash).toUint8Array(), 3);
      expect([maxCashPacket.u16(), maxCashPacket.u32(), maxCashPacket.u8(), maxCashPacket.remaining]).toEqual([
        S2C_OP.CASH_BALANCE_UPDATE,
        MAX_CASH,
        0,
        0,
      ]);

      store.createCoupon({
        code: "CASHCAP",
        reward_item_id: 0,
        reward_lucci: 0,
        reward_cash: 1000,
        max_uses: 1,
        expires_at_ms: Date.now() + 60_000,
      });
      const redeemed = store.redeemCoupon(account.account.id, char.sn, "CASHCAP");
      expect(redeemed).toMatchObject({ ok: true, newCash: MAX_CASH });
      expect(store.getAccountById(account.account.id)?.cash).toBe(MAX_CASH);

      const other = store.createAccountWithCharacter("cashCapOther", "pw", "Cash Cap Other");
      const otherChar = other.characters[0]!;
      store.createCoupon({
        code: "COUPONBINDING",
        reward_item_id: 0,
        reward_lucci: 5,
        reward_cash: 7,
        max_uses: 1,
        expires_at_ms: Date.now() + 60_000,
      });
      const otherLucciBefore = otherChar.lucci;
      const otherInventoryBefore = store.getInventory(otherChar.sn).length;
      const mismatchedRedemption = store.redeemCoupon(account.account.id, otherChar.sn, "COUPONBINDING");
      expect(mismatchedRedemption).toMatchObject({ ok: false });
      expect(store.listCoupons().find((coupon) => coupon.code === "COUPONBINDING")?.uses).toBe(0);
      expect(store.getCharacterBySn(otherChar.sn)?.lucci).toBe(otherLucciBefore);
      expect(store.getInventory(otherChar.sn)).toHaveLength(otherInventoryBefore);
      expect(store.redeemCoupon(other.account.id, otherChar.sn, "COUPONBINDING")).toMatchObject({ ok: true });

      expect(() =>
        store.upsertShopItem({
          item_id: 4001,
          name: "Out-of-range price",
          slot_type: 2,
          part_slot: 0,
          price_lucci: 0,
          price_cash: MAX_CASH + 1,
          period_days: 30,
          qty: 1,
        }),
      ).toThrow("u32");
      const validShopItem = {
        item_id: 4002,
        name: "Range validation fixture",
        slot_type: 2,
        part_slot: 0,
        price_lucci: 0,
        price_cash: 0,
        period_days: 30,
        qty: 1,
      };
      expect(() => store.upsertShopItem({ ...validShopItem, item_id: MAX_U32 + 1 })).toThrow("u32");
      expect(() => store.upsertShopItem({ ...validShopItem, price_lucci: MAX_U32 + 1 })).toThrow("u32");
      expect(() => store.upsertShopItem({ ...validShopItem, slot_type: MAX_U16 + 1 })).toThrow("supported integer ranges");
      expect(() => store.upsertShopItem({ ...validShopItem, part_slot: -1 })).toThrow("supported integer ranges");
      expect(() => store.upsertShopItem({ ...validShopItem, part_slot: MAX_U8 + 1 })).toThrow("supported integer ranges");
      expect(() => store.upsertShopItem({ ...validShopItem, period_days: MAX_SHOP_PERIOD_DAYS + 1 })).toThrow(
        "supported integer ranges",
      );
      expect(() => store.upsertShopItem({ ...validShopItem, qty: MAX_SHOP_ITEM_QTY + 1 })).toThrow(
        "supported integer ranges",
      );

      const validCoupon = {
        code: "TOOBIGCASH",
        reward_item_id: 0,
        reward_lucci: 0,
        reward_cash: MAX_CASH + 1,
        max_uses: 1,
        expires_at_ms: Date.now() + 60_000,
      };
      expect(() => store.createCoupon(validCoupon)).toThrow("supported integer or currency ranges");
      expect(() => store.createCoupon({ ...validCoupon, reward_item_id: MAX_U32 + 1 })).toThrow(
        "supported integer or currency ranges",
      );
      expect(() => store.createCoupon({ ...validCoupon, expires_at_ms: Date.now() + 0.5 })).toThrow(
        "supported integer or currency ranges",
      );
      expect(() => store.createCoupon({ ...validCoupon, reward_lucci: MAX_LUCCI + 1 })).toThrow(
        "supported integer or currency ranges",
      );
      expect(() => store.createCoupon({ ...validCoupon, max_uses: Number.MAX_SAFE_INTEGER + 1 })).toThrow(
        "supported integer or currency ranges",
      );
    } finally {
      store.close();
    }
  });

  test("GameStore normalizes unrepresentable persisted Cash balances on open", () => {
    const dir = mkdtempSync(join(tmpdir(), "bnb-tw22-cash-"));
    const dbPath = join(dir, "store.sqlite");
    let store: GameStore | undefined;
    let reopened: GameStore | undefined;
    try {
      store = new GameStore(dbPath, false);
      const account = store.createAccountWithCharacter("legacyCashUser", "pw", "Legacy Cash");
      const negative = store.createAccountWithCharacter("legacyCashNegative", "pw", "Legacy Negative");
      const fractional = store.createAccountWithCharacter("legacyCashFraction", "pw", "Legacy Fraction");
      store.db.prepare("UPDATE accounts SET cash = ? WHERE id = ?").run(MAX_CASH + 100, account.account.id);
      store.db.prepare("UPDATE accounts SET cash = -100 WHERE id = ?").run(negative.account.id);
      store.db.prepare("UPDATE accounts SET cash = 10.75 WHERE id = ?").run(fractional.account.id);
      store.close();
      store = undefined;

      reopened = new GameStore(dbPath, false);
      expect(reopened.getAccountByUsername("legacyCashUser")?.cash).toBe(MAX_CASH);
      expect(reopened.getAccountByUsername("legacyCashNegative")?.cash).toBe(0);
      expect(reopened.getAccountByUsername("legacyCashFraction")?.cash).toBe(10);
    } finally {
      store?.close();
      reopened?.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("ensureSecondaryChar recovers from a globally unique charId collision", () => {
    const store = new GameStore(":memory:");
    try {
      const primary = store.createAccountWithCharacter("collisionMain", "pw", "Collision Main");
      const occupied = store.createAccountWithCharacter("collisionMain_2P", "pw", "Collision 2P");
      const companion = store.ensureSecondaryChar(primary.account.id);
      expect(companion).not.toBeNull();
      expect(companion).toMatchObject({
        account_id: primary.account.id,
        slot: 1,
        char_id: `collisionMain_2P_${primary.account.id}`,
        nick: `Collision Main_2P_${primary.account.id}`,
        char_type: 2,
        char_color: 2,
      });
      expect(companion?.char_id).not.toBe(occupied.characters[0]!.char_id);
      expect(store.ensureSecondaryChar(primary.account.id)?.sn).toBe(companion?.sn);
    } finally {
      store.close();
    }
  });

  test("Fx.idd sub_6731A0, CItemMan LCG Simulation, S2C 83 RoomDetail, S2C 180, & S2C 19 Level/Grade", () => {
    const { decryptFxIdd, FX_IDD_KEY, loadFxGameData, simulateMatchItemTable } =
      require("../src/protocol/fxidx.ts") as typeof import("../src/protocol/fxidx.ts");
    const { buildS2C19EnterSuccess, buildS2C83RoomDetail, buildS2C180SpawnItem } =
      require("../src/server/packets.ts") as typeof import("../src/server/packets.ts");

    // 1. decryptFxIdd: maskId=0 passthrough vs sub_6731A0 non-aligned decrypt
    const plain = new Uint8Array([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa]);
    expect(Array.from(decryptFxIdd(plain, 0))).toEqual(Array.from(plain));

    const mask = 0xaeb8ab90;
    const enc = new Uint8Array(plain.length);
    const encView = new DataView(enc.buffer);
    const plainView = new DataView(plain.buffer);
    const p0 = plainView.getUint32(0, true);
    const p1 = plainView.getUint32(4, true);
    encView.setUint32(0, (p0 ^ mask ^ FX_IDD_KEY) >>> 0, true);
    const k1 = Math.imul(1, Math.imul(967, 2021)) >>> 0;
    encView.setUint32(4, (p1 ^ p0 ^ k1 ^ FX_IDD_KEY) >>> 0, true);
    enc[8] = plain[8]! ^ (p1 & 0xff);
    enc[9] = plain[9]! ^ ((p1 >>> 8) & 0xff);
    expect(Array.from(decryptFxIdd(enc, mask))).toEqual(Array.from(plain));

    // 2. Real Fx.idx + Fx.idd load & CItemMan LCG simulation on Village10 & Bonus01
    const fxData = loadFxGameData("Fx.idx", "Fx.idd");
    expect(fxData).not.toBeNull();
    if (fxData) {
      expect(fxData.items.length).toBe(131);
      expect(fxData.objectNames.length).toBe(1187);
      const simA = simulateMatchItemTable(fxData, "Village10", 0x12345678);
      const simB = simulateMatchItemTable(fxData, "Village10", 0x12345678);
      expect(simA.size).toBeGreaterThan(20);
      expect(Array.from(simA.entries())).toEqual(Array.from(simB.entries()));
      for (const kind of simA.values()) {
        expect(kind).toBeGreaterThanOrEqual(0);
        expect(kind).toBeLessThan(131);
      }
      const bonus = simulateMatchItemTable(fxData, "Bonus01", 0x12345678);
      expect(bonus.size).toBeGreaterThan(20);
      const practice = simulateMatchItemTable(fxData, "Village10", 0x12345678, true);
      expect(Array.from(practice.values()).includes(87)).toBe(false);
    }

    // 3. S2C 83 RoomDetail (`sub_4C3DEB`) & S2C 180 (`sub_4EAC86`)
    const r83Empty = new PacketReader(buildS2C83RoomDetail(null, () => undefined).toUint8Array(), 3);
    expect([r83Empty.u16(), r83Empty.u8(), r83Empty.remaining]).toEqual([83, 0, 0]);

    const dummyChar = {
      sn: 55,
      account_id: 1,
      slot: 0,
      char_id: "hero1",
      nick: "測試英雄",
      gender: 1,
      level: 14,
      exp: 500,
      lucci: 9000,
      wins: 3,
      draws: 0,
      losses: 1,
      char_type: 2,
      char_color: 8,
      rank_flag: 3,
      guild_id: 7,
      title: "",
      intro: "",
      equip_0: 0,
      equip_1: 0,
      equip_2: 0,
      equip_3: 0,
      equip_4: 0,
      equip_5: 0,
      equip_6: 0,
      equip_7: 0,
      equip_8: 0,
      equip_9: 0,
    };
    const dummyRoom = {
      roomSn: 1001,
      roomIdx: 0,
      channelEntryIndex: 0,
      title: "DetailRoom",
      password: "",
      mannerFlag: false,
      mode: 0,
      mapSub: 0,
      mapId: 302,
      stateFlag: 0,
      maxPlayers: 8,
      requestedMaxPlayers: 8,
      ruleFlags: 0,
      itemMode: 1,
      hostSlot: 0,
      roomKey: 12345,
      nextBombId: 1,
      matchStartMs: null,
      matchInitialized: false,
      hasUnverifiedClientDeath: false,
      slots: Array.from({ length: 8 }, (_, i) => ({
        slotIndex: i,
        open: true,
        sessionId: i === 0 ? 1 : null,
        charSn: i === 0 ? 55 : null,
        ready: i === 0,
        team: 0,
        avatar: { open: true, isHost: i === 0, readyOrStateBit: 0, rawByte0: i === 0 ? 2 : 0, charId: 2, colorId: 8 },
        loaded: false,
        alive: i === 0,
      })),
    };
    const r83 = new PacketReader(buildS2C83RoomDetail(dummyRoom, (sn) => (sn === 55 ? dummyChar : undefined)).toUint8Array(), 3);
    expect(r83.u16()).toBe(83);
    expect(r83.u8()).toBe(1);
    expect([r83.u8(), r83.u8(), r83.str(), r83.u16(), r83.u8(), r83.u8()]).toEqual([1, 2, "測試英雄", 14, 3, 1]);
    for (let i = 1; i < 8; i++) expect(r83.u8()).toBe(0);
    expect(r83.u32()).toBe(0);
    expect(r83.remaining).toBe(0);

    const r180 = new PacketReader(buildS2C180SpawnItem(DYNAMIC_ITEM_INDEX.START, 4, 5, 9).toUint8Array(), 3);
    expect([r180.u16(), r180.u8(), r180.u8(), r180.u8(), r180.u8(), r180.remaining]).toEqual([
      S2C_OP.GAME_SPAWN_NEW_ITEM,
      DYNAMIC_ITEM_INDEX.START,
      4,
      5,
      9,
      0,
    ]);

    // 4. S2C 19 (`sub_5ED779`) & S2C 4 (`sub_566E08`) exact CUserDynamicInfo layout (level, grade, char_type, qmark=0)
    const r19 = new PacketReader(buildS2C19EnterSuccess([dummyChar]).toUint8Array(), 3);
    expect(r19.u16()).toBe(19);
    expect([
      r19.u8(),
      r19.u16(),
      r19.u8(),
      r19.u32(),
      r19.u8(),
      r19.u8(),
      r19.u32(),
      r19.u32(),
      r19.u8(),
      r19.u32(),
      r19.u8(),
      r19.u16(),
      r19.u8(),
      r19.u8(),
      r19.str(),
      r19.u8(),
      r19.u8(),
      r19.remaining,
    ]).toEqual([1, 14, 3, 0, 3, 1, 9000, 0, 0, 0, 2, 0, 0, 0, "測試英雄", 0, 0, 0]);

    const { buildS2C4LoginSuccess, buildS2C61PasswordRecovery } =
      require("../src/server/packets.ts") as typeof import("../src/server/packets.ts");
    const r4 = new PacketReader(
      buildS2C4LoginSuccess(
        {
          id: 1,
          username: "hero1",
          password_hash: "",
          banned_until: 0,
          muted_until: 0,
          pcbang: 0,
          cash: 0,
          auth_flag: 1,
          ssn: "",
          email: "",
          created_at: 0,
        },
        [{ ...dummyChar, sn: 55, account_id: 1, slot: 0, char_id: "hero1" }],
      ).toUint8Array(),
      3,
    );
    expect([r4.u16(), r4.u8(), r4.u16(), r4.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.OK, 1, 1]);
    expect([
      r4.u32(),
      r4.u32(),
      r4.u32(),
      r4.u32(),
      r4.str(),
      r4.u8(),
      r4.u32(),
      r4.str(),
      r4.u32(),
      r4.u8(),
      r4.u16(),
      r4.u8(),
      r4.u8(),
      r4.u8(),
      r4.u32(),
      r4.u16(),
    ]).toEqual([0, 0, 0, 55, "hero1", 1, 55, "測試英雄", 0, 0, 14, 3, 0, 0, 0, 0]);
    expect([r4.u8(), r4.u8(), r4.u8(), r4.u8(), r4.u16(), r4.u8(), r4.u32(), r4.remaining]).toEqual([
      0, 0, 0, 0, 0, 0, 0, 0,
    ]);

    // 5. SmartBodyReader rejects truncated headers/strings cleanly
    expect(() => new SmartBodyReader(new Uint8Array([1, 2])).u32()).toThrow(RangeError);
    expect(() => new SmartBodyReader(new Uint8Array([99, 0, 0, 0, 0x41])).str()).toThrow(RangeError);

    // 6. buildS2C148MatchEnd includes CGOGameResultSurvival (mode=10) & CGOGameResultCaptain (mode=12) per-slot fields
    const r148Surv = new PacketReader(
      buildS2C148MatchEnd(0, 0, [{ slot: 0, type: 1, sn: 55, outcome: 0 }], 10).toUint8Array(),
      3,
    );
    expect(r148Surv.u16()).toBe(148);
    r148Surv.skip(5); // header
    expect(r148Surv.u8()).toBe(1); // slot 0 type=1
    r148Surv.skip(33); // base human payload (4+1+1+1+1+4+1+4+2+2+2+1+1+2+2+4)
    expect([r148Surv.u8(), r148Surv.u8()]).toEqual([0, 0]); // Survival +2B
    for (let s = 1; s < 8; s++) expect(r148Surv.u8()).toBe(0);
    expect([r148Surv.u8(), r148Surv.remaining]).toEqual([0, 0]); // niceBanner + EOF

    const r148Cap = new PacketReader(
      buildS2C148MatchEnd(0, 0, [{ slot: 0, type: 1, sn: 55, outcome: 0 }, { slot: 1, type: 2, outcome: 2 }], 12).toUint8Array(),
      3,
    );
    expect(r148Cap.u16()).toBe(148);
    r148Cap.skip(5);
    expect(r148Cap.u8()).toBe(1);
    r148Cap.skip(33);
    expect([r148Cap.u8(), r148Cap.i32()]).toEqual([0, -1]); // Captain human +1B+4B
    expect([r148Cap.u8(), r148Cap.u8(), r148Cap.u8(), r148Cap.u8(), r148Cap.u16(), r148Cap.i32()]).toEqual([
      2,
      2,
      0,
      0,
      0,
      -1,
    ]); // Captain AI +4B
    for (let s = 2; s < 8; s++) expect(r148Cap.u8()).toBe(0);
    expect([r148Cap.u8(), r148Cap.remaining]).toEqual([0, 0]);

    // 7. S2C 168 timing sync layout & loadConfig / ClientSession cache helpers
    const r168 = new PacketReader(buildS2C168TimingSync(11, 22, 33, 4).toUint8Array(), 3);
    expect([r168.u16(), r168.u32(), r168.u32(), r168.u32(), r168.u8(), r168.remaining]).toEqual([168, 11, 22, 33, 4, 0]);

    const prevLoginPort = process.env.BNB_LOGIN_PORT;
    const prevAdminPort = process.env.BNB_ADMIN_PORT;
    try {
      process.env.BNB_LOGIN_PORT = "not-a-port";
      expect(() => loadConfig()).toThrow("Invalid port in BNB_LOGIN_PORT");
      delete process.env.BNB_LOGIN_PORT;
      process.env.BNB_ADMIN_PORT = "-1";
      expect(loadConfig().adminPort).toBe(-1);
    } finally {
      if (prevLoginPort === undefined) delete process.env.BNB_LOGIN_PORT;
      else process.env.BNB_LOGIN_PORT = prevLoginPort;
      if (prevAdminPort === undefined) delete process.env.BNB_ADMIN_PORT;
      else process.env.BNB_ADMIN_PORT = prevAdminPort;
    }

    const noopSock = { remoteAddress: "127.0.0.1", write: () => 0, end: () => {} } as unknown as NonNullable<
      ClientSession["socket"]
    >;
    const cacheSess = new ClientSession(99, "channel", noopSock, { onFrame: () => {}, onClose: () => {} });
    const c1 = { ...dummyChar, sn: 55, lucci: 100 };
    const c2 = { ...dummyChar, sn: 56, char_id: "c2", lucci: 200 };
    cacheSess.characters = [c1, c2];
    cacheSess.localChars = [c1];
    cacheSess.activeChar = c1;
    expect(cacheSess.activeChars.map((c) => c.sn)).toEqual([55]);
    cacheSess.updateCachedChar({ ...c1, lucci: 777 });
    expect(cacheSess.activeChar.lucci).toBe(777);
    expect(cacheSess.localChars[0]!.lucci).toBe(777);
    expect(cacheSess.characters[0]!.lucci).toBe(777);

    // 8. Fx.idx Attr/ItemAttr coin category 97/99, S2C 141 coin extra bytes, S2C 71 FindUser, & Captain flag
    const fxGame = loadFxGameData();
    if (fxGame) {
      expect(fxGame.items[58]?.category).toBe(99); // LucciCoin
      expect(fxGame.items[68]?.category).toBe(97); // Treasure1
      expect(fxGame.items[1]?.category).not.toBe(97);
    }
    const r141Base = new PacketReader(buildS2C141TrapBubble(0, 2, 1).toUint8Array(), 3);
    expect([r141Base.u16(), r141Base.u8(), r141Base.u8(), r141Base.u8(), r141Base.remaining]).toEqual([
      141, 0, 2, 1, 0,
    ]);
    const r141Coin = new PacketReader(
      buildS2C141TrapBubble(1, 3, 58, { mult: 1, pcRoomBonus: 0 }).toUint8Array(),
      3,
    );
    expect([
      r141Coin.u16(),
      r141Coin.u8(),
      r141Coin.u8(),
      r141Coin.u8(),
      r141Coin.u8(),
      r141Coin.u8(),
      r141Coin.remaining,
    ]).toEqual([141, 1, 3, 58, 1, 0, 0]);

    const r71Miss = new PacketReader(buildS2C71FindUserResult({ found: false }).toUint8Array(), 3);
    expect([r71Miss.u16(), r71Miss.u8(), r71Miss.remaining]).toEqual([71, 0, 0]);

    const r71Hit = new PacketReader(
      buildS2C71FindUserResult({
        found: true,
        targetId: "friend1",
        serverKind: 10,
        channelIdx: 2,
        serverName: "CH-1",
        roomNum: 3,
        roomName: "RoomTitle",
      }).toUint8Array(),
      3,
    );
    expect([
      r71Hit.u16(),
      r71Hit.u8(),
      r71Hit.str(),
      r71Hit.u8(),
      r71Hit.u32(),
      r71Hit.str(),
      r71Hit.u16(),
      r71Hit.str(),
      r71Hit.remaining,
    ]).toEqual([71, 1, "friend1", 10, 2, "CH-1", 3, "RoomTitle", 0]);

    const r148CapFlag = new PacketReader(
      buildS2C148MatchEnd(0, 0, [{ slot: 0, type: 1, sn: 55, outcome: 0, captainFlag: 1 }], 12).toUint8Array(),
      3,
    );
    r148CapFlag.skip(2 + 5 + 1 + 33);
    expect([r148CapFlag.u8(), r148CapFlag.i32()]).toEqual([1, -1]);

    // Seventh-Pass S2C 220/221/222 (`sub_544049`, `sub_53E0E5`, `sub_53EC90`)
    const r220 = new PacketReader(
      buildS2C220UserAvatar([{ partSlot: 1, itemId: 1001 }], 6001, 4).toUint8Array(),
      3,
    );
    expect([r220.u16(), r220.u8(), r220.u8(), r220.u16(), r220.u16(), r220.u8(), r220.u16(), r220.u16(), r220.remaining]).toEqual([
      220,
      1,
      1,
      1001,
      6001,
      4,
      0,
      0,
      0,
    ]);

    const r221 = new PacketReader(
      buildS2C221CoupleAvatar([{ partSlot: 2, itemId: 2001 }], 0, 2, 12, 5).toUint8Array(),
      3,
    );
    expect([
      r221.u16(),
      r221.u8(),
      r221.u8(),
      r221.u16(),
      r221.u16(),
      r221.u8(),
      r221.u16(),
      r221.u16(),
      r221.u32(),
      r221.u32(),
      r221.remaining,
    ]).toEqual([221, 1, 2, 2001, 0, 2, 0, 0, 12, 5, 0]);

    const r222 = new PacketReader(buildS2C222CoupleMsg("一起爆爆王！").toUint8Array(), 3);
    expect([r222.u16(), r222.str(), r222.remaining]).toEqual([222, "一起爆爆王！", 0]);

    // Eighth-Pass `CUser::sub_4A42E8` vs `UserSimpleInfo::sub_4A4FBD` + 11-per-page cap + `S2C 240`
    const sampleChar = {
      sn: 7,
      account_id: 1,
      slot: 0,
      char_id: "heroTW",
      nick: "英雄",
      title: "",
      gender: 1,
      char_type: 4,
      char_color: 2,
      level: 19,
      exp: 4,
      wins: 25,
      draws: 3,
      losses: 8,
      lucci: 9000,
      rank_flag: 5,
      guild_id: 42,
      equip_1: 1001,
      equip_2: 2001,
      equip_3: 0,
      intro: "",
      created_at: 0,
    };
    const cUser = toPlayerPacket(sampleChar, 0, { idDecoItemId: 5001, levelIconItemId: 18 });
    expect([
      cUser.charColor,
      cUser.level,
      cUser.rankFlag,
      cUser.wins,
      cUser.draws,
      cUser.losses,
      cUser.exp,
      cUser.guildUnk,
    ]).toEqual([5, 5, 19, 5001, 18, 42, 0, 42]);

    const simple = toUserSimpleInfoPacket({
      char: sampleChar,
      isOnline: true,
      guildIconVer: 3,
      idDecoItemId: 5001,
      levelIconItemId: 18,
    });
    expect([
      simple.charId,
      simple.charType,
      simple.charColor,
      simple.level,
      simple.rankFlag,
      simple.wins,
      simple.draws,
      simple.losses,
      simple.guildUnk,
      simple.equip1,
    ]).toEqual(["heroTW", 1, 5, 5, 19, 5001, 18, 42, 3, 1001]);

    // Pass-12 S2C 211 live Lucci delta & S2C 93 mannerFlag/mode
    const r211 = new PacketReader(buildS2C211LucciUpdate(9000, 14000).toUint8Array(), 3);
    expect([r211.u16(), r211.u32(), r211.u8(), r211.u32(), r211.u8(), r211.remaining]).toEqual([
      S2C_OP.LUCCI_DELTA_SYNC,
      9000,
      0,
      14000,
      0,
      0,
    ]);
    const r93 = new PacketReader(buildS2C93RoomInfoChanged("Pass12", "pw", true, ROOM_MODE.CAPTAIN).toUint8Array(), 3);
    expect([r93.u16(), r93.str(), r93.str(), r93.u8(), r93.u8(), r93.remaining]).toEqual([
      S2C_OP.ROOM_INFO_CHANGED,
      "Pass12",
      "pw",
      1,
      ROOM_MODE.CAPTAIN,
      0,
    ]);

    const manyChars = Array.from({ length: 15 }, (_, idx) => ({ ...sampleChar, sn: idx + 1, char_id: `u${idx}` }));
    const r69Cap = new PacketReader(buildS2C69OnlineUsers(0, manyChars).toUint8Array(), 3);
    expect([r69Cap.u16(), r69Cap.u16(), r69Cap.u8()]).toEqual([S2C_OP.ONLINE_USER_LIST, 0, 11]);
    const r66Cap = new PacketReader(buildS2C66Friends(1, manyChars).toUint8Array(), 3);
    expect([r66Cap.u16(), r66Cap.u16(), r66Cap.u8()]).toEqual([S2C_OP.FRIEND_OR_GUILD_USER_LIST, 1, 11]);
    const r240Cap = new PacketReader(buildS2C240TopUsers(manyChars).toUint8Array(), 3);
    expect([r240Cap.u16(), r240Cap.u8()]).toEqual([S2C_OP.LOBBY_TOP_USERS, 3]);
    for (let i = 0; i < 3; i++) expect(readPlayerPacket(r240Cap).charId).toBe(`u${i}`);
    expect(r240Cap.remaining).toBe(0);

    const r256Multi = new PacketReader(
      buildS2C256GuildSync([{ char: sampleChar, guildIconVer: 3 }, null]).toUint8Array(),
      3,
    );
    expect([r256Multi.u16(), r256Multi.u8()]).toEqual([S2C_OP.LOCAL_USER_GUILD_SYNC, 1]);
    const p256 = readPlayerPacket(r256Multi);
    expect([p256.rankFlag, p256.losses, p256.guildUnk]).toEqual([19, 42, 3]);
    expect([r256Multi.u32(), r256Multi.u8(), r256Multi.u8(), r256Multi.remaining]).toEqual([42, 0, 0, 0]);

    // S2C 115 wire parity: CExchangeStage::sub_557A68 reads 6B (omit extra), CPrepareStage::sub_4D2190 reads 7B
    const r115Ex = new PacketReader(buildS2C115SlotEquip(1, 2, 1, 3, 2001).toUint8Array(), 3);
    expect([r115Ex.u16(), r115Ex.u8(), r115Ex.u8(), r115Ex.u8(), r115Ex.u8(), r115Ex.u16()]).toEqual([
      S2C_OP.ROOM_SLOT_EQUIP_SYNC, 1, 2, 1, 3, 2001,
    ]);
    expect(r115Ex.remaining).toBe(0);
    const r115Prep = new PacketReader(buildS2C115SlotEquip(3, 2, 1, 4, 2002, 0).toUint8Array(), 3);
    expect([
      r115Prep.u16(),
      r115Prep.u8(),
      r115Prep.u8(),
      r115Prep.u8(),
      r115Prep.u8(),
      r115Prep.u16(),
      r115Prep.u8(),
    ]).toEqual([S2C_OP.ROOM_SLOT_EQUIP_SYNC, 3, 2, 1, 4, 2002, 0]);
    expect(r115Prep.remaining).toBe(0);

    // S2C 110 & S2C 111 vote-kick wire parity (`sub_4D54B1` + `sub_4DCA51`)
    const r110 = new PacketReader(buildS2C110VoteKickAsk(888, "提案者").toUint8Array(), 3);
    expect([r110.u16(), r110.u32(), r110.str(), r110.remaining]).toEqual([
      S2C_OP.ROOM_VOTE_KICK_PROMPT,
      888,
      "提案者",
      0,
    ]);
    const r111Send = new PacketReader(buildS2C111VoteKickResult(VOTE_KICK_STATUS.SEND_BAN_MSG).toUint8Array(), 3);
    expect([r111Send.u16(), r111Send.u8(), r111Send.remaining]).toEqual([
      S2C_OP.ROOM_VOTE_KICK_STATUS,
      VOTE_KICK_STATUS.SEND_BAN_MSG,
      0,
    ]);
    const r111Proc = new PacketReader(buildS2C111VoteKickResult(VOTE_KICK_STATUS.PROCESS_BAN_MSG).toUint8Array(), 3);
    expect([r111Proc.u16(), r111Proc.u8(), r111Proc.remaining]).toEqual([
      S2C_OP.ROOM_VOTE_KICK_STATUS,
      VOTE_KICK_STATUS.PROCESS_BAN_MSG,
      0,
    ]);
    for (const status of [VOTE_KICK_STATUS.BAN_USER, VOTE_KICK_STATUS.CANNOT_BAN, VOTE_KICK_STATUS.BAN_REFLECT]) {
      const r111Nick = new PacketReader(buildS2C111VoteKickResult(status, "被投票者").toUint8Array(), 3);
      expect([r111Nick.u16(), r111Nick.u8(), r111Nick.str(), r111Nick.remaining]).toEqual([
        S2C_OP.ROOM_VOTE_KICK_STATUS,
        status,
        "被投票者",
        0,
      ]);
    }
    expect(C2S_OP.SET_PREMIUM_ITEM_STATUS).toBe(74);
    expect(SLOT_LEAVE_REASON.VOTE_KICKED).toBe(2);

    // S2C 61 Password Recovery (`CLoginStage::sub_567CCD`) wire parity
    const r61Ok = new PacketReader(buildS2C61PasswordRecovery(PASSWORD_RECOVERY_RESULT.OK, "twUser", "a1b2c3d4e5").toUint8Array(), 3);
    expect([r61Ok.u16(), r61Ok.u8(), r61Ok.str(), r61Ok.str(), r61Ok.remaining]).toEqual([
      S2C_OP.PASSWORD_RECOVERY_RESULT,
      PASSWORD_RECOVERY_RESULT.OK,
      "twUser",
      "a1b2c3d4e5",
      0,
    ]);
    for (const errSt of [
      PASSWORD_RECOVERY_RESULT.NOT_EXIST_USER,
      PASSWORD_RECOVERY_RESULT.PW_NOT_MATCH,
      PASSWORD_RECOVERY_RESULT.FAILED,
    ]) {
      const r61Err = new PacketReader(buildS2C61PasswordRecovery(errSt).toUint8Array(), 3);
      expect([r61Err.u16(), r61Err.u8(), r61Err.remaining]).toEqual([
        S2C_OP.PASSWORD_RECOVERY_RESULT,
        errSt,
        0,
      ]);
    }
    expect(SHOP_BUY_RESULT.NOT_REGISTERED_USER).toBe(3);
    expect(SHOP_BUY_RESULT.NEXON_PASS_MISMATCH).toBe(14);
    expect(VOTE_KICK_STATUS.BAN_REFLECT).toBe(5);
  });

  test("Fx.idd entry bounds are checked before allocation and malformed maps fail closed", () => {
    const dir = mkdtempSync(join(tmpdir(), "bnb-tw22-fx-bounds-"));
    const fxIddPath = join(dir, "Fx.idd");
    writeFileSync(fxIddPath, Uint8Array.of(0x01, 0x02, 0x03));
    const malformedData: FxGameData = {
      fxIddPath,
      entries: new Map([
        ["Map/oversized", { offset: 0xffff_ffff, size: 0x7fff_ffff, maskId: 0, flags: 0 }],
      ]),
      items: [],
      objectNames: [],
      tileCategories: new Map(),
      bmdCache: new Map(),
    };
    try {
      // The invalid index range must not allocate its claimed 2 GiB or escape the map fallback path.
      expect(getMapSpawnCount(malformedData, "oversized")).toBe(8);
      expect(malformedData.bmdCache.get("Map/oversized")).toBeNull();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Fx BMD parsing caps variable-count allocations and cache uses bounded LRU", () => {
    const buildEmptyMap = (): Buffer => {
      const bmd = Buffer.alloc(88);
      bmd.writeInt32LE(1, 0); // cols
      bmd.writeInt32LE(1, 4); // rows
      bmd.writeInt32LE(0, 8); // spawn points
      bmd.writeInt32LE(0, 64); // auxiliary records
      bmd.writeInt32LE(0, 76); // overrides
      bmd.writeInt32LE(100, 80); // drop rate
      bmd.writeInt32LE(0, 84); // fixed drops
      return bmd;
    };
    const parse = (bmd: Uint8Array) => parseBmdMap(bmd, [], new Map());

    expect(parse(buildEmptyMap())?.rows).toBe(1);
    for (const badSpawnCount of [-1, MAX_FX_BMD_SPAWN_POINTS + 1]) {
      const bmd = buildEmptyMap();
      bmd.writeInt32LE(badSpawnCount, 8);
      expect(parse(bmd)).toBeNull();
    }
    const negativeAuxCount = buildEmptyMap();
    negativeAuxCount.writeInt32LE(-1, 64);
    expect(parse(negativeAuxCount)).toBeNull();
    const oversizedAuxCount = buildEmptyMap();
    oversizedAuxCount.writeInt32LE(0x7fff_ffff, 64);
    expect(parse(oversizedAuxCount)).toBeNull();
    const truncatedOverride = buildEmptyMap();
    truncatedOverride.writeInt32LE(1, 76);
    expect(parse(truncatedOverride)).toBeNull();
    const tooManyOverrides = buildEmptyMap();
    tooManyOverrides.writeInt32LE(MAX_FX_BMD_RULE_ENTRIES + 1, 76);
    expect(parse(tooManyOverrides)).toBeNull();
    const tooManyFixedDrops = buildEmptyMap();
    tooManyFixedDrops.writeInt32LE(MAX_FX_BMD_RULE_ENTRIES + 1, 84);
    expect(parse(tooManyFixedDrops)).toBeNull();
    const truncatedFixedDrop = buildEmptyMap();
    truncatedFixedDrop.writeInt32LE(1, 84);
    expect(parse(truncatedFixedDrop)).toBeNull();

    const overlongName = Buffer.alloc(96 + MAX_FX_BMD_RULE_NAME_BYTES + 1);
    overlongName.writeInt32LE(1, 0);
    overlongName.writeInt32LE(1, 4);
    overlongName.writeInt32LE(0, 8);
    overlongName.writeInt32LE(0, 64);
    overlongName.writeInt32LE(1, 76); // one override
    overlongName.writeInt32LE(MAX_FX_BMD_RULE_NAME_BYTES + 1, 80);
    expect(parse(overlongName)).toBeNull();

    const data: FxGameData = {
      fxIddPath: "",
      entries: new Map(),
      items: [],
      objectNames: [],
      tileCategories: new Map(),
      bmdCache: new Map(),
    };
    for (let i = 0; i < MAX_FX_BMD_CACHE_ENTRIES; i++) getMapSpawnCount(data, `cache-${i}`);
    getMapSpawnCount(data, "cache-0"); // Make the oldest entry recently used.
    getMapSpawnCount(data, `cache-${MAX_FX_BMD_CACHE_ENTRIES}`);
    expect(data.bmdCache.size).toBe(MAX_FX_BMD_CACHE_ENTRIES);
    expect(data.bmdCache.has("Map/cache-0")).toBe(true);
    expect(data.bmdCache.has("Map/cache-1")).toBe(false);
    expect(data.bmdCache.has(`Map/cache-${MAX_FX_BMD_CACHE_ENTRIES}`)).toBe(true);
  });

  test("Canonical Opcode Registry Bijection, Known-Layout Behavior & Dispatch-Recognition Smoke Test", () => {
    const assertBijection = (
      forward: Record<string, number>,
      reverse: ReadonlyMap<number, string>,
      expectedCount?: number,
    ) => {
      const entries = Object.entries(forward);
      const uniqueVals = new Set(entries.map(([, v]) => v));
      expect(uniqueVals.size).toBe(entries.length);
      if (expectedCount !== undefined) {
        expect(entries.length).toBe(expectedCount);
      }
      expect(reverse.size).toBe(entries.length);
      for (const [name, num] of entries) {
        expect(reverse.get(num)).toBe(name);
      }
    };

    assertBijection(C2S_OP, C2S_OP_NAME, 181);
    assertBijection(S2C_OP, S2C_OP_NAME, 229);
    assertBijection(STAGE_ID, STAGE_ID_NAME, 12);
    assertBijection(ROOM_MODE, ROOM_MODE_NAME, 11);
    assertBijection(UDP_OP, UDP_OP_NAME, 6);

    expect(Object.values(CHANNEL_TYPE)).toEqual([10, 18, 77, 128]);
    expect(MTUDP_CONTROL.KEEPALIVE_ACK).toBe(0x04);
    expect(formatC2SOp(C2S_OP.WEB_TOKEN_LOGIN)).toBe("WEB_TOKEN_LOGIN(11)");
    expect(formatC2SOp(65534)).toBe("UNKNOWN(65534)");
    expect(formatS2COp(S2C_OP.ROOM_QUICK_ITEM_OR_GAME_SYNC)).toBe("ROOM_QUICK_ITEM_OR_GAME_SYNC(165)");
    expect(formatS2COp(65534)).toBe("UNKNOWN(65534)");

    // The checks below exercise known packet layouts/behaviors for C2S 0 and C2S 11.
    // The later 181-opcode probe is only a dispatch-recognition smoke test, not feature coverage.
    const store = new GameStore(":memory:");
    try {
      const cfg = loadConfig({ dbPath: ":memory:" });
      const emptyBuf = new Uint8Array(0);
      const resourceSmart = buildSmartStream(new Uint8Array([0x41, 0x42, 0x43]));
      expect(smartStreamVersion(resourceSmart)).not.toBe(0);
      const smartData: SmartDataCache = {
        csysstr: resourceSmart,
        filterstr: resourceSmart,
        stringtable: emptyBuf,
        fxstock: emptyBuf,
        packagemap: emptyBuf,
        multisvr: resourceSmart,
        dynimg: resourceSmart,
        dynmapinfo: resourceSmart,
        channelList: buildChannelListSmartStream([
          {
            name: "ch0",
            maxUsers: 100,
            channelKind: 2,
            chType: CHANNEL_TYPE.NORMAL,
            communityTag: 0,
            restrictionFlags: 0,
            tabIndex: 0,
            minGrade: 0,
            maxGrade: 250,
            minLevel: 0,
            maxLevel: 250,
          },
        ]),
        maps: [],
      };
      const tokens = new Map<number, AuthTokenEntry>();
      const sessions = new Map<number, ClientSession>();
      const rooms = new RoomManager(store, () => [], (id) => sessions.get(id));
      const router = new PacketRouter({
        config: cfg,
        store,
        smartData,
        rooms,
        tokens,
        getAllSessions: () => sessions.values(),
        getActiveChannelCount: () => 0,
        getPortInfo: () => ({ loginPort: 27000, gamePort: 27020, shopPort: 27025, guildIconPort: 27026 }),
      });

      const clientDec = new TcpFrameDecoder({
        isServerSide: false,
        initialKey: SOCKET_CONSTANTS.INIT_KEY,
        degree: 0,
        isConnect: true,
      });
      const outFrames: Array<{ op: number; reader: PacketReader }> = [];
      const fakeSock = {
        remoteAddress: "127.0.0.1",
        write: (chunk: Uint8Array) => {
          for (const f of clientDec.push(new Uint8Array(chunk))) {
            const reader = new PacketReader(f.payload, f.degree);
            const op = reader.u16();
            outFrames.push({ op, reader });
          }
          return chunk.length;
        },
        end: () => {},
      } as unknown as NonNullable<ClientSession["socket"]>;

      const sess = new ClientSession(1, "login", fakeSock, { onFrame: () => {}, onClose: () => {} });
      sess.sendGreeting();
      clientDec.setSeed(sess.sockKey);
      clientDec.setDegree(3);
      outFrames.length = 0;

      // C2S 0 has four verified u32 resource versions and should emit four ordered sync replies.
      const bootPayload = PacketWriter.base(C2S_OP.BOOT_RESOURCE_CRC_CHECK, 2)
        .u32(0)
        .u32(0)
        .u32(0)
        .u32(0)
        .toUint8Array();
      expect(
        router.dispatch(sess, {
          opcode: C2S_OP.BOOT_RESOURCE_CRC_CHECK,
          degree: 2,
          seedByte: sess.sockKey,
          rollingKey: SOCKET_CONSTANTS.INIT_KEY,
          payload: bootPayload,
        }),
      ).toBe(true);
      expect(outFrames.map((frame) => frame.op)).toEqual([
        S2C_OP.DYN_IMG_RESOURCE_SYNC,
        S2C_OP.SYS_STRINGS_RESOURCE_SYNC,
        S2C_OP.MULTISVR_RESOURCE_SYNC,
        S2C_OP.CURSE_FILTER_RESOURCE_SYNC,
      ]);
      for (const frame of outFrames) {
        expect(frame.reader.u8()).toBe(1);
        expect(Array.from(frame.reader.smartStream())).toEqual(Array.from(resourceSmart));
        expect(frame.reader.remaining).toBe(0);
      }
      outFrames.length = 0;

      // C2S 11's GI= wire shape is known, but no trusted issuer/token validator exists.
      // It must fail closed rather than treating the bearer token as a password or auto-registering it.
      const webLoginPayload = PacketWriter.base(C2S_OP.WEB_TOKEN_LOGIN, 2)
        .encStr("webTokUser", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
        .encStr("gi_secret_token", SOCKET_CONSTANTS.ENC_STR_KEY_GI)
        .buffer(new Uint8Array(16))
        .u32(1)
        .toUint8Array();
      expect(
        router.dispatch(sess, {
          opcode: C2S_OP.WEB_TOKEN_LOGIN,
          degree: 2,
          seedByte: sess.sockKey,
          rollingKey: SOCKET_CONSTANTS.INIT_KEY,
          payload: webLoginPayload,
        }),
      ).toBe(true);
      expect(outFrames.length).toBe(1);
      expect(outFrames[0]!.op).toBe(S2C_OP.LOGIN_RESULT);
      expect(outFrames[0]!.reader.u8()).toBe(LOGIN_RESULT.NOT_REGISTERED);
      expect(store.getAccountByUsername("webTokUser")).toBeNull();
      expect(sess.stage).toBe(STAGE_ID.LOGIN);

      // Unknown opcode returns false
      expect(
        router.dispatch(sess, {
          opcode: 65534,
          degree: 2,
          seedByte: sess.sockKey,
          rollingKey: SOCKET_CONSTANTS.INIT_KEY,
          payload: PacketWriter.base(65534, 2).toUint8Array(),
        }),
      ).toBe(false);

      // Recognition only: these frames contain the opcode and no packet body. Truncated bodies close
      // the probe connection but still identify a registered dispatch path; this does NOT establish
      // valid parsing, responses, side effects, or feature completeness.
      const noopProbeSock = {
        remoteAddress: "127.0.0.1",
        write: (chunk: Uint8Array) => chunk.length,
        end: () => {},
      } as unknown as NonNullable<ClientSession["socket"]>;
      const origWarn = console.warn;
      console.warn = () => {};
      const unhandledOps: string[] = [];
      try {
        for (const [name, op] of Object.entries(C2S_OP)) {
          const probeSess = new ClientSession(1000 + op, "channel", noopProbeSock, {
            onFrame: () => {},
            onClose: () => {},
          });
          const handled = router.dispatch(probeSess, {
            opcode: op,
            degree: 2,
            seedByte: probeSess.sockKey,
            rollingKey: SOCKET_CONSTANTS.INIT_KEY,
            payload: PacketWriter.base(op, 2).toUint8Array(),
          });
          if (!handled) unhandledOps.push(`${op}:${name}`);
        }
      } finally {
        console.warn = origWarn;
      }
      expect(unhandledOps).toEqual([]);
    } finally {
      store.close();
    }
  });

  test("Pass-16 Wire Builders & GameStore Moderation (S2C 4/19/26/50/124/156/184/231, Mute/Reports)", () => {
    const packets = require("../src/server/packets.ts") as typeof import("../src/server/packets.ts");
    const store = new GameStore(":memory:");
    try {
      const { account, characters } = store.createAccountWithCharacter("gmUnit16", "pw", "GM十六");
      const ch = characters[0]!;
      expect(store.setAccountAuthFlag("gmUnit16", AUTH_FLAG_MASK.NORMAL | AUTH_FLAG_MASK.GM)).toBe(true);
      const gmAcc = store.getAccountById(account.id)!;

      // S2C 4 for GM carries perm0=1, perm1=0, perm2=1
      const r4Gm = new PacketReader(packets.buildS2C4LoginSuccess(gmAcc, [ch]).toUint8Array(), 3);
      expect([r4Gm.u16(), r4Gm.u8(), r4Gm.u16(), r4Gm.u8()]).toEqual([
        S2C_OP.LOGIN_RESULT,
        LOGIN_RESULT.OK,
        AUTH_FLAG_MASK.NORMAL | AUTH_FLAG_MASK.GM,
        1,
      ]);
      expect([r4Gm.u32(), r4Gm.u32(), r4Gm.u32()]).toEqual([GM_PERMISSION_PROFILE_ID, 0, GM_PERMISSION_PROFILE_ID]);

      // S2C 19 preserves perm0=1 for GM and 0 for normal user
      const r19Gm = new PacketReader(packets.buildS2C19EnterSuccess([ch], gmAcc).toUint8Array(), 3);
      expect([r19Gm.u16(), r19Gm.u8()]).toEqual([S2C_OP.CHARACTER_INFO_SYNC, 1]);
      r19Gm.u16();
      r19Gm.u8();
      r19Gm.u32();
      r19Gm.u8();
      r19Gm.u8();
      r19Gm.u32();
      r19Gm.u32();
      r19Gm.u8();
      expect(r19Gm.u32()).toBe(GM_PERMISSION_PROFILE_ID);

      // S2C 50 permission table layout: [u32 permId, 15 * u8 flags]
      const r50 = new PacketReader(packets.buildS2C50PermissionTable().toUint8Array(), 3);
      expect([r50.u16(), r50.u32()]).toEqual([S2C_OP.PERMISSION_TABLE, GM_PERMISSION_PROFILE_ID]);
      const permFlags: number[] = [];
      for (let i = 0; i < 15; i++) permFlags.push(r50.u8());
      expect(permFlags).toEqual(new Array(15).fill(1));
      expect(r50.remaining).toBe(0);

      // S2C 26 banner, S2C 124 start restrict, S2C 156 spawn sync, S2C 184 admin room, S2C 231 pwd changed
      const r26 = new PacketReader(packets.buildS2C26Announcement("全服維護測試", false).toUint8Array(), 3);
      expect([r26.u16(), r26.str(), r26.u8(), r26.remaining]).toEqual([
        S2C_OP.ANNOUNCEMENT_BANNER,
        "全服維護測試",
        0,
        0,
      ]);

      const r124 = new PacketReader(
        packets.buildS2C124StartRestriction(ROOM_START_RESTRICTION.INVALID_GACHAPON).toUint8Array(),
        3,
      );
      expect([r124.u16(), r124.u8(), r124.remaining]).toEqual([S2C_OP.ROOM_START_RESTRICTION, 2, 0]);

      const r156Bind = new PacketReader(packets.buildS2C156SpawnSync(2, 5).toUint8Array(), 3);
      expect([r156Bind.u16(), r156Bind.u8(), r156Bind.u8(), r156Bind.remaining]).toEqual([
        S2C_OP.GAME_SLOT_SIGNED_STATUS,
        2,
        5,
        0,
      ]);

      const r156Pos = new PacketReader(packets.buildS2C156SpawnSync(1, 3, { row: 7, col: 9 }).toUint8Array(), 3);
      expect([r156Pos.u16(), r156Pos.u8(), r156Pos.u8(), r156Pos.u8(), r156Pos.u8(), r156Pos.remaining]).toEqual([
        S2C_OP.GAME_SLOT_SIGNED_STATUS,
        1,
        0x83,
        7,
        9,
        0,
      ]);

      const r184 = new PacketReader(
        packets.buildS2C184AdminControlRoom(ADMIN_ROOM_MSG.RULE_VIOLATION_KICK).toUint8Array(),
        3,
      );
      expect([r184.u16(), r184.u8(), r184.remaining]).toEqual([
        S2C_OP.ADMIN_CONTROL_OR_GAME_STATE,
        ADMIN_ROOM_MSG.RULE_VIOLATION_KICK,
        0,
      ]);

      const r231 = new PacketReader(packets.buildS2C231RoomPasswordChanged(true).toUint8Array(), 3);
      expect([r231.u16(), r231.u8(), r231.remaining]).toEqual([S2C_OP.ROOM_PASSWORD_CHANGED, 1, 0]);

      // Store mute + player report persistence
      const muteUntil = Date.now() + 60_000;
      expect(store.setAccountMute("gmUnit16", muteUntil)).toBe(true);
      expect(store.getAccountById(account.id)!.muted_until).toBe(muteUntil);
      const rep = store.recordPlayerReport(ch.sn, "badGuy", REPORT_ACTION_CODE.CHAT_MUTE, 3, "洗頻");
      expect(rep.target_id).toBe("badGuy");
      expect(store.listPlayerReports(10)[0]?.action_code).toBe(REPORT_ACTION_CODE.CHAT_MUTE);
      expect(ADMIN_ROOM_ACTION.BANG_POK).toBe(0);
    } finally {
      store.close();
    }
  });

  test("Pass-17 Wire Builders: S2C 149..191, 235, 253, 265, 281, 284 & Sub-Ops", () => {
    const packets = require("../src/server/packets.ts") as typeof import("../src/server/packets.ts");
    expect(SURVIVAL_DEFAULT_LIVES).toBe(3);
    expect(RABBIT_CATCH_SUB_OP.GOAL).toBe(4);
    expect(STAGE_CLEAR_SUB_MODE.STAGE_5).toBe(5);
    expect(GAME_DIAGNOSTIC_REASON.ITEM_TABLE_MISMATCH).toBe(3);
    expect(NPC_AI_ACTION.BOMB_ATTACK).toBe(1);
    expect(GAME_EVENT_SUB_OP.RESCUE_COIN).toBe(15);

    const r149 = new PacketReader(packets.buildS2C149NpcAction(0x1234, 3, -12, -34).toUint8Array(), 3);
    expect([r149.u16(), r149.u16(), r149.u8(), r149.i16(), r149.i16(), r149.remaining]).toEqual([
      S2C_OP.GAME_PLAYER_DISCONNECTED,
      0x1234,
      3,
      -12,
      -34,
      0,
    ]);

    const r150 = new PacketReader(packets.buildS2C150StageClearMapPrompt().toUint8Array(), 3);
    expect([r150.u16(), r150.remaining]).toEqual([S2C_OP.STAGE_CLEAR_MAP_PROMPT, 0]);

    const r152 = new PacketReader(packets.buildS2C152SurvivalAlert(1, 0, 2, 3, 4).toUint8Array(), 3);
    expect([r152.u16(), r152.u8(), r152.u8(), r152.u8(), r152.u8(), r152.u8(), r152.remaining]).toEqual([
      S2C_OP.SURVIVAL_ALERT,
      1,
      0,
      2,
      3,
      4,
      0,
    ]);

    const r155 = new PacketReader(packets.buildS2C155RabbitCatchScores(2, 15, 4, 1, 8).toUint8Array(), 3);
    expect([r155.u16(), r155.u16(), r155.u16(), r155.u16(), r155.u16(), r155.u16(), r155.remaining]).toEqual([
      S2C_OP.RABBIT_CATCH_SCORES,
      2,
      15,
      4,
      1,
      8,
      0,
    ]);

    const r158 = new PacketReader(packets.buildS2C158RebirthToGhost(3).toUint8Array(), 3);
    expect([r158.u16(), r158.u8(), r158.remaining]).toEqual([S2C_OP.GAME_REBIRTH_TO_GHOST, 3, 0]);

    const r159 = new PacketReader(packets.buildS2C159SurvivalScore(1, 2, 999).toUint8Array(), 3);
    expect([r159.u16(), r159.u8(), r159.u8(), r159.u32(), r159.remaining]).toEqual([
      S2C_OP.SURVIVAL_SCORE,
      1,
      2,
      999,
      0,
    ]);

    const r160 = new PacketReader(packets.buildS2C160StageClearResurrect(0, 1, 2500).toUint8Array(), 3);
    expect([r160.u16(), r160.u8(), r160.u8(), r160.u32(), r160.remaining]).toEqual([
      S2C_OP.STAGE_CLEAR_STATE_160,
      0,
      1,
      2500,
      0,
    ]);

    const r161 = new PacketReader(packets.buildS2C161StageClearRescue(0, 1, 7, 9, 1500).toUint8Array(), 3);
    expect([r161.u16(), r161.u8(), r161.u8(), r161.u16(), r161.u16(), r161.u32(), r161.remaining]).toEqual([
      S2C_OP.STAGE_CLEAR_STATE_161,
      0,
      1,
      7,
      9,
      1500,
      0,
    ]);

    const r164 = new PacketReader(packets.buildS2C164HurryUpSync(1, [{ val: 2, sub: 3 }]).toUint8Array(), 3);
    expect([r164.u16(), r164.u8(), r164.u8(), r164.u8(), r164.remaining]).toEqual([
      S2C_OP.GAME_SYNC_164,
      1,
      2,
      3,
      14,
    ]);

    const r165 = new PacketReader(packets.buildS2C165NpcScriptEvent(1, 42, 77).toUint8Array(), 3);
    expect([r165.u16(), r165.u8(), r165.u16(), r165.u16(), r165.remaining]).toEqual([
      S2C_OP.ROOM_QUICK_ITEM_OR_GAME_SYNC,
      1,
      42,
      77,
      0,
    ]);

    const r166s1 = new PacketReader(
      packets.buildS2C166SubStageLoad(1, 5000, 302, [1, 1, 0, 0]).toUint8Array(),
      3,
    );
    expect([r166s1.u16(), r166s1.u8(), r166s1.u32(), r166s1.u16(), r166s1.u8(), r166s1.u8(), r166s1.remaining]).toEqual([
      S2C_OP.GAME_SUBSTAGE_LOAD,
      1,
      5000,
      302,
      1,
      1,
      6,
    ]);

    const r166s2 = new PacketReader(packets.buildS2C166SubStageLoad(2, 6000, 302, [], 9).toUint8Array(), 3);
    expect([r166s2.u16(), r166s2.u8(), r166s2.u32(), r166s2.u16(), r166s2.u8(), r166s2.remaining]).toEqual([
      S2C_OP.GAME_SUBSTAGE_LOAD,
      2,
      6000,
      302,
      9,
      0,
    ]);

    const r167 = new PacketReader(packets.buildS2C167BonusStage(8000, [0, 1]).toUint8Array(), 3);
    expect([r167.u16(), r167.u32(), r167.u8(), r167.u8(), r167.u8(), r167.remaining]).toEqual([
      S2C_OP.GAME_TICK_SLOTS,
      8000,
      2,
      0,
      1,
      0,
    ]);

    const entries = Array.from({ length: 18 }, (_, i) => ({ row: i, col: i + 1, kind: 2, itemIdx: 125 + i }));
    const r169 = new PacketReader(packets.buildS2C169BatchMove(2, 1234, entries).toUint8Array(), 3);
    expect([r169.u16(), r169.u8(), r169.u32(), r169.u8()]).toEqual([S2C_OP.GAME_BATCH_STATE_169, 2, 1234, 15]);
    expect(r169.remaining).toBe(60);

    const r173 = new PacketReader(
      packets
        .buildS2C173RleTileUpdate(10, 20, 1, [
          { tileVal: 3, repeatLen: 5 },
          { tileVal: 0, repeatLen: 10 },
        ])
        .toUint8Array(),
      3,
    );
    expect([r173.u16(), r173.u32(), r173.u32(), r173.u8(), r173.u8(), r173.u8(), r173.u8(), r173.remaining]).toEqual([
      S2C_OP.GAME_RLE_TILE_UPDATE,
      10,
      20,
      1,
      2,
      3,
      5,
      2,
    ]);

    const r182 = new PacketReader(packets.buildS2C182ReadyPrompt().toUint8Array(), 3);
    expect([r182.u16(), r182.remaining]).toEqual([S2C_OP.GAME_START_READY_PROMPT, 0]);
    const r190 = new PacketReader(packets.buildS2C190BadNetworkWarn().toUint8Array(), 3);
    expect([r190.u16(), r190.remaining]).toEqual([S2C_OP.GAME_BAD_NETWORK_WARN, 0]);
    const r191 = new PacketReader(packets.buildS2C191BannedByHack(2).toUint8Array(), 3);
    expect([r191.u16(), r191.u8(), r191.remaining]).toEqual([S2C_OP.MUTE_OR_REPORT_SLOT_ACK, 2, 0]);

    const r235 = new PacketReader(packets.buildS2C235PremiumSlotSync(0, 1).toUint8Array(), 3);
    expect([r235.u16(), r235.u32(), r235.u32(), r235.remaining]).toEqual([S2C_OP.SERVER_PARAM_SYNC_235, 0, 1, 0]);
    const r253 = new PacketReader(packets.buildS2C253CoupleStatus(1, 2, "幸福紀念日").toUint8Array(), 3);
    expect([r253.u16(), r253.u8(), r253.u8(), r253.str(), r253.remaining]).toEqual([
      S2C_OP.COUPLE_STATUS_253,
      1,
      2,
      "幸福紀念日",
      0,
    ]);
    const r265 = new PacketReader(packets.buildS2C265PingEcho(777, "tok-1", 42).toUint8Array(), 3);
    expect([r265.u16(), r265.u32(), r265.str(), r265.u32(), r265.remaining]).toEqual([
      S2C_OP.SERVER_PING_ECHO,
      777,
      "tok-1",
      42,
      0,
    ]);
    const r281 = new PacketReader(packets.buildS2C281TelemetryChallenge().toUint8Array(), 3);
    expect([r281.u16(), r281.remaining]).toEqual([S2C_OP.TELEMETRY_CHALLENGE_281, 0]);
    const r284 = new PacketReader(packets.buildS2C284TelemetryChallenge().toUint8Array(), 3);
    expect([r284.u16(), r284.remaining]).toEqual([S2C_OP.TELEMETRY_CHALLENGE_284, 0]);
  });

  test("Pass-18 Wire Builders & Admin HTML Console Surface Parity", () => {
    const packets = require("../src/server/packets.ts") as typeof import("../src/server/packets.ts");
    const r9 = new PacketReader(packets.buildS2C9CrashDumpAck(512).toUint8Array(), 3);
    expect([r9.u16(), r9.u32(), r9.remaining]).toEqual([S2C_OP.CRASH_DUMP_CHUNK_ACK, 512, 0]);

    const r29 = new PacketReader(
      packets.buildS2C29EventNotice("冬日慶典", "登入送水球", [101, 202]).toUint8Array(),
      3,
    );
    expect([r29.u16(), r29.str(), r29.str(), r29.u16()]).toEqual([
      S2C_OP.EVENT_NOTICE_DIALOG,
      "冬日慶典",
      "登入送水球",
      0,
    ]);
    const evItems: number[] = [];
    for (let i = 0; i < 8; i++) evItems.push(r29.u16());
    expect(evItems).toEqual([101, 202, 0, 0, 0, 0, 0, 0]);
    expect(r29.remaining).toBe(0);

    expect(new PacketReader(packets.buildS2C117BanCauseNoChief().toUint8Array(), 3).u16()).toBe(
      S2C_OP.ROOM_BAN_CAUSE_NO_CHIEF,
    );
    expect(new PacketReader(packets.buildS2C118LadderWait().toUint8Array(), 3).u16()).toBe(S2C_OP.LADDER_WAIT);
    expect(new PacketReader(packets.buildS2C119LadderCancel().toUint8Array(), 3).u16()).toBe(S2C_OP.LADDER_CANCEL);

    const r174 = new PacketReader(packets.buildS2C174GameWordValue(0x1234).toUint8Array(), 3);
    expect([r174.u16(), r174.u16(), r174.remaining]).toEqual([S2C_OP.GAME_WORD_VALUE_174, 0x1234, 0]);

    const r176 = new PacketReader(packets.buildS2C176SyncObjOwner(42, 3).toUint8Array(), 3);
    expect([r176.u16(), r176.u16(), r176.u8(), r176.remaining]).toEqual([
      S2C_OP.NET_SYNC_OBJECT_OWNER,
      42,
      3,
      0,
    ]);

    const r237 = new PacketReader(
      packets.buildS2C237CharStatMod([{ charIdx: 1, maxBombs: 9, maxPower: 8, maxSpeed: 7 }]).toUint8Array(),
      3,
    );
    expect([r237.u16(), r237.u16(), r237.u16(), r237.u16(), r237.u16(), r237.u16(), r237.remaining]).toEqual([
      S2C_OP.STAGE_QUAD_TABLE_237,
      1,
      1,
      9,
      8,
      7,
      0,
    ]);

    const r289 = new PacketReader(packets.buildS2C289LadderRestrictStatus(0).toUint8Array(), 3);
    expect([r289.u16(), r289.u8(), r289.remaining]).toEqual([S2C_OP.LADDER_RESTRICT_STATUS, 0, 0]);

    expect(ADMIN_HTML).toContain("/api/mute");
    expect(ADMIN_HTML).toContain("/api/ping");
    expect(ADMIN_HTML).toContain("/api/event_notice");
    expect(ADMIN_HTML).toContain("playerReports");
    expect(ADMIN_HTML).toContain("integrityWarnings");
    expect(ADMIN_HTML).toContain("p2pDirectPeers");
    expect(ADMIN_HTML).toContain("lastGameTiming");
  });

  test("Pass-19 builders (S2C 14/17/244/245/264/266/267/282/283) & purgeExpiredInventory", () => {
    const packets = require("../src/server/packets.ts") as typeof import("../src/server/packets.ts");
    const r14 = new PacketReader(packets.buildS2C14PingReply(0x11223344).toUint8Array(), 3);
    expect([r14.u16(), r14.u32(), r14.remaining]).toEqual([S2C_OP.PING_REPLY_14, 0x11223344, 0]);

    const r17 = new PacketReader(packets.buildS2C17ForceDisconnect().toUint8Array(), 3);
    expect([r17.u16(), r17.remaining]).toEqual([S2C_OP.FORCE_LOGOUT_OR_DISCONNECT, 0]);

    const r244 = new PacketReader(packets.buildS2C244MemoDeleteAck(true).toUint8Array(), 3);
    expect([r244.u16(), r244.u8(), r244.remaining]).toEqual([S2C_OP.MEMO_NOTIFY_244, 1, 0]);

    const r245 = new PacketReader(packets.buildS2C245MemoDeleteAck(false).toUint8Array(), 3);
    expect([r245.u16(), r245.u8(), r245.remaining]).toEqual([S2C_OP.MEMO_NOTIFY_245, 0, 0]);

    const r264 = new PacketReader(packets.buildS2C264SlotPercent(1, 50, "雙倍加成", true).toUint8Array(), 3);
    expect([r264.u16(), r264.u8(), r264.u8(), r264.str(), r264.u8(), r264.remaining]).toEqual([
      S2C_OP.SLOT_PERCENT_264,
      1,
      50,
      "雙倍加成",
      1,
      0,
    ]);

    const r266 = new PacketReader(packets.buildS2C266StageClearPrompt().toUint8Array(), 3);
    expect([r266.u16(), r266.remaining]).toEqual([S2C_OP.STAGE_CLEAR_COMPLETE_PROMPT, 0]);

    const r267Empty = new PacketReader(packets.buildS2C267NoticeIdList("名單", []).toUint8Array(), 3);
    expect([r267Empty.u16(), r267Empty.u8(), r267Empty.remaining]).toEqual([
      S2C_OP.NOTICE_STRING_LIST_267,
      0,
      0,
    ]);

    const r267List = new PacketReader(packets.buildS2C267NoticeIdList("優勝名單", ["pA", "pB"]).toUint8Array(), 3);
    expect([
      r267List.u16(),
      r267List.u8(),
      r267List.u32(),
      r267List.str(),
      r267List.str(),
      r267List.str(),
      r267List.remaining,
    ]).toEqual([S2C_OP.NOTICE_STRING_LIST_267, 1, 2, "優勝名單", "pA", "pB", 0]);

    const r282 = new PacketReader(packets.buildS2C282TelemetryValues([0x41, 0x42], 99).toUint8Array(), 3);
    expect([r282.u16(), r282.u16(), r282.u32(), r282.u32(), r282.u32(), r282.remaining]).toEqual([
      S2C_OP.STAGE_U32_LIST_282,
      2,
      0x41,
      0x42,
      99,
      0,
    ]);
    expect(() => packets.buildS2C282TelemetryValues(Array(101).fill(1), 1)).toThrow(RangeError);
    expect(() => packets.buildS2C282TelemetryValues([0x100], 1)).toThrow(RangeError);
    expect(() => packets.buildS2C282TelemetryValues([1], 0x80)).toThrow(RangeError);

    const r283 = new PacketReader(
      packets.buildS2C283TelemetryPairs([{ offset: 4, value: 0x41 }, { offset: 8, value: 0x42 }], 77).toUint8Array(),
      3,
    );
    expect([
      r283.u16(),
      r283.u16(),
      r283.u32(),
      r283.u32(),
      r283.u32(),
      r283.u32(),
      r283.u32(),
      r283.remaining,
    ]).toEqual([S2C_OP.STAGE_U32_PAIR_LIST_283, 2, 4, 8, 0x41, 0x42, 77, 0]);
    expect(() => packets.buildS2C283TelemetryPairs([{ offset: 0x80, value: 1 }], 1)).toThrow(RangeError);
    expect(() => packets.buildS2C283TelemetryPairs([{ offset: 0, value: 0x100 }], 1)).toThrow(RangeError);
    expect(() => packets.buildS2C283TelemetryPairs([{ offset: 0, value: 1 }], 0x80)).toThrow(RangeError);

    const store = new GameStore(":memory:");
    try {
      const auth = store.authenticateOrRegister("p19StoreUser", "pw19", true);
      if (!auth.ok) throw new Error("auth failed");
      const ch = auth.characters[0]!;
      const expItem = store.grantItemToChar(ch.sn, 1001, 1, -1)!;
      store.equipItem(ch.sn, 1, expItem.sn);
      store.grantItemToChar(ch.sn, 3001, 2, 30);
      expect(store.getCharacterBySn(ch.sn)!.equip_1).toBe(1001);
      const purged = store.purgeExpiredInventory(ch.sn);
      expect(purged).toBe(1);
      expect(store.getCharacterBySn(ch.sn)!.equip_1).toBe(0);
      expect(store.getInventory(ch.sn).some((i) => i.item_id === 3001)).toBe(true);
    } finally {
      store.close();
    }
  });

  test("Pass-20 builders (S2C 67/89/122/133/134/185/186/187/213/226..230/232/239/241/278/279) & Grade progression", () => {
    const packets = require("../src/server/packets.ts") as typeof import("../src/server/packets.ts");
    expect(new PacketReader(packets.buildS2C67RoomEnterCancel().toUint8Array(), 3).u16()).toBe(
      S2C_OP.ROOM_ENTER_CANCEL,
    );
    expect(new PacketReader(packets.buildS2C239LobbyClearList().toUint8Array(), 3).u16()).toBe(
      S2C_OP.LOBBY_CLEAR_LIST,
    );

    const r89 = new PacketReader(packets.buildS2C89VipPassHours(1, 240).toUint8Array(), 3);
    expect([r89.u16(), r89.u8(), r89.u32(), r89.remaining]).toEqual([S2C_OP.STATUS_VALUE_89, 1, 240, 0]);

    const r122 = new PacketReader(packets.buildS2C122AdminBroadcast(2, 99, "官方維護").toUint8Array(), 3);
    expect([r122.u16(), r122.u8(), r122.u32(), r122.str(), r122.remaining]).toEqual([
      S2C_OP.ADMIN_BROADCAST,
      2,
      99,
      "官方維護",
      0,
    ]);

    const r133 = new PacketReader(
      packets.buildS2C133SessionSlotPairs([{ a: 1, b: 2 }, { a: 3, b: 4 }]).toUint8Array(),
      3,
    );
    expect([r133.u16(), r133.u8(), r133.u8(), r133.u8(), r133.u8(), r133.remaining]).toEqual([
      S2C_OP.SESSION_SLOT_PAIRS,
      1,
      2,
      3,
      4,
      12,
    ]);

    const r134 = new PacketReader(packets.buildS2C134SessionState(7).toUint8Array(), 3);
    expect([r134.u16(), r134.u8(), r134.remaining]).toEqual([S2C_OP.SESSION_STATE_134, 7, 0]);

    const r185 = new PacketReader(packets.buildS2C185UserRestrict(1, 3).toUint8Array(), 3);
    expect([r185.u16(), r185.u16(), r185.u8(), r185.remaining]).toEqual([S2C_OP.EVENT_QUEST_POPUP, 1, 3, 0]);

    const r186 = new PacketReader(packets.buildS2C186PermPair(1, 2).toUint8Array(), 3);
    expect([r186.u16(), r186.u32(), r186.u32(), r186.remaining]).toEqual([S2C_OP.STAGE_PAIR_186, 1, 2, 0]);

    const r187 = new PacketReader(packets.buildS2C187SessionSlotActive(2).toUint8Array(), 3);
    expect([r187.u16(), r187.u8(), r187.remaining]).toEqual([S2C_OP.SESSION_SLOT_187, 2, 0]);

    const r213 = new PacketReader(packets.buildS2C213NxClubChange(true, 0, "twClub01").toUint8Array(), 3);
    expect([r213.u16(), r213.u8(), r213.u8(), r213.str(), r213.remaining]).toEqual([
      S2C_OP.SLOT_TEXT_NOTICE,
      1,
      0,
      "twClub01",
      0,
    ]);

    const r226 = new PacketReader(packets.buildS2C226ZzangNotice(1, "人氣王", 55).toUint8Array(), 3);
    expect([r226.u16(), r226.u8(), r226.str(), r226.u32(), r226.remaining]).toEqual([
      S2C_OP.CHAT_NOTICE_226,
      1,
      "人氣王",
      55,
      0,
    ]);
    const r227 = new PacketReader(packets.buildS2C227ZzangError(1).toUint8Array(), 3);
    expect([r227.u16(), r227.u8(), r227.remaining]).toEqual([S2C_OP.CHAT_NOTICE_227, 1, 0]);
    const r229 = new PacketReader(
      packets.buildS2C228ChatNotice(S2C_OP.CHAT_NOTICE_229, 1, "玩家A").toUint8Array(),
      3,
    );
    expect([r229.u16(), r229.u8(), r229.str(), r229.remaining]).toEqual([S2C_OP.CHAT_NOTICE_229, 1, "玩家A", 0]);

    const r232 = new PacketReader(packets.buildS2C232PermPair(3, 4).toUint8Array(), 3);
    expect([r232.u16(), r232.u32(), r232.u32(), r232.remaining]).toEqual([S2C_OP.STAGE_PAIR_232, 3, 4, 0]);

    const r241 = new PacketReader(
      packets.buildS2C241LadderRankNotice("rankUser", 1, 2, -1, -1, 10, 20, 0).toUint8Array(),
      3,
    );
    expect([
      r241.u16(),
      r241.str(),
      r241.i32(),
      r241.i32(),
      r241.i32(),
      r241.i32(),
      r241.i32(),
      r241.i32(),
      r241.i32(),
      r241.remaining,
    ]).toEqual([S2C_OP.LADDER_RANK_NOTICE, "rankUser", 1, 2, -1, -1, 10, 20, 0, 0]);

    const r278 = new PacketReader(packets.buildS2C278UmExpiredNotice("um1", [1001, 1002]).toUint8Array(), 3);
    expect([r278.u16(), r278.str(), r278.u32(), r278.u32(), r278.u32(), r278.remaining]).toEqual([
      S2C_OP.USER_MARKET_EXPIRED_NOTICE,
      "um1",
      2,
      1001,
      1002,
      0,
    ]);

    const r279 = new PacketReader(
      packets.buildS2C279UmSoldNotice("um1", [{ itemSn: 88, price: 1500 }]).toUint8Array(),
      3,
    );
    expect([r279.u16(), r279.str(), r279.u32(), r279.u32(), r279.u32(), r279.remaining]).toEqual([
      S2C_OP.USER_MARKET_SOLD_NOTICE,
      "um1",
      1,
      88,
      1500,
      0,
    ]);

    expect(ADMIN_HTML).toContain("admin122");

    const store = new GameStore(":memory:");
    try {
      const auth = store.authenticateOrRegister("p20RankUser", "pw20", true);
      if (!auth.ok) throw new Error("auth failed");
      const ch = auth.characters[0]!;
      expect(ch.rank_flag).toBe(0);
      store.recordMatchResult(ch.sn, "win", 300, 200);
      store.recordMatchResult(ch.sn, "win", 300, 200);
      const third = store.recordMatchResult(ch.sn, "win", 300, 200)!;
      expect(third.wins).toBe(3);
      expect(third.rank_flag).toBe(1);
      const custom = store.setCharacterRank(ch.sn, 4, 30)!;
      expect([custom.rank_flag, custom.level]).toEqual([4, 30]);
    } finally {
      store.close();
    }
  });

  test("Pass-21 verified S2C builders (15/22/27/28/31/48/57/60/75/76/78/123/188/196/201..203/206/233/234/246/249/262/268/286..288)", () => {
    const packets = require("../src/server/packets.ts") as typeof import("../src/server/packets.ts");
    expect(new PacketReader(packets.buildS2C15GuildUserOnly().toUint8Array(), 3).u16()).toBe(
      S2C_OP.GUILD_USER_ONLY_NOTICE,
    );
    const r48 = new PacketReader(packets.buildS2C48ShopRedirect(true, 0x1234, 0x7f000001, 27025).toUint8Array(), 3);
    expect([r48.u16(), r48.u8(), r48.u8(), r48.u32(), r48.u32(), r48.u16(), r48.remaining]).toEqual([
      S2C_OP.SHOP_REDIRECT,
      1,
      1,
      0x1234,
      0x7f000001,
      27025,
      0,
    ]);
    expect(new PacketReader(packets.buildS2C249ChatNop().toUint8Array(), 3).u16()).toBe(S2C_OP.CHAT_NOP_249);
    expect(new PacketReader(packets.buildS2C286NexonClubPrompt().toUint8Array(), 3).u16()).toBe(
      S2C_OP.NEXON_CLUB_DIALOG_PROMPT,
    );
    expect(new PacketReader(packets.buildS2C287NexonClubDlg().toUint8Array(), 3).u16()).toBe(S2C_OP.CHAT_STRING_287);

    const r22 = new PacketReader(packets.buildS2C22ChannelNotice(1, 30).toUint8Array(), 3);
    expect([r22.u16(), r22.u8(), r22.u32(), r22.remaining]).toEqual([
      S2C_OP.WHISPER_OR_BROADCAST_STATUS,
      1,
      30,
      0,
    ]);
    const r27 = new PacketReader(packets.buildS2C27EventFlagNotice(21, "GOLD").toUint8Array(), 3);
    expect([r27.u16(), r27.u8(), r27.str(), r27.remaining]).toEqual([S2C_OP.EVENT_FLAG_NOTICE, 21, "GOLD", 0]);
    const r28 = new PacketReader(packets.buildS2C28ChatPopupNotice("提示").toUint8Array(), 3);
    expect([r28.u16(), r28.str(), r28.remaining]).toEqual([S2C_OP.CHAT_POPUP_NOTICE, "提示", 0]);
    const r31 = new PacketReader(packets.buildS2C31ChatEventList(["活動A", "活動B"]).toUint8Array(), 3);
    expect([r31.u16(), r31.u16(), r31.str(), r31.str(), r31.remaining]).toEqual([
      S2C_OP.CHAT_STRING_LIST,
      2,
      "活動A",
      "活動B",
      0,
    ]);
    const r57 = new PacketReader(
      packets.buildS2C57EventSchedule([10, 0, 22, 30, 18, 0, 20, 0, 1, 2, 3, 4, 5, 6]).toUint8Array(),
      3,
    );
    expect([r57.u16(), r57.i32(), r57.i32(), r57.i32(), r57.i32(), r57.remaining]).toEqual([
      S2C_OP.EVENT_SCHEDULE_TABLE,
      10,
      0,
      22,
      30,
      40,
    ]);
    const r60 = new PacketReader(packets.buildS2C60ConfigKvSync([{ id: 7, val: "on" }]).toUint8Array(), 3);
    expect([r60.u16(), r60.u32(), r60.u32(), r60.str(), r60.remaining]).toEqual([S2C_OP.CONFIG_KV_SYNC, 1, 7, "on", 0]);
    const r75 = new PacketReader(packets.buildS2C75UserRefreshTrigger([{ id: 3, val: "v" }]).toUint8Array(), 3);
    expect([r75.u16(), r75.u32(), r75.u32(), r75.str(), r75.remaining]).toEqual([
      S2C_OP.USER_REFRESH_TRIGGER,
      1,
      3,
      "v",
      0,
    ]);
    const r76 = new PacketReader(packets.buildS2C76ChannelVersionCheck(2026).toUint8Array(), 3);
    expect([r76.u16(), r76.u32(), r76.remaining]).toEqual([S2C_OP.CHANNEL_VERSION_CHECK, 2026, 0]);
    const r76m = new PacketReader(packets.buildS2C76ChannelVersionCheck(2026, 0).toUint8Array(), 3);
    expect([r76m.u16(), r76m.u32(), r76m.u8(), r76m.remaining]).toEqual([S2C_OP.CHANNEL_VERSION_CHECK, 2026, 0, 0]);
    const r78 = new PacketReader(packets.buildS2C78PresetNameList([{ slot: 2, val: 9, name: "P2" }]).toUint8Array(), 3);
    expect([r78.u16(), r78.u32(), r78.u8(), r78.u32(), r78.str(), r78.remaining]).toEqual([
      S2C_OP.PRESET_NAME_LIST,
      1,
      2,
      9,
      "P2",
      0,
    ]);
    const r123 = new PacketReader(packets.buildS2C123StageSlotFlags([{ localSlot: 1, val: 4 }]).toUint8Array(), 3);
    expect([r123.u16(), r123.u8(), r123.u8(), r123.u8(), r123.remaining]).toEqual([
      S2C_OP.STAGE_SLOT_FLAGS,
      1,
      1,
      4,
      0,
    ]);

    const r188 = new PacketReader(
      packets
        .buildS2C188ItemStatTable([
          [
            {
              sn: 77,
              char_sn: 1,
              item_id: 2001,
              slot_type: 2,
              part_slot: 1,
              equipped: 1,
              qty: 5,
              expires_at_ms: 0,
              meta: "m",
            },
          ],
        ])
        .toUint8Array(),
      3,
    );
    expect([r188.u16(), r188.u8(), r188.u32(), r188.u32()]).toEqual([S2C_OP.ITEM_STAT_TABLE, 1, 1, 2001]);

    const r196 = new PacketReader(
      packets.buildS2C196CharEquipLookup([[{ itemId: 1001, label: "帽子" }]]).toUint8Array(),
      3,
    );
    expect([r196.u16(), r196.u8(), r196.u32(), r196.str()]).toEqual([S2C_OP.CHAR_EQUIP_LOOKUP_TABLE, 1, 1001, "帽子"]);

    const r201 = new PacketReader(packets.buildS2C201ShopPopupNotice(1, 10, 20).toUint8Array(), 3);
    expect([r201.u16(), r201.u8(), r201.u32(), r201.u32(), r201.remaining]).toEqual([
      S2C_OP.SHOP_POPUP_NOTICE,
      1,
      10,
      20,
      0,
    ]);
    const r202 = new PacketReader(packets.buildS2C202ShopMyPageStatus(2, 50, 60).toUint8Array(), 3);
    expect([r202.u16(), r202.u8(), r202.u32(), r202.u32(), r202.remaining]).toEqual([
      S2C_OP.SHOP_MY_PAGE_STATUS,
      2,
      50,
      60,
      0,
    ]);
    const r203 = new PacketReader(
      packets
        .buildS2C203InventoryDelta([
          [{ kind: 201, itemId: 2002, qtyOrVal: 3, isReceive: true, extra: 1, senderOrTarget: "GM", extraText: "活動" }],
        ])
        .toUint8Array(),
      3,
    );
    expect([
      r203.u16(),
      r203.u8(),
      r203.u8(),
      r203.u8(),
      r203.u32(),
      r203.u32(),
      r203.u8(),
      r203.u16(),
      r203.str(),
      r203.str(),
      r203.remaining,
    ]).toEqual([S2C_OP.INVENTORY_INCREMENTAL_DELTA, 1, 1, 201, 2002, 3, 1, 1, "GM", "活動", 0]);

    const r206 = new PacketReader(
      packets.buildS2C206StageClearScriptSync([{ id: 5, a: 1, b: 2, script: "wave1" }]).toUint8Array(),
      3,
    );
    expect(r206.u16()).toBe(S2C_OP.STAGE_CLEAR_SCRIPT_SYNC);
    const ss206 = new SmartBodyReader(unpackSmartStream(r206.smartStream()));
    expect([ss206.u16(), ss206.u32(), ss206.u32(), ss206.u32(), ss206.str(), ss206.remaining]).toEqual([
      1,
      5,
      1,
      2,
      "wave1",
      0,
    ]);

    const r233 = new PacketReader(packets.buildS2C233SchoolZzangNotice("stu1", true, 3).toUint8Array(), 3);
    expect([r233.u16(), r233.str(), r233.u8(), r233.u8(), r233.remaining]).toEqual([
      S2C_OP.CHAT_STATUS_233,
      "stu1",
      1,
      3,
      0,
    ]);
    const r234 = new PacketReader(packets.buildS2C234ChatStatus234("alpha99", 1).toUint8Array(), 3);
    expect([r234.u16(), r234.str(), r234.u32(), r234.remaining]).toEqual([
      S2C_OP.CHAT_USER_STATUS_234,
      "alpha99",
      1,
      0,
    ]);
    const r246 = new PacketReader(packets.buildS2C246NewMailFlag(true).toUint8Array(), 3);
    expect([r246.u16(), r246.u8(), r246.remaining]).toEqual([S2C_OP.MESSENGER_FLAG_246, 1, 0]);
    const r262 = new PacketReader(packets.buildS2C262ShopExtraList([{ slot: 0, val: 88, name: "EX" }]).toUint8Array(), 3);
    expect([r262.u16(), r262.u32(), r262.u8(), r262.u32(), r262.str(), r262.remaining]).toEqual([
      S2C_OP.SHOP_EXTRA_LIST_262,
      1,
      0,
      88,
      "EX",
      0,
    ]);
    const r268 = new PacketReader(
      packets.buildS2C268StageTripleStatList([[{ a: 1, b: 2, c: 3 }]]).toUint8Array(),
      3,
    );
    expect([r268.u16(), r268.u8(), r268.u32(), r268.u32(), r268.u32(), r268.u32(), r268.remaining]).toEqual([
      S2C_OP.STAGE_TRIPLE_STAT_LIST,
      1,
      1,
      1,
      2,
      3,
      0,
    ]);
    const r288 = new PacketReader(packets.buildS2C288ToggleItemUnlimited().toUint8Array(), 3);
    expect([r288.u16(), r288.remaining]).toEqual([S2C_OP.CHAT_DETAIL_288, 0]);
  });

  test("Pass 22: remaining 9 S2C builders (52, 59, 63, 72, 87, 120, 129, 131, 197) achieve 229/229 S2C_OP coverage & Admin HTML parity", async () => {
    const packets = await import("../src/server/packets.ts");

    const r52 = new PacketReader(packets.buildS2C52ServerParamSync(7, 99).toUint8Array(), 3);
    expect([r52.u16(), r52.u32(), r52.u32(), r52.remaining]).toEqual([S2C_OP.SERVER_PARAM_SYNC_52, 7, 99, 0]);

    const r59 = new PacketReader(packets.buildS2C59LoginAlert("維護中", 2).toUint8Array(), 3);
    expect([r59.u16(), r59.u8(), r59.str(), r59.remaining]).toEqual([S2C_OP.LOGIN_ALERT_MESSAGE, 2, "維護中", 0]);

    for (const [fn, expectedOp] of [
      [packets.buildS2C63DefaultItemTable, S2C_OP.DEFAULT_ITEM_TABLE],
      [packets.buildS2C197ItemTemplateTable, S2C_OP.ITEM_TEMPLATE_TABLE_197],
    ] as const) {
      const rTbl = new PacketReader(
        fn(
          [
            {
              itemId: 5001,
              itemType: 2,
              name: "藍色水球",
              paramA: 30,
              paramB: 1000,
              paramC: 1,
              desc: "測試",
              priceFlag: 5,
              subVal: 1,
            },
          ],
          false,
        ).toUint8Array(),
        3,
      );
      expect([
        rTbl.u16(),
        rTbl.u16(),
        rTbl.u32(),
        rTbl.u8(),
        rTbl.str(),
        rTbl.u32(),
        rTbl.u32(),
        rTbl.u32(),
        rTbl.str(),
        rTbl.u16(),
        rTbl.u8(),
        rTbl.remaining,
      ]).toEqual([expectedOp, 1, 5001, 2, "藍色水球", 30, 1000, 1, "測試", 5, 1, 0]);

      const rFeat28 = new PacketReader(
        fn([{ itemId: 5002, itemType: 3, name: "Hat", feat28Flag: 7 }], true).toUint8Array(),
        3,
      );
      rFeat28.u16();
      expect([rFeat28.u16(), rFeat28.u32(), rFeat28.u8(), rFeat28.str()]).toEqual([1, 5002, 3, "Hat"]);
      rFeat28.u32();
      rFeat28.u32();
      rFeat28.u32();
      rFeat28.str();
      expect([rFeat28.u16(), rFeat28.u8(), rFeat28.u8(), rFeat28.remaining]).toEqual([0, 0, 7, 0]);
    }

    const r72 = new PacketReader(packets.buildS2C72InteractionInvite(3, "friend1", 1).toUint8Array(), 3);
    expect([r72.u16(), r72.u8(), r72.str(), r72.u8(), r72.remaining]).toEqual([
      S2C_OP.INTERACTION_INVITE_DISPATCH,
      3,
      "friend1",
      1,
      0,
    ]);

    const r87 = new PacketReader(
      packets
        .buildS2C87GuildTeamScores([
          { teamId: 0, wins: 12, losses: 3 },
          { teamId: 1, wins: 9, losses: 6 },
        ])
        .toUint8Array(),
      3,
    );
    expect([
      r87.u16(),
      r87.u32(),
      r87.u32(),
      r87.u32(),
      r87.u32(),
      r87.u32(),
      r87.u32(),
      r87.u32(),
      r87.remaining,
    ]).toEqual([S2C_OP.GUILD_TEAM_SCORES, 2, 0, 12, 3, 1, 9, 6, 0]);

    const cases120: Array<{ payload: Parameters<typeof packets.buildS2C120ChatSlotNotice>[0]; readTail: (r: PacketReader) => unknown[] }> = [
      { payload: { kind: 0, message: "直達通知" }, readTail: (r) => [r.str()] },
      { payload: { kind: 1, pct: 200 }, readTail: (r) => [r.u16()] },
      { payload: { kind: 2, bonus: 150, localSlot: 0 }, readTail: (r) => [r.u16(), r.u8()] },
      { payload: { kind: 3, pct: 50 }, readTail: (r) => [r.u16()] },
      { payload: { kind: 4 }, readTail: () => [] },
      { payload: { kind: 5, bonus: 75, localSlot: 1 }, readTail: (r) => [r.u16(), r.u8()] },
      { payload: { kind: 6 }, readTail: () => [] },
      { payload: { kind: 7, bonus: 300, localSlot: 0 }, readTail: (r) => [r.u16(), r.u8()] },
      { payload: { kind: 8, bonus: 500, localSlot: 0, bossName: "章魚王" }, readTail: (r) => [r.u16(), r.u8(), r.str()] },
      { payload: { kind: 9, bonus: 250, localSlot: 1 }, readTail: (r) => [r.u16(), r.u16()] },
    ];
    for (const c of cases120) {
      const r120 = new PacketReader(packets.buildS2C120ChatSlotNotice(c.payload).toUint8Array(), 3);
      expect(r120.u16()).toBe(S2C_OP.CHAT_SLOT_NOTICE);
      expect(r120.u8()).toBe(c.payload.kind);
      c.readTail(r120);
      expect(r120.remaining).toBe(0);
    }

    const r129 = new PacketReader(
      packets
        .buildS2C129ExchangeEquipList([
          { equips: [{ partSlot: 1, itemId: 101 }], stocks: [], f1: 1, f2: 2, f3: 3, val33: 0, extras: [] },
          { equips: [], stocks: [], f1: 0, f2: 0, f3: 0, val33: 5, extras: [] },
        ])
        .toUint8Array(),
      3,
    );
    expect(r129.u16()).toBe(S2C_OP.EXCHANGE_EQUIP_LIST);
    const accA = readSlotAccessoryPacket(r129);
    const accB = readSlotAccessoryPacket(r129);
    expect(accA.equips).toEqual([{ partSlot: 1, itemId: 101 }]);
    expect(accB.val33).toBe(5);
    expect(r129.remaining).toBe(0);

    const r131 = new PacketReader(packets.buildS2C131Event2004Notice("evUser1").toUint8Array(), 3);
    expect([r131.u16(), r131.str(), r131.remaining]).toEqual([S2C_OP.EVENT_2004_NOTICE, "evUser1", 0]);

    // Static source-presence invariant for registry names only; this does not measure packet or feature behavior.
    const srvCode = readdirSync("server/src/server", { recursive: true })
      .filter((f): f is string => typeof f === "string" && f.endsWith(".ts"))
      .map((f) => readFileSync(`server/src/server/${f}`, "utf8"))
      .join("\n");
    const unusedS2C = Object.keys(S2C_OP).filter((k) => !srvCode.includes(`S2C_OP.${k}`));
    expect(unusedS2C).toEqual([]);
    const unusedC2S = Object.keys(C2S_OP).filter((k) => !srvCode.includes(`C2S_OP.${k}`));
    expect(unusedC2S).toEqual([]);

    // Admin HTML covers every REST route in admin.ts (including /api/slot_percent, /api/notice_ids, JSON inspection)
    const adminTs = readFileSync("server/src/server/admin.ts", "utf8");
    const apiRoutes = [...new Set([...adminTs.matchAll(/case\s+"(\/api\/[^"]+)":/g)].map((m) => m[1]!))];
    expect(apiRoutes.length).toBeGreaterThanOrEqual(18);
    for (const route of apiRoutes) {
      expect(ADMIN_HTML).toContain(route);
    }
    expect(ADMIN_HTML).toContain('value="slot120"');
    expect(ADMIN_HTML).toContain("請輸入禁言分鐘數；0=解除");
    expect(ADMIN_HTML).toContain("請輸入封鎖分鐘數；0=解除");
    expect(ADMIN_HTML).toContain("請輸入外掛處置分鐘數；0=僅踢除");
    expect(ADMIN_HTML).toContain("請輸入階級旗標 0..10；0 為明確重設");
    expect(ADMIN_HTML).toContain("請輸入加成欄位；0 為明確選擇第一欄");
    expect(ADMIN_HTML).toContain("請輸入加成百分比；0 為明確設為零");
    expect(ADMIN_HTML).toContain("請明確輸入 Lucci 與 Cash 價格；0 為明確免費");
    expect(ADMIN_HTML).toContain("請輸入道具券獎勵期限；0 為明確設定永久");
  });

  test("Pass 24: START_STATUS matches CA.exe sub_4D9F26/sub_4D47D5 codes & buildS2C112StartStatus", async () => {
    const packets = await import("../src/server/packets.ts");
    expect([
      START_STATUS.STARTING,
      START_STATUS.CANT_DECIDE_MAP,
      START_STATUS.ALL_MUST_READY,
      START_STATUS.SMALL_PLAYER_NO,
      START_STATUS.DONT_HAVE_ENTER_CHANNEL_ITEM_START,
    ]).toEqual([0, 1, 2, 3, 18]);

    for (const code of [
      START_STATUS.STARTING,
      START_STATUS.CANT_DECIDE_MAP,
      START_STATUS.ALL_MUST_READY,
      START_STATUS.IS_NOT_GRADE_OK,
      START_STATUS.DONT_HAVE_ENTER_CHANNEL_ITEM_START,
    ]) {
      const r = new PacketReader(packets.buildS2C112StartStatus(code).toUint8Array(), 3);
      expect([r.u16(), r.u8(), r.remaining]).toEqual([S2C_OP.ROOM_START_STATUS, code, 0]);
    }
  });

  test("Pass 25: mannerFlag, S2C 153/191/251/254 slot precision & RoomManager joiner sync", async () => {
    const packets = await import("../src/server/packets.ts");
    const { RoomManager } = await import("../src/server/rooms.ts");
    const { ClientSession } = await import("../src/server/session.ts");
    const { GameStore } = await import("../src/db/store.ts");

    const r153 = new PacketReader(packets.buildS2C153MatchReturn(1, 1).toUint8Array(), 3);
    expect([r153.u16(), r153.u8(), r153.u8(), r153.remaining]).toEqual([S2C_OP.GAME_RETURN_TO_ROOM, 1, 1, 0]);

    const r191 = new PacketReader(packets.buildS2C191BannedByHack(1).toUint8Array(), 3);
    expect([r191.u16(), r191.u8(), r191.remaining]).toEqual([S2C_OP.MUTE_OR_REPORT_SLOT_ACK, 1, 0]);

    const r251 = new PacketReader(packets.buildS2C251CoupleProposal(1, "p1", "hi", 1).toUint8Array(), 3);
    expect([r251.u16(), r251.u8(), r251.str(), r251.str(), r251.u8(), r251.remaining]).toEqual([
      S2C_OP.COUPLE_PROPOSAL_RECEIVED,
      1,
      "p1",
      "hi",
      1,
      0,
    ]);

    const r254 = new PacketReader(packets.buildS2C254CoupleDivorce(1).toUint8Array(), 3);
    expect([r254.u16(), r254.u8(), r254.remaining]).toEqual([S2C_OP.COUPLE_DIVORCE_NOTICE, 1, 0]);

    const st = new GameStore(":memory:");
    try {
      const hostCh = st.createAccountWithCharacter("p25u1", "pw", "P25U1").characters[0]!;
      const joinCh = st.createAccountWithCharacter("p25u2", "pw", "P25U2").characters[0]!;
      const sentJoiner: PacketWriter[] = [];
      const dummySock = { remoteAddress: "127.0.0.1", write: () => 0, end: () => {} } as never;
      const noopCb = { onFrame: () => {}, onClose: () => {} };
      const hostSess = new ClientSession(1, "channel", dummySock, noopCb);
      hostSess.sendPacket = () => {};
      hostSess.activeChar = hostCh;
      hostSess.localChars = [hostCh];
      const joinSess = new ClientSession(2, "channel", dummySock, noopCb);
      joinSess.sendPacket = (pkt: PacketWriter) => {
        sentJoiner.push(pkt);
      };
      joinSess.activeChar = joinCh;
      joinSess.localChars = [joinCh];

      const sessById = new Map([
        [hostSess.id, hostSess],
        [joinSess.id, joinSess],
      ]);
      const rmMgr = new RoomManager(
        st,
        () => [hostSess, joinSess],
        (id) => sessById.get(id),
        () => ["m0", "m1", "m2"],
      );
      const rm = rmMgr.createRoom(hostSess, {
        title: "M",
        password: "",
        mannerFlag: true,
        mode: 0,
        ruleFlags: 9,
      })!;
      expect(rm.mannerFlag).toBe(true);
      rm.slots[6]!.open = false;
      rm.mapId = 1;
      rmMgr.joinRoom(joinSess, rm, "");
      rmMgr.sendRoomMembersToJoiner(joinSess, rm);
      const ops = sentJoiner.map((w) => {
        const r = new PacketReader(w.toUint8Array(), 3);
        return r.u16();
      });
      expect(ops).toContain(S2C_OP.ROOM_SLOT_OPEN_MASK);
      expect(ops).toContain(S2C_OP.ROOM_MAP_CHANGE);
    } finally {
      st.close();
    }
  });

  test("Pass 26: RoomManager.leaveRoom 2P host promotion marks both 2P slots ready and broadcasts S2C 104", async () => {
    const { RoomManager } = await import("../src/server/rooms.ts");
    const { ClientSession } = await import("../src/server/session.ts");
    const { GameStore } = await import("../src/db/store.ts");

    const st = new GameStore(":memory:");
    try {
      const hCh = st.createAccountWithCharacter("p26h", "pw", "P26H").characters[0]!;
      const gMain = st.createAccountWithCharacter("p26g", "pw", "P26G1").characters[0]!;
      const gPart = st.ensureSecondaryChar(gMain.account_id)!;
      const obsCh = st.createAccountWithCharacter("p26o", "pw", "P26O").characters[0]!;

      const obsSent: PacketWriter[] = [];
      const dummySock = { remoteAddress: "127.0.0.1", write: () => 0, end: () => {} } as never;
      const noopCb = { onFrame: () => {}, onClose: () => {} };

      const hostSess = new ClientSession(1, "channel", dummySock, noopCb);
      hostSess.sendPacket = () => {};
      hostSess.activeChar = hCh;
      hostSess.localChars = [hCh];

      const gSess = new ClientSession(2, "channel", dummySock, noopCb);
      gSess.sendPacket = () => {};
      gSess.activeChar = gMain;
      gSess.localChars = [gMain, gPart];

      const obsSess = new ClientSession(3, "channel", dummySock, noopCb);
      obsSess.sendPacket = (pkt: PacketWriter) => {
        obsSent.push(pkt);
      };
      obsSess.activeChar = obsCh;
      obsSess.localChars = [obsCh];

      const sessById = new Map([
        [hostSess.id, hostSess],
        [gSess.id, gSess],
        [obsSess.id, obsSess],
      ]);
      const rmMgr = new RoomManager(
        st,
        () => [hostSess, gSess, obsSess],
        (id) => sessById.get(id),
        () => ["m0"],
      );
      const rm = rmMgr.createRoom(hostSess, {
        title: "P26_2P_PROMO",
        password: "",
        mannerFlag: false,
        mode: 0,
      })!;
      expect(rmMgr.joinRoom(gSess, rm, "")).toEqual({ ok: true, slotIndex: 1 });
      expect(rmMgr.joinRoom(obsSess, rm, "")).toEqual({ ok: true, slotIndex: 3 });

      obsSent.length = 0;
      rmMgr.leaveRoom(hostSess, 0);

      expect(rm.hostSlot).toBe(1);
      expect(rm.slots[1]!.ready).toBe(true);
      expect(rm.slots[2]!.ready).toBe(true);
      expect(rm.slots[1]!.avatar.isHost).toBe(true);
      expect(rm.slots[1]!.avatar.readyOrStateBit).toBe(0);
      expect(rm.slots[2]!.avatar.isHost).toBe(false);
      expect(rm.slots[2]!.avatar.readyOrStateBit).toBe(1);

      const s104s = obsSent
        .map((w) => new PacketReader(w.toUint8Array(), 3))
        .filter((r) => r.u16() === S2C_OP.ROOM_SLOT_AVATAR)
        .map((r) => {
          const slot = r.u8();
          const flags = r.buffer(3)[0]!;
          return { slot, flags };
        });
      expect(s104s.length).toBe(2);
      expect(s104s[0]!.slot).toBe(1);
      expect(s104s[0]!.flags & 0x07).toBe(0x02);
      expect(s104s[1]!.slot).toBe(2);
      expect(s104s[1]!.flags & 0x07).toBe(0x04);
    } finally {
      st.close();
    }
  });

  test("Pass 27: finalizeMatch preserves 2P host partner readyOrStateBit=1 & SuperChief/BanReflex resolves 2P partner slot", async () => {
    const { ClientSession } = await import("../src/server/session.ts");
    const { RoomManager } = await import("../src/server/rooms.ts");
    const { GameStore } = await import("../src/db/store.ts");
    const { VOTE_KICK_STATUS } = await import("../src/protocol/opcodes.ts");

    const st = new GameStore(":memory:");
    try {
      const hRes = st.createAccountWithCharacter("p27h", "pw", "P27H1");
      const hMain = hRes.characters[0]!;
      const hPart = st.ensureSecondaryChar(hRes.account.id)!;
      const gRes = st.createAccountWithCharacter("p27g", "pw", "P27G1");
      const gMain = gRes.characters[0]!;
      const gPart = st.ensureSecondaryChar(gRes.account.id)!;

      const scItem = st.grantItemToChar(gMain.sn, 9001, 1, 30)!;
      st.updateInventoryMeta(gMain.sn, scItem.sn, "SuperChief");
      const brItem = st.grantItemToChar(hPart.sn, 9002, 1, 30)!;
      st.updateInventoryMeta(hPart.sn, brItem.sn, "BanReflex");

      const hSent: PacketWriter[] = [];
      const dummySock = { remoteAddress: "127.0.0.1", write: () => 0, end: () => {} } as unknown as ConstructorParameters<
        typeof ClientSession
      >[2];
      const noopCb = { onFrame: () => {}, onClose: () => {} };

      const hSess = new ClientSession(1, "channel", dummySock, noopCb);
      hSess.sendPacket = (pkt: PacketWriter) => {
        hSent.push(pkt);
      };
      hSess.activeChar = hMain;
      hSess.localChars = [hMain, hPart];

      const gSess = new ClientSession(2, "channel", dummySock, noopCb);
      gSess.sendPacket = () => {};
      gSess.activeChar = gMain;
      gSess.localChars = [gMain, gPart];

      const sessById = new Map([
        [hSess.id, hSess],
        [gSess.id, gSess],
      ]);
      const rmMgr = new RoomManager(
        st,
        () => [hSess, gSess],
        (id) => sessById.get(id),
        () => ["m0"],
      );
      rmMgr.matchReturnDelayMs = 0;

      const rm = rmMgr.createRoom(hSess, { title: "P27_FIN", password: "", mannerFlag: false, mode: 0 })!;
      expect(rmMgr.joinRoom(gSess, rm, "")).toEqual({ ok: true, slotIndex: 2 });

      // SuperChief targeting host's 2P partner (hPart) resolves victim nick = P27H2 and honors hPart's BanReflex
      hSent.length = 0;
      expect(rmMgr.requestKickOrVote(gSess, hPart.sn, true)).toBeNull();
      const r111 = hSent
        .map((w) => new PacketReader(w.toUint8Array(), 3))
        .find((r) => r.u16() === S2C_OP.ROOM_VOTE_KICK_STATUS)!;
      expect([r111.u8(), r111.str()]).toEqual([VOTE_KICK_STATUS.BAN_REFLECT, hPart.nick]);

      // A session cannot report another session's elimination; the guest may report its own 2P slots.
      // finalizeMatch preserves slot 1 readyOrStateBit=1 (0x04).
      rmMgr.startMatch(hSess);
      rmMgr.markPlayerLoaded(hSess);
      rmMgr.markPlayerLoaded(gSess);
      rmMgr.reportPlayerDeath(hSess, 2);
      expect(rm.slots[2]!.alive).toBe(true);
      rmMgr.reportPlayerDeath(gSess, 2);
      rmMgr.reportPlayerDeath(gSess, 3);

      expect(rm.slots[0]!.ready).toBe(true);
      expect(rm.slots[0]!.avatar.isHost).toBe(true);
      expect(rm.slots[0]!.avatar.readyOrStateBit).toBe(0);
      expect(rm.slots[1]!.ready).toBe(true);
      expect(rm.slots[1]!.avatar.isHost).toBe(false);
      expect(rm.slots[1]!.avatar.readyOrStateBit).toBe(1);
      expect(rm.slots[2]!.ready).toBe(false);
      expect(rm.slots[2]!.avatar.readyOrStateBit).toBe(0);
    } finally {
      st.close();
    }
  });

  test("Pass 28: submitVoteKick 2P BanReflex, multi-char queueRankNotice, and Rabbit Catch slot/0xffff parity", async () => {
    const { ClientSession } = await import("../src/server/session.ts");
    const { RoomManager } = await import("../src/server/rooms.ts");
    const { GameStore } = await import("../src/db/store.ts");
    const { RABBIT_CATCH_SUB_OP, ROOM_MODE, VOTE_KICK_STATUS } = await import("../src/protocol/opcodes.ts");

    const st = new GameStore(":memory:");
    try {
      const aRes = st.createAccountWithCharacter("p28a", "pw", "P28A1");
      const aMain = aRes.characters[0]!;
      const aPart = st.ensureSecondaryChar(aRes.account.id)!;
      const bRes = st.createAccountWithCharacter("p28b", "pw", "P28B1");
      const bMain = bRes.characters[0]!;
      const cRes = st.createAccountWithCharacter("p28c", "pw", "P28C1");
      const cMain = cRes.characters[0]!;

      // Give aMain 2 wins so 3rd win advances rank_flag (0 -> 1); give aPart 2 wins too!
      st.recordMatchResult(aMain.sn, "win", 0, 0);
      st.recordMatchResult(aMain.sn, "win", 0, 0);
      st.recordMatchResult(aPart.sn, "win", 0, 0);
      st.recordMatchResult(aPart.sn, "win", 0, 0);

      // Give aPart (2P partner!) BanReflex item while aMain does NOT have BanReflex
      const brItem = st.grantItemToChar(aPart.sn, 9002, 1, 30)!;
      st.updateInventoryMeta(aPart.sn, brItem.sn, "BanReflex");

      const sentA: PacketWriter[] = [];
      const dummySock = { remoteAddress: "127.0.0.1", write: () => 0, end: () => {} } as unknown as ConstructorParameters<
        typeof ClientSession
      >[2];
      const noopCb = { onFrame: () => {}, onClose: () => {} };

      const aSess = new ClientSession(10, "channel", dummySock, noopCb);
      aSess.sendPacket = (pkt) => sentA.push(pkt);
      aSess.activeChar = aMain;
      aSess.localChars = [aMain, aPart];

      const bSess = new ClientSession(11, "channel", dummySock, noopCb);
      bSess.sendPacket = () => {};
      bSess.activeChar = bMain;
      bSess.localChars = [bMain];

      const cSess = new ClientSession(12, "channel", dummySock, noopCb);
      cSess.sendPacket = () => {};
      cSess.activeChar = cMain;
      cSess.localChars = [cMain];

      // 1. ClientSession.queueRankNotice preserves distinct charIds & coalesces same charId cleanly
      aSess.queueRankNotice({ charId: aMain.char_id, newGrade: 2, prevGrade: 0, delta: 2, direction: 1 });
      aSess.queueRankNotice({ charId: aPart.char_id, newGrade: 1, prevGrade: 0, delta: 1, direction: 1 });
      aSess.queueRankNotice({ charId: aMain.char_id, newGrade: 3, prevGrade: 2, delta: 1, direction: 1 });
      expect(aSess.pendingRankNotices).toEqual([
        { charId: aMain.char_id, newGrade: 3, prevGrade: 0, delta: 3, direction: 1 },
        { charId: aPart.char_id, newGrade: 1, prevGrade: 0, delta: 1, direction: 1 },
      ]);
      aSess.queueRankNotice({ charId: aPart.char_id, newGrade: 0, prevGrade: 1, delta: -1, direction: -1 });
      expect(aSess.pendingRankNotices).toEqual([
        { charId: aMain.char_id, newGrade: 3, prevGrade: 0, delta: 3, direction: 1 },
      ]);
      aSess.pendingRankNotices = [];

      const sessById = new Map([
        [aSess.id, aSess],
        [bSess.id, bSess],
        [cSess.id, cSess],
      ]);
      const rmMgr = new RoomManager(
        st,
        () => [aSess, bSess, cSess],
        (id) => sessById.get(id),
        () => ["m0"],
      );
      rmMgr.matchReturnDelayMs = 0;

      // 2. Vote-kick (without SuperChief, non-host cSess initiator!) against 2P partner aPart honors aPart's BanReflex on majority vote
      const rm = rmMgr.createRoom(bSess, { title: "P28_VK", password: "", mannerFlag: false, mode: ROOM_MODE.RABBIT_CATCH })!;
      expect(rmMgr.joinRoom(aSess, rm, "")).toEqual({ ok: true, slotIndex: 1 });
      expect(rmMgr.joinRoom(cSess, rm, "")).toEqual({ ok: true, slotIndex: 3 });

      sentA.length = 0;
      expect(rmMgr.requestKickOrVote(cSess, aPart.sn, false)).toBeNull();
      const kickedOnMajority = rmMgr.submitVoteKick(bSess, aPart.sn, true);
      expect(kickedOnMajority).toBeNull();
      expect(aSess.roomSn).toBe(rm.roomSn);
      const reflect111 = sentA
        .map((w) => new PacketReader(w.toUint8Array(), 3))
        .find((r) => r.u16() === S2C_OP.ROOM_VOTE_KICK_STATUS);
      expect(reflect111).toBeDefined();
      expect([reflect111!.u8(), reflect111!.str()]).toEqual([VOTE_KICK_STATUS.BAN_REFLECT, aPart.nick]);

      // 3. Rabbit Catch: client val1 cannot select a 2P score slot; CATCH remains cosmetic and 0xffff releases it.
      rmMgr.setReady(aSess, true);
      rmMgr.setReady(cSess, true);
      rmMgr.startMatch(bSess);
      rmMgr.markPlayerLoaded(bSess);
      rmMgr.markPlayerLoaded(aSess);
      rmMgr.markPlayerLoaded(cSess);

      sentA.length = 0;
      rmMgr.handleRabbitAction(aSess, RABBIT_CATCH_SUB_OP.CATCH, 99, 2, 4, 5);
      const r155 = sentA
        .map((w) => new PacketReader(w.toUint8Array(), 3))
        .find((r) => r.u16() === S2C_OP.RABBIT_CATCH_SCORES)!;
      const callerSlot = aSess.roomSlot!;
      const callerTeam = rm.slots[callerSlot]!.team & 1;
      expect([r155.u16(), r155.u16(), r155.u16(), r155.u16(), r155.u16()]).toEqual([
        callerSlot,
        0,
        RABBIT_CATCH_SUB_OP.CATCH,
        callerTeam,
        0,
      ]);
      expect(rm.rabbitState!.holderByRabbitId.get(99)).toBe(callerSlot);
      expect(rm.rabbitState!.scoresBySlot.size).toBe(0);
      expect(rm.rabbitState!.teamScores).toEqual([0, 0]);

      sentA.length = 0;
      rmMgr.handleRabbitAction(aSess, RABBIT_CATCH_SUB_OP.CATCH, 99, 0xffff, 6, 7);
      expect(sentA.some((w) => new PacketReader(w.toUint8Array(), 3).u16() === S2C_OP.RABBIT_CATCH_SCORES)).toBe(false);
      expect(rm.rabbitState!.holderByRabbitId.has(99)).toBe(false);

      // Unverified C2S 119 IDs may affect cosmetic sync only; cap stored claims at 512 per room.
      const rabbitHolders = rm.rabbitState!.holderByRabbitId;
      for (let objId = 1; objId <= 512; objId++) {
        rmMgr.handleRabbitAction(aSess, RABBIT_CATCH_SUB_OP.CATCH, objId, 0, 4, 5);
      }
      expect(rabbitHolders.size).toBe(512);
      expect(rm.rabbitState!.teamScores).toEqual([0, 0]);
      sentA.length = 0;
      rmMgr.handleRabbitAction(aSess, RABBIT_CATCH_SUB_OP.CATCH, 513, 0, 4, 5);
      expect(rabbitHolders.size).toBe(512);
      expect(sentA).toHaveLength(0);
      rmMgr.handleRabbitAction(aSess, RABBIT_CATCH_SUB_OP.DESPAWN, 1, 0, 4, 5);
      expect(rabbitHolders.has(1)).toBe(false);
      rmMgr.handleRabbitAction(aSess, RABBIT_CATCH_SUB_OP.CATCH, 513, 0, 4, 5);
      expect(rabbitHolders.size).toBe(512);
      expect(rabbitHolders.has(513)).toBe(true);
      expect(rm.rabbitState!.teamScores).toEqual([0, 0]);

      // 4. Dual win in forceEndMatch queues BOTH aMain and aPart rank promotion notices (not overwritten!)
      rmMgr.setColorAndTeam(bSess, 0);
      rmMgr.setColorAndTeam(cSess, 0);
      rm.slots[1]!.team = 1;
      rm.slots[2]!.team = 1;
      rmMgr.forceEndMatch(rm, 1);
      expect(aSess.pendingRankNotices.map((n) => [n.charId, n.prevGrade, n.newGrade])).toEqual([
        [aMain.char_id, 0, 1],
        [aPart.char_id, 0, 1],
      ]);
    } finally {
      st.close();
    }
  });

  test("Pass 32: CA.exe TW parity (S2C 25 channelKind!=128 vs 128, S2C 234 str+u32, S2C 288 empty, S2C 135 IP byte orders)", async () => {
    const packets = await import("../src/server/packets.ts");
    const { ipv4ToUint32, ipv4ToUint32Net } = await import("../src/config.ts");

    // 1. S2C 25 (`sub_4C7D37`): normal/ladder channel (`sub_59DBD9()!=128`) vs Exchange (`==128`)
    const r25Norm = new PacketReader(packets.buildS2C25RoomInvite(5, 1002, "邀請者", "pw123").toUint8Array(), 3);
    expect([r25Norm.u16(), r25Norm.u16(), r25Norm.u32(), r25Norm.str(), r25Norm.str(), r25Norm.remaining]).toEqual([
      S2C_OP.ROOM_INVITE_RECEIVED,
      5,
      1002,
      "邀請者",
      "pw123",
      0,
    ]);

    const r25Ex = new PacketReader(
      packets.buildS2C25RoomInvite(5, 1002, "邀請者", "pw123", 4, 0, true).toUint8Array(),
      3,
    );
    expect([
      r25Ex.u16(),
      r25Ex.u16(),
      r25Ex.u32(),
      r25Ex.str(),
      r25Ex.u8(),
      r25Ex.str(),
      r25Ex.u8(),
      r25Ex.remaining,
    ]).toEqual([S2C_OP.ROOM_INVITE_RECEIVED, 5, 1002, "邀請者", 0, "pw123", 4, 0]);

    // 2. S2C 234 (`CChatStage::sub_4A84B5`): str charId + u32 val
    const r234 = new PacketReader(packets.buildS2C234ChatStatus234("twHero", 0x1234).toUint8Array(), 3);
    expect([r234.u16(), r234.str(), r234.u32(), r234.remaining]).toEqual([
      S2C_OP.CHAT_USER_STATUS_234,
      "twHero",
      0x1234,
      0,
    ]);

    // 3. S2C 288 (`CChatStage` ToggleItemUnlimited): 0 payload bytes
    const r288 = new PacketReader(packets.buildS2C288ToggleItemUnlimited().toUint8Array(), 3);
    expect([r288.u16(), r288.remaining]).toEqual([S2C_OP.CHAT_DETAIL_288, 0]);

    // 4. S2C 135 (`sub_4F2065`): relayIp is net-order (`htonl` in CA.exe), peer slot IPs are host-order
    const r135 = new PacketReader(
      packets
        .buildS2C135GameInit(0xdeadbeef, 180, 150, ipv4ToUint32Net("10.20.30.40"), 27021, 0, [
          { ipHostOrder: ipv4ToUint32("192.168.1.5"), port: 31000 },
        ])
        .toUint8Array(),
      3,
    );
    expect(r135.u16()).toBe(S2C_OP.GAME_INIT_SYNC);
    expect(r135.u32()).toBe(0xdeadbeef);
    r135.u32();
    r135.u32();
    r135.u32();
    r135.u32();
    expect(r135.u8()).toBe(0);
    expect(r135.u32()).toBe(0x281e140a); // 10.20.30.40 network order
    expect(r135.u16()).toBe(27021);
    expect(r135.u8()).toBe(0);
    expect(r135.u8()).toBe(1); // slot 0 present
    for (let k = 0; k < 3; k++) {
      expect(r135.u32()).toBe(0xc0a80105); // 192.168.1.5 host order
      expect(r135.u16()).toBe(31000);
    }
    for (let s = 1; s < 10; s++) expect(r135.u8()).toBe(0);
    expect(r135.remaining).toBe(0);
  });

  test("Pass 34: CA.exe spawnCount (.bmd), S2C 113 spawn entries & Random(12) resolution, S2C 199/238 case 4, and S2C 144 killer=255", async () => {
    const packets = await import("../src/server/packets.ts");
    const fxidx = await import("../src/protocol/fxidx.ts");

    // 1. `.bmd` map spawnCount from Fx.idx + Fx.idd
    const fxData = fxidx.loadFxGameData("Fx.idx", "Fx.idd")!;
    expect(fxData).not.toBeNull();
    expect(fxidx.getMapSpawnCount(fxData, "Village10")).toBe(6);
    expect(fxidx.getMapSpawnCount(fxData, "Mine99")).toBe(2);
    expect(fxidx.getMapSpawnCount(fxData, "Camp06")).toBe(4);
    expect(fxidx.getMapSpawnCount(fxData, "Bonus01")).toBe(8);

    // 2. S2C 113 spawn entries: Practice AI included, charId=12 resolved to 0..7, spawnSpot clamped to mapSpawnCount=2
    const practiceRoom = {
      roomSn: 3401,
      roomIdx: 0,
      channelEntryIndex: 0,
      title: "prac34",
      password: "",
      mannerFlag: false,
      mode: ROOM_MODE.PRACTICE,
      mapSub: 0,
      mapId: 100,
      stateFlag: 1,
      maxPlayers: 8,
      requestedMaxPlayers: 8,
      ruleFlags: 0,
      itemMode: 1,
      hostSlot: 0,
      roomKey: 0x12345678,
      nextBombId: 1,
      slots: [],
      matchStartMs: null,
      matchInitialized: false,
      hasUnverifiedClientDeath: false,
    };
    const fakeChar = {
      sn: 501,
      account_id: 1,
      slot: 0,
      char_id: "p34unit",
      nick: "p34unit",
      gender: 0,
      char_type: 1,
      char_color: 0,
      lucci: 0,
      exp: 0,
      level: 1,
      rank_flag: 0,
      wins: 0,
      draws: 0,
      losses: 0,
      guild_id: null,
      equip_1: 0,
      equip_2: 0,
      equip_3: 0,
      title: "",
      intro: "",
    };
    const w113 = packets.buildS2C113MatchStart(
      practiceRoom,
      "Mine99",
      [
        { slotIndex: 0, open: true, isHost: true, char: fakeChar, team: 0, avatarCharId: 12, avatarColorId: 1, readyBit: 0 },
        { slotIndex: 1, open: true, char: null, team: 1, avatarCharId: 1, avatarColorId: 2, readyBit: 0, aiLevel: 3 },
        { slotIndex: 2, open: true, char: null, team: 1, avatarCharId: 1, avatarColorId: 3, readyBit: 0, aiLevel: 2 },
        { slotIndex: 3, open: false, char: null, team: 1, avatarCharId: 1, avatarColorId: 4, readyBit: 0, aiLevel: 5 },
      ],
      false,
      2,
    );
    const r113 = new PacketReader(w113.toUint8Array(), 3);
    expect(r113.u16()).toBe(S2C_OP.GAME_START_MATCH);
    expect([r113.u32(), r113.u16(), r113.str(), r113.u32(), r113.u8(), r113.u8()]).toEqual([
      0x12345678,
      100,
      "Mine99",
      0,
      ROOM_MODE.PRACTICE,
      1,
    ]);
    expect(r113.u8()).toBe(3); // slot 0 human + slots 1 & 2 open AI (closed slot 3 excluded)
    const e0 = [r113.u8(), r113.u8(), r113.u8(), r113.u8(), r113.u8(), r113.i32()];
    expect(e0[0]).toBe(0);
    expect(e0[1]).toBe(0);
    expect(e0[2]).toBeGreaterThanOrEqual(0);
    expect(e0[2]).toBeLessThanOrEqual(7); // Random(12) resolved to playable 0..7!
    expect(e0.slice(3)).toEqual([1, 0, -1]);
    expect([r113.u8(), r113.u8(), r113.u8(), r113.u8(), r113.u8(), r113.i32()]).toEqual([1, 1, 1, 2, 0, -1]);
    expect([r113.u8(), r113.u8(), r113.u8(), r113.u8(), r113.u8(), r113.i32()]).toEqual([2, 0, 1, 3, 0, -1]); // wrapped < 2!
    expect(r113.u8()).toBe(0);
    expect(r113.remaining).toBe(0);

    // 3. S2C 199 & S2C 238 case 4: 0 trailing bytes for DuplicatedItem, prompt payload only when requested
    const r199Dup = new PacketReader(
      packets.buildS2C199EquipResult(SHOP_BUY_RESULT.DUPLICATED_OR_PRESENT).toUint8Array(),
      3,
    );
    expect([r199Dup.u16(), r199Dup.u8(), r199Dup.remaining]).toEqual([
      S2C_OP.SHOP_BUY_RESULT,
      SHOP_BUY_RESULT.DUPLICATED_OR_PRESENT,
      0,
    ]);

    const r238Dup = new PacketReader(
      packets.buildS2C238PresentResult("已擁有", 2001, 0, SHOP_BUY_RESULT.DUPLICATED_OR_PRESENT).toUint8Array(),
      3,
    );
    expect(r238Dup.u16()).toBe(S2C_OP.SHOP_PRESENT_RESULT);
    expect(r238Dup.str()).toBe("已擁有");
    expect(r238Dup.u32()).toBe(2001);
    r238Dup.oleDate();
    expect(r238Dup.u8()).toBe(SHOP_BUY_RESULT.DUPLICATED_OR_PRESENT);
    expect(r238Dup.remaining).toBe(0);

    const r199Prompt = new PacketReader(
      packets
        .buildS2C199EquipResult(SHOP_BUY_RESULT.DUPLICATED_OR_PRESENT, {
          stockSn: 2001,
          targetId: "friend34",
          msg: "送你!",
        })
        .toUint8Array(),
      3,
    );
    expect([r199Prompt.u16(), r199Prompt.u8(), r199Prompt.u32(), r199Prompt.str(), r199Prompt.str(), r199Prompt.remaining]).toEqual([
      S2C_OP.SHOP_BUY_RESULT,
      SHOP_BUY_RESULT.DUPLICATED_OR_PRESENT,
      2001,
      "friend34",
      "送你!",
      0,
    ]);

    // 4. S2C 144 killerSlot=255 preserved intact alongside drop entries
    const r144 = new PacketReader(
      packets.buildS2C144Eliminate(1, 255, 160, 200, [{ row: 3, col: 4, itemKind: 1 }]).toUint8Array(),
      3,
    );
    expect([
      r144.u16(),
      r144.u8(),
      r144.u16(),
      r144.u16(),
      r144.u8(),
      r144.u8(),
      r144.u8(),
      r144.u8(),
      r144.u8(),
      r144.remaining,
    ]).toEqual([S2C_OP.GAME_PLAYER_EVENT, (GAME_EVENT_SUB_OP.ELIMINATE << 4) | 1, 160, 200, 255, 1, 3, 4, 1, 0]);
  });

  test("Pass 35: GuildIcon/Shop Base-0 greetings, C2S 37 -> S2C 48 redirect, & C2S 273+98 exit -> S2C 99", () => {
    const packets = require("../src/server/packets.ts") as typeof import("../src/server/packets.ts");
    const store = new GameStore(":memory:");
    const acc = store.createAccountWithCharacter("p35user", "pw", "P35User");
    const cfg = loadConfig({ dbPath: ":memory:", publicIp: "127.0.0.1", singleServerShopMode: false });
    const emptyBuf = new Uint8Array(0);
    const smartData: SmartDataCache = {
      csysstr: emptyBuf,
      filterstr: emptyBuf,
      stringtable: emptyBuf,
      fxstock: emptyBuf,
      packagemap: emptyBuf,
      multisvr: emptyBuf,
      dynimg: emptyBuf,
      dynmapinfo: emptyBuf,
      channelList: buildChannelListSmartStream([
        {
          name: "ch0",
          maxUsers: 100,
          channelKind: 2,
          chType: 10,
          communityTag: 0,
          restrictionFlags: 0,
          tabIndex: 0,
          minGrade: 0,
          maxGrade: 250,
          minLevel: 0,
          maxLevel: 250,
        },
      ]),
      maps: [],
    };
    const sessions = new Map<number, ClientSession>();
    const tokens = new Map<number, AuthTokenEntry>();
    const rooms = new RoomManager(store, () => [...sessions.values()], (id) => sessions.get(id));
    const router = new PacketRouter({
      config: cfg,
      store,
      rooms,
      smartData,
      tokens,
      getAllSessions: () => sessions.values(),
      getActiveChannelCount: () => sessions.size,
      getPortInfo: () => ({ loginPort: 27015, gamePort: 27020, shopPort: 27025, guildIconPort: 27026 }), // Explicit mock endpoints for this router test, not defaults.
    });

    // 1. GuildIcon greeting uses Base S2C 0 (no Shop-only trailing tag), then accepts Base deg 3.
    const guildFrames: Array<{ opcode: number; payload: Uint8Array; degree: number; rollingKey: number }> = [];
    let guildWire = Buffer.alloc(0);
    const guildDec = new TcpFrameDecoder({
      isServerSide: false,
      initialKey: SOCKET_CONSTANTS.INIT_KEY,
      degree: 3,
      isConnect: false,
    });
    const guildSock = {
      remoteAddress: "198.51.100.10",
      write: (chunk: Uint8Array) => {
        guildWire = Buffer.from(chunk);
        guildFrames.push(...guildDec.push(new Uint8Array(chunk)));
        return chunk.length;
      },
      end: () => {},
    } as unknown as NonNullable<ClientSession["socket"]>;
    const guildSess = new ClientSession(1, "guildicon", guildSock, { onFrame: () => {}, onClose: () => {} });
    guildSess.sendGreeting();
    guildDec.setSeed(guildSess.sockKey);
    expect(guildWire.toString("hex")).toBe("7f000019000000160016424e0001000d3139382e35312e3130302e3130");
    expect(guildFrames).toHaveLength(1);
    const guildReader = new PacketReader(guildFrames[0]!.payload, 0);
    expect([
      guildFrames[0]!.opcode,
      guildFrames[0]!.degree,
      guildFrames[0]!.rollingKey,
      guildReader.u16(),
      guildReader.u16(),
      guildReader.u16(),
      guildReader.u32(),
      guildReader.str(),
      guildReader.remaining,
    ]).toEqual([
      0,
      0,
      SOCKET_CONSTANTS.INIT_KEY,
      0,
      SOCKET_CONSTANTS.CLIENT_VERSION,
      SOCKET_CONSTANTS.CLIENT_VERSION,
      guildSess.sockKey,
      "198.51.100.10",
      0,
    ]);
    expect(guildSess.sendKey).toBe(SOCKET_CONSTANTS.INIT_KEY + SOCKET_CONSTANTS.KEY_STEP);

    guildSess.sendPacket(PacketWriter.base(S2C_OP.GUILD_ICON_HELLO_OR_STAGE_HOOK, 3).u8(1));
    expect(guildFrames.map((frame) => [frame.degree, frame.rollingKey])).toEqual([
      [0, SOCKET_CONSTANTS.INIT_KEY],
      [3, SOCKET_CONSTANTS.INIT_KEY + SOCKET_CONSTANTS.KEY_STEP],
    ]);
    expect(guildDec.currentKey).toBe(SOCKET_CONSTANTS.INIT_KEY + 2 * SOCKET_CONSTANTS.KEY_STEP);
    expect(guildSess.sendKey).toBe(SOCKET_CONSTANTS.INIT_KEY + 2 * SOCKET_CONSTANTS.KEY_STEP);

    // 2. Shop socket greeting uses Base S2C 0 (isConnect=false, u16 opcode 0) with trailing u8 11
    const shopFrames: Array<{ opcode: number; reader: PacketReader }> = [];
    let shopWire = Buffer.alloc(0);
    const shopDec = new TcpFrameDecoder({
      isServerSide: false,
      initialKey: SOCKET_CONSTANTS.INIT_KEY,
      degree: 3,
      isConnect: false,
    });
    const shopSock = {
      remoteAddress: "127.0.0.1",
      write: (chunk: Uint8Array) => {
        shopWire = Buffer.from(chunk);
        for (const f of shopDec.push(new Uint8Array(chunk))) {
          shopFrames.push({ opcode: f.opcode, reader: new PacketReader(f.payload, f.degree) });
        }
        return chunk.length;
      },
      end: () => {},
    } as unknown as NonNullable<ClientSession["socket"]>;
    const shopSess = new ClientSession(10, "shop", shopSock, { onFrame: () => {}, onClose: () => {} });
    shopSess.sendGreeting();
    expect(shopWire.toString("hex")).toBe("7e000016000000160016424e000a00093132372e302e302e310b");
    expect(shopFrames.length).toBe(1);
    expect(shopFrames[0]!.opcode).toBe(0);
    const rg = shopFrames[0]!.reader;
    expect([rg.u16(), rg.u16(), rg.u16(), rg.u32(), rg.str(), rg.u8(), rg.remaining]).toEqual([
      0,
      SOCKET_CONSTANTS.CLIENT_VERSION,
      SOCKET_CONSTANTS.CLIENT_VERSION,
      shopSess.sockKey,
      "127.0.0.1",
      11,
      0,
    ]);

    // 2. Channel C2S 37 emits S2C 48 (`SHOP_REDIRECT`) and C2S 273 op=1 exitFlag=1 + C2S 98 [0] emits S2C 99 (`LOBBY` / `PREPARE` / `PREPARE_PRACTICE`)
    const chanFrames: Array<{ op: number; reader: PacketReader }> = [];
    const chanDec = new TcpFrameDecoder({
      isServerSide: false,
      initialKey: SOCKET_CONSTANTS.INIT_KEY,
      degree: 0,
      isConnect: true,
    });
    const chanSock = {
      remoteAddress: "127.0.0.1",
      write: (chunk: Uint8Array) => {
        for (const f of chanDec.push(new Uint8Array(chunk))) {
          const r = new PacketReader(f.payload, f.degree);
          chanFrames.push({ op: f.degree === 0 ? r.u8() : r.u16(), reader: r });
        }
        return chunk.length;
      },
      end: () => {},
    } as unknown as NonNullable<ClientSession["socket"]>;
    const chanSess = new ClientSession(11, "channel", chanSock, { onFrame: () => {}, onClose: () => {} });
    chanSess.sendGreeting();
    chanDec.setSeed(chanSess.sockKey);
    chanDec.setDegree(3);
    chanFrames.length = 0;
    sessions.set(11, chanSess);
    chanSess.account = acc.account;
    chanSess.characters = acc.characters;
    chanSess.localChars = [acc.characters[0]!];
    chanSess.activeChar = acc.characters[0]!;
    chanSess.channelEntryIndex = 0;
    chanSess.stage = STAGE_ID.LOBBY;

    const sendChan = (w: PacketWriter) => {
      router.dispatch(chanSess, {
        opcode: 0,
        degree: 2,
        seedByte: chanSess.sockKey,
        rollingKey: SOCKET_CONSTANTS.INIT_KEY,
        payload: w.toUint8Array(),
      });
    };

    // C2S 98 [0] WITHOUT prior C2S 273 exitFlag=1 must NOT emit S2C 99
    sendChan(PacketWriter.base(C2S_OP.STAGE_SLOT_HOLD_FLAG, 2).u8(0));
    expect(chanFrames.some((f) => f.op === S2C_OP.STAGE_REDIRECT)).toBe(false);

    // C2S 37 -> S2C 48 (`SHOP_REDIRECT`)
    sendChan(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0));
    const f48 = chanFrames.find((f) => f.op === S2C_OP.SHOP_REDIRECT);
    expect(f48).toBeDefined();
    expect([f48!.reader.u8(), f48!.reader.u8()]).toEqual([1, 1]);
    f48!.reader.u32();
    expect([f48!.reader.u32(), f48!.reader.u16(), f48!.reader.remaining]).toEqual([0x7f000001, 27025, 0]);

    // Lobby shop exit: C2S 98 [1] -> C2S 273 op=1 (localCnt=1, exitFlag=1) -> C2S 73 -> C2S 98 [0] => S2C 99(11)
    chanFrames.length = 0;
    sendChan(PacketWriter.base(C2S_OP.STAGE_SLOT_HOLD_FLAG, 2).u8(1));
    sendChan(PacketWriter.base(C2S_OP.EQUIP_BATCH_SYNC, 2).u8(1).u8(0).u16(0).u8(1).u8(1));
    expect(chanSess.pendingShopExit).toBe(true);
    sendChan(PacketWriter.base(C2S_OP.SET_LOCAL_CHAR_TYPE, 2).u8(1).u8(4));
    sendChan(PacketWriter.base(C2S_OP.STAGE_SLOT_HOLD_FLAG, 2).u8(0));
    expect(chanSess.pendingShopExit).toBe(false);
    const f99Lobby = chanFrames.find((f) => f.op === S2C_OP.STAGE_REDIRECT);
    expect(f99Lobby).toBeDefined();
    expect([f99Lobby!.reader.u16(), f99Lobby!.reader.remaining]).toEqual([STAGE_ID.LOBBY, 0]);
    expect(store.getCharacterBySn(acc.characters[0]!.sn)!.char_type).toBe(4);

    // Normal Prepare room shop exit => S2C 99(12)
    rooms.createRoom(chanSess, { title: "R1", password: "", mannerFlag: false, mode: ROOM_MODE.NORMAL, maxPlayers: 8 });
    chanFrames.length = 0;
    sendChan(PacketWriter.base(C2S_OP.EQUIP_BATCH_SYNC, 2).u8(1).u8(0).u16(0).u8(1).u8(1));
    sendChan(PacketWriter.base(C2S_OP.STAGE_SLOT_HOLD_FLAG, 2).u8(0));
    const f99Prep = chanFrames.find((f) => f.op === S2C_OP.STAGE_REDIRECT);
    expect(f99Prep).toBeDefined();
    expect([f99Prep!.reader.u16(), f99Prep!.reader.remaining]).toEqual([STAGE_ID.PREPARE, 0]);
    rooms.leaveRoom(chanSess, 0);

    // Practice Prepare room shop exit => S2C 99(19)
    rooms.createRoom(chanSess, { title: "P1", password: "", mannerFlag: false, mode: ROOM_MODE.PRACTICE, maxPlayers: 8 });
    chanFrames.length = 0;
    sendChan(PacketWriter.base(C2S_OP.EQUIP_BATCH_SYNC, 2).u8(1).u8(0).u16(0).u8(1).u8(1));
    sendChan(PacketWriter.base(C2S_OP.STAGE_SLOT_HOLD_FLAG, 2).u8(0));
    const f99Prac = chanFrames.find((f) => f.op === S2C_OP.STAGE_REDIRECT);
    expect(f99Prac).toBeDefined();
    expect([f99Prac!.reader.u16(), f99Prac!.reader.remaining]).toEqual([STAGE_ID.PREPARE_PRACTICE, 0]);

    // Ensure buildS2C48ShopRedirect ok=false serializes 1-byte failure & S2C 205 encodes fxdynmapinfo SmartStream
    const f48Fail = new PacketReader(packets.buildS2C48ShopRedirect(false, 0, 0, 0).toUint8Array(), 3);
    expect([f48Fail.u16(), f48Fail.u8(), f48Fail.remaining]).toEqual([S2C_OP.SHOP_REDIRECT, 0, 0]);
    const dynRaw = buildSmartStream(new Uint8Array([0, 0]));
    const f205 = new PacketReader(packets.buildS2C205DynMapInfo(dynRaw).toUint8Array(), 3);
    expect(f205.u16()).toBe(S2C_OP.DYNMAP_INFO_SYNC);
    expect(Array.from(f205.smartStream())).toEqual(Array.from(dynRaw));
    expect(f205.remaining).toBe(0);
  });

  test("Audit Parity: permanent InventoryItem 100000.0, LOGIN_RESULT=2, S2C 4 BANNED_UNTIL UTC+8, S2C 70 sub_4368BF & S2C 157", async () => {
    const packets = await import("../src/server/packets.ts");
    const store = new GameStore(":memory:");
    try {
      const acc = store.createAccountWithCharacter("auditUnitA", "pw1", "審計測試A", 1, 1);
      const ch = acc.characters[0]!;

      // 1. writeInventoryItem emits OLE 100000.0 for permanent items (expires_at_ms <= 0), while unixMsToOleDate stays linear
      expect(unixMsToOleDate(0)).toBe(25569);
      const permInv = store.grantItemToChar(ch.sn, 1001, 1, 0)!;
      expect(store.makeInventoryPermanent(ch.sn, permInv.sn)).toBe(true);
      const refreshedPerm = store.getInventoryItem(ch.sn, permInv.sn)!;
      expect(refreshedPerm.expires_at_ms).toBe(0);

      const pwInv = PacketWriter.base(S2C_OP.INVENTORY_SYNC);
      writeInventoryItem(pwInv, {
        itemId: refreshedPerm.item_id,
        partSlot: 255,
        itemSn: refreshedPerm.sn,
        meta: refreshedPerm.meta,
        expiresAtMs: refreshedPerm.expires_at_ms,
        qtyOrUses: refreshedPerm.qty,
        equipFlag: refreshedPerm.equipped,
      });
      const rInvRaw = new PacketReader(pwInv.toUint8Array(), 3);
      rInvRaw.u16();
      rInvRaw.u32();
      rInvRaw.u8();
      rInvRaw.u32();
      rInvRaw.str();
      expect(rInvRaw.f64LE()).toBe(100000.0);

      // Finite expiration still uses unixMsToOleDate linear formula
      const finiteMs = Date.UTC(2026, 6, 1, 0, 0, 0);
      const pwFinite = PacketWriter.base(S2C_OP.INVENTORY_SYNC);
      writeInventoryItem(pwFinite, {
        itemId: refreshedPerm.item_id,
        partSlot: 255,
        itemSn: refreshedPerm.sn,
        meta: refreshedPerm.meta,
        expiresAtMs: finiteMs,
        qtyOrUses: refreshedPerm.qty,
        equipFlag: refreshedPerm.equipped,
      });
      const rFin = new PacketReader(pwFinite.toUint8Array(), 3);
      rFin.u16();
      expect(unixMsToOleDate(readInventoryItem(rFin).expiresAtMs)).toBeCloseTo(unixMsToOleDate(finiteMs), 6);

      // 2. LOGIN_RESULT.ALREADY_LOGGED_IN === 2 & BANNED_UNTIL (4) emits UTC+8 month/day
      expect(LOGIN_RESULT.ALREADY_LOGGED_IN).toBe(2);
      expect(LOGIN_RESULT.REQUIRE_DISCONNECT_EXISTING).toBe(2);
      // 2027-05-31 20:00:00 UTC === 2027-06-01 04:00:00 UTC+8 (month 6, day 1!)
      const utcBoundaryMs = Date.UTC(2027, 4, 31, 20, 0, 0);
      const rBan = new PacketReader(packets.buildS2C4LoginFailure(LOGIN_RESULT.BANNED_UNTIL, utcBoundaryMs).toUint8Array(), 3);
      expect([rBan.u16(), rBan.u8(), rBan.u8(), rBan.u16(), rBan.u16(), rBan.remaining]).toEqual([
        S2C_OP.LOGIN_RESULT,
        4,
        1,
        6,
        1,
        0,
      ]);

      // 3. updateCharacterProfile + buildS2C70UserInfo (self=1 vs peer=0, fallback real_name truncated to 12 chars)
      store.updateCharacterProfile(ch.sn, {
        realName: "新北市測試員",
        gender: 1,
        intro: "自我介紹內容",
        comment: "板橋區",
        publicFlag: 1,
      });
      store.updateCoupleBio(ch.sn, "情侶簽名");
      const updated = store.getCharacterBySn(ch.sn)!;
      expect(updated.real_name).toBe("新北市測試員");
      expect(updated.profile_comment).toBe("板橋區");
      expect(updated.profile_public).toBe(1);

      const s70Self = new PacketReader(
        packets
          .buildS2C70UserInfo(true, updated, "", null, {
            isSelf: true,
            channelName: "自由-01",
            roomIdx: 7,
            roomName: "測試房",
          })
          .toUint8Array(),
        3,
      );
      expect([s70Self.u16(), s70Self.u32LE(), s70Self.u32LE()]).toEqual([S2C_OP.USER_INFO_RESULT, 1, 1]);
      expect(s70Self.u8()).toBe(1); // +32 unk byte present only when isSelf === 1
      expect([s70Self.str(), s70Self.u8(), s70Self.str(), s70Self.str(), s70Self.u8()]).toEqual([
        "新北市測試員",
        1,
        "自我介紹內容",
        "板橋區",
        1,
      ]);
      for (let i = 0; i < 5; i++) s70Self.u32LE();
      s70Self.u8(); // level
      s70Self.u32LE(); // channelIdx
      expect([s70Self.str(), s70Self.u16LE(), s70Self.str()]).toEqual(["自由-01", 7, "測試房"]);

      const s70Peer = new PacketReader(
        packets.buildS2C70UserInfo(true, { ...updated, real_name: "" }, "", null, { isSelf: false }).toUint8Array(),
        3,
      );
      expect([s70Peer.u16(), s70Peer.u32LE(), s70Peer.u32LE()]).toEqual([S2C_OP.USER_INFO_RESULT, 1, 0]);
      // No +32 byte; falls back to nick truncated to 12 chars
      expect(s70Peer.str()).toBe("審計測試A");

      // 4. buildS2C157SuddenDeath
      const s157 = new PacketReader(packets.buildS2C157SuddenDeath(3).toUint8Array(), 3);
      expect([s157.u16(), s157.u8(), s157.remaining]).toEqual([S2C_OP.GAME_SUDDEN_DEATH_STAGE, 3, 0]);

      // 5. Pass 38: SHOP_BUY_RESULT 16..24 + buildS2C199/238 CANNOT_PRESENT_FOR + resolvePeriodChangerTarget collision & expiry guards
      expect(SHOP_BUY_RESULT.CANNOT_PRESENT_FOR).toBe(16);
      expect(SHOP_BUY_RESULT.CANNOT_PRESENT_FOR_LEVEL).toBe(17);
      expect(SHOP_BUY_RESULT.ADSL_LIMIT).toBe(18);
      expect(SHOP_BUY_RESULT.PRESENT_DEPENDENCE_FAIL).toBe(19);
      expect(SHOP_BUY_RESULT.QUEST_ITEM_FAIL).toBe(20);
      expect(SHOP_BUY_RESULT.COUPLE_BUY_FAIL).toBe(21);
      expect(SHOP_BUY_RESULT.CHANGE_USER_TITLE_FAIL).toBe(24);

      const s199NoPres = new PacketReader(
        packets.buildS2C199EquipResult(SHOP_BUY_RESULT.CANNOT_PRESENT_FOR, undefined, 0, 2003).toUint8Array(),
        3,
      );
      expect([s199NoPres.u16(), s199NoPres.u8(), s199NoPres.u32(), s199NoPres.remaining]).toEqual([
        S2C_OP.SHOP_BUY_RESULT,
        16,
        2003,
        0,
      ]);

      const s238NoPres = new PacketReader(
        packets.buildS2C238PresentResult("禮物", 2003, 0, SHOP_BUY_RESULT.CANNOT_PRESENT_FOR).toUint8Array(),
        3,
      );
      expect([s238NoPres.u16(), s238NoPres.str(), s238NoPres.u32()]).toEqual([S2C_OP.SHOP_PRESENT_RESULT, "禮物", 2003]);
      s238NoPres.f64LE();
      expect([s238NoPres.u8(), s238NoPres.u32(), s238NoPres.remaining]).toEqual([16, 2003, 0]);

      // Create colliding permanent item whose `sn` equals a timed item's `item_id`
      const timedByItemId = store.grantItemToChar(ch.sn, 7777, 1, 7)!;
      const permCollision = store.grantItemToChar(ch.sn, 8888, 1, 0)!;
      store.db.prepare("UPDATE inventory SET sn = ? WHERE sn = ?").run(7777, permCollision.sn);
      expect(store.resolvePeriodChangerTarget(ch.sn, 7777)?.sn).toBe(timedByItemId.sn);
      expect(store.resolvePeriodChangerTarget(ch.sn, timedByItemId.sn)?.sn).toBe(timedByItemId.sn);
      expect(store.resolvePeriodChangerTarget(ch.sn, permInv.sn)).toBeNull(); // permanent target rejected
      expect(store.resolvePeriodChangerTarget(ch.sn, 999999)).toBeNull(); // unowned target rejected
      expect(store.hasActiveOwnedItem(ch.sn, 7777)).toBe(true);
      expect(store.hasActiveOwnedItem(ch.sn, 999999)).toBe(false);

      // 6. Pass 39: fxstock.ini +272/+296 u32 SmartStream fields, S2C 197 TW templates, S2C 58 box/prize, S2C 212 itemId, S2C 243 UTC+8
      const rawStock39 = buildShopCatalogSmartStream(
        [
          {
            stockSn: 3001,
            kind: 19,
            name: "轉蛋代幣",
            tab: 3,
            subtab: 0,
            itemId: 3001,
            qtyOrDays: 1,
            desc: "轉蛋代幣 (30天)",
            priceLucci: 0,
            priceCash: 30,
            payType: 2,
            saleFlags: 0x12345678, // verifies +296 is 32-bit `sub_699610`, not truncated u8
          },
        ],
        false,
      );
      const parsed39 = readShopCatalogSmartStream(rawStock39);
      expect(parsed39[0]?.saleFlags).toBe(0x12345678);

      const tpls = buildCatalogItemTemplates(store, [{ itemId: 9998, fallbackName: "自訂禮" }]);
      const mapTpls = new Map(tpls.map((t) => [t.itemId, t]));
      expect(mapTpls.get(1001)?.itemType).toBe(2);
      expect(mapTpls.get(1001)?.name).toBe("Item/ItemNeedle_Bazzi");
      expect(mapTpls.get(2001)?.itemType).toBe(15);
      expect(mapTpls.get(2001)?.name).toBe("Icon/Set_defaulticon");
      expect(mapTpls.get(3001)?.itemType).toBe(19);
      expect([mapTpls.get(3001)?.paramA, mapTpls.get(3001)?.paramB]).toEqual([0, 1]);
      expect(mapTpls.get(3002)?.itemType).toBe(19);
      expect([mapTpls.get(3002)?.paramA, mapTpls.get(3002)?.paramB]).toEqual([1, 1]);
      expect(mapTpls.get(9998)?.desc).toBe("自訂禮");
      expect(toShopCatalogEntry(store.getShopItem(3001), 3001).kind).toBe(19);

      const s197 = new PacketReader(packets.buildS2C197ItemTemplateTable(tpls, false).toUint8Array(), 3);
      expect(s197.u16()).toBe(S2C_OP.ITEM_TEMPLATE_TABLE_197);
      const tplCnt = s197.u16();
      expect(tplCnt).toBe(tpls.length);
      for (let i = 0; i < tplCnt; i++) {
        s197.u32();
        s197.u8();
        s197.str();
        s197.u32();
        s197.u32();
        s197.u32();
        s197.str();
        s197.u16();
        s197.u8();
      }
      expect(s197.remaining).toBe(0);

      const s58 = new PacketReader(packets.buildS2C58GachaBroadcast(3002, 2003, "測試玩家", "黃金水球特效").toUint8Array(), 3);
      expect([s58.u16(), s58.u32(), s58.u32(), s58.str(), s58.str(), s58.remaining]).toEqual([
        S2C_OP.RARE_PRIZE_BROADCAST,
        3002,
        2003,
        "測試玩家",
        "黃金水球特效",
        0,
      ]);

      // 2026-12-04T20:15:00Z -> TW UTC+8 2026-12-05 04:15
      const utcMemoMs = Date.UTC(2026, 11, 4, 20, 15, 0);
      const s243 = new PacketReader(
        packets
          .buildS2C243MemoList([
            { id: 1, to_id: "p38user", from_id: "gm01", body: "午夜測試", sent_at: utcMemoMs, is_read: 0 },
          ])
          .toUint8Array(),
        3,
      );
      expect([
        s243.u16(),
        s243.u8(),
        s243.u8(),
        s243.u32(),
        s243.str(),
        s243.str(),
        s243.u16(),
        s243.u16(),
        s243.u16(),
        s243.u16(),
        s243.u8(),
        s243.remaining,
      ]).toEqual([S2C_OP.MEMO_INBOX_LIST, 15, 1, 1, "gm01", "午夜測試", 12, 5, 4, 15, 0, 0]);
    } finally {
      store.close();
    }
  });

  test("Pass 40: Shop pack-price scaling, zero-Lucci/expired resell block, Practice cleanup & vote-kick timeout", async () => {
    const store = new GameStore(":memory:");
    const sessMap = new Map<number, ClientSession>();
    try {
      const cfg = loadConfig({ dbPath: ":memory:" });
      const accA = store.createAccountWithCharacter("p40u1", "pw40", "P40U1");
      const accB = store.createAccountWithCharacter("p40u2", "pw40", "P40U2");
      const accC = store.createAccountWithCharacter("p40u3", "pw40", "P40U3");
      const chA = accA.characters[0]!;
      const chB = accB.characters[0]!;

      // 1. buyShopItem & buyShopCart pack scaling + 1..99 clamp
      const lucci0 = chA.lucci;
      const buy5 = store.buyShopItem(accA.account.id, chA.sn, 1001, 5);
      expect(buy5.ok).toBe(true);
      if (buy5.ok) {
        expect(buy5.newLucci).toBe(lucci0 - 2500);
        expect(buy5.item.qty).toBe(50);
      }
      expect(store.buyShopItem(accA.account.id, chA.sn, 1001, 100)).toEqual({ ok: false, reason: "not_found" });
      expect(store.buyShopItem(accA.account.id, chA.sn, 1001, -1)).toEqual({ ok: false, reason: "not_found" });

      const cart2 = store.buyShopCart(accA.account.id, chA.sn, [{ itemId: 1001, qty: 2 }]);
      expect(cart2.ok).toBe(true);
      if (cart2.ok) {
        expect(cart2.newLucci).toBe(lucci0 - 3500);
        expect(cart2.items[0]!.qty).toBe(20);
      }
      expect(store.buyShopCart(accA.account.id, chA.sn, [{ itemId: 1001, qty: 100 }])).toEqual({
        ok: false,
        reason: "not_found",
      });

      // Reject a character SN that is not owned by the declared character account; an authorized 2P
      // purchase can still name its character owner separately from its primary cash payer.
      store.upsertShopItem({
        item_id: 1099,
        name: "Account ownership fixture",
        slot_type: 1,
        part_slot: 1,
        price_lucci: 250,
        price_cash: 125,
        period_days: 30,
        qty: 1,
      });
      store.grantCurrency(chA.sn, 0, 1_000);
      const victimLucciBefore = store.getCharacterBySn(chB.sn)!.lucci;
      const buyerCashBefore = store.getAccountById(accA.account.id)!.cash;
      const victimInventoryBefore = store.getInventory(chB.sn).length;
      expect(store.buyShopItem(accA.account.id, chB.sn, 1099)).toEqual({ ok: false, reason: "not_found" });
      expect(store.getCharacterBySn(chB.sn)!.lucci).toBe(victimLucciBefore);
      expect(store.getAccountById(accA.account.id)!.cash).toBe(buyerCashBefore);
      expect(store.getInventory(chB.sn)).toHaveLength(victimInventoryBefore);
      expect(store.buyShopCart(accA.account.id, chB.sn, [{ itemId: 1099, qty: 2 }])).toEqual({
        ok: false,
        reason: "not_found",
      });
      expect(store.getCharacterBySn(chB.sn)!.lucci).toBe(victimLucciBefore);
      expect(store.getAccountById(accA.account.id)!.cash).toBe(buyerCashBefore);
      expect(store.getInventory(chB.sn)).toHaveLength(victimInventoryBefore);

      const authorizedCrossAccountBuy = store.buyShopItem(chB.account_id, chB.sn, 1099, 1, accA.account.id);
      expect(authorizedCrossAccountBuy.ok).toBe(true);
      if (authorizedCrossAccountBuy.ok) expect(authorizedCrossAccountBuy.newCash).toBe(buyerCashBefore - 125);
      expect(store.getCharacterBySn(chB.sn)!.lucci).toBe(victimLucciBefore - 250);
      expect(store.getAccountById(accA.account.id)!.cash).toBe(buyerCashBefore - 125);
      expect(store.getInventory(chB.sn)).toHaveLength(victimInventoryBefore + 1);

      const cashBeforeCart = store.getAccountById(accA.account.id)!.cash;
      const lucciBeforeCart = store.getCharacterBySn(chB.sn)!.lucci;
      const inventoryBeforeCart = store.getInventory(chB.sn).length;
      const authorizedCrossAccountCart = store.buyShopCart(
        chB.account_id,
        chB.sn,
        [{ itemId: 1099, qty: 2 }],
        accA.account.id,
      );
      expect(authorizedCrossAccountCart.ok).toBe(true);
      if (authorizedCrossAccountCart.ok) expect(authorizedCrossAccountCart.newCash).toBe(cashBeforeCart - 250);
      expect(store.getCharacterBySn(chB.sn)!.lucci).toBe(lucciBeforeCart - 500);
      expect(store.getAccountById(accA.account.id)!.cash).toBe(cashBeforeCart - 250);
      expect(store.getInventory(chB.sn)).toHaveLength(inventoryBeforeCart + 1);

      // 2. resellInventoryItem rejects price_lucci=0 (2003) & expired items without stripping equipped slot
      const cashHat = store.grantItemToChar(chA.sn, 2003, 1, 30)!;
      expect(store.equipItem(chA.sn, 3, cashHat.sn).ok).toBe(true);
      const lucciPreResell = store.getCharacterBySn(chA.sn)!.lucci;
      expect(store.resellInventoryItem(chA.sn, cashHat.sn)).toEqual({ ok: false });
      expect(store.getCharacterBySn(chA.sn)!.lucci).toBe(lucciPreResell);
      expect(store.getCharacterBySn(chA.sn)!.equip_3).toBe(2003);

      const expiredResell = store.grantItemToChar(chA.sn, 2002, 1, -2)!;
      expect(store.resellInventoryItem(chA.sn, expiredResell.sn)).toEqual({ ok: false });

      // 3. consumeItemByItemId & consumeSpeakerItem ignore expired items
      const expCoin = store.grantItemToChar(chA.sn, 3001, 2, -2)!;
      expect(store.consumeItemByItemId(chA.sn, 3001, 1)).toBe(false);
      expect(store.consumeSpeakerItem(chA.sn, 0)).toBe(false);
      expect(store.getInventoryItem(chA.sn, expCoin.sn)).not.toBeNull();
      store.grantItemToChar(chA.sn, 3001, 1, 30);
      expect(store.consumeItemByItemId(chA.sn, 3001, 1)).toBe(true);

      // 4. RoomManager Practice cleanup on mode switch + vote-kick timeout clears activeVoteKick
      const rooms = new RoomManager(
        store,
        () => [],
        (id) => sessMap.get(id),
      );
      rooms.voteKickTimeoutMs = 80;
      const mkSess = (id: number, accBundle: typeof accA) => {
        const s = new ClientSession(
          id,
          "channel",
          { remoteAddress: "127.0.0.1", write: () => 0, end: () => {} } as never,
          { onFrame() {}, onClose() {} },
        );
        s.account = accBundle.account;
        s.characters = accBundle.characters;
        s.localChars = accBundle.characters;
        s.activeChar = accBundle.characters[0]!;
        s.stage = STAGE_ID.LOBBY;
        sessMap.set(id, s);
        return s;
      };
      const sA = mkSess(1, accA);
      const sB = mkSess(2, accB);
      const sC = mkSess(3, accC);

      const pRm = rooms.createRoom(sA, { title: "Pr", password: "", mode: ROOM_MODE.PRACTICE })!;
      expect(pRm.slots.some((sl) => sl.charSn === null && (sl.aiLevel ?? 0) > 0)).toBe(true);
      rooms.updateSettings(sA, { title: "PvP", password: "", mode: ROOM_MODE.NORMAL });
      expect(pRm.mode).toBe(ROOM_MODE.NORMAL);
      expect(pRm.slots.some((sl) => (sl.aiLevel ?? 0) > 0)).toBe(false);

      rooms.joinRoom(sB, pRm);
      rooms.joinRoom(sC, pRm);
      rooms.requestKickOrVote(sB, accC.characters[0]!.sn, false);
      expect(pRm.activeVoteKick).not.toBeNull();
      await new Promise((res) => setTimeout(res, 140));
      expect(pRm.activeVoteKick).toBeNull();
      // Subsequent vote-kick succeeds instead of staying stuck in PROCESS_BAN_MSG
      rooms.requestKickOrVote(sB, accC.characters[0]!.sn, false);
      expect(pRm.activeVoteKick).not.toBeNull();
    } finally {
      store.close();
    }
  });

  test("Pass 41: RoomManager host-idle warning/kick, round timer, Timebomb fuse reset/detonate, Prepare guards & idle sweep", async () => {
    const store = new GameStore(":memory:");
    const sessMap = new Map<number, ClientSession>();
    const evicted: number[] = [];
    try {
      const accA = store.createAccountWithCharacter("p41u1", "pw1", "P41甲");
      const accB = store.createAccountWithCharacter("p41u2", "pw2", "P41乙");
      const accC = store.createAccountWithCharacter("p41u3", "pw3", "P41丙");

      const rooms = new RoomManager(
        store,
        () => [],
        (id) => sessMap.get(id),
        () => ["Map/village01.map"],
        undefined,
        () => null,
        (s) => {
          evicted.push(s.id);
        },
      );
      rooms.matchInitDelayMs = 10;
      rooms.matchReturnDelayMs = 0;

      const sentBySess = new Map<number, Array<{ op: number; reader: PacketReader }>>();
      const mkSess = (id: number, bundle: typeof accA) => {
        const s = new ClientSession(
          id,
          "channel",
          { remoteAddress: "127.0.0.1", write: () => 0, end: () => {} } as never,
          { onFrame() {}, onClose() {} },
        );
        const origSend = s.sendPacket.bind(s);
        s.sendPacket = (pw) => {
          const u8 = pw.toUint8Array();
          const pr = new PacketReader(u8, pw.degree);
          const op = pr.u16();
          const arr = sentBySess.get(id) ?? [];
          arr.push({ op, reader: new PacketReader(u8, pw.degree) });
          sentBySess.set(id, arr);
          origSend(pw);
        };
        s.account = bundle.account;
        s.characters = bundle.characters;
        s.localChars = bundle.characters;
        s.activeChar = bundle.characters[0]!;
        s.stage = STAGE_ID.LOBBY;
        sessMap.set(id, s);
        return s;
      };
      const sA = mkSess(1, accA);
      const sB = mkSess(2, accB);
      const sC = mkSess(3, accC);

      // 1. Host idle warn (S2C 116 code 0) -> host activity reset -> auto-kick (S2C 116 code 2) + promote guest
      rooms.hostIdleWarnDelayMs = 55;
      rooms.hostIdleGraceMs = 45;
      const rm = rooms.createRoom(sA, { title: "IdleHost", password: "", mode: ROOM_MODE.NORMAL })!;
      rooms.joinRoom(sB, rm);
      rooms.setReady(sB, true);
      await new Promise((res) => setTimeout(res, 30));
      rooms.setTitle(sA, "StillHere"); // resets 55ms timer
      await new Promise((res) => setTimeout(res, 35));
      expect(sA.roomSn).toBe(rm.roomSn);
      expect((sentBySess.get(1) ?? []).some((p) => p.op === S2C_OP.ROOM_BAN_CHIEF_OR_START_WARN)).toBe(false);

      await new Promise((res) => setTimeout(res, 95));
      const hostWarns = (sentBySess.get(1) ?? []).filter((p) => p.op === S2C_OP.ROOM_BAN_CHIEF_OR_START_WARN);
      expect(hostWarns.length).toBe(2);
      const w0 = hostWarns[0]!.reader;
      expect([w0.u16(), w0.u8(), w0.u16()]).toEqual([S2C_OP.ROOM_BAN_CHIEF_OR_START_WARN, 0, 1]);
      const w2 = hostWarns[1]!.reader;
      expect([w2.u16(), w2.u8(), w2.remaining]).toEqual([S2C_OP.ROOM_BAN_CHIEF_OR_START_WARN, 2, 0]);
      expect(evicted).toContain(1);
      expect(sA.roomSn).toBeNull();
      expect(rm.slots[rm.hostSlot]?.sessionId).toBe(2);

      // Clean up before round timer & timebomb tests
      rooms.hostIdleWarnDelayMs = 45_000;
      rooms.leaveRoom(sB);

      // 2. Timebomb fuse resets on pass and eliminates stalled holder when expired; Prepare mutations ignored mid-match
      rooms.timebombFuseMs = 55;
      rooms.roundTimeSec = 10;
      const tbRm = rooms.createRoom(sA, { title: "TB", password: "", mode: ROOM_MODE.TIMEBOMB })!;
      rooms.joinRoom(sB, tbRm);
      rooms.joinRoom(sC, tbRm);
      rooms.setColorAndTeam(sA, 0);
      rooms.setColorAndTeam(sB, 1);
      rooms.setColorAndTeam(sC, 2);
      rooms.setReady(sB, true);
      rooms.setReady(sC, true);
      expect(rooms.startMatch(sA)).toBe(true);

      // Prepare mutations while PLAYING must be rejected
      rooms.setTitle(sA, "HackedTitle");
      rooms.setMap(sA, 99, 0);
      rooms.setSlotOpenState(sA, (5 << 4) | 1);
      expect(tbRm.title).toBe("TB");
      expect(tbRm.mapId).not.toBe(99);
      expect(tbRm.slots[5]!.open).toBe(true);

      await new Promise((res) => setTimeout(res, 25));
      expect(tbRm.matchInitialized).toBe(true);
      const gameInit = (sentBySess.get(1) ?? []).find((packet) => packet.op === S2C_OP.GAME_INIT_SYNC);
      expect(gameInit).toBeDefined();
      const gameInitReader = gameInit!.reader;
      expect(gameInitReader.u16()).toBe(S2C_OP.GAME_INIT_SYNC);
      gameInitReader.u32(); // seed
      for (let i = 0; i < 4; i++) gameInitReader.u32();
      expect(gameInitReader.u8()).toBe(0);
      gameInitReader.u32(); // relay IP
      expect(gameInitReader.u16()).toBe(DEFAULT_UDP_RELAY_PORT);
      const nonMember = mkSess(4, accA);
      nonMember.roomSn = tbRm.roomSn; // a spectator can know the room but owns no playing slot
      nonMember.roomSlot = null;
      rooms.handleTimebombEvent(nonMember, TIMEBOMB_SUB_OP.DETERMINING);
      expect(tbRm.timebombPhase).toBe("idle");

      rooms.handleTimebombEvent(sA, 1);
      rooms.handleTimebombEvent(sA, 2);
      const firstHolder = tbRm.timebombHolderSlot!;
      const nextHolder = firstHolder === 0 ? 2 : 0;
      await new Promise((res) => setTimeout(res, 30));
      rooms.handleTimebombEvent(sA, 3, nextHolder); // resets 55ms fuse
      await new Promise((res) => setTimeout(res, 30)); // 60ms from SET_HOLDER_2, 30ms since pass -> still alive!
      expect(tbRm.timebombPhase).toBe("determined");
      expect(tbRm.slots[nextHolder]!.alive).toBe(true);
      await new Promise((res) => setTimeout(res, 45)); // >55ms since pass -> server fuse detonates holder
      expect(tbRm.slots[nextHolder]!.alive).toBe(false);
      expect(tbRm.timebombPhase).toBe("determining");

      rooms.forceEndMatch(tbRm, 0);
      rooms.leaveRoom(sA);
      rooms.leaveRoom(sB);
      rooms.leaveRoom(sC);

      // C2S 146 is a Timebomb-only event; a playing non-Timebomb room must ignore it.
      rooms.timebombFuseMs = 5_000;
      const normalRm = rooms.createRoom(sA, { title: "NoTimebomb", password: "", mode: ROOM_MODE.NORMAL })!;
      rooms.joinRoom(sB, normalRm);
      rooms.setReady(sB, true);
      expect(rooms.startMatch(sA)).toBe(true);
      const timebombPacketsBefore = (sentBySess.get(1) ?? []).filter((packet) => packet.op === S2C_OP.TIMEBOMB_STATE).length;
      rooms.handleTimebombEvent(sA, TIMEBOMB_SUB_OP.DETERMINING);
      rooms.handleTimebombEvent(sA, TIMEBOMB_SUB_OP.SET_HOLDER_2);
      expect(normalRm.timebombPhase).toBe("idle");
      expect(normalRm.timebombHolderSlot).toBeNull();
      expect((sentBySess.get(1) ?? []).filter((packet) => packet.op === S2C_OP.TIMEBOMB_STATE)).toHaveLength(
        timebombPacketsBefore,
      );
      rooms.forceEndMatch(normalRm, 0);
      rooms.leaveRoom(sA);
      rooms.leaveRoom(sB);

      // 3. Rabbit Catch round timer expires and crowns higher-scoring team
      rooms.timebombFuseMs = 5_000;
      rooms.roundTimeSec = 0.05;
      const rcRm = rooms.createRoom(sA, { title: "Rabbit", password: "", mode: ROOM_MODE.RABBIT_CATCH })!;
      rooms.joinRoom(sB, rcRm);
      rooms.setColorAndTeam(sA, 0); // team 0
      rooms.setColorAndTeam(sB, 1); // team 1
      rooms.setReady(sB, true);
      expect(rooms.startMatch(sA)).toBe(true);
      await new Promise((res) => setTimeout(res, 25));
      rooms.handleRabbitAction(sB, 0, 1, 1, 4, 4); // unverified client claim is cosmetic; scores stay tied
      expect(rcRm.rabbitState?.teamScores).toEqual([0, 0]);
      sentBySess.set(2, []);
      await new Promise((res) => setTimeout(res, 95));
      expect(rcRm.stateFlag).toBe(ROOM_STATE_FLAG.WAITING);
      const matchEnds = (sentBySess.get(2) ?? []).filter((p) => p.op === S2C_OP.GAME_MATCH_END_RESULT);
      expect(matchEnds.length).toBe(1);
      const rEnd = matchEnds[0]!.reader;
      expect([rEnd.u16(), rEnd.u8(), rEnd.u8(), rEnd.u8(), rEnd.u8()]).toEqual([
        S2C_OP.GAME_MATCH_END_RESULT,
        0,
        0,
        0,
        0, // zero server-owned scores expire as a draw
      ]);

      // 4. GameServer.sweepIdleSessions closes only stale sessions
      const srv = new GameServer({
        dbPath: ":memory:",
        loginPort: 0,
        gamePort: 0,
        shopPort: 0,
        guildIconPort: 0,
        adminPort: -1,
        idleSessionTimeoutMs: 50,
      });
      await srv.start();
      try {
        const sockStale = await Bun.connect({
          hostname: "127.0.0.1",
          port: srv.ports.loginPort,
          socket: { data() {}, open() {}, close() {}, error() {} },
        });
        const sockFresh = await Bun.connect({
          hostname: "127.0.0.1",
          port: srv.ports.loginPort,
          socket: { data() {}, open() {}, close() {}, error() {} },
        });
        await new Promise((res) => setTimeout(res, 20));
        expect(srv.sweepIdleSessions(Date.now() + 100)).toBe(2);
        sockStale.end();
        sockFresh.end();
      } finally {
        srv.stop();
      }
    } finally {
      store.close();
    }
  });

  test("Pass 42: Equip bag-group scoping, MAX_LUCCI resell cap, room character sync & UDP slot/room isolation", async () => {
    expect(equipBagGroup(1)).toBe(8);
    expect(equipBagGroup(2)).toBe(7);
    expect(equipBagGroup(4)).toBe(9);
    expect(equipBagGroup(12)).toBe(10);
    expect(equipBagGroup(16)).toBe(6);
    expect(equipBagGroup(19)).toBe(5);

    const store = new GameStore(":memory:");
    try {
      const a = store.createAccountWithCharacter("p42uA", "pw42", "P42A");
      const b = store.createAccountWithCharacter("p42uB", "pw42", "P42B");
      const c = store.createAccountWithCharacter("p42uC", "pw42", "P42C");
      const chA = a.characters[0]!;
      const chB = b.characters[0]!;
      const chC = c.characters[0]!;

      // 1. Equipping slot_type=2 item in part_slot=1 preserves starter slot_type=1 (1001) in part_slot=1
      const inv1001 = store.getInventory(chA.sn).find((it) => it.item_id === 1001)!;
      expect(inv1001.equipped).toBe(1);
      expect(inv1001.part_slot).toBe(1);

      const inv2001 = store.grantItemToChar(chA.sn, 2001, 1, 30)!;
      expect(store.equipItem(chA.sn, 1, inv2001.sn).ok).toBe(true);
      expect(store.getInventoryItem(chA.sn, inv1001.sn)!.equipped).toBe(1);
      expect(store.getInventoryItem(chA.sn, inv2001.sn)!.equipped).toBe(1);

      const inv2002 = store.grantItemToChar(chA.sn, 2002, 1, 30)!;
      expect(store.equipItem(chA.sn, 1, inv2002.sn).ok).toBe(true);
      expect(store.getInventoryItem(chA.sn, inv2001.sn)!.equipped).toBe(0);
      expect(store.getInventoryItem(chA.sn, inv2002.sn)!.equipped).toBe(1);
      expect(store.getInventoryItem(chA.sn, inv1001.sn)!.equipped).toBe(1);

      // 2. Resell rejects above MAX_LUCCI (3,000,000) without partially clearing an equipped character reference.
      store.grantCurrency(chA.sn, MAX_LUCCI - chA.lucci - 100, 0);
      expect(store.getCharacterBySn(chA.sn)!.equip_1).toBe(2002);
      expect(store.resellInventoryItem(chA.sn, inv2002.sn)).toEqual({ ok: false });
      expect(store.getInventoryItem(chA.sn, inv2002.sn)?.equipped).toBe(1);
      expect(store.getCharacterBySn(chA.sn)!.equip_1).toBe(2002);

      const sellItem = store.grantItemToChar(chA.sn, 2001, 1, 30)!; // price 700 -> resell 350 > 100 remaining
      expect(store.resellInventoryItem(chA.sn, sellItem.sn).ok).toBe(false);
      expect(store.getInventoryItem(chA.sn, sellItem.sn)).not.toBeNull();
      expect(store.getCharacterBySn(chA.sn)!.lucci).toBe(MAX_LUCCI - 100);

      // 3. RoomManager.syncCharacterTypeInRoom updates WAITING rooms and skips PLAYING rooms, finalizeMatch clears dynamic maps
      const sentBySess = new Map<number, Array<{ op: number; reader: PacketReader }>>();
      const sessions = new Map<number, ClientSession>();
      const mkSess = (id: number, bundle: typeof a) => {
        sentBySess.set(id, []);
        const sess = new ClientSession(
          id,
          "channel",
          { remoteAddress: "127.0.0.1", write: () => 0, end: () => {} } as never,
          { onFrame() {}, onClose() {} },
        );
        const origSend = sess.sendPacket.bind(sess);
        sess.sendPacket = (pw) => {
          const u8 = pw.toUint8Array();
          const pr = new PacketReader(u8, pw.degree);
          const op = pr.u16();
          sentBySess.get(id)!.push({ op, reader: new PacketReader(u8, pw.degree) });
          origSend(pw);
        };
        sess.account = bundle.account;
        sess.characters = bundle.characters;
        sess.localChars = bundle.characters;
        sess.activeChar = bundle.characters[0]!;
        sess.stage = STAGE_ID.LOBBY;
        sessions.set(id, sess);
        return sess;
      };
      const sA = mkSess(1, a);
      const sB = mkSess(2, b);
      const sC = mkSess(3, c);

      const rooms = new RoomManager(store, () => [], (id) => sessions.get(id));
      rooms.matchInitDelayMs = 10;
      rooms.matchReturnDelayMs = 10;
      const rm1 = rooms.createRoom(sA, { title: "P42W", password: "", mode: ROOM_MODE.NORMAL })!;
      rooms.joinRoom(sB, rm1);
      sentBySess.set(2, []);
      rooms.syncCharacterTypeInRoom(chA.sn, 5);
      expect(rm1.slots[0]!.avatar.charId).toBe(5);
      const p106 = (sentBySess.get(2) ?? []).filter((p) => p.op === S2C_OP.ROOM_SLOT_CHARACTER);
      expect(p106.length).toBe(1);
      expect([p106[0]!.reader.u16(), p106[0]!.reader.u8(), p106[0]!.reader.u8()]).toEqual([
        S2C_OP.ROOM_SLOT_CHARACTER,
        0,
        5,
      ]);

      rooms.setReady(sB, true);
      expect(rooms.startMatch(sA)).toBe(true);
      await new Promise((res) => setTimeout(res, 25));
      const dynIdx = rooms.allocateDynamicItemIdx(rm1, 4);
      expect(dynIdx).toBe(DYNAMIC_ITEM_INDEX.START);
      expect(rm1.itemKindByIdx?.get(DYNAMIC_ITEM_INDEX.START)).toBe(4);
      const itemMapBeforeOversizedBatch = new Map(rm1.itemKindByIdx);
      const itemCursorBeforeOversizedBatch = rm1.nextDynamicItemIdx;
      expect(
        rooms.allocateDynamicItemIdxs(
          rm1,
          Array(DYNAMIC_ITEM_INDEX.END - DYNAMIC_ITEM_INDEX.START).fill(7),
        ),
      ).toBeNull();
      expect(Array.from(rm1.itemKindByIdx ?? [])).toEqual(Array.from(itemMapBeforeOversizedBatch));
      expect(rm1.nextDynamicItemIdx).toBe(itemCursorBeforeOversizedBatch);

      const remainingDynamicIds: number[] = [];
      for (let i = 1; i < DYNAMIC_ITEM_INDEX.END - DYNAMIC_ITEM_INDEX.START; i++) {
        const idx = rooms.allocateDynamicItemIdx(rm1, i & 0xff);
        expect(idx).not.toBeNull();
        remainingDynamicIds.push(idx!);
      }
      expect([dynIdx, ...remainingDynamicIds]).toEqual(
        Array.from({ length: DYNAMIC_ITEM_INDEX.END - DYNAMIC_ITEM_INDEX.START }, (_, i) =>
          DYNAMIC_ITEM_INDEX.START + i,
        ),
      );
      expect(rooms.allocateDynamicItemIdx(rm1, 99)).toBeNull();
      rm1.pickedItemIdxs?.add(DYNAMIC_ITEM_INDEX.START);
      expect(rooms.allocateDynamicItemIdx(rm1, 99)).toBe(DYNAMIC_ITEM_INDEX.START);
      expect(rm1.itemKindByIdx?.get(DYNAMIC_ITEM_INDEX.START)).toBe(99);
      expect(rm1.pickedItemIdxs?.has(DYNAMIC_ITEM_INDEX.START)).toBe(false);

      rm1.syncObjOwners?.set(1, 0);
      rm1.nextSyncObjId = 1;
      expect(rooms.allocateSyncObjId(rm1)).toBe(2);
      rooms.forceEndMatch(rm1, 0);
      expect(rm1.itemKindByIdx).toBeUndefined();
      expect(rm1.nextDynamicItemIdx).toBeUndefined();
      expect(rm1.syncObjOwners).toBeUndefined();

      // 4. UDP endpoint rebind eviction, slot spoofing rejection, and cross-room wrapMtudpRelay isolation
      rooms.setReady(sB, true);
      expect(rooms.startMatch(sA)).toBe(true);
      await new Promise((res) => setTimeout(res, 25));
      const rm2 = rooms.createRoom(sC, { title: "P42Other", password: "", mode: ROOM_MODE.NORMAL })!;
      rooms.startMatch(sC);
      await new Promise((res) => setTimeout(res, 25));

      const udp = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        getSessions: () => sessions.values(),
        rooms,
      });
      const gotB: Uint8Array[] = [];
      const gotC: Uint8Array[] = [];
      const gotA2Replies: Uint8Array[] = [];
      const gotBRelay = Promise.withResolvers<void>();
      const uA1 = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
      const uA2 = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_socket, buf) {
            gotA2Replies.push(...decodeMtudpFrames(buf));
          },
        },
      });
      const uB = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_s, buf) {
            for (const f of decodeMtudpFrames(buf)) {
              if (f[0] === 0x01) {
                gotB.push(f);
                gotBRelay.resolve();
              }
            }
          },
        },
      });
      const uC = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_s, buf) {
            for (const f of decodeMtudpFrames(buf)) gotC.push(f);
          },
        },
      });
      const matchEntryFrame = (charSn: number, roomIdx: number, roomKey: number) => {
        const frame = new Uint8Array(12);
        const view = new DataView(frame.buffer);
        view.setUint16(0, MTUDP_CONTROL.MATCH_ENTRY_SYNC_U16_BE, false);
        view.setUint32(2, charSn, false);
        view.setUint16(6, roomIdx, false);
        view.setUint32(8, roomKey, false);
        return encodeMtudpFrames([frame]);
      };
      try {
        // Bind each same-host room explicitly; slot 0 alone cannot distinguish sA from sC.
        uA1.send(matchEntryFrame(chA.sn, rm1.roomIdx, rm1.roomKey), udp.relayPort, "127.0.0.1");
        uB.send(matchEntryDatagram(chB.sn, rm1.roomIdx, rm1.roomKey), udp.relayPort, "127.0.0.1");
        uC.send(matchEntryFrame(chC.sn, rm2.roomIdx, rm2.roomKey), udp.relayPort, "127.0.0.1");
        await new Promise((res) => setTimeout(res, 30));

        // A visible match-entry tuple may establish the first endpoint, but cannot migrate a live Session to uA2.
        uA2.send(matchEntryFrame(chA.sn, rm1.roomIdx, rm1.roomKey), udp.relayPort, "127.0.0.1");
        await new Promise((res) => setTimeout(res, 30));
        expect(gotA2Replies).toHaveLength(0);
        expect(sA.udpPort).toBe(uA1.port);

        // Slot spoof [0x01, senderSlot=1] from the unbound uA2 port (sA owns slot 0) must be dropped!
        uA2.send(encodeMtudpFrames([new Uint8Array([0x01, 0x01, 0xde, 0xad])]), udp.relayPort, "127.0.0.1");
        // Cross-room wrapMtudpRelay(chA.sn -> chC.sn) must be dropped!
        uA2.send(
          encodeMtudpFrames([wrapMtudpRelay(chA.sn, chC.sn, new Uint8Array([0x01, 0x00, 0xfa, 0xce]))]),
          udp.relayPort,
          "127.0.0.1",
        );
        // A match-entry claim for sA from sC's already-bound endpoint must not seize that endpoint.
        uC.send(matchEntryFrame(chA.sn, rm1.roomIdx, rm1.roomKey), udp.relayPort, "127.0.0.1");
        // Bound session sC must not impersonate sA via the server-relay char-SN header.
        uC.send(
          encodeMtudpFrames([wrapMtudpRelay(chA.sn, chB.sn, new Uint8Array([0x01, 0x00, 0xfa, 0xce]))]),
          udp.relayPort,
          "127.0.0.1",
        );
        // A stale, unbound source port cannot rebind sA merely by claiming its character serial.
        uA2.send(
          encodeMtudpFrames([wrapMtudpRelay(chA.sn, chB.sn, new Uint8Array([0x01, 0x00, 0xfa, 0xcd]))]),
          udp.relayPort,
          "127.0.0.1",
        );
        // A longer slot-0 relay begins with [0x01, 0x00]; it must not collide with the BE match-entry tag.
        const slot0Relay = new Uint8Array([0x01, 0x00, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8]);
        uA1.send(encodeMtudpFrames([slot0Relay]), udp.relayPort, "127.0.0.1");
        await gotBRelay.promise;
        await new Promise((res) => setTimeout(res, 35));

        expect(gotB.map((x) => Array.from(x))).toEqual([Array.from(slot0Relay)]);
        expect(gotC.filter((x) => x[0] !== MTUDP_CONTROL.KEEPALIVE_ACK_FRAME[0]).length).toBe(0);
        expect(sA.udpPort).toBe(uA1.port);
        expect(sC.udpPort).toBe(uC.port);
      } finally {
        uA1.close();
        uA2.close();
        uB.close();
        uC.close();
        udp.stop();
        rooms.forceEndMatch(rm1, 0);
        rooms.forceEndMatch(rm2, 0);
      }
    } finally {
      store.close();
    }
  });

  test("Pass 43: MAX_LUCCI exchange/transfer/grant guards, expired equip cleanup & multi-room UDP bind isolation", async () => {
    const store = new GameStore(":memory:");
    try {
      const a = store.createAccountWithCharacter("p43a", "pw", "P43A", 1, 1);
      const b = store.createAccountWithCharacter("p43b", "pw", "P43B", 2, 2);
      const c = store.createAccountWithCharacter("p43c", "pw", "P43C", 3, 3);
      const chA = a.characters[0]!;
      const chB = b.characters[0]!;
      const chC = c.characters[0]!;

      // 1. exchangeCashForLucci enforces MAX_LUCCI (3,000,000) and positive safe-int validation
      store.grantCurrency(chA.sn, MAX_LUCCI - chA.lucci - 500, 0);
      const exBadZero = store.exchangeCashForLucci(a.account.id, chA.sn, 0, 100);
      expect(exBadZero.ok).toBe(false);
      const exBadOver = store.exchangeCashForLucci(a.account.id, chA.sn, 6, 100); // +600 > 500 remaining
      expect(exBadOver.ok).toBe(false);
      expect(store.getAccountById(a.account.id)!.cash).toBe(a.account.cash);
      expect(store.getCharacterBySn(chA.sn)!.lucci).toBe(MAX_LUCCI - 500);

      const exExact = store.exchangeCashForLucci(a.account.id, chA.sn, 5, 100);
      expect(exExact).toEqual({ ok: true, newLucci: MAX_LUCCI, newCash: a.account.cash - 5 });

      // grantCurrency also clamps Lucci at MAX_LUCCI
      const clamped = store.grantCurrency(chA.sn, 5000, 0)!;
      expect(clamped.ch.lucci).toBe(MAX_LUCCI);

      // 2. transferExchangeAssets rejects post-transfer MAX_LUCCI overflow, negative/non-int offers, & expired items
      const overTransfer = store.transferExchangeAssets(chB.sn, 100, [], chA.sn, 0, []);
      expect(overTransfer.ok).toBe(false);
      expect(store.transferExchangeAssets(chB.sn, -1, [], chA.sn, 0, []).ok).toBe(false);
      expect(store.transferExchangeAssets(chB.sn, 1.5, [], chA.sn, 0, []).ok).toBe(false);

      const expiredInv = store.grantItemToChar(chB.sn, 2002, 1, -1)!;
      expect(store.transferExchangeAssets(chB.sn, 0, [expiredInv.sn], chC.sn, 0, []).ok).toBe(false);
      expect(store.getInventoryItem(chB.sn, expiredInv.sn)).not.toBeNull();

      // 3. purgeExpiredInventory clears equip_1..3 even when part_slot doesn't match equip column
      const eqInv = store.grantItemToChar(chC.sn, 2002, 1, -1)!;
      store.db.prepare("UPDATE inventory SET equipped = 1, part_slot = 0 WHERE sn = ?").run(eqInv.sn);
      store.db.prepare("UPDATE characters SET equip_2 = ? WHERE sn = ?").run(2002, chC.sn);
      const purged = store.purgeExpiredInventory(chC.sn);
      expect(purged).toBeGreaterThanOrEqual(1);
      expect(store.getInventoryItem(chC.sn, eqInv.sn)).toBeNull();
      expect(store.getCharacterBySn(chC.sn)!.equip_2).toBe(0);

      // 4. Multi-room same-host UDP hole-punch keeps an already-bound room slot 0 isolated from a second room's slot 0
      const sessions = new Map<number, ClientSession>();
      const mkSess = (id: number, bundle: typeof a) => {
        const sess = new ClientSession(
          id,
          "channel",
          { remoteAddress: "127.0.0.1", write: () => 0, end: () => {} } as never,
          { onFrame() {}, onClose() {} },
        );
        sess.account = bundle.account;
        sess.characters = bundle.characters;
        sess.localChars = bundle.characters;
        sess.activeChar = bundle.characters[0]!;
        sess.stage = STAGE_ID.LOBBY;
        sessions.set(id, sess);
        return sess;
      };
      const sA = mkSess(1, a);
      const sB = mkSess(2, b);
      const sC = mkSess(3, c);
      const rooms = new RoomManager(store, () => [], (id) => sessions.get(id));
      rooms.matchInitDelayMs = 10;
      const rm1 = rooms.createRoom(sA, { title: "P43R1", password: "", mode: ROOM_MODE.NORMAL })!;
      rooms.joinRoom(sB, rm1);
      rooms.setReady(sB, true);
      rooms.startMatch(sA);
      const rm2 = rooms.createRoom(sC, { title: "P43R2", password: "", mode: ROOM_MODE.NORMAL })!;
      rooms.startMatch(sC);
      await new Promise((res) => setTimeout(res, 25));

      const udp = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        getSessions: () => sessions.values(),
        rooms,
      });
      const gotB: Uint8Array[] = [];
      const gotBRelay = Promise.withResolvers<void>();
      const gotAckA = Promise.withResolvers<void>();
      const gotAckC = Promise.withResolvers<void>();
      const uA = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: { data: () => gotAckA.resolve() },
      });
      const uB = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_s, buf) {
            for (const f of decodeMtudpFrames(buf)) {
              if (f[0] === 0x01) {
                gotB.push(f);
                gotBRelay.resolve();
              }
            }
          },
        },
      });
      const uC = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: { data: () => gotAckC.resolve() },
      });
      try {
        uB.send(matchEntryDatagram(chB.sn, rm1.roomIdx, rm1.roomKey), udp.relayPort, "127.0.0.1");
        // Bind sA via 12-byte MtUdp match-load frame (`u16 BE=1, u32 BE charSn, u16 BE roomIdx, u32 BE roomKey`) -> locks endpointToSession for uA
        const mtBindA = new Uint8Array(12);
        const dvA = new DataView(mtBindA.buffer);
        dvA.setUint16(0, MTUDP_CONTROL.MATCH_ENTRY_SYNC_U16_BE, false);
        dvA.setUint32(2, chA.sn, false);
        dvA.setUint16(6, rm1.roomIdx, false);
        dvA.setUint32(8, rm1.roomKey, false);
        uA.send(encodeMtudpFrames([mtBindA]), udp.relayPort, "127.0.0.1");
        await gotAckA.promise;

        // Second room's unbound slot 0 (`sC`) sends canonical [0x00, 0x00, 0] from uC -> binds ONLY sC; uA remains bound to sA!
        uC.send(matchEntryDatagram(chC.sn, rm2.roomIdx, rm2.roomKey), udp.relayPort, "127.0.0.1");
        await gotAckC.promise;

        expect(sA.udpPort).toBe(uA.port);
        expect(sC.udpPort).toBe(uC.port);

        uA.send(encodeMtudpFrames([new Uint8Array([0x01, 0x00, 0x43, 0x01])]), udp.relayPort, "127.0.0.1");
        await gotBRelay.promise;
        expect(gotB.map((x) => Array.from(x))).toEqual([[0x01, 0x00, 0x43, 0x01]]);
      } finally {
        uA.close();
        uB.close();
        uC.close();
        udp.stop();
        rooms.forceEndMatch(rm1, 0);
        rooms.forceEndMatch(rm2, 0);
      }
    } finally {
      store.close();
    }
  });

  test("Pass 44: Fx.idx BomberAttr/MapGroup, periodDays=0 permanent items, MAX_LUCCI match/coupon clamp, catalog-name kick privilege, & strict UDP relay isolation", async () => {
    // 1. Attr/BomberAttr & Attr/MapGroup parsed from Fx.idx/Fx.idd
    const fx = loadFxGameData();
    expect(fx).not.toBeNull();
    expect(fx!.bombers?.size).toBe(11);
    const dao = getBomberAttr(fx, 0);
    expect(dao?.key).toBe("Character/C00");
    expect(dao?.stats.length).toBe(10);
    expect(getMapGroup(fx, "LadderMapGroup")).toContain("Village10");
    expect(getMapGroup(fx, "PraticeMapGroup").length).toBeGreaterThanOrEqual(40);
    expect(getMapGroup(fx, "ReBirthMapGroup").length).toBe(2);

    const store = new GameStore(":memory:");
    try {
      const a = store.createAccountWithCharacter("p44_a", "pw", "P44A", 1, 0);
      const b = store.createAccountWithCharacter("p44_b", "pw", "P44B", 2, 1);
      const c = store.createAccountWithCharacter("p44_c", "pw", "P44C", 3, 2);
      const chA = a.characters[0]!;
      const chB = b.characters[0]!;
      const chC = c.characters[0]!;

      // 2. period_days=0 produces expires_at_ms=0 (permanent) across grant/buy/cart/coupon
      store.upsertShopItem({
        item_id: 2990,
        name: "Permanent Item",
        slot_type: 2,
        part_slot: 0,
        price_lucci: 100,
        price_cash: 0,
        period_days: 0,
        qty: 1,
      });
      const grantedPerm = store.grantItemToChar(chA.sn, 2990, 1, 0)!;
      expect(grantedPerm.expires_at_ms).toBe(0);
      const buyPerm = store.buyShopItem(a.account.id, chA.sn, 2990, 1);
      expect(buyPerm.ok).toBe(true);
      if (buyPerm.ok) expect(buyPerm.item.expires_at_ms).toBe(0);
      const cartPerm = store.buyShopCart(a.account.id, chA.sn, [{ itemId: 2990 }]);
      expect(cartPerm.ok).toBe(true);
      if (cartPerm.ok) expect(cartPerm.items[0]!.expires_at_ms).toBe(0);

      // 3. MAX_LUCCI clamping on match rewards & coupon redemptions
      store.grantCurrency(chA.sn, MAX_LUCCI - chA.lucci - 50, 0);
      store.recordMatchResult(chA.sn, "win", 500, 10);
      expect(store.getCharacterBySn(chA.sn)!.lucci).toBe(MAX_LUCCI);

      store.createCoupon({
        code: "P44MAXLUCCI",
        reward_item_id: 2990,
        reward_lucci: 5000,
        reward_cash: 0,
        max_uses: 5,
        expires_at_ms: Date.now() + 86_400_000,
      });
      const cpn = store.redeemCoupon(a.account.id, chA.sn, "P44MAXLUCCI");
      expect(cpn.ok).toBe(true);
      if (cpn.ok) {
        expect(cpn.newLucci).toBe(MAX_LUCCI);
        expect(cpn.item?.expires_at_ms).toBe(0);
      }

      // 4. RoomManager hasSpecialKickItem matches shop_catalog item name even if inventory.meta is renamed
      store.upsertShopItem({
        item_id: 2902,
        name: "BanReflex",
        slot_type: 2,
        part_slot: 0,
        price_lucci: 100,
        price_cash: 0,
        period_days: 0,
        qty: 1,
      });
      const brItem = store.grantItemToChar(chB.sn, 2902, 1, 0)!;
      store.updateInventoryMeta(chB.sn, brItem.sn, "PlainLabel");

      const sessions = new Map<number, ClientSession>();
      const outMap = new Map<number, number[]>();
      const mkSess = (id: number, accObj: typeof a, ip = "127.0.0.1") => {
        const outOps: number[] = [];
        outMap.set(id, outOps);
        const sess = new ClientSession(
          id,
          "channel",
          { remoteAddress: ip, write: () => 0, end: () => {} } as never,
          { onFrame() {}, onClose() {} },
        );
        sess.sendPacket = (pkt) => {
          outOps.push(new PacketReader(pkt.toUint8Array(), 1).u16());
        };
        sess.account = accObj.account;
        sess.characters = accObj.characters;
        sess.localChars = accObj.characters;
        sess.activeChar = accObj.characters[0]!;
        sess.stage = STAGE_ID.LOBBY;
        sessions.set(id, sess);
        return sess;
      };
      const sA = mkSess(1, a);
      const sB = mkSess(2, b);
      const sC = mkSess(3, c);
      const rooms = new RoomManager(store, () => [], (id) => sessions.get(id));
      rooms.matchInitDelayMs = 10;
      const rm1 = rooms.createRoom(sA, { title: "P44R1", password: "", mode: ROOM_MODE.NORMAL })!;
      rooms.joinRoom(sB, rm1);
      expect(rooms.requestKickOrVote(sA, chB.sn, false)).toBeNull();
      expect(outMap.get(1)).toContain(S2C_OP.ROOM_VOTE_KICK_STATUS);

      // 5. UDP [dstIp, dstPort, innerPayload] blocks reflection/cross-room traffic and binds a unique unbound sender.
      rooms.setReady(sB, true);
      rooms.startMatch(sA);
      const rm2 = rooms.createRoom(sC, { title: "P44R2", password: "", mode: ROOM_MODE.NORMAL })!;
      rooms.startMatch(sC);
      await new Promise((res) => setTimeout(res, 25));

      const udp = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        legacyIpPortRelay: true,
        getSessions: () => sessions.values(),
        rooms,
      });
      const gotA: Uint8Array[] = [];
      const gotB: Uint8Array[] = [];
      const gotFlood: Uint8Array[] = [];
      const gotRoomMismatchRelay: Uint8Array[] = [];
      const gotStaleSourceRelay: Uint8Array[] = [];
      const gotAlternateRawRelay: Uint8Array[] = [];
      const gotStaleCacheFallbackRelay: Uint8Array[] = [];
      const gotUnownedSlotRelay: Uint8Array[] = [];
      const gotARelay = Promise.withResolvers<void>();
      const gotBRelay = Promise.withResolvers<void>();
      const gotReflect: Uint8Array[] = [];
      const gotAckB = Promise.withResolvers<void>();
      const gotAckC = Promise.withResolvers<void>();
      const uA = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_s, buf) {
            for (const f of decodeMtudpFrames(buf)) {
              gotA.push(f);
              if (f[0] === 0x48) gotARelay.resolve();
            }
          },
        },
      });
      const uB = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_s, buf) {
            for (const f of decodeMtudpFrames(buf)) {
              if (f[0] === 0x01 && f[1] === 0x00 && f[2] === 0x47) {
                gotFlood.push(f);
              } else if (f[0] === 0x01 && f[1] === 0x00 && f[2] === 0x49) {
                gotRoomMismatchRelay.push(f);
              } else if (f[0] === 0x4a) {
                gotStaleSourceRelay.push(f);
              } else if (f[0] === 0x4d) {
                gotAlternateRawRelay.push(f);
              } else if (f[0] === 0x4f || f[0] === 0x50) {
                gotStaleCacheFallbackRelay.push(f);
              } else if (f[0] === 0x4b || f[0] === 0x4c) {
                gotUnownedSlotRelay.push(f);
              } else if (f[0] === 0x44 || f[0] === 0x45) {
                gotB.push(f);
                gotBRelay.resolve();
              } else {
                gotAckB.resolve();
              }
            }
          },
        },
      });
      const uC = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: { data: () => gotAckC.resolve() } });
      const uVictim = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: { data(_s, buf) { gotReflect.push(buf); } },
      });
      const matchEntryFrame = (charSn: number, roomIdx: number, roomKey: number) => {
        const frame = new Uint8Array(12);
        const view = new DataView(frame.buffer);
        view.setUint16(0, MTUDP_CONTROL.MATCH_ENTRY_SYNC_U16_BE, false);
        view.setUint32(2, charSn, false);
        view.setUint16(6, roomIdx, false);
        view.setUint32(8, roomKey, false);
        return encodeMtudpFrames([frame]);
      };
      try {
        // Keep sA unbound, bind its room peer, and bind another room on the same IP.
        // The already-bound cross-room session must not block the unique unbound source fallback.
        uB.send(matchEntryDatagram(chB.sn, rm1.roomIdx, rm1.roomKey), udp.relayPort, "127.0.0.1");
        uC.send(matchEntryFrame(chC.sn, rm2.roomIdx, rm2.roomKey), udp.relayPort, "127.0.0.1");
        await Promise.all([gotAckB.promise, gotAckC.promise]);

        const makeRawForward = (dstIp: number, dstPort: number, inner: Uint8Array) =>
          encodeMtudpFrames([wrapMtudpRelay(dstIp, dstPort, inner)]);

        // Unbound 127.0.0.1 victim port reflection must be dropped
        uA.send(makeRawForward(ipv4ToUint32("127.0.0.1"), uVictim.port, new Uint8Array([0x77])), udp.relayPort, "127.0.0.1");
        // Cross-room relay from Room 2 (sC) to Room 1 (sB) must be dropped
        uC.send(makeRawForward(ipv4ToUint32("127.0.0.1"), uB.port, new Uint8Array([0x45])), udp.relayPort, "127.0.0.1");
        await new Promise((res) => setTimeout(res, 25));
        expect(gotReflect.length).toBe(0);
        expect(gotB.length).toBe(0);

        // Same-room raw forward from sA to sB succeeds while the match is active.
        uA.send(makeRawForward(ipv4ToUint32("127.0.0.1"), uB.port, new Uint8Array([0x44, 0x99])), udp.relayPort, "127.0.0.1");
        await gotBRelay.promise;
        expect(gotB.map((x) => Array.from(x))).toEqual([[0x44, 0x99]]);
        expect(sA.udpIp).toBe(ipv4ToUint32("127.0.0.1"));
        expect(sA.udpPort).toBe(uA.port);

        // After fallback binds sA, an alternate unbound source port cannot reuse its Session identity.
        uVictim.send(makeRawForward(ipv4ToUint32("127.0.0.1"), uB.port, new Uint8Array([0x4d, 0x4d])), udp.relayPort, "127.0.0.1");
        await new Promise((res) => setTimeout(res, 25));
        expect(gotAlternateRawRelay).toHaveLength(0);

        // A stale non-null Session cache is not an unbound candidate for raw or slot-relay fallback.
        const cachedUdpPort = sA.udpPort;
        sA.udpPort = uA.port + 1;
        uVictim.send(makeRawForward(ipv4ToUint32("127.0.0.1"), uB.port, new Uint8Array([0x4f, 0x4f])), udp.relayPort, "127.0.0.1");
        uVictim.send(encodeMtudpFrames([new Uint8Array([0x01, 0x00, 0x50, 0x50])]), udp.relayPort, "127.0.0.1");
        await new Promise((res) => setTimeout(res, 25));
        expect(gotStaleCacheFallbackRelay).toHaveLength(0);
        sA.udpPort = cachedUdpPort;

        // The raw-forward path also rejects a source whose cached endpoint differs from the map.
        const originalSenderUdpPort = sA.udpPort;
        sA.udpPort = uA.port + 1;
        uA.send(makeRawForward(ipv4ToUint32("127.0.0.1"), uB.port, new Uint8Array([0x4a])), udp.relayPort, "127.0.0.1");
        await new Promise((res) => setTimeout(res, 25));
        expect(gotStaleSourceRelay).toHaveLength(0);
        sA.udpPort = originalSenderUdpPort;

        // A stale room slot must not receive P2P traffic when its session no longer points to that room.
        sB.roomSn = rm1.roomSn + 100;
        uA.send(encodeMtudpFrames([new Uint8Array([0x01, 0x00, 0x49, 0x01])]), udp.relayPort, "127.0.0.1");
        await new Promise((res) => setTimeout(res, 25));
        expect(gotRoomMismatchRelay).toHaveLength(0);
        sB.roomSn = rm1.roomSn;

        // A live slot ID alone is insufficient if its character no longer belongs to the owning session.
        const originalSenderSlotCharSn = rm1.slots[0]!.charSn;
        rm1.slots[0]!.charSn = chC.sn;
        uA.send(encodeMtudpFrames([new Uint8Array([0x01, 0x00, 0x4b, 0x01])]), udp.relayPort, "127.0.0.1");
        await new Promise((res) => setTimeout(res, 25));
        expect(gotUnownedSlotRelay).toHaveLength(0);
        rm1.slots[0]!.charSn = originalSenderSlotCharSn;

        // A destination slot with a foreign charSn must not receive a session's P2P traffic either.
        const originalTargetSlotCharSn = rm1.slots[1]!.charSn;
        rm1.slots[1]!.charSn = chC.sn;
        uA.send(encodeMtudpFrames([new Uint8Array([0x01, 0x00, 0x4c, 0x01])]), udp.relayPort, "127.0.0.1");
        await new Promise((res) => setTimeout(res, 25));
        expect(gotUnownedSlotRelay).toHaveLength(0);
        rm1.slots[1]!.charSn = originalTargetSlotCharSn;

        // A single active session cannot fan out an unbounded burst of valid relay frames.
        const floodDatagram = encodeMtudpFrames(
          Array.from({ length: 64 }, (_, i) => new Uint8Array([0x01, 0x00, 0x47, i])),
        );
        for (let i = 0; i < 16; i++) uA.send(floodDatagram, udp.relayPort, "127.0.0.1");
        await new Promise((res) => setTimeout(res, 100));
        expect(gotFlood.length).toBeGreaterThan(0);
        expect(gotFlood.length).toBeLessThan(600);

        // A separate session keeps its own budget and can relay while sA is rate-limited.
        uB.send(makeRawForward(ipv4ToUint32("127.0.0.1"), uA.port, new Uint8Array([0x48])), udp.relayPort, "127.0.0.1");
        await gotARelay.promise;
        expect(gotA.map((x) => Array.from(x)).filter((x) => x[0] === 0x48)).toEqual([[0x48]]);

        // Bound endpoints stop relaying as soon as their room leaves PLAYING.
        rooms.forceEndMatch(rm1, 0);
        uA.send(encodeMtudpFrames([new Uint8Array([0x01, 0x00, 0x45, 0x66])]), udp.relayPort, "127.0.0.1");
        uA.send(makeRawForward(ipv4ToUint32("127.0.0.1"), uB.port, new Uint8Array([0x45])), udp.relayPort, "127.0.0.1");
        await new Promise((res) => setTimeout(res, 25));
        expect(gotB.map((x) => Array.from(x))).toEqual([[0x44, 0x99]]);
      } finally {
        uA.close();
        uB.close();
        uC.close();
        uVictim.close();
        udp.stop();
        rooms.forceEndMatch(rm1, 0);
        rooms.forceEndMatch(rm2, 0);
      }
    } finally {
      store.close();
    }
  });

  test("UDP rejects ambiguous same-host hole-punch and relay source claims", async () => {
    const store = new GameStore(":memory:");
    try {
      const a = store.createAccountWithCharacter("udpAmbA", "pw", "UdpAmbA");
      const b = store.createAccountWithCharacter("udpAmbB", "pw", "UdpAmbB");
      const c = store.createAccountWithCharacter("udpAmbC", "pw", "UdpAmbC");
      const sessions = new Map<number, ClientSession>();
      const mkSess = (id: number, bundle: typeof a) => {
        const sess = new ClientSession(
          id,
          "channel",
          { remoteAddress: "127.0.0.1", write: () => 0, end: () => {} } as never,
          { onFrame() {}, onClose() {} },
        );
        sess.account = bundle.account;
        sess.characters = bundle.characters;
        sess.localChars = bundle.characters;
        sess.activeChar = bundle.characters[0]!;
        sess.stage = STAGE_ID.LOBBY;
        sessions.set(id, sess);
        return sess;
      };
      const sA = mkSess(1, a);
      const sB = mkSess(2, b);
      const sC = mkSess(3, c);
      const rooms = new RoomManager(store, () => [], (id) => sessions.get(id));
      const rm1 = rooms.createRoom(sA, { title: "UdpAmb1", password: "", mode: ROOM_MODE.NORMAL })!;
      expect(rooms.joinRoom(sB, rm1, "").ok).toBe(true);
      const rm2 = rooms.createRoom(sC, { title: "UdpAmb2", password: "", mode: ROOM_MODE.NORMAL })!;
      rooms.matchInitDelayMs = 60_000;
      rooms.setReady(sB, true);
      expect(rooms.startMatch(sA)).toBe(true);
      expect(rooms.startMatch(sC)).toBe(true);

      const udp = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        getSessions: () => sessions.values(),
        rooms,
      });
      const receivedAtB: Uint8Array[] = [];
      const gotPeerAck = Promise.withResolvers<void>();
      const gotHolePunchAck = Promise.withResolvers<void>();
      const peer = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_socket, buf) {
            for (const frame of decodeMtudpFrames(buf)) {
              if (frame[0] === MTUDP_CONTROL.KEEPALIVE_ACK_FRAME[0]) gotPeerAck.resolve();
              else receivedAtB.push(frame);
            }
          },
        },
      });
      const holePuncher = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_socket, buf) {
            for (const frame of decodeMtudpFrames(buf)) {
              if (frame[0] === MTUDP_CONTROL.KEEPALIVE_ACK_FRAME[0]) gotHolePunchAck.resolve();
            }
          },
        },
      });
      const unboundRelay = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
      const unboundRawRelay = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
      try {
        // Bind the receiving peer to a real endpoint; the other source sockets remain unbound.
        peer.send(encodeMtudpFrames([new Uint8Array([0x00, 0x01, 1])]), udp.relayPort, "127.0.0.1");
        await gotPeerAck.promise;

        // Both rooms have an unbound slot 0 on the same remote IP; slot-only registration is ambiguous.
        holePuncher.send(encodeMtudpFrames([new Uint8Array([0x00, 0x00, 0])]), udp.relayPort, "127.0.0.1");
        await gotHolePunchAck.promise;
        expect(sA.udpPort).toBeNull();
        expect(sC.udpPort).toBeNull();

        // The unbound encapsulated relay must not be assigned to whichever same-host room iterates first.
        unboundRelay.send(
          encodeMtudpFrames([new Uint8Array([0x01, 0x00, 0xde, 0xad])]),
          udp.relayPort,
          "127.0.0.1",
        );
        // Nor may an unbound raw relay use the mere existence of a same-host room member as authorization.
        unboundRawRelay.send(
          encodeMtudpFrames([
            wrapMtudpRelay(ipv4ToUint32("127.0.0.1"), peer.port, new Uint8Array([0x77])),
          ]),
          udp.relayPort,
          "127.0.0.1",
        );
        await Bun.sleep(40);

        expect(receivedAtB).toHaveLength(0);
        expect(sA.udpPort).toBeNull();
        expect(sC.udpPort).toBeNull();
        expect(rm1.roomSn).not.toBe(rm2.roomSn);
      } finally {
        peer.close();
        holePuncher.close();
        unboundRelay.close();
        unboundRawRelay.close();
        udp.stop();
        rooms.forceEndMatch(rm1, 0);
        rooms.forceEndMatch(rm2, 0);
      }
    } finally {
      store.close();
    }
  });

  test("UDP BE match-entry demux does not swallow a server relay from a high-SN session", async () => {
    const store = new GameStore(":memory:");
    try {
      const a = store.createAccountWithCharacter("udpHiSnA", "pw", "UdpHiSnA");
      const b = store.createAccountWithCharacter("udpHiSnB", "pw", "UdpHiSnB");
      const highSn = 0x0001_0000;
      const highCharA = { ...a.characters[0]!, sn: highSn };
      const sessions = new Map<number, ClientSession>();
      const mkSess = (id: number, chars: typeof a.characters) => {
        const sess = new ClientSession(
          id,
          "channel",
          { remoteAddress: "127.0.0.1", write: () => 0, end: () => {} } as never,
          { onFrame() {}, onClose() {} },
        );
        sess.characters = chars;
        sess.localChars = chars;
        sess.activeChar = chars[0]!;
        sess.stage = STAGE_ID.LOBBY;
        sessions.set(id, sess);
        return sess;
      };
      const sA = mkSess(1, [highCharA]);
      const sB = mkSess(2, b.characters);
      const rooms = new RoomManager(store, () => [], (id) => sessions.get(id));
      const rm = rooms.createRoom(sA, { title: "UdpHiSn", password: "", mode: ROOM_MODE.NORMAL })!;
      expect(rooms.joinRoom(sB, rm, "").ok).toBe(true);
      sA.localChars.push({ ...highCharA, sn: highSn + 1 }); // visible to the session but not seated in this room
      rm.stateFlag = ROOM_STATE_FLAG.PLAYING;

      const udp = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        getSessions: () => sessions.values(),
        rooms,
      });
      const gotRelay = Promise.withResolvers<Uint8Array>();
      const receivedAtA: Uint8Array[] = [];
      const receivedAtB: Uint8Array[] = [];
      const relayTimer = setTimeout(() => gotRelay.reject(new Error("high-SN relay was swallowed by match-entry parsing")), 2000);
      const uA = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_socket, buf) {
            receivedAtA.push(...decodeMtudpFrames(buf));
          },
        },
      });
      const uB = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_socket, buf) {
            for (const frame of decodeMtudpFrames(buf)) {
              receivedAtB.push(frame);
              if (frame[0] === 0x01 && frame[1] === 0) {
                clearTimeout(relayTimer);
                gotRelay.resolve(frame);
              }
            }
          },
        },
      });
      const fakeMatchEntryReplies: Uint8Array[] = [];
      const uFake = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_socket, buf) {
            fakeMatchEntryReplies.push(...decodeMtudpFrames(buf));
          },
        },
      });
      try {
        uA.send(matchEntryDatagram(highCharA.sn, rm.roomIdx, rm.roomKey), udp.relayPort, "127.0.0.1");
        uB.send(matchEntryDatagram(b.characters[0]!.sn, rm.roomIdx, rm.roomKey), udp.relayPort, "127.0.0.1");
        await Bun.sleep(25);

        const unseatedMatchEntry = new Uint8Array(12);
        const unseatedView = new DataView(unseatedMatchEntry.buffer);
        unseatedView.setUint16(0, MTUDP_CONTROL.MATCH_ENTRY_SYNC_U16_BE, false);
        unseatedView.setUint32(2, highSn + 1, false);
        unseatedView.setUint16(6, rm.roomIdx, false);
        unseatedView.setUint32(8, rm.roomKey, false);
        uFake.send(encodeMtudpFrames([unseatedMatchEntry]), udp.relayPort, "127.0.0.1");
        await Bun.sleep(25);
        expect(sA.udpPort).toBe(uA.port);
        expect(fakeMatchEntryReplies).toHaveLength(0);

        const inner = new Uint8Array([0x01, 0x00, 0xaa, 0xbb]);
        uA.send(encodeMtudpFrames([wrapMtudpRelay(highSn, b.characters[0]!.sn, inner)]), udp.relayPort, "127.0.0.1");
        expect(Array.from(await gotRelay.promise)).toEqual(Array.from(inner));

        // An unbound source port must not borrow the identity or rate budget of an already-bound same-host session.
        uFake.send(
          encodeMtudpFrames([
            wrapMtudpRelay(ipv4ToUint32("127.0.0.1"), uB.port, new Uint8Array([0x72, 0x73])),
          ]),
          udp.relayPort,
          "127.0.0.1",
        );
        await Bun.sleep(25);
        expect(receivedAtB.some((frame) => frame[0] === 0x72)).toBe(false);

        // Slot-only P2P from an alternate unbound port likewise cannot impersonate the bound session.
        uFake.send(encodeMtudpFrames([new Uint8Array([0x01, 0x00, 0x74, 0x75])]), udp.relayPort, "127.0.0.1");
        await Bun.sleep(25);
        expect(receivedAtB.some((frame) => frame[0] === 0x01 && frame[1] === 0 && frame[2] === 0x74)).toBe(false);

        // The endpoint map alone is insufficient if the sender's cached endpoint no longer matches it.
        const originalSenderUdpPort = sA.udpPort;
        sA.udpPort = uA.port + 1;
        uA.send(
          encodeMtudpFrames([wrapMtudpRelay(highSn, b.characters[0]!.sn, new Uint8Array([0x70, 0x71]))]),
          udp.relayPort,
          "127.0.0.1",
        );
        await Bun.sleep(25);
        expect(receivedAtB.some((frame) => frame[0] === 0x70)).toBe(false);
        sA.udpPort = originalSenderUdpPort;

        // Server-relay sender and destination char SNs must each occupy their owning session's room slot.
        uA.send(
          encodeMtudpFrames([wrapMtudpRelay(highSn + 1, b.characters[0]!.sn, new Uint8Array([0x5e, 0x5f]))]),
          udp.relayPort,
          "127.0.0.1",
        );
        uB.send(
          encodeMtudpFrames([wrapMtudpRelay(b.characters[0]!.sn, highSn + 1, new Uint8Array([0x6a, 0x6b]))]),
          udp.relayPort,
          "127.0.0.1",
        );
        await Bun.sleep(25);
        expect(receivedAtB.some((frame) => frame[0] === 0x5e)).toBe(false);
        expect(receivedAtA.some((frame) => frame[0] === 0x6a)).toBe(false);

        // Stale destination fields cannot redirect a server relay to a UDP endpoint owned by sA.
        sB.udpIp = ipv4ToUint32("127.0.0.1");
        sB.udpPort = uA.port;
        const forgedTargetPayload = new Uint8Array([0x5a, 0x5b]);
        uA.send(
          encodeMtudpFrames([wrapMtudpRelay(highSn, b.characters[0]!.sn, forgedTargetPayload)]),
          udp.relayPort,
          "127.0.0.1",
        );
        // A slot-based fan-out must also skip sessions whose cached endpoint is no longer theirs.
        uA.send(encodeMtudpFrames([new Uint8Array([0x01, 0x00, 0x5c, 0x5d])]), udp.relayPort, "127.0.0.1");
        await Bun.sleep(40);
        expect(receivedAtA.some((frame) => frame[0] === 0x5a)).toBe(false);
        expect(receivedAtA.some((frame) => frame[0] === 0x01 && frame[1] === 0 && frame[2] === 0x5c)).toBe(false);
      } finally {
        clearTimeout(relayTimer);
        uA.close();
        uB.close();
        uFake.close();
        udp.stop();
      }
    } finally {
      store.close();
    }
  });

  test("UDP bound server relay with a [0x05, 0x00] char-SN prefix is not mistaken for a ladder probe", async () => {
    const store = new GameStore(":memory:");
    try {
      const a = store.createAccountWithCharacter("udpLadderPrefixA", "pw", "UdpLadderPrefixA");
      const b = store.createAccountWithCharacter("udpLadderPrefixB", "pw", "UdpLadderPrefixB");
      const highSn = 0x0500_0001;
      const highCharA = { ...a.characters[0]!, sn: highSn };
      const sessions = new Map<number, ClientSession>();
      const mkSess = (id: number, chars: typeof a.characters) => {
        const sess = new ClientSession(
          id,
          "channel",
          { remoteAddress: "127.0.0.1", write: () => 0, end: () => {} } as never,
          { onFrame() {}, onClose() {} },
        );
        sess.characters = chars;
        sess.localChars = chars;
        sess.activeChar = chars[0]!;
        sess.stage = STAGE_ID.LOBBY;
        sessions.set(id, sess);
        return sess;
      };
      const sA = mkSess(1, [highCharA]);
      const sB = mkSess(2, b.characters);
      const rooms = new RoomManager(store, () => [], (id) => sessions.get(id));
      const rm = rooms.createRoom(sA, { title: "UdpLadderPrefix", password: "", mode: ROOM_MODE.NORMAL })!;
      expect(rooms.joinRoom(sB, rm, "").ok).toBe(true);
      rm.stateFlag = ROOM_STATE_FLAG.PLAYING;

      const udp = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        getSessions: () => sessions.values(),
        rooms,
      });
      const receivedAtB: Uint8Array[] = [];
      const uA = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
      const uB = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_socket, buf) {
            for (const frame of decodeMtudpFrames(buf)) {
              if (frame[0] === 0x4e) receivedAtB.push(frame);
            }
          },
        },
      });
      try {
        uA.send(matchEntryDatagram(highCharA.sn, rm.roomIdx, rm.roomKey), udp.relayPort, "127.0.0.1");
        uB.send(matchEntryDatagram(b.characters[0]!.sn, rm.roomIdx, rm.roomKey), udp.relayPort, "127.0.0.1");
        await Bun.sleep(25);
        expect(sA.udpPort).toBe(uA.port);
        expect(sB.udpPort).toBe(uB.port);

        const inner = new Uint8Array([0x4e, 0x01]);
        uA.send(
          encodeMtudpFrames([wrapMtudpRelay(highSn, b.characters[0]!.sn, inner)]),
          udp.relayPort,
          "127.0.0.1",
        );
        await Bun.sleep(25);
        expect(receivedAtB.map((frame) => Array.from(frame))).toEqual([[0x4e, 0x01]]);
      } finally {
        uA.close();
        uB.close();
        udp.stop();
      }
    } finally {
      store.close();
    }
  });

  test("UDP endpoint key can be reclaimed after its previous session leaves its room", async () => {
    const store = new GameStore(":memory:");
    try {
      const oldAccount = store.createAccountWithCharacter("udpLeaveOld", "pw", "UdpLeaveOld");
      const newAccount = store.createAccountWithCharacter("udpLeaveNew", "pw", "UdpLeaveNew");
      const sessions = new Map<number, ClientSession>();
      const mkSess = (id: number, bundle: typeof oldAccount, remoteAddress = "127.0.0.1") => {
        const sess = new ClientSession(
          id,
          "channel",
          { remoteAddress, write: () => 0, end: () => {} } as never,
          { onFrame() {}, onClose() {} },
        );
        sess.account = bundle.account;
        sess.characters = bundle.characters;
        sess.localChars = bundle.characters;
        sess.activeChar = bundle.characters[0]!;
        sessions.set(id, sess);
        return sess;
      };
      const sOld = mkSess(1, oldAccount, "127.000.000.001");
      const sNew = mkSess(2, newAccount);
      const rooms = new RoomManager(store, () => [], (id) => sessions.get(id));
      const rmOld = rooms.createRoom(sOld, { title: "UdpLeaveOld", password: "", mode: ROOM_MODE.NORMAL })!;
      rmOld.stateFlag = ROOM_STATE_FLAG.PLAYING;
      const udp = await startUdpServers({
        bindHost: "127.0.0.1",
        probePort: 0,
        relayPort: 0,
        getSessions: () => sessions.values(),
        rooms,
      });
      const firstAck = Promise.withResolvers<void>();
      const secondAck = Promise.withResolvers<void>();
      let ackCount = 0;
      const endpoint = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_socket, buf) {
            for (const frame of decodeMtudpFrames(buf)) {
              if (frame[0] !== MTUDP_CONTROL.KEEPALIVE_ACK_FRAME[0]) continue;
              ackCount++;
              if (ackCount === 1) firstAck.resolve();
              if (ackCount === 2) secondAck.resolve();
            }
          },
        },
      });
      try {
        endpoint.send(matchEntryDatagram(oldAccount.characters[0]!.sn, rmOld.roomIdx, rmOld.roomKey), udp.relayPort, "127.0.0.1");
        await firstAck.promise;
        expect(sOld.udpPort).toBe(endpoint.port);

        // Room leave keeps the TCP session alive but invalidates its UDP claim for room routing.
        rooms.leaveRoom(sOld);
        expect(sOld.roomSn).toBeNull();
        const rmNew = rooms.createRoom(sNew, { title: "UdpLeaveNew", password: "", mode: ROOM_MODE.NORMAL });
        expect(rmNew).not.toBeNull();
        rmNew!.stateFlag = ROOM_STATE_FLAG.PLAYING;
        endpoint.send(matchEntryDatagram(newAccount.characters[0]!.sn, rmNew!.roomIdx, rmNew!.roomKey), udp.relayPort, "127.0.0.1");
        await secondAck.promise;

        expect(sNew.udpPort).toBe(endpoint.port);
        expect(sOld.udpIp).toBeNull();
        expect(sOld.udpPort).toBeNull();
      } finally {
        endpoint.close();
        udp.stop();
        rooms.leaveRoom(sNew);
      }
    } finally {
      store.close();
    }
  });

  test("Pass 45: Fx.idx Stat Caps/MapGroup Pool, Random Map Selection & Room String Capping", () => {
    const fx = loadFxGameData();
    const maps = loadFxIdxMaps();
    expect(fx).not.toBeNull();
    expect(maps.length).toBe(319);

    const bazzi = getBomberStatCaps(fx, 0);
    expect(bazzi).toEqual({
      charIdx: 0,
      initSpeed: 5,
      maxSpeed: 7,
      initBombs: 1,
      maxBombs: 10,
      initPower: 1,
      maxPower: 7,
    });
    const c01 = getBomberStatCaps(fx, 1);
    expect(c01).toEqual({
      charIdx: 1,
      initSpeed: 4,
      maxSpeed: 8,
      initBombs: 2,
      maxBombs: 7,
      initPower: 1,
      maxPower: 9,
    });

    const ladderIds = resolveGroupMapIds(fx, "LadderMapGroup", maps);
    expect(ladderIds.length).toBe(6);
    expect(ladderIds.map((id) => maps[id])).toEqual([
      "Camp08",
      "Factory07",
      "Forest07",
      "Village10",
      "Tomb12",
      "Patrit14",
    ]);
    const practiceIds = resolveGroupMapIds(fx, "PraticeMapGroup", maps);
    expect(practiceIds.length).toBe(45);
    const rebirthIds = resolveGroupMapIds(fx, "ReBirthMapGroup", maps);
    expect(rebirthIds.length).toBeGreaterThan(0);
    expect(rebirthIds.every((id) => /^tomb|^cemetery/i.test(maps[id]!))).toBe(true);

    const store = new GameStore(":memory:");
    try {
      const a1 = store.authenticateOrRegister("p45_h", "pw", true);
      if (!a1.ok) throw new Error("seed failed");
      const sHost = new ClientSession(1, "channel", { write: () => {}, end: () => {} } as unknown as NonNullable<ClientSession["socket"]>, {
        onFrame: () => {},
        onClose: () => {},
      });
      sHost.account = a1.account;
      sHost.localChars = a1.characters;
      sHost.activeChar = a1.characters[0]!;
      sHost.channelType = CHANNEL_TYPE.LADDER_SOLO;
      sHost.stage = STAGE_ID.LOBBY;

      const rooms = new RoomManager(
        store,
        () => [sHost],
        (id) => (id === 1 ? sHost : undefined),
        () => maps,
        undefined,
        () => fx,
      );
      rooms.matchInitDelayMs = 60_000;
      rooms.matchReturnDelayMs = 0;

      expect(rooms.getModeMapPool(ROOM_MODE.PRACTICE)).toEqual(practiceIds);
      expect(rooms.getModeMapPool(ROOM_MODE.NORMAL, CHANNEL_TYPE.LADDER_SOLO)).toEqual(ladderIds);
      expect(rooms.getModeMapPool(ROOM_MODE.SURVIVAL)).toEqual(rebirthIds);
      expect(rooms.getSlotBomberCaps(0)).toEqual(bazzi);

      const rm = rooms.createRoom(sHost, {
        title: "X".repeat(200),
        password: "P".repeat(64),
        mode: ROOM_MODE.NORMAL,
      })!;
      expect(rm.title.length).toBe(120);
      expect(rm.password.length).toBe(32);

      rooms.setTitle(sHost, "Y".repeat(180));
      expect(rm.title.length).toBe(120);
      rooms.updateSettings(sHost, { title: "Z".repeat(160), password: "Q".repeat(50), mode: ROOM_MODE.NORMAL });
      expect(rm.title.length).toBe(120);
      expect(rm.password.length).toBe(32);

      expect(rooms.startMatch(sHost, 0xffff)).toBe(true);
      expect(ladderIds).toContain(rm.mapId);
      rooms.forceEndMatch(rm, 0);
    } finally {
      store.close();
    }
  });

  test("Pass 46: Atomic consumeItemByItemId rollback & setMap/startMatch 0xffff resolution", () => {
    const maps = loadFxIdxMaps();
    const fx = loadFxGameData();
    const ladderIds = fx ? resolveGroupMapIds(fx, "LadderMapGroup", maps) : [];
    const store = new GameStore(":memory:");
    try {
      const a1 = store.authenticateOrRegister("p46_u1", "pw", true);
      if (!a1.ok) throw new Error("seed failed");
      const ch = a1.characters[0]!;
      const item = store.grantItemToChar(ch.sn, 9999, 1, 30)!;

      // Insufficient qty must NOT partially delete inventory rows inside transaction
      expect(store.consumeItemByItemId(ch.sn, 9999, 2)).toBe(false);
      const afterFail = store.getInventory(ch.sn).filter((i) => i.item_id === 9999);
      expect(afterFail.length).toBe(1);
      expect(afterFail[0]!.sn).toBe(item.sn);
      expect(afterFail[0]!.qty).toBe(1);

      expect(store.consumeItemByItemId(ch.sn, 9999, 1)).toBe(true);
      expect(store.getInventory(ch.sn).filter((i) => i.item_id === 9999).length).toBe(0);

      const sHost = new ClientSession(1, "channel", { write: () => {}, end: () => {} } as unknown as NonNullable<ClientSession["socket"]>, {
        onFrame: () => {},
        onClose: () => {},
      });
      sHost.account = a1.account;
      sHost.localChars = a1.characters;
      sHost.activeChar = ch;
      sHost.channelType = CHANNEL_TYPE.LADDER_SOLO;
      sHost.stage = STAGE_ID.LOBBY;

      const rooms = new RoomManager(
        store,
        () => [sHost],
        (id) => (id === 1 ? sHost : undefined),
        () => maps,
        undefined,
        () => fx,
      );
      rooms.matchInitDelayMs = 60_000;
      rooms.matchReturnDelayMs = 0;

      const rm = rooms.createRoom(sHost, { title: "P46Map", password: "", mode: ROOM_MODE.NORMAL })!;
      const initialMap = rm.mapId;
      rooms.setMap(sHost, 99999, 0);
      expect(rm.mapId).toBe(initialMap);

      rooms.setMap(sHost, 0xffff, 0);
      expect(rm.mapId).toBe(0xffff);
      expect(rooms.startMatch(sHost)).toBe(true);
      expect(rm.mapId).not.toBe(0xffff);
      if (ladderIds.length > 0) expect(ladderIds).toContain(rm.mapId);
      rooms.forceEndMatch(rm, 0);
    } finally {
      store.close();
    }
  });

  test("Password hashes honor configured bcrypt cost and upgrade monotonically after login", () => {
    const dir = mkdtempSync(join(tmpdir(), "bnb-password-cost-"));
    const dbPath = join(dir, "accounts.sqlite");
    let legacyStore: GameStore | null = null;
    let strongerStore: GameStore | null = null;
    let weakerStore: GameStore | null = null;
    try {
      legacyStore = new GameStore(dbPath, false, 10);
      const created = legacyStore.createAccountWithCharacter(
        "hashCostUser",
        "hash-cost-password",
        "Hash Cost",
        1,
        1,
        0,
        { ssn: "HASH-COST-SSN", email: "hash-cost@example.test" },
      );
      expect(created.account.password_hash).toMatch(/^\$2[aby]\$10\$/);
      legacyStore.close();
      legacyStore = null;

      strongerStore = new GameStore(dbPath, false, 12);
      expect(strongerStore.authenticateOrRegister("hashCostUser", "hash-cost-password", false).ok).toBe(true);
      expect(strongerStore.getAccountByUsername("hashCostUser")?.password_hash).toMatch(/^\$2[aby]\$12\$/);
      expect(strongerStore.changePassword(created.account.id, "hash-cost-password", "changed-password")).toBe(true);
      expect(strongerStore.getAccountByUsername("hashCostUser")?.password_hash).toMatch(/^\$2[aby]\$12\$/);
      const recovered = strongerStore.recoverAccountPassword(
        "hashCostUser",
        "HASH-COST-SSN",
        "hash-cost@example.test",
      );
      expect(recovered.status).toBe(PASSWORD_RECOVERY_RESULT.OK);
      if (recovered.status === PASSWORD_RECOVERY_RESULT.OK) {
        expect(recovered.password).toHaveLength(32);
        expect(strongerStore.getAccountByUsername("hashCostUser")?.password_hash).toMatch(/^\$2[aby]\$12\$/);
        expect(strongerStore.verifyAccountPassword(created.account.id, recovered.password)).toBe(true);

        weakerStore = new GameStore(dbPath, false, 10);
        expect(weakerStore.authenticateOrRegister("hashCostUser", recovered.password, false).ok).toBe(true);
        expect(weakerStore.getAccountByUsername("hashCostUser")?.password_hash).toMatch(/^\$2[aby]\$12\$/);
      }
      expect(() => new GameStore(":memory:", false, 16)).toThrow("passwordHashCost must be an integer in 10..15");
    } finally {
      legacyStore?.close();
      strongerStore?.close();
      weakerStore?.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Pass 47: Expired gachapon token guard, password length bound, & RoomManager PRACTICE/NPC caps", () => {
    const store = new GameStore(":memory:");
    try {
      const a1 = store.authenticateOrRegister("p47_u1", "pw47", true);
      if (!a1.ok) throw new Error("seed failed");
      const ch = a1.characters[0]!;

      // Drain Lucci below 1000 and grant an expired 3001 token (-1 day)
      store.grantCurrency(ch.sn, -99_500, 0);
      const expiredToken = store.grantItemToChar(ch.sn, 3001, 1, -1)!;
      const failDraw = store.drawGachapon(ch.sn, [2002], expiredToken.sn, 3001);
      expect(failDraw).toEqual({ ok: false, reason: "insufficient_funds" });
      expect(store.getInventoryItem(ch.sn, expiredToken.sn)?.qty).toBe(1);

      // Active token succeeds cleanly; reward selection must not depend on Math.random().
      const activeToken = store.grantItemToChar(ch.sn, 3001, 1, 30)!;
      const originalRandom = Math.random;
      let mathRandomCalls = 0;
      Math.random = () => {
        mathRandomCalls++;
        return 0;
      };
      let okDraw: ReturnType<typeof store.drawGachapon> | null = null;
      try {
        okDraw = store.drawGachapon(ch.sn, [2002], activeToken.sn, 3001);
      } finally {
        Math.random = originalRandom;
      }
      expect(okDraw?.ok).toBe(true);
      expect(mathRandomCalls).toBe(0);
      expect(store.getInventoryItem(ch.sn, activeToken.sn)).toBeNull();

      // Password bounds: oversized old/new credentials are rejected before bcrypt verification.
      expect(store.changePassword(a1.account.id, "x".repeat(65), "new47")).toBe(false);
      expect(store.changePassword(a1.account.id, "pw47", "x".repeat(65))).toBe(false);
      expect(store.changePassword(a1.account.id, "pw47", "y".repeat(64))).toBe(true);

      // RoomManager: public room cannot switch into PRACTICE (15), & npcStates caps at 256
      const sHost = new ClientSession(1, "channel", { write: () => {}, end: () => {} } as unknown as NonNullable<ClientSession["socket"]>, {
        onFrame: () => {},
        onClose: () => {},
      });
      sHost.account = a1.account;
      sHost.localChars = a1.characters;
      sHost.activeChar = ch;
      sHost.stage = STAGE_ID.LOBBY;

      const rooms = new RoomManager(store, () => [sHost], (id) => (id === 1 ? sHost : undefined));
      rooms.matchInitDelayMs = 60_000;
      rooms.matchReturnDelayMs = 0;
      const rm = rooms.createRoom(sHost, { title: "P47Room", password: "", mode: ROOM_MODE.NORMAL })!;
      rooms.updateSettings(sHost, { title: "P47Room", password: "", mode: ROOM_MODE.PRACTICE });
      expect(rm.mode).toBe(ROOM_MODE.NORMAL);

      expect(rooms.startMatch(sHost)).toBe(true);
      for (let objId = 1; objId <= 300; objId++) {
        rooms.handleNpcAction(sHost, objId, 1, 0, 0);
      }
      expect(rm.npcStates!.size).toBe(256);
      rooms.forceEndMatch(rm, 0);
    } finally {
      store.close();
    }
  });

  test("Pass 48: SmartStream decompression limit, .i16 bounds, authenticateOrRegister credential guards, & RoomManager invalid-map 0xffff fallback", () => {
    // 1. Oversized / zip-bomb SmartStream payloads must reject cleanly
    const oversizedHeader = Buffer.alloc(16);
    oversizedHeader[0] = 0x18;
    oversizedHeader.writeUInt32LE(11, 1);
    oversizedHeader[5] = 1;
    oversizedHeader.writeUInt32LE(20 * 1024 * 1024, 6);
    expect(() => unpackSmartStream(oversizedHeader)).toThrow(/exceeds limit/);

    const bombCompressed = deflateSync(new Uint8Array(4096));
    const bombPacket = Buffer.alloc(10 + bombCompressed.length);
    bombPacket[0] = 0x18;
    bombPacket.writeUInt32LE(5 + bombCompressed.length, 1);
    bombPacket[5] = 1;
    bombPacket.writeUInt32LE(32, 6); // Lies about small output size while stream expands to 4096B
    bombCompressed.copy(bombPacket, 10);
    expect(() => unpackSmartStream(bombPacket)).toThrow();

    // 2. Malformed .i16 headers & truncated RLE payloads throw safely without OOM
    const validI16 = Buffer.from(buildGuildIconI16(1));
    expect(decodeGuildIconI16(validI16).width).toBe(16);

    const badFrames = Buffer.from(validI16);
    badFrames.writeUInt32LE(999, 0);
    expect(() => decodeGuildIconI16(badFrames)).toThrow();

    const badDims = Buffer.from(validI16);
    badDims.writeUInt32LE(1024, 8);
    badDims.writeUInt32LE(1024, 12);
    expect(() => decodeGuildIconI16(badDims)).toThrow();

    expect(() => decodeGuildIconI16(validI16.subarray(0, validI16.length - 2))).toThrow();

    const tinyI16 = (width: number, height: number, commands: readonly number[]): Buffer => {
      const icon = Buffer.alloc(49 + commands.length);
      icon.writeUInt32LE(1, 0);
      icon.writeUInt32LE(width, 8);
      icon.writeUInt32LE(height, 12);
      icon[48] = 0xff; // 24-bit truecolor RLE
      Buffer.from(commands).copy(icon, 49);
      return icon;
    };
    expect(() => decodeGuildIconI16(tinyI16(1, 1, [0x82]))).toThrow(/exceeds image bounds/);
    expect(() => decodeGuildIconI16(tinyI16(1, 1, [0x42, 1, 2, 3]))).toThrow(/exceeds image bounds/);
    expect(() => decodeGuildIconI16(tinyI16(2, 1, [0x41, 1, 2, 3]))).toThrow(/Truncated \.i16 pixel stream/);

    // 3. GameStore.authenticateOrRegister credential guards with autoRegister=true
    const store = new GameStore(":memory:");
    try {
      expect(store.authenticateOrRegister("   ", "pw", true)).toEqual({
        ok: false,
        code: LOGIN_RESULT.NOT_REGISTERED,
      });
      expect(store.authenticateOrRegister("a".repeat(33), "pw", true)).toEqual({
        ok: false,
        code: LOGIN_RESULT.NOT_REGISTERED,
      });
      expect(store.authenticateOrRegister("p48User", "", true)).toEqual({
        ok: false,
        code: LOGIN_RESULT.NOT_REGISTERED,
      });
      expect(store.authenticateOrRegister("p48User", "p".repeat(65), true)).toEqual({
        ok: false,
        code: LOGIN_RESULT.NOT_REGISTERED,
      });

      const a1 = store.authenticateOrRegister("p48_h", "pw48", true);
      if (!a1.ok) throw new Error("seed failed");
      const sHost = new ClientSession(1, "channel", { write: () => {}, end: () => {} } as unknown as NonNullable<ClientSession["socket"]>, {
        onFrame: () => {},
        onClose: () => {},
      });
      sHost.account = a1.account;
      sHost.localChars = a1.characters;
      sHost.activeChar = a1.characters[0]!;
      sHost.stage = STAGE_ID.LOBBY;

      const maps = loadFxIdxMaps();
      const fx = loadFxGameData();
      const rooms = new RoomManager(
        store,
        () => [sHost],
        (id) => (id === 1 ? sHost : undefined),
        () => maps,
        undefined,
        () => fx,
      );
      rooms.matchInitDelayMs = 60_000;
      rooms.matchReturnDelayMs = 0;

      // Invalid createRoom mapId falls back to default map; 0xffff random resolves even if startMatch gets invalid chosenMapId
      const badMapRoom = rooms.createRoom(sHost, { title: "P48BadMap", password: "", mode: ROOM_MODE.NORMAL, mapId: 99999 })!;
      expect(badMapRoom.mapId).toBe(DEFAULT_TW_MAP_ID);
      rooms.setMap(sHost, 0xffff, 0);
      expect(badMapRoom.mapId).toBe(0xffff);
      expect(rooms.startMatch(sHost, 99999)).toBe(true);
      expect(badMapRoom.mapId).not.toBe(0xffff);
      rooms.forceEndMatch(badMapRoom, 0);
    } finally {
      store.close();
    }
  });
});

test("S2C 205 map table: every Fx.idx map has nonzero +205 maxPlayers and +213 teamMode (client gates sub_4DDD7B / sub_4DDF5F)", async () => {
  const fx = await import("../src/protocol/fxidx.ts");
  const ss = await import("../src/protocol/smartstream.ts");
  const { existsSync } = await import("node:fs");
  // Fx.idx/Fx.idd live at the workspace root; `bun run test` runs from there. Skip when the client assets are absent.
  if (!existsSync("Fx.idx") || !existsSync("Fx.idd")) return;
  const maps = fx.loadFxIdxMaps("Fx.idx");
  expect(maps.length).toBe(319);
  const gameData = fx.loadFxGameData("Fx.idx", "Fx.idd");
  expect(gameData).not.toBeNull();
  const entries = fx.buildDynMapEntries(maps, gameData);
  for (const e of entries) {
    expect(Number.isInteger(e.maxPlayers) && e.maxPlayers >= 1 && e.maxPlayers <= 255).toBe(true);
    expect(Number.isInteger(e.teamMode) && e.teamMode >= 1 && e.teamMode <= 255).toBe(true);
  }
  const stream = ss.buildDynMapInfoSmartStream(entries);
  expect(ss.smartStreamVersion(stream)).not.toBe(0);
});

test("S2C 205 thumbnail theme: every Fx.idx map resolves to an existing Theme/ entry (case-insensitive match)", async () => {
  const fx = await import("../src/protocol/fxidx.ts");
  const { existsSync } = await import("node:fs");
  if (!existsSync("Fx.idx") || !existsSync("Fx.idd")) return;
  const maps = fx.loadFxIdxMaps("Fx.idx");
  const gameData = fx.loadFxGameData("Fx.idx", "Fx.idd");
  expect(gameData).not.toBeNull();
  const entries = fx.buildDynMapEntries(maps, gameData);
  const themeKeys = new Set([...gameData!.entries.keys()].filter((k) => k.startsWith("Theme/")));
  const missing: string[] = [];
  for (const e of entries) {
    if (!themeKeys.has("Theme/" + e.theme)) missing.push(`${e.name}->${e.theme}`);
  }
  expect(missing).toEqual([]);
  // Cased variants of the base name resolve to the archive spelling, not the raw lowercase/mixed form.
  expect(entries.find((e) => e.name === "forest21")!.theme).toBe("Forest");
  expect(entries.find((e) => e.name === "kfg01")!.theme).toBe("KFG");
  expect(entries.find((e) => e.name === "Pangland13")!.theme).toBe("PangLand");
});

test("shop placement: client tab rules (sub_588733 / sub_588833) and S2C 193 kind, flags, currency and name", async () => {
  const pl = await import("../src/protocol/shop-placement.ts");
  const ss = await import("../src/protocol/smartstream.ts");
  const shop = await import("../src/server/shop-fx-catalog.ts");
  const ctx = await import("../src/server/handlers/context.ts");
  const { GameStore } = await import("../src/db/store.ts");
  const fx = loadFxGameData();
  if (!fx) throw new Error("Fx.idx/Fx.idd required");
  const T0 = { paramA: 0, paramB: 0 };

  // Top tab from kind (`sub_588733`), flags bit0 forces tab 1, flags 0x4|0x8|0x20 hide.
  expect(pl.nativeTopTab(26, 0)).toBe(2);
  expect(pl.nativeTopTab(19, 0)).toBe(3);
  expect(pl.nativeTopTab(5, 0)).toBe(4);
  expect(pl.nativeTopTab(34, 0)).toBe(0);
  expect(pl.nativeTopTab(103, 0)).toBeNull();
  expect(pl.nativeTopTab(103, 1)).toBe(1);
  expect(pl.nativeTopTab(13, 0)).toBe(6);
  expect(pl.nativeTopTab(1, 0x4)).toBe(6);

  // Sub tabs (`sub_588833`): 項目 Item00/01/02, 角色 Character00..06, 櫥窗 Set00..04.
  expect(pl.nativeShopPlacement(1, 0, T0)).toEqual({ top: 1, sub: 1 });
  expect(pl.nativeShopPlacement(2, 0, T0)).toEqual({ top: 1, sub: 0 });
  expect(pl.nativeShopPlacement(15, 0, T0)).toEqual({ top: 1, sub: 2 });
  expect(pl.nativeShopPlacement(11, 0, T0)).toEqual({ top: 2, sub: 1 });
  expect(pl.nativeShopPlacement(26, 0, T0)).toEqual({ top: 2, sub: 0 });
  expect(pl.nativeShopPlacement(5, 0, T0)).toEqual({ top: 4, sub: 4 });
  expect(pl.nativeShopPlacement(4, 0, T0)).toEqual({ top: 4, sub: 6 });
  expect(pl.nativeShopPlacement(3, 0, T0)).toEqual({ top: 3, sub: 6 });
  expect(pl.nativeShopPlacement(14, 0, T0)).toEqual({ top: 3, sub: 0 });
  // Kind 10 needs template paramB 1/4/7/6; with 0 the client leaves the sub tab unset, so it is not drawn.
  expect(pl.nativeShopPlacement(10, 0, T0)).toBeNull();
  expect(pl.nativeShopPlacement(10, 0, { paramA: 0, paramB: 4 })).toEqual({ top: 4, sub: 1 });
  // Flag bit0 draws an unmatched kind in tab 1, sub 0 (超值優惠) — the Skeleton/SuperMan case in the screenshot.
  expect(pl.nativeShopPlacement(7, 1, T0)).toEqual({ top: 1, sub: 0 });
  expect(pl.nativeShopPlacement(7, 0, T0)).toBeNull();
  // Kind 13 is drawn with its sub tab unset (255), which the client never lists.
  expect(pl.nativeShopPlacement(13, 1, T0)).toBeNull();

  const dir = (await import("node:fs")).mkdtempSync(`${(await import("node:os")).tmpdir()}/bnb-placement-`);
  const store = new GameStore(`${dir}/p.sqlite`, false, 10);
  try {
    // Round 69: the non-Fx seed placeholders stay in the table (reward pools and coupons reference them) but are
    // not sold: hidden from the S2C 193 catalog.
    store.upsertShopItem({ item_id: 1001, name: "針 (Needle)", slot_type: 1, part_slot: 1, price_lucci: 500, price_cash: 0, period_days: 30, qty: 10 });
    expect(store.getShopItem(1001)).not.toBeNull();
    shop.ensureFxShopCatalog(store, fx);
    const bytes = ctx.buildShopCatalogBytes(store);
    const entries = ss.readShopCatalogSmartStream(bytes);
    const byKind = new Map(entries.map((e) => [e.kind, e]));
    // The S2C 193 kind is the ItemAttr kind, not the legacy item type (2/15).
    const kind1 = byKind.get(1)!;
    expect(kind1.itemId).toBe(shop.FX_SHOP_ID_BASE + 1);
    expect(kind1.saleFlags).toBe(0);
    expect(kind1.tab).toBe(1);
    expect(kind1.subtab).toBe(1);
    // Lucci-priced rows sit in the Lucci currency group (+260 = 1).
    expect(kind1.currency).toBe(1);
    expect(kind1.payType).toBe(1);
    // Display name is the Fx asset short name (round 69 operator choice).
    expect(kind1.name).toBe(shop.fxShopDisplayName(shop.buildFxShopRows(fx).rows.find((r) => r.kind === 1)!.assetName));
    expect(kind1.name).not.toMatch(/^Item #/);
    expect(byKind.get(26)!.tab).toBe(2);
    // Items the client has no tab for are kept, but drawn in tab 1 through the flag fallback.
    const skeleton0 = byKind.get(7)!;
    expect(skeleton0.saleFlags).toBe(1);
    expect(skeleton0.tab).toBe(1);
    expect(skeleton0.name).toBe(shop.fxShopDisplayName(shop.buildFxShopRows(fx).rows.find((r) => r.kind === 7)!.assetName));
    expect(skeleton0.currency).toBe(1);
    // Legacy item-type kinds are kept for operator/fixture rows.
    expect(ctx.toShopCatalogEntry(null, 9999, "x").kind).toBe(ctx.toUserItemType(undefined, 9999));
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("shop catalog: every ItemAttr item with a Fx asset is listed; operator rows are kept; legacy placeholder is re-priced", async () => {
  const fx = await import("../src/protocol/fxidx.ts");
  const shop = await import("../src/server/shop-fx-catalog.ts");
  const { GameStore } = await import("../src/db/store.ts");
  const { existsSync, mkdtempSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  if (!existsSync("Fx.idx") || !existsSync("Fx.idd")) return;
  const gameData = fx.loadFxGameData("Fx.idx", "Fx.idd")!;
  const { rows, skipped } = shop.buildFxShopRows(gameData);
  // 131 ItemAttr kinds; kind 34..44 (EventItem00..10) have no asset in Fx.idx and are not listed.
  expect(gameData.items.length).toBe(131);
  expect(rows.length + skipped.length).toBe(131);
  expect(skipped).toEqual([34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44]);
  expect(new Set(rows.map((r) => r.row.item_id)).size).toBe(rows.length);
  for (const r of rows) {
    expect(r.row.price_lucci).toBe(shop.FX_SHOP_DEFAULT_PRICE_LUCCI);
    expect(gameData.entries.has(r.assetName)).toBe(true);
    expect(r.row.item_id).toBe(shop.FX_SHOP_ID_BASE + r.kind);
  }
  const dir = mkdtempSync(join(tmpdir(), "bnb-shopcat-"));
  const store = new GameStore(join(dir, "shop.sqlite"), false, 10);
  try {
    const first = shop.ensureFxShopCatalog(store, gameData);
    expect(first.inserted).toBe(rows.length);
    expect(first.repriced).toBe(0);
    expect(store.listShopItems().length).toBe(rows.length);
    // Second run is idempotent.
    const again = shop.ensureFxShopCatalog(store, gameData);
    expect(again.inserted).toBe(0);
    expect(again.repriced).toBe(0);
    // Operator edits survive: a non-placeholder price and a renamed row are kept.
    const operatorRow = rows[0]!.row;
    store.upsertShopItem({ ...operatorRow, price_lucci: 4321, name: "OperatorName" });
    // A row still at the legacy placeholder price is moved to the current default.
    const legacyRow = rows[1]!.row;
    store.upsertShopItem({ ...legacyRow, price_lucci: shop.FX_SHOP_LEGACY_PLACEHOLDER_PRICE_LUCCI });
    const third = shop.ensureFxShopCatalog(store, gameData);
    expect(third.repriced).toBe(1);
    expect(store.getShopItem(operatorRow.item_id)!.price_lucci).toBe(4321);
    expect(store.getShopItem(operatorRow.item_id)!.name).toBe("OperatorName");
    expect(store.getShopItem(legacyRow.item_id)!.price_lucci).toBe(shop.FX_SHOP_DEFAULT_PRICE_LUCCI);
    // Names resolve to the Fx asset for template display.
    expect(shop.fxShopAssetNameFor(legacyRow.item_id)).toBe(rows[1]!.assetName);
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("S2C 205 fxdynmapinfo layout mirrors CGameStage::sub_4DFE20 and S2C 207 announces the same version", async () => {
  const ss = await import("../src/protocol/smartstream.ts");
  const packets = await import("../src/server/packets.ts");
  const names = ["Bonus01", "Bula00", "Desert12"];
  const stream = ss.buildDynMapInfoSmartStream(names.map((name, i) => ({ name, maxPlayers: [8, 4, 2][i]!, teamMode: 1 })));
  const body = ss.unpackSmartStream(stream);
  const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
  let off = 0;
  const u8 = () => dv.getUint8(off++);
  const u16 = () => {
    const v = dv.getUint16(off, true);
    off += 2;
    return v;
  };
  const u32 = () => {
    const v = dv.getUint32(off, true);
    off += 4;
    return v;
  };
  const str = () => {
    const n = u32();
    const v = Buffer.from(body.subarray(off, off + n)).toString("latin1");
    off += n;
    return v;
  };
  expect(u16()).toBe(names.length);
  names.forEach((name, i) => {
    expect(u32()).toBe(i); // +0 id == mapId (index into Fx.idx)
    expect(u8()).toBe(0); // +4 category == channel class 0 (sub_4DFD98)
    expect(str()).toBe(name); // +8 display name
    expect(str()).toBe(name); // +80
    expect(u8()).toBe(1); // +152 state; sub_4DDDAC accepts 1/5/6/7
    expect(u8()).toBe(0); // +153
    expect(str()).toBe(name.replace(/\d+$/, "")); // +156 theme key → "Theme/<theme>"
    expect(str()).toBe(""); // +180
    expect(u8()).toBe(0); // +204
    expect(u8()).toBeGreaterThan(0); // +205 maxPlayers (nonzero, else sub_4DE664/sub_4DE6DB filter the map out)
    expect(u32()).toBe(0); // +208 RGB (sub_66C560)
    expect(u8()).toBe(0); // +212
    expect(u8()).toBeGreaterThan(0); // +213 teamMode (nonzero)
    expect(u8()).toBe(0); // +214
    expect(u32()).toBe(i); // +216 == map index (sub_4DDB1E -> sub_4E7D30 capacity lookup)
    expect(u8()).toBe(0); // +220
    expect(u32()).toBe(0); // +224
  });
  expect(off).toBe(body.length);

  // S2C 207 u32 must equal the 205 SmartStream version, or the client rejects the table (sub_4DFE20 version check).
  const version = ss.smartStreamVersion(stream);
  expect(version).not.toBe(0);
  const r207 = new PacketReader(packets.buildS2C207ChannelMode(0, version).toUint8Array(), 3);
  expect([r207.u16(), r207.u8(), r207.u32()]).toEqual([S2C_OP.CHANNEL_MODE_INFO, 0, version]);
});

test("Pass 49: room capacity follows the selected map's spawn-point count and restores the requested cap", () => {
  const maps = loadFxIdxMaps();
  const fx = loadFxGameData();
  if (!fx) throw new Error("Fx.idx/Fx.idd required");
  // Cap = BMD spawn-point count (CGameMapInfoList +36). Village10 has 6 spawns, so a small map and an 8-spawn map must exist.
  const capOf = (id: number) => getMapSpawnCount(fx, resolveTwMapPath(id, maps));
  expect(capOf(302)).toBe(6);
  const smallId = maps.findIndex((_, i) => capOf(i) < 8);
  const bigId = maps.findIndex((_, i) => capOf(i) >= 8);
  expect(smallId).toBeGreaterThanOrEqual(0);
  expect(bigId).toBeGreaterThanOrEqual(0);
  const smallCap = Math.max(2, Math.min(8, capOf(smallId)));

  const store = new GameStore(":memory:");
  try {
    const a1 = store.authenticateOrRegister("p49_u1", "pw", true);
    if (!a1.ok) throw new Error("seed failed");
    const ch = a1.characters[0]!;
    const sHost = new ClientSession(1, "channel", { write: () => {}, end: () => {} } as unknown as NonNullable<ClientSession["socket"]>, {
      onFrame: () => {},
      onClose: () => {},
    });
    sHost.account = a1.account;
    sHost.localChars = a1.characters;
    sHost.activeChar = ch;
    sHost.channelType = CHANNEL_TYPE.LADDER_SOLO;
    sHost.stage = STAGE_ID.LOBBY;
    const rooms = new RoomManager(store, () => [sHost], (id) => (id === 1 ? sHost : undefined), () => maps, undefined, () => fx);
    rooms.matchInitDelayMs = 60_000;
    rooms.matchReturnDelayMs = 0;

    const rm = rooms.createRoom(sHost, { title: "P49", password: "", mode: ROOM_MODE.NORMAL, mapId: bigId, maxPlayers: 8 })!;
    expect(rm.requestedMaxPlayers).toBe(8);
    expect(rm.maxPlayers).toBe(8);

    rooms.setMap(sHost, smallId, 0);
    expect(rm.mapId).toBe(smallId);
    expect(rm.maxPlayers).toBe(smallCap);
    expect(rm.requestedMaxPlayers).toBe(8);

    rooms.setMap(sHost, bigId, 0);
    expect(rm.maxPlayers).toBe(8);

    // Random map (0xffff) is not capped by a specific map.
    rooms.setMap(sHost, 0xffff, 0);
    expect(rm.maxPlayers).toBe(8);
    rooms.forceEndMatch(rm, 0);
  } finally {
    store.close();
  }
});

test("Pass 50: every ItemAttr item is listed in the shop with an Fx asset, keeps operator edits, and round-trips through fxstock", () => {
  const fx = loadFxGameData();
  if (!fx) throw new Error("Fx.idx/Fx.idd required");
  const store = new GameStore(":memory:");
  try {
    const seeded = store.listShopItems().length;
    const first = ensureFxShopCatalog(store, fx);
    // 11 EventItem kinds (34..44) have neither name1 nor name2 in Fx.idx, so the client cannot draw them: not listed.
    expect(first.skipped).toEqual([34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44]);
    expect(first.inserted).toBe(fx.items.length - first.skipped.length);
    // Round 69: the seven non-Fx seed placeholders stay in the table but are hidden from the S2C 193 catalog.
    expect(store.listShopItems().length).toBe(seeded + first.inserted);
    const listedIds = new Set(readShopCatalogSmartStream(buildShopCatalogBytes(store)).map((e) => e.itemId));
    for (const id of [1001, 1002, 1003, 2001, 2002, 2003, 3001]) expect(listedIds.has(id)).toBe(false);

    // Operator edits survive a re-run (no overwrite of existing rows).
    const cat60 = store.getShopItem(FX_SHOP_ID_BASE + 60)!;
    store.upsertShopItem({ ...cat60, price_lucci: 5 });
    expect(ensureFxShopCatalog(store, fx).inserted).toBe(0);
    expect(store.getShopItem(FX_SHOP_ID_BASE + 60)!.price_lucci).toBe(5);

    // Each listed item resolves to an Fx asset; quick-slot consumables (category 1) take tab 1.
    for (const it of fx.items) {
      if (first.skipped.includes(it.kind)) continue;
      expect(fx.entries.has(it.name2)).toBe(true);
      expect(fxShopAssetNameFor(FX_SHOP_ID_BASE + it.kind)).toBe(it.name2);
      const row = store.getShopItem(FX_SHOP_ID_BASE + it.kind)!;
      expect(row.slot_type).toBe(it.category === 1 ? 1 : 2);
      expect(row.name.length).toBeGreaterThan(0);
    }

    // S2C 193 (fxstock) carries every listed item with its id.
    const entries = readShopCatalogSmartStream(buildShopCatalogBytes(store));
    const ids = new Set(entries.map((e) => e.itemId));
    for (const it of fx.items) expect(ids.has(FX_SHOP_ID_BASE + it.kind)).toBe(!first.skipped.includes(it.kind));
    expect(entries.length).toBe(fx.items.length - first.skipped.length);
  } finally {
    store.close();
  }
});
