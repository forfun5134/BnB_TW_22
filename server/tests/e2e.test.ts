import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { assertAdminTlsConfig, ipv4ToUint32, ipv4ToUint32Net, uint32ToIpv4 } from "../src/config.ts";
import {
  MAX_CASH,
  MAX_LUCCI,
  MAX_MEMOS_PER_CHARACTER,
  PERMANENT_RESTRICTION_UNTIL_MS,
} from "../src/db/store.ts";
import { MAX_ADMIN_REQUEST_BODY_BYTES } from "../src/server/admin.ts";
import { SOCKET_CONSTANTS } from "../src/protocol/cipher.ts";
import { encodeCP950 } from "../src/protocol/cp950.ts";
import { decodeGuildIconI16 } from "../src/protocol/guildicon.ts";
import {
  ADMIN_ROOM_ACTION,
  ADMIN_ROOM_MSG,
  AUTH_FLAG_MASK,
  C2S_OP,
  CHANNEL_TYPE,
  CHECK_ID_RESULT,
  COUPLE_REPLY_ACTION,
  COUPLE_RESULT_CODE,
  CREATE_ROOM_RESULT,
  EXCHANGE_EVENT,
  EXCHANGE_LUCCI_STATUS,
  EXCHANGE_INVITE_REQ,
  EXCHANGE_INVITE_RESP,
  FIND_USER_SERVER_KIND,
  GAME_DIAGNOSTIC_REASON,
  GAME_EVENT_SUB_OP,
  GM_PERMISSION_PROFILE_ID,
  JOIN_ROOM_RESULT,
  QUICK_JOIN_RESULT,
  ROOM_INVITE_KIND,
  LOGIN_RESULT,
  MEMO_ACK_CODE,
  NPC_AI_ACTION,
  PASSWORD_CHANGE_RESULT,
  PASSWORD_RECOVERY_RESULT,
  RABBIT_CATCH_SUB_OP,
  REGISTER_RESULT,
  REPORT_ACTION_CODE,
  ROOM_MODE,
  ROOM_STATE_FLAG,
  MTUDP_CONTROL,
  S2C_OP,
  SHOP_BUY_RESULT,
  SLOT_LEAVE_REASON,
  SLOT_MASK_CLOSED,
  SSN_CHECK_RESULT,
  STAGE_CLEAR_SUB_MODE,
  STAGE_ID,
  STAGE_TRANSITION_TARGET,
  START_STATUS,
  SURVIVAL_DEFAULT_LIVES,
  VOTE_KICK_STATUS,
  WHISPER_ERR,
} from "../src/protocol/opcodes.ts";
import {
  MTUDP_PROBE_REQUEST,
  MTUDP_PROBE_RESPONSE,
  decodeMtudpFrames,
  encodeMtudpFrames,
  wrapMtudpRelay,
} from "../src/protocol/mtudp.ts";
import {
  type DecodedFrame,
  PacketReader,
  PacketWriter,
  readSystemTime,
  writeSystemTime,
} from "../src/protocol/packet.ts";
import {
  readChannelListSmartStream,
  readCurseFilterSmartStream,
  readMultiSvrSmartStream,
  readShopCatalogSmartStream,
  readSingleShopItemSmartStream,
  readStringTableSmartStream,
  readSysStringsSmartStream,
  MAX_SMART_STREAM_UNCOMPRESSED_BYTES,
  smartStreamVersion,
  unpackSmartStream,
} from "../src/protocol/smartstream.ts";
import {
  readInventoryItem,
  readPlayerPacket,
  readRoomInfo,
  readSetPlayerPacket,
  readSlotAccessoryPacket,
} from "../src/protocol/structs.ts";
import { GameServer } from "../src/server/app.ts";
import type { ClientSession } from "../src/server/session.ts";
import { SimClient } from "./client_harness.ts";

// SimClient-driven cases model the decompilation-derived wire format; no case is a live interoperability test with CA.exe.
interface LoginCharSummary {
  charSn: number;
  charId: string;
  nick: string;
}

function parseS2C4Success(frame: DecodedFrame): LoginCharSummary[] {
  const r = new PacketReader(frame.payload, 3);
  r.u16();
  expect(r.u8()).toBe(0); // err == 0
  expect(r.u16()).toBeGreaterThan(0); // auth_flag != 0
  const cnt = r.u8();
  const chars: LoginCharSummary[] = [];
  for (let i = 0; i < cnt; i++) {
    r.u32(); // perm0
    r.u32(); // perm1
    r.u32(); // perm2
    const charSn = r.u32();
    const charId = r.str();
    r.u8(); // gender
    expect(r.u32()).toBeGreaterThan(0); // nonzero_slot_key != 0
    const nick = r.str();
    r.u32(); // vipHours
    r.u8(); // premiumFlag
    r.u16(); // level
    r.u8(); // grade
    r.u8(); // nexclubNoticeFlag
    r.u8(); // nexclubSubFlag
    r.u32(); // dyn400
    r.u16(); // dynTail
    chars.push({ charSn, charId, nick });
  }
  r.u8(); // pcbang
  r.u8();
  r.u8();
  r.u8();
  r.u16();
  r.u8();
  expect(r.u32()).toBe(0); // TW sub_5CC5C1 count
  expect(r.remaining).toBe(0);
  return chars;
}

function parseS2C19Chars(frame: DecodedFrame): Array<{ nick: string; lucci: number }> {
  const r = new PacketReader(frame.payload, 3);
  r.u16();
  const cnt = r.u8();
  const out: Array<{ nick: string; lucci: number }> = [];
  for (let i = 0; i < cnt; i++) {
    r.u16(); // level (`sub_5ED30E`)
    r.u8(); // grade (`sub_5ED196`)
    r.u32(); // wp (`sub_5ED1B2`)
    r.u8(); // rankSub (`sub_5ED1CE`)
    expect(r.u8()).toBe(1);
    const lucci = r.u32();
    r.u32(); // vipHours (`sub_5ED327`)
    r.u8(); // premium (`sub_561F62`)
    r.u32(); // permId (`sub_5ED36F`)
    r.u8(); // charType (`sub_5ED3A3`)
    r.u16(); // extraSlots
    r.u8(); // extraBags
    r.u8(); // qmarkFlag (`sub_536871`)
    const nick = r.str();
    r.u8();
    r.u8();
    out.push({ nick, lucci });
  }
  expect(r.remaining).toBe(0);
  return out;
}

async function performFullLogin(
  loginPort: number,
  username: string,
  password: string,
  cnt = 1,
  secondUsername?: string,
  secondPassword?: string,
  options: { expectedMaxUsers?: number; expectedRedirectStatus?: number } = {},
): Promise<{ chars: LoginCharSummary[]; gameIp: string; gamePort: number; channelName: string }> {
  const login = await SimClient.connect("127.0.0.1", loginPort);
  try {
    const w = PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
      .u8(cnt)
      .encStr(username, SOCKET_CONSTANTS.ENC_STR_KEY_ID)
      .encStr(password, SOCKET_CONSTANTS.ENC_STR_KEY_PW);
    if (cnt === 2) {
      w.encStr(secondUsername ?? `${username}_2P`, SOCKET_CONSTANTS.ENC_STR_KEY_ID)
        .encStr(secondPassword ?? password, SOCKET_CONSTANTS.ENC_STR_KEY_PW);
    }
    w.buffer(new Uint8Array(16)).u32(0);
    login.send(w);

    const s4 = await login.waitForOpcode(S2C_OP.LOGIN_RESULT);
    const chars = parseS2C4Success(s4);

    // Decompilation-derived CA.exe flow: immediately sends C2S 9 -> receives S2C 10 + S2C 12 + S2C 11
    login.send(PacketWriter.base(C2S_OP.CLIENT_CHECKSUM_REPORT, 2).u32(0));
    const s10 = await login.waitForOpcode(S2C_OP.CHANNEL_LIST_SYNC);
    const r10 = new PacketReader(s10.payload, 3);
    r10.u16();
    expect(r10.u8()).toBe(1);
    const chEntries = readChannelListSmartStream(r10.smartStream());
    expect(chEntries.length).toBeGreaterThanOrEqual(1);
    expect(chEntries[0]!.chType).toBe(10);
    expect(chEntries[0]!.channelKind).toBe(2);
    expect(chEntries[0]!.tabIndex).toBe(0);
    expect(chEntries[0]!.maxUsers).toBe(options.expectedMaxUsers ?? 500);
    expect(chEntries[0]!.maxLevel).toBe(255);

    const s12 = await login.waitForOpcode(S2C_OP.CHANNEL_POPULATION_LIST);
    const r12 = new PacketReader(s12.payload, 3);
    r12.u16();
    expect(r12.u16()).toBe(1);
    await login.waitForOpcode(S2C_OP.LOGIN_SERVER_NOTICE);

    // 0-based channel index (`sub_5D40F5`)!
    login.send(PacketWriter.base(C2S_OP.SELECT_CHANNEL_SERVER, 2).u8(chEntries[0]!.chType).u32(0));
    const redir = await login.waitForOpcode(S2C_OP.CHANNEL_REDIRECT);
    const rRedir = new PacketReader(redir.payload, 3);
    rRedir.u16();
    const status = rRedir.u8();
    expect(status).toBe(options.expectedRedirectStatus ?? 3); // status=3 -> ok branch in sub_56C0C8
    if (status !== 3) return { chars, gameIp: "", gamePort: 0, channelName: chEntries[0]!.name };
    expect(rRedir.u8()).toBe(10); // chType
    expect(rRedir.u32()).toBe(0); // 0-based channel index
    const gameIp = uint32ToIpv4(rRedir.u32());
    const gamePort = rRedir.u16();
    return { chars, gameIp, gamePort, channelName: chEntries[0]!.name };
  } finally {
    login.close();
  }
}

async function enterChannelClient(
  gamePort: number,
  chars: Array<{ charId: string; charSn: number }>,
): Promise<{ client: SimClient; s19: DecodedFrame }> {
  authorizeFixtureChannelEnter(gamePort, chars);
  const client = await SimClient.connect("127.0.0.1", gamePort);
  const w = PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2).u8(chars.length);
  for (const ch of chars) {
    w.str(ch.charId).u32(ch.charSn).u32(ch.charSn);
  }
  w.u8(0).u32(0).u32(0);
  client.send(w);

  const s19 = await client.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
  const s13 = await client.waitForOpcode(S2C_OP.ENTER_LOBBY_STAGE);
  const r13 = new PacketReader(s13.payload, 3);
  r13.u16();
  expect(r13.u8()).toBe(0); // CLobbyStage transition
  return { client, s19 };
}

const testGameServersByPort = new Map<number, GameServer>();
const TEST_CLIENT_IP = "127.0.0.1";

/**
 * Older feature fixtures intentionally skip C2S 4/5 and open a channel socket directly.
 * Give those fixtures the same one-use server-side ticket C2S 5 would issue; dedicated
 * authentication regressions below use the real login/selection flow and do not use this shim.
 */
function authorizeFixtureChannelEnter(gamePort: number, chars: Array<{ charId: string; charSn: number }>): void {
  const fixtureServer = testGameServersByPort.get(gamePort);
  const primary = chars[0];
  if (!fixtureServer || !primary) return;

  const tokens = (fixtureServer as unknown as {
    tokens: Map<
      number,
      {
        charSn: number;
        authorizedCharSns?: number[];
        purpose: string;
        sourceIp: string;
        createdAt: number;
      }
    >;
  }).tokens;
  const requestedSns = chars.map((char) => char.charSn);
  const hasFreshChannelTicket = Array.from(tokens.values()).some(
    (entry) =>
      entry.purpose === "channel" &&
      entry.charSn === primary.charSn &&
      entry.sourceIp === TEST_CLIENT_IP &&
      Date.now() - entry.createdAt <= 5 * 60_000 &&
      requestedSns.every((sn) => (entry.authorizedCharSns ?? [entry.charSn]).includes(sn)),
  );
  if (hasFreshChannelTicket) return;

  const character = fixtureServer.store.getCharacterBySn(primary.charSn);
  const account = character ? fixtureServer.store.getAccountById(character.account_id) : null;
  if (!character || !account) return;
  const routerRuntime = (fixtureServer.router as unknown as {
    rt: {
      issueToken: (
        accountId: number,
        charSn: number,
        purpose: "channel" | "shop",
        sourceIp: string,
        authorizedCharSns?: number[],
        channelType?: number,
      ) => number;
    };
  }).rt;
  routerRuntime.issueToken(
    account.id,
    character.sn,
    "channel",
    TEST_CLIENT_IP,
    chars.map((char) => char.charSn),
    fixtureServer.config.channelType,
  );
}

function sendPlayerElimination(client: SimClient, victimSlot: number, killerSlot = 0xff): void {
  client.send(
    PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
      .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | (victimSlot & 0x0f))
      .u16(0)
      .u16(0)
      .u8(killerSlot)
      .u8(0),
  );
}

/** Canonical 12-byte MtUdp match-entry for the character seated at `slotIndex` of room `roomSn` (room must be PLAYING). */
function seatMatchEntry(server: GameServer, roomSn: number, slotIndex: number): Uint8Array {
  const rm = server.rooms.getRoom(roomSn);
  const charSn = rm?.slots[slotIndex]?.charSn;
  if (!rm || charSn === null || charSn === undefined) {
    throw new Error(`room ${roomSn} has no seated character at slot ${slotIndex}`);
  }
  const frame = new Uint8Array(12);
  const view = new DataView(frame.buffer);
  view.setUint16(0, MTUDP_CONTROL.MATCH_ENTRY_SYNC_U16_BE, false);
  view.setUint32(2, charSn, false);
  view.setUint16(6, rm.roomIdx, false);
  view.setUint32(8, rm.roomKey, false);
  return encodeMtudpFrames([frame]);
}

describe("End-to-End Multi-Client BnB TW v22 Server", () => {
  let server: GameServer;

  beforeAll(async () => {
    server = new GameServer({
      bindHost: "127.0.0.1",
      publicIp: "127.0.0.1",
      loginPort: 0,
      gamePort: 0,
      shopPort: 0,
      guildIconPort: 0,
      udpProbePort: 0,
      udpRelayPort: 0,
      adminPort: 0,
      dbPath: ":memory:",
      autoRegister: true,
      seedDevelopmentData: true,
      gachaponTokenItemId: 3001,
      basketTokenItemId: 3001,
      singleServerShopMode: false,
    });
    await server.start();
    testGameServersByPort.set(server.ports.gamePort, server);
  });

  beforeEach(() => {
    // Shared e2e clients all originate from loopback; reset only auth buckets between cases so one
    // test's synthetic account fixtures do not consume another test's per-IP registration budget.
    const runtime = (server.router as unknown as {
      rt: { rateLimitBuckets: Map<string, unknown> };
    }).rt;
    for (const key of runtime.rateLimitBuckets.keys()) {
      if (
        key.startsWith("login-failure:") ||
        key.startsWith("password-change:") ||
        key.startsWith("password-recovery:") ||
        key.startsWith("shop-token-failure:") ||
        key.startsWith("registration:") ||
        key.startsWith("player-report:") ||
        key.startsWith("chat:") ||
        key.startsWith("chat-notice:")
      ) {
        runtime.rateLimitBuckets.delete(key);
      }
    }
  });

  afterAll(() => {
    testGameServersByPort.delete(server.ports.gamePort);
    server.stop();
  });

  test("C2S 29 password changes throttle per account and source IP", async () => {
    const suffix = Date.now();
    const first = server.store.createAccountWithCharacter(`pwLimitA${suffix}`, "initialPw", "Password Limit A");
    const second = server.store.createAccountWithCharacter(`pwLimitB${suffix}`, "initialPw", "Password Limit B");
    const firstClient = await enterChannelClient(server.ports.gamePort, [
      { charId: first.characters[0]!.char_id, charSn: first.characters[0]!.sn },
    ]);
    const secondClient = await enterChannelClient(server.ports.gamePort, [
      { charId: second.characters[0]!.char_id, charSn: second.characters[0]!.sn },
    ]);
    try {
      const changePassword = async (client: SimClient, oldPw: string, newPw: string): Promise<number> => {
        client.send(PacketWriter.base(C2S_OP.CHANGE_PASSWORD, 2).str(oldPw).str(newPw));
        const result = new PacketReader((await client.waitForOpcode(S2C_OP.PASSWORD_CHANGE_RESULT)).payload, 3);
        expect(result.u16()).toBe(S2C_OP.PASSWORD_CHANGE_RESULT);
        return result.u8();
      };

      for (let i = 0; i < 10; i++) {
        expect(await changePassword(firstClient.client, `wrong-${i}`, "replacementPw")).toBe(
          PASSWORD_CHANGE_RESULT.FAIL,
        );
      }
      // The eleventh account+IP attempt is rejected even with the correct old password.
      expect(await changePassword(firstClient.client, "initialPw", "replacementPw")).toBe(PASSWORD_CHANGE_RESULT.FAIL);
      expect(server.store.verifyAccountPassword(first.account.id, "initialPw")).toBe(true);
      expect(server.store.verifyAccountPassword(first.account.id, "replacementPw")).toBe(false);

      // The same IP quota is shared, but a different account has its own account+IP budget.
      expect(await changePassword(secondClient.client, "initialPw", "replacementPw")).toBe(PASSWORD_CHANGE_RESULT.OK);
      expect(server.store.verifyAccountPassword(second.account.id, "replacementPw")).toBe(true);
    } finally {
      firstClient.client.close();
      secondClient.client.close();
    }
  });

  test("Password recovery is login-stage only, issues a 128-bit temporary password, and revokes old sessions/tickets", async () => {
    const suffix = Date.now();
    const username = `recoveryRevoke${suffix}`;
    const password = "recoveryOriginalPw";
    const ssn = `REC-${suffix}`;
    const email = `recovery-${suffix}@example.test`;
    const { account, characters } = server.store.createAccountWithCharacter(
      username,
      password,
      "Recovery Revoke",
      1,
      1,
      0,
      { ssn, email },
    );
    const unrelated = server.store.createAccountWithCharacter(`${username}Alt`, "altRecoveryPw", "Recovery Alt");
    const sessions = (server as unknown as { sessions: Map<number, ClientSession> }).sessions;
    const tokens = (server as unknown as {
      tokens: Map<number, { accountId: number; purpose: string; charSn: number }>;
    }).tokens;
    const runtime = (server.router as unknown as {
      rt: {
        issueToken: (
          accountId: number,
          charSn: number,
          purpose: "channel" | "shop",
          sourceIp: string,
          authorizedCharSns?: number[],
          channelType?: number,
        ) => number;
      };
    }).rt;
    const oldIds = new Set(sessions.keys());
    const oldLogin = await SimClient.connect("127.0.0.1", server.ports.loginPort);
    const oldSession = Array.from(sessions.values()).find((session) => !oldIds.has(session.id));
    const recoveryLogin = await SimClient.connect("127.0.0.1", server.ports.loginPort);
    try {
      expect(oldSession).toBeDefined();
      oldLogin.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(1)
          .encStr(username, SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr(password, SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .buffer(new Uint8Array(16))
          .u32(0),
      );
      expect(parseS2C4Success(await oldLogin.waitForOpcode(S2C_OP.LOGIN_RESULT)).map((char) => char.charId)).toEqual([
        username,
      ]);
      oldLogin.send(PacketWriter.base(C2S_OP.CLIENT_CHECKSUM_REPORT, 2).u32(0));
      await oldLogin.waitForOpcode(S2C_OP.CHANNEL_LIST_SYNC);
      await oldLogin.waitForOpcode(S2C_OP.CHANNEL_POPULATION_LIST);
      await oldLogin.waitForOpcode(S2C_OP.LOGIN_SERVER_NOTICE);
      oldLogin.send(PacketWriter.base(C2S_OP.SELECT_CHANNEL_SERVER, 2).u8(CHANNEL_TYPE.LADDER_SOLO).u32(0));
      await oldLogin.waitForOpcode(S2C_OP.CHANNEL_REDIRECT);
      const oldToken = Array.from(tokens.entries()).find(([, entry]) => entry.accountId === account.id)?.[0];
      expect(oldToken).toBeDefined();
      const secondaryAuthorizedToken = runtime.issueToken(
        unrelated.account.id,
        unrelated.characters[0]!.sn,
        "channel",
        "127.0.0.1",
        [characters[0]!.sn],
        CHANNEL_TYPE.LADDER_SOLO,
      );
      const unrelatedToken = runtime.issueToken(
        unrelated.account.id,
        unrelated.characters[0]!.sn,
        "shop",
        "127.0.0.1",
      );

      // An already-authenticated socket cannot invoke account recovery or reset its own credentials in place.
      oldLogin.send(
        PacketWriter.base(C2S_OP.RECOVER_PASSWORD_QUERY, 2).str(username).str(ssn).str(email),
      );
      const deniedRecovery = new PacketReader((await oldLogin.waitForOpcode(S2C_OP.PASSWORD_RECOVERY_RESULT)).payload, 3);
      expect([deniedRecovery.u16(), deniedRecovery.u8()]).toEqual([
        S2C_OP.PASSWORD_RECOVERY_RESULT,
        PASSWORD_RECOVERY_RESULT.FAILED,
      ]);
      expect(server.store.verifyAccountPassword(account.id, password)).toBe(true);

      recoveryLogin.send(
        PacketWriter.base(C2S_OP.RECOVER_PASSWORD_QUERY, 2).str(username).str(ssn).str(email),
      );
      const recovered = new PacketReader((await recoveryLogin.waitForOpcode(S2C_OP.PASSWORD_RECOVERY_RESULT)).payload, 3);
      expect([recovered.u16(), recovered.u8()]).toEqual([
        S2C_OP.PASSWORD_RECOVERY_RESULT,
        PASSWORD_RECOVERY_RESULT.OK,
      ]);
      expect(recovered.str()).toBe(username);
      const temporaryPassword = recovered.str();
      expect(temporaryPassword).toHaveLength(32);
      expect(server.store.verifyAccountPassword(account.id, password)).toBe(false);
      expect(server.store.verifyAccountPassword(account.id, temporaryPassword)).toBe(true);
      expect(tokens.has(oldToken!)).toBe(false);
      expect(tokens.has(secondaryAuthorizedToken)).toBe(false);
      expect(tokens.has(unrelatedToken)).toBe(true);
      await oldLogin.waitForOpcode(S2C_OP.FORCE_LOGOUT_OR_DISCONNECT);
      expect(sessions.has(oldSession!.id)).toBe(false);

      recoveryLogin.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(1)
          .encStr(username, SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr(temporaryPassword, SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .buffer(new Uint8Array(16))
          .u32(0),
      );
      expect(parseS2C4Success(await recoveryLogin.waitForOpcode(S2C_OP.LOGIN_RESULT)).map((char) => char.charId)).toEqual([
        characters[0]!.char_id,
      ]);
    } finally {
      oldLogin.close();
      recoveryLogin.close();
    }
  });

  test("C2S 31 credentials-only prefix remains compatible with shared auth parsing", async () => {
    const client = await SimClient.connect("127.0.0.1", server.ports.loginPort);
    try {
      // Native sub_5D8494 builds cnt + encrypted credentials only; its dispatch is still unresolved.
      client.send(
        PacketWriter.base(C2S_OP.CHANNEL_REAUTH_CREDENTIALS, 2)
          .u8(1)
          .encStr("c2s31_shape", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("pw31", SOCKET_CONSTANTS.ENC_STR_KEY_PW),
      );
      const loginResult = await client.waitForOpcode(S2C_OP.LOGIN_RESULT);
      expect(parseS2C4Success(loginResult)).toHaveLength(1);
    } finally {
      client.close();
    }
  });

  test("C2S 2 requires the exact HWID+pcbang tail; C2S 31 rejects it (native sub_5D8BD8 vs sub_5D8494)", async () => {
    const expectRejected = async (opcode: number, tail: "none" | "extra-byte" | "full") => {
      const client = await SimClient.connect("127.0.0.1", server.ports.loginPort);
      try {
        const w = PacketWriter.base(opcode, 2)
          .u8(1)
          .encStr("c2s2tail_user", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("c2s2tail_pw", SOCKET_CONSTANTS.ENC_STR_KEY_PW);
        if (tail === "full") w.buffer(new Uint8Array(16)).u32(0);
        if (tail === "extra-byte") w.buffer(new Uint8Array(16)).u32(0).u8(0);
        client.send(w);
        const result = new PacketReader((await client.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
        expect([result.u16(), result.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.NOT_REGISTERED]);
      } finally {
        client.close();
      }
    };
    await expectRejected(C2S_OP.LOGIN_REQUEST, "none");
    await expectRejected(C2S_OP.LOGIN_REQUEST, "extra-byte");
    await expectRejected(C2S_OP.CHANNEL_REAUTH_CREDENTIALS, "full");
  });
  test("C2S 2/31 reject reauthentication on active sessions and credential auth on Shop listener", async () => {
    const ports = server.ports;
    server.store.createAccountWithCharacter("roleGuardMain", "roleGuardPw", "主角色");
    server.store.createAccountWithCharacter("roleGuardOther", "otherGuardPw", "另一角色");
    server.store.createAccountWithCharacter("roleGuardThird", "thirdGuardPw", "第三角色");
    const otherAccount = server.store.getAccountByUsername("roleGuardOther");
    expect(otherAccount).not.toBeNull();
    server.store.db
      .prepare("UPDATE accounts SET auth_flag = ? WHERE id = ?")
      .run(AUTH_FLAG_MASK.NORMAL | AUTH_FLAG_MASK.GM, otherAccount!.id);
    const main = server.store.getCharacterByCharId("roleGuardMain");
    expect(main).not.toBeNull();
    const mainAccount = server.store.getAccountByUsername("roleGuardMain");
    expect(mainAccount).not.toBeNull();
    const unselectedChar = server.store.ensureSecondaryChar(mainAccount!.id);
    expect(unselectedChar).not.toBeNull();
    const expiredShopGuardItem = server.store.grantItemToChar(main!.sn, 2002, 1, -1)!;
    const sessions = (server as unknown as { sessions: Map<number, ClientSession> }).sessions;
    const sendCredentials = (opcode: number, username: string, password: string) => {
      const w = PacketWriter.base(opcode, 2)
        .u8(1)
        .encStr(username, SOCKET_CONSTANTS.ENC_STR_KEY_ID)
        .encStr(password, SOCKET_CONSTANTS.ENC_STR_KEY_PW);
      // C2S 2 always carries the 16-byte HWID and u32 pcbang; C2S 31 (native `sub_5D8494`) is credentials-only.
      if (opcode === C2S_OP.LOGIN_REQUEST) w.buffer(new Uint8Array(16)).u32(0);
      return w;
    };

    // A login socket may authenticate once, but a later login frame cannot switch the account in place.
    const loginSessionIds = new Set(sessions.keys());
    const loginClient = await SimClient.connect("127.0.0.1", ports.loginPort);
    try {
      const loginSession = Array.from(sessions.values()).find(
        (session) => session.role === "login" && !loginSessionIds.has(session.id),
      );
      expect(loginSession).toBeDefined();
      loginClient.send(sendCredentials(C2S_OP.LOGIN_REQUEST, "roleGuardOther", "otherGuardPw"));
      const accepted = await loginClient.waitForOpcode(S2C_OP.LOGIN_RESULT);
      expect(parseS2C4Success(accepted).map((character) => character.charId)).toEqual(["roleGuardOther"]);
      const originalAccountId = loginSession!.account?.id;
      const originalCharSn = loginSession!.activeChar?.sn;
      expect(loginSession!.stage).toBe(STAGE_ID.SELECT_SERVER);
      expect("password_hash" in (loginSession!.account ?? {})).toBe(false);
      expect("ssn" in (loginSession!.account ?? {})).toBe(false);
      expect("email" in (loginSession!.account ?? {})).toBe(false);

      // A credential-authenticated login socket is not a Shop role and cannot spend before channel entry.
      const otherChar = server.store.getCharacterByCharId("roleGuardOther")!;
      const loginLucciBefore = server.store.getCharacterBySn(otherChar.sn)!.lucci;
      loginClient.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(2001).u32(0));
      await Bun.sleep(15);
      expect(server.store.getCharacterBySn(otherChar.sn)!.lucci).toBe(loginLucciBefore);

      // Login sockets cannot enter the shop directly or select another account's character with token=0.
      loginClient.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(2)
          .u8(1)
          .str("roleGuardMain")
          .u32(main!.sn)
          .u8(0)
          .u32(0),
      );
      const shopDenied = new PacketReader((await loginClient.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).payload, 3);
      expect([shopDenied.u16(), shopDenied.u8()]).toEqual([S2C_OP.CHARACTER_INFO_SYNC, 1]);
      expect(loginSession!.account?.id).toBe(originalAccountId);
      expect(loginSession!.activeChar?.sn).toBe(originalCharSn);
      expect(loginSession!.stage).toBe(STAGE_ID.SELECT_SERVER);
      const originalLoginCharType = server.store.getCharacterBySn(otherChar.sn)!.char_type;
      loginClient.send(PacketWriter.base(C2S_OP.SET_LOCAL_CHAR_TYPE, 2).u8(1).u8(6));
      await Bun.sleep(15);
      expect(server.store.getCharacterBySn(otherChar.sn)!.char_type).toBe(6);
      loginClient.send(PacketWriter.base(C2S_OP.SET_LOCAL_CHAR_TYPE, 2).u8(1).u8(originalLoginCharType));
      await Bun.sleep(15);
      expect(server.store.getCharacterBySn(otherChar.sn)!.char_type).toBe(originalLoginCharType);
      // Malformed C2S 73 (count/length mismatch, or count above the 2 local slots) is dropped whole, not truncated.
      loginClient.send(PacketWriter.base(C2S_OP.SET_LOCAL_CHAR_TYPE, 2).u8(1).u8(6).u8(7));
      loginClient.send(PacketWriter.base(C2S_OP.SET_LOCAL_CHAR_TYPE, 2).u8(2).u8(6));
      loginClient.send(PacketWriter.base(C2S_OP.SET_LOCAL_CHAR_TYPE, 2).u8(3).u8(6).u8(6).u8(6));
      await Bun.sleep(15);
      expect(server.store.getCharacterBySn(otherChar.sn)!.char_type).toBe(originalLoginCharType);

      // Even the login listener cannot replace an already-authenticated session in place.
      for (const opcode of [C2S_OP.LOGIN_REQUEST, C2S_OP.CHANNEL_REAUTH_CREDENTIALS]) {
        loginClient.send(sendCredentials(opcode, "roleGuardThird", "thirdGuardPw"));
        const denied = new PacketReader((await loginClient.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
        expect([denied.u16(), denied.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.NOT_REGISTERED]);
        expect(loginSession!.account?.id).toBe(originalAccountId);
        expect(loginSession!.activeChar?.sn).toBe(originalCharSn);
        expect(loginSession!.stage).toBe(STAGE_ID.SELECT_SERVER);
      }

      // Authentication alone does not turn a credential/login socket into a game or Shop role.
      // In particular, a GM login socket must not reach privileged chat commands or room/trade actions.
      const { client: roleObserver } = await enterChannelClient(ports.gamePort, [
        { charId: main!.char_id, charSn: main!.sn },
      ]);
      try {
        await roleObserver.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
        roleObserver.drainQueue();
        const mainLucciBeforeLoginGm = server.store.getCharacterBySn(main!.sn)!.lucci;
        const roomCountBeforeLoginGm = server.rooms.listRooms().length;
        server.store.upsertShopItem({
          item_id: 59047,
          name: "RoleGuardLoginSpeaker",
          slot_type: 15,
          part_slot: 1,
          price_lucci: 0,
          price_cash: 0,
          period_days: 30,
          qty: 1,
        });
        const loginSpeaker = server.store.grantItemToChar(otherChar.sn, 59047, 1, 30)!;

        loginClient.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/lucci").str(`${main!.char_id} 9999`));
        loginClient.send(PacketWriter.base(C2S_OP.GLOBAL_OR_COMMAND_CHAT, 2).str("/notice login-role-global"));
        loginClient.send(PacketWriter.base(C2S_OP.STAGE_CHAT, 2).u8(0).str("/notice login-role-stage"));
        loginClient.send(
          PacketWriter.base(C2S_OP.SPEAKER_MEGAPHONE_SEND, 2).u8(0).u8(1).str("login-role-speaker"),
        );
        loginClient.send(
          PacketWriter.base(C2S_OP.CREATE_ROOM, 2)
            .str("LoginRoleRoomMustNotExist")
            .str("")
            .u8(0)
            .u8(1)
            .u8(1)
            .u8(ROOM_MODE.NORMAL)
            .u32(0),
        );
        const roomDenied = new PacketReader((await loginClient.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
        expect([roomDenied.u16(), roomDenied.u8()]).toEqual([
          S2C_OP.CREATE_ROOM_RESULT,
          CREATE_ROOM_RESULT.SAME_ROOM_EXIST,
        ]);
        loginClient.send(
          PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2)
            .u8(EXCHANGE_INVITE_REQ.INVITE)
            .str(main!.char_id),
        );
        const exchangeDenied = new PacketReader(
          (await loginClient.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT)).payload,
          3,
        );
        expect([exchangeDenied.u16(), exchangeDenied.u8()]).toEqual([
          S2C_OP.EXCHANGE_INVITE_EVENT,
          EXCHANGE_INVITE_RESP.BUSY,
        ]);
        await Bun.sleep(30);
        expect(server.store.getCharacterBySn(main!.sn)!.lucci).toBe(mainLucciBeforeLoginGm);
        expect(server.store.getInventoryItem(otherChar.sn, loginSpeaker.sn)).not.toBeNull();
        expect(server.rooms.listRooms()).toHaveLength(roomCountBeforeLoginGm);
        expect(loginSession!.roomSn).toBeNull();
        const leakedRoleEvents = roleObserver.drainQueue();
        const publicRoleEventOpcodes = new Set<number>([
          S2C_OP.ANNOUNCEMENT_BANNER,
          S2C_OP.SYSTEM_CHAT_TEXT,
          S2C_OP.CHAT_MESSAGE,
          S2C_OP.SPEAKER_BANNER,
          S2C_OP.ROOM_INVITE_RECEIVED,
        ]);
        expect(leakedRoleEvents.some((frame) => publicRoleEventOpcodes.has(frame.opcode))).toBe(false);
      } finally {
        roleObserver.close();
      }
    } finally {
      loginClient.close();
    }

    // A fresh, unauthenticated channel socket cannot use C2S 38 token=0 to select a known character.
    const unauthChannelSessionIds = new Set(sessions.keys());
    const unauthChannelClient = await SimClient.connect("127.0.0.1", ports.gamePort);
    try {
      const unauthChannelSession = Array.from(sessions.values()).find(
        (session) => session.role === "channel" && !unauthChannelSessionIds.has(session.id),
      );
      expect(unauthChannelSession).toBeDefined();
      expect(unauthChannelSession!.account).toBeNull();
      expect(unauthChannelSession!.stage).toBe(STAGE_ID.LOGIN);
      unauthChannelClient.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(2)
          .u8(1)
          .str("roleGuardMain")
          .u32(main!.sn)
          .u8(0)
          .u32(0),
      );
      const denied = new PacketReader(
        (await unauthChannelClient.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).payload,
        3,
      );
      expect([denied.u16(), denied.u8()]).toEqual([S2C_OP.CHARACTER_INFO_SYNC, 1]);
      expect(unauthChannelSession!.account).toBeNull();
      expect(unauthChannelSession!.activeChar).toBeNull();
      expect(unauthChannelSession!.localChars).toHaveLength(0);
      expect(unauthChannelSession!.stage).toBe(STAGE_ID.LOGIN);
      expect(unauthChannelSession!.inShop).toBe(false);
    } finally {
      unauthChannelClient.close();
    }

    const { client: channelClient } = await enterChannelClient(ports.gamePort, [
      { charId: "roleGuardMain", charSn: main!.sn },
    ]);
    try {
      const channelSession = Array.from(sessions.values()).find(
        (session) => session.role === "channel" && session.activeChar?.sn === main!.sn,
      );
      expect(channelSession).toBeDefined();
      const originalAccountId = channelSession!.account?.id;
      const originalStage = channelSession!.stage;

      // An authenticated channel cannot mutate Shop or character state while its server-side stage is in-game.
      const otherCharForShopGuard = server.store.getCharacterByCharId("roleGuardOther")!;
      const mainLucciBeforeGameShop = server.store.getCharacterBySn(main!.sn)!.lucci;
      const mainInventoryCountBeforeGameShop = server.store.getInventory(main!.sn).length;
      const otherInventoryCountBeforeGameShop = server.store.getInventory(otherCharForShopGuard.sn).length;
      channelSession!.stage = STAGE_ID.GAME;

      channelClient.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(2001).u32(0));
      await Bun.sleep(15);
      expect(server.store.getCharacterBySn(main!.sn)!.lucci).toBe(mainLucciBeforeGameShop);
      expect(server.store.getInventory(main!.sn)).toHaveLength(mainInventoryCountBeforeGameShop);

      channelClient.send(
        PacketWriter.base(C2S_OP.SHOP_GIFT_OR_PRESENT_ITEM, 2)
          .u32(2001)
          .str(otherCharForShopGuard.char_id)
          .str("game-stage gift must be denied")
          .u8(1),
      );
      await Bun.sleep(15);
      expect(server.store.getCharacterBySn(main!.sn)!.lucci).toBe(mainLucciBeforeGameShop);
      expect(server.store.getInventory(otherCharForShopGuard.sn)).toHaveLength(otherInventoryCountBeforeGameShop);

      channelClient.send(
        PacketWriter.base(C2S_OP.SHOP_CART_CHECKOUT_SAVE_FXITEM, 2)
          .u32(0)
          .u32(1)
          .u32(2001)
          .u32(1)
          .u32(0),
      );
      await Bun.sleep(15);
      expect(server.store.getCharacterBySn(main!.sn)!.lucci).toBe(mainLucciBeforeGameShop);
      expect(server.store.getInventory(main!.sn)).toHaveLength(mainInventoryCountBeforeGameShop);

      const mainCharTypeBeforeGameShop = server.store.getCharacterBySn(main!.sn)!.char_type;
      channelClient.send(PacketWriter.base(C2S_OP.MY_PAGE_AVATAR_OR_GUILD_REQ, 2).u8(0).u8(3));
      await Bun.sleep(15);
      expect(server.store.getCharacterBySn(main!.sn)!.char_type).toBe(mainCharTypeBeforeGameShop);

      channelClient.send(PacketWriter.base(C2S_OP.SHOP_SLOT_CONFIRM, 2).u8(0));
      await Bun.sleep(15);
      expect(server.store.getInventoryItem(main!.sn, expiredShopGuardItem.sn)).not.toBeNull();
      expect(channelSession!.inShop).toBe(false);
      channelSession!.stage = originalStage;

      // A channel socket must not replace the authenticated identity while retaining its lobby/room state.
      for (const opcode of [C2S_OP.LOGIN_REQUEST, C2S_OP.CHANNEL_REAUTH_CREDENTIALS]) {
        channelClient.send(sendCredentials(opcode, "roleGuardOther", "otherGuardPw"));
        const denied = new PacketReader((await channelClient.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
        expect([denied.u16(), denied.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.NOT_REGISTERED]);
        expect(channelSession!.account?.id).toBe(originalAccountId);
        expect(channelSession!.activeChar?.sn).toBe(main!.sn);
        expect(channelSession!.stage).toBe(originalStage);
        expect(channelSession!.roomSn).toBeNull();
        expect(channelSession!.pendingForceLogin).toBeNull();
      }

      // The inline C2S 316 entry is disabled when the server advertises dedicated-Shop mode.
      channelClient.drainQueue();
      channelClient.send(PacketWriter.base(C2S_OP.SINGLE_SERVER_ENTER_SHOP, 2).u8(0));
      const inlineShopDenied = new PacketReader(
        (await channelClient.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC)).payload,
        3,
      );
      expect([inlineShopDenied.u16(), inlineShopDenied.u8()]).toEqual([S2C_OP.LOBBY_OR_SHOP_READY_SYNC, 0]);
      expect(channelSession!.inShop).toBe(false);

      // A channel's token=0 shop flow may only use characters selected into that channel session.
      channelClient.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(2)
          .u8(1)
          .str(unselectedChar!.char_id)
          .u32(unselectedChar!.sn)
          .u8(0)
          .u32(0),
      );
      const unselectedDenied = new PacketReader(
        (await channelClient.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).payload,
        3,
      );
      expect([unselectedDenied.u16(), unselectedDenied.u8()]).toEqual([S2C_OP.CHARACTER_INFO_SYNC, 1]);
      expect(channelSession!.activeChar?.sn).toBe(main!.sn);
      expect(channelSession!.localChars.map((char) => char.sn)).toEqual([main!.sn]);
      expect(channelSession!.stage).toBe(originalStage);
    } finally {
      channelClient.close();
    }

    // The dedicated shop listener also cannot establish an account via the primary login opcode.
    const knownSessionIds = new Set(sessions.keys());
    const shopClient = await SimClient.connectShop("127.0.0.1", ports.shopPort);
    try {
      const shopSession = Array.from(sessions.values()).find(
        (session) => session.role === "shop" && !knownSessionIds.has(session.id),
      );
      expect(shopSession).toBeDefined();
      shopClient.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(1)
          .encStr("roleGuardMain", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("roleGuardPw", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .buffer(new Uint8Array(16))
          .u32(0),
      );
      const denied = new PacketReader((await shopClient.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([denied.u16(), denied.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.NOT_REGISTERED]);
      expect(shopSession!.account).toBeNull();
      expect(shopSession!.activeChar).toBeNull();
    } finally {
      shopClient.close();
    }
  });

  test("Social writes require a completed channel entry; leaving clears pending invitations", async () => {
    const suffix = Date.now();
    const sender = server.store.createAccountWithCharacter(`socialExit${suffix}`, "pw", "Social Exit");
    const peer = server.store.createAccountWithCharacter(`socialPeer${suffix}`, "pw", "Social Peer");
    const offlinePartner = server.store.createAccountWithCharacter(`socialPartner${suffix}`, "pw", "Social Partner");
    const senderChar = sender.characters[0]!;
    const peerChar = peer.characters[0]!;
    server.store.setCouple(senderChar.sn, offlinePartner.characters[0]!.sn, 1);

    const { client: senderClient } = await enterChannelClient(server.ports.gamePort, [
      { charId: senderChar.char_id, charSn: senderChar.sn },
    ]);
    const { client: peerClient } = await enterChannelClient(server.ports.gamePort, [
      { charId: peerChar.char_id, charSn: peerChar.sn },
    ]);
    const sessions = (server as unknown as { sessions: Map<number, ClientSession> }).sessions;
    const senderSession = Array.from(sessions.values()).find((session) => session.activeChar?.sn === senderChar.sn)!;
    const peerSession = Array.from(sessions.values()).find((session) => session.activeChar?.sn === peerChar.sn)!;
    const originalProfile = server.store.getCharacterBySn(senderChar.sn)!;
    const originalIntro = originalProfile.intro;
    const originalMemoCount = server.store.getMemoCount(peerChar.char_id);

    try {
      senderClient.send(
        PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2)
          .u8(EXCHANGE_INVITE_REQ.INVITE)
          .str(peerChar.char_id),
      );
      const initialInvite = new PacketReader((await peerClient.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT)).payload, 3);
      initialInvite.u16();
      expect(initialInvite.u8()).toBe(EXCHANGE_INVITE_RESP.ASK_EXCHANGE);
      expect(peerSession.pendingExchangeInvite?.fromSessionId).toBe(senderSession.id);

      senderClient.send(PacketWriter.base(C2S_OP.LEAVE_CHANNEL_TO_SELECT_SERVER, 2));
      await Bun.sleep(20);
      expect(senderSession.stage).toBe(STAGE_ID.SELECT_SERVER);
      // C2S 12 retains channel metadata, so stage/role must be part of the authorization decision.
      expect(senderSession.channelEntryIndex).not.toBeNull();
      expect(senderSession.account).not.toBeNull();
      expect(senderSession.channelEntryRevoked).toBe(true);
      expect(peerSession.pendingExchangeInvite).toBeNull();
      senderClient.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0));
      const shopDenied = new PacketReader((await senderClient.waitForOpcode(S2C_OP.SHOP_REDIRECT)).payload, 3);
      shopDenied.u16();
      expect(shopDenied.u8()).toBe(0);
      expect(senderSession.inShop).toBe(false);

      // These legacy Lobby helpers used to promote SELECT_SERVER back to Lobby on activity.
      // A revoked session must not regain channel access through that stage-repair path.
      senderClient.send(PacketWriter.base(C2S_OP.LOBBY_STATS_CHECK, 2));
      senderClient.send(PacketWriter.base(C2S_OP.GLOBAL_OR_COMMAND_CHAT, 2).str("revoked-session-must-not-chat"));
      await Bun.sleep(20);
      expect(senderSession.stage).toBe(STAGE_ID.SELECT_SERVER);
      expect(senderSession.channelEntryRevoked).toBe(true);
      const roomCountBeforeStaleCreate = server.rooms.listRooms().length;
      senderClient.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2)
          .str("RevokedChannelMustNotCreate")
          .str("")
          .u8(0)
          .u8(1)
          .u8(1)
          .u8(ROOM_MODE.NORMAL)
          .u32(0),
      );
      await Bun.sleep(20);
      expect(server.rooms.listRooms()).toHaveLength(roomCountBeforeStaleCreate);

      peerClient.drainQueue();
      senderClient.send(
        PacketWriter.base(C2S_OP.SAVE_MY_PAGE_PROFILE, 2)
          .u8(0)
          .str("")
          .str("forged-name")
          .u8(1)
          .str("forged-intro")
          .u8(1)
          .str("forged-comment")
          .u16(0)
          .str("forged-bio")
          .u8(0),
      );
      senderClient.send(
        PacketWriter.base(C2S_OP.MEMO_SEND, 2)
          .str(senderChar.char_id)
          .str(peerChar.char_id)
          .str("must not be sent after channel exit"),
      );
      senderClient.send(PacketWriter.base(C2S_OP.COUPLE_DIVORCE, 2).u8(0));
      senderClient.send(
        PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2)
          .u8(EXCHANGE_INVITE_REQ.INVITE)
          .str(peerChar.char_id),
      );
      await Bun.sleep(25);
      expect(server.store.getCharacterBySn(senderChar.sn)!.intro).toBe(originalIntro);
      expect(server.store.getMemoCount(peerChar.char_id)).toBe(originalMemoCount);
      expect(server.store.getCouple(senderChar.sn)?.partner_sn).toBe(offlinePartner.characters[0]!.sn);
      expect(peerSession.pendingExchangeInvite).toBeNull();
      expect(peerClient.drainQueue().some((frame) => frame.opcode === S2C_OP.EXCHANGE_INVITE_EVENT)).toBe(false);

      // Remove the fixture couple directly, then prove an exited channel socket cannot create a new proposal.
      server.store.divorceCouple(senderChar.sn);
      peerClient.drainQueue();
      senderClient.send(
        PacketWriter.base(C2S_OP.COUPLE_PROPOSE, 2)
          .u8(0)
          .str(peerChar.char_id)
          .str("must not be proposed after channel exit"),
      );
      await Bun.sleep(25);
      expect(peerSession.pendingCoupleProposal).toBeNull();
      expect(peerClient.drainQueue().some((frame) => frame.opcode === S2C_OP.COUPLE_PROPOSAL_RECEIVED)).toBe(false);
      expect(server.store.getCouple(senderChar.sn)).toBeNull();

      // A stale channel session cannot reactivate itself with C2S 6 alone; a fresh C2S 5 ticket is required.
      senderClient.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(senderChar.char_id)
          .u32(senderChar.sn)
          .u32(senderChar.sn)
          .u8(0)
          .u32(0)
          .u32(0),
      );
      const noTicket = new PacketReader((await senderClient.waitForOpcode(S2C_OP.CHANNEL_ERROR)).payload, 3);
      expect([noTicket.u16(), noTicket.u8(), noTicket.str()]).toEqual([
        S2C_OP.CHANNEL_ERROR,
        0,
        "ErrChannelAuth",
      ]);
      expect(senderSession.channelEntryRevoked).toBe(true);

      senderClient.send(
        PacketWriter.base(C2S_OP.SELECT_CHANNEL_SERVER, 2).u8(CHANNEL_TYPE.LADDER_SOLO).u32(0),
      );
      const channelRedirect = new PacketReader((await senderClient.waitForOpcode(S2C_OP.CHANNEL_REDIRECT)).payload, 3);
      channelRedirect.u16();
      expect(channelRedirect.u8()).toBe(3);
      senderClient.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(senderChar.char_id)
          .u32(senderChar.sn)
          .u32(senderChar.sn)
          .u8(0)
          .u32(0)
          .u32(0),
      );
      await senderClient.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      expect(senderSession.channelEntryRevoked).toBe(false);
      expect(senderSession.stage).toBe(STAGE_ID.LOBBY);
      senderClient.send(
        PacketWriter.base(C2S_OP.SAVE_MY_PAGE_PROFILE, 2)
          .u8(0)
          .str("")
          .str("reentered-name")
          .u8(1)
          .str("reentered intro")
          .u8(1)
          .str("")
          .u16(0)
          .str("")
          .u8(0),
      );
      await senderClient.waitForOpcode(S2C_OP.MY_PAGE_PROFILE_RESULT);
      expect(server.store.getCharacterBySn(senderChar.sn)!.intro).toBe("reentered intro");
      senderClient.send(
        PacketWriter.base(C2S_OP.COUPLE_PROPOSE, 2)
          .u8(0xff)
          .str(peerChar.char_id)
          .str("invalid slot must not fall back to active character"),
      );
      await Bun.sleep(20);
      expect(peerSession.pendingCoupleProposal).toBeNull();

      // Credential auth on a channel listener is not the native same-channel resume path.
      const preEntryIds = new Set(sessions.keys());
      const preEntryClient = await SimClient.connect("127.0.0.1", server.ports.gamePort);
      try {
        const preEntrySession = Array.from(sessions.values()).find(
          (session) => session.role === "channel" && !preEntryIds.has(session.id),
        )!;
        preEntryClient.send(
          PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
            .u8(1)
            .encStr(offlinePartner.account.username, SOCKET_CONSTANTS.ENC_STR_KEY_ID)
            .encStr("pw", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
            .buffer(new Uint8Array(16))
            .u32(0),
        );
        parseS2C4Success(await preEntryClient.waitForOpcode(S2C_OP.LOGIN_RESULT));
        expect(preEntrySession.channelEntryRevoked).toBe(true);
        expect(preEntrySession.channelResumeAllowed).toBe(false);
        preEntryClient.send(PacketWriter.base(C2S_OP.REFRESH_LOBBY_SOCIAL_LISTS, 2));
        await preEntryClient.waitForOpcode(S2C_OP.ONLINE_USER_LIST);
        expect(preEntrySession.stage).toBe(STAGE_ID.SELECT_SERVER);
        expect(preEntrySession.channelEntryRevoked).toBe(true);
      } finally {
        preEntryClient.close();
      }
    } finally {
      senderClient.close();
      peerClient.close();
    }
  });

  test("C2S 81 and C2S 306 drop non-native payloads without side effects, then accept the native form", async () => {
    const suffix = Date.now();
    const acct = server.store.createAccountWithCharacter(`nativeNeg${suffix}`, "pw", "Native Neg");
    const partnerAcct = server.store.createAccountWithCharacter(`nativeNegP${suffix}`, "pw", "Native Partner");
    const ch = acct.characters[0]!;
    const partnerCh = partnerAcct.characters[0]!;
    server.store.setCouple(ch.sn, partnerCh.sn, 1);
    const { client } = await enterChannelClient(server.ports.gamePort, [{ charId: ch.char_id, charSn: ch.sn }]);
    await Bun.sleep(20);
    client.drainQueue();

    // C2S 306 COUPLE_DIVORCE is exactly one u8 (CA.exe 005BA899). Short, empty, and trailing-byte forms are dropped.
    client.send(PacketWriter.base(C2S_OP.COUPLE_DIVORCE, 2));
    client.send(PacketWriter.base(C2S_OP.COUPLE_DIVORCE, 2).u8(0).u8(0));
    client.send(PacketWriter.base(C2S_OP.COUPLE_DIVORCE, 2).u8(0).u32(0));
    await Bun.sleep(150);
    expect(client.drainQueue().filter((f) => f.opcode === S2C_OP.COUPLE_DIVORCE_NOTICE)).toEqual([]);
    expect(server.store.getCouple(ch.sn)?.partner_char_id).toBe(partnerCh.char_id);

    client.send(PacketWriter.base(C2S_OP.COUPLE_DIVORCE, 2).u8(0));
    await client.waitForOpcode(S2C_OP.COUPLE_DIVORCE_NOTICE);
    expect(server.store.getCouple(ch.sn)).toBeNull();

    // C2S 81 CREATE_PRACTICE_ROOM is `u8 count`, `count` x u8 slot codes, then one u32 (CA.exe 004CCCE2 L183805-183815).
    // Count larger than the bytes present, a missing or extra trailing byte, an out-of-domain slot code, and an empty payload are all dropped.
    client.drainQueue();
    client.send(PacketWriter.base(C2S_OP.CREATE_PRACTICE_ROOM, 2).u8(2).u8(1).u32(0));
    client.send(PacketWriter.base(C2S_OP.CREATE_PRACTICE_ROOM, 2).u8(1).u8(0));
    client.send(PacketWriter.base(C2S_OP.CREATE_PRACTICE_ROOM, 2).u8(1).u8(0).u32(0).u8(0));
    client.send(PacketWriter.base(C2S_OP.CREATE_PRACTICE_ROOM, 2).u8(1).u8(8).u32(0));
    client.send(PacketWriter.base(C2S_OP.CREATE_PRACTICE_ROOM, 2));
    await Bun.sleep(150);
    expect(client.drainQueue().filter((f) => f.opcode === S2C_OP.PRACTICE_ROOM_RESULT)).toEqual([]);

    client.send(PacketWriter.base(C2S_OP.CREATE_PRACTICE_ROOM, 2).u8(1).u8(0).u32(0));
    const s88 = await client.waitForOpcode(S2C_OP.PRACTICE_ROOM_RESULT);
    const r88 = new PacketReader(s88.payload, 3);
    expect([r88.u16(), r88.u8()]).toEqual([S2C_OP.PRACTICE_ROOM_RESULT, 0]);
    client.close();
  });

  test("C2S 79 FOLLOW_USER_INTO_ROOM requires the native str,u8,u8 cnt,slots,u8,u32 layout before any lookup", async () => {
    const suffix = Date.now();
    const acct = server.store.createAccountWithCharacter(`follow79${suffix}`, "pw", "Follow Probe");
    const ch = acct.characters[0]!;
    const { client } = await enterChannelClient(server.ports.gamePort, [{ charId: ch.char_id, charSn: ch.sn }]);
    await Bun.sleep(20);
    client.drainQueue();

    // Missing the trailing u32, a trailing extra byte, and an out-of-domain slot code: all dropped without S2C 80.
    client.send(PacketWriter.base(C2S_OP.FOLLOW_USER_INTO_ROOM, 2).str("nobodyFollow").u8(0).u8(1).u8(0).u8(0));
    client.send(PacketWriter.base(C2S_OP.FOLLOW_USER_INTO_ROOM, 2).str("nobodyFollow").u8(0).u8(1).u8(0).u8(0).u32(0).u8(0));
    client.send(PacketWriter.base(C2S_OP.FOLLOW_USER_INTO_ROOM, 2).str("nobodyFollow").u8(0).u8(1).u8(9).u8(0).u32(0));
    await Bun.sleep(150);
    expect(client.drainQueue().filter((f) => f.opcode === S2C_OP.JOIN_ROOM_RESULT)).toEqual([]);

    // Native form for an unknown target: the lookup runs and answers CANT_JOIN_ROOM.
    client.send(PacketWriter.base(C2S_OP.FOLLOW_USER_INTO_ROOM, 2).str("nobodyFollow").u8(0).u8(1).u8(0).u8(0).u32(0));
    const s80 = await client.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
    const r80 = new PacketReader(s80.payload, 3);
    expect([r80.u16(), r80.u8()]).toEqual([S2C_OP.JOIN_ROOM_RESULT, JOIN_ROOM_RESULT.CANT_JOIN_ROOM]);
    client.close();
  });

  test("C2S 75 CREATE_ROOM rejects slot codes outside native {0..7, 12} and accepts the native form", async () => {
    const suffix = Date.now();
    const acct = server.store.createAccountWithCharacter(`slotCode${suffix}`, "pw", "Slot Code");
    const ch = acct.characters[0]!;
    const { client } = await enterChannelClient(server.ports.gamePort, [{ charId: ch.char_id, charSn: ch.sn }]);
    await Bun.sleep(20);
    client.drainQueue();

    // Native slot bytes are `sub_4879BC & 7` (0..7) or the constant 12 (CA.exe L182166). Anything else drops the whole packet.
    // Exchange form (sub_4CAC9F): u8 flag=0, str title, u8 cnt, cnt*u8. Ladder/Mission/Normal: str title, str pw, u8 n2, u8 cnt, cnt*u8, tail.
    client.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).u8(0).str("SlotProbe").u8(1).u8(8));
    client.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).u8(0).str("SlotProbe").u8(1).u8(13));
    client.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("SlotProbe").str("").u8(0).u8(1).u8(9).u32(0));
    await Bun.sleep(150);
    expect(client.drainQueue().filter((f) => f.opcode === S2C_OP.CREATE_ROOM_RESULT)).toEqual([]);

    client.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).u8(0).str("SlotProbe").u8(2).u8(0).u8(12));
    const s79 = await client.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
    const r79 = new PacketReader(s79.payload, 3);
    expect([r79.u16(), r79.u8()]).toEqual([S2C_OP.CREATE_ROOM_RESULT, 0]);
    client.close();
  });

  test("C2S 75 exchange flag form: the trailing selection index is not a room capacity (native sub_4CAC9F)", async () => {
    const suffix = Date.now();
    const title = `OptIdx${suffix}`;
    const acct = server.store.createAccountWithCharacter(`optIdx${suffix}`, "pw", "Opt Index");
    const ch = acct.characters[0]!;
    const { client } = await enterChannelClient(server.ports.gamePort, [{ charId: ch.char_id, charSn: ch.sn }]);
    await Bun.sleep(20);
    client.drainQueue();
    // flag=1, title, pw, cnt=1, slot 0 (open), selIdx=3. The index is the picked list entry, never the player count.
    client.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).u8(1).str(title).str("pw").u8(1).u8(0).u8(3));
    const res = await client.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
    const r79 = new PacketReader(res.payload, 3);
    expect([r79.u16(), r79.u8()]).toEqual([S2C_OP.CREATE_ROOM_RESULT, 0]);
    // Default map Village10 has 6 spawn points (BMD +20), so the room seats at most 6 (native start limit).
    expect(server.rooms.listRooms().find((r) => r.title === title)?.maxPlayers).toBe(6);
    client.close();
  });

  test("C2S 76 JOIN_ROOM drops non-native tails silently and answers only the native hasPw=0/1 layouts", async () => {
    const suffix = Date.now();
    const acct = server.store.createAccountWithCharacter(`joinNeg${suffix}`, "pw", "Join Neg");
    const ch = acct.characters[0]!;
    const { client } = await enterChannelClient(server.ports.gamePort, [{ charId: ch.char_id, charSn: ch.sn }]);
    await Bun.sleep(20);
    client.drainQueue();

    // No room exists at 0xFFFF / 0xFFFFFFFF, so any well-formed request yields S2C 80 CANT_JOIN_ROOM and a malformed one yields nothing.
    // Native tails (CA.exe 004C7D37 hasPw=0, 004C4D93 hasPw=1): `u8 0, u8 cnt, cnt*u8` or `u8 1, str pw, u8 cnt, cnt*u8`.
    const base = () => PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(0xffff).u32(0xffffffff);
    client.send(base());
    client.send(base().u8(0));
    client.send(base().str(""));
    client.send(base().u8(0).u8(1));
    client.send(base().u8(0).u8(1).u8(1).u8(9));
    client.send(base().u8(0).u8(2).u8(1));
    client.send(base().u8(2).u8(1).u8(1));
    client.send(base().u8(1).str("pw").u8(1));
    client.send(base().u8(1).str("pw").u8(2).u8(1));
    client.send(base().u8(1).str("pw").u8(1).u8(1).u8(9));
    await Bun.sleep(150);
    expect(client.drainQueue().filter((f) => f.opcode === S2C_OP.JOIN_ROOM_RESULT)).toEqual([]);

    client.send(base().u8(0).u8(1).u8(1));
    const s80a = await client.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
    const r80a = new PacketReader(s80a.payload, 3);
    expect([r80a.u16(), r80a.u8()]).toEqual([S2C_OP.JOIN_ROOM_RESULT, JOIN_ROOM_RESULT.CANT_JOIN_ROOM]);
    client.drainQueue();

    client.send(base().u8(1).str("pw").u8(1).u8(1));
    const s80b = await client.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
    const r80b = new PacketReader(s80b.payload, 3);
    expect([r80b.u16(), r80b.u8()]).toEqual([S2C_OP.JOIN_ROOM_RESULT, JOIN_ROOM_RESULT.CANT_JOIN_ROOM]);
    client.close();
  });

  test("Exchange and couple requests expire and are cleared when the proposer disconnects", async () => {
    const suffix = Date.now();
    const exchangeA = server.store.createAccountWithCharacter(`socialExA${suffix}`, "pw", "Exchange A");
    const exchangeB = server.store.createAccountWithCharacter(`socialExB${suffix}`, "pw", "Exchange B");
    const coupleA = server.store.createAccountWithCharacter(`socialCpA${suffix}`, "pw", "Couple A");
    const coupleB = server.store.createAccountWithCharacter(`socialCpB${suffix}`, "pw", "Couple B");
    const aChar = exchangeA.characters[0]!;
    const bChar = exchangeB.characters[0]!;
    const cChar = coupleA.characters[0]!;
    const dChar = coupleB.characters[0]!;
    const { client: aClient } = await enterChannelClient(server.ports.gamePort, [
      { charId: aChar.char_id, charSn: aChar.sn },
    ]);
    const { client: bClient } = await enterChannelClient(server.ports.gamePort, [
      { charId: bChar.char_id, charSn: bChar.sn },
    ]);
    const { client: cClient } = await enterChannelClient(server.ports.gamePort, [
      { charId: cChar.char_id, charSn: cChar.sn },
    ]);
    const { client: dClient } = await enterChannelClient(server.ports.gamePort, [
      { charId: dChar.char_id, charSn: dChar.sn },
    ]);
    const sessions = (server as unknown as { sessions: Map<number, ClientSession> }).sessions;
    const bSession = Array.from(sessions.values()).find((session) => session.activeChar?.sn === bChar.sn)!;
    const dSession = Array.from(sessions.values()).find((session) => session.activeChar?.sn === dChar.sn)!;

    try {
      aClient.send(
        PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2)
          .u8(EXCHANGE_INVITE_REQ.INVITE)
          .str(bChar.char_id),
      );
      await bClient.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT);
      expect(bSession.pendingExchangeInvite?.expiresAtMs).toBeGreaterThan(Date.now());
      bSession.pendingExchangeInvite!.expiresAtMs = Date.now() - 1;
      bClient.send(
        PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2)
          .u8(EXCHANGE_INVITE_REQ.ACCEPT)
          .str(aChar.char_id),
      );
      const expiredExchange = new PacketReader((await bClient.waitForOpcode(S2C_OP.EXCHANGE_EVENT)).payload, 3);
      expect([expiredExchange.u16(), expiredExchange.u8()]).toEqual([S2C_OP.EXCHANGE_EVENT, EXCHANGE_EVENT.LEAVED]);
      expect(bSession.pendingExchangeInvite).toBeNull();
      expect(bSession.exchange).toBeNull();

      aClient.send(
        PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2)
          .u8(EXCHANGE_INVITE_REQ.INVITE)
          .str(bChar.char_id),
      );
      await bClient.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT);
      aClient.close();
      await Bun.sleep(30);
      expect(bSession.pendingExchangeInvite).toBeNull();
      bClient.send(
        PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2)
          .u8(EXCHANGE_INVITE_REQ.ACCEPT)
          .str(aChar.char_id),
      );
      const disconnectedExchange = new PacketReader((await bClient.waitForOpcode(S2C_OP.EXCHANGE_EVENT)).payload, 3);
      expect([disconnectedExchange.u16(), disconnectedExchange.u8()]).toEqual([
        S2C_OP.EXCHANGE_EVENT,
        EXCHANGE_EVENT.LEAVED,
      ]);
      expect(bSession.exchange).toBeNull();

      cClient.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSE, 2).u8(0).str(dChar.char_id).str("expiry test"));
      await dClient.waitForOpcode(S2C_OP.COUPLE_PROPOSAL_RECEIVED);
      expect(dSession.pendingCoupleProposal?.expiresAtMs).toBeGreaterThan(Date.now());
      dSession.pendingCoupleProposal!.expiresAtMs = Date.now() - 1;
      dClient.send(
        PacketWriter.base(C2S_OP.COUPLE_PROPOSAL_REPLY, 2)
          .u8(0)
          .u8(COUPLE_REPLY_ACTION.ACCEPT),
      );
      await Bun.sleep(20);
      expect(dSession.pendingCoupleProposal).toBeNull();
      expect(server.store.getCouple(cChar.sn)).toBeNull();
      expect(server.store.getCouple(dChar.sn)).toBeNull();

      cClient.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSE, 2).u8(0).str(dChar.char_id).str("disconnect test"));
      await dClient.waitForOpcode(S2C_OP.COUPLE_PROPOSAL_RECEIVED);
      cClient.close();
      await Bun.sleep(30);
      expect(dSession.pendingCoupleProposal).toBeNull();
      dClient.send(
        PacketWriter.base(C2S_OP.COUPLE_PROPOSAL_REPLY, 2)
          .u8(0)
          .u8(COUPLE_REPLY_ACTION.ACCEPT),
      );
      await Bun.sleep(20);
      expect(server.store.getCouple(cChar.sn)).toBeNull();
      expect(server.store.getCouple(dChar.sn)).toBeNull();
    } finally {
      aClient.close();
      bClient.close();
      cClient.close();
      dClient.close();
    }
  });

  test("Full Flow A->E: Boot CRC sync, Login, Redirect, Lobby, UserInfo, Memo, Room Create/Join, Match & Persistence", async () => {
    const ports = server.ports;

    // 1. Client 1 boots on Login TCP, tests wrong password, then succeeds as player1
    const login1 = await SimClient.connect("127.0.0.1", ports.loginPort);
    login1.send(PacketWriter.base(C2S_OP.BOOT_RESOURCE_CRC_CHECK, 2).u32(0).u32(0).u32(0).u32(0)); // C2S 0 Boot Sync (CRC=0 triggers updates)

    const s189 = await login1.waitForOpcode(S2C_OP.DYN_IMG_RESOURCE_SYNC);
    const r189 = new PacketReader(s189.payload, 3);
    r189.u16();
    expect(r189.u8()).toBe(1);
    const dynSmart = r189.smartStream();

    const s2 = await login1.waitForOpcode(S2C_OP.SYS_STRINGS_RESOURCE_SYNC);
    const r2 = new PacketReader(s2.payload, 3);
    r2.u16();
    expect(r2.u8()).toBe(1);
    const sysStrBlob = r2.smartStream();
    expect(unpackSmartStream(sysStrBlob).length).toBe(226599);
    expect(readSysStringsSmartStream(sysStrBlob).length).toBe(5335);

    const s1 = await login1.waitForOpcode(S2C_OP.MULTISVR_RESOURCE_SYNC);
    const r1 = new PacketReader(s1.payload, 3);
    r1.u16();
    expect(r1.u8()).toBe(1);
    const multiSmart = r1.smartStream();
    const parsedMulti = readMultiSvrSmartStream(multiSmart);
    expect(parsedMulti.groups[0]!.name).toBe("TW-BnB-v22");
    expect(parsedMulti.servers[0]!.port).toBe(ports.loginPort);

    const s53Init = await login1.waitForOpcode(S2C_OP.CURSE_FILTER_RESOURCE_SYNC);
    const r53Init = new PacketReader(s53Init.payload, 3);
    r53Init.u16();
    expect(r53Init.u8()).toBe(1);
    const filterBlob = r53Init.smartStream();
    expect(readCurseFilterSmartStream(filterBlob).length).toBe(30);

    // Resend C2S 0 with matching `smartStreamVersion` (`sub_6984B0`) -> all 4 MUST reply changed=0!
    login1.send(
      PacketWriter.base(C2S_OP.BOOT_RESOURCE_CRC_CHECK, 2)
        .u32(smartStreamVersion(dynSmart))
        .u32(smartStreamVersion(sysStrBlob))
        .u32(smartStreamVersion(multiSmart))
        .u32(smartStreamVersion(filterBlob)),
    );
    for (const op of [189, 2, 1, 53] as const) {
      const f = await login1.waitForOpcode(op);
      const r = new PacketReader(f.payload, 3);
      r.u16();
      expect(r.u8()).toBe(0);
    }

    // Wrong password rejected cleanly with S2C 4 code=1
    login1.send(
      PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
        .u8(1)
        .encStr("player1", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
        .encStr("wrong_pw", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
        .buffer(new Uint8Array(16))
        .u32(0),
    );
    const badAuth = await login1.waitForOpcode(S2C_OP.LOGIN_RESULT);
    const rBad = new PacketReader(badAuth.payload, 3);
    rBad.u16();
    expect(rBad.u8()).toBe(1);

    // Valid login for player1 (`S2C 4` 16-field layout -> `C2S 9` -> `S2C 10`/`12`/`11` -> 0-based `C2S 5` -> `S2C 7`)
    login1.send(
      PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
        .u8(1)
        .encStr("player1", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
        .encStr("pass1", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
        .buffer(new Uint8Array(16))
        .u32(0),
    );
    const okAuth1 = await login1.waitForOpcode(S2C_OP.LOGIN_RESULT);
    const p1Chars = parseS2C4Success(okAuth1);
    const p1Sn = p1Chars[0]!.charSn;
    expect(p1Chars[0]!.charId).toBe("player1");
    expect(p1Chars[0]!.nick).toBe("玩家一號");

    login1.send(PacketWriter.base(C2S_OP.CLIENT_CHECKSUM_REPORT, 2).u32(0));
    const s10 = await login1.waitForOpcode(S2C_OP.CHANNEL_LIST_SYNC);
    const rCh1 = new PacketReader(s10.payload, 3);
    rCh1.u16();
    expect(rCh1.u8()).toBe(1);
    const chEntries1 = readChannelListSmartStream(rCh1.smartStream());
    expect(chEntries1[0]!.name).toBe("自由頻道 1");
    await login1.waitForOpcode(S2C_OP.CHANNEL_POPULATION_LIST);
    await login1.waitForOpcode(S2C_OP.LOGIN_SERVER_NOTICE);

    // Select channel 0 (0-based!) -> S2C 7 redirect
    login1.send(PacketWriter.base(C2S_OP.SELECT_CHANNEL_SERVER, 2).u8(chEntries1[0]!.chType).u32(0));
    const redir1 = await login1.waitForOpcode(S2C_OP.CHANNEL_REDIRECT);
    const rRedir1 = new PacketReader(redir1.payload, 3);
    rRedir1.u16();
    expect(rRedir1.u8()).toBe(3);
    expect(rRedir1.u8()).toBe(10);
    expect(rRedir1.u32()).toBe(0);
    const gameIp1 = uint32ToIpv4(rRedir1.u32());
    const gamePort1 = rRedir1.u16();
    expect(gameIp1).toBe("127.0.0.1");
    expect(gamePort1).toBe(ports.gamePort);
    login1.close();

    // 2. Client 2 auto-registers a Traditional Chinese user on Login TCP
    const l2Res = await performFullLogin(ports.loginPort, "tw_玩家二", "secret99");
    const p2Sn = l2Res.chars[0]!.charSn;
    expect(l2Res.chars[0]!.charId).toBe("tw_玩家二");

    // 3. Connect both clients to Game/Channel TCP via C2S 6 (`sub_5D893D` -> `S2C 19` + `S2C 13`)
    const { client: game1, s19: enter1 } = await enterChannelClient(ports.gamePort, [{ charId: "player1", charSn: p1Sn }]);
    expect(parseS2C19Chars(enter1)[0]!.nick).toBe("玩家一號");

    const inv1 = await game1.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    const rInv1 = new PacketReader(inv1.payload, 3);
    rInv1.u16();
    expect(rInv1.u8()).toBe(1);
    const cnt1 = rInv1.u32();
    expect(cnt1).toBe(1);
    const item1Wire = readInventoryItem(rInv1);
    expect(item1Wire.itemId).toBe(1001);
    expect(item1Wire.partSlot).toBe(1); // starter needle is seeded equipped in slot 1
    expect(item1Wire.equipFlag).toBe(1);

    const shopMode1 = await game1.waitForOpcode(S2C_OP.SHOP_MODE_AND_CRC);
    const rSm1 = new PacketReader(shopMode1.payload, 3);
    rSm1.u16();
    expect(rSm1.u8()).toBe(0); // dedicated shop mode
    await game1.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

    const { client: game2 } = await enterChannelClient(ports.gamePort, [{ charId: "tw_玩家二", charSn: p2Sn }]);
    await game2.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

    // 4. Test Lobby Chat, Whisper, User Info (S2C 70 LE raw ints!), and Memos
    game1.send(PacketWriter.base(C2S_OP.STAGE_CHAT, 2).u8(0).str("大家好！"));
    const chat2 = await game2.waitForOpcode(S2C_OP.CHAT_MESSAGE);
    const rChat2 = new PacketReader(chat2.payload, 3);
    rChat2.u16();
    expect(rChat2.str()).toBe("玩家一號 : 大家好！");

    game1.send(PacketWriter.base(C2S_OP.QUERY_USER_INFO, 2).str("tw_玩家二").u8(0));
    const info70 = await game1.waitForOpcode(S2C_OP.USER_INFO_RESULT);
    const r70 = new PacketReader(info70.payload, 3);
    r70.u16();
    expect(r70.u32LE()).toBe(1); // ok != 0
    expect(r70.u32LE()).toBe(0); // isSelf == 0 when querying another player
    expect(r70.str()).toBe("tw_玩家二");

    // Send & read Memo
    game1.send(PacketWriter.base(C2S_OP.MEMO_SEND, 2).str("player1").str("tw_玩家二").str("組隊打王嗎？"));
    const memoAck = await game1.waitForOpcode(S2C_OP.MEMO_ACTION_ACK);
    const rAck = new PacketReader(memoAck.payload, 3);
    rAck.u16();
    expect(rAck.u8()).toBe(10);

    game2.send(PacketWriter.base(C2S_OP.MEMO_LIST_INBOX, 2).str("tw_玩家二").u8(0));
    const inbox = await game2.waitForOpcode(S2C_OP.MEMO_INBOX_LIST);
    const rInbox = new PacketReader(inbox.payload, 3);
    rInbox.u16();
    expect(rInbox.u8()).toBe(15);
    expect(rInbox.u8()).toBe(1);
    rInbox.u32();
    expect(rInbox.str()).toBe("player1");
    expect(rInbox.str()).toBe("組隊打王嗎？");

    // 5. Create & Join Room (`C2S 75` mode=1, title="快樂爆爆王", pw="", cnt=1)
    game1.drainQueue();
    game2.drainQueue();
    game1.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).u8(1).str("快樂爆爆王").str("").u8(1).u8(1).u8(0));

    // Order check: S2C 82 MUST precede S2C 79!
    const room82 = await game1.waitForOpcode(S2C_OP.LOBBY_ROOM_ADDED);
    const rRm = new PacketReader(room82.payload, 3);
    rRm.u16();
    const roomIdx = rRm.u16();
    const roomInfo = readRoomInfo(rRm);
    expect(roomInfo.title).toBe("快樂爆爆王");

    const create79 = await game1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
    const r79 = new PacketReader(create79.payload, 3);
    r79.u16();
    expect(r79.u8()).toBe(0);
    expect(r79.u16()).toBe(roomIdx);
    expect(r79.u32()).toBe(roomInfo.roomSn);
    expect(r79.u8()).toBe(1); // itemMode
    expect(r79.u8()).toBe(0); // specialRoomType
    expect(r79.u8()).toBe(0); // observerFlag
    expect(r79.remaining).toBe(0);

    const join102 = await game1.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);
    const r102 = new PacketReader(join102.payload, 3);
    r102.u16();
    const sp1 = readSetPlayerPacket(r102, true);
    expect(sp1.userSn).toBe(p1Sn);
    expect(sp1.avatar3b.isHost).toBe(true);
    expect(sp1.avatar3b.open).toBe(true);
    expect(sp1.avatar3b.rawByte0).toBe(0x02);
    const acc1 = readSlotAccessoryPacket(r102);
    expect(acc1.equips[0]!.itemId).toBe(1001);

    // Client 2 saw S2C 82 in Lobby and joins via TW C2S 76 (`u16 idx, u32 sn, u8 hasPw=0, u8 cnt, u8 charId`)
    const p2Saw82 = await game2.waitForOpcode(S2C_OP.LOBBY_ROOM_ADDED);
    expect(p2Saw82.opcode).toBe(S2C_OP.LOBBY_ROOM_ADDED);
    game2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(roomIdx).u32(roomInfo.roomSn).u8(0).u8(1).u8(1));
    const join80 = await game2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
    const r80 = new PacketReader(join80.payload, 3);
    r80.u16();
    expect(r80.u8()).toBe(0);
    expect(r80.u8()).toBe(0); // observerFlag
    expect(r80.u16()).toBe(roomIdx);
    expect(r80.u8()).toBe(0); // specialRoomType (`sub_4C455D`, NOT slotIndex)
    expect(r80.remaining).toBe(0);

    // Guest auto-gets distinct color (`sub_4D453A` requires >= 2 distinct colors)
    const guest102AtHost = await game1.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);
    const rG102 = new PacketReader(guest102AtHost.payload, 3);
    rG102.u16();
    const sp2 = readSetPlayerPacket(rG102, true);
    expect(sp2.avatar3b.isHost).toBe(false);
    expect(sp2.avatar3b.open).toBe(true);
    expect(sp2.avatar3b.colorId).not.toBe(sp1.avatar3b.colorId);

    // Host starts before guest is ready -> S2C 112 START_STATUS.ALL_MUST_READY (2) (`CA.exe` sub_4D9F26 -> sub_4D47D5)
    game1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
    const startFail = await game1.waitForOpcode(S2C_OP.ROOM_START_STATUS);
    const rSf = new PacketReader(startFail.payload, 3);
    rSf.u16();
    expect(rSf.u8()).toBe(START_STATUS.ALL_MUST_READY);

    // Test C2S 88 Color (`-> S2C 105`), C2S 89 Char (`-> S2C 106`), C2S 90 Slot Open/Close (`-> S2C 107`: 1=closed, 0=open)
    game2.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(3)); // slot 0 color=3
    const s105 = await game1.waitForOpcode(S2C_OP.ROOM_SLOT_COLOR_TEAM);
    const r105 = new PacketReader(s105.payload, 3);
    r105.u16();
    expect(r105.u8()).toBe((1 << 4) | 3); // roomSlot=1, color=3
    expect(r105.u8()).toBe(1); // team=1
    expect(r105.u8()).toBe(0xff); // no secondary slot swap

    game2.send(PacketWriter.base(C2S_OP.SELECT_SLOT_CHARACTER, 2).u8(0).u8(4)); // localSlot=0, charId=4 (Bazzi/Uni)
    const s106 = await game1.waitForOpcode(S2C_OP.ROOM_SLOT_CHARACTER);
    const r106 = new PacketReader(s106.payload, 3);
    r106.u16();
    expect(r106.u8()).toBe(1); // roomSlot=1
    expect(r106.u8()).toBe(4); // charId=4

    game1.send(PacketWriter.base(C2S_OP.TOGGLE_SLOT_OPEN_MASK, 2).u8((5 << 4) | 1)); // close empty slot 5 (bit 0 = 1)
    const s107 = await game2.waitForOpcode(S2C_OP.ROOM_SLOT_OPEN_MASK);
    const r107 = new PacketReader(s107.payload, 3);
    r107.u16();
    expect(r107.u8()).toBe((5 << 4) | 1);
    expect(r107.remaining).toBe(0);
    game1.send(PacketWriter.base(C2S_OP.TOGGLE_SLOT_OPEN_MASK, 2).u8((5 << 4) | 0)); // reopen empty slot 5 (bit 0 = 0)
    const s107Open = await game2.waitForOpcode(S2C_OP.ROOM_SLOT_OPEN_MASK);
    const r107Open = new PacketReader(s107Open.payload, 3);
    r107Open.u16();
    expect(r107Open.u8()).toBe((5 << 4) | 0);
    expect(r107Open.remaining).toBe(0);

    // Guest readies (`C2S 86`) -> verify S2C 104 emits byte0 = 0x04 (open->bit0=0, ready=0x04) & team=1, then Host starts (`C2S 93`)
    game2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1).u32(0));
    const s104 = await game1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
    const r104 = new PacketReader(s104.payload, 3);
    r104.u16();
    expect(r104.u8()).toBe(1); // roomSlot 1
    const av104 = r104.buffer(3);
    expect(av104[0]).toBe(0x04); // bit 0=0 (open), bit 1=0 (guest), bit 2=0x04 (ready)
    expect(av104[1]).toBe(4); // charId=4
    expect(av104[2]).toBe(3); // colorId=3
    expect(r104.u8()).toBe(1); // team=1

    const p1BeforeMatch = server.store.getCharacterBySn(p1Sn)!;
    const p2BeforeMatch = server.store.getCharacterBySn(p2Sn)!;
    const latestMatchHistoryIdBefore = server.store.listMatchHistory(1)[0]?.id ?? null;
    game1.drainQueue();
    game1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
    const s112Start = await game1.waitForOpcode(S2C_OP.ROOM_START_STATUS);
    const r112Start = new PacketReader(s112Start.payload, 3);
    expect([r112Start.u16(), r112Start.u8()]).toEqual([S2C_OP.ROOM_START_STATUS, START_STATUS.STARTING]);
    const s113a = await game1.waitForOpcode(S2C_OP.GAME_START_MATCH);
    const s113b = await game2.waitForOpcode(S2C_OP.GAME_START_MATCH);
    const r113 = new PacketReader(s113a.payload, 3);
    r113.u16();
    // Normal channel (`!sub_59DC29()`): `sub_4D9F8A` reads room metadata directly (`Village10`)
    expect(r113.u32()).toBeGreaterThan(0); // roomKey
    expect(r113.u16()).toBe(302); // DEFAULT_TW_MAP_ID = Village10
    expect(r113.str()).toBe("Village10");
    expect(r113.u32()).toBe(0);
    expect(r113.u8()).toBe(0); // mode (`CNormalLobbyStrategy` u8(1) is password flag -> Normal mode 0)
    expect(r113.u8()).toBe(1); // itemMode
    expect(r113.u8()).toBe(2); // spawn entry count (`sub_4D2A35`: 1 per occupied slot)
    for (let i = 0; i < 2; i++) {
      expect(r113.u8()).toBe(i); // slotIdx
      expect(r113.u8()).toBeLessThan(6); // Village10 has 6 spawn points
      expect(r113.u8()).toBeLessThanOrEqual(10); // Attr/BomberAttr 0..10
      r113.u8(); // colorId
      expect(r113.u8()).toBe(0);
      expect(r113.i32()).toBe(-1);
    }
    expect(r113.u8()).toBe(0); // extra stream
    expect(r113.remaining).toBe(0);
    expect(s113b.opcode).toBe(S2C_OP.GAME_START_MATCH);

    // Both load game -> receive S2C 135 (seconds + 10-slot relay) & S2C 137
    game1.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
    game2.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(1));
    const s135 = await game1.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
    const r135 = new PacketReader(s135.payload, 3);
    r135.u16();
    r135.u32(); // seed
    r135.u32(); // 0
    expect(r135.u32()).toBe(180); // roundSec in seconds!
    expect(r135.u32()).toBe(150); // suddenSec in seconds!
    r135.u32(); // roundSec
    r135.u8(); // override flag
    expect(r135.u32()).toBe(ipv4ToUint32Net("127.0.0.1")); // relayIp (`sub_4F2065` calls htonl)
    expect(r135.u16()).toBe(ports.udpRelayPort);
    r135.u8(); // relayMode
    for (let sl = 0; sl < 10; sl++) {
      const pres = r135.u8();
      if (sl < 2) {
        expect(pres).toBe(1);
        for (let ep = 0; ep < 3; ep++) {
          expect(r135.u32()).toBe(ipv4ToUint32("127.0.0.1")); // peerIp (`sub_4F2065` skips htonl)
          r135.u16();
        }
      } else {
        expect(pres).toBe(0);
      }
    }
    expect(r135.remaining).toBe(0);
    await game2.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
    await game1.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
    await game2.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

    // C2S 149 only assigns a live peer; reject the sender's own slot and out-of-range slots.
    game1.drainQueue();
    game1.send(PacketWriter.base(C2S_OP.REQUEST_UDP_SERVER_RELAY, 2).u8(0));
    game1.send(PacketWriter.base(C2S_OP.REQUEST_UDP_SERVER_RELAY, 2).u8(0xff));
    await Bun.sleep(15);
    expect(game1.drainQueue().some((f) => f.opcode === S2C_OP.GAME_ENABLE_UDP_RELAY_PEER)).toBe(false);

    // Test C2S 149 -> S2C 125 relay assignment + both [0x01, senderSlot, ...] AND decompilation-derived CA.exe CUDPPeer 8B [senderCharSn, destCharSn] MTUDP relay!
    game1.send(PacketWriter.base(C2S_OP.REQUEST_UDP_SERVER_RELAY, 2).u8(1));
    const s125 = await game1.waitForOpcode(S2C_OP.GAME_ENABLE_UDP_RELAY_PEER);
    const r125 = new PacketReader(s125.payload, 3);
    r125.u16();
    expect(r125.u8()).toBe(1);

    const udp1 = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
    const relayGotFrames: Uint8Array[] = [];
    let resolveBothRelays!: () => void;
    let rejectRelay!: (e: Error) => void;
    const relayDone = new Promise<void>((res, rej) => {
      resolveBothRelays = res;
      rejectRelay = rej;
    });
    const timer = setTimeout(() => rejectRelay(new Error("UDP peer relay timeout")), 3000);
    const udp2 = await Bun.udpSocket({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        data(_s, buf) {
          const decoded = decodeMtudpFrames(Uint8Array.from(buf));
          for (const f of decoded) {
            if (f[0] === 0x01) {
              relayGotFrames.push(f);
              if (relayGotFrames.length >= 2) {
                clearTimeout(timer);
                resolveBothRelays();
              }
            }
          }
        },
      },
    });
    try {
      // Register slot 0 via canonical [0x00, 0x00, slot] and slot 1 via [0x00, 0x01, slot] (`sub_5EC195` / `sub_5EC1FF`)
      udp1.send(seatMatchEntry(server, roomInfo.roomSn, 0), ports.udpRelayPort, "127.0.0.1");
      udp2.send(seatMatchEntry(server, roomInfo.roomSn, 1), ports.udpRelayPort, "127.0.0.1");
      await Bun.sleep(40);
      // 1) Send encapsulated [0x01, senderSlot=0, ...udpOp0(8B)]
      const gameUdp = new Uint8Array([0x00, 0x00, 0x01, 0x10, 0x20, 0x30, 0x40, 0x05]);
      const relayPayload = new Uint8Array(2 + gameUdp.length);
      relayPayload[0] = 0x01;
      relayPayload[1] = 0;
      relayPayload.set(gameUdp, 2);
      udp1.send(encodeMtudpFrames([relayPayload]), ports.udpRelayPort, "127.0.0.1");
      // 2) Send decompilation-derived CA.exe `CUDPPeer::sub_5EC374` 8-byte [senderCharSn=p1Sn, destCharSn=p2Sn, 0x01, 0, ...udp]
      udp1.send(encodeMtudpFrames([wrapMtudpRelay(p1Sn, p2Sn, relayPayload)]), ports.udpRelayPort, "127.0.0.1");

      await relayDone;
      expect(relayGotFrames.length).toBe(2);
      expect(relayGotFrames[0]![0]).toBe(0x01);
      expect(relayGotFrames[0]![1]).toBe(0);
      expect(relayGotFrames[0]!.length).toBe(10);
      expect(relayGotFrames[1]!).toEqual(relayPayload);
    } finally {
      clearTimeout(timer);
      udp1.close();
      udp2.close();
    }

    // Item Pickup C2S 142 (`sub_4E8A8A`) -> S2C 141 (`sub_4ECAAA`)
    // Use an item index the server registered for this room; the Fx item table varies with map and room serial.
    const pickupIdx141 = [...(server.rooms.getRoom(roomInfo.roomSn)?.itemKindByIdx?.keys() ?? [])][0];
    expect(pickupIdx141).toBeDefined();
    const pickupKind141 = server.rooms.getRoom(roomInfo.roomSn)!.itemKindByIdx!.get(pickupIdx141!)!;
    game1.send(PacketWriter.base(C2S_OP.GAME_PICKUP_ITEM, 2).u8(0).u8(pickupIdx141!).u8(3).u8(5));
    const s141 = await game2.waitForOpcode(S2C_OP.GAME_ITEM_PICKUP);
    const r141 = new PacketReader(s141.payload, 3);
    r141.u16();
    // S2C 141 payload after the opcode: u8 slot, u8 item index, u8 item kind.
    expect(r141.u8()).toBe(0);
    expect(r141.u8()).toBe(pickupIdx141!);
    expect(r141.u8()).toBe(pickupKind141);

    // Verify all second-pass In-Game TCP Bomb/Action/Item relays (`C2S 107..138`)
    // C2S 107 Place Bomb -> S2C 138
    game1.send(PacketWriter.base(C2S_OP.GAME_PLACE_BOMB, 2).u8(0).u32(4321).u8(3).u8(4).u8(2).u8(0));
    const s138 = await game2.waitForOpcode(S2C_OP.GAME_BOMB_PLACE);
    const r138 = new PacketReader(s138.payload, 3);
    r138.u16();
    expect(r138.u8()).toBe(0); // slot
    expect(r138.u32()).toBe(4321); // tick
    expect(r138.u32()).toBe(4 * 40 + 20); // px
    expect(r138.u32()).toBe(3 * 40 + 39); // py
    expect(r138.u8()).toBe(3); // row
    expect(r138.u8()).toBe(4); // col
    expect(r138.u8()).toBe(2); // bombStyle
    expect(r138.u8()).toBe(0); // flags
    const placedBombId = r138.u16();
    expect(placedBombId).toBeGreaterThan(0);

    // C2S 108 Move/Throw Bomb -> S2C 139
    game1.send(PacketWriter.base(C2S_OP.GAME_BOMB_MOVE_OR_PUSH, 2).u8((2 << 4) | 0).u16(placedBombId).u8(3).u8(4).u8(5).u8(4).u16(0));
    const s139 = await game2.waitForOpcode(S2C_OP.GAME_BOMB_MOVE);
    const r139 = new PacketReader(s139.payload, 3);
    r139.u16();
    expect(r139.u8()).toBe((2 << 4) | 0);
    expect(r139.u16()).toBe(placedBombId);
    expect([r139.u8(), r139.u8()]).toEqual([5, 4]);

    // C2S 109 Bomb Explode -> S2C 137
    game1.send(PacketWriter.base(C2S_OP.GAME_BOMB_EXPLODE, 2).u16(placedBombId).u8(5).u8(4).u16(0));
    const s137 = await game2.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
    const r137 = new PacketReader(s137.payload, 3);
    r137.u16();
    expect(r137.u8()).toBe(1);
    expect(r137.u16()).toBe(placedBombId);
    expect(r137.u8()).toBe(0);
    expect(r137.u32()).toBe(0);

    // C2S 110 -> S2C 140, C2S 111 -> S2C 141, C2S 112 -> S2C 142
    game1.send(PacketWriter.base(C2S_OP.GAME_BOMB_CHAIN_SYNC, 2).u8(1).u8(2).u8(3).u8(4).u8(5).u8(0));
    const s140 = await game2.waitForOpcode(S2C_OP.GAME_BOMB_CHAIN);
    const r140 = new PacketReader(s140.payload, 3);
    r140.u16();
    expect([r140.u8(), r140.u8(), r140.u8(), r140.u8(), r140.u8(), r140.u8()]).toEqual([1, 2, 3, 4, 5, 0]);

    game1.send(PacketWriter.base(C2S_OP.GAME_TRAP_OR_ITEM_TRIGGER, 2).u8(0).u8(6).u8(2));
    const s141b = await game2.waitForOpcode(S2C_OP.GAME_ITEM_PICKUP);
    const r141b = new PacketReader(s141b.payload, 3);
    r141b.u16();
    expect([r141b.u8(), r141b.u8(), r141b.u8()]).toEqual([0, 6, 2]);

    game1.send(PacketWriter.base(C2S_OP.GAME_DESTROY_TILE, 2).u8(0).u8(7).u8(8));
    const s142a = await game2.waitForOpcode(S2C_OP.GAME_TILE_DESTROY);
    const r142a = new PacketReader(s142a.payload, 3);
    r142a.u16();
    expect([r142a.u8(), r142a.u8(), r142a.u8()]).toEqual([0, 7, 8]);

    // C2S 113 -> S2C 144 (raw tail preserved + roomSlot remapped)
    game2.send(PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2).u8((3 << 4) | 0).u16(120).u16(160).u8(9));
    const s144Relay = await game1.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
    await game2.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
    const r144Relay = new PacketReader(s144Relay.payload, 3);
    r144Relay.u16();
    expect(r144Relay.u8()).toBe((3 << 4) | 1);
    expect(r144Relay.u16()).toBe(120);
    expect(r144Relay.u16()).toBe(160);
    expect(r144Relay.u8()).toBe(9);

    // C2S 120 -> S2C 145, C2S 121 -> S2C 146, C2S 123 -> S2C 154, C2S 128 no-op (must NOT emit S2C 139)
    game1.send(PacketWriter.base(C2S_OP.GAME_THROW_DART, 2).u8(0).u16(200).u16(240).u8(1).u16(7));
    const s145 = await game2.waitForOpcode(S2C_OP.GAME_THROW_DART);
    const r145 = new PacketReader(s145.payload, 3);
    r145.u16();
    expect([r145.u8(), r145.u16(), r145.u16(), r145.u8(), r145.u16()]).toEqual([0, 200, 240, 1, 7]);

    game1.send(PacketWriter.base(C2S_OP.GAME_KICK_BOMB, 2).u8(2).u8(4).u8(5));
    const s146 = await game2.waitForOpcode(S2C_OP.GAME_KICK_BOMB);
    const r146 = new PacketReader(s146.payload, 3);
    r146.u16();
    expect([r146.u8(), r146.u8(), r146.u8()]).toEqual([2, 4, 5]);

    game2.send(PacketWriter.base(C2S_OP.GAME_BUBBLE_POP_NEEDLE, 2).u8(4).u8(5).u8(3));
    const s154 = await game1.waitForOpcode(S2C_OP.GAME_BUBBLE_POP_NEEDLE);
    const r154 = new PacketReader(s154.payload, 3);
    r154.u16();
    expect([r154.u8(), r154.u8(), r154.u8()]).toEqual([4, 5, (1 << 4) | 3]);

    // C2S 128 stage checkpoint (must NOT emit S2C 139)
    game1.send(PacketWriter.base(C2S_OP.STAGE_CLEAR_CHECKPOINT, 2).u8(0).u8(4).u8(6));

    // C2S 131 -> S2C 180 (`sub_4EAC86`), C2S 134 -> S2C 171, C2S 138 -> S2C 142
    game1.send(PacketWriter.base(C2S_OP.GAME_SPAWN_DROPPED_ITEMS, 2).u8(1).u8(5).u8(10).u8(11));
    const s180 = await game2.waitForOpcode(S2C_OP.GAME_SPAWN_NEW_ITEM);
    const r180 = new PacketReader(s180.payload, 3);
    r180.u16();
    expect([r180.u8(), r180.u8(), r180.u8(), r180.u8()]).toEqual([125, 5, 10, 11]);

    game2.send(PacketWriter.base(C2S_OP.GAME_THROW_OR_DROP_ITEM, 2).u8((1 << 4) | 0).u8(4).u8(1).u8(2).u8(3).u8(4).u16(0));
    const s171 = await game1.waitForOpcode(S2C_OP.GAME_ITEM_THROW_TRANSFER);
    const r171 = new PacketReader(s171.payload, 3);
    r171.u16();
    expect([r171.u8(), r171.u8(), r171.u8(), r171.u8(), r171.u8(), r171.u8()]).toEqual([
      (1 << 4) | 1,
      4,
      1,
      2,
      3,
      4,
    ]);

    game1.send(PacketWriter.base(C2S_OP.GAME_BATCH_DESTROY_TILES, 2).u8(0).u8(1).u8(9).u8(12));
    const s142b = await game2.waitForOpcode(S2C_OP.GAME_TILE_DESTROY);
    const r142b = new PacketReader(s142b.payload, 3);
    r142b.u16();
    expect([r142b.u8(), r142b.u8(), r142b.u8()]).toEqual([0, 9, 12]);

    // C2S 113 subtype=4 can only report the sender's own victim slot -> visual S2C 144; its unverified outcome has no persistent settlement.
    sendPlayerElimination(game2, 1);
    const s144 = await game2.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
    const r144 = new PacketReader(s144.payload, 3);
    r144.u16();
    expect(r144.u8()).toBe((4 << 4) | 1);
    r144.u16();
    r144.u16();
    expect(r144.u8()).toBe(0xff);
    expect(r144.u8()).toBe(0);
    const end1 = await game1.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT);
    const end2 = await game2.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT);
    expect(end1.opcode).toBe(S2C_OP.GAME_MATCH_END_RESULT);
    expect(end2.opcode).toBe(S2C_OP.GAME_MATCH_END_RESULT);

    // Assert exact CA.exe S2C 148 wire layout (`sub_4F2F8B` + `sub_455957`, TW feat 9=1)
    const r148 = new PacketReader(end1.payload, 3);
    r148.u16();
    expect([r148.u8(), r148.u8(), r148.u8()]).toEqual([0, 0, 0]);
    const winTeam = r148.u8();
    expect(winTeam).toBe(0);
    r148.u8(); // endReason
    for (let s = 0; s < 8; s++) {
      const slotType = r148.u8();
      if (s < 2) {
        expect(slotType).toBe(1);
        const sn = r148.u32();
        const outcome = r148.u8();
        r148.skip(3); // kills, saves, deaths are three individually masked u8 fields
        const wp = r148.i32();
        const grade = r148.u8();
        const expDelta = r148.i32();
        const bar1 = r148.u16();
        const bar2 = r148.u16();
        r148.u16();
        r148.u8();
        r148.u8(); // TW feat 9
        const bonusFlags = r148.u16();
        const expBonusCheck = r148.u16();
        const lucciDelta = r148.i32();
        if (s === 0) {
          expect(sn).toBe(p1Sn);
          expect(outcome).toBe(0); // Win
          expect(wp).toBe(0);
          expect(expDelta).toBe(0); // visual outcome retained; unverified death disables competitive rewards
          expect(bonusFlags).toBe(0);
          expect(expBonusCheck).toBe(0);
          expect(lucciDelta).toBe(0);
        } else {
          expect(sn).toBe(p2Sn);
          expect(outcome).toBe(2); // Lose
          expect(wp).toBe(0);
          expect(expDelta).toBe(0);
          expect(bonusFlags).toBe(0);
          expect(expBonusCheck).toBe(0);
          expect(lucciDelta).toBe(0);
        }
        expect(grade).toBeLessThan(7);
        expect(bar1).toBe(bar2);
      } else {
        expect(slotType).toBe(0);
      }
    }
    expect([r148.u8(), r148.u8()]).toEqual([0, 0]); // niceBanner=0 per active human slot
    expect(r148.remaining).toBe(0);

    // Ensure C2S 128 did NOT spuriously emit S2C 139 during the match
    expect(game2.drainQueue().some((f) => f.opcode === S2C_OP.GAME_BOMB_MOVE)).toBe(false);

    const dbP1 = server.store.getCharacterBySn(p1Sn)!;
    const dbP2 = server.store.getCharacterBySn(p2Sn)!;
    expect([dbP1.wins, dbP1.draws, dbP1.losses, dbP1.lucci, dbP1.exp, dbP1.rank_flag]).toEqual([
      p1BeforeMatch.wins,
      p1BeforeMatch.draws,
      p1BeforeMatch.losses,
      p1BeforeMatch.lucci,
      p1BeforeMatch.exp,
      p1BeforeMatch.rank_flag,
    ]);
    expect([dbP2.wins, dbP2.draws, dbP2.losses, dbP2.lucci, dbP2.exp, dbP2.rank_flag]).toEqual([
      p2BeforeMatch.wins,
      p2BeforeMatch.draws,
      p2BeforeMatch.losses,
      p2BeforeMatch.lucci,
      p2BeforeMatch.exp,
      p2BeforeMatch.rank_flag,
    ]);
    expect(server.store.listMatchHistory(1)[0]?.id ?? null).toBe(latestMatchHistoryIdBefore);

    // 6. Test Vote-Kick Ack C2S 92 (must not alter room itemMode), Prepare Map & Title updates + Disconnect S2C 103 cleanup
    const rmBefore92 = server.rooms.listRooms().find((r) => r.roomSn === roomInfo.roomSn)!;
    const itemModeBefore92 = rmBefore92.itemMode;
    game1.send(PacketWriter.base(C2S_OP.VOTE_KICK_ACK, 2).u32(p1Sn).u8(1));

    game1.send(PacketWriter.base(C2S_OP.CHANGE_ROOM_MAP, 2).u16(12).u32(0x11)); // map change
    const s109 = await game2.waitForOpcode(S2C_OP.ROOM_MAP_CHANGE);
    expect(rmBefore92.itemMode).toBe(itemModeBefore92);
    const r109 = new PacketReader(s109.payload, 3);
    r109.u16();
    expect(r109.u16()).toBe(12);

    game1.send(PacketWriter.base(C2S_OP.CHANGE_ROOM_TITLE_OR_EXCHANGE_CHAT, 2).str("決戰沙漠"));
    const s114 = await game2.waitForOpcode(S2C_OP.ROOM_TITLE_CHANGE);
    const r114 = new PacketReader(s114.payload, 3);
    r114.u16();
    expect(r114.str()).toBe("決戰沙漠");

    // Player 2 abruptly disconnects -> Player 1 receives S2C 103 slot=1!
    game2.close();
    const s103 = await game1.waitForOpcode(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC);
    const r103 = new PacketReader(s103.payload, 3);
    r103.u16();
    expect(r103.u8()).toBe(1);
    expect(r103.u32()).toBe(p2Sn);

    // 7. Test Dedicated Shop TCP Redirect (`C2S 37 { u8 11, u32 0 } -> S2C 48`) -> Base 0(`u8 11`) -> `C2S 38 -> S2C 19 + S2C 16` -> Buy -> Equip -> Delete
    game1.send(PacketWriter.base(C2S_OP.INVITE_USER_TO_ROOM_OR_EXCHANGE, 2).u16(1).u32(p1Sn).str("player1")); // leave room first
    await game1.waitForOpcode(S2C_OP.STAGE_REDIRECT);

    game1.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0)); // CA.exe sub_529AFB request Dedicated Cash Shop
    const s48 = await game1.waitForOpcode(S2C_OP.SHOP_REDIRECT);
    const r48 = new PacketReader(s48.payload, 3);
    r48.u16();
    expect(r48.u8()).toBe(1);
    r48.u8();
    const shopToken = r48.u32();
    r48.u32(); // shop ip
    const shopPort = r48.u16();
    expect(shopPort).toBe(ports.shopPort);

    const shop1 = await SimClient.connectShop("127.0.0.1", shopPort);
    const lucciBeforeShop = server.store.getCharacterBySn(p1Sn)!.lucci;
    shop1.send(PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2).u8(2).u8(1).str("player1").u32(p1Sn).u8(0).u32(shopToken));
    const s19Shop = await shop1.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
    expect(parseS2C19Chars(s19Shop).length).toBe(1);
    const s16Shop = await shop1.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
    const r16Shop = new PacketReader(s16Shop.payload, 3);
    r16Shop.u16();
    expect(r16Shop.u8()).toBe(0); // localSlot
    r16Shop.u8();
    r16Shop.u32();
    expect(r16Shop.u32()).toBe(lucciBeforeShop); // match supplied no unverified-death reward
    await shop1.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);

    // Buy item 2001 using decompilation-derived CA.exe C2S 270 u32, u32 format (cost 2000 Lucci; S2C 199 + S2C 198 Cash + S2C 194)
    shop1.drainQueue();
    shop1.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(2001).u32(0));
    const s199Buy = await shop1.waitForOpcode(S2C_OP.SHOP_BUY_RESULT);
    const r199Buy = new PacketReader(s199Buy.payload, 3);
    r199Buy.u16();
    expect(r199Buy.u8()).toBe(0);
    r199Buy.oleDate();
    expect(r199Buy.remaining).toBe(0);

    const s198 = await shop1.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
    const r198 = new PacketReader(s198.payload, 3);
    r198.u16();
    expect(r198.u32()).toBe(10000); // Cash balance (`sub_53885C` -> `sub_5ED358`)
    expect(r198.u8()).toBe(0);

    const s194Buy = await shop1.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    const r194Buy = new PacketReader(s194Buy.payload, 3);
    r194Buy.u16();
    r194Buy.u8();
    const buyInvCnt = r194Buy.u32();
    let boughtSn = 0;
    for (let i = 0; i < buyInvCnt; i++) {
      const it = readInventoryItem(r194Buy);
      if (it.itemId === 2001) boughtSn = it.itemSn;
    }
    expect(boughtSn).toBeGreaterThan(0);

    // Equip bought item 2001 via decompilation-derived CA.exe C2S 274 (itemId OR sn -> S2C 194 only, no S2C 199!)
    shop1.send(PacketWriter.base(C2S_OP.EQUIP_OR_UNEQUIP_ITEM, 2).u8(0).u8(1).u32(2001).str("經典水球造型"));
    const equip194 = await shop1.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(equip194.opcode).toBe(S2C_OP.INVENTORY_SYNC);
    expect(server.store.getCharacterBySn(p1Sn)!.equip_1).toBe(2001);
    expect(server.store.getCharacterBySn(p1Sn)!.lucci).toBe(lucciBeforeShop - 2000);

    // Unequip via partSlot=255 + itemId -> clears equip_1 & sets partSlot=255 on wire
    shop1.send(PacketWriter.base(C2S_OP.EQUIP_OR_UNEQUIP_ITEM, 2).u8(0).u8(255).u32(2001));
    const unequip194 = await shop1.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    const rUneq = new PacketReader(unequip194.payload, 3);
    rUneq.u16();
    rUneq.u8();
    const uneqCnt = rUneq.u32();
    let saw255 = false;
    for (let i = 0; i < uneqCnt; i++) {
      const it = readInventoryItem(rUneq);
      if (it.itemId === 2001) {
        expect(it.partSlot).toBe(255);
        expect(it.equipFlag).toBe(0);
        saw255 = true;
      }
    }
    expect(saw255).toBe(true);
    expect(server.store.getCharacterBySn(p1Sn)!.equip_1).toBe(0);

    // Unequip slot 0 via partSlot=0, itemId=0 -> must clear part_slot=0 items cleanly
    shop1.send(PacketWriter.base(C2S_OP.EQUIP_OR_UNEQUIP_ITEM, 2).u8(0).u8(0).u32(boughtSn));
    await shop1.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(server.store.getInventory(p1Sn).find((it) => it.sn === boughtSn)!.part_slot).toBe(0);
    expect(server.store.getInventory(p1Sn).find((it) => it.sn === boughtSn)!.equipped).toBe(1);
    shop1.send(PacketWriter.base(C2S_OP.EQUIP_OR_UNEQUIP_ITEM, 2).u8(0).u8(0).u32(0));
    await shop1.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(server.store.getInventory(p1Sn).find((it) => it.sn === boughtSn)!.equipped).toBe(0);

    // C2S 274 accepts only `u8 u8 u32` or `u8 u8 u32 str` (native). A one-byte tail is malformed and must be
    // dropped before any side effect: the item must stay unequipped.
    shop1.send(PacketWriter.base(C2S_OP.EQUIP_OR_UNEQUIP_ITEM, 2).u8(0).u8(1).u32(boughtSn).u8(7));
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(server.store.getCharacterBySn(p1Sn)!.equip_1).toBe(0);
    expect(server.store.getInventory(p1Sn).find((it) => it.sn === boughtSn)!.equipped).toBe(0);

    // Re-equip by SN and delete by CA.exe C2S 271 (u32 itemId, u32 bagIndex -> resolves itemId or sn; replies S2C 194 only!)
    shop1.send(PacketWriter.base(C2S_OP.EQUIP_OR_UNEQUIP_ITEM, 2).u8(0).u8(1).u32(boughtSn).str("經典水球造型"));
    await shop1.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(server.store.getCharacterBySn(p1Sn)!.equip_1).toBe(2001);

    shop1.send(PacketWriter.base(C2S_OP.INVENTORY_DELETE_ITEM, 2).u32(2001).u32(0));
    const del194 = await shop1.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(del194.opcode).toBe(S2C_OP.INVENTORY_SYNC);
    expect(server.store.getInventory(p1Sn).length).toBe(1);
    expect(server.store.getCharacterBySn(p1Sn)!.equip_1).toBe(0);

    shop1.close();
    game1.close();
  });

  test("Default config: lobby shop click (C2S 37 arg 11) enters through the in-channel flow, never the separate Shop socket", async () => {
    // Regression for the 2026-12-04 report: with the old default (separate Shop TCP), the native client connected to
    // Shop TCP and sent C2S 38 with token=0, which the server rejected. The default must answer C2S 37 with S2C 261(1).
    const defaultSrv = new GameServer({
      bindHost: "127.0.0.1",
      publicIp: "127.0.0.1",
      loginPort: 0,
      gamePort: 0,
      shopPort: 0,
      guildIconPort: 0,
      udpProbePort: 0,
      udpRelayPort: 0,
      adminPort: -1,
      dbPath: ":memory:",
      seedDevelopmentData: true,
    });
    await defaultSrv.start();
    try {
      expect(defaultSrv.config.singleServerShopMode).toBe(true);
      const p = defaultSrv.ports;
      const loginInfo = await performFullLogin(p.loginPort, "player1", "pass1");
      const { client: chan } = await enterChannelClient(p.gamePort, [
        { charId: "player1", charSn: loginInfo.chars[0]!.charSn },
      ]);
      const s263 = await chan.waitForOpcode(S2C_OP.SHOP_MODE_AND_CRC);
      const r263 = new PacketReader(s263.payload, 3);
      r263.u16();
      expect(r263.u8()).toBe(1);

      chan.drainQueue();
      chan.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0));
      const reply = await chan.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      const rReply = new PacketReader(reply.payload, 3);
      expect([rReply.u16(), rReply.u8()]).toEqual([261, 1]);

      chan.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2).u8(2).u8(1).str("player1").u32(loginInfo.chars[0]!.charSn).u8(0).u32(0),
      );
      const entered = await chan.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      expect(entered.opcode).toBe(S2C_OP.SHOP_ENTER_INFO);
    } finally {
      defaultSrv.stop();
    }
  });

  test("Single-Server Shop Mode (`S2C 263 flag=1` -> `C2S 316` -> `S2C 261(1)` -> `C2S 38` -> `S2C 16` -> `C2S 270` -> `C2S 317`)", async () => {
    const singleSrv = new GameServer({
      bindHost: "127.0.0.1",
      publicIp: "127.0.0.1",
      loginPort: 0,
      gamePort: 0,
      shopPort: 0,
      guildIconPort: 0,
      udpProbePort: 0,
      udpRelayPort: 0,
      adminPort: -1,
      dbPath: ":memory:",
      seedDevelopmentData: true,
      singleServerShopMode: true,
    });
    await singleSrv.start();
    try {
      const p = singleSrv.ports;
      const loginInfo = await performFullLogin(p.loginPort, "player1", "pass1");
      const { client: chan } = await enterChannelClient(p.gamePort, [
        { charId: "player1", charSn: loginInfo.chars[0]!.charSn },
      ]);
      const s263 = await chan.waitForOpcode(S2C_OP.SHOP_MODE_AND_CRC);
      const r263 = new PacketReader(s263.payload, 3);
      r263.u16();
      expect(r263.u8()).toBe(1); // singleServerShopMode == true

      chan.drainQueue();
      chan.send(PacketWriter.base(C2S_OP.SINGLE_SERVER_ENTER_SHOP, 2).u8(0)); // CA.exe sub_529AFB single-server Shop check
      const s261 = await chan.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      const r261 = new PacketReader(s261.payload, 3);
      expect([r261.u16(), r261.u8()]).toEqual([261, 1]);

      chan.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2).u8(2).u8(1).str("player1").u32(loginInfo.chars[0]!.charSn).u8(0).u32(0),
      );
      const s16 = await chan.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      const r16 = new PacketReader(s16.payload, 3);
      r16.u16();
      expect(r16.u8()).toBe(0); // localSlot
      await chan.waitForOpcode(S2C_OP.SHOP_CATALOG_FXSTOCK);
      await chan.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);

      // Buy cash item 2003 (100 Cash) inline on Primary TCP -> S2C 199(0) + S2C 198(9900) + S2C 194
      chan.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(2003).u32(0));
      const s199Cash = await chan.waitForOpcode(S2C_OP.SHOP_BUY_RESULT);
      const r199Cash = new PacketReader(s199Cash.payload, 3);
      r199Cash.u16();
      expect(r199Cash.u8()).toBe(0);
      const s198Cash = await chan.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
      const r198Cash = new PacketReader(s198Cash.payload, 3);
      r198Cash.u16();
      expect(r198Cash.u32()).toBe(9900);
      await chan.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(singleSrv.store.getAccountById(singleSrv.store.getCharacterBySn(loginInfo.chars[0]!.charSn)!.account_id)!.cash).toBe(9900);

      // Exit back to Lobby (`C2S 317(0)` -> `S2C 99(11)`)
      chan.send(PacketWriter.base(C2S_OP.LEAVE_SHOP, 2).u8(0));
      const exit99 = await chan.waitForOpcode(S2C_OP.STAGE_REDIRECT);
      const rExit = new PacketReader(exit99.payload, 3);
      rExit.u16();
      expect(rExit.u16()).toBe(11);

      // In-Room Single-Server Shop (`C2S 75` -> `C2S 98(1)` -> `C2S 316(0)` -> `S2C 261(1)` -> `C2S 38` -> `S2C 16` -> `C2S 317(0)` -> `S2C 99(12)` -> `C2S 82`)
      chan.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("單服商店房").str("").u8(0).u8(1).u8(1).u8(0).u32(0));
      const s79Room = await chan.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
      const r79Room = new PacketReader(s79Room.payload, 3);
      r79Room.u16();
      expect(r79Room.u8()).toBe(0);
      const shopRoomIdx = r79Room.u16();
      const shopRoomSn = r79Room.u32();

      chan.drainQueue();
      chan.send(PacketWriter.base(C2S_OP.STAGE_SLOT_HOLD_FLAG, 2).u8(1));
      chan.send(PacketWriter.base(C2S_OP.SINGLE_SERVER_ENTER_SHOP, 2).u8(0));
      await chan.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      chan.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2).u8(2).u8(1).str("player1").u32(loginInfo.chars[0]!.charSn).u8(0).u32(0),
      );
      await chan.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);

      chan.drainQueue();
      chan.send(PacketWriter.base(C2S_OP.LEAVE_SHOP, 2).u8(0));
      const s99RoomExit = await chan.waitForOpcode(S2C_OP.STAGE_REDIRECT);
      const r99RoomExit = new PacketReader(s99RoomExit.payload, 3);
      expect([r99RoomExit.u16(), r99RoomExit.u16()]).toEqual([99, 12]);
      chan.send(PacketWriter.base(C2S_OP.RETURN_FROM_SHOP_OR_MARKET, 2).u16(shopRoomIdx).u32(shopRoomSn));
      const s102Returned = await chan.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);
      expect(s102Returned.opcode).toBe(S2C_OP.ROOM_SLOT_JOIN);
      const s109Returned = await chan.waitForOpcode(S2C_OP.ROOM_MAP_CHANGE);
      expect(s109Returned.opcode).toBe(S2C_OP.ROOM_MAP_CHANGE);
      chan.close();
    } finally {
      singleSrv.stop();
    }
  });

  test("UDP NAT Probe (00 05 -> 00 02) & MTUDP Relay", async () => {
    const ports = server.ports;

    // 1. NAT Probe test
    let probeSock: { close: () => void } | null = null;
    const probeReply = await new Promise<Uint8Array>(async (resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("UDP probe timeout")), 3000);
      const sock = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_s, buf) {
            clearTimeout(timer);
            resolve(Uint8Array.from(buf));
          },
        },
      });
      probeSock = sock;
      sock.send(encodeMtudpFrames([MTUDP_PROBE_REQUEST]), ports.udpProbePort, "127.0.0.1");
    });
    (probeSock as { close: () => void } | null)?.close();

    const frames = decodeMtudpFrames(probeReply);
    expect(frames.length).toBe(1);
    expect(frames[0]).toEqual(MTUDP_PROBE_RESPONSE);

    // 2. Relay Ping/Keepalive test
    let relaySock: { close: () => void } | null = null;
    const relayAck = await new Promise<Uint8Array>(async (resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("UDP relay timeout")), 3000);
      const sock = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_s, buf) {
            clearTimeout(timer);
            resolve(Uint8Array.from(buf));
          },
        },
      });
      relaySock = sock;
      sock.send(encodeMtudpFrames([new Uint8Array([0x04])]), ports.udpRelayPort, "127.0.0.1");
    });
    (relaySock as { close: () => void } | null)?.close();

    const ackFrames = decodeMtudpFrames(relayAck);
    expect(ackFrames.length).toBe(1);
    expect(ackFrames[0]).toEqual(new Uint8Array([0x04]));

    // Datagram frame-count guard keeps the valid prefix (default 64 frames) and ignores the excess
    // frame, matching CA.exe's prefix-decoding behavior; exactly 64 keepalive replies are expected.
    let floodReplies = 0;
    const floodSock = await Bun.udpSocket({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        data(_socket, buf) {
          floodReplies += decodeMtudpFrames(buf).length;
        },
      },
    });
    try {
      floodSock.send(
        encodeMtudpFrames(Array.from({ length: 65 }, () => new Uint8Array([0x04]))),
        ports.udpRelayPort,
        "127.0.0.1",
      );
      await Bun.sleep(30);
      expect(floodReplies).toBe(64);
    } finally {
      floodSock.close();
    }
  });

  test("CA.exe Decompilation-Derived Protocol Regression: Populated fxstock.ini, Duplicate Login Kick, 2P Mode, Invite, Friends, Cart/Gift/EquipSync & In-Game Relays", async () => {
    const ports = server.ports;

    // 1. Verify S2C 53 serves filterstr.ssd, while Shop C2S 276 -> S2C 193 serves populated fxstock.ini and C2S 278 -> S2C 200 serves stringtable.ini
    const c1Login = await SimClient.connect("127.0.0.1", ports.loginPort);
    c1Login.send(PacketWriter.base(C2S_OP.BOOT_RESOURCE_CRC_CHECK, 2).u32(0).u32(0).u32(0).u32(0));
    await c1Login.waitForOpcode(S2C_OP.DYN_IMG_RESOURCE_SYNC);
    await c1Login.waitForOpcode(S2C_OP.SYS_STRINGS_RESOURCE_SYNC);
    await c1Login.waitForOpcode(S2C_OP.MULTISVR_RESOURCE_SYNC);
    const s53 = await c1Login.waitForOpcode(S2C_OP.CURSE_FILTER_RESOURCE_SYNC);
    const r53 = new PacketReader(s53.payload, 3);
    r53.u16();
    expect(r53.u8()).toBe(1);
    expect(readCurseFilterSmartStream(r53.smartStream()).length).toBe(30);
    c1Login.close();

    // 2. Authenticate 2P shared-keyboard account (`cnt = 2`) and verify C2S 276 -> S2C 193 & C2S 278 -> S2C 200
    const l2p = await performFullLogin(ports.loginPort, "duo_user", "pass1234", 2, "duo_p2", "pass1234");
    expect(l2p.chars.length).toBe(2);

    const { client: c1Game, s19 } = await enterChannelClient(
      ports.gamePort,
      l2p.chars.map((c) => ({ charId: c.charId, charSn: c.charSn })),
    );
    expect(parseS2C19Chars(s19).length).toBe(2); // 2 local chars returned in S2C 19!
    await c1Game.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    await c1Game.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

    c1Game.send(PacketWriter.base(C2S_OP.REQUEST_SHOP_CATALOG_FXSTOCK, 2));
    const s193 = await c1Game.waitForOpcode(S2C_OP.SHOP_CATALOG_FXSTOCK);
    const r193 = new PacketReader(s193.payload, 3);
    r193.u16();
    const catalogEntries = readShopCatalogSmartStream(r193.smartStream());
    expect(catalogEntries.length).toBeGreaterThanOrEqual(4);
    // Round 69: the non-Fx seed placeholders are hidden from the catalog; every listed row is an Fx item (id >= 20000).
    expect(catalogEntries.some((x) => x.itemId === 2001)).toBe(false);
    expect(catalogEntries.every((x) => x.itemId >= 20000 && x.priceLucci > 0)).toBe(true);

    c1Game.send(PacketWriter.base(C2S_OP.REQUEST_STRING_TABLE, 2));
    const s200 = await c1Game.waitForOpcode(S2C_OP.STRING_TABLE_SYNC);
    const r200 = new PacketReader(s200.payload, 3);
    r200.u16();
    expect(readStringTableSmartStream(r200.smartStream()).length).toBe(114);

    // 3. Test Duplicate Login Kick (`S2C 4 code=3` -> `C2S 10` kicks old session & completes login)
    const dupLogin = await SimClient.connect("127.0.0.1", ports.loginPort);
    dupLogin.send(
      PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
        .u8(1)
        .encStr("duo_user", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
        .encStr("pass1234", SOCKET_CONSTANTS.ENC_STR_KEY_PW).buffer(new Uint8Array(16)).u32(0),
    );
    const s4Dup = await dupLogin.waitForOpcode(S2C_OP.LOGIN_RESULT);
    const r4Dup = new PacketReader(s4Dup.payload, 3);
    r4Dup.u16();
    expect(r4Dup.u8()).toBe(LOGIN_RESULT.ALREADY_LOGGED_IN); // err=2 ErrLoginAlready -> triggers C2S 10 in CA.exe!

    dupLogin.send(PacketWriter.base(C2S_OP.FORCE_KICK_DUPLICATE_LOGIN, 2)); // Force kick old session
    const s4Forced = await dupLogin.waitForOpcode(S2C_OP.LOGIN_RESULT);
    expect(parseS2C4Success(s4Forced).length).toBe(1);
    dupLogin.send(PacketWriter.base(C2S_OP.CLIENT_CHECKSUM_REPORT, 2).u32(0));
    await dupLogin.waitForOpcode(S2C_OP.CHANNEL_LIST_SYNC);
    dupLogin.close();
    c1Game.close();

    // 4. Fresh two clients test Friend Add (`C2S 68`), Room Invite (`C2S 84 -> S2C 25`), Shop Cart (`C2S 288`), Gift (`C2S 279`), Multi-Equip (`C2S 273`) & In-Game (`C2S 126 -> S2C 157`, `C2S 135`)
    const lA = await performFullLogin(ports.loginPort, "alpha99", "pw99");
    const lB = await performFullLogin(ports.loginPort, "beta99", "pw99");

    const { client: gameA } = await enterChannelClient(ports.gamePort, [
      { charId: "alpha99", charSn: lA.chars[0]!.charSn },
    ]);
    await gameA.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

    const { client: gameB } = await enterChannelClient(ports.gamePort, [
      { charId: "beta99", charSn: lB.chars[0]!.charSn },
    ]);
    await gameB.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

    // Find User (`C2S 68 -> S2C 71`) is lookup-only; Friend List (`C2S 80 -> S2C 66`) queries store friends
    gameA.drainQueue();
    gameA.send(PacketWriter.base(C2S_OP.FIND_USER, 2).str("beta99"));
    const s71 = await gameA.waitForOpcode(S2C_OP.FIND_USER_RESULT);
    const r71 = new PacketReader(s71.payload, 3);
    expect([r71.u16(), r71.u8(), r71.str()]).toEqual([S2C_OP.FIND_USER_RESULT, 1, "beta99"]);
    expect(server.store.getFriends(lA.chars[0]!.charSn).length).toBe(0);
    expect(gameA.drainQueue().some((f) => f.opcode === S2C_OP.FRIEND_OR_GUILD_USER_LIST)).toBe(false);

    server.store.addFriend(lA.chars[0]!.charSn, "beta99");
    gameA.send(PacketWriter.base(C2S_OP.REQUEST_FRIEND_OR_GUILD_LIST, 2).u16(0));
    const s66 = await gameA.waitForOpcode(S2C_OP.FRIEND_OR_GUILD_USER_LIST);
    const r66 = new PacketReader(s66.payload, 3);
    r66.u16();
    r66.u16();
    expect(r66.u8()).toBe(1);
    expect(r66.str()).toBe("beta99");

    // Cart Buy (`C2S 288`): buy item 2001 (3500 Lucci) + item 3001 (45 Cash)
    gameA.send(
      PacketWriter.base(C2S_OP.SHOP_CART_CHECKOUT_SAVE_FXITEM, 2)
        .u32(0)
        .u32(2)
        .u32(2001).u32(1).u32(3500)
        .u32(3001).u32(2).u32(45),
    );
    const s204Cart = await gameA.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
    const r204Cart = new PacketReader(s204Cart.payload, 3);
    r204Cart.u16();
    expect(r204Cart.u8()).toBe(1);
    expect(r204Cart.u32()).toBe(2);
    const invAfterCart = await gameA.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(invAfterCart.opcode).toBe(S2C_OP.INVENTORY_SYNC);

    // Gift item 2001 from alpha99 to beta99 (`C2S 279` -> `S2C 238` + `S2C 198`)
    gameA.send(PacketWriter.base(C2S_OP.SHOP_GIFT_OR_PRESENT_ITEM, 2).u32(2001).str("beta99").str("送給你！").u8(1));
    const gift238 = await gameA.waitForOpcode(S2C_OP.SHOP_PRESENT_RESULT);
    const rGift238 = new PacketReader(gift238.payload, 3);
    rGift238.u16();
    expect(rGift238.str()).toBe("送給你！");
    expect(rGift238.u32()).toBe(2001);
    rGift238.oleDate();
    expect(rGift238.u8()).toBe(0);
    rGift238.oleDate();
    expect(rGift238.remaining).toBe(0);
    await gameA.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
    const giftInvB = await gameB.waitForOpcode(S2C_OP.INVENTORY_SYNC); // B receives live inventory push!
    expect(giftInvB.opcode).toBe(S2C_OP.INVENTORY_SYNC);
    const memosB = server.store.getMemos("beta99");
    expect(memosB.length).toBe(1);
    expect(memosB[0]!.body).toContain("送給你！");

    // Multi-equip sync (`C2S 273`): equip purchased item 2001 on slot 2 (replies S2C 194 only!)
    const alphaInv = server.store.getInventory(server.store.getCharacterByCharId("alpha99")!.sn);
    const hatItem = alphaInv.find((it) => it.item_id === 2001)!;
    gameA.drainQueue();
    gameA.send(PacketWriter.base(C2S_OP.EQUIP_BATCH_SYNC, 2).u8(1).u8(0).u16(1).u8(2).u32(hatItem.sn));
    await gameA.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(server.store.getCharacterByCharId("alpha99")!.equip_2).toBe(2001);

    // Create Room -> Invite beta99 (`C2S 21 -> S2C 25`) + Room Settings (`C2S 84 -> S2C 93 + S2C 84`) -> beta99 joins (`C2S 79`)
    gameA.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).u8(1).str("邀請測試房").str("").u8(0).u8(0));
    const s79A = await gameA.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
    const r79A = new PacketReader(s79A.payload, 3);
    r79A.u16();
    r79A.u8();
    const invRoomIdx = r79A.u16();
    const invRoomSn = r79A.u32();
    gameA.send(PacketWriter.base(C2S_OP.INVITE_USER_TO_ROOM_OR_EXCHANGE, 2).u16(invRoomIdx).u32(invRoomSn).str("beta99"));
    const s25 = await gameB.waitForOpcode(S2C_OP.ROOM_INVITE_RECEIVED);
    const r25 = new PacketReader(s25.payload, 3);
    r25.u16();
    r25.u16();
    r25.u32();
    expect(r25.str()).toBe("alpha99");
    expect(r25.str()).toBe(""); // unconditional empty password string (`sub_4C7D37`, non-exchange channel omits inviteKind/chIdx)
    expect(r25.remaining).toBe(0);

    // Room settings change (`C2S 84 -> S2C 93` in room + `S2C 84` in lobby)
    gameB.drainQueue();
    gameA.send(PacketWriter.base(C2S_OP.UPDATE_ROOM_SETTINGS, 2).str("改名測試房").str("").u8(0).u8(6));
    const s93 = await gameA.waitForOpcode(S2C_OP.ROOM_INFO_CHANGED);
    const r93 = new PacketReader(s93.payload, 3);
    expect([r93.u16(), r93.str(), r93.str(), r93.u8(), r93.u8()]).toEqual([93, "改名測試房", "", 0, 6]);
    const s84Lobby = await gameB.waitForOpcode(S2C_OP.LOBBY_ROOM_UPDATED);
    expect(s84Lobby.opcode).toBe(S2C_OP.LOBBY_ROOM_UPDATED);

    gameB.send(PacketWriter.base(C2S_OP.FOLLOW_USER_INTO_ROOM, 2).str("alpha99").u8(0).u8(1).u8(0).u8(0).u32(0));
    await gameB.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
    gameB.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
    await gameA.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
    gameA.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
    await gameA.waitForOpcode(S2C_OP.GAME_START_MATCH);
    await gameB.waitForOpcode(S2C_OP.GAME_START_MATCH);

    // Sudden Death tick (`C2S 126 -> S2C 157`) & C2S 135 does NOT send S2C 168 FreezeTime
    gameA.send(PacketWriter.base(C2S_OP.GAME_SUDDEN_DEATH_STAGE, 2).u8(3));
    const s157 = await gameB.waitForOpcode(S2C_OP.GAME_SUDDEN_DEATH_STAGE);
    const r157 = new PacketReader(s157.payload, 3);
    r157.u16();
    expect(r157.u8()).toBe(3);

    gameA.send(PacketWriter.base(C2S_OP.GAME_LATENCY_TIMING_SYNC, 2).u32(101).u32(202).u32(303).u32(0).u32(0));
    await Bun.sleep(40);
    expect(gameA.drainQueue().some((f) => f.opcode === S2C_OP.GAME_LATENCY_FREEZE_WARN)).toBe(false);

    // 5. Couple System (`C2S 304 -> S2C 251 -> C2S 305 -> S2C 252 -> C2S 306 -> S2C 254`)
    gameA.send(PacketWriter.base(C2S_OP.INVITE_USER_TO_ROOM_OR_EXCHANGE, 2).u16(1).u32(0).str("alpha99"));
    gameB.send(PacketWriter.base(C2S_OP.INVITE_USER_TO_ROOM_OR_EXCHANGE, 2).u16(1).u32(0).str("beta99"));
    await gameA.waitForOpcode(S2C_OP.STAGE_REDIRECT);
    await gameB.waitForOpcode(S2C_OP.STAGE_REDIRECT);

    gameA.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSE, 2).u8(0).str("beta99").str("一起組情侶吧！"));
    const s251 = await gameB.waitForOpcode(S2C_OP.COUPLE_PROPOSAL_RECEIVED);
    const r251 = new PacketReader(s251.payload, 3);
    r251.u16();
    expect(r251.u8()).toBe(0);
    expect(r251.str()).toBe("alpha99");
    expect(r251.str()).toBe("一起組情侶吧！");

    gameB.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSAL_REPLY, 2).u8(0).u8(1));
    const s252A = await gameA.waitForOpcode(S2C_OP.COUPLE_RESULT);
    const s252B = await gameB.waitForOpcode(S2C_OP.COUPLE_RESULT);
    const r252B = new PacketReader(s252B.payload, 3);
    r252B.u16();
    expect(r252B.u8()).toBe(0);
    expect(r252B.u8()).toBe(12); // accepted
    expect(r252B.str()).toBe("alpha99");
    expect(s252A.opcode).toBe(S2C_OP.COUPLE_RESULT);
    expect(server.store.getCouple(server.store.getCharacterByCharId("alpha99")!.sn)?.partner_char_id).toBe("beta99");

    // Verify C2S 302 -> S2C 250 coupled sync matches TW `sub_5BBF91` (feat 30=true)
    gameA.send(PacketWriter.base(C2S_OP.COUPLE_PAGE_SYNC_ACK, 2));
    const s250 = await gameA.waitForOpcode(S2C_OP.COUPLE_STATE_SYNC);
    const r250 = new PacketReader(s250.payload, 3);
    expect(r250.u16()).toBe(250);
    expect(r250.u8()).toBe(1);
    expect(r250.u8()).toBe(1);
    expect(r250.u8()).toBe(1);
    expect(r250.str()).toBe("beta99");
    expect(r250.u16()).toBe(0);
    expect(r250.remaining).toBe(0);

    gameA.send(PacketWriter.base(C2S_OP.COUPLE_DIVORCE, 2).u8(0));
    await gameA.waitForOpcode(S2C_OP.COUPLE_DIVORCE_NOTICE);
    await gameB.waitForOpcode(S2C_OP.COUPLE_DIVORCE_NOTICE);
    expect(server.store.getCouple(server.store.getCharacterByCharId("alpha99")!.sn)).toBeNull();

    // 6. Ambiguous C2S 322 must not broadcast a native Nexon Club secret; native speaker is C2S 72.
    gameA.drainQueue();
    gameB.drainQueue();
    gameA.send(
      PacketWriter.base(C2S_OP.NEXON_CLUB_OR_COMPAT_SPEAKER, 2)
        .str("alpha99")
        .str("P44-native-club-code-canary"),
    );
    await Bun.sleep(25);
    expect(
      gameB.drainQueue().some(
        (frame) => frame.opcode === S2C_OP.CHAT_MESSAGE || frame.opcode === S2C_OP.SPEAKER_BANNER,
      ),
    ).toBe(false);

    const alphaCharacter = server.store.getCharacterByCharId("alpha99")!;
    server.store.upsertShopItem({
      item_id: 59044,
      name: "P44TestSpeaker",
      slot_type: 15,
      part_slot: 2,
      price_lucci: 0,
      price_cash: 0,
      period_days: 30,
      qty: 1,
    });
    server.store.grantItemToChar(alphaCharacter.sn, 59044, 1, 30);
    gameA.send(PacketWriter.base(C2S_OP.SPEAKER_MEGAPHONE_SEND, 2).u8(0).u8(2).str("大家安安！"));
    const s77Speaker = await gameB.waitForOpcode(S2C_OP.SPEAKER_BANNER);
    const r77Speaker = new PacketReader(s77Speaker.payload, 3);
    r77Speaker.u16();
    expect(r77Speaker.u8()).toBe(2);
    expect(r77Speaker.str()).toContain("大家安安！");

    gameA.send(PacketWriter.base(C2S_OP.REDEEM_COUPON, 2).str("BNBTW2026").str(""));
    const s204Coupon = await gameA.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
    const r204C = new PacketReader(s204Coupon.payload, 3);
    r204C.u16();
    expect(r204C.u8()).toBe(1);
    await gameA.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
    await gameA.waitForOpcode(S2C_OP.INVENTORY_SYNC);

    // Invalid coupon code -> S2C 204 code=0xFF, Coupon Gift to unknown user -> S2C 204(7), Coupon Gift to beta99 -> S2C 204(1)
    gameA.send(PacketWriter.base(C2S_OP.REDEEM_COUPON, 2).str("INVALID_CODE").str(""));
    const s204Err = await gameA.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
    const r204Err = new PacketReader(s204Err.payload, 3);
    r204Err.u16();
    expect([7, 99, 0xff]).toContain(r204Err.u8());

    gameA.send(PacketWriter.base(C2S_OP.REDEEM_COUPON, 2).str("BNBTW2026").str("noSuchGiftUser"));
    const s204NoTarget = await gameA.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
    const r204NoTarget = new PacketReader(s204NoTarget.payload, 3);
    expect([r204NoTarget.u16(), r204NoTarget.u8()]).toEqual([204, 7]);

    gameB.drainQueue();
    gameA.send(PacketWriter.base(C2S_OP.REDEEM_COUPON, 2).str("BNBTW2026").str("beta99"));
    const s204GiftOk = await gameA.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
    const r204GiftOk = new PacketReader(s204GiftOk.payload, 3);
    expect([r204GiftOk.u16(), r204GiftOk.u8()]).toEqual([204, 1]);
    await gameB.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(server.store.getCharacterByCharId("beta99")!.lucci).toBeGreaterThan(100000);

    // Cash -> Lucci Exchange (`C2S 329`: 10 Cash -> +1000 Lucci; S2C 198 reports Cash!)
    gameA.drainQueue();
    const cashBeforeEx = server.store.getAccountById(server.store.getCharacterByCharId("alpha99")!.account_id)!.cash;
    const lucciBeforeEx = server.store.getCharacterByCharId("alpha99")!.lucci;

    // An invalid explicit local slot must fail closed rather than silently charging Cash to credit slot 0.
    gameA.send(PacketWriter.base(C2S_OP.EXCHANGE_CASH_TO_LUCCI, 2).u8(0xff).u32(10));
    const s198InvalidSlot = new PacketReader((await gameA.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE)).payload, 3);
    s198InvalidSlot.u16();
    expect([s198InvalidSlot.u32(), s198InvalidSlot.u8()]).toEqual([cashBeforeEx, 1]);
    const s276InvalidSlot = new PacketReader((await gameA.waitForOpcode(S2C_OP.EXCHANGE_LUCCI_RESULT)).payload, 3);
    expect([
      s276InvalidSlot.u16(),
      s276InvalidSlot.u16(),
      s276InvalidSlot.u32(),
      s276InvalidSlot.u32(),
      s276InvalidSlot.remaining,
    ]).toEqual([
      S2C_OP.EXCHANGE_LUCCI_RESULT,
      EXCHANGE_LUCCI_STATUS.ERROR,
      lucciBeforeEx,
      0,
      0,
    ]);
    expect(server.store.getCharacterByCharId("alpha99")!.lucci).toBe(lucciBeforeEx);
    gameA.drainQueue();

    gameA.send(PacketWriter.base(C2S_OP.EXCHANGE_CASH_TO_LUCCI, 2).u8(0).u32(10));
    const s198Ex = await gameA.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
    const r198Ex = new PacketReader(s198Ex.payload, 3);
    r198Ex.u16();
    expect(r198Ex.u32()).toBe(cashBeforeEx - 10);
    expect(server.store.getCharacterByCharId("alpha99")!.lucci).toBe(lucciBeforeEx + 1000);
    expect(server.store.getAccountById(server.store.getCharacterByCharId("alpha99")!.account_id)!.cash).toBe(cashBeforeEx - 10);

    // 7. Embedded HTTP Admin Console & Live GM REST API
    gameB.drainQueue();
    expect(ports.adminPort).not.toBeNull();
    const adminBase = `http://127.0.0.1:${ports.adminPort}`;
    const dashHtml = await fetch(adminBase).then((r) => r.text());
    expect(dashHtml).toContain("BnB TW v22");

    const secretSsnMarker = "AUDIT-SSN-DO-NOT-EXPOSE-4F91";
    const secretEmailMarker = "audit-private-9a20@example.invalid";
    server.store.db
      .prepare("UPDATE accounts SET ssn = ?, email = ? WHERE username = ?")
      .run(secretSsnMarker, secretEmailMarker, "alpha99");
    const statsResponse = await fetch(`${adminBase}/api/stats`);
    const statsBody = await statsResponse.text();
    expect(statsBody).not.toContain(secretSsnMarker);
    expect(statsBody).not.toContain(secretEmailMarker);
    expect(statsBody).not.toContain("password_hash");
    const stats = JSON.parse(statsBody) as {
      onlineCount: number;
      recentMatches: Array<{ id: number }>;
      coupons: Array<{ code: string }>;
    };
    expect(stats.onlineCount).toBeGreaterThanOrEqual(2);
    expect(stats.recentMatches).toEqual([]); // unverified client death is omitted from persistent match history
    expect(stats.coupons.some((c) => c.code === "BNBTW2026")).toBe(true);

    // Live GM Grant via Admin API -> player receives real-time TCP push (S2C 198/194)
    const grantRes = await fetch(`${adminBase}/api/grant`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ charId: "beta99", deltaLucci: 5000, deltaCash: 250, itemId: 2002 }),
    });
    expect(grantRes.status).toBe(200);
    const live198 = await gameB.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
    expect(live198.opcode).toBe(S2C_OP.CASH_BALANCE_UPDATE);
    await gameB.waitForOpcode(S2C_OP.INVENTORY_SYNC);

    // Live Shop Item Hot-Reload -> updates fxstock.ini SmartStream immediately!
    await fetch(`${adminBase}/api/shop`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        item_id: 2099,
        name: "傳說皇冠",
        slot_type: 2,
        part_slot: 2,
        price_lucci: 8888,
        price_cash: 0,
        period_days: 30,
        qty: 1,
      }),
    });
    gameA.send(PacketWriter.base(C2S_OP.REQUEST_SHOP_CATALOG_FXSTOCK, 2));
    const s193Live = await gameA.waitForOpcode(S2C_OP.SHOP_CATALOG_FXSTOCK);
    const r193Live = new PacketReader(s193Live.payload, 3);
    r193Live.u16();
    const sLen = r193Live.u32();
    const hotEntries = readShopCatalogSmartStream(r193Live.buffer(sLen));
    expect(hotEntries.some((x) => x.itemId === 2099 && x.name === "傳說皇冠")).toBe(true);

    // Live Broadcast via Admin API -> all online clients receive S2C 49 (`sub_4ABB7B` chat-box system line)!
    await fetch(`${adminBase}/api/broadcast`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: "伺服器活動開始！", style: "system" }),
    });
    const bcA = await gameA.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
    const rBcA = new PacketReader(bcA.payload, 3);
    rBcA.u16();
    expect(rBcA.str()).toContain("伺服器活動開始！");

    // 8. Magic Basket Pool (`C2S 313 -> S2C 258`), Gachapon Spin (`C2S 307`), Tutorial (`C2S 98`), Guild Sync (`POST /api/guilds -> S2C 256`), & Lobby Click Join (`C2S 67`)
    gameA.send(PacketWriter.base(C2S_OP.MAGIC_BASKET_QUERY_POOL, 2));
    const s258 = await gameA.waitForOpcode(S2C_OP.MAGIC_BASKET_POOL);
    const r258 = new PacketReader(s258.payload, 3);
    r258.u16();
    expect(r258.u32()).toBe(5);

    gameA.drainQueue();
    const invCntBeforeGacha = server.store.getInventory(server.store.getCharacterByCharId("alpha99")!.sn).length;
    gameA.send(PacketWriter.base(C2S_OP.GACHAPON_SPIN, 2).u32(1));
    const s255 = await gameA.waitForOpcode(S2C_OP.GACHAPON_RESULT);
    const r255 = new PacketReader(s255.payload, 3);
    r255.u16();
    expect(r255.u8()).toBe(1);
    r255.u32(); // coinSn
    r255.str(); // msg
    expect(readSingleShopItemSmartStream(r255.smartStream()).itemId).toBeGreaterThan(0);
    await gameA.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(server.store.getInventory(server.store.getCharacterByCharId("alpha99")!.sn).length).toBeGreaterThanOrEqual(invCntBeforeGacha);

    gameA.drainQueue();
    const lucciBefore98 = server.store.getCharacterByCharId("alpha99")!.lucci;
    gameA.send(PacketWriter.base(C2S_OP.STAGE_SLOT_HOLD_FLAG, 2).u8(1));
    await Bun.sleep(20);
    expect(server.store.getCharacterByCharId("alpha99")!.lucci).toBe(lucciBefore98); // C2S 98 (`sub_4B8E1D`) must NOT award free +500 Lucci!
    expect(gameA.drainQueue().some((f) => f.opcode === S2C_OP.CASH_BALANCE_UPDATE)).toBe(false);

    // Create & Assign Guild via Admin REST API -> live S2C 256 (`sub_4A527F` PlayerPacket) + S2C 65 push!
    const gRes = await fetch(`${adminBase}/api/guilds`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "爆爆戰隊", charId: "alpha99" }),
    });
    expect(gRes.status).toBe(200);
    const s256 = await gameA.waitForOpcode(S2C_OP.LOCAL_USER_GUILD_SYNC);
    const r256 = new PacketReader(s256.payload, 3);
    r256.u16();
    expect(r256.u8()).toBe(1);
    expect(readPlayerPacket(r256).charId).toBe("alpha99");
    expect(r256.u32()).toBeGreaterThan(0); // guildId
    expect(r256.u8()).toBe(0);
    expect(r256.remaining).toBe(0);
    const s65Admin = await gameA.waitForOpcode(S2C_OP.GUILD_ICON_META);
    const r65Admin = new PacketReader(s65Admin.payload, 3);
    r65Admin.u16();
    r65Admin.u32();
    expect(r65Admin.str()).toBe("爆爆戰隊");

    // Lobby room detail query (`C2S 67 -> S2C 83`) + room join (`C2S 76 -> S2C 80`)
    gameA.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).u8(0).str("點擊進房測試").u8(0));
    const s79Click = await gameA.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
    const r79Click = new PacketReader(s79Click.payload, 3);
    r79Click.u16();
    expect(r79Click.u8()).toBe(0);
    const clickIdx = r79Click.u16();
    const clickSn = r79Click.u32();

    gameB.drainQueue();
    gameB.send(PacketWriter.base(C2S_OP.QUERY_ROOM_DETAIL, 2).u16(clickIdx).u32(clickSn));
    const s83Click = await gameB.waitForOpcode(S2C_OP.LOBBY_ROOM_DETAIL);
    const r83Click = new PacketReader(s83Click.payload, 3);
    expect([r83Click.u16(), r83Click.u8(), r83Click.u8()]).toEqual([83, 1, 1]); // valid=1, slot0 occupied=1
    r83Click.u8(); // charId
    expect(r83Click.str()).toBe("alpha99");

    gameB.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(clickIdx).u32(clickSn).u8(0).u8(1).u8(1));
    const s80Click = await gameB.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
    const r80Click = new PacketReader(s80Click.payload, 3);
    r80Click.u16();
    expect(r80Click.u8()).toBe(0);

    // 9. Social refresh (`C2S 296 / 311`), native Whisper (`C2S 20`), Ban/Unban (`POST /api/ban`), Kick (`POST /api/kick`)
    gameA.drainQueue();
    gameB.drainQueue();
    gameA.send(PacketWriter.base(C2S_OP.REFRESH_LOBBY_SOCIAL_LISTS, 2));
    await gameA.waitForOpcode(S2C_OP.FRIEND_OR_GUILD_USER_LIST);
    await gameA.waitForOpcode(S2C_OP.ONLINE_USER_LIST);

    gameA.send(PacketWriter.base(C2S_OP.WHISPER_CHAT, 2).str("beta99").str("悄悄話測試"));
    const s23W = await gameB.waitForOpcode(S2C_OP.WHISPER_MESSAGE);
    const r23W = new PacketReader(s23W.payload, 3);
    r23W.u16();
    expect(r23W.str()).toContain("悄悄話測試");

    // Ban beta99 -> disconnected immediately, subsequent login fails with code 4 (Banned + OLE date), unban -> login succeeds!
    const banRes = await fetch(`${adminBase}/api/ban`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "beta99", minutes: 60 }),
    });
    expect(banRes.status).toBe(200);
    await Bun.sleep(40);
    expect(gameB.closed).toBe(true);

    const bannedLogin = await SimClient.connect("127.0.0.1", ports.loginPort);
    bannedLogin.send(PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2).u8(1).encStr("beta99", SOCKET_CONSTANTS.ENC_STR_KEY_ID).encStr("pw99", SOCKET_CONSTANTS.ENC_STR_KEY_PW).buffer(new Uint8Array(16)).u32(0));
    const s4Ban = await bannedLogin.waitForOpcode(S2C_OP.LOGIN_RESULT);
    const r4Ban = new PacketReader(s4Ban.payload, 3);
    r4Ban.u16();
    expect(r4Ban.u8()).toBe(4); // Banned! TW reads u8 type, u16 unbanMonth, u16 unbanDay
    expect(r4Ban.u8()).toBe(1);
    const unbanMonth = r4Ban.u16();
    const unbanDay = r4Ban.u16();
    expect(unbanMonth).toBeGreaterThanOrEqual(1);
    expect(unbanMonth).toBeLessThanOrEqual(12);
    expect(unbanDay).toBeGreaterThanOrEqual(1);
    expect(unbanDay).toBeLessThanOrEqual(31);
    bannedLogin.close();

    await fetch(`${adminBase}/api/ban`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "beta99", minutes: 0 }),
    });
    const unbannedLogin = await SimClient.connect("127.0.0.1", ports.loginPort);
    unbannedLogin.send(PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2).u8(1).encStr("beta99", SOCKET_CONSTANTS.ENC_STR_KEY_ID).encStr("pw99", SOCKET_CONSTANTS.ENC_STR_KEY_PW).buffer(new Uint8Array(16)).u32(0));
    const s4Ok = await unbannedLogin.waitForOpcode(S2C_OP.LOGIN_RESULT);
    expect(parseS2C4Success(s4Ok)[0]!.charId).toBe("beta99");
    unbannedLogin.close();

    // Kick alpha99 via Admin REST API
    const kickRes = await fetch(`${adminBase}/api/kick`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target: "alpha99" }),
    });
    expect(kickRes.status).toBe(200);
    await Bun.sleep(40);
    expect(gameA.closed).toBe(true);
    gameA.close();
  });

  test("Process-wide TCP session admission cap is shared across listeners", async () => {
    const cappedServer = new GameServer({
      bindHost: "127.0.0.1",
      publicIp: "127.0.0.1",
      loginPort: 0,
      gamePort: 0,
      shopPort: 0,
      guildIconPort: 0,
      udpProbePort: 0,
      udpRelayPort: 0,
      adminPort: -1,
      maxTcpSessions: 1,
      dbPath: ":memory:",
    });
    await cappedServer.start();
    let accepted: SimClient | undefined;
    let unexpectedlyAccepted: SimClient | undefined;
    try {
      accepted = await SimClient.connect("127.0.0.1", cappedServer.ports.loginPort);
      expect((cappedServer as unknown as { sessions: Map<number, ClientSession> }).sessions.size).toBe(1);

      let rejected = false;
      try {
        unexpectedlyAccepted = await SimClient.connectGuildIcon("127.0.0.1", cappedServer.ports.guildIconPort);
      } catch {
        rejected = true;
      }
      await Bun.sleep(25);
      expect([rejected, accepted.closed, (cappedServer as unknown as { sessions: Map<number, ClientSession> }).sessions.size]).toEqual([
        true,
        false,
        1,
      ]);
    } finally {
      accepted?.close();
      unexpectedlyAccepted?.close();
      cappedServer.stop();
    }
  });

  test("Admin account deletion requires an exact username confirmation and disconnects the account's sockets", async () => {
    const srv = new GameServer({
      bindHost: "127.0.0.1",
      publicIp: "127.0.0.1",
      loginPort: 0,
      gamePort: 0,
      shopPort: 0,
      guildIconPort: 0,
      udpProbePort: 0,
      udpRelayPort: 0,
      adminPort: 0,
      dbPath: ":memory:",
    });
    await srv.start();
    const store = (srv as unknown as { store: import("../src/db/store.ts").GameStore }).store;
    try {
      store.createAccountWithCharacter("adminDeleteMe", "pw", "AdminDeleteMe");
      const base = `http://127.0.0.1:${srv.ports.adminPort}`;
      const post = (body: unknown) =>
        fetch(`${base}/api/account/delete`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });

      // Missing or mismatched confirmation is refused and nothing is deleted.
      expect((await post({ username: "adminDeleteMe" })).status).toBe(400);
      expect((await post({ username: "adminDeleteMe", confirm: "adminDeleteme" })).status).toBe(400);
      expect(store.getAccountByUsername("adminDeleteMe")).not.toBeNull();

      const ok = await post({ username: "adminDeleteMe", confirm: "adminDeleteMe" });
      expect(ok.status).toBe(200);
      expect(await ok.json()).toMatchObject({ ok: true, deletedCharacters: 1 });
      expect(store.getAccountByUsername("adminDeleteMe")).toBeNull();
      expect((await post({ username: "adminDeleteMe", confirm: "adminDeleteMe" })).status).toBe(404);

      // Every mutating admin request is audited with its outcome; secrets and bodies are not stored.
      const audit = (await (await fetch(`${base}/api/audit`)).json()) as {
        entries: Array<{ route: string; status: number; target: string; method: string }>;
      };
      const deletes = audit.entries.filter((e) => e.route === "/api/account/delete");
      expect(deletes.map((e) => e.status).sort()).toEqual([200, 400, 400, 404]);
      expect(deletes.every((e) => e.method === "POST")).toBe(true);
      // Once the account is gone its name is not kept in any audit row, including the 200 and the later 404.
      expect(deletes.filter((e) => e.status === 200).map((e) => e.target)).toEqual(["(deleted)"]);
      expect(deletes.filter((e) => e.status === 404).map((e) => e.target)).toEqual(["(deleted)"]);
      expect(JSON.stringify(audit)).not.toContain("adminDeleteMe");
      expect(JSON.stringify(audit)).not.toContain("pw");
    } finally {
      srv.stop();
    }
  });

  test("Admin HTTPS: TLS cert/key must be configured as a pair and serves HTTPS when set", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bnb-admin-tls-"));
    const certFile = join(dir, "cert.pem");
    const keyFile = join(dir, "key.pem");
    let tlsServer: GameServer | undefined;
    try {
      const gen = Bun.spawnSync([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", keyFile, "-out", certFile,
        "-days", "1", "-subj", "/CN=localhost",
      ]);
      expect(gen.exitCode).toBe(0);

      expect(() => assertAdminTlsConfig({ adminTlsCertFile: certFile, adminTlsKeyFile: "" })).toThrow(
        "must be set together",
      );
      expect(() => assertAdminTlsConfig({ adminTlsCertFile: "", adminTlsKeyFile: keyFile })).toThrow(
        "must be set together",
      );
      expect(() => assertAdminTlsConfig({ adminTlsCertFile: "", adminTlsKeyFile: "" })).not.toThrow();

      tlsServer = new GameServer({
        bindHost: "127.0.0.1",
        publicIp: "127.0.0.1",
        loginPort: 0,
        gamePort: 0,
        shopPort: 0,
        guildIconPort: 0,
        udpProbePort: 0,
        udpRelayPort: 0,
        adminPort: 0,
        adminTlsCertFile: certFile,
        adminTlsKeyFile: keyFile,
        dbPath: ":memory:",
      });
      await tlsServer.start();
      const port = tlsServer.ports.adminPort;
      expect(port).not.toBeNull();
      const res = await fetch(`https://127.0.0.1:${port}/api/stats`, { tls: { rejectUnauthorized: false } });
      expect(res.status).toBe(200);
      // Plain HTTP to the same port must not be served by the TLS listener.
      await expect(fetch(`http://127.0.0.1:${port}/api/stats`)).rejects.toThrow();
    } finally {
      tlsServer?.stop();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Per-IP TCP session cap rejects a second socket from the same source across listeners", async () => {
    const cappedServer = new GameServer({
      bindHost: "127.0.0.1",
      publicIp: "127.0.0.1",
      loginPort: 0,
      gamePort: 0,
      shopPort: 0,
      guildIconPort: 0,
      udpProbePort: 0,
      udpRelayPort: 0,
      adminPort: -1,
      maxTcpSessions: 10,
      maxTcpSessionsPerIp: 1,
      dbPath: ":memory:",
    });
    await cappedServer.start();
    let accepted: SimClient | undefined;
    let secondAccepted: SimClient | undefined;
    try {
      accepted = await SimClient.connect("127.0.0.1", cappedServer.ports.loginPort);
      let rejected = false;
      try {
        // Different listener, same source IP: the per-IP cap is shared across all four listeners.
        secondAccepted = await SimClient.connectGuildIcon("127.0.0.1", cappedServer.ports.guildIconPort);
      } catch {
        rejected = true;
      }
      await Bun.sleep(25);
      expect([rejected, accepted.closed, (cappedServer as unknown as { sessions: Map<number, ClientSession> }).sessions.size]).toEqual([
        true,
        false,
        1,
      ]);
    } finally {
      accepted?.close();
      secondAccepted?.close();
      cappedServer.stop();
    }
  });

  test("Configured channel maxUsers enforces local admission and closes concurrent-ticket overflow", async () => {
    const cappedServer = new GameServer({
      bindHost: "127.0.0.1",
      publicIp: "127.0.0.1",
      loginPort: 0,
      gamePort: 0,
      shopPort: 0,
      guildIconPort: 0,
      udpProbePort: 0,
      udpRelayPort: 0,
      adminPort: -1,
      maxPlayersPerChannel: 1,
      channels: [{ name: "One-seat channel", chType: 10, maxUsers: 1, tabIndex: 0 }],
      dbPath: ":memory:",
    });
    await cappedServer.start();
    let first: SimClient | undefined;
    let raced: SimClient | undefined;
    let twoP: SimClient | undefined;
    try {
      cappedServer.store.createAccountWithCharacter("capacity_a", "pw", "一位", 1, 0);
      cappedServer.store.createAccountWithCharacter("capacity_b", "pw", "二位", 1, 0);
      cappedServer.store.createAccountWithCharacter("capacity_c", "pw", "三位", 1, 0);

      // Both C2S 5 requests happen before either one consumes its channel ticket.
      const login1 = await performFullLogin(cappedServer.ports.loginPort, "capacity_a", "pw", 1, undefined, undefined, {
        expectedMaxUsers: 1,
      });
      const login2 = await performFullLogin(cappedServer.ports.loginPort, "capacity_b", "pw", 1, undefined, undefined, {
        expectedMaxUsers: 1,
      });
      first = (await enterChannelClient(
        cappedServer.ports.gamePort,
        login1.chars.map((character) => ({ charId: character.charId, charSn: character.charSn })),
      )).client;
      await first.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      // The second previously issued ticket loses the race; no partially authenticated session is installed.
      raced = await SimClient.connect("127.0.0.1", cappedServer.ports.gamePort);
      raced.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(login2.chars[0]!.charId)
          .u32(login2.chars[0]!.charSn)
          .u32(login2.chars[0]!.charSn)
          .u8(0)
          .u32(0)
          .u32(0),
      );
      const fullError = new PacketReader((await raced.waitForOpcode(S2C_OP.CHANNEL_ERROR)).payload, 3);
      expect([fullError.u16(), fullError.u8(), fullError.str()]).toEqual([
        S2C_OP.CHANNEL_ERROR,
        0,
        "ErrChannelAuth",
      ]);
      const racedSession = Array.from((cappedServer as unknown as { sessions: Map<number, ClientSession> }).sessions.values())
        .find((session) => session.role === "channel" && session.activeChar === null);
      expect(racedSession?.account).toBeNull();

      const denied = await performFullLogin(
        cappedServer.ports.loginPort,
        "capacity_c",
        "pw",
        1,
        undefined,
        undefined,
        { expectedMaxUsers: 1, expectedRedirectStatus: 0 },
      );
      expect([denied.gameIp, denied.gamePort]).toEqual(["", 0]);

      // One two-character 2P socket occupies one channel admission slot, not two.
      first.close();
      await Bun.sleep(25);
      const twoPLogin = await performFullLogin(
        cappedServer.ports.loginPort,
        "capacity_b",
        "pw",
        2,
        undefined,
        undefined,
        { expectedMaxUsers: 1 },
      );
      expect(twoPLogin.chars).toHaveLength(2);
      twoP = (await enterChannelClient(
        cappedServer.ports.gamePort,
        twoPLogin.chars.map((character) => ({ charId: character.charId, charSn: character.charSn })),
      )).client;
      await twoP.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      const activeTwoPSessions = Array.from(
        (cappedServer as unknown as { sessions: Map<number, ClientSession> }).sessions.values(),
      ).filter((session) => session.role === "channel" && session.activeChar !== null && !session.channelEntryRevoked);
      expect(activeTwoPSessions).toHaveLength(1);
      expect(activeTwoPSessions[0]!.localChars).toHaveLength(2);
    } finally {
      first?.close();
      raced?.close();
      twoP?.close();
      cappedServer.stop();
    }
  });

  test("Zero-config public bind: no BNB_ADMIN_TOKEN starts normally with the Admin API on loopback", async () => {
    const zeroConfig = new GameServer({
      bindHost: "0.0.0.0",
      publicIp: "127.0.0.1",
      loginPort: 0,
      gamePort: 0,
      shopPort: 0,
      guildIconPort: 0,
      udpProbePort: 0,
      udpRelayPort: 0,
      adminPort: 0,
      adminToken: "",
      dbPath: ":memory:",
    });
    try {
      await zeroConfig.start();
      expect(zeroConfig.ports.adminPort).toBeGreaterThan(0);
      const res = await fetch(`http://127.0.0.1:${zeroConfig.ports.adminPort}/`);
      expect(res.status).toBe(200);
    } finally {
      zeroConfig.stop();
    }
  });

  test("Admin Bearer Token Enforcement (`BNB_ADMIN_TOKEN`)", async () => {
    const securedSrv = new GameServer({
      bindHost: "127.0.0.1",
      publicIp: "127.0.0.1",
      loginPort: 0,
      gamePort: 0,
      shopPort: 0,
      guildIconPort: 0,
      udpProbePort: 0,
      udpRelayPort: 0,
      adminPort: 0,
      adminToken: "top-secret-gm",
      dbPath: ":memory:",
    });
    const insecurePublicSrv = new GameServer({
      bindHost: "0.0.0.0",
      publicIp: "127.0.0.1",
      loginPort: 0,
      gamePort: 0,
      shopPort: 0,
      guildIconPort: 0,
      udpProbePort: 0,
      udpRelayPort: 0,
      adminPort: 0,
      adminToken: "gm-secret",
      dbPath: ":memory:",
    });
    let publicStartError: unknown;
    try {
      await insecurePublicSrv.start();
    } catch (err) {
      publicStartError = err;
    } finally {
      insecurePublicSrv.stop();
    }
    expect(publicStartError).toBeInstanceOf(Error);
    expect(String(publicStartError)).toContain("BNB_ADMIN_TOKEN");

    // Simulate DNS rebinding: the TCP connection reaches loopback, while Host and Origin share
    // an attacker-controlled hostname. Same-origin comparison alone does not reject this request.
    const localAdminPort = server.ports.adminPort;
    if (localAdminPort === null) throw new Error("The loopback admin fixture is disabled");
    for (const path of ["/", "/api/stats"]) {
      const rebindUrl = `http://attacker.example:${localAdminPort}`;
      const rebindRes = await fetch(`http://127.0.0.1:${localAdminPort}${path}`, {
        headers: {
          Host: `attacker.example:${localAdminPort}`,
          Origin: rebindUrl,
        },
      });
      expect(rebindRes.status).toBe(403);
    }

    const loopbackAdminPage = await fetch(`http://127.0.0.1:${localAdminPort}/`);
    expect(loopbackAdminPage.headers.get("x-frame-options")).toBe("DENY");
    expect(loopbackAdminPage.headers.get("content-security-policy")).toBe("frame-ancestors 'none'");
    expect(loopbackAdminPage.headers.get("x-content-type-options")).toBe("nosniff");
    expect(loopbackAdminPage.headers.get("referrer-policy")).toBe("no-referrer");
    expect(loopbackAdminPage.headers.get("cache-control")).toBe("no-store");

    await securedSrv.start();
    try {
      const base = `http://127.0.0.1:${securedSrv.ports.adminPort}`;
      const crossOrigin = await fetch(`${base}/api/stats`, {
        headers: { Origin: "https://attacker.example", Authorization: "Bearer top-secret-gm" },
      });
      expect(crossOrigin.status).toBe(403);
      expect(crossOrigin.headers.get("access-control-allow-origin")).toBeNull();

      for (const path of [
        "/api/stats",
        "/api/players",
        "/api/rooms",
        "/api/shop",
        "/api/coupons",
        "/api/reward-pools",
        "/api/item-coupons",
        "/api/guilds",
        "/api/reports",
      ]) {
        const gUnauth = await fetch(`${base}${path}`);
        expect(gUnauth.status).toBe(401);
        expect(gUnauth.headers.get("cache-control")).toBe("no-store");
        expect(gUnauth.headers.get("x-content-type-options")).toBe("nosniff");
        expect(gUnauth.headers.get("referrer-policy")).toBe("no-referrer");
        const gAuth = await fetch(`${base}${path}`, { headers: { Authorization: "Bearer top-secret-gm" } });
        expect(gAuth.status).toBe(200);
        expect(gAuth.headers.get("cache-control")).toBe("no-store");
        expect(gAuth.headers.get("x-content-type-options")).toBe("nosniff");
        expect(gAuth.headers.get("referrer-policy")).toBe("no-referrer");
      }

      const unauth = await fetch(`${base}/api/broadcast`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: "hi" }),
      });
      expect(unauth.status).toBe(401);

      for (const [path, payload] of [
        ["/api/reward-pools", { pool: "gachapon", items: [{ slot: 0, item_id: 2001, qty: 1, weight: 1, label: "" }] }],
        ["/api/item-coupons", { action: "remove", coupon_item_id: 2001 }],
      ] as const) {
        const protectedWrite = await fetch(`${base}${path}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        expect(protectedWrite.status).toBe(401);
      }

      const auth = await fetch(`${base}/api/broadcast`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer top-secret-gm",
        },
        body: JSON.stringify({ message: "hi" }),
      });
      expect(auth.status).toBe(200);

      const oversizedCoupon = await fetch(`${base}/api/coupons`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer top-secret-gm" },
        body: JSON.stringify({ code: "TOOBIGCASH", reward_cash: MAX_CASH + 1 }),
      });
      expect(oversizedCoupon.status).toBe(400);
      const oversizedShopPrice = await fetch(`${base}/api/shop`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer top-secret-gm" },
        body: JSON.stringify({ item_id: 99000, price_lucci: 0, price_cash: MAX_CASH + 1 }),
      });
      expect(oversizedShopPrice.status).toBe(400);
      for (const payload of [
        { item_id: 99004, name: "missing Lucci price", price_cash: 0 },
        { item_id: 99004, name: "missing Cash price", price_lucci: 0 },
      ]) {
        const missingShopPrice = await fetch(`${base}/api/shop`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: "Bearer top-secret-gm" },
          body: JSON.stringify(payload),
        });
        expect(missingShopPrice.status).toBe(400);
        expect(securedSrv.store.getShopItem(99004)).toBeNull();
      }

      const originalCreateCoupon = securedSrv.store.createCoupon;
      securedSrv.store.createCoupon = () => {
        throw new RangeError("Coupon fields exceed supported integer or currency ranges");
      };
      const couponStoreRangeError = await fetch(`${base}/api/coupons`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer top-secret-gm" },
        body: JSON.stringify({ code: "STORE-RANGE-ERROR" }),
      });
      expect(couponStoreRangeError.status).toBe(400);
      securedSrv.store.createCoupon = originalCreateCoupon;

      const originalUpsertShopItem = securedSrv.store.upsertShopItem;
      securedSrv.store.upsertShopItem = () => {
        throw new RangeError("Shop item ID and prices must fit native u32 fields");
      };
      const shopStoreRangeError = await fetch(`${base}/api/shop`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer top-secret-gm" },
        body: JSON.stringify({ item_id: 99001, price_lucci: 0, price_cash: 0 }),
      });
      expect(shopStoreRangeError.status).toBe(400);
      securedSrv.store.upsertShopItem = originalUpsertShopItem;

      // A catalog that cannot fit the bounded SmartStream must reject a new row before DB commit.
      securedSrv.store.upsertShopItem({
        item_id: 99002,
        name: "x".repeat(MAX_SMART_STREAM_UNCOMPRESSED_BYTES / 2),
        slot_type: 2,
        part_slot: 1,
        price_lucci: 0,
        price_cash: 0,
        period_days: 30,
        qty: 1,
      });
      try {
        const unencodableCatalogUpdate = await fetch(`${base}/api/shop`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: "Bearer top-secret-gm" },
          body: JSON.stringify({ item_id: 99003, name: "valid candidate", price_lucci: 0, price_cash: 0 }),
        });
        expect(unencodableCatalogUpdate.status).toBe(400);
        expect(securedSrv.store.getShopItem(99003)).toBeNull();
      } finally {
        securedSrv.store.db.prepare("DELETE FROM shop_catalog WHERE item_id IN (?, ?)").run(99002, 99003);
      }
    } finally {
      securedSrv.stop();
    }
  });

  test("GuildIcon TCP + .i16, Quest Sync (C2S 44/S2C 248), Keepalive (C2S 14), UserMarket (C2S 323), Lobby Exit (C2S 13), In-Room Equips (C2S 95/99), C2S 280 Coupon & Password Change", async () => {
    const ports = server.ports;

    // 1. Login and enter channel -> receive S2C 20 (GuildIcon endpoints) and S2C 248 (Quests)
    const lGamma = await performFullLogin(ports.loginPort, "gamma88", "initpw");
    const gammaSn = lGamma.chars[0]!.charSn;
    const { client: game } = await enterChannelClient(ports.gamePort, [{ charId: "gamma88", charSn: gammaSn }]);

    const s20 = await game.waitForOpcode(S2C_OP.GUILD_ICON_SERVERS);
    const r20 = new PacketReader(s20.payload, 3);
    r20.u16();
    expect(r20.u8()).toBe(1);
    expect(r20.u32()).toBe(ipv4ToUint32Net("127.0.0.1"));
    expect(r20.u16()).toBe(ports.guildIconPort);

    const s248Init = await game.waitForOpcode(S2C_OP.QUEST_LOG_SYNC);
    const r248Init = new PacketReader(s248Init.payload, 3);
    r248Init.u16();
    expect(r248Init.u8()).toBe(0); // localSlot
    expect(r248Init.u32()).toBe(1); // empty server-side quest log uses the default active quest ID
    const qCnt = r248Init.i32();
    expect(qCnt).toBe(0); // C2S 44 only queries server-owned quest rows; it never creates progress
    expect(r248Init.remaining).toBe(0);

    // 2. Create guild via C2S 65 -> S2C 256 (`sub_4A527F`) + S2C 65, then fetch .i16 over dedicated GuildIcon TCP (`S2C 33`)!
    game.drainQueue();
    game.send(PacketWriter.base(C2S_OP.SAVE_MY_PAGE_PROFILE, 2).u8(0).str("黃金閃電公會").str("歡迎加入"));
    const s256 = await game.waitForOpcode(S2C_OP.LOCAL_USER_GUILD_SYNC);
    const r256 = new PacketReader(s256.payload, 3);
    r256.u16();
    expect(r256.u8()).toBe(1);
    expect(readPlayerPacket(r256).charId).toBe("gamma88");
    const guildIdFrom256 = r256.u32();
    expect(guildIdFrom256).toBeGreaterThan(0);
    expect(r256.u8()).toBe(0);
    expect(r256.remaining).toBe(0);

    const s65 = await game.waitForOpcode(S2C_OP.GUILD_ICON_META);
    const r65 = new PacketReader(s65.payload, 3);
    r65.u16();
    const guildId = r65.u32();
    expect(guildId).toBe(guildIdFrom256);
    expect(r65.str()).toBe("黃金閃電公會");
    const iconVer = r65.u16();
    expect(iconVer).toBe(1);

    // Decompilation-derived CA.exe CMyPageDialog C2S 65 (`sub_5495CD`) -> replies S2C 224 (`sub_546C6B`); this fixture leaves the password-dialog value empty.
    game.send(
      PacketWriter.base(C2S_OP.SAVE_MY_PAGE_PROFILE, 2)
        .u8(0)
        .str("")
        .str("")
        .u8(1)
        .str("")
        .u8(20)
        .str("台北")
        .u16(0)
        .str("爆爆王高手")
        .u8(0),
    );
    const s224 = await game.waitForOpcode(S2C_OP.MY_PAGE_PROFILE_RESULT);
    const r224 = new PacketReader(s224.payload, 3);
    r224.u16();
    expect(r224.u8()).toBe(1);

    // Query S2C 65 via C2S 69 (non-friend ID -> GuildIcon metadata)
    game.send(PacketWriter.base(C2S_OP.QUERY_GUILD_ICON_META, 2).u32(guildId));
    const s65Query = await game.waitForOpcode(S2C_OP.GUILD_ICON_META);
    const r65Q = new PacketReader(s65Query.payload, 3);
    r65Q.u16();
    expect(r65Q.u32()).toBe(guildId);

    // Dedicated GuildIcon TCP listener: Base 0 -> C2S 27 -> S2C 33 -> valid 16x16 .i16
    const iconSock = await SimClient.connectGuildIcon("127.0.0.1", ports.guildIconPort);
    iconSock.send(PacketWriter.base(C2S_OP.FETCH_GUILD_ICON_VIA_ICON_SOCKET, 2).u32(guildId).u16(iconVer));
    const s33 = await iconSock.waitForOpcode(S2C_OP.GUILD_ICON_DATA);
    const r33 = new PacketReader(s33.payload, 3);
    r33.u16();
    expect(r33.u32()).toBe(guildId);
    expect(r33.u16()).toBe(iconVer);
    const blobLen = r33.u32();
    const blob = r33.buffer(blobLen);
    const decodedI16 = decodeGuildIconI16(blob);
    expect(decodedI16.width).toBe(16);
    expect(decodedI16.height).toBe(16);
    iconSock.close();

    // Primary TCP fallback C2S 28 -> S2C 33
    game.send(PacketWriter.base(C2S_OP.FETCH_GUILD_ICON_PRIMARY, 2).u32(guildId).u16(iconVer));
    const s33Fallback = await game.waitForOpcode(S2C_OP.GUILD_ICON_DATA);
    expect(s33Fallback.opcode).toBe(S2C_OP.GUILD_ICON_DATA);

    // 3. C2S 44 selects a local character and quest entry; query values never update server-owned progress.
    game.drainQueue();
    game.send(PacketWriter.base(C2S_OP.REQUEST_QUEST_DATA, 2).u8(0).u32(2).u32(0));
    const s248Upd = await game.waitForOpcode(S2C_OP.QUEST_LOG_SYNC);
    const r248U = new PacketReader(s248Upd.payload, 3);
    r248U.u16();
    expect(r248U.u8()).toBe(0);
    expect(r248U.u32()).toBe(2); // echoed selected quest ID
    expect(r248U.i32()).toBe(0);
    expect(r248U.remaining).toBe(0);
    expect(server.store.getQuests(gammaSn, 0)).toEqual([]);

    // Invalid explicit localSlot must not fall back to the active character's quest log.
    game.drainQueue();
    game.send(PacketWriter.base(C2S_OP.REQUEST_QUEST_DATA, 2).u8(0xff).u32(2).u32(0));
    await Bun.sleep(25);
    expect(game.drainQueue().some((frame) => frame.opcode === S2C_OP.QUEST_LOG_SYNC)).toBe(false);

    game.drainQueue();
    game.send(PacketWriter.base(C2S_OP.REQUEST_QUEST_DATA, 2).u8(0).u32(2).u32(20));
    await Bun.sleep(25);
    expect(game.drainQueue().some((frame) => frame.opcode === S2C_OP.QUEST_LOG_SYNC)).toBe(false);

    // An existing server-owned row in quest selector 1 is returned unchanged for that selector.
    const existingQuestIds = new Set(server.store.getQuests(gammaSn, 1).map((quest) => quest.quest_id));
    let questFixtureId = 9_000_000;
    while (existingQuestIds.has(questFixtureId)) questFixtureId++;
    const serverQuestFixture = {
      char_sn: gammaSn,
      tab: 1,
      quest_id: questFixtureId,
      log1: 11,
      log2: 12,
      log3: 13,
      log4: 14,
      log5: 15,
      log6: 16,
      updated_at: 1_700_000_000,
    };
    try {
      server.store.db
        .prepare(
          "INSERT INTO character_quests (char_sn, tab, quest_id, log1, log2, log3, log4, log5, log6, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .run(
          serverQuestFixture.char_sn,
          serverQuestFixture.tab,
          serverQuestFixture.quest_id,
          serverQuestFixture.log1,
          serverQuestFixture.log2,
          serverQuestFixture.log3,
          serverQuestFixture.log4,
          serverQuestFixture.log5,
          serverQuestFixture.log6,
          serverQuestFixture.updated_at,
        );
      game.drainQueue();
      game.send(PacketWriter.base(C2S_OP.REQUEST_QUEST_DATA, 2).u8(0).u32(questFixtureId).u32(1));
      const s248Existing = await game.waitForOpcode(S2C_OP.QUEST_LOG_SYNC);
      const r248Existing = new PacketReader(s248Existing.payload, 3);
      r248Existing.u16();
      expect(r248Existing.u8()).toBe(0);
      expect(r248Existing.u32()).toBe(questFixtureId);
      expect(r248Existing.i32()).toBe(1);
      expect([
        r248Existing.u32LE(),
        r248Existing.u32LE(),
        r248Existing.u32LE(),
        r248Existing.u32LE(),
        r248Existing.u32LE(),
        r248Existing.u32LE(),
        r248Existing.u32LE(),
      ]).toEqual([questFixtureId, 11, 12, 13, 14, 15, 16]);
      expect(r248Existing.remaining).toBe(0);
      expect(server.store.getQuests(gammaSn, 1)).toEqual([serverQuestFixture]);
    } finally {
      server.store.db
        .prepare("DELETE FROM character_quests WHERE char_sn = ? AND tab = ? AND quest_id = ?")
        .run(gammaSn, 1, questFixtureId);
    }

    // 4. In-Room quick-slot equip broadcasts (`C2S 95 -> S2C 115`, `C2S 99 -> S2C 121`)
    game.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).u8(0).str("換裝同步房").u8(0));
    await game.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
    game.send(PacketWriter.base(C2S_OP.ROOM_SLOT_EQUIP_SYNC, 2).u8(0).u8(2).u8(1).u16(2001));
    const s115 = await game.waitForOpcode(S2C_OP.ROOM_SLOT_EQUIP_SYNC);
    const r115 = new PacketReader(s115.payload, 3);
    r115.u16();
    expect(r115.u8()).toBe(0);
    expect(r115.u8()).toBe(2);
    expect(r115.u8()).toBe(1);
    expect(r115.u8()).toBe(1);
    expect(r115.u16()).toBe(2001);

    game.send(PacketWriter.base(C2S_OP.ROOM_QUICK_ACCESSORY_SYNC, 2).u8(0).u16(1).u32(1001).u32(2).u32(3));
    const s121 = await game.waitForOpcode(S2C_OP.ROOM_QUICK_ACCESSORY_LIST);
    const r121 = new PacketReader(s121.payload, 3);
    r121.u16();
    expect(r121.u8()).toBe(0);
    expect(r121.u16()).toBe(1);
    expect(r121.u32()).toBe(1001);

    // 5. CA.exe C2S 280 Coupon Redeem + C2S 285 QMark -> S2C 214 + C2S 313 -> S2C 258 + C2S 328 UserMarket 3-arg + C2S 72 Speaker -> S2C 77
    game.drainQueue();
    game.send(PacketWriter.base(C2S_OP.REDEEM_COUPON, 2).str("VIPCAP").str(""));
    const s204Vip = await game.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
    const r204Vip = new PacketReader(s204Vip.payload, 3);
    r204Vip.u16();
    expect(r204Vip.u8()).toBe(1);
    await game.waitForOpcode(S2C_OP.INVENTORY_SYNC);

    game.send(PacketWriter.base(C2S_OP.QMARK_SPIN_DRAW, 2));
    const s214QMark = await game.waitForOpcode(S2C_OP.QMARK_SPIN_RESULT);
    const r214Q = new PacketReader(s214QMark.payload, 3);
    r214Q.u16();
    expect(r214Q.u32()).toBe(0); // QMark is disabled by default; fail closed instead of issuing an unconfigured reward.

    game.send(PacketWriter.base(C2S_OP.MAGIC_BASKET_QUERY_POOL, 2));
    const s258Pool = await game.waitForOpcode(S2C_OP.MAGIC_BASKET_POOL);
    expect(s258Pool.opcode).toBe(S2C_OP.MAGIC_BASKET_POOL);

    game.send(PacketWriter.base(C2S_OP.USER_MARKET_SEARCH, 2).str("帽子").u16(5101).u8(1));
    const s269 = await game.waitForOpcode(S2C_OP.USER_MARKET_STATUS);
    const r269 = new PacketReader(s269.payload, 3);
    r269.u16();
    expect(r269.u8()).toBe(0);

    server.store.upsertShopItem({
      item_id: 59052,
      name: "FullFlowTestSpeaker",
      slot_type: 15,
      part_slot: 2,
      price_lucci: 0,
      price_cash: 0,
      period_days: 30,
      qty: 1,
    });
    server.store.grantItemToChar(gammaSn, 59052, 1, 30);
    game.send(PacketWriter.base(C2S_OP.SPEAKER_MEGAPHONE_SEND, 2).u8(0).u8(2).str("系統大聲公測試"));
    const s77 = await game.waitForOpcode(S2C_OP.SPEAKER_BANNER);
    const r77 = new PacketReader(s77.payload, 3);
    r77.u16();
    expect(r77.u8()).toBe(2);
    expect(r77.str()).toContain("系統大聲公測試");

    // 6. Change Password C2S 29 -> S2C 34 + Keepalive C2S 14 -> S2C 18 + UserMarket C2S 323 -> S2C 269(0) + Lobby Exit C2S 13 -> Channel Select
    game.send(PacketWriter.base(C2S_OP.CHANGE_PASSWORD, 2).str("x".repeat(65)).str("newpw99"));
    const s34LongFail = await game.waitForOpcode(S2C_OP.PASSWORD_CHANGE_RESULT);
    const r34LongFail = new PacketReader(s34LongFail.payload, 3);
    expect([r34LongFail.u16(), r34LongFail.u8()]).toEqual([S2C_OP.PASSWORD_CHANGE_RESULT, 1]);

    game.send(PacketWriter.base(C2S_OP.CHANGE_PASSWORD, 2).str("wrongold").str("newpw99"));
    const s34Fail = await game.waitForOpcode(S2C_OP.PASSWORD_CHANGE_RESULT);
    const r34Fail = new PacketReader(s34Fail.payload, 3);
    r34Fail.u16();
    expect(r34Fail.u8()).toBe(1);

    game.send(PacketWriter.base(C2S_OP.CHANGE_PASSWORD, 2).str("initpw").str("newpw99"));
    const s34Ok = await game.waitForOpcode(S2C_OP.PASSWORD_CHANGE_RESULT);
    const r34Ok = new PacketReader(s34Ok.payload, 3);
    r34Ok.u16();
    expect(r34Ok.u8()).toBe(0);

    game.send(PacketWriter.base(C2S_OP.KEEPALIVE_PING, 2).u32(123456).u32(7));
    const s18Pong = await game.waitForOpcode(S2C_OP.KEEPALIVE_PONG);
    const r18Pong = new PacketReader(s18Pong.payload, 3);
    expect([r18Pong.u16(), r18Pong.u32(), r18Pong.u32()]).toEqual([S2C_OP.KEEPALIVE_PONG, 123456, 7]);

    game.send(PacketWriter.base(C2S_OP.CHECK_USER_MARKET_AVAILABLE, 2).u8(0).u8(1)); // UserMarket disabled in TW -> S2C 269(0)
    const s269Market = await game.waitForOpcode(S2C_OP.USER_MARKET_STATUS);
    const r269M = new PacketReader(s269Market.payload, 3);
    expect([r269M.u16(), r269M.u8()]).toEqual([S2C_OP.USER_MARKET_STATUS, 0]);

    game.send(PacketWriter.base(C2S_OP.LEAVE_CHANNEL_TO_SELECT_SERVER, 2)); // CLobbyStage::sub_4C1944 exit back to CSelectServerStage (10)
    await Bun.sleep(20);
    expect(game.drainQueue().some((f) => f.opcode === S2C_OP.SHOP_REDIRECT)).toBe(false);
    game.close();

    const { client: gameSw, s19: s19Sw } = await enterChannelClient(ports.gamePort, [{ charId: "gamma88", charSn: gammaSn }]);
    expect(parseS2C19Chars(s19Sw).length).toBe(1);
    gameSw.close();

    // Verify new password on Login TCP
    const loginNew = await SimClient.connect("127.0.0.1", ports.loginPort);
    loginNew.send(
      PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
        .u8(1)
        .encStr("gamma88", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
        .encStr("newpw99", SOCKET_CONSTANTS.ENC_STR_KEY_PW).buffer(new Uint8Array(16)).u32(0),
    );
    const s4New = await loginNew.waitForOpcode(S2C_OP.LOGIN_RESULT);
    expect(parseS2C4Success(s4New)[0]!.charId).toBe("gamma88");
    loginNew.close();
  });

  test("Third-Pass CA.exe Parity: C2S 75 sub_4CD379, C2S 21 InviteUser, C2S 78 Exit, S2C 103 newHostSlot & Kick, 3P FFA, Shop->Channel Sync & C2S 317/37/40", async () => {
    const ports = server.ports;

    const l1 = await performFullLogin(ports.loginPort, "twHost1", "pw1");
    const l2 = await performFullLogin(ports.loginPort, "twGuest2", "pw2");
    const l3 = await performFullLogin(ports.loginPort, "twGuest3", "pw3");
    const sn1 = l1.chars[0]!.charSn;
    const sn2 = l2.chars[0]!.charSn;
    const sn3 = l3.chars[0]!.charSn;

    const { client: g1 } = await enterChannelClient(ports.gamePort, [{ charId: "twHost1", charSn: sn1 }]);
    const { client: g2 } = await enterChannelClient(ports.gamePort, [{ charId: "twGuest2", charSn: sn2 }]);
    const { client: g3 } = await enterChannelClient(ports.gamePort, [{ charId: "twGuest3", charSn: sn3 }]);

    // 1. C2S 40 (`CPermissionMan`) -> empty S2C 50
    g1.send(PacketWriter.base(C2S_OP.REQUEST_PERMISSION_TABLE, 2));
    const s50 = await g1.waitForOpcode(S2C_OP.PERMISSION_TABLE);
    expect(s50.opcode).toBe(S2C_OP.PERMISSION_TABLE);

    // 2. Decompilation-derived CA.exe CNormalLobbyStrategy C2S 75 (`sub_4CD379`: str title, str pw, u8 subFlag, u8 cnt, cnt*u8, u8 mode=14, u32 ruleFlags)
    g1.drainQueue();
    g1.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("怪物大作戰").str("secret").u8(0).u8(1).u8(1).u8(14).u32(0x11223344));
    const s82Mon = await g1.waitForOpcode(S2C_OP.LOBBY_ROOM_ADDED);
    const r82Mon = new PacketReader(s82Mon.payload, 3);
    r82Mon.u16();
    const monIdx = r82Mon.u16();
    const monInfo = readRoomInfo(r82Mon);
    expect(monInfo.title).toBe("怪物大作戰");
    expect(monInfo.mode).toBe(14);
    expect(monInfo.hasPw).toBe(1);
    // The u32 tail is the selected map (CA.exe sub_4DF1D3). 0x11223344 is out of range, so the default map 302 is used.
    expect(monInfo.ruleFlags).toBe(0);
    expect(server.rooms.listRooms().find((r) => r.title === "怪物大作戰")?.mapId).toBe(302);
    await g1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);

    // 3. Decompilation-derived CA.exe CPrepareStage C2S 21 (`InviteUser` with targetId != self) -> peer receives S2C 25 (`sub_4C7D37` normal channel)
    g1.send(PacketWriter.base(C2S_OP.INVITE_USER_TO_ROOM_OR_EXCHANGE, 2).u16(monIdx).u32(sn1).str("twGuest2"));
    const s25 = await g2.waitForOpcode(S2C_OP.ROOM_INVITE_RECEIVED);
    const r25 = new PacketReader(s25.payload, 3);
    r25.u16();
    expect(r25.u16()).toBe(monIdx);
    r25.u32();
    expect(r25.str()).toBe("twHost1");
    expect(r25.str()).toBe("secret");
    expect(r25.remaining).toBe(0);

    // 4. Host migration (`S2C 103` 6B + `S2C 104` isHost=0x02) & `C2S 78` (`sub_5AA580`) clean room leave without S2C 99 ping-pong
    g2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(monIdx).u32(monInfo.roomSn).u8(1).str("secret").u8(1).u8(1));
    await g2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
    await g1.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

    g1.drainQueue();
    g2.drainQueue();
    g1.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2)); // Host leaves via C2S 78 -> guest in slot 1 becomes new host via S2C 104!
    const s103HostLeft = await g2.waitForOpcode(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC);
    const r103Host = new PacketReader(s103HostLeft.payload, 3);
    r103Host.u16();
    expect([r103Host.u8(), r103Host.u32(), r103Host.u8()]).toEqual([0, sn1, 0]); // old host slot 0 left
    expect(r103Host.remaining).toBe(0);
    const s104Host = await g2.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
    const r104Host = new PacketReader(s104Host.payload, 3);
    r104Host.u16();
    expect(r104Host.u8()).toBe(1); // newHostSlot == 1
    expect(r104Host.buffer(3)[0]).toBe(0x02); // bit 0=0 (open), bit 1=0x02 (isHost)
    await Bun.sleep(30);
    expect(g1.drainQueue().some((f) => f.opcode === S2C_OP.STAGE_REDIRECT)).toBe(false);

    // 5. Host kick (`C2S 91`) sends S2C 103 (isBan=1, 6B) directly to kicked victim before S2C 99(11)
    g1.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(monIdx).u32(monInfo.roomSn).u8(1).str("secret").u8(1).u8(1));
    await g1.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
    g1.drainQueue();
    g2.send(PacketWriter.base(C2S_OP.KICK_ROOM_PLAYER, 2).u32(sn1).u8(0));
    const victim103 = await g1.waitForOpcode(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC);
    const rVictim = new PacketReader(victim103.payload, 3);
    rVictim.u16();
    expect([rVictim.u8(), rVictim.u32(), rVictim.u8()]).toEqual([0, sn1, 1]); // sn1 kicked from slot 0, isBan=1
    expect(rVictim.remaining).toBe(0);
    await g1.waitForOpcode(S2C_OP.STAGE_REDIRECT);
    g2.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));

    // 6. 3-Player Normal FFA (`mode=0`) via `sub_4CD379`: killing 1 of 3 players must NOT end match!
    g1.drainQueue();
    g2.drainQueue();
    g3.drainQueue();
    g1.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("三人混戰").str("").u8(0).u8(1).u8(1).u8(0).u32(0));
    const s79Ffa = await g1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
    const r79Ffa = new PacketReader(s79Ffa.payload, 3);
    r79Ffa.u16();
    r79Ffa.u8();
    const ffaIdx = r79Ffa.u16();
    const ffaSn = server.rooms.getRoomByIdx(ffaIdx)!.roomSn;

    g2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(ffaIdx).u32(ffaSn).u8(0).u8(1).u8(1));
    g3.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(ffaIdx).u32(ffaSn).u8(0).u8(1).u8(1));
    await g2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
    await g3.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
    g2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
    g3.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
    await Bun.sleep(30);
    g1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
    await g1.waitForOpcode(S2C_OP.GAME_START_MATCH);
    g1.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
    g2.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
    g3.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
    await g1.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

    // C2S 144 cannot eliminate a different session's slot; use native C2S 113 subType=4.
    g1.drainQueue();
    const ffaRoom = server.rooms.getRoom(ffaSn)!;
    g1.send(PacketWriter.base(C2S_OP.GAME_PLAYER_ELIMINATED, 2).u8(1));
    await Bun.sleep(20);
    expect(ffaRoom.slots[1]!.alive).toBe(true);
    expect(g1.drainQueue().some((f) => f.opcode === S2C_OP.GAME_PLAYER_EVENT)).toBe(false);

    // A room participant cannot forge an elimination for another session's occupied slot.
    g1.drainQueue();
    g2.drainQueue();
    g3.drainQueue();
    sendPlayerElimination(g1, 1);
    await Bun.sleep(20);
    expect(ffaRoom.slots[1]!.alive).toBe(true);
    expect(g1.drainQueue().some((f) => f.opcode === S2C_OP.GAME_PLAYER_EVENT)).toBe(false);
    expect(g2.drainQueue().some((f) => f.opcode === S2C_OP.GAME_PLAYER_EVENT)).toBe(false);
    expect(g3.drainQueue().some((f) => f.opcode === S2C_OP.GAME_PLAYER_EVENT)).toBe(false);

    // The slot owner may report its own elimination -> match continues (no S2C 148 yet!).
    sendPlayerElimination(g2, 1);
    await g1.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
    await Bun.sleep(40);
    expect(g1.drainQueue().some((f) => f.opcode === S2C_OP.GAME_MATCH_END_RESULT)).toBe(false);

    // Slot 2's owner reports their own elimination -> match ends with host (team 0) victorious!
    sendPlayerElimination(g3, 2);
    const ffaEnd = await g1.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT);
    const rFfaEnd = new PacketReader(ffaEnd.payload, 3);
    rFfaEnd.u16();
    rFfaEnd.skip(3);
    expect(rFfaEnd.u8()).toBe(0); // winTeam == 0
    g1.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
    g2.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
    g3.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));

    // 7. Dedicated Shop TCP (`C2S 37(11,0) -> S2C 48`, Base 0(11) -> `C2S 38 -> S2C 19 + S2C 16`, `C2S 273` exit charType persistence + `C2S 317(0)` & real `CShopStageNew::sub_5363A0` `C2S 273+73+98(0) -> S2C 99(11)` synced to Channel TCP)
    g1.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0));
    const s48Shop = await g1.waitForOpcode(S2C_OP.SHOP_REDIRECT);
    const r48S = new PacketReader(s48Shop.payload, 3);
    r48S.u16();
    r48S.u8();
    r48S.u8();
    const shopTok = r48S.u32();
    r48S.u32();
    const shopPort = r48S.u16();

    const shopSock = await SimClient.connectShop("127.0.0.1", shopPort);
    shopSock.send(PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2).u8(2).u8(1).str("twHost1").u32(sn1).u8(0).u32(shopTok));
    await shopSock.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
    await shopSock.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
    await shopSock.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);

    shopSock.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(2001).u32(0));
    await shopSock.waitForOpcode(S2C_OP.SHOP_BUY_RESULT);
    await shopSock.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
    await shopSock.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    const bought2001 = server.store.getInventory(sn1).find((i) => i.item_id === 2001)!;
    // Character selection (`C2S 103`) sets `char_type=3`; Shop exit (`C2S 273 op=1` with trailing `localPlayerCount=1, exit=1`) must preserve `char_type=3`!
    shopSock.drainQueue();
    shopSock.send(PacketWriter.base(C2S_OP.MY_PAGE_AVATAR_OR_GUILD_REQ, 2).u8(0).u8(3));
    shopSock.send(PacketWriter.base(C2S_OP.EQUIP_BATCH_SYNC, 2).u8(1).u8(0).u16(1).u8(5).u32(bought2001.item_id).u8(1).u8(1));
    await shopSock.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(server.store.getCharacterBySn(sn1)!.char_type).toBe(3);
    shopSock.close();

    // Channel TCP sends `C2S 317 { u8 0 }` (`sub_529A40` localCharSlot=0) -> receives `S2C 99(11)` + updated S2C 194 & S2C 198!
    g1.drainQueue();
    g1.send(PacketWriter.base(C2S_OP.LEAVE_SHOP, 2).u8(0));
    const s99Exit = await g1.waitForOpcode(S2C_OP.STAGE_REDIRECT);
    const r99Exit = new PacketReader(s99Exit.payload, 3);
    r99Exit.u16();
    expect(r99Exit.u16()).toBe(11);
    const liveInv = await g1.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(liveInv.opcode).toBe(S2C_OP.INVENTORY_SYNC);

    // `C2S 37 { u8 11, u32 0 }` cleanly returns `S2C 48` Shop Redirect, then real `CA.exe` `sub_5363A0` exit (`C2S 273 op=1 exitFlag=1` + `C2S 73` + `C2S 98 [0]`) returns `S2C 99(11)`!
    g1.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0));
    const s48C37 = await g1.waitForOpcode(S2C_OP.SHOP_REDIRECT);
    expect(s48C37.opcode).toBe(S2C_OP.SHOP_REDIRECT);

    g1.drainQueue();
    g1.send(PacketWriter.base(C2S_OP.STAGE_SLOT_HOLD_FLAG, 2).u8(1));
    g1.send(PacketWriter.base(C2S_OP.EQUIP_BATCH_SYNC, 2).u8(1).u8(0).u16(0).u8(1).u8(1));
    g1.send(PacketWriter.base(C2S_OP.SET_LOCAL_CHAR_TYPE, 2).u8(1).u8(3));
    g1.send(PacketWriter.base(C2S_OP.STAGE_SLOT_HOLD_FLAG, 2).u8(0));
    const s99RealExit = await g1.waitForOpcode(S2C_OP.STAGE_REDIRECT);
    const r99RealExit = new PacketReader(s99RealExit.payload, 3);
    r99RealExit.u16();
    expect(r99RealExit.u16()).toBe(11);

    // Empty-title `sub_4CD379` C2S 75 parses as title-first with server fallback title
    g1.drainQueue();
    g1.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("").str("").u8(0).u8(1).u8(1).u8(0).u32(0x44));
    const s82Empty = await g1.waitForOpcode(S2C_OP.LOBBY_ROOM_ADDED);
    const r82Empty = new PacketReader(s82Empty.payload, 3);
    r82Empty.u16();
    r82Empty.u16();
    const emptyInfo = readRoomInfo(r82Empty);
    expect(emptyInfo.title.length).toBeGreaterThan(0);
    // A valid selected map index (0x44 = 68 in Fx.idx) becomes the room map; rule flags are no longer carried here.
    expect(emptyInfo.ruleFlags).toBe(0);
    expect(server.rooms.listRooms().find((r) => r.title === emptyInfo.title)?.mapId).toBe(0x44);
    await g1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
    g1.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));

    g1.close();
    g2.close();
    g3.close();
  });

  test("Fourth-Pass CA.exe Parity: 1:1 Exchange (Stage 18), C2S 279 Self/Gift, C2S 283 Resell, C2S 285 QMark, C2S 286 Box, C2S 288 SaveFxItem, C2S 280 Error 2/5, C2S 65/289 MyPage, C2S 299 Memo, C2S 312/314/315 Basket", async () => {
    const ports = server.ports;
    const store = server.store;

    const lEx1 = await performFullLogin(ports.loginPort, "exUserA", "pw1");
    const lEx2 = await performFullLogin(ports.loginPort, "exUserB", "pw2");
    const snA = lEx1.chars[0]!.charSn;
    const snB = lEx2.chars[0]!.charSn;

    const { client: gA } = await enterChannelClient(ports.gamePort, [{ charId: "exUserA", charSn: snA }]);
    const { client: gB } = await enterChannelClient(ports.gamePort, [{ charId: "exUserB", charSn: snB }]);

    // 1. C2S 65 MyPage intro save + C2S 289 query -> S2C 224 exact TW layout
    gA.send(
      PacketWriter.base(C2S_OP.SAVE_MY_PAGE_PROFILE, 2)
        .u8(0)
        .str("")
        .str("小A")
        .u8(1)
        .str("請多指教！")
        .u8(1)
        .str("高雄")
        .u16(0)
        .str("情侶簽名")
        .u8(0),
    );
    await gA.waitForOpcode(S2C_OP.MY_PAGE_PROFILE_RESULT);
    expect(server.store.getCharacterBySn(snA)!.intro).toBe("請多指教！");

    gB.drainQueue();
    gB.send(PacketWriter.base(C2S_OP.QUERY_USER_PAGE_PROFILE, 2).str("exUserA"));
    const s224Q = await gB.waitForOpcode(S2C_OP.MY_PAGE_PROFILE_RESULT);
    const r224Q = new PacketReader(s224Q.payload, 3);
    r224Q.u16();
    expect(r224Q.u8()).toBe(1);
    r224Q.u32();
    r224Q.u32();
    r224Q.u32();
    expect(r224Q.str()).toBe("請多指教！");
    expect(r224Q.i32()).toBe(0); // i32 emblemCnt immediately after intro (no bogus u8)!
    expect(r224Q.remaining).toBe(0);

    // 2. C2S 298 reqType=1 unread poll (`S2C 246`), reqType=0 inbox (`S2C 243` + marks read), & C2S 299 single-delete (`sub_47FDCB`)
    const m1 = server.store.sendMemo("exUserB", "exUserA", "未讀第一封")!;
    const m2 = server.store.sendMemo("exUserB", "exUserA", "未讀第二封")!;
    gA.drainQueue();
    gA.send(PacketWriter.base(C2S_OP.MEMO_LIST_INBOX, 2).str("exUserA").u8(1));
    const s246Poll = await gA.waitForOpcode(S2C_OP.MESSENGER_FLAG_246);
    const r246Poll = new PacketReader(s246Poll.payload, 3);
    expect([r246Poll.u16(), r246Poll.u8()]).toEqual([S2C_OP.MESSENGER_FLAG_246, 1]);
    expect(gA.drainQueue().some((f) => f.opcode === S2C_OP.MEMO_INBOX_LIST)).toBe(false);
    expect(server.store.getMemos("exUserA").every((m) => m.is_read === 0)).toBe(true);

    gA.send(PacketWriter.base(C2S_OP.MEMO_LIST_INBOX, 2).str("exUserA").u8(0));
    const s243Inbox = await gA.waitForOpcode(S2C_OP.MEMO_INBOX_LIST);
    const r243Inbox = new PacketReader(s243Inbox.payload, 3);
    expect([r243Inbox.u16(), r243Inbox.u8(), r243Inbox.u8()]).toEqual([S2C_OP.MEMO_INBOX_LIST, 15, 2]);
    expect(server.store.getMemos("exUserA").every((m) => m.is_read === 1)).toBe(true);

    gA.send(PacketWriter.base(C2S_OP.MEMO_DELETE_ONE, 2).str("exUserA").u32(m1.id));
    const s244Del = await gA.waitForOpcode(S2C_OP.MEMO_NOTIFY_244);
    const r244Del = new PacketReader(s244Del.payload, 3);
    expect([r244Del.u16(), r244Del.u8()]).toEqual([S2C_OP.MEMO_NOTIFY_244, 1]);
    const memosAfter = server.store.getMemos("exUserA");
    expect(memosAfter.some((m) => m.id === m1.id)).toBe(false);
    expect(memosAfter.some((m) => m.id === m2.id)).toBe(true);

    // 3. C2S 279 self-buy & gift (`S2C 238` + `S2C 198` + live `S2C 194` to partner)
    gA.drainQueue();
    gB.drainQueue();
    const invABefore = server.store.getInventory(snA).length;
    gA.send(PacketWriter.base(C2S_OP.SHOP_GIFT_OR_PRESENT_ITEM, 2).u32(2001).str("").str("自購測試").u8(1));
    const s238Self = await gA.waitForOpcode(S2C_OP.SHOP_PRESENT_RESULT);
    const r238Self = new PacketReader(s238Self.payload, 3);
    r238Self.u16();
    expect(r238Self.str()).toBe("自購測試");
    expect(r238Self.u32()).toBe(2001);
    r238Self.oleDate();
    expect(r238Self.u8()).toBe(0);
    r238Self.oleDate();
    expect(r238Self.remaining).toBe(0);
    await gA.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
    await gA.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(server.store.getInventory(snA).length).toBe(invABefore + 1);

    const invBBefore = server.store.getInventory(snB).length;
    gA.send(PacketWriter.base(C2S_OP.SHOP_GIFT_OR_PRESENT_ITEM, 2).u32(2002).str("exUserB").str("送給你！").u8(1));
    const s238 = await gA.waitForOpcode(S2C_OP.SHOP_PRESENT_RESULT);
    const r238 = new PacketReader(s238.payload, 3);
    r238.u16();
    expect(r238.str()).toBe("送給你！");
    expect(r238.u32()).toBe(2002);
    r238.oleDate();
    expect(r238.u8()).toBe(0);
    r238.oleDate();
    expect(r238.remaining).toBe(0);
    await gA.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
    await gB.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(server.store.getInventory(snB).length).toBe(invBBefore + 1);

    // 4. C2S 288 SaveFxItem (owned item SNs) vs Cart multi-buy (catalog item IDs)
    const ownedItem = server.store.getInventory(snA).find((i) => i.item_id === 2001)!;
    const lucciPreSaveFx = server.store.getCharacterBySn(snA)!.lucci;
    gA.drainQueue();
    gA.send(PacketWriter.base(C2S_OP.SHOP_CART_CHECKOUT_SAVE_FXITEM, 2).u32(0).u32(1).u32(ownedItem.sn).u32(1).u32(0));
    await gA.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(server.store.getCharacterBySn(snA)!.lucci).toBe(lucciPreSaveFx); // no deduction!

    // Cart multi-buy via C2S 288 -> grants items + S2C 204
    const invPreCart = server.store.getInventory(snA).length;
    gA.send(PacketWriter.base(C2S_OP.SHOP_CART_CHECKOUT_SAVE_FXITEM, 2).u32(0).u32(1).u32(2002).u32(1).u32(0));
    const s204Cart = await gA.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
    const r204Cart = new PacketReader(s204Cart.payload, 3);
    r204Cart.u16();
    expect(r204Cart.u8()).toBe(1);
    expect(server.store.getInventory(snA).length).toBe(invPreCart + 1);

    // C2S 288 is exactly `u32, u32 count, count x [u32,u32,u32]`: a trailing byte grants nothing (native is exact).
    const invPreCartTrail = server.store.getInventory(snA).length;
    gA.send(PacketWriter.base(C2S_OP.SHOP_CART_CHECKOUT_SAVE_FXITEM, 2).u32(0).u32(1).u32(2002).u32(1).u32(0).u8(0));
    await Bun.sleep(150);
    expect(server.store.getInventory(snA).length).toBe(invPreCartTrail);
    gA.drainQueue(); // the rejected probe answers with S2C 204/198; discard them so later waits see only their own replies

    // 5. C2S 283 Item Resell -> S2C 212 + removes item & refunds half Lucci
    const itemToResell = server.store.getInventory(snA).find((i) => i.item_id === 2002)!;
    const lucciBeforeResell = server.store.getCharacterBySn(snA)!.lucci;
    gA.send(PacketWriter.base(C2S_OP.INVENTORY_RESELL_ITEM, 2).u32(itemToResell.sn).u32(0));
    const s212 = await gA.waitForOpcode(S2C_OP.INVENTORY_RESELL_RESULT);
    const r212 = new PacketReader(s212.payload, 3);
    r212.u16();
    expect(r212.u8()).toBe(0); // ok
    expect(r212.str()).toBe(itemToResell.meta);
    expect(r212.u32()).toBe(itemToResell.item_id); // `sub_546D3F` -> `sub_583E41` matches `CInvenItem+0` item_id
    expect(r212.u32()).toBe(0);
    expect(r212.u32()).toBe(1750); // half of 3500
    await gA.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
    expect(server.store.getCharacterBySn(snA)!.lucci).toBe(lucciBeforeResell + 1750);
    expect(server.store.getInventoryItem(snA, itemToResell.sn)).toBeNull();

    // 6. C2S 286 succeeds only for an explicitly configured coupon item. Use a disposable fixture ID;
    // this test does not assert any official Taiwanese coupon-item ID.
    const couponFixtureItemId = 9398;
    store.upsertShopItem({
      item_id: couponFixtureItemId,
      name: "Test-only coupon item",
      slot_type: 2,
      part_slot: 0,
      price_lucci: 0,
      price_cash: 0,
      period_days: 30,
      qty: 1,
    });
    store.setItemCouponRule({ coupon_item_id: couponFixtureItemId, reward_item_id: 2002, reward_qty: 1, period_days: 30 });
    const couponFixtureItem = store.grantItemToChar(snA, couponFixtureItemId, 1, 30)!;
    try {
      gA.send(PacketWriter.base(C2S_OP.USE_BOX_OR_ITEM_COUPON, 2).u32(couponFixtureItem.sn));
      const s204BoxOk = await gA.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
      const r204BoxOk = new PacketReader(s204BoxOk.payload, 3);
      r204BoxOk.u16();
      expect(r204BoxOk.u8()).toBe(15);
      await gA.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(store.getInventoryItem(snA, couponFixtureItem.sn)).toBeNull();
      expect(store.getInventory(snA).some((it) => it.item_id === 2002)).toBe(true);

      gA.send(PacketWriter.base(C2S_OP.USE_BOX_OR_ITEM_COUPON, 2).u32(9999999));
      const s204BoxBad = await gA.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
      const r204BoxBad = new PacketReader(s204BoxBad.payload, 3);
      r204BoxBad.u16();
      expect(r204BoxBad.u8()).toBe(8);
    } finally {
      store.removeItemCouponRule(couponFixtureItemId);
      store.deleteInventoryItem(snA, couponFixtureItem.sn);
      store.db.prepare("DELETE FROM shop_catalog WHERE item_id = ?").run(couponFixtureItemId);
    }

    // 7. C2S 280 TW codes (2 = duplicate, 5 = expired)

    gA.send(PacketWriter.base(C2S_OP.REDEEM_COUPON, 2).str("BNBTW2026").str(""));
    await gA.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
    gA.send(PacketWriter.base(C2S_OP.REDEEM_COUPON, 2).str("BNBTW2026").str("")); // duplicate claim -> TW code 2!
    const s204Dup = await gA.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
    const r204Dup = new PacketReader(s204Dup.payload, 3);
    r204Dup.u16();
    expect(r204Dup.u8()).toBe(2);

    server.store.createCoupon({
      code: "EXPIRED2020",
      reward_item_id: 0,
      reward_lucci: 100,
      reward_cash: 0,
      max_uses: 10,
      expires_at_ms: Date.now() - 10_000,
    });
    gA.send(PacketWriter.base(C2S_OP.REDEEM_COUPON, 2).str("EXPIRED2020").str(""));
    const s204Exp = await gA.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
    const r204Exp = new PacketReader(s204Exp.payload, 3);
    r204Exp.u16();
    expect(r204Exp.u8()).toBe(5);

    // 7. C2S 312 -> S2C 257 & C2S 314/315 -> S2C 259
    gA.send(PacketWriter.base(C2S_OP.MAGIC_BASKET_QUERY_CONTENTS, 2));
    const s259 = await gA.waitForOpcode(S2C_OP.MAGIC_BASKET_CONTENTS);
    const r259 = new PacketReader(s259.payload, 3);
    r259.u16();
    expect(r259.u32()).toBeGreaterThanOrEqual(3);

    gA.send(PacketWriter.base(C2S_OP.MAGIC_BASKET_SPIN, 2).u32(1));
    const s257 = await gA.waitForOpcode(S2C_OP.MAGIC_BASKET_RESULT);
    const r257 = new PacketReader(s257.payload, 3);
    r257.u16();
    expect(r257.u8()).toBe(1);
    r257.u32();
    r257.str();
    expect(readSingleShopItemSmartStream(r257.smartStream()).itemId).toBeGreaterThan(0);

    // 8. 1:1 Exchange Full Lifecycle (`C2S 70` invite/decline -> `C2S 70` accept -> Stage 18 `C2S 100` offer+confirm -> atomic SQLite transfer + `S2C 127(10)`)
    // First test decline: A invites B -> B declines (`op=2`) -> A gets `S2C 73(2)`
    gA.drainQueue();
    gB.drainQueue();
    gA.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(0).str("exUserB"));
    const s73Invite = await gB.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT);
    const r73Inv = new PacketReader(s73Invite.payload, 3);
    r73Inv.u16();
    expect([r73Inv.u8(), r73Inv.str()]).toEqual([0, "exUserA"]);

    gB.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(2).str("exUserA"));
    const s73Decline = await gA.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT);
    const r73Dec = new PacketReader(s73Decline.payload, 3);
    r73Dec.u16();
    expect(r73Dec.u8()).toBe(2);

    // Next test full accepted trade: A offers live inventory item + 500 Lucci; B offers gifted item 2002 + 200 Lucci
    const itemA = server.store.getInventory(snA).find((i) => i.item_id === 2002)!;
    const itemB = server.store.getInventory(snB).find((i) => i.item_id === 2002)!;
    const aLucciStart = server.store.getCharacterBySn(snA)!.lucci;
    const bLucciStart = server.store.getCharacterBySn(snB)!.lucci;

    gA.drainQueue();
    gB.drainQueue();
    gA.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(0).str("exUserB"));
    await gB.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT);
    gB.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(1).str("exUserA"));

    // Both enter Stage 18 (`CExchangeStage`) and receive S2C 102 peer + S2C 127(12)
    const s99A = await gA.waitForOpcode(S2C_OP.STAGE_REDIRECT);
    const s99B = await gB.waitForOpcode(S2C_OP.STAGE_REDIRECT);
    const r99A = new PacketReader(s99A.payload, 3);
    r99A.u16();
    expect(r99A.u16()).toBe(18);
    const r99B = new PacketReader(s99B.payload, 3);
    r99B.u16();
    expect(r99B.u16()).toBe(18);
    await gA.waitForOpcode(S2C_OP.EXCHANGE_EVENT);
    await gB.waitForOpcode(S2C_OP.EXCHANGE_EVENT);

    // A short counted offer must not lock or relay its complete prefix.
    gA.drainQueue();
    gB.drainQueue();
    const truncatedOffer = PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(3).u32(500).u8(2).u32(itemA.sn);
    writeSystemTime(truncatedOffer, itemA.expires_at_ms);
    gA.send(truncatedOffer);
    const rTruncatedOffer = new PacketReader((await gA.waitForOpcode(S2C_OP.EXCHANGE_EVENT)).payload, 3);
    expect([rTruncatedOffer.u16(), rTruncatedOffer.u8()]).toEqual([
      S2C_OP.EXCHANGE_EVENT,
      EXCHANGE_EVENT.RESET_ON_ERROR,
    ]);
    await Bun.sleep(25);
    expect(gB.drainQueue().some((frame) => frame.opcode === S2C_OP.EXCHANGE_OFFER_CONTAINER)).toBe(false);

    // Both send C2S 100 state=3 (CStockContainer: u32 lucci, u8 cnt, cnt*[u32 itemSn, 16B SYSTEMTIME])
    const offerA = PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(3).u32(500).u8(1).u32(itemA.sn);
    writeSystemTime(offerA, itemA.expires_at_ms);
    gA.send(offerA);
    const s128B = await gB.waitForOpcode(S2C_OP.EXCHANGE_OFFER_CONTAINER);
    const r128B = new PacketReader(s128B.payload, 3);
    r128B.u16();
    expect([r128B.u8(), r128B.u32(), r128B.u8(), r128B.u32()]).toEqual([0, 500, 1, itemA.sn]);
    readSystemTime(r128B);
    expect(r128B.remaining).toBe(0);

    const offerB = PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(3).u32(200).u8(1).u32(itemB.sn);
    writeSystemTime(offerB, itemB.expires_at_ms);
    gB.send(offerB);
    const s128A = await gA.waitForOpcode(S2C_OP.EXCHANGE_OFFER_CONTAINER);
    const r128A = new PacketReader(s128A.payload, 3);
    r128A.u16();
    expect([r128A.u8(), r128A.u32(), r128A.u8(), r128A.u32()]).toEqual([1, 200, 1, itemB.sn]);

    // Exchange chat (`C2S 94 -> S2C 21`)
    gA.send(PacketWriter.base(C2S_OP.CHANGE_ROOM_TITLE_OR_EXCHANGE_CHAT, 2).str("確認交易物品！"));
    const s21Ex = await gB.waitForOpcode(S2C_OP.CHAT_MESSAGE);
    const r21Ex = new PacketReader(s21Ex.payload, 3);
    expect(r21Ex.u16()).toBe(21);
    expect(r21Ex.str()).toContain("確認交易物品！");

    // Both confirm (`C2S 100 state=8`) -> atomic DB swap + `S2C 127(10)` with 2 CStockContainers + `S2C 198` + `S2C 194`
    gA.drainQueue();
    gB.drainQueue();
    gA.send(PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(8));
    await gA.waitForOpcode(S2C_OP.EXCHANGE_EVENT); // act=8 ack to A
    await gB.waitForOpcode(S2C_OP.EXCHANGE_EVENT); // act=8 notify B
    gB.send(PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(8));
    await gA.waitForOpcode(S2C_OP.EXCHANGE_EVENT); // act=8 notify A from B

    const s127DoneA = await gA.waitForOpcode(S2C_OP.EXCHANGE_EVENT);
    const r127Done = new PacketReader(s127DoneA.payload, 3);
    r127Done.u16();
    expect(r127Done.u8()).toBe(10); // act 10 = Completed!
    expect([r127Done.u32(), r127Done.u8(), r127Done.u32()]).toEqual([500, 1, itemA.sn]);
    readSystemTime(r127Done);
    expect([r127Done.u32(), r127Done.u8(), r127Done.u32()]).toEqual([200, 1, itemB.sn]);
    readSystemTime(r127Done);
    expect(r127Done.remaining).toBe(0);

    await gB.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(server.store.getCharacterBySn(snA)!.lucci).toBe(aLucciStart - 500 + 200);
    expect(server.store.getCharacterBySn(snB)!.lucci).toBe(bLucciStart - 200 + 500);
    expect(server.store.getInventoryItem(snB, itemA.sn)).not.toBeNull();
    expect(server.store.getInventoryItem(snA, itemB.sn)).not.toBeNull();

    // Exit back to Lobby (`C2S 78`)
    gA.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
    gB.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));

    // 3. C2S 295 (`CShopStageNew` preset sync refreshes S2C 194 without false S2C 103 BanChiefWhileShop!) & C2S 275 (`CShopTextDlg`)
    const invA = server.store.getInventory(snA);
    const targetInv = invA[0]!;
    gA.drainQueue();
    gA.send(PacketWriter.base(C2S_OP.SHOP_ENTRY_SYNC_ACK, 2).u8(0));
    const s194ShopSync = await gA.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(s194ShopSync.opcode).toBe(S2C_OP.INVENTORY_SYNC);
    await Bun.sleep(20);
    expect(gA.drainQueue().some((f) => f.opcode === S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC)).toBe(false);

    gA.drainQueue();
    gA.send(PacketWriter.base(C2S_OP.SET_CUSTOM_ITEM_META_TEXT, 2).u8(0).u8(1).u32(targetInv.sn).str("客製稱號文字"));
    await gA.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    expect(server.store.getInventoryItem(snA, targetInv.sn)!.meta).toBe("客製稱號文字");

    // 4. C2S 20 Whisper online (`S2C 23` + `S2C 49` echo) & offline (`S2C 24` code 0) & C2S 297 Memo codes (`11` / `12`)
    gA.drainQueue();
    gB.drainQueue();
    gA.send(PacketWriter.base(C2S_OP.WHISPER_CHAT, 2).str("exUserB").str("密語測試A"));
    const s23B = await gB.waitForOpcode(S2C_OP.WHISPER_MESSAGE);
    const r23B = new PacketReader(s23B.payload, 3);
    expect([r23B.u16(), r23B.str()]).toEqual([23, "exUserA : 密語測試A"]);
    const s49Echo = await gA.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
    const r49Echo = new PacketReader(s49Echo.payload, 3);
    r49Echo.u16();
    expect(r49Echo.str()).toContain("密語測試A");

    gA.send(PacketWriter.base(C2S_OP.WHISPER_CHAT, 2).str("notOnlineUser").str("有人嗎"));
    const s24Off = await gA.waitForOpcode(S2C_OP.WHISPER_ERROR);
    const r24Off = new PacketReader(s24Off.payload, 3);
    expect([r24Off.u16(), r24Off.u8(), r24Off.str()]).toEqual([24, 0, "notOnlineUser"]);

    gA.drainQueue();
    gA.send(PacketWriter.base(C2S_OP.MEMO_SEND, 2).str("exUserA").str("noSuchUser").str("hi"));
    const s242Miss = await gA.waitForOpcode(S2C_OP.MEMO_ACTION_ACK);
    const r242Miss = new PacketReader(s242Miss.payload, 3);
    expect([r242Miss.u16(), r242Miss.u8()]).toEqual([242, 11]); // WrongIDForSMS

    gA.send(PacketWriter.base(C2S_OP.MEMO_SEND, 2).str("exUserA").str("exUserA").str("hi"));
    const s242Self = await gA.waitForOpcode(S2C_OP.MEMO_ACTION_ACK);
    const r242Self = new PacketReader(s242Self.payload, 3);
    expect([r242Self.u16(), r242Self.u8()]).toEqual([242, 12]); // CannotSendMsgMySelf

    gA.close();
    gB.close();
  });

  test("In-client registration flow (C2S 34 -> S2C 5, C2S 35 -> S2C 6) & subsequent login", async () => {
    const ports = server.ports;
    const regClient = await SimClient.connect("127.0.0.1", ports.loginPort);

    // C2S 34: check available vs existing username
    regClient.send(PacketWriter.base(C2S_OP.CHECK_REGISTER_ID_OR_PT_ID, 2).u8(0).str("newClient99"));
    const s5Avail = await regClient.waitForOpcode(S2C_OP.CHECK_ID_RESULT);
    const r5Avail = new PacketReader(s5Avail.payload, 3);
    expect([r5Avail.u16(), r5Avail.u8()]).toEqual([5, 0]);

    regClient.send(PacketWriter.base(C2S_OP.CHECK_REGISTER_ID_OR_PT_ID, 2).u8(0).str("player1"));
    const s5Dup = await regClient.waitForOpcode(S2C_OP.CHECK_ID_RESULT);
    const r5Dup = new PacketReader(s5Dup.payload, 3);
    expect([r5Dup.u16(), r5Dup.u8()]).toEqual([5, 1]);

    // C2S 35: register account -> S2C 6 (0 OK), duplicate -> S2C 6 (1)
    regClient.send(PacketWriter.base(C2S_OP.REGISTER_ACCOUNT_AND_PT_ID, 2).str("newClient99").str("secret99").str("註冊新玩家").str("").str("").u8(0).str("").str(""));
    const s6Ok = await regClient.waitForOpcode(S2C_OP.REGISTER_RESULT);
    const r6Ok = new PacketReader(s6Ok.payload, 3);
    expect([r6Ok.u16(), r6Ok.u8()]).toEqual([6, 0]);

    regClient.send(PacketWriter.base(C2S_OP.REGISTER_ACCOUNT_AND_PT_ID, 2).str("newClient99").str("secret99").str("註冊新玩家").str("").str("").u8(0).str("").str(""));
    const s6Dup = await regClient.waitForOpcode(S2C_OP.REGISTER_RESULT);
    const r6Dup = new PacketReader(s6Dup.payload, 3);
    expect([r6Dup.u16(), r6Dup.u8()]).toEqual([6, 1]);
    // C2S 4 (`CNewUserDlg` TW 5 strings + u8 gender, no leading mode byte) -> S2C 6
    regClient.send(
      PacketWriter.base(C2S_OP.CREATE_ACCOUNT_REQUEST, 2).str("twNew04").str("pw04").str("台版新玩家").str("").str("").u8(1),
    );
    const s6C2s4 = await regClient.waitForOpcode(S2C_OP.REGISTER_RESULT);
    const r6C2s4 = new PacketReader(s6C2s4.payload, 3);
    expect([r6C2s4.u16(), r6C2s4.u8()]).toEqual([6, 0]);
    expect(server.store.getCharacterByCharId("twNew04")!.gender).toBe(1);
    regClient.close();

    // Verify new account logs in cleanly with autoRegister=false
    const loginReg = await SimClient.connect("127.0.0.1", ports.loginPort);
    loginReg.send(
      PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
        .u8(1)
        .encStr("newClient99", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
        .encStr("secret99", SOCKET_CONSTANTS.ENC_STR_KEY_PW).buffer(new Uint8Array(16)).u32(0),
    );
    const s4Ok = await loginReg.waitForOpcode(S2C_OP.LOGIN_RESULT);
    const r4Ok = new PacketReader(s4Ok.payload, 3);
    r4Ok.u16();
    expect(r4Ok.u8()).toBe(LOGIN_RESULT.OK);
    loginReg.close();

    // C2S 11's GI= packet layout is known, but no trusted web-token validator is implemented.
    // It must not accept a local password as a supposed SSO token.
    const webLogin = await SimClient.connect("127.0.0.1", ports.loginPort);
    webLogin.send(
      PacketWriter.base(C2S_OP.WEB_TOKEN_LOGIN, 2)
        .encStr("newClient99", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
        .encStr("secret99", SOCKET_CONSTANTS.ENC_STR_KEY_GI)
        .buffer(new Uint8Array(16))
        .u32(1),
    );
    const r4WebFail = new PacketReader((await webLogin.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
    expect([r4WebFail.u16(), r4WebFail.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.NOT_REGISTERED]);
    expect(server.store.getAccountByUsername("newClient99")?.username).toBe("newClient99");
    webLogin.close();
  });

  test("CA.exe Parity & Runtime Fixes: S2C 81 QuickJoin, Load-Disconnect Anti-Deadlock + Host Avatar, C2S 100 act=5, & 2P Admin Grant", async () => {
    const ports = server.ports;

    // 1. C2S 77 Quick Join (`sub_4C83BA` -> S2C 81 `[u8 0, u16 roomIdx, u32 roomSn, u8 mode, u8 obs]` & error `S2C 81(2)` CantFindEmptyRoom)
    const lQ1 = await performFullLogin(ports.loginPort, "quickA1", "pw1");
    const lQ2 = await performFullLogin(ports.loginPort, "quickB2", "pw2");
    const lQ3 = await performFullLogin(ports.loginPort, "quickC3", "pw3");
    const snQ1 = lQ1.chars[0]!.charSn;
    const snQ2 = lQ2.chars[0]!.charSn;
    const snQ3 = lQ3.chars[0]!.charSn;

    const { client: gQ1 } = await enterChannelClient(ports.gamePort, [{ charId: "quickA1", charSn: snQ1 }]);
    const { client: gQ2 } = await enterChannelClient(ports.gamePort, [{ charId: "quickB2", charSn: snQ2 }]);
    const { client: gQ3 } = await enterChannelClient(ports.gamePort, [{ charId: "quickC3", charSn: snQ3 }]);

    gQ2.drainQueue();
    gQ2.send(PacketWriter.base(C2S_OP.QUICK_JOIN_ROOM, 2).u8(1).u8(1).u8(0)); // no open rooms yet -> S2C 81(2)
    const s81Empty = await gQ2.waitForOpcode(S2C_OP.QUICK_JOIN_RESULT);
    const r81Empty = new PacketReader(s81Empty.payload, 3);
    expect([r81Empty.u16(), r81Empty.u8(), r81Empty.remaining]).toEqual([81, 2, 0]);

    gQ1.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("快速配對房").str("").u8(0).u8(1).u8(1).u8(0).u32(0));
    const s79Q = await gQ1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
    const r79Q = new PacketReader(s79Q.payload, 3);
    r79Q.u16();
    r79Q.u8();
    const qRoomIdx = r79Q.u16();
    const qRoomSn = r79Q.u32();

    gQ2.send(PacketWriter.base(C2S_OP.QUICK_JOIN_ROOM, 2).u8(1).u8(1).u8(0));
    const s81Ok = await gQ2.waitForOpcode(S2C_OP.QUICK_JOIN_RESULT);
    const r81Ok = new PacketReader(s81Ok.payload, 3);
    r81Ok.u16();
    expect(r81Ok.u8()).toBe(0);
    expect(r81Ok.u16()).toBe(qRoomIdx);
    expect(r81Ok.u32()).toBe(qRoomSn);
    expect(r81Ok.u8()).toBe(0); // specialRoomType (mode)
    expect(r81Ok.u8()).toBe(0); // observerFlag
    expect(r81Ok.remaining).toBe(0);

    gQ3.send(PacketWriter.base(C2S_OP.QUICK_JOIN_ROOM, 2).u8(1).u8(1).u8(0));
    await gQ3.waitForOpcode(S2C_OP.QUICK_JOIN_RESULT);

    // 2. Host migration sets remaining[0].avatar.isHost=true (byte0=0x02) & emits S2C 104 + load-disconnect unlocks match start!
    gQ1.close();
    await gQ2.waitForOpcode(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC);
    const s104Promo = await gQ2.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
    const r104Promo = new PacketReader(s104Promo.payload, 3);
    r104Promo.u16();
    expect(r104Promo.u8()).toBe(1);
    expect(r104Promo.buffer(3)[0]).toBe(0x02);
    const rmState = server.rooms.getRoom(qRoomSn)!;
    expect(rmState.hostSlot).toBe(1);
    expect(rmState.slots[1]!.ready).toBe(true);
    expect(rmState.slots[1]!.avatar.isHost).toBe(true);
    expect(rmState.slots[1]!.avatar.rawByte0).toBe(0x02);

    gQ3.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
    await gQ2.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
    gQ2.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
    await gQ2.waitForOpcode(S2C_OP.GAME_START_MATCH);
    await gQ3.waitForOpcode(S2C_OP.GAME_START_MATCH);

    // Host gQ2 finishes loading first; gQ3 disconnects before sending C2S 127 -> anti-deadlock sends S2C 135 + 137!
    gQ2.drainQueue();
    gQ2.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
    await Bun.sleep(20);
    gQ3.close();
    const s135AntiDeadlock = await gQ2.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
    const s137AntiDeadlock = await gQ2.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
    expect(s135AntiDeadlock.opcode).toBe(S2C_OP.GAME_INIT_SYNC);
    expect(s137AntiDeadlock.opcode).toBe(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
    gQ2.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));

    // 3. C2S 100 act=5 (`CA.exe CExchangeDlg` OK button) + itemId lookup completes exchange cleanly
    server.store.grantItemToChar(snQ2, 2001, 1, 30);
    const exLogin = await performFullLogin(ports.loginPort, "quickExPeer", "pw3");
    const snPeer = exLogin.chars[0]!.charSn;
    const { client: gPeer } = await enterChannelClient(ports.gamePort, [{ charId: "quickExPeer", charSn: snPeer }]);

    gQ2.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(0).str("quickExPeer"));
    await gPeer.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT);
    gPeer.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(1).str("quickB2"));
    await gQ2.waitForOpcode(S2C_OP.EXCHANGE_EVENT);
    await gPeer.waitForOpcode(S2C_OP.EXCHANGE_EVENT);

    // Offer using itemId=2001 -> server resolves to exact owned SN and executes trade via act=5!
    const offer2001 = PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(3).u32(0).u8(1).u32(2001);
    writeSystemTime(offer2001, Date.now() + 86_400_000);
    gQ2.send(offer2001);
    await gPeer.waitForOpcode(S2C_OP.EXCHANGE_OFFER_CONTAINER);

    gQ2.drainQueue();
    gPeer.drainQueue();
    gQ2.send(PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(5));
    gPeer.send(PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(5));
    let gotAct10 = false;
    for (let attempt = 0; attempt < 6; attempt++) {
      const s127Act5 = await gQ2.waitForOpcode(S2C_OP.EXCHANGE_EVENT);
      const rAct = new PacketReader(s127Act5.payload, 3);
      rAct.u16();
      if (rAct.u8() === 10) {
        gotAct10 = true;
        break;
      }
    }
    expect(gotAct10).toBe(true);
    expect(server.store.getInventory(snPeer).some((i) => i.item_id === 2001)).toBe(true);
    gQ2.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
    gPeer.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));

    // 4. 2P Session POST /api/grant refreshes localChars[1] + pushes 2-player S2C 194 & S2C 198(cash)
    const login2p = await SimClient.connect("127.0.0.1", ports.loginPort);
    login2p.send(
      PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
        .u8(2)
        .encStr("dualAdminUser", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
        .encStr("pw2p", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
        .encStr("dualAdminUser2p", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
        .encStr("pw2p", SOCKET_CONSTANTS.ENC_STR_KEY_PW).buffer(new Uint8Array(16)).u32(0),
    );
    const s4Dual = await login2p.waitForOpcode(S2C_OP.LOGIN_RESULT);
    const dualChars = parseS2C4Success(s4Dual);
    expect(dualChars.length).toBe(2);
    login2p.close();

    const { client: gDual } = await enterChannelClient(
      ports.gamePort,
      dualChars.map((c) => ({ charId: c.charId, charSn: c.charSn })),
    );
    await gDual.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
    gDual.drainQueue();

    const adminBase = `http://127.0.0.1:${ports.adminPort}`;
    const g2pRes = await fetch(`${adminBase}/api/grant`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        charId: dualChars[1]!.charId,
        deltaLucci: 1234,
        deltaCash: 555,
        itemId: 2003,
      }),
    });
    expect(g2pRes.status).toBe(200);
    const s198Dual = await gDual.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
    const r198Dual = new PacketReader(s198Dual.payload, 3);
    r198Dual.u16();
    expect(r198Dual.u32()).toBe(10555);
    const s194Dual = await gDual.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    const r194Dual = new PacketReader(s194Dual.payload, 3);
    r194Dual.u16();
    expect(r194Dual.u8()).toBe(2); // Both 1P and 2P inventories pushed!
    expect(server.store.getInventory(dualChars[1]!.charSn).some((i) => i.item_id === 2003)).toBe(true);

    // 5. 2P C2S 106 & C2S 295 preserve both localChars inventories (cnt === 2)
    gDual.drainQueue();
    gDual.send(PacketWriter.base(C2S_OP.REFRESH_INVENTORY, 2));
    const s194_106 = await gDual.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    const r194_106 = new PacketReader(s194_106.payload, 3);
    r194_106.u16();
    expect(r194_106.u8()).toBe(2);

    gDual.send(PacketWriter.base(C2S_OP.SHOP_ENTRY_SYNC_ACK, 2).u8(1));
    const s194_295 = await gDual.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    const r194_295 = new PacketReader(s194_295.payload, 3);
    r194_295.u16();
    expect(r194_295.u8()).toBe(2);

    // 6. C2S 150 (`sub_4D18B3` sent with C2S 89 in CPrepareStage::sub_4D2D9E) does NOT launch match; C2S 96 -> S2C 108; C2S 82(roomIdx, roomSn) -> room restore
    gDual.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).u8(0).str("Sync150Room").u8(0));
    const s79Sync = await gDual.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
    const r79Sync = new PacketReader(s79Sync.payload, 3);
    r79Sync.u16();
    expect(r79Sync.u8()).toBe(0);
    const syncRoomIdx = r79Sync.u16();
    const syncRoomSn = r79Sync.u32();
    await gDual.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);
    gDual.drainQueue();

    gDual.send(PacketWriter.base(C2S_OP.SELECT_SLOT_CHARACTER, 2).u8(0).u8(4));
    gDual.send(PacketWriter.base(C2S_OP.PREPARE_CHAR_SELECT_SYNC_ACK, 2));
    const s106Dual = await gDual.waitForOpcode(S2C_OP.ROOM_SLOT_CHARACTER);
    expect(s106Dual.opcode).toBe(S2C_OP.ROOM_SLOT_CHARACTER);
    await Bun.sleep(25);
    expect(gDual.drainQueue().some((f) => f.opcode === S2C_OP.GAME_START_MATCH)).toBe(false);
    expect(server.rooms.getRoom(syncRoomSn)!.stateFlag).toBe(0);

    gDual.send(PacketWriter.base(C2S_OP.ADJUST_PRACTICE_AI_LEVEL, 2).u8(2).u8(1));
    const s108Up = await gDual.waitForOpcode(S2C_OP.PRACTICE_AI_LEVEL);
    const r108Up = new PacketReader(s108Up.payload, 3);
    expect([r108Up.u16(), r108Up.u8(), r108Up.u16()]).toEqual([108, 2, 2]);

    gDual.send(PacketWriter.base(C2S_OP.ADJUST_PRACTICE_AI_LEVEL, 2).u8(2).u8(0));
    const s108Down = await gDual.waitForOpcode(S2C_OP.PRACTICE_AI_LEVEL);
    const r108Down = new PacketReader(s108Down.payload, 3);
    expect([r108Down.u16(), r108Down.u8(), r108Down.u16()]).toEqual([108, 2, 1]);

    gDual.send(PacketWriter.base(C2S_OP.RETURN_FROM_SHOP_OR_MARKET, 2).u16(syncRoomIdx).u32(syncRoomSn));
    const s102Restore = await gDual.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);
    expect(s102Restore.opcode).toBe(S2C_OP.ROOM_SLOT_JOIN);

    gDual.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));

    // 7. Practice Room (`C2S 81` -> `S2C 88` stage 19, `S2C 104` Practice AI, `C2S 90 -> S2C 107 u16 aiLevel`, `C2S 153 -> S2C 148(type=3)`),
    //    plus `C2S 309` pass-checked purchase & 2P `C2S 303` inventory sync
    gDual.drainQueue();
    gDual.send(PacketWriter.base(C2S_OP.STAGE_EQUIP_REFRESH_ACK, 2));
    const s194_303 = await gDual.waitForOpcode(S2C_OP.INVENTORY_SYNC);
    const r194_303 = new PacketReader(s194_303.payload, 3);
    r194_303.u16();
    expect(r194_303.u8()).toBe(2);

    gDual.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM_WITH_PASSWORD, 2).str("pw2p").u32(1001).u32(0));
    const s199Pass = await gDual.waitForOpcode(S2C_OP.SHOP_BUY_RESULT);
    const r199Pass = new PacketReader(s199Pass.payload, 3);
    r199Pass.u16();
    expect(r199Pass.u8()).toBe(0);

    gQ2.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
    await Bun.sleep(20);
    gQ2.drainQueue();
    gQ2.send(PacketWriter.base(C2S_OP.CREATE_PRACTICE_ROOM, 2).u8(1).u8(1).u32(0));
    const s88Prac = await gQ2.waitForOpcode(S2C_OP.PRACTICE_ROOM_RESULT);
    const r88Prac = new PacketReader(s88Prac.payload, 3);
    expect(r88Prac.u16()).toBe(88);
    expect(r88Prac.u8()).toBe(0);
    r88Prac.u16();
    const pracRoomSn = r88Prac.u32();
    const s104Prac = await gQ2.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
    const r104Prac = new PacketReader(s104Prac.payload, 3);
    r104Prac.u16();
    expect(r104Prac.u8()).toBe(1); // default AI bot slot 1
    const aiAvatar = r104Prac.buffer(3);
    expect(aiAvatar[0]).toBe(0x00); // bit 0=0 (open slot with AI enabled)
    expect(aiAvatar[2]).toBe(2); // distinct from host char_color=1 (`sub_4D453A`)
    expect(r104Prac.u8()).toBe(1); // hasAi=1
    expect(r104Prac.u16()).toBe(1); // aiLevel=1
    expect(server.rooms.getRoom(pracRoomSn)!.mode).toBe(15);

    gQ2.send(PacketWriter.base(C2S_OP.TOGGLE_SLOT_OPEN_MASK, 2).u8((2 << 4) | 0)); // open slot 2 with AI (`v8 == 0` in `sub_4D0B76`)
    const s107Prac = await gQ2.waitForOpcode(S2C_OP.ROOM_SLOT_OPEN_MASK);
    const r107Prac = new PacketReader(s107Prac.payload, 3);
    expect([r107Prac.u16(), r107Prac.u8(), r107Prac.u16()]).toEqual([107, (2 << 4) | 0, 1]);

    // Practice AI character select (`sub_4D0813` -> `sub_4D089D`): slot 1 updates AI bot charId=4
    gQ2.send(PacketWriter.base(C2S_OP.SELECT_SLOT_CHARACTER, 2).u8(1).u8(4));
    const s106Prac = await gQ2.waitForOpcode(S2C_OP.ROOM_SLOT_CHARACTER);
    const r106Prac = new PacketReader(s106Prac.payload, 3);
    expect([r106Prac.u16(), r106Prac.u8(), r106Prac.u8()]).toEqual([106, 1, 4]);

    // Practice human ready toggle MUST emit S2C 104 with isAi=0 and host bit 0x02 preserved
    gQ2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1).u32(0));
    const s104Human = await gQ2.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
    const r104Human = new PacketReader(s104Human.payload, 3);
    r104Human.u16();
    expect(r104Human.u8()).toBe(0);
    expect(r104Human.buffer(3)[0]).toBe(0x02);
    expect(r104Human.u8()).toBe(0);
    expect(r104Human.remaining).toBe(0);

    // C2S 47 must fail closed when this auto-registered account has no stored SSN.
    gQ2.send(PacketWriter.base(C2S_OP.CHECK_SSN, 2).str("TestUser").str("A123456789"));
    const s62 = await gQ2.waitForOpcode(S2C_OP.SSN_CHECK_RESULT);
    const r62 = new PacketReader(s62.payload, 3);
    expect([r62.u16(), r62.u8()]).toEqual([S2C_OP.SSN_CHECK_RESULT, SSN_CHECK_RESULT.ERROR_CHECK_SSN]);

    // Keep gPeer in lobby so we can confirm Practice room leave does NOT leak S2C 85 to lobby
    gPeer.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
    await Bun.sleep(20);
    gPeer.drainQueue();

    server.rooms.matchReturnDelayMs = 20;
    gQ2.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
    await gQ2.waitForOpcode(S2C_OP.GAME_START_MATCH);
    gQ2.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
    await gQ2.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
    sendPlayerElimination(gQ2, 1); // kill Practice AI bot in slot 1 (slot 2 still alive!)
    sendPlayerElimination(gQ2, 2); // kill Practice AI bot in slot 2 -> auto end match!
    const s148Prac = await gQ2.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT);
    const r148Prac = new PacketReader(s148Prac.payload, 3);
    expect([r148Prac.u16(), r148Prac.u8(), r148Prac.u8(), r148Prac.u8(), r148Prac.u8(), r148Prac.u8()]).toEqual([
      148, 0, 0, 0, 0, 0,
    ]);
    const s153Prac = await gQ2.waitForOpcode(S2C_OP.GAME_RETURN_TO_ROOM);
    const r153Prac = new PacketReader(s153Prac.payload, 3);
    expect([r153Prac.u16(), r153Prac.u8(), r153Prac.u8()]).toEqual([153, 3, 0]); // Practice stage 19 return!
    gQ2.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
    await Bun.sleep(25);
    expect(gPeer.drainQueue().some((f) => f.opcode === S2C_OP.LOBBY_ROOM_DELTA)).toBe(false);

    gQ2.close();
    gPeer.close();
    gDual.close();
  });

  test("CA.exe Full Parity Audit: 2P long charId C2S 6 (`sub_5D8A3F`), UDP `sub_4ED400` / `[0x05,0x00]`, auto `S2C 135/136/137`, & 3-byte `C2S 153`", async () => {
    const ports = server.ports;
    const prevMatchInitDelayMs = server.rooms.matchInitDelayMs;
    const prevMatchReturnDelayMs = server.rooms.matchReturnDelayMs;

    // 1. 2P `C2S 6` (`sub_5D8A3F` +1B footer, no `field7`) with Entry 1 charId >= 18 bytes MUST parse cleanly
    const longId2P = "long_second_char_id_2p";
    const accInfo = await performFullLogin(ports.loginPort, "p2_audit_1", "pw123", 2, longId2P, "pw123");
    expect(accInfo.chars.length).toBe(2);
    const [c0, c1] = accInfo.chars;

    const chan2P = await SimClient.connect("127.0.0.1", ports.gamePort);
    chan2P.send(
      PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
        .u8(2)
        .str(c0!.charId)
        .u32(c0!.charSn)
        .str(c1!.charId)
        .u32(c1!.charSn)
        .u8(0), // sub_5D8A3F 1B trailer
    );
    const s19 = await chan2P.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
    expect(parseS2C19Chars(s19).length).toBe(2);
    await chan2P.waitForOpcode(S2C_OP.ENTER_LOBBY_STAGE);

    // 2. Enter Practice room -> start WITHOUT sending C2S 127; trigger S2C 135/136/137 via decompilation-derived CA.exe UDP `sub_4ED400`
    chan2P.send(PacketWriter.base(C2S_OP.CREATE_PRACTICE_ROOM, 2).u8(1).u8(0).u32(0));
    const s88 = await chan2P.waitForOpcode(S2C_OP.PRACTICE_ROOM_RESULT);
    const r88 = new PacketReader(s88.payload, 3);
    r88.u16();
    expect(r88.u8()).toBe(0);
    const pracIdx = r88.u16();
    const pracSn = r88.u32();
    const rm = server.rooms.getRoom(pracSn)!;

    // Test UDP [0x05, 0x00] (ladder echo; wire bytes of the CA.exe probe are `00 05`, see PROJECT_AUDIT UDP C.21) + `sub_4ED400` ([0x01, 0x00, u32LE charSn, u16LE roomIdx, u32LE roomKey])
    const gotAck5: boolean[] = [];
    const gotKeepalive: boolean[] = [];
    const udpSock = await Bun.udpSocket({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        data(_s, buf) {
          for (const f of decodeMtudpFrames(Uint8Array.from(buf))) {
            if (f.length === 2 && f[0] === 0x05 && f[1] === 0x00) gotAck5.push(true);
            if (f.length === 1 && f[0] === 0x04) gotKeepalive.push(true);
          }
        },
      },
    });
    try {
      const ladderCheck = new Uint8Array(16);
      ladderCheck[0] = 0x05;
      ladderCheck[1] = 0x00;
      udpSock.send(encodeMtudpFrames([ladderCheck]), ports.udpRelayPort, "127.0.0.1");

      server.rooms.matchInitDelayMs = 5000; // prove UDP `sub_4ED400` triggers S2C 135/136/137 immediately without fallback!
      server.rooms.matchReturnDelayMs = 20;
      chan2P.drainQueue();
      chan2P.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await chan2P.waitForOpcode(S2C_OP.GAME_START_MATCH);

      const syncBuf = Buffer.alloc(16);
      // CA.exe `sub_4ED400` (`L212779..212784`): `sub_669020` (u16 BE=1) + `sub_669030` (u32 BE)
      syncBuf.writeUInt16BE(1, 0);
      syncBuf.writeUInt32BE(c0!.charSn, 2);
      syncBuf.writeUInt16BE(pracIdx, 6);
      syncBuf.writeUInt32BE(rm.roomKey >>> 0, 8);
      udpSock.send(encodeMtudpFrames([Uint8Array.from(syncBuf)]), ports.udpRelayPort, "127.0.0.1");

      const s135 = await chan2P.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      const s136 = await chan2P.waitForOpcode(S2C_OP.GAME_SLOT_LOAD_READY);
      const s137 = await chan2P.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      expect(s135.opcode).toBe(S2C_OP.GAME_INIT_SYNC);
      const r136 = new PacketReader(s136.payload, 3);
      expect([r136.u16(), r136.u8()]).toEqual([136, 0]);
      expect(s137.opcode).toBe(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      await Bun.sleep(20);
      expect(gotAck5.length).toBeGreaterThanOrEqual(1);
      expect(gotKeepalive.length).toBeGreaterThanOrEqual(1);

      // A 3-byte C2S 153 cannot finish a Practice match or award Lucci; only an authenticated StageClear result may settle it.
      const preLucci0 = server.store.getCharacterBySn(c0!.charSn)!.lucci;
      const preLucci1 = server.store.getCharacterBySn(c1!.charSn)!.lucci;
      chan2P.drainQueue();
      chan2P.send(PacketWriter.base(C2S_OP.STAGE_CLEAR_FINISH, 2).u8(1).u8(0).u8(1));
      await Bun.sleep(20);
      const rejectedFinishFrames = chan2P.drainQueue();
      expect(
        rejectedFinishFrames.some(
          (f) => f.opcode === S2C_OP.GAME_MATCH_END_RESULT || f.opcode === S2C_OP.GAME_RETURN_TO_ROOM,
        ),
      ).toBe(false);
      expect(rm.stateFlag).toBe(ROOM_STATE_FLAG.PLAYING);
      expect(server.store.getCharacterBySn(c0!.charSn)!.lucci).toBe(preLucci0);
      expect(server.store.getCharacterBySn(c1!.charSn)!.lucci).toBe(preLucci1);
      server.rooms.forceEndMatch(rm, 0);
      await chan2P.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT);
      await chan2P.waitForOpcode(S2C_OP.GAME_RETURN_TO_ROOM);

      // Primary activeChar remains c0 (NOT overwritten by 2P companion c1) when purchasing via localSlot=0!
      chan2P.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(2001).u32(0));
      const s199P1 = await chan2P.waitForOpcode(S2C_OP.SHOP_BUY_RESULT);
      const r199P1 = new PacketReader(s199P1.payload, 3);
      expect([r199P1.u16(), r199P1.u8()]).toEqual([199, 0]);
      expect(server.store.getInventory(c0!.charSn).some((it) => it.item_id === 2001)).toBe(true);

      // 4. Verify `matchInitDelayMs` fallback sends S2C 135/136/137 when client sends neither C2S 127 nor UDP sync
      server.rooms.matchInitDelayMs = 40;
      chan2P.drainQueue();
      chan2P.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await chan2P.waitForOpcode(S2C_OP.GAME_START_MATCH);
      const s135Fallback = await chan2P.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      const s136Fallback = await chan2P.waitForOpcode(S2C_OP.GAME_SLOT_LOAD_READY);
      const s137Fallback = await chan2P.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      expect([s135Fallback.opcode, s136Fallback.opcode, s137Fallback.opcode]).toEqual([135, 136, 137]);

      // 5. 2P companion character (localChars[1]) Memo send/fetch/read/delete (`C2S 297..300`)
      chan2P.send(PacketWriter.base(C2S_OP.MEMO_SEND, 2).str(c1!.charId).str(c0!.charId).str("2P 測試紙條"));
      const s242 = await chan2P.waitForOpcode(S2C_OP.MEMO_ACTION_ACK);
      const r242 = new PacketReader(s242.payload, 3);
      expect([r242.u16(), r242.u8()]).toEqual([242, 10]);

      chan2P.send(PacketWriter.base(C2S_OP.MEMO_LIST_INBOX, 2).str(c0!.charId).u8(0));
      const s243 = await chan2P.waitForOpcode(S2C_OP.MEMO_INBOX_LIST);
      const r243 = new PacketReader(s243.payload, 3);
      expect([r243.u16(), r243.u8(), r243.u8()]).toEqual([243, 15, 1]);
      const memoId = r243.u32();
      expect(r243.str()).toBe(c1!.charId);
      expect(r243.str()).toBe("2P 測試紙條");

      chan2P.send(PacketWriter.base(C2S_OP.MEMO_DELETE_ONE, 2).str(c0!.charId).u32(memoId));
      await chan2P.waitForOpcode(S2C_OP.MEMO_NOTIFY_244);
      expect(server.store.getMemos(c0!.charId).length).toBe(0);
      chan2P.send(PacketWriter.base(C2S_OP.MEMO_DELETE, 2).str(c0!.charId));
      await chan2P.waitForOpcode(S2C_OP.MEMO_NOTIFY_245);
      expect(server.store.getMemos(c0!.charId).length).toBe(0);
    } finally {
      server.rooms.matchInitDelayMs = prevMatchInitDelayMs;
      server.rooms.matchReturnDelayMs = prevMatchReturnDelayMs;
      udpSock.close();
      chan2P.close();
    }
  });

  test("a gachapon prize the operator marks rare announces S2C 58 with client box 3001 (deterministic single-entry pool; unmarked prizes do not)", async () => {
    const ports = server.ports;
    const originalPool = server.store.listRewardPool("gachapon");
    const login = await performFullLogin(ports.loginPort, "rareSpinHost", "pwrare", 1);
    const who = login.chars[0]!;
    const { client } = await enterChannelClient(ports.gamePort, login.chars);
    try {
      const prizeItemId = 2001;
      const readS58 = (payload: Uint8Array): { box: number; prize: number } => {
        const r = new PacketReader(payload, 3);
        expect(r.u16()).toBe(S2C_OP.RARE_PRIZE_BROADCAST);
        return { box: r.u32(), prize: r.u32() };
      };

      // Marked entry, weight 1 and single-entry pool: every draw selects it.
      server.store.replaceRewardPool("gachapon", [
        { slot: 0, item_id: prizeItemId, qty: 1, weight: 1, label: "rare-star", rare: true },
      ]);
      const coin = server.store.grantItemToChar(who.charSn, 3001, 1, 365)!;
      client.drainQueue();
      client.send(PacketWriter.base(C2S_OP.GACHAPON_SPIN, 2).u32(coin.sn));
      const s255 = await client.waitForOpcode(S2C_OP.GACHAPON_RESULT);
      const r255 = new PacketReader(s255.payload, 3);
      expect([r255.u16(), r255.u8()]).toEqual([S2C_OP.GACHAPON_RESULT, 1]);
      const s58 = readS58((await client.waitForOpcode(S2C_OP.RARE_PRIZE_BROADCAST)).payload);
      expect(s58).toEqual({ box: 3001, prize: prizeItemId });
      expect(server.store.getInventoryItem(who.charSn, coin.sn)).toBeNull();

      // Same pool with the flag cleared: the prize is still awarded but nothing is announced.
      server.store.replaceRewardPool("gachapon", [
        { slot: 0, item_id: prizeItemId, qty: 1, weight: 1, label: "plain" },
      ]);
      const coin2 = server.store.grantItemToChar(who.charSn, 3001, 1, 365)!;
      client.drainQueue();
      client.send(PacketWriter.base(C2S_OP.GACHAPON_SPIN, 2).u32(coin2.sn));
      await client.waitForOpcode(S2C_OP.GACHAPON_RESULT);
      await client.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      await Bun.sleep(100);
      expect(client.drainQueue().some((f) => f.opcode === S2C_OP.RARE_PRIZE_BROADCAST)).toBe(false);
    } finally {
      server.store.replaceRewardPool(
        "gachapon",
        originalPool.map((e) => ({ slot: e.slot, item_id: e.item_id, qty: e.qty, weight: e.weight, label: e.label, rare: e.rare === 1 })),
      );
      client.close();
    }
  });

  test("2P Shop/Inventory Parity (C2S 271/279/286/307/312/329), Exchange Equip Cleanup, & Admin API Validation", async () => {
    const ports = server.ports;

    // 1. 2P session: 1P + 2P companion with independent items, tokens, and Lucci
    const l2p = await performFullLogin(ports.loginPort, "shop2pHost1", "pw2p", 2, "shop2pComp2", "pw2p");
    expect(l2p.chars.length).toBe(2);
    const p1 = l2p.chars[0]!;
    const p2 = l2p.chars[1]!;

    const { client: c2p } = await enterChannelClient(ports.gamePort, l2p.chars);
    try {
      const p1BeforeCount = server.store.getInventory(p1.charSn).length;
      const p2DelItem = server.store.grantItemToChar(p2.charSn, 2001, 1, 30)!;
      const p2BoxItem = server.store.grantItemToChar(p2.charSn, 2003, 1, 30)!;
      const p2Coin307 = server.store.grantItemToChar(p2.charSn, 3001, 1, 365)!;
      const p2Coin312 = server.store.grantItemToChar(p2.charSn, 3001, 1, 365)!;

      // C2S 271 { u32 p2DelItem.sn, u32 localSlot=1 } must delete ONLY 2P's item (even if 1P owns sn=1)!
      c2p.drainQueue();
      c2p.send(PacketWriter.base(C2S_OP.INVENTORY_DELETE_ITEM, 2).u32(p2DelItem.sn).u32(1));
      await c2p.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(server.store.getInventoryItem(p2.charSn, p2DelItem.sn)).toBeNull();
      expect(server.store.getInventory(p1.charSn).length).toBe(p1BeforeCount);

      // Configure a test-only rule for 2003 to exercise C2S 286's 2P owner resolution;
      // this fixture does not claim that item 2003 is an official coupon item.
      server.store.setItemCouponRule({ coupon_item_id: 2003, reward_item_id: 2002, reward_qty: 1, period_days: 30 });
      try {
        // C2S 286 { u32 p2BoxItem.sn } resolves owner across localChars & grants reward on 2P
        c2p.drainQueue();
        c2p.send(PacketWriter.base(C2S_OP.USE_BOX_OR_ITEM_COUPON, 2).u32(p2BoxItem.sn));
        const s204Box = await c2p.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
        const r204Box = new PacketReader(s204Box.payload, 3);
        expect([r204Box.u16(), r204Box.u8()]).toEqual([204, 15]);
        await c2p.waitForOpcode(S2C_OP.INVENTORY_SYNC);
        expect(server.store.getInventoryItem(p2.charSn, p2BoxItem.sn)).toBeNull();
        expect(server.store.getInventory(p2.charSn).some((it) => it.item_id === 2002)).toBe(true);
      } finally {
        server.store.removeItemCouponRule(2003);
      }

      // C2S 307 { u32 p2Coin307.sn } consumes 2P's coin token & awards prize onto 2P
      c2p.drainQueue();
      c2p.send(PacketWriter.base(C2S_OP.GACHAPON_SPIN, 2).u32(p2Coin307.sn));
      const s255 = await c2p.waitForOpcode(S2C_OP.GACHAPON_RESULT);
      const r255 = new PacketReader(s255.payload, 3);
      expect([r255.u16(), r255.u8(), r255.u32()]).toEqual([255, 1, p2Coin307.sn]);
      await c2p.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(server.store.getInventoryItem(p2.charSn, p2Coin307.sn)).toBeNull();

      // C2S 312 full 17-byte CA.exe wire layout for localSlot=1 (2P)
      c2p.drainQueue();
      c2p.send(PacketWriter.base(C2S_OP.MAGIC_BASKET_SPIN, 2).u8(1).u32(p2Coin312.sn).u32(3001).u32(0).u32(5));
      const s257 = await c2p.waitForOpcode(S2C_OP.MAGIC_BASKET_RESULT);
      const r257 = new PacketReader(s257.payload, 3);
      expect([r257.u16(), r257.u8(), r257.u32()]).toEqual([257, 1, p2Coin312.sn]);
      await c2p.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(server.store.getInventoryItem(p2.charSn, p2Coin312.sn)).toBeNull();

      // C2S 329 { u8 localSlot=1, u32 5 } credits 2P's Lucci & sends both S2C 198 and S2C 276
      const p1LucciBefore = server.store.getCharacterBySn(p1.charSn)!.lucci;
      const p2LucciBefore = server.store.getCharacterBySn(p2.charSn)!.lucci;
      c2p.drainQueue();
      c2p.send(PacketWriter.base(C2S_OP.EXCHANGE_CASH_TO_LUCCI, 2).u8(1).u32(5));
      await c2p.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
      const s276 = await c2p.waitForOpcode(S2C_OP.EXCHANGE_LUCCI_RESULT);
      const r276 = new PacketReader(s276.payload, 3);
      expect([r276.u16(), r276.u16(), r276.u32(), r276.u32(), r276.remaining]).toEqual([
        276,
        0,
        p2LucciBefore + 500,
        0,
        0,
      ]);
      expect(server.store.getCharacterBySn(p1.charSn)!.lucci).toBe(p1LucciBefore);
      expect(server.store.getCharacterBySn(p2.charSn)!.lucci).toBe(p2LucciBefore + 500);

      // C2S 279 1P -> 2P local gift updates 2P inventory & pushes S2C 194 locally
      const p2CountBeforeGift = server.store.getInventory(p2.charSn).length;
      c2p.drainQueue();
      c2p.send(PacketWriter.base(C2S_OP.SHOP_GIFT_OR_PRESENT_ITEM, 2).u32(2001).str(p2.charId).str("給2P禮物").u8(1));
      await c2p.waitForOpcode(S2C_OP.SHOP_PRESENT_RESULT);
      await c2p.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(server.store.getInventory(p2.charSn).length).toBe(p2CountBeforeGift + 1);
    } finally {
      c2p.close();
    }

    // 2. Admin HTML escaping + POST validation (400 instead of 500 / SQLite corruption)
    const adminBase = `http://127.0.0.1:${ports.adminPort}`;
    const html = await fetch(adminBase).then((r) => r.text());
    expect(html).toContain('data-char="');
    expect(html).toContain("kick(this.dataset.char)");

    const badShop = await fetch(`${adminBase}/api/shop`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ item_id: "not-a-number", name: "x", price_lucci: 0, price_cash: 0 }),
    });
    expect(badShop.status).toBe(400);

    const badCoupon = await fetch(`${adminBase}/api/coupons`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: "   " }),
    });
    expect(badCoupon.status).toBe(400);
    const oversizedCouponCode = await fetch(`${adminBase}/api/coupons`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: "X".repeat(65) }),
    });
    expect(oversizedCouponCode.status).toBe(400);

    const badGrant = await fetch(`${adminBase}/api/grant`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ charId: "player1", deltaLucci: "oops" }),
    });
    expect(badGrant.status).toBe(400);
    const oversizedGrantItemId = await fetch(`${adminBase}/api/grant`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ charId: p1.charId, itemId: 0x1_0000_0000 }),
    });
    expect(oversizedGrantItemId.status).toBe(400);

    const badBan = await fetch(`${adminBase}/api/ban`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "player1", minutes: "abc" }),
    });
    expect(badBan.status).toBe(400);

    const badKick = await fetch(`${adminBase}/api/kick`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target: "" }),
    });
    expect(badKick.status).toBe(400);

    // 3. In-match CItemMan LCG item sync (`S2C 113` roomKey -> `C2S 142 -> S2C 141`) & dynamic spawn (`C2S 131 -> S2C 180 -> C2S 142`)
    const { simulateMatchItemTable } =
      require("../src/protocol/fxidx.ts") as typeof import("../src/protocol/fxidx.ts");
    const lItem = await performFullLogin(ports.loginPort, "itemSyncHost", "pwitem", 1);
    const { client: cItem } = await enterChannelClient(ports.gamePort, lItem.chars);
    try {
      cItem.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("道具同步房").str("").u8(0).u8(1).u8(1).u8(0).u32(0));
      await cItem.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
      cItem.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      const s113Item = await cItem.waitForOpcode(S2C_OP.GAME_START_MATCH);
      const r113Item = new PacketReader(s113Item.payload, 3);
      r113Item.u16(); // opcode
      const roomKey = r113Item.u32();
      const mapId = r113Item.u16();
      const mapPath = r113Item.str();
      expect(mapId).toBe(302);
      expect(mapPath).toBe("Village10");

      await cItem.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      await cItem.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      const expectedMapItems = server.smartData.fxGameData
        ? simulateMatchItemTable(server.smartData.fxGameData, mapPath, roomKey)
        : new Map([[0, 1]]);
      const [firstIdx, firstKind] = expectedMapItems.entries().next().value as [number, number];

      cItem.drainQueue();
      cItem.send(PacketWriter.base(C2S_OP.GAME_PICKUP_ITEM, 2).u8(0).u8(firstIdx).u8(2).u8(3));
      const s141Pre = await cItem.waitForOpcode(S2C_OP.GAME_ITEM_PICKUP);
      const r141Pre = new PacketReader(s141Pre.payload, 3);
      expect([r141Pre.u16(), r141Pre.u8(), r141Pre.u8(), r141Pre.u8()]).toEqual([141, 0, firstIdx, firstKind]);

      // Runtime spawn via C2S 131 allocates dynamic itemIdx=125 -> S2C 180 -> C2S 142 confirms exact itemKind=5
      cItem.send(PacketWriter.base(C2S_OP.GAME_SPAWN_DROPPED_ITEMS, 2).u8(1).u8(5).u8(6).u8(7));
      const s180 = await cItem.waitForOpcode(S2C_OP.GAME_SPAWN_NEW_ITEM);
      const r180 = new PacketReader(s180.payload, 3);
      expect([r180.u16(), r180.u8(), r180.u8(), r180.u8(), r180.u8()]).toEqual([180, 125, 5, 6, 7]);

      // Off-board pickup coordinates (gy=13 is past the 13-row tile grid) are dropped without consuming the item.
      cItem.drainQueue();
      cItem.send(PacketWriter.base(C2S_OP.GAME_PICKUP_ITEM, 2).u8(0).u8(125).u8(13).u8(7));
      await Bun.sleep(30);
      expect(cItem.drainQueue().some((f) => f.opcode === S2C_OP.GAME_ITEM_PICKUP)).toBe(false);

      cItem.send(PacketWriter.base(C2S_OP.GAME_PICKUP_ITEM, 2).u8(0).u8(125).u8(6).u8(7));
      const s141Dyn = await cItem.waitForOpcode(S2C_OP.GAME_ITEM_PICKUP);
      const r141Dyn = new PacketReader(s141Dyn.payload, 3);
      expect([r141Dyn.u16(), r141Dyn.u8(), r141Dyn.u8(), r141Dyn.u8()]).toEqual([141, 0, 125, 5]);
    } finally {
      cItem.close();
    }
  });

  test("Bula C2S 139 validates sender slot and territory board coordinates", async () => {
    const ports = server.ports;
    const lHost = await performFullLogin(ports.loginPort, "bulaAuditHost", "pwbula", 1);
    const lGuest = await performFullLogin(ports.loginPort, "bulaAuditGuest", "pwbula", 1);
    const { client: cHost } = await enterChannelClient(ports.gamePort, lHost.chars);
    const { client: cGuest } = await enterChannelClient(ports.gamePort, lGuest.chars);

    try {
      cHost.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2)
          .str("圈地驗證房")
          .str("")
          .u8(0)
          .u8(1)
          .u8(1)
          .u8(ROOM_MODE.BULA)
          .u32(0),
      );
      const s79 = await cHost.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
      const r79 = new PacketReader(s79.payload, 3);
      expect([r79.u16(), r79.u8()]).toEqual([S2C_OP.CREATE_ROOM_RESULT, 0]);
      const roomIdx = r79.u16();
      const roomSn = r79.u32();
      expect(r79.u8()).toBe(1);
      expect(r79.u8()).toBe(ROOM_MODE.BULA);

      cGuest.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(roomIdx).u32(roomSn).u8(0).u8(1).u8(1));
      const s80 = await cGuest.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      expect(new PacketReader(s80.payload, 3).u16()).toBe(S2C_OP.JOIN_ROOM_RESULT);

      const rm = server.rooms.getRoom(roomSn)!;
      const hostSlot = rm.slots.findIndex((slot) => slot.charSn === lHost.chars[0]!.charSn);
      const guestSlot = rm.slots.findIndex((slot) => slot.charSn === lGuest.chars[0]!.charSn);
      expect(rm.mode).toBe(ROOM_MODE.BULA);
      expect(hostSlot).toBeGreaterThanOrEqual(0);
      expect(guestSlot).toBeGreaterThanOrEqual(0);
      expect(hostSlot).not.toBe(guestSlot);

      cGuest.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1).u32(0));
      await Bun.sleep(20);
      cHost.drainQueue();
      cGuest.drainQueue();
      cHost.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await cHost.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await cGuest.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await cHost.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      await cGuest.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      await cHost.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      await cGuest.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      cHost.drainQueue();
      cGuest.drainQueue();
      const initialItemKinds = Array.from(rm.itemKindByIdx ?? new Map<number, number>());

      // An occupied guest slot is not a valid territory owner when the host sends C2S 139.
      cHost.send(
        PacketWriter.base(C2S_OP.BULA_CAPTURE_TERRITORY, 2)
          .u8(guestSlot)
          .u8(1)
          .u8(2)
          .u8(2)
          .u8(1)
          .u8(7)
          .u8(3)
          .u8(4),
      );
      await Bun.sleep(20);
      expect([...cHost.drainQueue(), ...cGuest.drainQueue()].filter((frame) => frame.opcode === S2C_OP.BULA_TERRITORY_CAPTURE)).toHaveLength(0);
      expect(rm.bulaOwners?.size).toBe(0);
      expect(Array.from(rm.itemKindByIdx ?? [])).toEqual(initialItemKinds); // rejected claims cannot allocate spoofed drops

      // The native receiver indexes a 13x15 bitmap before validating a tile; reject both row and column overflow.
      cHost.send(
        PacketWriter.base(C2S_OP.BULA_CAPTURE_TERRITORY, 2)
          .u8(hostSlot)
          .u8(2)
          .u8(13)
          .u8(1)
          .u8(0)
          .u8(15)
          .u8(0),
      );
      await Bun.sleep(20);
      expect([...cHost.drainQueue(), ...cGuest.drainQueue()].filter((frame) => frame.opcode === S2C_OP.BULA_TERRITORY_CAPTURE)).toHaveLength(0);
      expect(rm.bulaOwners?.size).toBe(0);

      // A truncated drop tuple must not partially commit its otherwise-valid territory cells.
      cHost.send(
        PacketWriter.base(C2S_OP.BULA_CAPTURE_TERRITORY, 2)
          .u8(hostSlot)
          .u8(1)
          .u8(6)
          .u8(6)
          .u8(1)
          .u8(7),
      );
      await Bun.sleep(20);
      expect([...cHost.drainQueue(), ...cGuest.drainQueue()].filter((frame) => frame.opcode === S2C_OP.BULA_TERRITORY_CAPTURE)).toHaveLength(0);
      expect(rm.bulaOwners?.size).toBe(0);
      expect(Array.from(rm.itemKindByIdx ?? [])).toEqual(initialItemKinds);

      // A valid sender-owned capture still relays territory and its runtime drop normally.
      cHost.send(
        PacketWriter.base(C2S_OP.BULA_CAPTURE_TERRITORY, 2)
          .u8(hostSlot)
          .u8(2)
          .u8(3)
          .u8(4)
          .u8(3)
          .u8(5)
          .u8(1)
          .u8(7)
          .u8(3)
          .u8(4),
      );
      const s179 = await cGuest.waitForOpcode(S2C_OP.BULA_TERRITORY_CAPTURE);
      const r179 = new PacketReader(s179.payload, 3);
      expect([
        r179.u16(),
        r179.u8(),
        r179.u8(),
        r179.u8(),
        r179.u8(),
        r179.u8(),
        r179.u8(),
        r179.u8(),
        r179.u8(),
        r179.u8(),
      ]).toEqual([S2C_OP.BULA_TERRITORY_CAPTURE, hostSlot, 2, 3, 4, 3, 5, 1, 1, 7]);
      const bulaItemIdx = r179.u8();
      expect([bulaItemIdx, r179.u8(), r179.u8(), r179.remaining]).toEqual([125, 3, 4, 0]);
      expect(rm.itemKindByIdx?.get(bulaItemIdx)).toBe(7);
      expect(rm.bulaOwners?.get(3 * 15 + 4)).toBe(hostSlot);
      expect(rm.bulaOwners?.get(3 * 15 + 5)).toBe(hostSlot);

      cHost.send(PacketWriter.base(C2S_OP.GAME_PICKUP_ITEM, 2).u8(0).u8(bulaItemIdx).u8(3).u8(4));
      const s141 = await cGuest.waitForOpcode(S2C_OP.GAME_ITEM_PICKUP);
      const r141 = new PacketReader(s141.payload, 3);
      expect([r141.u16(), r141.u8(), r141.u8(), r141.u8()]).toEqual([S2C_OP.GAME_ITEM_PICKUP, 0, bulaItemIdx, 7]);
      cHost.drainQueue();

      // Replaying an already-owned cell must not multiply its client-side points or spawn another drop.
      const itemKindsAfterValidDrop = Array.from(rm.itemKindByIdx ?? []);
      cHost.send(
        PacketWriter.base(C2S_OP.BULA_CAPTURE_TERRITORY, 2)
          .u8(hostSlot)
          .u8(1)
          .u8(3)
          .u8(4)
          .u8(1)
          .u8(7)
          .u8(6)
          .u8(6),
      );
      await Bun.sleep(20);
      expect([...cHost.drainQueue(), ...cGuest.drainQueue()].filter((frame) => frame.opcode === S2C_OP.BULA_TERRITORY_CAPTURE)).toHaveLength(0);
      expect(Array.from(rm.itemKindByIdx ?? [])).toEqual(itemKindsAfterValidDrop);

      // 0xFF is the native no-drop sentinel, not a valid item kind; duplicate cells count only once.
      cHost.send(
        PacketWriter.base(C2S_OP.BULA_CAPTURE_TERRITORY, 2)
          .u8(hostSlot)
          .u8(2)
          .u8(6)
          .u8(6)
          .u8(6)
          .u8(6)
          .u8(1)
          .u8(0xff)
          .u8(3)
          .u8(4),
      );
      const s179NoDrop = await cGuest.waitForOpcode(S2C_OP.BULA_TERRITORY_CAPTURE);
      const r179NoDrop = new PacketReader(s179NoDrop.payload, 3);
      expect([
        r179NoDrop.u16(),
        r179NoDrop.u8(),
        r179NoDrop.u8(),
        r179NoDrop.u8(),
        r179NoDrop.u8(),
        r179NoDrop.u8(),
        r179NoDrop.u8(),
        r179NoDrop.remaining,
      ]).toEqual([S2C_OP.BULA_TERRITORY_CAPTURE, hostSlot, 1, 6, 6, 1, 0, 0]);
      expect(Array.from(rm.itemKindByIdx ?? [])).toEqual(itemKindsAfterValidDrop);

      cGuest.send(PacketWriter.base(C2S_OP.BULA_REQUEST_BOARD_SYNC, 2).u8(0));
      const s178 = await cGuest.waitForOpcode(S2C_OP.BULA_TERRITORY_INIT);
      const r178 = new PacketReader(s178.payload, 3);
      expect([r178.u16(), r178.u8()]).toEqual([S2C_OP.BULA_TERRITORY_INIT, 3]);
      const synced = [
        [r178.u8(), r178.u8(), r178.u8()],
        [r178.u8(), r178.u8(), r178.u8()],
        [r178.u8(), r178.u8(), r178.u8()],
      ];
      expect(synced).toEqual([
        [3, 4, hostSlot],
        [3, 5, hostSlot],
        [6, 6, hostSlot],
      ]);
      expect(r178.remaining).toBe(0);
    } finally {
      cHost.close();
      cGuest.close();
    }
  });

  test("Special Modes Parity: S2C 79/80/93 Mode, Timebomb (146->183), Bula Mode Isolation, Dynamic Batch (132->151), SyncObj (136/137->175/177), & Solo Monster Loss", async () => {
    const ports = server.ports;
    const lHost = await performFullLogin(ports.loginPort, "tbHost01", "pwtb", 1);
    const lGuest1 = await performFullLogin(ports.loginPort, "tbGuest1", "pwtb", 1);
    const lGuest2 = await performFullLogin(ports.loginPort, "tbGuest2", "pwtb", 1);
    const { client: cHost } = await enterChannelClient(ports.gamePort, lHost.chars);
    const { client: cGuest1 } = await enterChannelClient(ports.gamePort, lGuest1.chars);
    const { client: cGuest2 } = await enterChannelClient(ports.gamePort, lGuest2.chars);

    try {
      // 1. Title-first C2S 75 with specialRoomType=13 (Timebomb) -> S2C 79, S2C 80, C2S 84 -> S2C 93
      cHost.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("爆彈模式房").str("").u8(0).u8(1).u8(1).u8(13).u32(0));
      const s79 = await cHost.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
      const r79 = new PacketReader(s79.payload, 3);
      expect(r79.u16()).toBe(79);
      expect(r79.u8()).toBe(0);
      const tbRoomIdx = r79.u16();
      const tbRoomSn = r79.u32();
      expect(r79.u8()).toBe(1); // itemMode
      expect(r79.u8()).toBe(13); // specialRoomType (::j[2002])

      cGuest1.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(tbRoomIdx).u32(tbRoomSn).u8(0).u8(1).u8(1));
      const s80 = await cGuest1.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      const r80 = new PacketReader(s80.payload, 3);
      expect([r80.u16(), r80.u8(), r80.u8(), r80.u16(), r80.u8()]).toEqual([80, 0, 0, tbRoomIdx, 13]);

      cGuest2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(tbRoomIdx).u32(tbRoomSn).u8(0).u8(1).u8(1));
      await cGuest2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);

      // Host updates special mode to 14 then back to 13 via C2S 84 -> S2C 93
      cHost.drainQueue();
      cHost.send(PacketWriter.base(C2S_OP.UPDATE_ROOM_SETTINGS, 2).str("爆彈模式房2").str("").u8(0).u8(14));
      const s93a = await cHost.waitForOpcode(S2C_OP.ROOM_INFO_CHANGED);
      const r93a = new PacketReader(s93a.payload, 3);
      expect([r93a.u16(), r93a.str(), r93a.str(), r93a.u8(), r93a.u8()]).toEqual([93, "爆彈模式房2", "", 0, 14]);
      cHost.send(PacketWriter.base(C2S_OP.UPDATE_ROOM_SETTINGS, 2).str("爆彈模式房").str("").u8(0).u8(13));
      const s93b = await cHost.waitForOpcode(S2C_OP.ROOM_INFO_CHANGED);
      const r93b = new PacketReader(s93b.payload, 3);
      expect([r93b.u16(), r93b.str(), r93b.str(), r93b.u8(), r93b.u8()]).toEqual([93, "爆彈模式房", "", 0, 13]);

      // Put guests on distinct teams so killing holder leaves >=2 alive teams (triggers automatic Timebomb re-spin)
      cHost.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(0)); // color 0 -> team 0
      cGuest1.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(1)); // color 1 -> team 1
      cGuest2.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(2)); // color 2 -> team 0

      cGuest1.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1).u32(0));
      cGuest2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1).u32(0));
      await Bun.sleep(20);
      cHost.drainQueue();
      cGuest1.drainQueue();
      cGuest2.drainQueue();

      cHost.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await cHost.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      await cGuest1.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      await cGuest2.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      // 2. Timebomb FSM (C2S 146 -> S2C 183 u32LE) with duplicate peer reports deduped
      cHost.send(PacketWriter.base(C2S_OP.TIMEBOMB_ACTION, 2).u8(1));
      const s183_1 = await cHost.waitForOpcode(S2C_OP.TIMEBOMB_STATE);
      cGuest1.send(PacketWriter.base(C2S_OP.TIMEBOMB_ACTION, 2).u8(1)); // duplicate from peer must be ignored
      const r183_1 = new PacketReader(s183_1.payload, 3);
      expect([r183_1.u16(), r183_1.u32LE(), r183_1.remaining]).toEqual([183, 1, 0]);
      await Bun.sleep(15);
      expect(cHost.drainQueue().filter((f) => f.opcode === S2C_OP.TIMEBOMB_STATE).length).toBe(0);

      cHost.send(PacketWriter.base(C2S_OP.TIMEBOMB_ACTION, 2).u8(2));
      const s183_2 = await cHost.waitForOpcode(S2C_OP.TIMEBOMB_STATE);
      cGuest1.send(PacketWriter.base(C2S_OP.TIMEBOMB_ACTION, 2).u8(2)); // duplicate ignored
      const r183_2 = new PacketReader(s183_2.payload, 3);
      expect(r183_2.u16()).toBe(183);
      expect(r183_2.u32LE()).toBe(2);
      const holderSlot = r183_2.u32LE();
      expect([0, 1, 2]).toContain(holderSlot);
      expect(r183_2.remaining).toBe(0);

      // Transfer to a player on team 0 (`0` or `2`) so eliminating `nextHolder` still leaves team 0 + team 1 alive
      const nextHolder = holderSlot === 0 ? 2 : 0;
      cHost.send(PacketWriter.base(C2S_OP.TIMEBOMB_ACTION, 2).u8(3).u8(nextHolder));
      let s183_3 = await cGuest1.waitForOpcode(S2C_OP.TIMEBOMB_STATE);
      while (true) {
        const probe = new PacketReader(s183_3.payload, 3);
        probe.u16();
        if (probe.u32LE() === 3) break;
        s183_3 = await cGuest1.waitForOpcode(S2C_OP.TIMEBOMB_STATE);
      }
      const r183_3 = new PacketReader(s183_3.payload, 3);
      expect([r183_3.u16(), r183_3.u32LE(), r183_3.u32LE(), r183_3.remaining]).toEqual([183, 3, nextHolder, 0]);

      // C2S 113 elimination of the holder while >= 2 opposing players live auto-emits S2C 183(1) re-spin
      cHost.drainQueue();
      const holderReporter = nextHolder === 0 ? cHost : cGuest2;
      sendPlayerElimination(holderReporter, nextHolder);
      const s183_respin = await cHost.waitForOpcode(S2C_OP.TIMEBOMB_STATE);
      const r183_respin = new PacketReader(s183_respin.payload, 3);
      expect([r183_respin.u16(), r183_respin.u32LE()]).toEqual([183, 1]);

      // An eliminated participant may no longer advance the FSM; any still-alive participant may.
      const clientsByTimebombSlot = [cHost, cGuest1, cGuest2];
      const eliminatedActor = clientsByTimebombSlot[nextHolder]!;
      eliminatedActor.send(PacketWriter.base(C2S_OP.TIMEBOMB_ACTION, 2).u8(2));
      await Bun.sleep(20);
      expect(server.rooms.getRoom(tbRoomSn)!.timebombPhase).toBe("determining");

      // Manual blast reset (subOp 4) after roulette picks
      const aliveSlot = server.rooms.getRoom(tbRoomSn)!.slots.find((slot) => slot.charSn !== null && slot.alive)!;
      const aliveActor = clientsByTimebombSlot[aliveSlot.slotIndex]!;
      aliveActor.drainQueue();
      aliveActor.send(PacketWriter.base(C2S_OP.TIMEBOMB_ACTION, 2).u8(2));
      await aliveActor.waitForOpcode(S2C_OP.TIMEBOMB_STATE);
      aliveActor.send(PacketWriter.base(C2S_OP.TIMEBOMB_ACTION, 2).u8(4));
      const s183_4 = await aliveActor.waitForOpcode(S2C_OP.TIMEBOMB_STATE);
      const r183_4 = new PacketReader(s183_4.payload, 3);
      expect([r183_4.u16(), r183_4.u32LE()]).toEqual([183, 1]);

      // 3. Bula opcodes are ignored outside Bula mode, even if the sender claims an occupied slot.
      cHost.drainQueue();
      cGuest1.drainQueue();
      cGuest2.drainQueue();
      cHost.send(
        PacketWriter.base(C2S_OP.BULA_CAPTURE_TERRITORY, 2)
          .u8(0)
          .u8(1)
          .u8(3)
          .u8(4)
          .u8(1)
          .u8(7)
          .u8(3)
          .u8(4),
      );
      cGuest1.send(PacketWriter.base(C2S_OP.BULA_REQUEST_BOARD_SYNC, 2).u8(0));
      await Bun.sleep(20);
      const bulaModeFrames = [cHost, cGuest1, cGuest2]
        .flatMap((client) => client.drainQueue())
        .filter((frame) => frame.opcode === S2C_OP.BULA_TERRITORY_CAPTURE || frame.opcode === S2C_OP.BULA_TERRITORY_INIT);
      expect(bulaModeFrames).toHaveLength(0);

      // 4. Dynamic map action item batch (C2S 132 -> S2C 151) & SyncGameObject (C2S 136/137 -> S2C 175/177)
      cHost.send(PacketWriter.base(C2S_OP.GAME_SPAWN_TILE_ITEM_BATCH, 2).u8(2).u16(3000).u16(7).u8(9).u16(0).u8(1).u8(2).u8(3).u8(4));
      const s151 = await cGuest1.waitForOpcode(S2C_OP.GAME_ITEM_BATCH_SPAWN);
      const r151 = new PacketReader(s151.payload, 3);
      expect([r151.u16(), r151.u16(), r151.u16(), r151.u8(), r151.u8(), r151.u16()]).toEqual([
        151,
        7,
        3000,
        1,
        2,
        9,
      ]);
      const idx151A = r151.u8();
      expect([r151.u8(), r151.u8()]).toEqual([2, 1]); // col=2, row=1 per CA.exe sub_4F24A6
      r151.u8();
      expect([r151.u8(), r151.u8()]).toEqual([4, 3]); // col=4, row=3

      aliveActor.send(PacketWriter.base(C2S_OP.GAME_PICKUP_ITEM, 2).u8(0).u8(idx151A).u8(1).u8(2));
      const s141_151 = await aliveActor.waitForOpcode(S2C_OP.GAME_ITEM_PICKUP);
      const r141_151 = new PacketReader(s141_151.payload, 3);
      expect([r141_151.u16(), r141_151.u8(), r141_151.u8(), r141_151.u8()]).toEqual([
        141,
        aliveSlot.slotIndex,
        idx151A,
        9,
      ]);

      // Timed / Lucci tile item drop (C2S 133 -> S2C 170 -> C2S 142 pickup)
      cHost.send(PacketWriter.base(C2S_OP.GAME_SPAWN_TIMED_TILE_ITEM, 2).u8(11).u32(1500).u32(500).u8(6).u8(7));
      const s170 = await cGuest1.waitForOpcode(S2C_OP.GAME_TIMED_ITEM_SPAWN);
      const r170 = new PacketReader(s170.payload, 3);
      expect(r170.u16()).toBe(170);
      expect(r170.u8()).toBe(11); // itemKind
      const idx170 = r170.u8();
      expect([r170.u32(), r170.u32(), r170.u8(), r170.u8()]).toEqual([1500, 500, 6, 7]);

      aliveActor.send(PacketWriter.base(C2S_OP.GAME_PICKUP_ITEM, 2).u8(0).u8(idx170).u8(6).u8(7));
      const s141_170 = await aliveActor.waitForOpcode(S2C_OP.GAME_ITEM_PICKUP);
      const r141_170 = new PacketReader(s141_170.payload, 3);
      expect([r141_170.u16(), r141_170.u8(), r141_170.u8(), r141_170.u8()]).toEqual([
        141,
        aliveSlot.slotIndex,
        idx170,
        11,
      ]);

      const state20 = new Uint8Array(20);
      state20[0] = 0xab;
      state20[19] = 0xcd;
      cHost.send(PacketWriter.base(C2S_OP.NET_SYNC_CREATE_OBJECT, 2).u16(42).buffer(state20));
      const s175 = await cGuest1.waitForOpcode(S2C_OP.NET_SYNC_OBJECT_CREATE);
      const r175 = new PacketReader(s175.payload, 3);
      expect([r175.u16(), r175.u16(), r175.u8(), r175.u16()]).toEqual([175, 1, 0, 42]);
      const got20 = r175.buffer(20);
      expect([got20[0], got20[19]]).toEqual([0xab, 0xcd]);

      cHost.send(PacketWriter.base(C2S_OP.NET_SYNC_DESTROY_OBJECT, 2).u16(1).u32(99));
      const s177 = await cGuest1.waitForOpcode(S2C_OP.NET_SYNC_OBJECT_DESTROY);
      const r177 = new PacketReader(s177.payload, 3);
      expect([r177.u16(), r177.u16(), r177.u32()]).toEqual([177, 1, 99]);

      // Leave multiplayer room, then verify solo StageClear/Monster (mode=14) keeps visual loss but suppresses unverified settlement.
      cGuest1.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      cGuest2.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await cHost.waitForOpcode(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC);
      cHost.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await Bun.sleep(20);

      cHost.drainQueue();
      cHost.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("單人怪物房").str("").u8(0).u8(1).u8(1).u8(14).u32(0));
      await cHost.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
      cHost.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await cHost.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      const soloStageCharacterBefore = server.store.getCharacterBySn(lHost.chars[0]!.charSn)!;
      const latestMatchHistoryIdBeforeSoloStageDeath = server.store.listMatchHistory(1)[0]?.id ?? null;
      cHost.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | 0)
          .u16(40)
          .u16(80)
          .u8(255)
          .u8(0),
      );
      const s148Loss = await cHost.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT);
      const r148Loss = new PacketReader(s148Loss.payload, 3);
      expect([r148Loss.u16(), r148Loss.u8(), r148Loss.u8(), r148Loss.u8()]).toEqual([148, 0, 0, 0]);
      r148Loss.u8(); // winTeam
      r148Loss.u8(); // endReason
      expect([r148Loss.u8(), r148Loss.u32(), r148Loss.u8()]).toEqual([1, lHost.chars[0]!.charSn, 2]); // visual outcome=2 (loss)
      r148Loss.skip(3); // kills, saves, deaths
      r148Loss.i32(); // WP
      r148Loss.u8(); // grade
      expect(r148Loss.i32()).toBe(0); // EXP delta
      r148Loss.skip(2 + 2 + 2 + 1 + 1 + 2 + 2); // exp bars, guild/badges, bonus fields
      expect(r148Loss.i32()).toBe(0); // Lucci delta
      for (let slot = 1; slot < 8; slot++) expect(r148Loss.u8()).toBe(0); // empty slots
      expect(r148Loss.u8()).toBe(0); // nice banner
      expect(r148Loss.remaining).toBe(0);
      const soloStageCharacterAfter = server.store.getCharacterBySn(lHost.chars[0]!.charSn)!;
      expect([
        soloStageCharacterAfter.wins,
        soloStageCharacterAfter.draws,
        soloStageCharacterAfter.losses,
        soloStageCharacterAfter.lucci,
        soloStageCharacterAfter.exp,
        soloStageCharacterAfter.rank_flag,
      ]).toEqual([
        soloStageCharacterBefore.wins,
        soloStageCharacterBefore.draws,
        soloStageCharacterBefore.losses,
        soloStageCharacterBefore.lucci,
        soloStageCharacterBefore.exp,
        soloStageCharacterBefore.rank_flag,
      ]);
      expect(server.store.listMatchHistory(1)[0]?.id ?? null).toBe(latestMatchHistoryIdBeforeSoloStageDeath);
    } finally {
      cHost.close();
      cGuest1.close();
      cGuest2.close();
    }
  });

  test("2P UDP [0x01, senderSlot=1] Relay forwards to peer and does NOT self-echo to 2P host socket", async () => {
    const ports = server.ports;
    const l2pHost = await performFullLogin(ports.loginPort, "udp2p_h1", "pwudp", 2, "udp2p_h2", "pwudp");
    const lRemote = await performFullLogin(ports.loginPort, "udp2p_g1", "pwudp", 1);

    const { client: c2pHost } = await enterChannelClient(
      ports.gamePort,
      l2pHost.chars.map((c) => ({ charId: c.charId, charSn: c.charSn })),
    );
    const { client: cRemote } = await enterChannelClient(ports.gamePort, lRemote.chars);

    const hostEchoes: Uint8Array[] = [];
    const peerRelays: Uint8Array[] = [];
    let resolvePeer!: () => void;
    let rejectPeer!: (e: Error) => void;
    const peerDone = new Promise<void>((res, rej) => {
      resolvePeer = res;
      rejectPeer = rej;
    });
    const timer = setTimeout(() => rejectPeer(new Error("2P UDP non-self-echo timeout")), 3000);

    const udpHost = await Bun.udpSocket({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        data(_s, buf) {
          for (const f of decodeMtudpFrames(Uint8Array.from(buf))) {
            if (f[0] === 0x01) hostEchoes.push(f);
          }
        },
      },
    });
    const udpPeer = await Bun.udpSocket({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        data(_s, buf) {
          for (const f of decodeMtudpFrames(Uint8Array.from(buf))) {
            if (f[0] === 0x01) {
              peerRelays.push(f);
              clearTimeout(timer);
              resolvePeer();
            }
          }
        },
      },
    });

    try {
      c2pHost.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("2PUDP測試").str("").u8(0).u8(1).u8(1).u8(0).u32(0));
      const s79 = await c2pHost.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
      const r79 = new PacketReader(s79.payload, 3);
      r79.u16();
      expect(r79.u8()).toBe(0);
      const roomIdx = r79.u16();
      const roomSn = r79.u32();

      cRemote.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(roomIdx).u32(roomSn).u8(0).u8(1).u8(1));
      await cRemote.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      cRemote.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await c2pHost.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      c2pHost.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await c2pHost.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      await cRemote.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      // Register host (slot 0) and remote peer (slot 2) on UDP relay
      udpHost.send(seatMatchEntry(server, roomSn, 0), ports.udpRelayPort, "127.0.0.1");
      udpPeer.send(seatMatchEntry(server, roomSn, 2), ports.udpRelayPort, "127.0.0.1");
      await Bun.sleep(40);

      // 2P companion sits in slot 1 sharing c2pHost's session; relay must go to slot 2 ONLY, never back to udpHost
      const p2Payload = new Uint8Array([0x01, 0x01, 0xaa, 0xbb, 0xcc, 0xdd]);
      udpHost.send(encodeMtudpFrames([p2Payload]), ports.udpRelayPort, "127.0.0.1");
      await peerDone;
      await Bun.sleep(50);

      expect(peerRelays).toEqual([p2Payload]);
      expect(hostEchoes.length).toBe(0);
    } finally {
      clearTimeout(timer);
      udpHost.close();
      udpPeer.close();
      c2pHost.close();
      cRemote.close();
    }
  });

  test("Sixth-Pass CA.exe Parity: C2S 84 mode, C2S 75 sub_4CB60D, Captain mode=12, colorId team, C2S 6 integrity footer, Coin S2C 141, & C2S 68->71 / C2S 69", async () => {
    const ports = server.ports;
    const l1 = await performFullLogin(ports.loginPort, "par6A", "pw1");
    const l2 = await performFullLogin(ports.loginPort, "par6B", "pw2");
    const l3 = await performFullLogin(ports.loginPort, "par6C", "pw3");
    const sn1 = l1.chars[0]!.charSn;
    const sn2 = l2.chars[0]!.charSn;
    const sn3 = l3.chars[0]!.charSn;

    // 1. C2S 6 (`sub_5D893D`) footer is [state, file checksum, memory checksum], not an auth token.
    // Reuse a valid S2C 48 shop token as a checksum word and verify parsing does not consume it.
    const c1Seed = await enterChannelClient(ports.gamePort, [{ charId: "par6A", charSn: sn1 }]);
    c1Seed.client.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0));
    const s48Tok = await c1Seed.client.waitForOpcode(S2C_OP.SHOP_REDIRECT);
    const r48Tok = new PacketReader(s48Tok.payload, 3);
    r48Tok.u16();
    r48Tok.u8();
    r48Tok.u8();
    const shopToken = r48Tok.u32();
    c1Seed.client.close();
    await Bun.sleep(20);
    // Re-select the channel to obtain a fresh C2S 5 ticket for the raw C2S 6 footer check.
    const reloginA = await performFullLogin(ports.loginPort, "par6A", "pw1");
    expect(reloginA.chars[0]!.charSn).toBe(sn1);

    const serverTokens = (server as unknown as { tokens: Map<number, unknown> }).tokens;
    expect(serverTokens.has(shopToken)).toBe(true);
    const c1 = await SimClient.connect("127.0.0.1", ports.gamePort);
    c1.send(
      PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
        .u8(1)
        .str(l1.chars[0]!.charId)
        .u32(sn1)
        .u32(sn1) // sub_5D893D per-entry field7
        .u8(1)
        .u32(shopToken) // checksum value must not be consumed as auth
        .u32(0),
    );
    const s19Footer = await c1.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
    expect(s19Footer.opcode).toBe(S2C_OP.CHARACTER_INFO_SYNC);
    await c1.waitForOpcode(S2C_OP.ENTER_LOBBY_STAGE);
    expect(serverTokens.has(shopToken)).toBe(true);

    const { client: c2 } = await enterChannelClient(ports.gamePort, [{ charId: "par6B", charSn: sn2 }]);
    const { client: c3 } = await enterChannelClient(ports.gamePort, [{ charId: "par6C", charSn: sn3 }]);

    try {
      // 2. C2S 75 CLadderLobbyStrategy::sub_4CB60D (`subFlag = 2|3`, 4-byte u32 selected map)
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("交換戰房").str("pw9").u8(2).u8(1).u8(1).u32(0x12345678));
      const s79Ex = await c1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
      const r79Ex = new PacketReader(s79Ex.payload, 3);
      r79Ex.u16();
      expect(r79Ex.u8()).toBe(0);
      const exIdx = r79Ex.u16();
      const exSn = r79Ex.u32();
      expect([r79Ex.u8(), r79Ex.u8(), r79Ex.u8()]).toEqual([1, 0, 0]);
      // Ladder tail 0x12345678 is out of range → default map 302; ruleFlags stay 0.
      expect(server.rooms.getRoom(exSn)!.ruleFlags).toBe(0);
      expect(server.rooms.getRoom(exSn)!.mapId).toBe(302);
      expect(server.rooms.getRoom(exSn)!.maxPlayers).toBe(6); // default map 302 Village10: 6 spawn points

      // C2S 84 -> S2C 93 sets mode=1 (Kart), mannerFlag=1, clears pw="" without corrupting maxPlayers
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.UPDATE_ROOM_SETTINGS, 2).str("競速房").str("").u8(1).u8(1));
      const s93Kart = await c1.waitForOpcode(S2C_OP.ROOM_INFO_CHANGED);
      const r93Kart = new PacketReader(s93Kart.payload, 3);
      expect([r93Kart.u16(), r93Kart.str(), r93Kart.str(), r93Kart.u8(), r93Kart.u8()]).toEqual([
        93,
        "競速房",
        "",
        1,
        1,
      ]);
      expect(server.rooms.getRoom(exSn)!.maxPlayers).toBe(6); // default map 302 Village10: 6 spawn points
      expect(server.rooms.getRoom(exSn)!.password).toBe("");
      expect(server.rooms.getRoom(exSn)!.mode).toBe(1);

      // QuickJoin into Kart mode=1 room reports mode=1 in S2C 81
      c2.drainQueue();
      c2.send(PacketWriter.base(C2S_OP.QUICK_JOIN_ROOM, 2).u8(1).u8(1).u8(0));
      const s81Kart = await c2.waitForOpcode(S2C_OP.QUICK_JOIN_RESULT);
      const r81Kart = new PacketReader(s81Kart.payload, 3);
      expect([r81Kart.u16(), r81Kart.u8(), r81Kart.u16(), r81Kart.u32(), r81Kart.u8(), r81Kart.u8()]).toEqual([
        81,
        0,
        exIdx,
        exSn,
        1,
        0,
      ]);

      // 3. C2S 68 -> S2C 71 FindUser (online room + unknown, does NOT add friend or emit S2C 66) & C2S 69 does NOT removeFriend
      c3.drainQueue();
      const friendsPreFind = server.store.getFriends(sn3).length;
      c3.send(PacketWriter.base(C2S_OP.FIND_USER, 2).str("par6A"));
      const s71Hit = await c3.waitForOpcode(S2C_OP.FIND_USER_RESULT);
      const r71Hit = new PacketReader(s71Hit.payload, 3);
      expect([r71Hit.u16(), r71Hit.u8(), r71Hit.str(), r71Hit.u8()]).toEqual([71, 1, "par6A", 10]);
      r71Hit.u32();
      r71Hit.str();
      expect([r71Hit.u16(), r71Hit.str()]).toEqual([exIdx + 1, "競速房"]);
      expect(c3.drainQueue().some((f) => f.opcode === S2C_OP.FRIEND_OR_GUILD_USER_LIST)).toBe(false);
      expect(server.store.getFriends(sn3).length).toBe(friendsPreFind);

      c3.send(PacketWriter.base(C2S_OP.FIND_USER, 2).str("noSuchUserXYZ"));
      const s71Miss = await c3.waitForOpcode(S2C_OP.FIND_USER_RESULT);
      const r71Miss = new PacketReader(s71Miss.payload, 3);
      expect([r71Miss.u16(), r71Miss.u8()]).toEqual([71, 0]);

      const friendsBefore = server.store.getFriends(sn3).length;
      c3.send(PacketWriter.base(C2S_OP.QUERY_GUILD_ICON_META, 2).u32(sn1)); // Guild icon query must NOT remove friend par6A
      const s65 = await c3.waitForOpcode(S2C_OP.GUILD_ICON_META);
      expect(s65.opcode).toBe(S2C_OP.GUILD_ICON_META);
      expect(server.store.getFriends(sn3).length).toBe(friendsBefore);

      // 4. Captain mode=12 (`sub_4B7272` S2C 102 slotState / S2C 104 / S2C 105 / S2C 148) & colorId team
      c1.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      c2.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await Bun.sleep(20);
      c1.drainQueue();
      c2.drainQueue();
      c3.drainQueue();

      c1.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("隊長戰").str("").u8(0).u8(1).u8(1).u8(12).u32(0));
      const s79Cap = await c1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
      const r79Cap = new PacketReader(s79Cap.payload, 3);
      r79Cap.u16();
      r79Cap.u8();
      const capIdx = r79Cap.u16();
      const capSn = r79Cap.u32();
      const rCap102 = new PacketReader((await c1.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN)).payload, 3);
      rCap102.u16();
      const cap102Host = readSetPlayerPacket(rCap102, true);
      expect(cap102Host.slotState).toBe(1); // first on color -> Captain!

      // Join c2 (gets opposite color -> Captain=1) and c3 (sets same color as c1 -> Captain=0)
      c2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(capIdx).u32(capSn).u8(0).u8(1).u8(1));
      await c2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      c3.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(capIdx).u32(capSn).u8(0).u8(1).u8(1));
      await c3.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);

      c1.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(0)); // slot 0 color=0
      c2.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(1)); // slot 1 color=1
      await Bun.sleep(20);
      c1.drainQueue();
      c3.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(0)); // slot 2 joins color=0 (non-Captain!)
      const s105Cap = await c1.waitForOpcode(S2C_OP.ROOM_SLOT_COLOR_TEAM);
      const r105Cap = new PacketReader(s105Cap.payload, 3);
      r105Cap.u16();
      expect([r105Cap.u8(), r105Cap.u8()]).toEqual([(2 << 4) | 0, 0]); // Captain flag = 0!

      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      c3.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await Bun.sleep(20);
      c1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await c1.waitForOpcode(S2C_OP.GAME_START_MATCH);
      c1.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      c2.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      c3.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      await c1.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      // 5. Coin item S2C 141 (`58` LucciCoin -> +2B `{1, 0}` via Fx.idx Attr/ItemAttr cat 99)
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.GAME_TRAP_OR_ITEM_TRIGGER, 2).u8(0).u8(5).u8(58));
      const s141Coin = await c1.waitForOpcode(S2C_OP.GAME_ITEM_PICKUP);
      const r141Coin = new PacketReader(s141Coin.payload, 3);
      expect([
        r141Coin.u16(),
        r141Coin.u8(),
        r141Coin.u8(),
        r141Coin.u8(),
        r141Coin.u8(),
        r141Coin.u8(),
        r141Coin.remaining,
      ]).toEqual([141, 0, 5, 58, 1, 0, 0]);

      // Each player reports their own death: slot 2 (color=0 teammate) keeps match running; slot 1 (color=1) wins for slots 0 & 2!
      c1.drainQueue();
      sendPlayerElimination(c3, 2);
      await c1.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
      await Bun.sleep(30);
      expect(c1.drainQueue().some((f: DecodedFrame) => f.opcode === S2C_OP.GAME_MATCH_END_RESULT)).toBe(false);

      sendPlayerElimination(c2, 1);
      const s148Cap = await c1.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT);
      const r148Cap = new PacketReader(s148Cap.payload, 3);
      expect(r148Cap.u16()).toBe(148);
      r148Cap.skip(5);
      // Slot 0: Captain=1, win=0
      expect(r148Cap.u8()).toBe(1);
      r148Cap.skip(4);
      expect(r148Cap.u8()).toBe(0); // outcome win
      r148Cap.skip(28);
      expect([r148Cap.u8(), r148Cap.i32()]).toEqual([1, -1]); // Captain=1
      // Slot 1: Captain=1, loss=2
      expect(r148Cap.u8()).toBe(1);
      r148Cap.skip(4);
      expect(r148Cap.u8()).toBe(2); // outcome loss
      r148Cap.skip(28);
      expect([r148Cap.u8(), r148Cap.i32()]).toEqual([1, -1]); // Captain=1
      // Slot 2: non-Captain=0, ALSO wins (`outcome=0`) on shared colorId=0!
      expect(r148Cap.u8()).toBe(1);
      r148Cap.skip(4);
      expect(r148Cap.u8()).toBe(0); // outcome win!
      r148Cap.skip(28);
      expect([r148Cap.u8(), r148Cap.i32()]).toEqual([0, -1]); // Captain=0!
    } finally {
      c1.close();
      c2.close();
      c3.close();
    }
  });

  test("Seventh-Pass CA.exe Parity: S2C 70 Couple/Stats + C2S 289/290/292/293 (S2C 220/221/222) + C2S 304/305 Errors + C2S 103/273", async () => {
    const ports = server.ports;
    const lA = await performFullLogin(ports.loginPort, "par7A", "pw1");
    const lB = await performFullLogin(ports.loginPort, "par7B", "pw2");
    const snA = lA.chars[0]!.charSn;
    const snB = lB.chars[0]!.charSn;
    const { client: a } = await enterChannelClient(ports.gamePort, [{ charId: "par7A", charSn: snA }]);
    const { client: b } = await enterChannelClient(ports.gamePort, [{ charId: "par7B", charSn: snB }]);
    try {
      server.store.updateCharacterType(snA, 4);
      server.store.recordMatchResult(snA, "win", 200, 100);

      // 1. C2S 304 error statuses (`4`=InvalidID, `5`=Self, `6`=Offline, `11`=Declined)
      a.drainQueue();
      a.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSE, 2).u8(0).str("noSuchId99").str("hi"));
      const s252Inv = await a.waitForOpcode(S2C_OP.COUPLE_RESULT);
      const r252Inv = new PacketReader(s252Inv.payload, 3);
      r252Inv.u16();
      expect([r252Inv.u8(), r252Inv.u8()]).toEqual([0, 4]);

      a.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSE, 2).u8(0).str("par7A").str("self"));
      const s252Self = await a.waitForOpcode(S2C_OP.COUPLE_RESULT);
      const r252Self = new PacketReader(s252Self.payload, 3);
      r252Self.u16();
      expect([r252Self.u8(), r252Self.u8()]).toEqual([0, 5]);

      server.store.authenticateOrRegister("par7Off", "pw", true);
      a.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSE, 2).u8(0).str("par7Off").str("off"));
      const s252Off = await a.waitForOpcode(S2C_OP.COUPLE_RESULT);
      const r252Off = new PacketReader(s252Off.payload, 3);
      r252Off.u16();
      expect([r252Off.u8(), r252Off.u8()]).toEqual([0, 6]);

      a.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSE, 2).u8(0).str("par7B").str("求婚!"));
      await b.waitForOpcode(S2C_OP.COUPLE_PROPOSAL_RECEIVED);
      b.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSAL_REPLY, 2).u8(0).u8(0)); // reject
      const s252Dec = await a.waitForOpcode(S2C_OP.COUPLE_RESULT);
      const r252Dec = new PacketReader(s252Dec.payload, 3);
      r252Dec.u16();
      expect([r252Dec.u8(), r252Dec.u8(), r252Dec.str()]).toEqual([0, 11, "par7B"]);

      // 2. Accept couple, save couple message (C2S 292) & bio (C2S 65)
      a.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSE, 2).u8(0).str("par7B").str("再求婚!"));
      await b.waitForOpcode(S2C_OP.COUPLE_PROPOSAL_RECEIVED);
      b.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSAL_REPLY, 2).u8(0).u8(1));
      await a.waitForOpcode(S2C_OP.COUPLE_RESULT);
      await b.waitForOpcode(S2C_OP.COUPLE_RESULT);

      a.send(PacketWriter.base(C2S_OP.SAVE_COUPLE_MESSAGE, 2).u8(0).str("早安我的愛人"));
      a.send(
        PacketWriter.base(C2S_OP.SAVE_MY_PAGE_PROFILE, 2)
          .u8(0)
          .str("")
          .str("台北")
          .u8(1)
          .str("1995-01-01")
          .u8(1)
          .str("BNB大學")
          .u16(0)
          .str("情侶一起加油")
          .u8(1),
      );
      await a.waitForOpcode(S2C_OP.MY_PAGE_PROFILE_RESULT);

      // 3. C2S 290 -> S2C 221 (partner avatar + charType + wins/losses) & C2S 293 -> S2C 222 (couple message)
      b.drainQueue();
      b.send(PacketWriter.base(C2S_OP.QUERY_COUPLE_AVATAR_PAGE, 2).str("par7A"));
      const s221 = await b.waitForOpcode(S2C_OP.COUPLE_PARTNER_AVATAR);
      const r221 = new PacketReader(s221.payload, 3);
      expect(r221.u16()).toBe(221);
      const eqCnt = r221.u8();
      for (let i = 0; i < eqCnt; i++) {
        r221.u8();
        r221.u16();
      }
      expect(r221.u16()).toBe(0); // effectItemId
      expect(r221.u8()).toBe(4); // char_type preserved!
      expect([r221.u16(), r221.u16()]).toEqual([0, 0]);
      expect([r221.u32(), r221.u32(), r221.remaining]).toEqual([1, 0, 0]);

      b.send(PacketWriter.base(C2S_OP.QUERY_COUPLE_MESSAGE, 2).str("par7A"));
      const s222 = await b.waitForOpcode(S2C_OP.COUPLE_PARTNER_MESSAGE);
      const r222 = new PacketReader(s222.payload, 3);
      expect([r222.u16(), r222.str(), r222.remaining]).toEqual([222, "早安我的愛人", 0]);

      // 4. C2S 289 -> S2C 224 + S2C 220 (user page avatar)
      b.drainQueue();
      b.send(PacketWriter.base(C2S_OP.QUERY_USER_PAGE_PROFILE, 2).str("par7A"));
      await b.waitForOpcode(S2C_OP.MY_PAGE_PROFILE_RESULT);
      const s220 = await b.waitForOpcode(S2C_OP.USER_PAGE_AVATAR);
      const r220 = new PacketReader(s220.payload, 3);
      expect(r220.u16()).toBe(220);
      const eqCnt220 = r220.u8();
      expect(eqCnt220).toBeGreaterThanOrEqual(1);
      for (let i = 0; i < eqCnt220; i++) {
        r220.u8();
        r220.u16();
      }
      expect([r220.u16(), r220.u8(), r220.u16(), r220.u16(), r220.remaining]).toEqual([0, 4, 0, 0, 0]);

      // 5. C2S 66 -> S2C 70 populates exact PUserInfoResult::sub_4368BF offsets (+68/+140/+428/+404/+400/+44/+92/+116/+480/+500)
      b.drainQueue();
      b.send(PacketWriter.base(C2S_OP.QUERY_USER_INFO, 2).str("par7A").u8(0));
      const s70 = await b.waitForOpcode(S2C_OP.USER_INFO_RESULT);
      const r70 = new PacketReader(s70.payload, 3);
      const u8Raw = () => r70.u8();
      expect([r70.u16(), r70.u32LE(), r70.u32LE()]).toEqual([70, 1, 0]);
      expect([r70.str(), u8Raw(), r70.str(), r70.str(), u8Raw()]).toEqual([
        "台北", // +68 realName
        1, // +140 gender
        "1995-01-01", // +428 CProfileWnd intro
        "BNB大學", // +404 location/comment
        1, // +400 publicFlag
      ]);
      r70.u32LE(); r70.u32LE(); r70.u32LE(); r70.u32LE(); r70.u32LE(); // w,d,l,exp,nextExp
      u8Raw();
      r70.u32LE(); r70.str(); r70.u16LE(); r70.str(); r70.u32LE(); u8Raw();
      for (let i = 0; i < 7; i++) r70.u32LE();
      for (let i = 0; i < 10; i++) { r70.u32LE(); u8Raw(); r70.u32LE(); }
      r70.u32LE(); r70.u32LE(); r70.str(); r70.u16LE();
      expect([r70.str(), r70.str(), r70.str()]).toEqual(["par7A", "par7A", ""]);
      expect([r70.u32LE(), r70.u32LE(), r70.u32LE(), r70.u32LE()]).toEqual([0, 0, 0, 0]);
      u8Raw();
      expect([r70.u32LE(), r70.u32LE(), r70.u32LE(), r70.u32LE(), r70.u32LE()]).toEqual([1, 1, 0, 0, 100]);
      expect(r70.u32LE()).toBe(0); // +40 guildId
      expect([r70.u32LE(), u8Raw(), r70.str(), r70.u32LE(), r70.str(), r70.str()]).toEqual([
        1,
        1,
        "par7B",
        0,
        "情侶一起加油",
        "早安我的愛人",
      ]);
      expect(r70.remaining).toBe(0);

      // 5b. C2S 304 when already coupled -> status 10 (`CanNotCoupleCouple`)
      a.drainQueue();
      a.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSE, 2).u8(0).str("par7B").str("dup"));
      const s252Dup = await a.waitForOpcode(S2C_OP.COUPLE_RESULT);
      const r252Dup = new PacketReader(s252Dup.payload, 3);
      r252Dup.u16();
      expect([r252Dup.u8(), r252Dup.u8()]).toEqual([0, 10]);

      // 6. C2S 273 op=1 with localPlayerCount=1 preserves char_type=4 (only C2S 103 changes it)
      a.drainQueue();
      a.send(PacketWriter.base(C2S_OP.EQUIP_BATCH_SYNC, 2).u8(1).u8(0).u16(0).u8(1).u8(0));
      await a.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(server.store.getCharacterBySn(snA)!.char_type).toBe(4);
      a.send(PacketWriter.base(C2S_OP.MY_PAGE_AVATAR_OR_GUILD_REQ, 2).u8(0).u8(2));
      await Bun.sleep(20);
      expect(server.store.getCharacterBySn(snA)!.char_type).toBe(2);
    } finally {
      a.close();
      b.close();
    }
  });

  test("Eighth-Pass Parity: C2S 64->S2C 69, C2S 80->S2C 66, C2S 311->S2C 256, UserSimpleInfo fields, C2S 73, C2S 97 team chat", async () => {
    const ports = server.ports;
    const guild = server.store.createGuild("第八輪公會");
    const lA = await performFullLogin(ports.loginPort, "par8A", "pw1");
    const lB = await performFullLogin(ports.loginPort, "par8B", "pw1");
    const lC = await performFullLogin(ports.loginPort, "par8C", "pw1");
    const snA = lA.chars[0]!.charSn;
    const snB = lB.chars[0]!.charSn;
    const snC = lC.chars[0]!.charSn;
    const { client: a } = await enterChannelClient(ports.gamePort, [{ charId: "par8A", charSn: snA }]);
    const { client: b } = await enterChannelClient(ports.gamePort, [{ charId: "par8B", charSn: snB }]);
    const { client: c } = await enterChannelClient(ports.gamePort, [{ charId: "par8C", charSn: snC }]);

    try {
      server.store.setCharacterGuild(snA, guild.id);
      server.store.setCharacterGuild(snB, guild.id);
      server.store.recordMatchResult(snA, "win", 500, 3200); // level=4
      server.store.addFriend(snA, "par8C");

      // 1. C2S 64(0) -> S2C 69 (`All Users`), C2S 64(1) -> S2C 69 empty page 1
      a.drainQueue();
      a.send(PacketWriter.base(C2S_OP.REQUEST_ONLINE_USER_LIST, 2).u16(0));
      const s69 = await a.waitForOpcode(S2C_OP.ONLINE_USER_LIST);
      const r69 = new PacketReader(s69.payload, 3);
      expect([r69.u16(), r69.u16()]).toEqual([69, 0]);
      const cnt69 = r69.u8();
      expect(cnt69).toBeGreaterThanOrEqual(3);
      const allUsers = [];
      for (let i = 0; i < cnt69; i++) allUsers.push(readPlayerPacket(r69));
      expect(r69.remaining).toBe(0);
      const self69 = allUsers.find((u) => u.charId === "par8A")!;
      expect([self69.charType, self69.rankFlag, self69.losses, self69.guildUnk]).toEqual([1, 4, guild.id, guild.icon_ver]);

      a.send(PacketWriter.base(C2S_OP.REQUEST_ONLINE_USER_LIST, 2).u16(1));
      const s69Page1 = await a.waitForOpcode(S2C_OP.ONLINE_USER_LIST);
      const r69P1 = new PacketReader(s69Page1.payload, 3);
      expect([r69P1.u16(), r69P1.u16(), r69P1.u8(), r69P1.remaining]).toEqual([69, 1, 0, 0]);

      // 2. C2S 80(0) -> S2C 66 (`Friends / Guild`: par8C friend + par8B guildmate)
      a.drainQueue();
      a.send(PacketWriter.base(C2S_OP.REQUEST_FRIEND_OR_GUILD_LIST, 2).u16(0));
      const s66 = await a.waitForOpcode(S2C_OP.FRIEND_OR_GUILD_USER_LIST);
      const r66 = new PacketReader(s66.payload, 3);
      expect([r66.u16(), r66.u16()]).toEqual([66, 0]);
      const cnt66 = r66.u8();
      expect(cnt66).toBe(2);
      const fg = [readPlayerPacket(r66), readPlayerPacket(r66)];
      expect(r66.remaining).toBe(0);
      expect(fg.map((x) => x.charId)).toEqual(["par8C", "par8B"]);
      expect([fg[1]!.charType, fg[1]!.losses, fg[1]!.guildUnk]).toEqual([1, guild.id, guild.icon_ver]);

      // 3. C2S 311 -> S2C 256 (with UserSimpleInfo level + guildId + iconVer) + S2C 65, C2S 296 -> S2C 66 + S2C 69 + S2C 240
      a.drainQueue();
      a.send(PacketWriter.base(C2S_OP.REQUEST_LOCAL_GUILD_AND_USER_SYNC, 2));
      const s256 = await a.waitForOpcode(S2C_OP.LOCAL_USER_GUILD_SYNC);
      const r256 = new PacketReader(s256.payload, 3);
      expect([r256.u16(), r256.u8()]).toEqual([256, 1]);
      const u256 = readPlayerPacket(r256);
      expect([u256.charId, u256.rankFlag, u256.losses, u256.guildUnk]).toEqual(["par8A", 4, guild.id, guild.icon_ver]);
      expect([r256.u32(), r256.u8(), r256.remaining]).toEqual([guild.id, 0, 0]);

      a.drainQueue();
      a.send(PacketWriter.base(C2S_OP.REFRESH_LOBBY_SOCIAL_LISTS, 2));
      await a.waitForOpcode(S2C_OP.FRIEND_OR_GUILD_USER_LIST);
      await a.waitForOpcode(S2C_OP.ONLINE_USER_LIST);
      const s240 = await a.waitForOpcode(S2C_OP.LOBBY_TOP_USERS);
      const r240 = new PacketReader(s240.payload, 3);
      expect(r240.u16()).toBe(240);
      const cnt240 = r240.u8();
      expect(cnt240).toBe(3);
      expect(readPlayerPacket(r240).charId).toBe("par8A");

      // 4. C2S 73 persists selected char_type
      a.send(PacketWriter.base(C2S_OP.SET_LOCAL_CHAR_TYPE, 2).u8(1).u8(6));
      await Bun.sleep(20);
      expect(server.store.getCharacterBySn(snA)!.char_type).toBe(6);

      // 5. C2S 97 Team Chat delivers only to same-team roommates
      a.drainQueue();
      b.drainQueue();
      c.drainQueue();
      a.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("隊伍密聊測試").str("").u8(0).u8(1).u8(1).u8(12).u32(0));
      await a.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
      const s82 = await b.waitForOpcode(S2C_OP.LOBBY_ROOM_ADDED);
      const r82 = new PacketReader(s82.payload, 3);
      expect(r82.u16()).toBe(82);
      const rmIdx = r82.u16();
      const rmSn = r82.u32();
      b.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rmIdx).u32(rmSn).u8(0).u8(1).u8(1));
      await b.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      c.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rmIdx).u32(rmSn).u8(0).u8(1).u8(1));
      await c.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);

      // Put A & C on team 0, B on team 1
      a.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(0x00));
      b.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(0x01));
      c.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(0x02));
      await Bun.sleep(30);
      a.drainQueue();
      b.drainQueue();
      c.drainQueue();

      a.send(PacketWriter.base(C2S_OP.TEAM_CHAT, 2).str("只給隊友看"));
      const s21C = await c.waitForOpcode(S2C_OP.CHAT_MESSAGE);
      const r21C = new PacketReader(s21C.payload, 3);
      r21C.u16();
      expect(r21C.str()).toContain("只給隊友看");
      await Bun.sleep(30);
      expect(b.drainQueue().some((f: DecodedFrame) => f.opcode === S2C_OP.CHAT_MESSAGE)).toBe(false);
    } finally {
      a.close();
      b.close();
      c.close();
    }
  });

  test("Ninth-Pass CA.exe Parity: S2C 21 ' : ' Delimiter, C2S 22 2P Slot, S2C 73 Error Codes, C2S 76 Raw Pw, C2S 274 Meta & StageClear Co-op", async () => {
    const ports = server.ports;
    const lA = await performFullLogin(ports.loginPort, "par9A", "pw");
    const lB = await performFullLogin(ports.loginPort, "par9B", "pw");
    const snA = lA.chars[0]!.charSn;
    const snB = lB.chars[0]!.charSn;
    const p2Char = server.store.ensureSecondaryChar(server.store.getCharacterBySn(snB)!.account_id)!;

    const { client: a } = await enterChannelClient(ports.gamePort, [{ charId: "par9A", charSn: snA }]);
    await a.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
    const { client: b } = await enterChannelClient(ports.gamePort, [
      { charId: "par9B", charSn: snB },
      { charId: p2Char.char_id, charSn: p2Char.sn },
    ]);
    await b.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

    try {
      // 1. C2S 22 resolves localSlot=1 to 2P nick & formats "nick : msg" for CA.exe sub_4F45E8 / sub_4B070C
      a.drainQueue();
      b.drainQueue();
      b.send(PacketWriter.base(C2S_OP.STAGE_CHAT, 2).u8(1).str("二P打招呼"));
      const s21From2P = await a.waitForOpcode(S2C_OP.CHAT_MESSAGE);
      const r21_2P = new PacketReader(s21From2P.payload, 3);
      expect([r21_2P.u16(), r21_2P.str(), r21_2P.u8()]).toEqual([21, `${p2Char.nick} : 二P打招呼`, 0]);

      // 2. S2C 73 Exchange Invite error codes: 5=AskExNoUser, 9=AskEx2PUser, 8=AskExBusy
      a.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(0).str("offlineGhost99"));
      const s73NoUser = await a.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT);
      const r73NoUser = new PacketReader(s73NoUser.payload, 3);
      expect([r73NoUser.u16(), r73NoUser.u8(), r73NoUser.str()]).toEqual([73, 5, "offlineGhost99"]);

      a.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(0).str("par9B"));
      const s73_2P = await a.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT);
      const r73_2P = new PacketReader(s73_2P.payload, 3);
      expect([r73_2P.u16(), r73_2P.u8(), r73_2P.str()]).toEqual([73, 9, "par9B"]);

      // Reconnect B as 1P and put B into a room -> A gets S2C 73(8 = AskExBusy)
      b.close();
      await Bun.sleep(25);
      const { client: b1p } = await enterChannelClient(ports.gamePort, [{ charId: "par9B", charSn: snB }]);
      await b1p.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      b1p.drainQueue();
      try {
        // 3. C2S 274 optional str meta persists onto equipped inventory row
        const granted = server.store.grantItemToChar(snB, 2001, 1, 30)!;
        b1p.send(PacketWriter.base(C2S_OP.EQUIP_OR_UNEQUIP_ITEM, 2).u8(0).u8(1).u32(granted.item_id).str("自訂簽名"));
        await b1p.waitForOpcode(S2C_OP.INVENTORY_SYNC);
        const invB = server.store.getInventory(snB).find((i) => i.sn === granted.sn)!;
        expect([invB.equipped, invB.meta]).toEqual([1, "自訂簽名"]);

        // Create passworded StageClear (mode=14) room as B -> A gets S2C 73(8 = AskExBusy)
        b1p.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("合作密碼房").str("pass").u8(0).u8(1).u8(1).u8(14).u32(0));
        const s79B = await b1p.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
        const r79B = new PacketReader(s79B.payload, 3);
        r79B.u16();
        r79B.u8();
        const coopIdx = r79B.u16();
        const coopSn = r79B.u32();

        a.drainQueue();
        a.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(0).str("par9B"));
        const s73Busy = await a.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT);
        const r73Busy = new PacketReader(s73Busy.payload, 3);
        expect([r73Busy.u16(), r73Busy.u8(), r73Busy.str()]).toEqual([73, 8, "par9B"]);

        // 4. C2S 76 raw str(pw) without TW hasPw prefix (0x00, 0x04, "pass") must NOT eat length byte!
        a.drainQueue();
        a.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(coopIdx).u32(coopSn).u8(1).str("pass").u8(1).u8(1));
        const s80Join = await a.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
        const r80Join = new PacketReader(s80Join.payload, 3);
        expect([r80Join.u16(), r80Join.u8()]).toEqual([80, 0]);

        // 5. Mode 14 StageClear Co-op: in-game C2S 122 uses " : " & 1 of 2 players dying does NOT end match early!
        a.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
        await Bun.sleep(20);
        b1p.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
        await b1p.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
        await a.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

        a.drainQueue();
        b1p.send(PacketWriter.base(C2S_OP.GAME_CHAT_BALLOON, 2).u8(0).str("合作清怪！"));
        const s21Game = await a.waitForOpcode(S2C_OP.CHAT_MESSAGE);
        const r21Game = new PacketReader(s21Game.payload, 3);
        expect([r21Game.u16(), r21Game.str(), r21Game.u8()]).toEqual([21, "par9B : 合作清怪！", 0]);

        a.drainQueue();
        b1p.drainQueue();
        b1p.send(
          PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
            .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | 0)
            .u16(40)
            .u16(80)
            .u8(255)
            .u8(0),
        ); // host dies -> partner A still alive -> match continues!
        await a.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
        await Bun.sleep(40);
        expect(a.drainQueue().some((f: DecodedFrame) => f.opcode === S2C_OP.GAME_MATCH_END_RESULT)).toBe(false);

        a.send(
          PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
            .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | 1)
            .u16(80)
            .u16(80)
            .u8(255)
            .u8(0),
        ); // second co-op player dies -> both wiped -> loss S2C 148
        const s148Loss = await b1p.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT);
        const r148Loss = new PacketReader(s148Loss.payload, 3);
        expect([r148Loss.u16(), r148Loss.u8(), r148Loss.u8(), r148Loss.u8(), r148Loss.u8(), r148Loss.u8()]).toEqual([
          148,
          0,
          0,
          0,
          254,
          0,
        ]);
        await b1p.waitForOpcode(S2C_OP.GAME_RETURN_TO_ROOM);
        await a.waitForOpcode(S2C_OP.GAME_RETURN_TO_ROOM);
      } finally {
        b1p.close();
      }
    } finally {
      a.close();
    }
  });

  test("Pass-10 parity: Exchange FSM (act=2 cancel vs act=5 confirm, S2C 126 states, 6B S2C 115), C2S 34/35, C2S 13 same-channel re-entry, and 2P guest slots [2,3]", async () => {
    const ports = server.ports;

    // 1. C2S 34 (`CNewUserWithPTDlg` ID availability) + C2S 35 (`CNewUserWithPTDlg` create)
    const regClient = await SimClient.connect("127.0.0.1", ports.loginPort);
    try {
      regClient.send(PacketWriter.base(C2S_OP.CHECK_REGISTER_ID_OR_PT_ID, 2).u8(0).str("ptRegUser10"));
      const s5Avail = await regClient.waitForOpcode(S2C_OP.CHECK_ID_RESULT);
      const r5Avail = new PacketReader(s5Avail.payload, 3);
      expect([r5Avail.u16(), r5Avail.u8(), r5Avail.u8()]).toEqual([5, 0, 0]);

      regClient.send(
        PacketWriter.base(C2S_OP.REGISTER_ACCOUNT_AND_PT_ID, 2)
          .str("ptRegUser10")
          .str("pw10")
          .str("ptNick10")
          .str("ptRegUser10")
          .str("")
          .u8(1)
          .str("22")
          .str("tw"),
      );
      const s6Ok = await regClient.waitForOpcode(S2C_OP.REGISTER_RESULT);
      const r6Ok = new PacketReader(s6Ok.payload, 3);
      expect([r6Ok.u16(), r6Ok.u8()]).toEqual([6, 0]);

      regClient.send(PacketWriter.base(C2S_OP.CHECK_REGISTER_ID_OR_PT_ID, 2).u8(1).str("ptRegUser10"));
      const s5Dup = await regClient.waitForOpcode(S2C_OP.CHECK_ID_RESULT);
      const r5Dup = new PacketReader(s5Dup.payload, 3);
      expect([r5Dup.u16(), r5Dup.u8(), r5Dup.u8()]).toEqual([5, 1, 1]);
    } finally {
      regClient.close();
    }

    // 2. C2S 13 back to Channel Select -> same-channel re-entry (`C2S 296`/`C2S 301`) restores stage=11 visibility
    const loginA1 = await performFullLogin(ports.loginPort, "p10ExA", "pw10", 1);
    const loginB1 = await performFullLogin(ports.loginPort, "p10ExB", "pw10", 1);
    const snA0 = loginA1.chars[0]!.charSn;
    const snB0 = loginB1.chars[0]!.charSn;
    const itemA = server.store.grantItemToChar(snA0, 2001, 1, 30)!;
    const itemB = server.store.grantItemToChar(snB0, 2002, 1, 30)!;

    const { client: cA } = await enterChannelClient(
      ports.gamePort,
      loginA1.chars.map((c) => ({ charId: c.charId, charSn: c.charSn })),
    );
    await cA.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
    const { client: cB } = await enterChannelClient(
      ports.gamePort,
      loginB1.chars.map((c) => ({ charId: c.charId, charSn: c.charSn })),
    );
    await cB.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

    try {
      cB.send(PacketWriter.base(C2S_OP.LEAVE_CHANNEL_TO_SELECT_SERVER, 2));
      await Bun.sleep(20);
      cA.drainQueue();
      cA.send(PacketWriter.base(C2S_OP.REFRESH_LOBBY_SOCIAL_LISTS, 2));
      const s69WhileAway = await cA.waitForOpcode(S2C_OP.ONLINE_USER_LIST);
      const r69Away = new PacketReader(s69WhileAway.payload, 3);
      r69Away.u16();
      r69Away.u16();
      const cntAway = r69Away.u8();
      const namesAway: string[] = [];
      for (let i = 0; i < cntAway; i++) namesAway.push(readPlayerPacket(r69Away).charId);
      expect(namesAway).not.toContain("p10ExB");

      // Re-entering Lobby on same channel sends C2S 296 + C2S 301 without C2S 5/6
      cB.send(PacketWriter.base(C2S_OP.REFRESH_LOBBY_SOCIAL_LISTS, 2));
      cB.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));
      await cB.waitForOpcode(S2C_OP.ONLINE_USER_LIST);
      cA.drainQueue();
      cA.send(PacketWriter.base(C2S_OP.REFRESH_LOBBY_SOCIAL_LISTS, 2));
      const s69Back = await cA.waitForOpcode(S2C_OP.ONLINE_USER_LIST);
      const r69Back = new PacketReader(s69Back.payload, 3);
      r69Back.u16();
      r69Back.u16();
      const cntBack = r69Back.u8();
      const namesBack: string[] = [];
      for (let i = 0; i < cntBack; i++) namesBack.push(readPlayerPacket(r69Back).charId);
      expect(namesBack).toContain("p10ExB");

      // 3. Exchange (`Stage 18`): S2C 126 state transitions (2 -> 3 -> 4), 6B S2C 115, act=2 cancel (NO confirm!), then act=5 confirm
      const aStartLucci = server.store.getCharacterBySn(snA0)!.lucci;
      const bStartLucci = server.store.getCharacterBySn(snB0)!.lucci;
      cA.drainQueue();
      cB.drainQueue();
      cA.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(0).str("p10ExB"));
      await cB.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT);
      cB.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(1).str("p10ExA"));

      const s126InitA = await cA.waitForOpcode(S2C_OP.EXCHANGE_UI_STATE);
      const r126InitA = new PacketReader(s126InitA.payload, 3);
      expect([r126InitA.u16(), r126InitA.u8()]).toEqual([126, 2]);
      await cB.waitForOpcode(S2C_OP.EXCHANGE_UI_STATE);

      cA.drainQueue();
      cB.drainQueue();
      cA.send(PacketWriter.base(C2S_OP.ROOM_SLOT_EQUIP_SYNC, 2).u8(0).u8(2).u8(3).u16(2001));
      const s115Ex = await cB.waitForOpcode(S2C_OP.ROOM_SLOT_EQUIP_SYNC);
      const r115Ex = new PacketReader(s115Ex.payload, 3);
      expect([r115Ex.u16(), r115Ex.u8(), r115Ex.u8(), r115Ex.u8(), r115Ex.u8(), r115Ex.u16()]).toEqual([
        115, 0, 2, 1, 3, 2001,
      ]);
      expect(r115Ex.remaining).toBe(0);

      // Both lock offers -> S2C 126(3) then S2C 126(4)
      const offerA = PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(3).u32(400).u8(1).u32(itemA.sn);
      writeSystemTime(offerA, itemA.expires_at_ms);
      cA.send(offerA);
      const s126LockA = await cA.waitForOpcode(S2C_OP.EXCHANGE_UI_STATE);
      const r126LockA = new PacketReader(s126LockA.payload, 3);
      expect([r126LockA.u16(), r126LockA.u8()]).toEqual([126, 3]);

      const offerB = PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(3).u32(150).u8(1).u32(itemB.sn);
      writeSystemTime(offerB, itemB.expires_at_ms);
      cB.send(offerB);
      const s126BothA = await cA.waitForOpcode(S2C_OP.EXCHANGE_UI_STATE);
      const r126BothA = new PacketReader(s126BothA.payload, 3);
      expect([r126BothA.u16(), r126BothA.u8()]).toEqual([126, 4]);
      const s126BothB = await cB.waitForOpcode(S2C_OP.EXCHANGE_UI_STATE);
      const r126BothB = new PacketReader(s126BothB.payload, 3);
      expect([r126BothB.u16(), r126BothB.u8()]).toEqual([126, 4]);

      // CRITICAL: C2S 100 act=2 (Cancel / CExchangeDlg NO) MUST unlock back to state 2, NEVER execute trade!
      cA.drainQueue();
      cB.drainQueue();
      cA.send(PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(2));
      const s127Unlock = await cB.waitForOpcode(S2C_OP.EXCHANGE_EVENT);
      const r127Unlock = new PacketReader(s127Unlock.payload, 3);
      expect([r127Unlock.u16(), r127Unlock.u8(), r127Unlock.str()]).toEqual([127, 1, "p10ExA"]);
      const s126Back = await cA.waitForOpcode(S2C_OP.EXCHANGE_UI_STATE);
      const r126Back = new PacketReader(s126Back.payload, 3);
      expect([r126Back.u16(), r126Back.u8()]).toEqual([126, 2]);
      expect(server.store.getInventoryItem(snA0, itemA.sn)).not.toBeNull();
      expect(server.store.getCharacterBySn(snA0)!.lucci).toBe(aStartLucci);

      // Re-submit & confirm via act=5 (`CExchangeDlg` YES)
      const offerA2 = PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(3).u32(400).u8(1).u32(itemA.sn);
      writeSystemTime(offerA2, itemA.expires_at_ms);
      cA.send(offerA2);
      const offerB2 = PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(3).u32(150).u8(1).u32(itemB.sn);
      writeSystemTime(offerB2, itemB.expires_at_ms);
      cB.send(offerB2);
      await cA.waitForOpcode(S2C_OP.EXCHANGE_OFFER_CONTAINER);
      await cB.waitForOpcode(S2C_OP.EXCHANGE_OFFER_CONTAINER);

      cA.drainQueue();
      cB.drainQueue();
      cA.send(PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(5));
      const s126Wait = await cA.waitForOpcode(S2C_OP.EXCHANGE_UI_STATE);
      const r126Wait = new PacketReader(s126Wait.payload, 3);
      expect([r126Wait.u16(), r126Wait.u8()]).toEqual([126, 5]);
      cB.send(PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(5));
      let done10 = false;
      for (let i = 0; i < 6; i++) {
        const f = await cA.waitForOpcode(S2C_OP.EXCHANGE_EVENT);
        const rf = new PacketReader(f.payload, 3);
        rf.u16();
        if (rf.u8() === 10) {
          done10 = true;
          break;
        }
      }
      expect(done10).toBe(true);
      expect(server.store.getCharacterBySn(snA0)!.lucci).toBe(aStartLucci - 400 + 150);
      expect(server.store.getCharacterBySn(snB0)!.lucci).toBe(bStartLucci - 150 + 400);
      expect(server.store.getInventoryItem(snB0, itemA.sn)).not.toBeNull();
      expect(server.store.getInventoryItem(snA0, itemB.sn)).not.toBeNull();

      cA.drainQueue();
      cB.drainQueue();
      cA.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      const s127Leave = await cB.waitForOpcode(S2C_OP.EXCHANGE_EVENT);
      const r127Leave = new PacketReader(s127Leave.payload, 3);
      expect([r127Leave.u16(), r127Leave.u8()]).toEqual([127, 11]);
    } finally {
      cA.close();
      cB.close();
    }

    // 4. 2P guest slots [2, 3]: C2S 95/107/113/122 with roomSlot=3 must resolve to slot 3 (NOT slot 2!)
    const loginHost2P = await performFullLogin(ports.loginPort, "p10Host2A", "pw10", 2, "p10Host2B", "pw10");
    const loginGuest2P = await performFullLogin(ports.loginPort, "p10Guest2A", "pw10", 2, "p10Guest2B", "pw10");
    const { client: cH2 } = await enterChannelClient(
      ports.gamePort,
      loginHost2P.chars.map((c) => ({ charId: c.charId, charSn: c.charSn })),
    );
    await cH2.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
    const { client: cG2 } = await enterChannelClient(
      ports.gamePort,
      loginGuest2P.chars.map((c) => ({ charId: c.charId, charSn: c.charSn })),
    );
    await cG2.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

    try {
      cH2.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).u8(0).str("2P槽位測試").u8(2).u8(0).u8(1));
      const s79R = await cH2.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
      const r79R = new PacketReader(s79R.payload, 3);
      r79R.u16();
      r79R.u8();
      const rmIdx = r79R.u16();
      const rmSn = r79R.u32();

      cG2.drainQueue();
      cG2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rmIdx).u32(rmSn).u8(0).u8(2).u8(0).u8(1));
      await cG2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      await cG2.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

      cH2.drainQueue();
      cG2.send(PacketWriter.base(C2S_OP.ROOM_SLOT_EQUIP_SYNC, 2).u8(3).u8(2).u8(4).u16(2002));
      const s115Room = await cH2.waitForOpcode(S2C_OP.ROOM_SLOT_EQUIP_SYNC);
      const r115Room = new PacketReader(s115Room.payload, 3);
      expect([
        r115Room.u16(),
        r115Room.u8(),
        r115Room.u8(),
        r115Room.u8(),
        r115Room.u8(),
        r115Room.u16(),
        r115Room.u8(),
      ]).toEqual([115, 3, 2, 1, 4, 2002, 0]);

      cG2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await Bun.sleep(20);
      cH2.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await cH2.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      await cG2.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      cH2.drainQueue();
      cG2.send(PacketWriter.base(C2S_OP.GAME_PLACE_BOMB, 2).u8(3).u32(1000).u8(4).u8(5).u8(1).u8(0));
      const s138Slot3 = await cH2.waitForOpcode(S2C_OP.GAME_BOMB_PLACE);
      const r138Slot3 = new PacketReader(s138Slot3.payload, 3);
      expect([r138Slot3.u16(), r138Slot3.u8()]).toEqual([138, 3]);

      cH2.drainQueue();
      cG2.send(PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2).u8(0x23).u16(220).u16(199).u32(0).u32(0));
      const s144Slot3 = await cH2.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
      const r144Slot3 = new PacketReader(s144Slot3.payload, 3);
      expect([r144Slot3.u16(), r144Slot3.u8()]).toEqual([144, 0x23]);

      cH2.drainQueue();
      cG2.send(PacketWriter.base(C2S_OP.GAME_CHAT_BALLOON, 2).u8(3).str("2P從3號格發言"));
      const s21Slot3 = await cH2.waitForOpcode(S2C_OP.CHAT_MESSAGE);
      const r21Slot3 = new PacketReader(s21Slot3.payload, 3);
      expect([r21Slot3.u16(), r21Slot3.str()]).toEqual([21, `${loginGuest2P.chars[1]!.nick} : 2P從3號格發言`]);
    } finally {
      cH2.close();
      cG2.close();
    }
  });

  test("Pass-11: C2S 34 empty-ID S2C 5(2), C2S 36 PT-ID register -> S2C 6, and C2S 67 S2C 83 8-slot layout on mode=14 StageClear", async () => {
    const ports = server.ports;
    const regClient = await SimClient.connect("127.0.0.1", ports.loginPort);
    try {
      // C2S 34 empty ID -> S2C 5(2, slotIdx) (`ErrInCheckingId`)
      regClient.send(PacketWriter.base(C2S_OP.CHECK_REGISTER_ID_OR_PT_ID, 2).u8(1).str("   "));
      const s5Empty = await regClient.waitForOpcode(S2C_OP.CHECK_ID_RESULT);
      const r5Empty = new PacketReader(s5Empty.payload, 3);
      expect([r5Empty.u16(), r5Empty.u8(), r5Empty.u8()]).toEqual([5, 2, 1]);

      // C2S 36 (`CNewUserWithPTDlg::sub_49B6E4`) -> S2C 6(0 OK), duplicate -> S2C 6(1), empty -> S2C 6(2)
      regClient.send(PacketWriter.base(C2S_OP.REGISTER_PT_ID, 2).str("ptpw11").str("ptOnly11").u8(1));
      const s6Ok = await regClient.waitForOpcode(S2C_OP.REGISTER_RESULT);
      const r6Ok = new PacketReader(s6Ok.payload, 3);
      expect([r6Ok.u16(), r6Ok.u8()]).toEqual([6, 0]);
      expect(server.store.getCharacterByCharId("ptOnly11")!.gender).toBe(1);

      regClient.send(PacketWriter.base(C2S_OP.REGISTER_PT_ID, 2).str("ptpw11").str("ptOnly11").u8(0));
      const s6Dup = await regClient.waitForOpcode(S2C_OP.REGISTER_RESULT);
      const r6Dup = new PacketReader(s6Dup.payload, 3);
      expect([r6Dup.u16(), r6Dup.u8()]).toEqual([6, 1]);

      regClient.send(PacketWriter.base(C2S_OP.REGISTER_PT_ID, 2).str("ptpw11").str("").u8(0));
      const s6Err = await regClient.waitForOpcode(S2C_OP.REGISTER_RESULT);
      const r6Err = new PacketReader(s6Err.payload, 3);
      expect([r6Err.u16(), r6Err.u8()]).toEqual([6, 2]);

      // Strict native layout (`str str u8`): a missing u8 or a trailing byte is dropped before any side effect.
      regClient.send(PacketWriter.base(C2S_OP.REGISTER_PT_ID, 2).str("ptpw11").str("ptShort1"));
      regClient.send(PacketWriter.base(C2S_OP.REGISTER_PT_ID, 2).str("ptpw11").str("ptLong11").u8(0).u8(0));
      await Bun.sleep(300);
      expect(regClient.drainQueue().some((f) => f.opcode === S2C_OP.REGISTER_RESULT)).toBe(false);
      expect(server.store.getCharacterByCharId("ptShort1")).toBeNull();
      expect(server.store.getCharacterByCharId("ptLong11")).toBeNull();
    } finally {
      regClient.close();
    }

    // Login with C2S 36-created account & verify C2S 67 -> S2C 83 returns exact 8 slots on mode=14 StageClear
    const loginSc = await performFullLogin(ports.loginPort, "ptOnly11", "ptpw11", 1);
    const loginViewer = await performFullLogin(ports.loginPort, "p11Viewer", "pw11", 1);
    const { client: cHost } = await enterChannelClient(
      ports.gamePort,
      loginSc.chars.map((c) => ({ charId: c.charId, charSn: c.charSn })),
    );
    await cHost.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
    const { client: cView } = await enterChannelClient(
      ports.gamePort,
      loginViewer.chars.map((c) => ({ charId: c.charId, charSn: c.charSn })),
    );
    await cView.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

    try {
      cHost.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("SC明細房").str("").u8(0).u8(1).u8(0).u8(14).u32(0));
      const s79 = await cHost.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
      const r79 = new PacketReader(s79.payload, 3);
      r79.u16();
      expect(r79.u8()).toBe(0);
      const scIdx = r79.u16();
      const scSn = r79.u32();

      cView.drainQueue();
      cView.send(PacketWriter.base(C2S_OP.QUERY_ROOM_DETAIL, 2).u16(scIdx).u32(scSn));
      const s83 = await cView.waitForOpcode(S2C_OP.LOBBY_ROOM_DETAIL);
      const r83 = new PacketReader(s83.payload, 3);
      expect([r83.u16(), r83.u8()]).toEqual([83, 1]);
      let occupiedCount = 0;
      for (let i = 0; i < 8; i++) {
        const occ = r83.u8();
        if (occ !== 0) {
          occupiedCount++;
          r83.u8(); // charId
          expect(r83.str()).toBe("ptOnly11");
          r83.u16(); // level
          r83.u8(); // grade
          r83.u8(); // guildFlag
        }
      }
      expect(occupiedCount).toBe(1);
      r83.u32(); // elapsedMs
      expect(r83.remaining).toBe(0);
    } finally {
      cHost.close();
      cView.close();
    }
  });

  test("Pass-12: S2C 4/19 CUserDynamicInfo fidelity, IDDeco wins/draws slot fix, /api/grant S2C 211, & BE sub_4ED400 collision safety", async () => {
    const ports = server.ports;
    const reg = server.store.createAccountWithCharacter("p12Female", "pw12", "十二號", 4, 2, 1);
    const ch = reg.characters[0]!;
    server.store.db.prepare("UPDATE characters SET level = 22, rank_flag = 2, wins = 99, draws = 7, losses = 55 WHERE sn = ?").run(ch.sn);
    const g = server.store.createGuild("十二公會");
    server.store.setCharacterGuild(ch.sn, g.id);
    // Grant & equip an IDDeco item (`slot_type=5`)
    server.store.upsertShopItem({
      item_id: 5009,
      name: "測試銘牌",
      slot_type: 5,
      part_slot: 5,
      price_lucci: 100,
      price_cash: 0,
      period_days: 30,
      qty: 1,
    });
    const idDeco = server.store.grantItemToChar(ch.sn, 5009, 1, 30)!;
    server.store.equipItem(ch.sn, 5, idDeco.sn);

    // 1. Login S2C 4 must emit level=22, grade=2, sub_5D943F=0 (NOT rank_flag=2 which blocks NexClubRegNotice!)
    const loginSock = await SimClient.connect("127.0.0.1", ports.loginPort);
    loginSock.send(
      PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
        .u8(1)
        .encStr("p12Female", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
        .encStr("pw12", SOCKET_CONSTANTS.ENC_STR_KEY_PW).buffer(new Uint8Array(16)).u32(0),
    );
    const s4 = await loginSock.waitForOpcode(S2C_OP.LOGIN_RESULT);
    const r4 = new PacketReader(s4.payload, 3);
    expect([r4.u16(), r4.u8(), r4.u16(), r4.u8()]).toEqual([4, 0, 1, 1]);
    r4.u32();
    r4.u32();
    r4.u32();
    expect(r4.u32()).toBe(ch.sn);
    expect(r4.str()).toBe("p12Female");
    expect([r4.u8(), r4.u32(), r4.str()]).toEqual([1, ch.sn, "十二號"]);
    expect([r4.u32(), r4.u8(), r4.u16(), r4.u8(), r4.u8(), r4.u8(), r4.u32(), r4.u16()]).toEqual([
      0, 0, 22, 2, 0, 0, 0, 0,
    ]);
    loginSock.close();

    // 2. Channel enter S2C 19 must carry level=22, grade=2, char_type=4, qmarkFlag=0 (despite gender=1!)
    const { client: gClient, s19 } = await enterChannelClient(ports.gamePort, [{ charId: "p12Female", charSn: ch.sn }]);
    try {
      const r19 = new PacketReader(s19.payload, 3);
      expect([r19.u16(), r19.u8()]).toEqual([S2C_OP.CHARACTER_INFO_SYNC, 1]);
      expect([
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
      ]).toEqual([22, 2, 0, 2, 1, ch.lucci, 0, 0, 0, 4, 0, 0, 0, "十二號"]);
      await gClient.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      // 3. S2C 256 / S2C 69 / S2C 102 carry idDeco=5009 in wins, levelIcon=0 in draws, guildId in losses
      gClient.drainQueue();
      gClient.send(PacketWriter.base(C2S_OP.REQUEST_ONLINE_USER_LIST, 2).u16(0));
      const s69 = await gClient.waitForOpcode(S2C_OP.ONLINE_USER_LIST);
      const r69 = new PacketReader(s69.payload, 3);
      expect([r69.u16(), r69.u16(), r69.u8()]).toEqual([S2C_OP.ONLINE_USER_LIST, 0, 1]);
      const uSimple = readPlayerPacket(r69);
      expect([uSimple.charId, uSimple.wins, uSimple.draws, uSimple.losses]).toEqual(["p12Female", 5009, 0, g.id]);

      gClient.drainQueue();
      gClient.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("P12房").str("").u8(0).u8(1).u8(1).u8(0).u32(0));
      const s79P12 = await gClient.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
      const r79P12 = new PacketReader(s79P12.payload, 3);
      r79P12.u16();
      expect(r79P12.u8()).toBe(0);
      const rmIdx12 = r79P12.u16();
      const rmSn12 = r79P12.u32();
      const s102 = await gClient.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);
      const r102 = new PacketReader(s102.payload, 3);
      r102.u16();
      const sp102 = readSetPlayerPacket(r102, true);
      expect([sp102.player.charId, sp102.player.wins, sp102.player.draws, sp102.player.losses]).toEqual([
        "p12Female",
        5009,
        0,
        g.id,
      ]);

      // 4. Admin /api/grant with deltaLucci pushes S2C 211 alongside S2C 198 & S2C 194
      gClient.drainQueue();
      const preLucci = server.store.getCharacterBySn(ch.sn)!.lucci;
      const grantRes = await fetch(`http://127.0.0.1:${ports.adminPort}/api/grant`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ charId: "p12Female", deltaLucci: 3500, deltaCash: 50 }),
      });
      expect(grantRes.status).toBe(200);
      const s211 = await gClient.waitForOpcode(S2C_OP.LUCCI_DELTA_SYNC);
      const r211 = new PacketReader(s211.payload, 3);
      expect([r211.u16(), r211.u32(), r211.u8(), r211.u32(), r211.u8(), r211.remaining]).toEqual([
        S2C_OP.LUCCI_DELTA_SYNC,
        preLucci,
        0,
        preLucci + 3500,
        0,
        0,
      ]);
      await gClient.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
      await gClient.waitForOpcode(S2C_OP.INVENTORY_SYNC);

      // 5. BE sub_4ED400 collision safety: mismatched roomKey [0x00, 0x01] must NOT trigger S2C 136; exact BE does!
      const prevInitDelay = server.rooms.matchInitDelayMs;
      server.rooms.matchInitDelayMs = 5000;
      const udpSock = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
      try {
        const rm12 = server.rooms.getRoom(rmSn12)!;
        gClient.drainQueue();
        gClient.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
        await gClient.waitForOpcode(S2C_OP.GAME_START_MATCH);

        const badSync = Buffer.alloc(16);
        badSync.writeUInt16BE(1, 0);
        badSync.writeUInt32BE(ch.sn, 2);
        badSync.writeUInt16BE(rmIdx12, 6);
        badSync.writeUInt32BE((rm12.roomKey ^ 0x12345678) >>> 0, 8);
        udpSock.send(encodeMtudpFrames([Uint8Array.from(badSync)]), ports.udpRelayPort, "127.0.0.1");
        await Bun.sleep(40);
        expect(rm12.matchInitialized).toBe(false);

        const goodSync = Buffer.alloc(16);
        goodSync.writeUInt16BE(1, 0);
        goodSync.writeUInt32BE(ch.sn, 2);
        goodSync.writeUInt16BE(rmIdx12, 6);
        goodSync.writeUInt32BE(rm12.roomKey >>> 0, 8);
        udpSock.send(encodeMtudpFrames([Uint8Array.from(goodSync)]), ports.udpRelayPort, "127.0.0.1");
        const s136 = await gClient.waitForOpcode(S2C_OP.GAME_SLOT_LOAD_READY);
        expect(s136.opcode).toBe(S2C_OP.GAME_SLOT_LOAD_READY);
        expect(rm12.matchInitialized).toBe(true);
      } finally {
        server.rooms.matchInitDelayMs = prevInitDelay;
        udpSock.close();
      }
    } finally {
      gClient.close();
    }
  });

  test("Pass-14: Room Vote-Kick (C2S 91/92 -> S2C 110/111/103/99), UserMarket Enter/Leave (C2S 321/324) & Admin /api/guilds Sync Parity", async () => {
    const ports = server.ports;
    const accHost = server.store.createAccountWithCharacter("vkHost14", "pw14", "投票房主");
    const accVoter = server.store.createAccountWithCharacter("vkVoter14", "pw14", "投票員");
    const accTarget = server.store.createAccountWithCharacter("vkTarget14", "pw14", "被踢人");
    const chHost = accHost.characters[0]!;
    const chVoter = accVoter.characters[0]!;
    const chTarget = accTarget.characters[0]!;

    // Equip ID-deco item (slot_type=5) on vkHost14 so live /api/guilds S2C 256 parity can be verified
    server.store.upsertShopItem({
      item_id: 5014,
      name: "投票銘牌",
      slot_type: 5,
      part_slot: 5,
      price_lucci: 100,
      price_cash: 0,
      period_days: 30,
      qty: 1,
    });
    const deco = server.store.grantItemToChar(chHost.sn, 5014, 1, 30)!;
    server.store.equipItem(chHost.sn, 5, deco.sn);

    const { client: cHost } = await enterChannelClient(ports.gamePort, [{ charId: "vkHost14", charSn: chHost.sn }]);
    const { client: cVoter } = await enterChannelClient(ports.gamePort, [{ charId: "vkVoter14", charSn: chVoter.sn }]);
    const { client: cTarget } = await enterChannelClient(ports.gamePort, [{ charId: "vkTarget14", charSn: chTarget.sn }]);

    try {
      await cHost.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      await cVoter.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      await cTarget.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      // 1. Admin /api/guilds live push must preserve guildIconVer AND idDecoItemId in S2C 256
      cHost.drainQueue();
      const guildRes = await fetch(`http://127.0.0.1:${ports.adminPort}/api/guilds`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "十四公會", charId: "vkHost14" }),
      });
      expect(guildRes.status).toBe(200);
      const guildJson = (await guildRes.json()) as { ok: boolean; guild: { id: number; icon_ver: number } };
      expect(guildJson.ok).toBe(true);
      const s256 = await cHost.waitForOpcode(S2C_OP.LOCAL_USER_GUILD_SYNC);
      const r256 = new PacketReader(s256.payload, 3);
      expect([r256.u16(), r256.u8()]).toEqual([S2C_OP.LOCAL_USER_GUILD_SYNC, 1]);
      const p256 = readPlayerPacket(r256);
      expect([p256.charId, p256.wins, p256.losses, p256.guildUnk]).toEqual([
        "vkHost14",
        5014,
        guildJson.guild.id,
        guildJson.guild.icon_ver,
      ]);

      // 2. Host creates room & Voter + Target join
      cHost.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("投票測試房").str("").u8(0).u8(1).u8(1).u8(ROOM_MODE.NORMAL).u32(0));
      const s79 = await cHost.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
      const r79 = new PacketReader(s79.payload, 3);
      r79.u16();
      expect(r79.u8()).toBe(0);
      const roomIdx = r79.u16();
      const roomSn = r79.u32();
      await cHost.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

      cVoter.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(roomIdx).u32(roomSn).u8(0).u8(1).u8(1));
      await cVoter.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      cTarget.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(roomIdx).u32(roomSn).u8(0).u8(1).u8(1));
      await cTarget.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);

      cHost.drainQueue();
      cVoter.drainQueue();
      cTarget.drainQueue();

      // 3. Non-host vote-kick rejected (`C2S 91` -> `S2C 111(SEND_BAN_MSG)` & `S2C 110`, duplicate -> `PROCESS_BAN_MSG`, `C2S 92(0)` -> `CANNOT_BAN`)
      cVoter.send(PacketWriter.base(C2S_OP.KICK_ROOM_PLAYER, 2).u32(chTarget.sn).u8(0));
      const s111Req = await cVoter.waitForOpcode(S2C_OP.ROOM_VOTE_KICK_STATUS);
      const r111Req = new PacketReader(s111Req.payload, 3);
      expect([r111Req.u16(), r111Req.u8(), r111Req.remaining]).toEqual([
        S2C_OP.ROOM_VOTE_KICK_STATUS,
        VOTE_KICK_STATUS.SEND_BAN_MSG,
        0,
      ]);

      const s110Ask = await cHost.waitForOpcode(S2C_OP.ROOM_VOTE_KICK_PROMPT);
      const r110Ask = new PacketReader(s110Ask.payload, 3);
      expect([r110Ask.u16(), r110Ask.u32(), r110Ask.str(), r110Ask.remaining]).toEqual([
        S2C_OP.ROOM_VOTE_KICK_PROMPT,
        chTarget.sn,
        chVoter.nick,
        0,
      ]);

      // Second concurrent vote-kick while one is in progress returns PROCESS_BAN_MSG
      cTarget.send(PacketWriter.base(C2S_OP.KICK_ROOM_PLAYER, 2).u32(chVoter.sn).u8(0));
      const s111Busy = await cTarget.waitForOpcode(S2C_OP.ROOM_VOTE_KICK_STATUS);
      const r111Busy = new PacketReader(s111Busy.payload, 3);
      expect([r111Busy.u16(), r111Busy.u8()]).toEqual([
        S2C_OP.ROOM_VOTE_KICK_STATUS,
        VOTE_KICK_STATUS.PROCESS_BAN_MSG,
      ]);

      // Host declines vote -> CANNOT_BAN, target remains in room
      cHost.send(PacketWriter.base(C2S_OP.VOTE_KICK_ACK, 2).u32(chTarget.sn).u8(0));
      const s111Fail = await cVoter.waitForOpcode(S2C_OP.ROOM_VOTE_KICK_STATUS);
      const r111Fail = new PacketReader(s111Fail.payload, 3);
      expect([r111Fail.u16(), r111Fail.u8(), r111Fail.str()]).toEqual([
        S2C_OP.ROOM_VOTE_KICK_STATUS,
        VOTE_KICK_STATUS.CANNOT_BAN,
        chTarget.nick,
      ]);
      expect(server.rooms.getRoom(roomSn)!.slots.some((s) => s.charSn === chTarget.sn)).toBe(true);

      cHost.drainQueue();
      cVoter.drainQueue();
      cTarget.drainQueue();

      // 4. Non-host vote-kick approved -> S2C 103(VOTE_KICKED) + S2C 99(LOBBY) + S2C 111(BAN_USER)
      cVoter.send(PacketWriter.base(C2S_OP.KICK_ROOM_PLAYER, 2).u32(chTarget.sn).u8(0));
      await cVoter.waitForOpcode(S2C_OP.ROOM_VOTE_KICK_STATUS);
      await cHost.waitForOpcode(S2C_OP.ROOM_VOTE_KICK_PROMPT);
      cHost.send(PacketWriter.base(C2S_OP.VOTE_KICK_ACK, 2).u32(chTarget.sn).u8(1));

      const s103Victim = await cTarget.waitForOpcode(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC);
      const r103Victim = new PacketReader(s103Victim.payload, 3);
      expect([r103Victim.u16(), r103Victim.u8(), r103Victim.u32(), r103Victim.u8()]).toEqual([
        S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC,
        2,
        chTarget.sn,
        SLOT_LEAVE_REASON.VOTE_KICKED,
      ]);
      const s99Victim = await cTarget.waitForOpcode(S2C_OP.STAGE_REDIRECT);
      const r99Victim = new PacketReader(s99Victim.payload, 3);
      expect([r99Victim.u16(), r99Victim.u16()]).toEqual([S2C_OP.STAGE_REDIRECT, STAGE_ID.LOBBY]);

      const s111Ban = await cVoter.waitForOpcode(S2C_OP.ROOM_VOTE_KICK_STATUS);
      const r111Ban = new PacketReader(s111Ban.payload, 3);
      expect([r111Ban.u16(), r111Ban.u8(), r111Ban.str()]).toEqual([
        S2C_OP.ROOM_VOTE_KICK_STATUS,
        VOTE_KICK_STATUS.BAN_USER,
        chTarget.nick,
      ]);
      expect(server.rooms.getRoom(roomSn)!.slots.some((s) => s.charSn === chTarget.sn)).toBe(false);

      // 5. Host direct kick -> S2C 103(KICKED) + S2C 99(LOBBY)
      cVoter.drainQueue();
      cHost.send(PacketWriter.base(C2S_OP.KICK_ROOM_PLAYER, 2).u32(chVoter.sn).u8(0));
      const s103Kick = await cVoter.waitForOpcode(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC);
      const r103Kick = new PacketReader(s103Kick.payload, 3);
      expect([r103Kick.u16(), r103Kick.u8(), r103Kick.u32(), r103Kick.u8()]).toEqual([
        S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC,
        1,
        chVoter.sn,
        SLOT_LEAVE_REASON.KICKED,
      ]);
      const s99Kick = await cVoter.waitForOpcode(S2C_OP.STAGE_REDIRECT);
      const r99Kick = new PacketReader(s99Kick.payload, 3);
      expect([r99Kick.u16(), r99Kick.u16()]).toEqual([S2C_OP.STAGE_REDIRECT, STAGE_ID.LOBBY]);

      // 6. C2S 321 (USER_MARKET_ENTER) -> S2C 269(0) and C2S 324 (USER_MARKET_LEAVE) -> S2C 99(LOBBY)
      cTarget.drainQueue();
      cTarget.send(PacketWriter.base(C2S_OP.USER_MARKET_ENTER, 2).u8(1).u8(0));
      const s269Enter = await cTarget.waitForOpcode(S2C_OP.USER_MARKET_STATUS);
      const r269Enter = new PacketReader(s269Enter.payload, 3);
      expect([r269Enter.u16(), r269Enter.u8()]).toEqual([S2C_OP.USER_MARKET_STATUS, 0]);

      cTarget.send(PacketWriter.base(C2S_OP.USER_MARKET_LEAVE, 2).u8(0));
      const s99UmExit = await cTarget.waitForOpcode(S2C_OP.STAGE_REDIRECT);
      const r99UmExit = new PacketReader(s99UmExit.payload, 3);
      expect([r99UmExit.u16(), r99UmExit.u16()]).toEqual([S2C_OP.STAGE_REDIRECT, STAGE_ID.LOBBY]);
    } finally {
      cHost.close();
      cVoter.close();
      cTarget.close();
    }
  });

  test("Pass-15: Password Recovery (C2S 46 -> S2C 61), 2P Validation, Shop C2S 309/279/337, Practice Follow Block, Captain/Manner Settings, SuperChief/BanReflex & Couple S2C 250", async () => {
    const ports = server.ports;

    // 1. C2S 4 registration with SSN + email -> C2S 46 password recovery (`S2C 61`) + login with temp password
    const lc = await SimClient.connect("127.0.0.1", ports.loginPort);
    try {
      lc.send(
        PacketWriter.base(C2S_OP.CREATE_ACCOUNT_REQUEST, 2)
          .str("recUser15")
          .str("origPw15")
          .str("找回勇者")
          .str("A123456789")
          .str("hero15@example.tw")
          .u8(1),
      );
      const regRes = await lc.waitForOpcode(S2C_OP.REGISTER_RESULT);
      const rReg = new PacketReader(regRes.payload, 3);
      rReg.u16();
      expect(rReg.u8()).toBe(REGISTER_RESULT.OK);

      // Missing user -> NOT_EXIST_USER (1)
      lc.send(
        PacketWriter.base(C2S_OP.RECOVER_PASSWORD_QUERY, 2).str("noSuchUser15").str("A123456789").str("hero15@example.tw"),
      );
      const rNoUser = new PacketReader((await lc.waitForOpcode(S2C_OP.PASSWORD_RECOVERY_RESULT)).payload, 3);
      expect([rNoUser.u16(), rNoUser.u8(), rNoUser.remaining]).toEqual([
        S2C_OP.PASSWORD_RECOVERY_RESULT,
        PASSWORD_RECOVERY_RESULT.NOT_EXIST_USER,
        0,
      ]);

      // Wrong SSN/email -> PW_NOT_MATCH (2)
      lc.send(
        PacketWriter.base(C2S_OP.RECOVER_PASSWORD_QUERY, 2).str("recUser15").str("WRONG").str("hero15@example.tw"),
      );
      const rWrong = new PacketReader((await lc.waitForOpcode(S2C_OP.PASSWORD_RECOVERY_RESULT)).payload, 3);
      expect([rWrong.u16(), rWrong.u8(), rWrong.remaining]).toEqual([
        S2C_OP.PASSWORD_RECOVERY_RESULT,
        PASSWORD_RECOVERY_RESULT.PW_NOT_MATCH,
        0,
      ]);

      // Correct SSN + email -> OK (0) + username + issued temp password
      lc.send(
        PacketWriter.base(C2S_OP.RECOVER_PASSWORD_QUERY, 2).str("recUser15").str("A123456789").str("HERO15@EXAMPLE.TW"),
      );
      const rOk = new PacketReader((await lc.waitForOpcode(S2C_OP.PASSWORD_RECOVERY_RESULT)).payload, 3);
      expect([rOk.u16(), rOk.u8()]).toEqual([S2C_OP.PASSWORD_RECOVERY_RESULT, PASSWORD_RECOVERY_RESULT.OK]);
      const recUser = rOk.str();
      const recTempPw = rOk.str();
      expect(recUser).toBe("recUser15");
      expect(recTempPw).toHaveLength(32);
      expect(rOk.remaining).toBe(0);

      // Once this IP reaches its recovery limit, arbitrary usernames must not allocate more per-user buckets.
      for (let i = 0; i < 7; i++) {
        lc.send(
          PacketWriter.base(C2S_OP.RECOVER_PASSWORD_QUERY, 2)
            .str(`underLimit15_${i}`)
            .str("A123456789")
            .str("hero15@example.tw"),
        );
        const rUnderLimit = new PacketReader((await lc.waitForOpcode(S2C_OP.PASSWORD_RECOVERY_RESULT)).payload, 3);
        expect([rUnderLimit.u16(), rUnderLimit.u8()]).toEqual([
          S2C_OP.PASSWORD_RECOVERY_RESULT,
          PASSWORD_RECOVERY_RESULT.NOT_EXIST_USER,
        ]);
      }
      const recoveryRuntime = (server.router as unknown as {
        rt: { rateLimitBuckets: Map<string, unknown> };
      }).rt;
      const recoveryUserBucketCount = () =>
        Array.from(recoveryRuntime.rateLimitBuckets.keys()).filter((key) => key.startsWith("password-recovery:user:")).length;
      const userBucketsAtIpLimit = recoveryUserBucketCount();
      for (let i = 0; i < 25; i++) {
        lc.send(
          PacketWriter.base(C2S_OP.RECOVER_PASSWORD_QUERY, 2)
            .str(`blockedUser15_${i}`)
            .str("A123456789")
            .str("hero15@example.tw"),
        );
        const rBlocked = new PacketReader((await lc.waitForOpcode(S2C_OP.PASSWORD_RECOVERY_RESULT)).payload, 3);
        expect([rBlocked.u16(), rBlocked.u8()]).toEqual([
          S2C_OP.PASSWORD_RECOVERY_RESULT,
          PASSWORD_RECOVERY_RESULT.FAILED,
        ]);
      }
      expect(recoveryUserBucketCount()).toBe(userBucketsAtIpLimit);

      // Old password no longer works, temp password logs in cleanly
      const oldPwFail = await SimClient.connect("127.0.0.1", ports.loginPort);
      try {
        oldPwFail.send(
          PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
            .u8(1)
            .encStr("recUser15", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
            .encStr("origPw15", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
            .buffer(new Uint8Array(16))
            .u32(1),
        );
        const fail4 = new PacketReader((await oldPwFail.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
        expect([fail4.u16(), fail4.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.NOT_REGISTERED]);
      } finally {
        oldPwFail.close();
      }
      const tempLogin = await performFullLogin(ports.loginPort, "recUser15", recTempPw);
      expect(tempLogin.chars[0]!.charId).toBe("recUser15");
    } finally {
      lc.close();
    }

    // 2. 2P Login validation: existing distinct 2nd account with wrong password fails, while companion 2P slot works
    server.store.createAccountWithCharacter("p15Main", "pwMain", "一號玩家");
    server.store.createAccountWithCharacter("p15Other", "pwOther", "二號別帳");
    const bad2p = await SimClient.connect("127.0.0.1", ports.loginPort);
    try {
      bad2p.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(2)
          .encStr("p15Main", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("pwMain", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .encStr("p15Other", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("WRONG_PW2", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .buffer(new Uint8Array(16))
          .u32(1),
      );
      const rBad2p = new PacketReader((await bad2p.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([rBad2p.u16(), rBad2p.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.NOT_REGISTERED]);
    } finally {
      bad2p.close();
    }

    // 3. C2S 29 password change refreshes session.account -> C2S 309 checks updated password, C2S 279 returns NOT_REGISTERED_USER(3), C2S 337 /sc UpdateFxItem syncs inventory
    const p15Acc = server.store.createAccountWithCharacter("p15Shop", "pwInit15", "商城驗證");
    const p15Ch = p15Acc.characters[0]!;
    server.store.grantCurrency(p15Ch.sn, 0, 5000);
    server.store.db
      .prepare("UPDATE accounts SET auth_flag = ? WHERE id = ?")
      .run(AUTH_FLAG_MASK.NORMAL | AUTH_FLAG_MASK.GM, p15Acc.account.id);

    const { client: gShop } = await enterChannelClient(ports.gamePort, [{ charId: "p15Shop", charSn: p15Ch.sn }]);
    try {
      await gShop.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      gShop.drainQueue();

      // Change password from pwInit15 -> pwNew15 on active session
      gShop.send(PacketWriter.base(C2S_OP.CHANGE_PASSWORD, 2).str("pwInit15").str("pwNew15"));
      const r34 = new PacketReader((await gShop.waitForOpcode(S2C_OP.PASSWORD_CHANGE_RESULT)).payload, 3);
      expect([r34.u16(), r34.u8()]).toEqual([S2C_OP.PASSWORD_CHANGE_RESULT, PASSWORD_CHANGE_RESULT.OK]);

      // Old password rejected by C2S 309 (`NEXON_PASS_MISMATCH = 14`)
      gShop.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM_WITH_PASSWORD, 2).str("pwInit15").u32(2001).u32(0));
      const r199Bad = new PacketReader((await gShop.waitForOpcode(S2C_OP.SHOP_BUY_RESULT)).payload, 3);
      expect([r199Bad.u16(), r199Bad.u8()]).toEqual([S2C_OP.SHOP_BUY_RESULT, SHOP_BUY_RESULT.NEXON_PASS_MISMATCH]);
      await gShop.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);

      // New password succeeds cleanly on the same session!
      gShop.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM_WITH_PASSWORD, 2).str("pwNew15").u32(2001).u32(0));
      const r199Ok = new PacketReader((await gShop.waitForOpcode(S2C_OP.SHOP_BUY_RESULT)).payload, 3);
      expect([r199Ok.u16(), r199Ok.u8()]).toEqual([S2C_OP.SHOP_BUY_RESULT, SHOP_BUY_RESULT.OK]);
      await gShop.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
      await gShop.waitForOpcode(S2C_OP.INVENTORY_SYNC);

      // C2S 279 with unknown recipient -> NOT_REGISTERED_USER (3)
      gShop.drainQueue();
      gShop.send(PacketWriter.base(C2S_OP.SHOP_GIFT_OR_PRESENT_ITEM, 2).u32(2001).str("noSuchGiftUser15").str("送你").u8(1));
      const r238 = new PacketReader((await gShop.waitForOpcode(S2C_OP.SHOP_PRESENT_RESULT)).payload, 3);
      expect([r238.u16(), r238.str(), r238.u32()]).toEqual([S2C_OP.SHOP_PRESENT_RESULT, "送你", 2001]);
      r238.oleDate();
      expect(r238.u8()).toBe(SHOP_BUY_RESULT.NOT_REGISTERED_USER);
      await gShop.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);

      // C2S 337 `("/sc", "UpdateFxItem")` syncs S2C 194 + S2C 198, and `/kickoff` unknown emits S2C 49
      gShop.drainQueue();
      gShop.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/sc").str("UpdateFxItem"));
      await gShop.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      await gShop.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);

      gShop.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/kickoff").str("offlineGhost15"));
      const r49 = new PacketReader((await gShop.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT)).payload, 3);
      expect(r49.u16()).toBe(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(r49.str()).toContain("offlineGhost15");
    } finally {
      gShop.close();
    }

    // 4. Practice-room C2S 79 follow block, C2S 84 mannerFlag + Captain sync, SuperChief & BanReflex, Couple S2C 250
    const accH = server.store.createAccountWithCharacter("p15Host", "pw", "房主十五");
    const accG1 = server.store.createAccountWithCharacter("p15Chief", "pw", "超房十五");
    const accG2 = server.store.createAccountWithCharacter("p15Reflex", "pw", "防踢十五");
    const chH = accH.characters[0]!;
    const chG1 = accG1.characters[0]!;
    const chG2 = accG2.characters[0]!;

    server.store.upsertShopItem({
      item_id: 2901,
      name: "超級房長(SuperChief)",
      slot_type: 2,
      part_slot: 0,
      price_lucci: 100,
      price_cash: 0,
      period_days: 30,
      qty: 1,
    });
    server.store.upsertShopItem({
      item_id: 2902,
      name: "防踢卡(BanReflex)",
      slot_type: 2,
      part_slot: 0,
      price_lucci: 100,
      price_cash: 0,
      period_days: 30,
      qty: 1,
    });
    server.store.grantItemToChar(chG1.sn, 2901, 1, 30);
    server.store.grantItemToChar(chG2.sn, 2902, 1, 30);

    const { client: cH } = await enterChannelClient(ports.gamePort, [{ charId: "p15Host", charSn: chH.sn }]);
    const { client: cG1 } = await enterChannelClient(ports.gamePort, [{ charId: "p15Chief", charSn: chG1.sn }]);
    const { client: cG2 } = await enterChannelClient(ports.gamePort, [{ charId: "p15Reflex", charSn: chG2.sn }]);
    try {
      await cH.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      await cG1.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      await cG2.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      // Couple S2C 250 sync on accept & divorce (`C2S 304/305/306`)
      cH.drainQueue();
      cG1.drainQueue();
      cH.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSE, 2).u8(0).str("p15Chief").str("一起玩"));
      await cG1.waitForOpcode(S2C_OP.COUPLE_PROPOSAL_RECEIVED);
      cG1.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSAL_REPLY, 2).u8(0).u8(1));
      await cH.waitForOpcode(S2C_OP.COUPLE_RESULT);
      await cG1.waitForOpcode(S2C_OP.COUPLE_RESULT);
      const s250H = new PacketReader((await cH.waitForOpcode(S2C_OP.COUPLE_STATE_SYNC)).payload, 3);
      expect([s250H.u16(), s250H.u8(), s250H.u8(), s250H.u8(), s250H.str()]).toEqual([
        S2C_OP.COUPLE_STATE_SYNC,
        1,
        1,
        1,
        "p15Chief",
      ]);
      const s250G = new PacketReader((await cG1.waitForOpcode(S2C_OP.COUPLE_STATE_SYNC)).payload, 3);
      expect([s250G.u16(), s250G.u8(), s250G.u8(), s250G.u8(), s250G.str()]).toEqual([
        S2C_OP.COUPLE_STATE_SYNC,
        1,
        1,
        1,
        "p15Host",
      ]);

      cH.drainQueue();
      cG1.drainQueue();
      cH.send(PacketWriter.base(C2S_OP.COUPLE_DIVORCE, 2).u8(0));
      await cH.waitForOpcode(S2C_OP.COUPLE_DIVORCE_NOTICE);
      await cG1.waitForOpcode(S2C_OP.COUPLE_DIVORCE_NOTICE);
      const s250DivH = new PacketReader((await cH.waitForOpcode(S2C_OP.COUPLE_STATE_SYNC)).payload, 3);
      expect([s250DivH.u16(), s250DivH.u8(), s250DivH.u8()]).toEqual([S2C_OP.COUPLE_STATE_SYNC, 1, 0]);
      const s250DivG = new PacketReader((await cG1.waitForOpcode(S2C_OP.COUPLE_STATE_SYNC)).payload, 3);
      expect([s250DivG.u16(), s250DivG.u8(), s250DivG.u8()]).toEqual([S2C_OP.COUPLE_STATE_SYNC, 1, 0]);

      // Practice room blocks C2S 79 follow-user-into-room (`CANT_JOIN_ROOM`)
      cH.drainQueue();
      cG1.drainQueue();
      cH.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("單人練習").str("").u8(0).u8(1).u8(1).u8(ROOM_MODE.PRACTICE).u32(0),
      );
      await cH.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
      cG1.send(PacketWriter.base(C2S_OP.FOLLOW_USER_INTO_ROOM, 2).str("p15Host").u8(0).u8(1).u8(0).u8(0).u32(0));
      const r80Follow = new PacketReader((await cG1.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT)).payload, 3);
      expect([r80Follow.u16(), r80Follow.u8()]).toEqual([S2C_OP.JOIN_ROOM_RESULT, JOIN_ROOM_RESULT.CANT_JOIN_ROOM]);
      cH.send(PacketWriter.base(C2S_OP.INVITE_USER_TO_ROOM_OR_EXCHANGE, 2).u16(0).u32(chH.sn).str("").u8(0));
      await cH.waitForOpcode(S2C_OP.STAGE_REDIRECT);
      cH.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await Bun.sleep(20);

      // Normal room -> C2S 84 mannerFlag persistence & Captain flag sync on enter + exit
      cH.drainQueue();
      cG1.drainQueue();
      cG2.drainQueue();
      cH.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("十五測試房").str("").u8(0).u8(1).u8(1).u8(ROOM_MODE.NORMAL).u32(0));
      const r79 = new PacketReader((await cH.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79.u16();
      expect(r79.u8()).toBe(0);
      const rmIdx = r79.u16();
      const rmSn = r79.u32();
      await cH.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

      cG1.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rmIdx).u32(rmSn).u8(0).u8(1).u8(1));
      await cG1.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      cG2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rmIdx).u32(rmSn).u8(0).u8(1).u8(1));
      await cG2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);

      cH.drainQueue();
      cH.send(PacketWriter.base(C2S_OP.UPDATE_ROOM_SETTINGS, 2).str("隊長房").str("").u8(1).u8(ROOM_MODE.CAPTAIN));
      const r93 = new PacketReader((await cH.waitForOpcode(S2C_OP.ROOM_INFO_CHANGED)).payload, 3);
      expect([r93.u16(), r93.str(), r93.str(), r93.u8(), r93.u8()]).toEqual([
        S2C_OP.ROOM_INFO_CHANGED,
        "隊長房",
        "",
        1,
        ROOM_MODE.CAPTAIN,
      ]);
      expect(server.rooms.getRoom(rmSn)!.mannerFlag).toBe(true);
      const s104Cap = await cH.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
      const r104Cap = new PacketReader(s104Cap.payload, 3);
      expect([r104Cap.u16(), r104Cap.u8()]).toEqual([S2C_OP.ROOM_SLOT_AVATAR, 0]);
      r104Cap.buffer(3);
      expect(r104Cap.u8()).toBe(1); // Captain slot 0 carries extra=1

      cH.drainQueue();
      cH.send(PacketWriter.base(C2S_OP.UPDATE_ROOM_SETTINGS, 2).str("隊長房").str("").u8(1).u8(ROOM_MODE.NORMAL));
      await cH.waitForOpcode(S2C_OP.ROOM_INFO_CHANGED);
      const s104Norm = await cH.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
      const r104Norm = new PacketReader(s104Norm.payload, 3);
      expect([r104Norm.u16(), r104Norm.u8()]).toEqual([S2C_OP.ROOM_SLOT_AVATAR, 0]);
      r104Norm.buffer(3);
      expect(r104Norm.u8()).toBe(0); // Leaving Captain mode clears Captain flag back to team=0

      // SuperChief kick reflected by BanReflex (`VOTE_KICK_STATUS.BAN_REFLECT = 5`)
      cG1.drainQueue();
      cG2.drainQueue();
      cG1.send(PacketWriter.base(C2S_OP.KICK_ROOM_PLAYER, 2).u32(chG2.sn).u8(1));
      const r111Ref = new PacketReader((await cG1.waitForOpcode(S2C_OP.ROOM_VOTE_KICK_STATUS)).payload, 3);
      expect([r111Ref.u16(), r111Ref.u8(), r111Ref.str(), r111Ref.remaining]).toEqual([
        S2C_OP.ROOM_VOTE_KICK_STATUS,
        VOTE_KICK_STATUS.BAN_REFLECT,
        chG2.nick,
        0,
      ]);
      expect(server.rooms.getRoom(rmSn)!.slots.some((s) => s.charSn === chG2.sn)).toBe(true);

      // Removing BanReflex allows SuperChief to kick chG2 directly (`S2C 103(KICKED)` + `S2C 99`)
      server.store.db.prepare("DELETE FROM inventory WHERE char_sn = ? AND item_id = 2902").run(chG2.sn);
      cG2.drainQueue();
      cG1.send(PacketWriter.base(C2S_OP.KICK_ROOM_PLAYER, 2).u32(chG2.sn).u8(1));
      const r103Super = new PacketReader((await cG2.waitForOpcode(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC)).payload, 3);
      expect([r103Super.u16(), r103Super.u8(), r103Super.u32(), r103Super.u8()]).toEqual([
        S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC,
        2,
        chG2.sn,
        SLOT_LEAVE_REASON.KICKED,
      ]);
      await cG2.waitForOpcode(S2C_OP.STAGE_REDIRECT);
      expect(server.rooms.getRoom(rmSn)!.slots.some((s) => s.charSn === chG2.sn)).toBe(false);
    } finally {
      cH.close();
      cG1.close();
      cG2.close();
    }
  });

  test("Pass-16: GM Permissions (S2C 4/19/50), Admin Room Control (C2S 104 -> S2C 184), BadUser Mute/Ban (C2S 105), GM Commands (C2S 337 -> S2C 26), C2S 125 -> S2C 156/180 & C2S 29 -> S2C 231", async () => {
    const ports = server.ports;
    const gmAcc = server.store.createAccountWithCharacter("p16Gm", "gmpw", "巡查GM");
    server.store.setAccountAuthFlag("p16Gm", AUTH_FLAG_MASK.NORMAL | AUTH_FLAG_MASK.GM);
    const u1Acc = server.store.createAccountWithCharacter("p16User1", "upw1", "一般玩家一");
    const u2Acc = server.store.createAccountWithCharacter("p16User2", "upw2", "一般玩家二");
    const gmCh = gmAcc.characters[0]!;
    const u1Ch = u1Acc.characters[0]!;
    const u2Ch = u2Acc.characters[0]!;

    // 1. Login as GM -> S2C 4 carries perm0=1, perm1=0, perm2=1 + C2S 40 returns populated S2C 50
    const loginGm = await SimClient.connect("127.0.0.1", ports.loginPort);
    try {
      loginGm.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(1)
          .encStr("p16Gm", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("gmpw", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .buffer(new Uint8Array(16))
          .u32(0),
      );
      const r4 = new PacketReader((await loginGm.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([r4.u16(), r4.u8(), r4.u16(), r4.u8()]).toEqual([
        S2C_OP.LOGIN_RESULT,
        LOGIN_RESULT.OK,
        AUTH_FLAG_MASK.NORMAL | AUTH_FLAG_MASK.GM,
        1,
      ]);
      expect([r4.u32(), r4.u32(), r4.u32()]).toEqual([GM_PERMISSION_PROFILE_ID, 0, GM_PERMISSION_PROFILE_ID]);

      loginGm.send(PacketWriter.base(C2S_OP.REQUEST_PERMISSION_TABLE, 2).u8(0));
      const r50 = new PacketReader((await loginGm.waitForOpcode(S2C_OP.PERMISSION_TABLE)).payload, 3);
      expect([r50.u16(), r50.u32(), r50.remaining]).toEqual([S2C_OP.PERMISSION_TABLE, GM_PERMISSION_PROFILE_ID, 15]);
    } finally {
      loginGm.close();
    }

    // Channel sessions for GM + User1 + User2
    const cGm = await SimClient.connect("127.0.0.1", ports.gamePort);
    const cU1 = await SimClient.connect("127.0.0.1", ports.gamePort);
    const cU2 = await SimClient.connect("127.0.0.1", ports.gamePort);
    try {
      authorizeFixtureChannelEnter(ports.gamePort, [{ charId: gmCh.char_id, charSn: gmCh.sn }]);
      cGm.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(gmCh.char_id)
          .u32(gmCh.sn).u32(0)
          .u8(0)
          .u32(gmCh.sn)
          .u32(0),
      );
      const r19Gm = new PacketReader((await cGm.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).payload, 3);
      r19Gm.u16();
      r19Gm.u8();
      r19Gm.u16();
      r19Gm.u8();
      r19Gm.u32();
      r19Gm.u8();
      r19Gm.u8();
      r19Gm.u32();
      r19Gm.u32();
      r19Gm.u8();
      expect(r19Gm.u32()).toBe(GM_PERMISSION_PROFILE_ID);
      const s50Chan = await cGm.waitForOpcode(S2C_OP.PERMISSION_TABLE);
      expect(s50Chan.opcode).toBe(S2C_OP.PERMISSION_TABLE);
      await cGm.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      authorizeFixtureChannelEnter(ports.gamePort, [{ charId: u1Ch.char_id, charSn: u1Ch.sn }]);
      cU1.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(u1Ch.char_id)
          .u32(u1Ch.sn).u32(0)
          .u8(0)
          .u32(u1Ch.sn)
          .u32(0),
      );
      await cU1.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      authorizeFixtureChannelEnter(ports.gamePort, [{ charId: u2Ch.char_id, charSn: u2Ch.sn }]);
      cU2.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(u2Ch.char_id)
          .u32(u2Ch.sn).u32(0)
          .u8(0)
          .u32(u2Ch.sn)
          .u32(0),
      );
      await cU2.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      // 2. Non-GM C2S 104 with action fails with S2C 184(0); legacy 6B preview still returns S2C 85; GM C2S 104 closes room
      cU1.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("違規測試房").str("").u8(0).u8(1).u8(1).u8(0).u32(0));
      const r79 = new PacketReader((await cU1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79.u16();
      expect(r79.u8()).toBe(0);
      const badRmIdx = r79.u16();
      const badRmSn = r79.u32();
      await cU1.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

      // In-room C2S 29 also emits S2C 231 (CPrepareStage::sub_4D3FD6) alongside S2C 34
      cU1.drainQueue();
      cU1.send(PacketWriter.base(C2S_OP.CHANGE_PASSWORD, 2).str("upw1").str("upw1new"));
      await cU1.waitForOpcode(S2C_OP.PASSWORD_CHANGE_RESULT);
      const r231 = new PacketReader((await cU1.waitForOpcode(S2C_OP.ROOM_PASSWORD_CHANGED)).payload, 3);
      expect([r231.u16(), r231.u8()]).toEqual([S2C_OP.ROOM_PASSWORD_CHANGED, 1]);
      cU1.send(PacketWriter.base(C2S_OP.CHANGE_PASSWORD, 2).str("upw1new").str("upw1"));
      await cU1.waitForOpcode(S2C_OP.ROOM_PASSWORD_CHANGED);

      // Legacy 6B C2S 104 -> S2C 85
      cGm.drainQueue();
      cGm.send(PacketWriter.base(C2S_OP.PREVIEW_ROOM_INFO, 2).u16(badRmIdx).u32(badRmSn));
      const s85Prev = await cGm.waitForOpcode(S2C_OP.LOBBY_ROOM_DELTA);
      expect(s85Prev.opcode).toBe(S2C_OP.LOBBY_ROOM_DELTA);

      // Non-GM 7B C2S 104 -> S2C 184(0), room stays alive
      cU2.drainQueue();
      cU2.send(
        PacketWriter.base(C2S_OP.PREVIEW_ROOM_INFO, 2).u16(badRmIdx).u32(badRmSn).u8(ADMIN_ROOM_ACTION.BANG_POK),
      );
      const r184Deny = new PacketReader((await cU2.waitForOpcode(S2C_OP.ADMIN_CONTROL_OR_GAME_STATE)).payload, 3);
      expect([r184Deny.u16(), r184Deny.u8()]).toEqual([S2C_OP.ADMIN_CONTROL_OR_GAME_STATE, ADMIN_ROOM_MSG.NONE]);
      expect(server.rooms.getRoom(badRmSn)).toBeDefined();

      // GM 7B C2S 104(LECHERY=2) -> S2C 184(3) + evict U1 to Lobby + S2C 86 room removed
      cU1.drainQueue();
      cU2.drainQueue();
      cGm.drainQueue();
      cGm.send(
        PacketWriter.base(C2S_OP.PREVIEW_ROOM_INFO, 2).u16(badRmIdx).u32(badRmSn).u8(ADMIN_ROOM_ACTION.LECHERY),
      );
      const r184U1 = new PacketReader((await cU1.waitForOpcode(S2C_OP.ADMIN_CONTROL_OR_GAME_STATE)).payload, 3);
      expect([r184U1.u16(), r184U1.u8()]).toEqual([
        S2C_OP.ADMIN_CONTROL_OR_GAME_STATE,
        ADMIN_ROOM_MSG.RULE_VIOLATION_KICK,
      ]);
      const r103Kick = new PacketReader((await cU1.waitForOpcode(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC)).payload, 3);
      expect([r103Kick.u16(), r103Kick.u8(), r103Kick.u32(), r103Kick.u8()]).toEqual([
        S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC,
        0,
        u1Ch.sn,
        SLOT_LEAVE_REASON.KICKED,
      ]);
      await cU1.waitForOpcode(S2C_OP.STAGE_REDIRECT);
      await cU2.waitForOpcode(S2C_OP.LOBBY_ROOM_REMOVED);
      const r184Gm = new PacketReader((await cGm.waitForOpcode(S2C_OP.ADMIN_CONTROL_OR_GAME_STATE)).payload, 3);
      expect([r184Gm.u16(), r184Gm.u8()]).toEqual([
        S2C_OP.ADMIN_CONTROL_OR_GAME_STATE,
        ADMIN_ROOM_MSG.RULE_VIOLATION_KICK,
      ]);
      await cGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(server.rooms.getRoom(badRmSn)).toBeUndefined();

      // 3. C2S 105 BadUser Report: non-GM logs report only; GM code 1021 mutes U1 across chat/whisper/speaker
      server.store.grantItemToChar(u1Ch.sn, 3001, 2, 30); // speaker fallback token
      cU2.send(
        PacketWriter.base(C2S_OP.REPORT_PLAYER, 2)
          .str(u1Ch.char_id)
          .u16(REPORT_ACTION_CODE.CHAT_MUTE)
          .u8(1)
          .str("一般檢舉"),
      );
      await cU2.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(server.store.getAccountById(u1Acc.account.id)!.muted_until).toBe(0);

      cGm.drainQueue();
      cU1.drainQueue();
      cGm.send(
        PacketWriter.base(C2S_OP.REPORT_PLAYER, 2)
          .str(u1Ch.char_id)
          .u16(REPORT_ACTION_CODE.CHAT_MUTE)
          .u8(1)
          .str("不當言論"),
      );
      await cGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await cU1.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(server.store.getAccountById(u1Acc.account.id)!.muted_until).toBeGreaterThan(Date.now());

      // Muted U1 cannot send lobby chat, whisper, or consume speaker item
      cU2.drainQueue();
      cU1.drainQueue();
      cU1.send(PacketWriter.base(C2S_OP.GLOBAL_OR_COMMAND_CHAT, 2).str("被禁言測試"));
      cU1.send(PacketWriter.base(C2S_OP.WHISPER_CHAT, 2).str(u2Ch.char_id).str("禁言密語"));
      cU1.send(PacketWriter.base(C2S_OP.SPEAKER_MEGAPHONE_SEND, 2).u8(0).u8(0).str("禁言大聲公"));
      await cU1.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await Bun.sleep(40);
      expect(cU2.drainQueue().some((f) => f.opcode === S2C_OP.CHAT_MESSAGE || f.opcode === S2C_OP.WHISPER_MESSAGE || f.opcode === S2C_OP.SPEAKER_BANNER)).toBe(false);
      expect(server.store.getInventory(u1Ch.sn).find((i) => i.item_id === 3001)?.qty).toBe(2);

      // /api/reports exposes persisted C2S 105 logs
      const repRes = (await fetch(`http://127.0.0.1:${ports.adminPort}/api/reports`).then((r) => r.json())) as {
        reports: Array<{ target_id: string; action_code: number; reason: string }>;
      };
      expect(repRes.reports.some((r) => r.target_id === u1Ch.char_id && r.reason === "不當言論")).toBe(true);

      // 4. C2S 337 GM Slash Commands: non-GM denied, GM /unmute restores chat, /notice emits S2C 26, /lucci & /ban work
      cU1.drainQueue();
      cU1.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/notice").str("冒充公告"));
      const r49Deny = new PacketReader((await cU1.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT)).payload, 3);
      expect([r49Deny.u16(), r49Deny.str()]).toEqual([S2C_OP.SYSTEM_CHAT_TEXT, "權限不足：僅 GM 可執行此指令"]);

      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/unmute").str(u1Ch.char_id));
      await cGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await cU1.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(server.store.getAccountById(u1Acc.account.id)!.muted_until).toBe(0);

      cU2.drainQueue();
      cU1.send(PacketWriter.base(C2S_OP.GLOBAL_OR_COMMAND_CHAT, 2).str("解禁成功"));
      const r21Ok = new PacketReader((await cU2.waitForOpcode(S2C_OP.CHAT_MESSAGE)).payload, 3);
      expect(r21Ok.u16()).toBe(S2C_OP.CHAT_MESSAGE);
      expect(r21Ok.str()).toContain("解禁成功");

      // C2S 105 period_days=0 is an eternal restriction in S2C 185; persist the same permanent sentinel.
      cGm.drainQueue();
      cU1.drainQueue();
      cGm.send(
        PacketWriter.base(C2S_OP.REPORT_PLAYER, 2)
          .str(u1Ch.char_id)
          .u16(REPORT_ACTION_CODE.CHAT_MUTE)
          .u8(0)
          .str("永久禁言回歸"),
      );
      await cGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await cU1.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      const r185ReportEternal = new PacketReader((await cU1.waitForOpcode(S2C_OP.EVENT_QUEST_POPUP)).payload, 3);
      expect([r185ReportEternal.u16(), r185ReportEternal.u16(), r185ReportEternal.u8()]).toEqual([
        S2C_OP.EVENT_QUEST_POPUP,
        1,
        0,
      ]);
      expect(server.store.getAccountById(u1Acc.account.id)!.muted_until).toBe(PERMANENT_RESTRICTION_UNTIL_MS);

      // Negative GM durations must be rejected instead of clamped to the permanent (zero) value.
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/mute").str(`${u1Ch.char_id} -1`));
      const rInvalidMute = new PacketReader((await cGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT)).payload, 3);
      expect(rInvalidMute.u16()).toBe(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(rInvalidMute.str()).toContain("禁言天數須為 0..3650 的整數");
      expect(server.store.getAccountById(u1Acc.account.id)!.muted_until).toBe(PERMANENT_RESTRICTION_UNTIL_MS);

      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/unmute").str(u1Ch.char_id));
      await cGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await cU1.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(server.store.getAccountById(u1Acc.account.id)!.muted_until).toBe(0);

      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/mute").str(`${u1Ch.char_id} 0`));
      await cGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await cU1.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      const r185GmEternal = new PacketReader((await cU1.waitForOpcode(S2C_OP.EVENT_QUEST_POPUP)).payload, 3);
      expect([r185GmEternal.u16(), r185GmEternal.u16(), r185GmEternal.u8()]).toEqual([
        S2C_OP.EVENT_QUEST_POPUP,
        1,
        0,
      ]);
      expect(server.store.getAccountById(u1Acc.account.id)!.muted_until).toBe(PERMANENT_RESTRICTION_UNTIL_MS);
      cU1.drainQueue();
      cU2.drainQueue();
      cU1.send(PacketWriter.base(C2S_OP.GLOBAL_OR_COMMAND_CHAT, 2).str("永久禁言發話回歸"));
      await cU1.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await Bun.sleep(40);
      expect(cU2.drainQueue().some((frame) => frame.opcode === S2C_OP.CHAT_MESSAGE)).toBe(false);
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/unmute").str(u1Ch.char_id));
      await cGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await cU1.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(server.store.getAccountById(u1Acc.account.id)!.muted_until).toBe(0);

      cU2.drainQueue();
      cGm.drainQueue();
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/notice").str("活動開始"));
      const r26 = new PacketReader((await cU2.waitForOpcode(S2C_OP.ANNOUNCEMENT_BANNER)).payload, 3);
      expect([r26.u16(), r26.str(), r26.u8()]).toEqual([S2C_OP.ANNOUNCEMENT_BANNER, "活動開始", 0]);
      await cU2.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);

      const prevU1Lucci = server.store.getCharacterBySn(u1Ch.sn)!.lucci;
      cU1.drainQueue();
      cGm.drainQueue();
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/lucci").str(`${u1Ch.char_id} 2500`));
      const s211 = await cU1.waitForOpcode(S2C_OP.LUCCI_DELTA_SYNC);
      expect(s211.opcode).toBe(S2C_OP.LUCCI_DELTA_SYNC);
      await cGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(server.store.getCharacterBySn(u1Ch.sn)!.lucci).toBe(prevU1Lucci + 2500);

      // Admin POST /api/mute mutes U2, then /api/mute minutes=0 unmutes U2
      const muteRes = await fetch(`http://127.0.0.1:${ports.adminPort}/api/mute`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "p16User2", minutes: 30 }),
      });
      expect(muteRes.status).toBe(200);
      expect(server.store.getAccountById(u2Acc.account.id)!.muted_until).toBeGreaterThan(Date.now());
      await cU2.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await fetch(`http://127.0.0.1:${ports.adminPort}/api/mute`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "p16User2", minutes: 0 }),
      });
      await cU2.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(server.store.getAccountById(u2Acc.account.id)!.muted_until).toBe(0);

      // 5. In-Game C2S 125 (`GAME_SPAWN_ACK`) -> S2C 180 + S2C 156 (`GAME_SLOT_SIGNED_STATUS`)
      cU1.drainQueue();
      cU2.drainQueue();
      cU1.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("十六實戰房").str("").u8(0).u8(1).u8(1).u8(0).u32(0));
      const r79g = new PacketReader((await cU1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79g.u16();
      r79g.u8();
      const gIdx = r79g.u16();
      const gSn = r79g.u32();
      await cU1.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

      cU2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(gIdx).u32(gSn).u8(0).u8(1).u8(1));
      await cU2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      cU2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await cU1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      cU1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await cU1.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await cU2.waitForOpcode(S2C_OP.GAME_START_MATCH);

      cU1.drainQueue();
      cU2.drainQueue();
      cU1.send(PacketWriter.base(C2S_OP.GAME_SPAWN_ACK, 2).u8(4).u8(6).u8(2).u8(7));
      const r180 = new PacketReader((await cU2.waitForOpcode(S2C_OP.GAME_SPAWN_NEW_ITEM)).payload, 3);
      expect(r180.u16()).toBe(S2C_OP.GAME_SPAWN_NEW_ITEM);
      expect(r180.u8()).toBeGreaterThanOrEqual(125);
      expect([r180.u8(), r180.u8(), r180.u8()]).toEqual([7, 4, 6]);
      const r156 = new PacketReader((await cU2.waitForOpcode(S2C_OP.GAME_SLOT_SIGNED_STATUS)).payload, 3);
      expect([r156.u16(), r156.u8(), r156.u8(), r156.u8(), r156.u8()]).toEqual([
        S2C_OP.GAME_SLOT_SIGNED_STATUS,
        2,
        0x80,
        4,
        6,
      ]);

      // 6. C2S 337 /ban disconnects online user & blocks channel entry; /unban restores
      cGm.drainQueue();
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/ban").str(`${u2Ch.char_id} 1`));
      await cGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(server.store.getAccountById(u2Acc.account.id)!.banned_until).toBeGreaterThan(Date.now());

      const cBlocked = await SimClient.connect("127.0.0.1", ports.gamePort);
      try {
        cBlocked.send(
          PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
            .u8(1)
            .str(u2Ch.char_id)
            .u32(u2Ch.sn).u32(0)
            .u8(0)
            .u32(u2Ch.sn)
            .u32(0),
        );
        const r32Ban = new PacketReader((await cBlocked.waitForOpcode(S2C_OP.CHANNEL_ERROR)).payload, 3);
        expect([r32Ban.u16(), r32Ban.u8(), r32Ban.str()]).toEqual([S2C_OP.CHANNEL_ERROR, 0, "ErrChannelAuth"]);
      } finally {
        cBlocked.close();
      }

      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/unban").str(u2Ch.char_id));
      await cGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(server.store.getAccountById(u2Acc.account.id)!.banned_until).toBe(0);

      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/ban").str(`${u2Ch.char_id} -1`));
      const rInvalidBan = new PacketReader((await cGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT)).payload, 3);
      expect(rInvalidBan.u16()).toBe(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(rInvalidBan.str()).toContain("封鎖天數須為 0..3650 的整數");
      expect(server.store.getAccountById(u2Acc.account.id)!.banned_until).toBe(0);

      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/ban").str(`${u2Ch.char_id} 0`));
      await cGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(server.store.getAccountById(u2Acc.account.id)!.banned_until).toBe(PERMANENT_RESTRICTION_UNTIL_MS);
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/unban").str(u2Ch.char_id));
      await cGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(server.store.getAccountById(u2Acc.account.id)!.banned_until).toBe(0);
    } finally {
      cGm.close();
      cU1.close();
      cU2.close();
    }
  });

  test("Pass-17: Survival Lives/Ghost, StageClear Map/Wave/Rescue/Coin, Rabbit Catch, NPC AI, Ping/Telemetry & Admin Sessions", async () => {
    const ports = server.ports;
    const a1 = server.store.authenticateOrRegister("p17User1", "pw17", true);
    const a2 = server.store.authenticateOrRegister("p17User2", "pw17", true);
    if (!a1.ok || !a2.ok) throw new Error("p17 seed failed");
    const c1Info = a1.characters[0]!;
    const c2Info = a2.characters[0]!;
    server.store.grantItemToChar(c1Info.sn, 3001, 2, 30);

    const c1 = await SimClient.connect("127.0.0.1", ports.gamePort);
    const c2 = await SimClient.connect("127.0.0.1", ports.gamePort);
    try {
      const enter = async (cli: SimClient, ch: typeof c1Info) => {
        authorizeFixtureChannelEnter(ports.gamePort, [{ charId: ch.char_id, charSn: ch.sn }]);
        cli.send(
          PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
            .u8(1)
            .str(ch.char_id)
            .u32(ch.sn).u32(0)
            .u8(0)
            .u32(ch.sn)
            .u32(0),
        );
        await cli.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      };
      await enter(c1, c1Info);
      await enter(c2, c2Info);

      // 1. Premium Slot Sync (C2S 74 -> S2C 235), Hold Flag (C2S 98), UserMarket ops -> S2C 269(0)
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.SET_PREMIUM_ITEM_STATUS, 2).u32(0).u32(1));
      const r235 = new PacketReader((await c1.waitForOpcode(S2C_OP.SERVER_PARAM_SYNC_235)).payload, 3);
      expect([r235.u16(), r235.u32(), r235.u32()]).toEqual([S2C_OP.SERVER_PARAM_SYNC_235, 0, 1]);
      const c1Session = Array.from(
        (server as unknown as { sessions: Map<number, ClientSession> }).sessions.values(),
      ).find((session) => session.activeChar?.sn === c1Info.sn);
      expect(c1Session?.premiumStatusBySlot.get(0)).toBe(true);

      // Native fields are dwords; invalid local slots must not grow the per-session state map or be echoed.
      c1.send(PacketWriter.base(C2S_OP.SET_PREMIUM_ITEM_STATUS, 2).u32(2).u32(1));
      c1.send(PacketWriter.base(C2S_OP.SET_PREMIUM_ITEM_STATUS, 2).u32(1).u32(0));
      const r235Slot1 = new PacketReader((await c1.waitForOpcode(S2C_OP.SERVER_PARAM_SYNC_235)).payload, 3);
      expect([r235Slot1.u16(), r235Slot1.u32(), r235Slot1.u32()]).toEqual([S2C_OP.SERVER_PARAM_SYNC_235, 1, 0]);
      expect(c1Session?.premiumStatusBySlot.has(2)).toBe(false);
      expect(c1Session?.premiumStatusBySlot.get(1)).toBe(false);

      c1.send(PacketWriter.base(C2S_OP.STAGE_SLOT_HOLD_FLAG, 2).u8(1));
      for (const op of [
        C2S_OP.USER_MARKET_CATEGORY_FILTER,
        C2S_OP.USER_MARKET_BUY_OR_BID,
        C2S_OP.USER_MARKET_CANCEL_LISTING,
        C2S_OP.USER_MARKET_CLAIM_ITEM,
      ]) {
        // CATEGORY_FILTER uses its native exact layout `u8 u8 u16 u8` (sub_570B4D); the others take `u32`.
        const body =
          op === C2S_OP.USER_MARKET_CATEGORY_FILTER
            ? PacketWriter.base(op, 2).u8(0).u8(0).u16(0).u8(0)
            : PacketWriter.base(op, 2).u32(99);
        c1.send(body);
        const r269 = new PacketReader((await c1.waitForOpcode(S2C_OP.USER_MARKET_STATUS)).payload, 3);
        expect([r269.u16(), r269.u8()]).toEqual([S2C_OP.USER_MARKET_STATUS, 0]);
      }

      // 2. Admin /api/ping -> S2C 265/281/284 -> C2S 320/332/333 -> /api/sessions + /api/stats
      c1.drainQueue();
      const pingRes = await fetch(`http://127.0.0.1:${ports.adminPort}/api/ping`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: c1Info.char_id, challenge: "all", token: "p17-tok" }),
      });
      const pingJson = (await pingRes.json()) as { ok: boolean; probed: number; seq: number; token: string };
      expect(pingJson.ok).toBe(true);
      expect(pingJson.probed).toBe(1);

      const r265 = new PacketReader((await c1.waitForOpcode(S2C_OP.SERVER_PING_ECHO)).payload, 3);
      expect(r265.u16()).toBe(S2C_OP.SERVER_PING_ECHO);
      const tick = r265.u32();
      const tok = r265.str();
      const seq = r265.u32();
      expect(tok).toBe("p17-tok");
      await c1.waitForOpcode(S2C_OP.TELEMETRY_CHALLENGE_281);
      await c1.waitForOpcode(S2C_OP.TELEMETRY_CHALLENGE_284);

      c1.send(PacketWriter.base(C2S_OP.SERVER_PING_ECHO_REPLY, 2).u32(tick).str(tok).u32(seq));
      c1.send(PacketWriter.base(C2S_OP.TELEMETRY_REPLY_332, 2).u32(0x12345678));
      c1.send(PacketWriter.base(C2S_OP.TELEMETRY_REPLY_333, 2).u32(0x9abcdef0));
      c1.send(PacketWriter.base(C2S_OP.GAME_INTEGRITY_WARNING_LOG, 2).str("ClientCRC-Test").u8(2).u8(0));
      c1.send(PacketWriter.base(C2S_OP.GAME_DIAGNOSTIC_REPORT, 2).u8(0).u32(0).u8(GAME_DIAGNOSTIC_REASON.ITEM_TABLE_MISMATCH));
      await Bun.sleep(20);

      const sessRes = await fetch(`http://127.0.0.1:${ports.adminPort}/api/sessions`);
      const sessJson = (await sessRes.json()) as {
        sessions: Array<{
          charId: string | null;
          lastPingRttMs: number | null;
          lastTelemetry332: number | null;
          lastTelemetry333: number | null;
          slotHoldBusy: boolean;
          lastDesyncReport: { code: number } | null;
        }>;
      };
      const s1Entry = sessJson.sessions.find((s) => s.charId === c1Info.char_id);
      expect(s1Entry).toBeDefined();
      expect(s1Entry!.lastPingRttMs).not.toBeNull();
      expect(s1Entry!.lastTelemetry332).toBe(0x12345678);
      expect(s1Entry!.lastTelemetry333).toBe(0x9abcdef0);
      expect(s1Entry!.slotHoldBusy).toBe(true);
      expect(s1Entry!.lastDesyncReport?.code).toBe(GAME_DIAGNOSTIC_REASON.ITEM_TABLE_MISMATCH);

      const repRes = await fetch(`http://127.0.0.1:${ports.adminPort}/api/reports`);
      const repJson = (await repRes.json()) as { integrityWarnings: Array<{ message: string }> };
      expect(repJson.integrityWarnings.some((w) => w.message.includes("ClientCRC-Test"))).toBe(true);

      // 3. Survival Mode (mode=10): initial S2C 159 (3 lives) -> 2 hits keep alive -> 3rd hit triggers S2C 158 ghost & S2C 148 end
      c1.drainQueue();
      c2.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("十七生存房").str("").u8(0).u8(1).u8(1).u8(ROOM_MODE.SURVIVAL).u32(0),
      );
      const r79Surv = new PacketReader((await c1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79Surv.u16();
      r79Surv.u8();
      const survIdx = r79Surv.u16();
      const survSn = r79Surv.u32();
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

      c2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(survIdx).u32(survSn).u8(0).u8(1).u8(1));
      await c2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      c1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await c1.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await c2.waitForOpcode(S2C_OP.GAME_START_MATCH);
      const initSurv159 = new PacketReader((await c1.waitForOpcode(S2C_OP.SURVIVAL_SCORE)).payload, 3);
      expect([initSurv159.u16(), initSurv159.u8(), initSurv159.u8(), initSurv159.u32()]).toEqual([
        S2C_OP.SURVIVAL_SCORE,
        0,
        0,
        0,
      ]);

      // A peer cannot report slot 1 dead; its owner can self-report, but cannot forge killer attribution.
      const survRoom = server.rooms.getRoom(survSn)!;
      const readSurvivalMatchStats = (sn: number) => {
        const ch = server.store.getCharacterBySn(sn)!;
        return [sn, ch.wins, ch.draws, ch.losses, ch.lucci, ch.exp, ch.rank_flag] as const;
      };
      const survivalStatsBefore = [c1Info.sn, c2Info.sn].map(readSurvivalMatchStats);
      const latestMatchHistoryIdBeforeSurvival = server.store.listMatchHistory(1)[0]?.id ?? null;
      c1.drainQueue();
      c2.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | 1)
          .u16(100)
          .u16(120)
          .u8(0)
          .u8(0),
      );
      await Bun.sleep(20);
      expect(survRoom.slots[1]!.alive).toBe(true);
      expect(survRoom.hasUnverifiedClientDeath).toBe(false);
      expect(c1.drainQueue().some((f) => f.opcode === S2C_OP.SURVIVAL_ALERT)).toBe(false);
      expect(c2.drainQueue().some((f) => f.opcode === S2C_OP.SURVIVAL_ALERT)).toBe(false);

      // The slot owner reports its own death -> lives decrement, native S2C 152/159, then C2S 144 respawn.
      for (const expectedLives of [2, 1]) {
        c1.drainQueue();
        c2.send(
          PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
            .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | 1)
            .u16(100)
            .u16(120)
            .u8(0) // forged killer slot is normalized to 255 / no kill credit
            .u8(0),
        );
        const r152 = new PacketReader((await c1.waitForOpcode(S2C_OP.SURVIVAL_ALERT)).payload, 3);
        expect([r152.u16(), r152.u8(), r152.u8(), r152.u8()]).toEqual([S2C_OP.SURVIVAL_ALERT, 1, 0xff, expectedLives]);
        expect(survRoom.hasUnverifiedClientDeath).toBe(true);
        expect(survRoom.survivalState?.killsBySlot.get(0) ?? 0).toBe(0);
        expect(survRoom.survivalState?.scoresBySlot.get(0) ?? 0).toBe(0);
        const r159 = new PacketReader((await c1.waitForOpcode(S2C_OP.SURVIVAL_SCORE)).payload, 3);
        expect([r159.u16(), r159.u8(), r159.u8()]).toEqual([S2C_OP.SURVIVAL_SCORE, 1, 1]);
        expect(r159.u32()).toBeGreaterThan(0);
        expect(server.rooms.getRoom(survSn)!.stateFlag).toBe(1);
        if (expectedLives === 2) {
          c1.drainQueue();
          c2.drainQueue();
          c1.send(PacketWriter.base(C2S_OP.GAME_PLAYER_ELIMINATED, 2).u8(1)); // slot 0 cannot respawn slot 1
          await Bun.sleep(15);
          expect(server.rooms.getRoom(survSn)!.slots[1]!.alive).toBe(false);
          expect(c1.drainQueue().some((f) => f.opcode === S2C_OP.GAME_PLAYER_EVENT)).toBe(false);
        }
        // C2S 144 is a client request, not an automatic timer; retry after the configured cooldown.
        await Bun.sleep(server.rooms.survivalRespawnDelayMs + 15);
        c2.send(PacketWriter.base(C2S_OP.GAME_PLAYER_ELIMINATED, 2).u8(1)); // owned slot 1 respawn after timer
        await Bun.sleep(15);
        expect(server.rooms.getRoom(survSn)!.slots[1]!.alive).toBe(true);
      }

      // 3rd elimination -> lives=0 -> S2C 159 (deadElapsedMs=0) + S2C 158 RebirthToGhost + S2C 148 + S2C 153
      c1.drainQueue();
      c2.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | 1)
          .u16(100)
          .u16(120)
          .u8(0xff)
          .u8(0),
      );
      const final159 = new PacketReader((await c1.waitForOpcode(S2C_OP.SURVIVAL_SCORE)).payload, 3);
      expect([final159.u16(), final159.u8(), final159.u8(), final159.u32()]).toEqual([S2C_OP.SURVIVAL_SCORE, 1, 1, 0]);
      const r158 = new PacketReader((await c1.waitForOpcode(S2C_OP.GAME_REBIRTH_TO_GHOST)).payload, 3);
      expect([r158.u16(), r158.u8()]).toEqual([S2C_OP.GAME_REBIRTH_TO_GHOST, 1]);
      const survivalMatchEnd = await c1.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT);
      const r148Survival = new PacketReader(survivalMatchEnd.payload, 3);
      expect(r148Survival.u16()).toBe(S2C_OP.GAME_MATCH_END_RESULT);
      r148Survival.skip(5); // visual winTeam/endReason retained; persistent competitive settlement is disabled
      const survivalResultRows: Array<{ sn: number; outcome: number; exp: number; lucci: number }> = [];
      for (let slot = 0; slot < 8; slot++) {
        const slotType = r148Survival.u8();
        if (slotType === 0) continue;
        expect(slotType).toBe(1); // human slot
        const sn = r148Survival.u32();
        const outcome = r148Survival.u8();
        r148Survival.skip(3); // kills, saves, deaths
        r148Survival.i32(); // WP
        r148Survival.u8(); // grade
        const exp = r148Survival.i32();
        r148Survival.skip(2 + 2 + 2 + 1 + 1 + 2 + 2); // exp bars, guild/badges, bonus fields
        const lucci = r148Survival.i32();
        r148Survival.skip(2); // Survival extension
        survivalResultRows.push({ sn, outcome, exp, lucci });
      }
      for (const _row of survivalResultRows) r148Survival.u8(); // per-human nice banner
      expect(r148Survival.remaining).toBe(0);
      expect(survivalResultRows.map(({ sn }) => sn).sort((a, b) => a - b)).toEqual([c1Info.sn, c2Info.sn].sort((a, b) => a - b));
      expect(survivalResultRows.map(({ outcome }) => outcome).sort()).toEqual([0, 2]); // outcome remains visual only
      expect(survivalResultRows.map(({ exp, lucci }) => [exp, lucci])).toEqual([[0, 0], [0, 0]]);
      expect([c1Info.sn, c2Info.sn].map(readSurvivalMatchStats)).toEqual(survivalStatsBefore);
      expect(server.store.listMatchHistory(1)[0]?.id ?? null).toBe(latestMatchHistoryIdBeforeSurvival);
      expect(survRoom.hasUnverifiedClientDeath).toBe(false);
      await c1.waitForOpcode(S2C_OP.GAME_RETURN_TO_ROOM);
      await c2.waitForOpcode(S2C_OP.GAME_RETURN_TO_ROOM);
      c2.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC);
      c1.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await Bun.sleep(20);

      // 4. StageClear (mode=14): accept host map sync, reject unverified client wave progress, then test authenticated rescue/coin flows.
      c1.drainQueue();
      c2.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("十七怪物房").str("").u8(0).u8(1).u8(1).u8(ROOM_MODE.STAGE_CLEAR).u32(0),
      );
      const r79Sc = new PacketReader((await c1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79Sc.u16();
      r79Sc.u8();
      const scIdx = r79Sc.u16();
      const scSn = r79Sc.u32();
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

      c2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(scIdx).u32(scSn).u8(0).u8(1).u8(1));
      await c2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      c1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await c1.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await c1.waitForOpcode(S2C_OP.STAGE_CLEAR_MAP_PROMPT);
      await c1.waitForOpcode(S2C_OP.GAME_START_READY_PROMPT);
      // The anti-deadlock fallback may already have queued S2C 137; register waiters before draining for negative assertions.
      const stageHostLoadDone = c1.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      const stageGuestLoadDone = c2.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      // StageClear rejects guest map sync and even host NPC/script relays; the accepted map sync below is host-owned.
      const scRoom = server.rooms.getRoom(scSn)!;
      c1.drainQueue();
      c2.drainQueue();
      c2.send(PacketWriter.base(C2S_OP.STAGE_CLEAR_MAP_SYNC, 2).u16(90).u16(91).u16(1).u8(5).u8(6));
      c1.send(PacketWriter.base(C2S_OP.NPC_SCRIPT_EMOTE, 2).u16(12).u16(8).u16(160).u16(200));
      c1.send(
        PacketWriter.base(C2S_OP.NPC_AI_EVENT, 2)
          .u8(3)
          .u8(NPC_AI_ACTION.BOMB_ATTACK)
          .u8(2)
          .u8(3)
          .u8(1)
          .u8(0),
      );
      await Bun.sleep(20);
      const blockedStageNpcFrames = [...c1.drainQueue(), ...c2.drainQueue()];
      expect(
        blockedStageNpcFrames.some((f) =>
          new Set<number>([S2C_OP.GAME_BOMB_PLACE, S2C_OP.GAME_PLAYER_DISCONNECTED, S2C_OP.ROOM_QUICK_ITEM_OR_GAME_SYNC]).has(f.opcode),
        ),
      ).toBe(false);
      expect(scRoom.stageClearState?.tiles).toEqual([]);
      expect(scRoom.npcStates?.size ?? 0).toBe(0);

      // C2S 114 count is u16; an incomplete triple-free grid list cannot commit its valid prefix.
      c1.send(PacketWriter.base(C2S_OP.STAGE_CLEAR_MAP_SYNC, 2).u16(10).u16(20).u16(2).u8(1).u8(2).u8(3));
      await Bun.sleep(20);
      const partialStageMapFrames = [...c1.drainQueue(), ...c2.drainQueue()];
      expect(partialStageMapFrames.some((frame) => frame.opcode === S2C_OP.ROOM_QUICK_ITEM_OR_GAME_SYNC)).toBe(false);
      expect(scRoom.stageClearState?.tiles).toEqual([]);

      c1.send(PacketWriter.base(C2S_OP.GAME_MATCH_START_READY_ACK, 2).u8(1));
      c1.send(PacketWriter.base(C2S_OP.STAGE_CLEAR_MAP_SYNC, 2).u16(10).u16(20).u16(2).u8(1).u8(2).u8(3).u8(4));
      const r165Sc = new PacketReader((await c2.waitForOpcode(S2C_OP.ROOM_QUICK_ITEM_OR_GAME_SYNC)).payload, 3);
      expect([r165Sc.u16(), r165Sc.u8(), r165Sc.u16(), r165Sc.u16()]).toEqual([
        S2C_OP.ROOM_QUICK_ITEM_OR_GAME_SYNC,
        0,
        10,
        20,
      ]);

      // C2S 145 acknowledges the initial match load; C2S 130 is reserved for a server-issued substage transition.
      c2.send(PacketWriter.base(C2S_OP.GAME_MATCH_START_READY_ACK, 2).u8(1));
      await stageHostLoadDone;
      await stageGuestLoadDone;

      c1.send(PacketWriter.base(C2S_OP.STAGE_CLEAR_CHECKPOINT, 2).u8(2).u8(1).u8(3));
      await Bun.sleep(20);
      const rejectedWaveFrames = [...c1.drainQueue(), ...c2.drainQueue()];
      expect(rejectedWaveFrames.some((f) => f.opcode === S2C_OP.GAME_SUBSTAGE_LOAD || f.opcode === S2C_OP.STAGE_CLEAR_COMPLETE_PROMPT)).toBe(
        false,
      );

      // Teammate die via C2S 113 subType=4 -> rescue via C2S 113 RESCUE_TEAMMATE -> S2C 161, and RescueCoin consumes 1x item 3001 -> S2C 160
      c2.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | 1)
          .u16(40)
          .u16(80)
          .u8(255)
          .u8(0),
      );
      await c1.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
      c1.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.RESCUE_TEAMMATE << 4) | 0)
          .u16(5)
          .u16(6)
          .u8(0)
          .u8(0),
      );
      const r161 = new PacketReader((await c2.waitForOpcode(S2C_OP.STAGE_CLEAR_STATE_161)).payload, 3);
      expect([r161.u16(), r161.u8(), r161.u8(), r161.u16(), r161.u16()]).toEqual([
        S2C_OP.STAGE_CLEAR_STATE_161,
        0,
        1,
        5,
        6,
      ]);

      // C2S 113 RESCUE_TEAMMATE has already revived slot 1; create a second server-observed death before testing RescueCoin.
      c1.drainQueue();
      c2.drainQueue();
      c2.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | 1)
          .u16(40)
          .u16(80)
          .u8(255)
          .u8(0),
      );
      await c1.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
      const beforeCoins = server.store.getInventory(c1Info.sn).find((i) => i.item_id === 3001)!.qty;
      c1.drainQueue();
      c2.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.RESCUE_COIN << 4) | 0)
          .u16(5)
          .u16(6)
          .u8(0)
          .u8(1)
          .u8(1)
          .u32(3001)
          .u8(0)
          .u8(0xff),
      );
      const r160Coin = new PacketReader((await c1.waitForOpcode(S2C_OP.STAGE_CLEAR_STATE_160)).payload, 3);
      expect([r160Coin.u16(), r160Coin.u8(), r160Coin.u8()]).toEqual([S2C_OP.STAGE_CLEAR_STATE_160, 1, 1]);
      await Bun.sleep(25);
      c1.drainQueue();
      c2.drainQueue();
      const rescueCoinQtyAfterValid = server.store.getInventory(c1Info.sn).find((i) => i.item_id === 3001)!.qty;
      expect(rescueCoinQtyAfterValid).toBe(beforeCoins - 1);

      // Contradictory legacy fee claims and a missing inventory item must not broadcast or resurrect.
      for (const [consumeFlag, itemId] of [[0, 3001], [1, 999999]] as const) {
        c1.drainQueue();
        c2.drainQueue();
        c1.send(
          PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
            .u8((GAME_EVENT_SUB_OP.RESCUE_COIN << 4) | 0)
            .u16(7)
            .u16(8)
            .u8(0)
            .u8(1)
            .u8(consumeFlag)
            .u32(itemId)
            .u8(0)
            .u8(0xff),
        );
        await Bun.sleep(20);
        const rejectedFrames = [...c1.drainQueue(), ...c2.drainQueue()];
        expect(rejectedFrames.some((f) => f.opcode === S2C_OP.GAME_PLAYER_EVENT || f.opcode === S2C_OP.STAGE_CLEAR_STATE_160)).toBe(
          false,
        );
        expect(server.store.getInventory(c1Info.sn).find((i) => i.item_id === 3001)!.qty).toBe(rescueCoinQtyAfterValid);
      }

      // C2S 130(0) is not an authorized StageClear finish signal; keep the match active.
      c1.send(PacketWriter.base(C2S_OP.SUBSTAGE_CHANGE_LOAD_READY, 2).u8(0));
      await Bun.sleep(20);
      const rejectedFinishFrames = [...c1.drainQueue(), ...c2.drainQueue()];
      expect(rejectedFinishFrames.some((f) => f.opcode === S2C_OP.GAME_MATCH_END_RESULT || f.opcode === S2C_OP.GAME_RETURN_TO_ROOM)).toBe(
        false,
      );
      expect(server.rooms.getRoom(scSn)?.stateFlag).toBe(1);
      expect(server.rooms.getRoom(scSn)?.stageClearState?.finishReady).toBe(false);
      c2.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC);
      c1.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await Bun.sleep(20);

      // 5. Rabbit Catch (mode=4) C2S 119 -> S2C 149/155 + NPC AI C2S 118/115 -> S2C 138/149
      c1.drainQueue();
      c2.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2)
          .str("十七兔子房")
          .str("")
          .u8(0)
          .u8(1)
          .u8(1)
          .u8(ROOM_MODE.RABBIT_CATCH)
          .u32(0),
      );
      const r79Rab = new PacketReader((await c1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79Rab.u16();
      r79Rab.u8();
      const rabIdx = r79Rab.u16();
      const rabSn = r79Rab.u32();
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

      c2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rabIdx).u32(rabSn).u8(0).u8(1).u8(1));
      await c2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      c1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await c1.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await c2.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await c1.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      c1.drainQueue();
      c2.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.NPC_BOSS_OR_GHOST_ACTION, 2)
          .u8(RABBIT_CATCH_SUB_OP.CATCH)
          .u8(1)
          .u16(77)
          .u16(0)
          .u8(4)
          .u8(5),
      );
      const r149Rab = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_PLAYER_DISCONNECTED)).payload, 3);
      expect([r149Rab.u16(), r149Rab.u16(), r149Rab.u8(), r149Rab.i16(), r149Rab.i16()]).toEqual([
        S2C_OP.GAME_PLAYER_DISCONNECTED,
        77,
        RABBIT_CATCH_SUB_OP.CATCH,
        4,
        5,
      ]);
      const r155Catch = new PacketReader((await c2.waitForOpcode(S2C_OP.RABBIT_CATCH_SCORES)).payload, 3);
      expect([r155Catch.u16(), r155Catch.u16(), r155Catch.u16(), r155Catch.u16(), r155Catch.u16(), r155Catch.u16()]).toEqual([
        S2C_OP.RABBIT_CATCH_SCORES,
        0,
        0,
        RABBIT_CATCH_SUB_OP.CATCH,
        0,
        0,
      ]);

      c1.send(PacketWriter.base(C2S_OP.NPC_BOSS_OR_GHOST_ACTION, 2).u8(RABBIT_CATCH_SUB_OP.GOAL).u16(77).u8(8).u8(9));
      const r149Goal = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_PLAYER_DISCONNECTED)).payload, 3);
      expect([r149Goal.u16(), r149Goal.u16(), r149Goal.u8(), r149Goal.i16(), r149Goal.i16()]).toEqual([
        S2C_OP.GAME_PLAYER_DISCONNECTED,
        77,
        RABBIT_CATCH_SUB_OP.GOAL,
        8,
        9,
      ]);
      const r155Goal = new PacketReader((await c2.waitForOpcode(S2C_OP.RABBIT_CATCH_SCORES)).payload, 3);
      expect([r155Goal.u16(), r155Goal.u16(), r155Goal.u16(), r155Goal.u16(), r155Goal.u16(), r155Goal.u16()]).toEqual([
        S2C_OP.RABBIT_CATCH_SCORES,
        0,
        0,
        RABBIT_CATCH_SUB_OP.GOAL,
        0,
        0,
      ]);

      c1.send(
        PacketWriter.base(C2S_OP.NPC_AI_EVENT, 2)
          .u8(3)
          .u8(NPC_AI_ACTION.BOMB_ATTACK)
          .u8(2)
          .u8(3)
          .u8(1)
          .u8(0),
      );
      await c2.waitForOpcode(S2C_OP.GAME_BOMB_PLACE);
      const r149Npc = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_PLAYER_DISCONNECTED)).payload, 3);
      expect([r149Npc.u16(), r149Npc.u16(), r149Npc.u8(), r149Npc.i16(), r149Npc.i16()]).toEqual([
        S2C_OP.GAME_PLAYER_DISCONNECTED,
        3,
        NPC_AI_ACTION.BOMB_ATTACK,
        3,
        2,
      ]);
    } finally {
      c1.close();
      c2.close();
    }
  }, 15_000); // Survival/stage timers make this scenario exceed Bun's default 5-second test timeout.

  test("Pass-18: CrashDump (8->9), ChatToggle Whisper Block (71), Ack 83/338, Non-Host S2C 117, NPC Thrown Bomb, SyncObj Owner Transfer (176), & Event Notice", async () => {
    const ports = server.ports;
    const a1 = server.store.authenticateOrRegister("p18Host", "pw18", true);
    const a2 = server.store.authenticateOrRegister("p18Guest", "pw18", true);
    if (!a1.ok || !a2.ok) throw new Error("p18 seed failed");
    const c1Info = a1.characters[0]!;
    const c2Info = a2.characters[0]!;

    const c1 = await SimClient.connect("127.0.0.1", ports.gamePort);
    const c2 = await SimClient.connect("127.0.0.1", ports.gamePort);
    try {
      const enter = async (cli: SimClient, ch: typeof c1Info) => {
        authorizeFixtureChannelEnter(ports.gamePort, [{ charId: ch.char_id, charSn: ch.sn }]);
        cli.send(
          PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
            .u8(1)
            .str(ch.char_id)
            .u32(ch.sn).u32(0)
            .u8(0)
            .u32(ch.sn)
            .u32(0),
        );
        await cli.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      };
      await enter(c1, c1Info);
      await enter(c2, c2Info);

      // 1. CrashDump upload (`C2S 8` -> `S2C 9` byte offset), `C2S 12`, `C2S 32`, `C2S 83 -> S2C 207`, `C2S 338 -> S2C 289(0)`
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.CRASH_DUMP_CHUNK_UPLOAD, 2).u8(1).u32(5).buffer(new Uint8Array([1, 2, 3, 4, 5])));
      const r9a = new PacketReader((await c1.waitForOpcode(S2C_OP.CRASH_DUMP_CHUNK_ACK)).payload, 3);
      expect([r9a.u16(), r9a.u32()]).toEqual([S2C_OP.CRASH_DUMP_CHUNK_ACK, 5]);

      c1.send(PacketWriter.base(C2S_OP.CRASH_DUMP_CHUNK_UPLOAD, 2).u8(1).u32(3).buffer(new Uint8Array([6, 7, 8])));
      const r9b = new PacketReader((await c1.waitForOpcode(S2C_OP.CRASH_DUMP_CHUNK_ACK)).payload, 3);
      expect([r9b.u16(), r9b.u32()]).toEqual([S2C_OP.CRASH_DUMP_CHUNK_ACK, 8]);

      c1.send(PacketWriter.base(C2S_OP.ACCOUNT_DATA_ACK, 2));
      c1.send(PacketWriter.base(C2S_OP.CLIENT_SETTINGS_SYNC, 2).u32(0x0000_00a5));
      c1.send(PacketWriter.base(C2S_OP.LOBBY_CREATE_READY_ACK, 2));
      const r207 = new PacketReader((await c1.waitForOpcode(S2C_OP.CHANNEL_MODE_INFO)).payload, 3);
      const fxMod = await import("../src/protocol/fxidx.ts");
      const fxData = fxMod.loadFxGameData();
      const dynMaps = (await import("../src/protocol/smartstream.ts")).buildDynMapInfoSmartStream(
        fxMod.buildDynMapEntries(fxMod.loadFxIdxMaps(), fxData),
      );
      const dynVersion = (await import("../src/protocol/smartstream.ts")).smartStreamVersion(dynMaps);
      expect([r207.u16(), r207.u8(), r207.u32()]).toEqual([S2C_OP.CHANNEL_MODE_INFO, 0, dynVersion]);
      // C2S 282 (empty) = fxdynmapinfo cache miss (`sub_4DD5D3`) → S2C 205 carries the map table.
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.QUICK_ACTION_ACK, 2));
      const f205 = new PacketReader((await c1.waitForOpcode(S2C_OP.DYNMAP_INFO_SYNC)).payload, 3);
      expect(f205.u16()).toBe(S2C_OP.DYNMAP_INFO_SYNC);
      expect(Array.from(f205.smartStream())).toEqual(Array.from(dynMaps));
      expect(f205.remaining).toBe(0);
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.CHANNEL_POST_SYNC_ACK, 2));
      const r289 = new PacketReader((await c1.waitForOpcode(S2C_OP.LADDER_RESTRICT_STATUS)).payload, 3);
      expect([r289.u16(), r289.u8()]).toEqual([S2C_OP.LADDER_RESTRICT_STATUS, 0]);

      // 2. C2S 71 is the exchange selection index (CA.exe sub_4A63C9), not a whisper toggle: values 0 and 1 never
      //    block peer whispers, and a length other than one byte is dropped without effect.
      c2.send(PacketWriter.base(C2S_OP.CHANNEL_CHAT_TOGGLE, 2).u8(1));
      c2.send(PacketWriter.base(C2S_OP.CHANNEL_CHAT_TOGGLE, 2).u8(0).u8(0));
      c2.send(PacketWriter.base(C2S_OP.CHANNEL_CHAT_TOGGLE, 2).u8(0));
      await Bun.sleep(20);
      c2.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.WHISPER_CHAT, 2).str(c2Info.char_id).str("secret2"));
      const r23 = new PacketReader((await c2.waitForOpcode(S2C_OP.WHISPER_MESSAGE)).payload, 3);
      expect([r23.u16(), r23.str()]).toEqual([S2C_OP.WHISPER_MESSAGE, `${c1Info.nick} : secret2`]);

      // 3. Admin HTML console + POST /api/event_notice -> S2C 29 + /api/sessions telemetry fields
      const adminBase = `http://127.0.0.1:${ports.adminPort}`;
      const htmlRes = await fetch(adminBase);
      expect(htmlRes.status).toBe(200);
      const htmlBody = await htmlRes.text();
      expect(htmlBody).toContain("/api/event_notice");
      expect(htmlBody).toContain("/api/ping");
      expect(htmlBody).toContain("sessionsTbl");

      const malformedJson = await fetch(`${adminBase}/api/broadcast`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{",
      });
      expect(malformedJson.status).toBe(400);
      const nonObjectJson = await fetch(`${adminBase}/api/broadcast`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "null",
      });
      expect(nonObjectJson.status).toBe(400);
      const oversizedBody = await fetch(`${adminBase}/api/broadcast`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "x".repeat(MAX_ADMIN_REQUEST_BODY_BYTES + 1),
      });
      expect(oversizedBody.status).toBe(413);
      const invalidChallenge = await fetch(`${adminBase}/api/ping`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ challenge: "unknown" }),
      });
      expect(invalidChallenge.status).toBe(400);
      const invalidBroadcastStyle = await fetch(`${adminBase}/api/broadcast`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: "not sent", style: "typo" }),
      });
      expect(invalidBroadcastStyle.status).toBe(400);
      const invalidEventItems = await fetch(`${adminBase}/api/event_notice`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: "invalid", body: "not sent", itemIds: [65_536] }),
      });
      expect(invalidEventItems.status).toBe(400);

      c1.drainQueue();
      const evRes = await fetch(`${adminBase}/api/event_notice`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: "週年慶活動", body: "登入即送造型", itemIds: [501, 502] }),
      });
      expect(evRes.status).toBe(200);
      const r29 = new PacketReader((await c1.waitForOpcode(S2C_OP.EVENT_NOTICE_DIALOG)).payload, 3);
      expect([r29.u16(), r29.str(), r29.str(), r29.u16(), r29.u16(), r29.u16()]).toEqual([
        S2C_OP.EVENT_NOTICE_DIALOG,
        "週年慶活動",
        "登入即送造型",
        0,
        501,
        502,
      ]);

      const sessJson = (await fetch(`${adminBase}/api/sessions`).then((r) => r.json())) as {
        sessions: Array<{ charId: string | null; crashDumpBytes: number; clientSettingsMask: number; whisperEnabled: boolean }>;
      };
      const s1 = sessJson.sessions.find((s) => s.charId === c1Info.char_id)!;
      expect(s1.crashDumpBytes).toBe(8);
      expect(s1.clientSettingsMask).toBe(0xa5);
      expect(s1.whisperEnabled).toBe(true);

      // 4. Non-host Start -> S2C 117 BanCauseNoChief; Match start -> NPC thrown bomb (`C2S 118 subOp=3`) + SyncObj owner transfer (`S2C 176`)
      c1.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("十八同步房").str("").u8(0).u8(1).u8(1).u8(ROOM_MODE.NORMAL).u32(0));
      const r79 = new PacketReader((await c1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79.u16();
      r79.u8();
      const rIdx = r79.u16();
      const rSn = r79.u32();
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

      c2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rIdx).u32(rSn).u8(0).u8(1).u8(1));
      await c2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      c2.drainQueue();
      c2.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      const r117 = new PacketReader((await c2.waitForOpcode(S2C_OP.ROOM_BAN_CAUSE_NO_CHIEF)).payload, 3);
      expect(r117.u16()).toBe(S2C_OP.ROOM_BAN_CAUSE_NO_CHIEF);

      c1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await c1.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      await c2.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      // Non-host NPC/script claims cannot relay S2C 138 bombs or S2C 149/165 state, even in an ordinary match.
      c1.drainQueue();
      c2.drainQueue();
      c2.send(
        PacketWriter.base(C2S_OP.NPC_AI_EVENT, 2)
          .u8(4)
          .u8(NPC_AI_ACTION.BOMB_ATTACK)
          .u8(2)
          .u8(3)
          .u8(1)
          .u8(0),
      );
      c2.send(PacketWriter.base(C2S_OP.NPC_SCRIPT_EMOTE, 2).u16(12).u16(8).u16(160).u16(200));
      await Bun.sleep(20);
      const rejectedNonHostNpcFrames = [...c1.drainQueue(), ...c2.drainQueue()];
      expect(
        rejectedNonHostNpcFrames.some((f) =>
          new Set<number>([S2C_OP.GAME_BOMB_PLACE, S2C_OP.GAME_PLAYER_DISCONNECTED, S2C_OP.ROOM_QUICK_ITEM_OR_GAME_SYNC]).has(f.opcode),
        ),
      ).toBe(false);
      expect(server.rooms.getRoom(rSn)?.npcStates?.size ?? 0).toBe(0);

      // The host may relay a game-affecting NPC thrown bomb (`C2S 118 subOp=3`) -> S2C 138 / 149.
      c2.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.NPC_AI_EVENT, 2)
          .u8(4)
          .u8(NPC_AI_ACTION.MOVE)
          .u8(0x21)
          .u8(7)
          .u8(8)
          .u8(9)
          .u16(2000)
          .u8(5)
          .u8(6),
      );
      const r138Throw = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_BOMB_PLACE)).payload, 3);
      expect([
        r138Throw.u16(),
        r138Throw.u8(),
        r138Throw.u32(),
        r138Throw.u32(),
        r138Throw.u32(),
        r138Throw.u8(),
        r138Throw.u8(),
        r138Throw.u8(),
        r138Throw.u8(),
      ]).toEqual([S2C_OP.GAME_BOMB_PLACE, 4, 0, 5 * 40 + 20, 6 * 40 + 39, 6, 5, 1, 0x21]);
      expect([r138Throw.u8(), r138Throw.u8(), r138Throw.u8()]).toEqual([7, 8, 9]);
      expect(r138Throw.u16()).toBeGreaterThan(0); // bombId
      expect([r138Throw.u16(), r138Throw.u8()]).toEqual([2000, 0]);

      // Guest (slot 1) creates SyncObj -> Guest leaves room -> Host receives S2C 176 ownership transfer to slot 0!
      c1.drainQueue();
      c2.send(PacketWriter.base(C2S_OP.NET_SYNC_CREATE_OBJECT, 2).u16(99).buffer(new Uint8Array(20)));
      const r175 = new PacketReader((await c1.waitForOpcode(S2C_OP.NET_SYNC_OBJECT_CREATE)).payload, 3);
      r175.u16();
      const createdObjId = r175.u16();
      expect(r175.u8()).toBe(1);

      c1.drainQueue();
      c2.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      const r176 = new PacketReader((await c1.waitForOpcode(S2C_OP.NET_SYNC_OBJECT_OWNER)).payload, 3);
      expect([r176.u16(), r176.u16(), r176.u8()]).toEqual([S2C_OP.NET_SYNC_OBJECT_OWNER, createdObjId, 0]);

      // S2C 9 carries a u32 cumulative offset: reject a chunk that would wrap it, without ACKing or mutating the count.
      const serverSessions = (server as unknown as { sessions: Map<number, ClientSession> }).sessions;
      const c1Session = Array.from(serverSessions.values()).find((s) => s.activeChar?.sn === c1Info.sn)!;
      // C2S 8 is `u8 mode, u32 n, raw[n]` (mode 1, n <= 0x3E80) or `u8 0, u32 total` (mode 0, no data). Only n advances the offset.
      // Mismatched length, trailing bytes, an unknown mode, and a chunk above 0x3E80 are dropped without ACK or count change.
      c1Session.crashDumpBytes = 100;
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.CRASH_DUMP_CHUNK_UPLOAD, 2).u8(1).u32(4).buffer(new Uint8Array([1, 2, 3])));
      c1.send(PacketWriter.base(C2S_OP.CRASH_DUMP_CHUNK_UPLOAD, 2).u8(1).u32(2).buffer(new Uint8Array([1, 2, 3])));
      c1.send(PacketWriter.base(C2S_OP.CRASH_DUMP_CHUNK_UPLOAD, 2).u8(2).u32(0));
      c1.send(PacketWriter.base(C2S_OP.CRASH_DUMP_CHUNK_UPLOAD, 2).u8(0).u32(0).u8(9));
      c1.send(PacketWriter.base(C2S_OP.CRASH_DUMP_CHUNK_UPLOAD, 2).u8(1).u32(0x3e81).buffer(new Uint8Array(0x3e81)));
      c1.send(PacketWriter.base(C2S_OP.CRASH_DUMP_CHUNK_UPLOAD, 2).u8(1));
      await Bun.sleep(60);
      expect([c1.closed, c1Session.closed, c1Session.crashDumpBytes]).toEqual([false, false, 100]);
      expect(c1.drainQueue().some((frame) => frame.opcode === S2C_OP.CRASH_DUMP_CHUNK_ACK)).toBe(false);
      c1.send(PacketWriter.base(C2S_OP.CRASH_DUMP_CHUNK_UPLOAD, 2).u8(0).u32(0x1234));
      const r9c = new PacketReader((await c1.waitForOpcode(S2C_OP.CRASH_DUMP_CHUNK_ACK)).payload, 3);
      expect([r9c.u16(), r9c.u32()]).toEqual([S2C_OP.CRASH_DUMP_CHUNK_ACK, 100]);

      c1Session.crashDumpBytes = 0xffff_fffd;
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.CRASH_DUMP_CHUNK_UPLOAD, 2).u8(1).u32(3).buffer(new Uint8Array([9, 8, 7])));
      await Bun.sleep(30);
      expect([c1.closed, c1Session.closed, c1Session.crashDumpBytes]).toEqual([true, true, 0xffff_fffd]);
      expect(c1.drainQueue().some((frame) => frame.opcode === S2C_OP.CRASH_DUMP_CHUNK_ACK)).toBe(false);
    } finally {
      c1.close();
      c2.close();
    }
  });

  test("Pass-19: Memo 244/245 acks, C2S 284 credential non-relay guard, C2S 310 expiry purge, C2S 135/147 telemetry, CoupleNeedle, StageClear 266 & Admin 17/264/267/282/283", async () => {
    const ports = server.ports;
    const a1 = server.store.authenticateOrRegister("p19User1", "pw19", true);
    const a2 = server.store.authenticateOrRegister("p19User2", "pw19", true);
    if (!a1.ok || !a2.ok) throw new Error("p19 seed failed");
    const c1Info = a1.characters[0]!;
    const c2Info = a2.characters[0]!;
    expect(server.store.setCouple(c1Info.sn, c2Info.sn)).toBe(true);
    server.store.grantItemToChar(c1Info.sn, 3001, 2, 30);
    server.store.grantItemToChar(c1Info.sn, 2001, 1, -2); // expired item to be purged by C2S 310

    const c1 = await SimClient.connect("127.0.0.1", ports.gamePort);
    const c2 = await SimClient.connect("127.0.0.1", ports.gamePort);
    try {
      for (const [cli, ch] of [
        [c1, c1Info],
        [c2, c2Info],
      ] as const) {
        authorizeFixtureChannelEnter(ports.gamePort, [{ charId: ch.char_id, charSn: ch.sn }]);
        cli.send(
          PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
            .u8(1)
            .str(ch.char_id)
            .u32(ch.sn).u32(0)
            .u8(0)
            .u32(ch.sn)
            .u32(0),
        );
        await cli.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
        cli.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));
      }

      // 1. Memo single-delete -> S2C 244, Memo delete-all -> S2C 245
      c1.drainQueue();
      c2.send(PacketWriter.base(C2S_OP.MEMO_SEND, 2).str(c2Info.char_id).str(c1Info.char_id).str("Pass19 Memo"));
      await c2.waitForOpcode(S2C_OP.MEMO_ACTION_ACK);
      const mId = server.store.getMemos(c1Info.char_id)[0]!.id;
      c1.send(PacketWriter.base(C2S_OP.MEMO_DELETE_ONE, 2).str(c1Info.char_id).u32(mId));
      const r244 = new PacketReader((await c1.waitForOpcode(S2C_OP.MEMO_NOTIFY_244)).payload, 3);
      expect([r244.u16(), r244.u8()]).toEqual([S2C_OP.MEMO_NOTIFY_244, 1]);
      expect(server.store.getMemos(c1Info.char_id).length).toBe(0);
      c1.send(PacketWriter.base(C2S_OP.MEMO_DELETE, 2).str(c1Info.char_id));
      const r245 = new PacketReader((await c1.waitForOpcode(S2C_OP.MEMO_NOTIFY_245)).payload, 3);
      expect([r245.u16(), r245.u8()]).toEqual([S2C_OP.MEMO_NOTIFY_245, 1]);

      // 2. C2S 284 is ambiguous with native Nexon Club credentials and must never relay its fields.
      c1.drainQueue();
      c2.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.NEXON_CLUB_OR_COMPAT_WHISPER, 2)
          .u8(0)
          .str(c2Info.char_id)
          .str("P19-native-web-secret-canary"),
      );
      await Bun.sleep(25);
      expect(c2.drainQueue().some((frame) => frame.opcode === S2C_OP.WHISPER_MESSAGE)).toBe(false);

      // C2S 71 selection index 0 does not block the native C2S 20 whisper either.
      c2.send(PacketWriter.base(C2S_OP.CHANNEL_CHAT_TOGGLE, 2).u8(0));
      await Bun.sleep(15);
      c1.send(PacketWriter.base(C2S_OP.WHISPER_CHAT, 2).str(c2Info.char_id).str("after71"));
      const r23After = new PacketReader((await c2.waitForOpcode(S2C_OP.WHISPER_MESSAGE)).payload, 3);
      expect(r23After.u16()).toBe(S2C_OP.WHISPER_MESSAGE);
      expect(r23After.str()).toContain("after71");

      // 3. C2S 310 expired inventory purge triggers S2C 194 refresh & C2S 308/318 modal state
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.SHOP_MODE_2_NOTIFY, 2));
      c1.send(PacketWriter.base(C2S_OP.SHOP_SLOT_CONFIRM, 2).u8(0));
      await c1.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(server.store.getInventory(c1Info.sn).some((i) => i.item_id === 2001)).toBe(false);
      c1.send(PacketWriter.base(C2S_OP.CLOSE_GACHAPON_OR_BASKET_UI, 2));

      // 4. StageClear match: C2S 135 (20 bytes) + C2S 147 P2P ack + validated C2S 113 rescue + untrusted C2S 128 rejection.
      c1.drainQueue();
      c2.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("十九測房").str("").u8(0).u8(1).u8(1).u8(ROOM_MODE.STAGE_CLEAR).u32(0),
      );
      const r79 = new PacketReader((await c1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79.u16();
      r79.u8();
      const rmIdx = r79.u16();
      const rmSn = r79.u32();
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

      c2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rmIdx).u32(rmSn).u8(0).u8(1).u8(1));
      await c2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      c1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await c1.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await c2.waitForOpcode(S2C_OP.GAME_START_MATCH);

      c1.drainQueue();
      c2.drainQueue();
      const stageRoom = server.rooms.getRoom(rmSn)!;
      stageRoom.slots[1]!.alive = false; // model a partner already down for this rescue validation
      const coupleNeedleQty = server.store.getInventory(c1Info.sn).find((i) => i.item_id === 3001)!.qty;
      c1.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.COUPLE_NEEDLE << 4) | 0)
          .u16(1)
          .u16(2)
          .u8(1)
          .u32(999999),
      );
      await Bun.sleep(20);
      const rejectedNeedleFrames = [...c1.drainQueue(), ...c2.drainQueue()];
      expect(rejectedNeedleFrames.some((f) => f.opcode === S2C_OP.GAME_PLAYER_EVENT || f.opcode === S2C_OP.STAGE_CLEAR_STATE_160)).toBe(
        false,
      );
      expect(server.store.getInventory(c1Info.sn).find((i) => i.item_id === 3001)!.qty).toBe(coupleNeedleQty);

      c1.send(
        PacketWriter.base(C2S_OP.GAME_LATENCY_TIMING_SYNC, 2).u32(101).u32(202).u32(303).u32(404).u32(505),
      );
      c1.send(PacketWriter.base(C2S_OP.P2P_DIRECT_CONNECT_ACK, 2).u8(1).u32(0x7f000001).u8(0));
      c1.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.COUPLE_NEEDLE << 4) | 0)
          .u8(1)
          .u8(1)
          .u32(3001),
      );
      await c2.waitForOpcode(S2C_OP.STAGE_CLEAR_STATE_160);
      expect(server.store.getInventory(c1Info.sn).find((i) => i.item_id === 3001)?.qty).toBe(1);

      // An unverified client wave/substage claim cannot issue S2C 166 or StageClear reward/finish prompts.
      c1.send(PacketWriter.base(C2S_OP.STAGE_CLEAR_CHECKPOINT, 2).u8(STAGE_CLEAR_SUB_MODE.STAGE_5).u8(1).u8(1));
      await Bun.sleep(20);
      const rejectedProgressFrames = [...c1.drainQueue(), ...c2.drainQueue()];
      expect(rejectedProgressFrames.some((f) => f.opcode === S2C_OP.GAME_SUBSTAGE_LOAD || f.opcode === S2C_OP.STAGE_CLEAR_COMPLETE_PROMPT)).toBe(
        false,
      );
      expect(stageRoom.stageClearState?.finishReady).toBe(false);

      // 5. Admin /api/sessions telemetry + /api/ping 282/283 + /api/slot_percent + /api/notice_ids + /api/kick S2C 17
      const sessJson = (await fetch(`http://127.0.0.1:${ports.adminPort}/api/sessions`).then((r) => r.json())) as {
        sessions: Array<{
          charId: string | null;
          lastGameTiming: number[] | null;
          p2pDirectPeers: number[];
          shopModalState: number;
        }>;
      };
      const s1 = sessJson.sessions.find((s) => s.charId === c1Info.char_id)!;
      expect(s1.lastGameTiming).toEqual([101, 202, 303, 404, 505]);
      expect(s1.p2pDirectPeers).toEqual([1]);
      expect(s1.shopModalState).toBe(0);

      c1.drainQueue();
      const probe282Res = await fetch(`http://127.0.0.1:${ports.adminPort}/api/ping`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: c1Info.char_id, challenge: "282" }),
      });
      const probe282 = (await probe282Res.json()) as { seq: number };
      const probeEcho282 = ((probe282.seq - 1) % 0x7f) + 1;
      const r282 = new PacketReader((await c1.waitForOpcode(S2C_OP.STAGE_U32_LIST_282)).payload, 3);
      expect([r282.u16(), r282.u16(), r282.u32(), r282.u32(), r282.u32(), r282.remaining]).toEqual([
        S2C_OP.STAGE_U32_LIST_282,
        2,
        0x41,
        0x42,
        probeEcho282,
        0,
      ]);
      await c1.waitForOpcode(S2C_OP.TELEMETRY_CHALLENGE_284);

      const probe283Res = await fetch(`http://127.0.0.1:${ports.adminPort}/api/ping`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: c1Info.char_id, challenge: "283" }),
      });
      const probe283 = (await probe283Res.json()) as { seq: number };
      const probeEcho283 = ((probe283.seq - 1) % 0x7f) + 1;
      const r283 = new PacketReader((await c1.waitForOpcode(S2C_OP.STAGE_U32_PAIR_LIST_283)).payload, 3);
      expect([r283.u16(), r283.u16(), r283.u32(), r283.u32(), r283.u32(), r283.remaining]).toEqual([
        S2C_OP.STAGE_U32_PAIR_LIST_283,
        1,
        4,
        0x41,
        probeEcho283,
        0,
      ]);
      await c1.waitForOpcode(S2C_OP.TELEMETRY_CHALLENGE_284);

      await fetch(`http://127.0.0.1:${ports.adminPort}/api/slot_percent`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: c1Info.char_id, slot: 0, percent: 80, message: "活動80%" }),
      });
      const r264 = new PacketReader((await c1.waitForOpcode(S2C_OP.SLOT_PERCENT_264)).payload, 3);
      expect([r264.u16(), r264.u8(), r264.u8(), r264.str(), r264.u8()]).toEqual([
        S2C_OP.SLOT_PERCENT_264,
        0,
        80,
        "活動80%",
        0,
      ]);

      await fetch(`http://127.0.0.1:${ports.adminPort}/api/notice_ids`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: c1Info.char_id, title: "獲獎表", ids: [c1Info.char_id, c2Info.char_id] }),
      });
      const r267 = new PacketReader((await c1.waitForOpcode(S2C_OP.NOTICE_STRING_LIST_267)).payload, 3);
      expect([r267.u16(), r267.u8(), r267.u32(), r267.str(), r267.str(), r267.str()]).toEqual([
        S2C_OP.NOTICE_STRING_LIST_267,
        1,
        2,
        "獲獎表",
        c1Info.char_id,
        c2Info.char_id,
      ]);

      c2.drainQueue();
      await fetch(`http://127.0.0.1:${ports.adminPort}/api/kick`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: c2Info.char_id }),
      });
      expect((await c2.waitForOpcode(S2C_OP.FORCE_LOGOUT_OR_DISCONNECT)).opcode).toBe(
        S2C_OP.FORCE_LOGOUT_OR_DISCONNECT,
      );
    } finally {
      c1.close();
      c2.close();
    }
  });

  test("C2S 10 duplicate-login authorization expires and is invalidated by password changes", async () => {
    const suffix = Date.now();
    const username = `forcePending${suffix}`;
    const password = "forceInitialPw";
    const { account } = server.store.createAccountWithCharacter(username, password, "Force Pending Test");
    const sessions = (server as unknown as { sessions: Map<number, ClientSession> }).sessions;
    const sendLoginRequest = (client: SimClient, loginPassword: string) =>
      client.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(1)
          .encStr(username, SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr(loginPassword, SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .buffer(new Uint8Array(16))
          .u32(0),
      );

    const oldIds = new Set(sessions.keys());
    const oldLogin = await SimClient.connect("127.0.0.1", server.ports.loginPort);
    const oldSession = Array.from(sessions.values()).find((session) => !oldIds.has(session.id));
    const newIds = new Set(sessions.keys());
    const newLogin = await SimClient.connect("127.0.0.1", server.ports.loginPort);
    const pendingSession = Array.from(sessions.values()).find((session) => !newIds.has(session.id));
    try {
      expect(oldSession).toBeDefined();
      expect(pendingSession).toBeDefined();
      sendLoginRequest(oldLogin, password);
      expect(parseS2C4Success(await oldLogin.waitForOpcode(S2C_OP.LOGIN_RESULT)).map((char) => char.charId)).toEqual([
        username,
      ]);

      sendLoginRequest(newLogin, password);
      const duplicate = new PacketReader((await newLogin.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([duplicate.u16(), duplicate.u8()]).toEqual([
        S2C_OP.LOGIN_RESULT,
        LOGIN_RESULT.REQUIRE_DISCONNECT_EXISTING,
      ]);
      const pending = pendingSession!.pendingForceLogin;
      expect(pending).not.toBeNull();
      expect("password" in (pending ?? {})).toBe(false);
      expect("password_hash" in (pending ?? {})).toBe(false);

      // A newer credential attempt supersedes the old grant, even when that attempt fails.
      sendLoginRequest(newLogin, "incorrectForcePw");
      const failedAttempt = new PacketReader((await newLogin.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([failedAttempt.u16(), failedAttempt.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.NOT_REGISTERED]);
      expect(pendingSession!.pendingForceLogin).toBeNull();
      expect(sessions.has(oldSession!.id)).toBe(true);

      // Request a fresh grant, then simulate expiry without sleeping 30 seconds.
      sendLoginRequest(newLogin, password);
      const duplicateAfterFailure = new PacketReader((await newLogin.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([duplicateAfterFailure.u16(), duplicateAfterFailure.u8()]).toEqual([
        S2C_OP.LOGIN_RESULT,
        LOGIN_RESULT.REQUIRE_DISCONNECT_EXISTING,
      ]);
      const expiringPending = pendingSession!.pendingForceLogin;
      expect(expiringPending).not.toBeNull();
      expiringPending!.expiresAtMs = Date.now() - 1;
      newLogin.send(PacketWriter.base(C2S_OP.FORCE_KICK_DUPLICATE_LOGIN, 2));
      const expired = new PacketReader((await newLogin.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([expired.u16(), expired.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.NOT_REGISTERED]);
      expect(pendingSession!.pendingForceLogin).toBeNull();
      expect(sessions.has(oldSession!.id)).toBe(true);

      // Re-authenticate, then rotate the password before C2S 10. The old credential proof must not kick.
      sendLoginRequest(newLogin, password);
      const duplicateAgain = new PacketReader((await newLogin.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([duplicateAgain.u16(), duplicateAgain.u8()]).toEqual([
        S2C_OP.LOGIN_RESULT,
        LOGIN_RESULT.REQUIRE_DISCONNECT_EXISTING,
      ]);
      expect(server.store.changePassword(account.id, password, "forceRotatedPw")).toBe(true);
      newLogin.send(PacketWriter.base(C2S_OP.FORCE_KICK_DUPLICATE_LOGIN, 2));
      const stale = new PacketReader((await newLogin.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([stale.u16(), stale.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.NOT_REGISTERED]);
      expect(pendingSession!.pendingForceLogin).toBeNull();
      expect(sessions.has(oldSession!.id)).toBe(true);
    } finally {
      oldLogin.close();
      newLogin.close();
    }
  });

  test("C2S 10 revalidates both credentials on separate-account 2P login before kicking", async () => {
    const suffix = Date.now();
    const primaryName = `force2PMain${suffix}`;
    const secondaryName = `force2PSec${suffix}`;
    const primaryPassword = "forcePrimaryPw";
    const secondaryPassword = "forceSecondaryPw";
    server.store.createAccountWithCharacter(primaryName, primaryPassword, "Force 2P Primary");
    const { account: secondaryAccount } = server.store.createAccountWithCharacter(
      secondaryName,
      secondaryPassword,
      "Force 2P Secondary",
    );
    const sessions = (server as unknown as { sessions: Map<number, ClientSession> }).sessions;
    const oldIds = new Set(sessions.keys());
    const oldLogin = await SimClient.connect("127.0.0.1", server.ports.loginPort);
    const oldSession = Array.from(sessions.values()).find((session) => !oldIds.has(session.id));
    const newIds = new Set(sessions.keys());
    const newLogin = await SimClient.connect("127.0.0.1", server.ports.loginPort);
    const pendingSession = Array.from(sessions.values()).find((session) => !newIds.has(session.id));
    try {
      expect(oldSession).toBeDefined();
      expect(pendingSession).toBeDefined();
      oldLogin.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(1)
          .encStr(primaryName, SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr(primaryPassword, SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .buffer(new Uint8Array(16))
          .u32(0),
      );
      expect(parseS2C4Success(await oldLogin.waitForOpcode(S2C_OP.LOGIN_RESULT)).map((char) => char.charId)).toEqual([
        primaryName,
      ]);

      newLogin.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(2)
          .encStr(primaryName, SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr(primaryPassword, SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .encStr(secondaryName, SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr(secondaryPassword, SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .buffer(new Uint8Array(16))
          .u32(0),
      );
      const duplicate = new PacketReader((await newLogin.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([duplicate.u16(), duplicate.u8()]).toEqual([
        S2C_OP.LOGIN_RESULT,
        LOGIN_RESULT.REQUIRE_DISCONNECT_EXISTING,
      ]);
      expect(pendingSession!.pendingForceLogin?.secondaryAccountId).toBe(secondaryAccount.id);

      // Even the otherwise-uncontended primary must remain online if the 2P credential went stale.
      expect(server.store.changePassword(secondaryAccount.id, secondaryPassword, "forceSecondaryRotated")).toBe(true);
      newLogin.send(PacketWriter.base(C2S_OP.FORCE_KICK_DUPLICATE_LOGIN, 2));
      const staleSecondary = new PacketReader((await newLogin.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([staleSecondary.u16(), staleSecondary.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.NOT_REGISTERED]);
      expect(pendingSession!.pendingForceLogin).toBeNull();
      expect(sessions.has(oldSession!.id)).toBe(true);
    } finally {
      oldLogin.close();
      newLogin.close();
    }
  });

  test("Pass-20: Duplicate Login S2C 17, Mute S2C 185, Broadcast S2C 122, Unverified Death No Rank Reward & Admin /api/rank", async () => {
    const ports = server.ports;
    const a1 = server.store.authenticateOrRegister("p20User1", "pw20", true);
    const a2 = server.store.authenticateOrRegister("p20User2", "pw20", true);
    if (!a1.ok || !a2.ok) throw new Error("p20 seed failed");
    const c1Info = a1.characters[0]!;
    const c2Info = a2.characters[0]!;
    // Prime c1Info at 2 wins so next match win promotes grade 0 -> 1
    server.store.db.prepare("UPDATE characters SET wins = 2, rank_flag = 0 WHERE sn = ?").run(c1Info.sn);

    // 1. Duplicate login kick (`C2S 42`) sends S2C 17 (`FORCE_LOGOUT_OR_DISCONNECT`) to old login session
    const oldLogin = await SimClient.connect("127.0.0.1", ports.loginPort);
    const newLogin = await SimClient.connect("127.0.0.1", ports.loginPort);
    const c1 = await SimClient.connect("127.0.0.1", ports.gamePort);
    const c2 = await SimClient.connect("127.0.0.1", ports.gamePort);
    try {
      oldLogin.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(1)
          .encStr("p20User1", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("pw20", SOCKET_CONSTANTS.ENC_STR_KEY_PW).buffer(new Uint8Array(16)).u32(0),
      );
      await oldLogin.waitForOpcode(S2C_OP.LOGIN_RESULT);

      newLogin.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(1)
          .encStr("p20User1", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("pw20", SOCKET_CONSTANTS.ENC_STR_KEY_PW).buffer(new Uint8Array(16)).u32(0),
      );
      const dup4 = new PacketReader((await newLogin.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([dup4.u16(), dup4.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.REQUIRE_DISCONNECT_EXISTING]);

      oldLogin.drainQueue();
      newLogin.send(PacketWriter.base(C2S_OP.FORCE_KICK_DUPLICATE_LOGIN, 2));
      expect((await oldLogin.waitForOpcode(S2C_OP.FORCE_LOGOUT_OR_DISCONNECT)).opcode).toBe(
        S2C_OP.FORCE_LOGOUT_OR_DISCONNECT,
      );
      expect((await newLogin.waitForOpcode(S2C_OP.LOGIN_RESULT)).opcode).toBe(S2C_OP.LOGIN_RESULT);
      newLogin.close();

      // 2. Connect both players to channel & verify /api/mute emits S2C 185 + /api/broadcast admin122 emits S2C 122
      for (const [cli, ch] of [
        [c1, c1Info],
        [c2, c2Info],
      ] as const) {
        authorizeFixtureChannelEnter(ports.gamePort, [{ charId: ch.char_id, charSn: ch.sn }]);
        cli.send(
          PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
            .u8(1)
            .str(ch.char_id)
            .u32(ch.sn).u32(0)
            .u8(0)
            .u32(ch.sn)
            .u32(0),
        );
        await cli.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
        cli.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));
      }

      c2.drainQueue();
      await fetch(`http://127.0.0.1:${ports.adminPort}/api/mute`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "p20User2", minutes: 2880 }),
      });
      await c2.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      const r185 = new PacketReader((await c2.waitForOpcode(S2C_OP.EVENT_QUEST_POPUP)).payload, 3);
      expect([r185.u16(), r185.u16(), r185.u8()]).toEqual([S2C_OP.EVENT_QUEST_POPUP, 1, 2]);
      await fetch(`http://127.0.0.1:${ports.adminPort}/api/mute`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "p20User2", minutes: 0 }),
      });

      c1.drainQueue();
      await fetch(`http://127.0.0.1:${ports.adminPort}/api/broadcast`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: "系統更新通知", style: "admin122" }),
      });
      const r122 = new PacketReader((await c1.waitForOpcode(S2C_OP.ADMIN_BROADCAST)).payload, 3);
      expect([r122.u16(), r122.u8(), r122.u32(), r122.str()]).toEqual([
        S2C_OP.ADMIN_BROADCAST,
        1,
        0,
        "系統更新通知",
      ]);

      // 3. An unverified C2S 113 death can decide the visible result but must not award the third win or promote rank.
      c1.drainQueue();
      c2.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("二十升階房").str("").u8(0).u8(1).u8(1).u8(0).u32(0));
      const r79 = new PacketReader((await c1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79.u16();
      r79.u8();
      const rmIdx = r79.u16();
      const rmSn = r79.u32();
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

      c2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rmIdx).u32(rmSn).u8(0).u8(1).u8(1));
      await c2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      c1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await c1.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await c2.waitForOpcode(S2C_OP.GAME_START_MATCH);

      sendPlayerElimination(c2, 1);
      await c1.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT);
      await c1.waitForOpcode(S2C_OP.GAME_RETURN_TO_ROOM);
      expect([server.store.getCharacterBySn(c1Info.sn)!.wins, server.store.getCharacterBySn(c1Info.sn)!.rank_flag]).toEqual([2, 0]);

      c1.drainQueue();
      c2.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC);
      c1.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await Bun.sleep(25);
      expect(c1.drainQueue().some((f) => f.opcode === S2C_OP.LADDER_RANK_NOTICE)).toBe(false);

      // 4. Admin POST /api/rank pushes immediate S2C 241 to Lobby session & updates rankFlag + level
      c1.drainQueue();
      const rankRes = (await fetch(`http://127.0.0.1:${ports.adminPort}/api/rank`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ charId: c1Info.char_id, rankFlag: 3, level: 25 }),
      }).then((r) => r.json())) as { ok: boolean; rankFlag: number; level: number };
      expect([rankRes.ok, rankRes.rankFlag, rankRes.level]).toEqual([true, 3, 25]);
      const r241Admin = new PacketReader((await c1.waitForOpcode(S2C_OP.LADDER_RANK_NOTICE)).payload, 3);
      expect([
        r241Admin.u16(),
        r241Admin.str(),
        r241Admin.i32(),
        r241Admin.i32(),
        r241Admin.i32(),
        r241Admin.i32(),
      ]).toEqual([S2C_OP.LADDER_RANK_NOTICE, c1Info.char_id, 3, 0, 3, 1]);
    } finally {
      oldLogin.close();
      newLogin.close();
      c1.close();
      c2.close();
    }
  });

  test("Pass-21: Live New-Mail S2C 246 (Send/Login/MarkRead), Admin /api/grant S2C 203 & /api/hackban S2C 191+17", async () => {
    const ports = server.ports;
    const a1 = server.store.authenticateOrRegister("p21Sender", "pw21", true);
    const a2 = server.store.authenticateOrRegister("p21Recv", "pw21", true);
    if (!a1.ok || !a2.ok) throw new Error("p21 seed failed");
    const c1Info = a1.characters[0]!;
    const c2Info = a2.characters[0]!;

    const c1 = await SimClient.connect("127.0.0.1", ports.gamePort);
    const c2 = await SimClient.connect("127.0.0.1", ports.gamePort);
    let c2Re: SimClient | null = null;
    try {
      for (const [cli, ch] of [
        [c1, c1Info],
        [c2, c2Info],
      ] as const) {
        authorizeFixtureChannelEnter(ports.gamePort, [{ charId: ch.char_id, charSn: ch.sn }]);
        cli.send(
          PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
            .u8(1)
            .str(ch.char_id)
            .u32(ch.sn).u32(0)
            .u8(0)
            .u32(ch.sn)
            .u32(0),
        );
        await cli.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
        cli.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));
      }

      // 1. Sending a memo notifies online recipient immediately via S2C 246(1)
      c2.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.MEMO_SEND, 2).str(c1Info.char_id).str(c2Info.char_id).str("你好246"));
      await c1.waitForOpcode(S2C_OP.MEMO_ACTION_ACK);
      const r246Live = new PacketReader((await c2.waitForOpcode(S2C_OP.MESSENGER_FLAG_246)).payload, 3);
      expect([r246Live.u16(), r246Live.u8()]).toEqual([S2C_OP.MESSENGER_FLAG_246, 1]);

      // 2. Relogging into channel with unread memo also pushes S2C 246(1); marking read clears with S2C 246(0)
      c2.close();
      c2Re = await SimClient.connect("127.0.0.1", ports.gamePort);
      authorizeFixtureChannelEnter(ports.gamePort, [{ charId: c2Info.char_id, charSn: c2Info.sn }]);
      c2Re.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(c2Info.char_id)
          .u32(c2Info.sn).u32(0)
          .u8(0)
          .u32(c2Info.sn)
          .u32(0),
      );
      await c2Re.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      const r246Login = new PacketReader((await c2Re.waitForOpcode(S2C_OP.MESSENGER_FLAG_246)).payload, 3);
      expect([r246Login.u16(), r246Login.u8()]).toEqual([S2C_OP.MESSENGER_FLAG_246, 1]);

      c2Re.drainQueue();
      c2Re.send(PacketWriter.base(C2S_OP.MEMO_LIST_INBOX, 2).str(c2Info.char_id).u8(1));
      const r246Poll = new PacketReader((await c2Re.waitForOpcode(S2C_OP.MESSENGER_FLAG_246)).payload, 3);
      expect([r246Poll.u16(), r246Poll.u8()]).toEqual([S2C_OP.MESSENGER_FLAG_246, 1]);
      c2Re.send(PacketWriter.base(C2S_OP.MEMO_LIST_INBOX, 2).str(c2Info.char_id).u8(0));
      await c2Re.waitForOpcode(S2C_OP.MEMO_INBOX_LIST);
      const r246Cleared = new PacketReader((await c2Re.waitForOpcode(S2C_OP.MESSENGER_FLAG_246)).payload, 3);
      expect([r246Cleared.u16(), r246Cleared.u8()]).toEqual([S2C_OP.MESSENGER_FLAG_246, 0]);

      // 3. Admin /api/grant with itemId > 0 delivers S2C 203 incremental event-gift notification
      c2Re.drainQueue();
      const gRes = await fetch(`http://127.0.0.1:${ports.adminPort}/api/grant`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ charId: c2Info.char_id, deltaCash: 100, itemId: 2001, qty: 2 }),
      });
      expect(gRes.status).toBe(200);
      const r203 = new PacketReader((await c2Re.waitForOpcode(S2C_OP.INVENTORY_INCREMENTAL_DELTA)).payload, 3);
      expect([r203.u16(), r203.u8(), r203.u8(), r203.u8(), r203.u32(), r203.u32(), r203.u8()]).toEqual([
        S2C_OP.INVENTORY_INCREMENTAL_DELTA,
        1,
        1,
        201,
        2001,
        2,
        1,
      ]);

      // /api/hackban minutes=0 is kick-only; it must not set or clear an account ban.
      c1.drainQueue();
      const kickOnlyRes = (await fetch(`http://127.0.0.1:${ports.adminPort}/api/hackban`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: c1Info.char_id, minutes: 0 }),
      }).then((r) => r.json())) as { ok: boolean; kicked: number; bannedUntil: number };
      expect([kickOnlyRes.ok, kickOnlyRes.kicked, kickOnlyRes.bannedUntil]).toEqual([true, 1, 0]);
      expect(server.store.getAccountById(a1.account.id)!.banned_until).toBe(0);
      await c1.waitForOpcode(S2C_OP.MUTE_OR_REPORT_SLOT_ACK);
      await c1.waitForOpcode(S2C_OP.FORCE_LOGOUT_OR_DISCONNECT);

      // 4. Admin /api/hackban delivers S2C 191 + S2C 17 before closing & optionally bans account
      c2Re.drainQueue();
      const hbRes = (await fetch(`http://127.0.0.1:${ports.adminPort}/api/hackban`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: c2Info.char_id, minutes: 5 }),
      }).then((r) => r.json())) as { ok: boolean; kicked: number; bannedUntil: number };
      expect([hbRes.ok, hbRes.kicked]).toEqual([true, 1]);
      expect(hbRes.bannedUntil).toBeGreaterThan(Date.now());
      expect((await c2Re.waitForOpcode(S2C_OP.MUTE_OR_REPORT_SLOT_ACK)).opcode).toBe(S2C_OP.MUTE_OR_REPORT_SLOT_ACK);
      expect((await c2Re.waitForOpcode(S2C_OP.FORCE_LOGOUT_OR_DISCONNECT)).opcode).toBe(
        S2C_OP.FORCE_LOGOUT_OR_DISCONNECT,
      );
    } finally {
      c1.close();
      c2.close();
      c2Re?.close();
    }
  });

  test("Pass 22 live E2E: Exchange entry pushes S2C 129 equip list, Admin /api/broadcast slot120 pushes S2C 120, Admin UI exposes /api/rank & /api/hackban", async () => {
    const ports = server.ports;
    const store = server.store;
    const adminHtmlRes = await fetch(`http://127.0.0.1:${ports.adminPort}/`);
    expect(adminHtmlRes.status).toBe(200);
    const adminHtml = await adminHtmlRes.text();
    expect(adminHtml).toContain("/api/rank");
    expect(adminHtml).toContain("/api/hackban");
    expect(adminHtml).toContain("slot120");

    const acc1 = store.authenticateOrRegister("p22ExA", "pw", true);
    const acc2 = store.authenticateOrRegister("p22ExB", "pw", true);
    if (!acc1.ok || !acc2.ok) throw new Error("seed failed");
    const cAInfo = acc1.characters[0]!;
    const cBInfo = acc2.characters[0]!;
    const grantedA = store.grantItemToChar(cAInfo.sn, 4011, 1, 30);
    if (!grantedA) throw new Error("grant failed");
    expect(store.equipItem(cAInfo.sn, 1, grantedA.sn).ok).toBe(true);

    const gA = await SimClient.connect("127.0.0.1", ports.gamePort);
    const gB = await SimClient.connect("127.0.0.1", ports.gamePort);
    try {
      for (const [cli, info] of [
        [gA, cAInfo],
        [gB, cBInfo],
      ] as const) {
        authorizeFixtureChannelEnter(ports.gamePort, [{ charId: info.char_id, charSn: info.sn }]);
        cli.send(
          PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
            .u8(1)
            .str(info.char_id)
            .u32(info.sn).u32(0)
            .u8(0)
            .u32(info.sn)
            .u32(0),
        );
        await cli.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
        cli.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));
      }

      // Admin /api/rank updates rankFlag and notifies lobby client via S2C 241
      gA.drainQueue();
      const rkRes = (await fetch(`http://127.0.0.1:${ports.adminPort}/api/rank`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ charId: cAInfo.char_id, rankFlag: 4, level: 25 }),
      }).then((r) => r.json())) as { ok: boolean; rankFlag: number; level: number };
      expect([rkRes.ok, rkRes.rankFlag, rkRes.level]).toEqual([true, 4, 25]);
      const r241 = new PacketReader((await gA.waitForOpcode(S2C_OP.LADDER_RANK_NOTICE)).payload, 3);
      expect([r241.u16(), r241.str(), r241.i32(), r241.i32(), r241.i32(), r241.i32()]).toEqual([
        S2C_OP.LADDER_RANK_NOTICE,
        cAInfo.char_id,
        4,
        0,
        4,
        1,
      ]);

      // Admin /api/broadcast style="slot120" -> S2C 120(kind=0, message)
      gA.drainQueue();
      const bcRes = await fetch(`http://127.0.0.1:${ports.adminPort}/api/broadcast`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: "伺服器 120 頻道通知", style: "slot120" }),
      });
      expect(bcRes.status).toBe(200);
      const r120 = new PacketReader((await gA.waitForOpcode(S2C_OP.CHAT_SLOT_NOTICE)).payload, 3);
      expect([r120.u16(), r120.u8(), r120.str(), r120.remaining]).toEqual([
        S2C_OP.CHAT_SLOT_NOTICE,
        0,
        "伺服器 120 頻道通知",
        0,
      ]);

      // Exchange entry emits S2C 129 (EXCHANGE_EQUIP_LIST) with both participants' SlotAccessoryData
      gA.drainQueue();
      gB.drainQueue();
      gA.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(0).str(cBInfo.char_id));
      await gB.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT);
      gB.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(1).str(cAInfo.char_id));

      const s129A = await gA.waitForOpcode(S2C_OP.EXCHANGE_EQUIP_LIST);
      const s129B = await gB.waitForOpcode(S2C_OP.EXCHANGE_EQUIP_LIST);
      const r129 = new PacketReader(s129A.payload, 3);
      expect(r129.u16()).toBe(S2C_OP.EXCHANGE_EQUIP_LIST);
      const eqA = readSlotAccessoryPacket(r129);
      const eqB = readSlotAccessoryPacket(r129);
      expect(eqA.equips.some((e) => e.itemId === 4011)).toBe(true);
      expect(Array.isArray(eqB.equips)).toBe(true);
      expect(r129.remaining).toBe(0);
      expect(s129B.opcode).toBe(S2C_OP.EXCHANGE_EQUIP_LIST);
    } finally {
      gA.close();
      gB.close();
    }
  });

  test("Pass 23: GM slash-command parity (C2S 337 single/split & C2S 16/22) + Admin UI REST routes", async () => {
    const ports = server.ports;
    const store = server.store;
    const gmAcc = store.authenticateOrRegister("p23Gm", "pw", true);
    const usrAcc = store.authenticateOrRegister("p23User", "pw", true);
    if (!gmAcc.ok || !usrAcc.ok) throw new Error("seed failed");
    store.setAccountAuthFlag("p23Gm", AUTH_FLAG_MASK.NORMAL | AUTH_FLAG_MASK.GM);
    const gmChar = gmAcc.characters[0]!;
    const usrChar = usrAcc.characters[0]!;

    const gGm = await SimClient.connect("127.0.0.1", ports.gamePort);
    const gUsr = await SimClient.connect("127.0.0.1", ports.gamePort);
    try {
      for (const [cli, info] of [
        [gGm, gmChar],
        [gUsr, usrChar],
      ] as const) {
        authorizeFixtureChannelEnter(ports.gamePort, [{ charId: info.char_id, charSn: info.sn }]);
        cli.send(
          PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
            .u8(1)
            .str(info.char_id)
            .u32(info.sn).u32(0)
            .u8(0)
            .u32(info.sn)
            .u32(0),
        );
        await cli.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
        cli.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));
      }

      // 1. Non-GM sending "/who" via C2S 16 falls through as normal chat (never executes GM verb)
      gGm.drainQueue();
      gUsr.drainQueue();
      gUsr.send(PacketWriter.base(C2S_OP.GLOBAL_OR_COMMAND_CHAT, 2).str("/who"));
      const rChatPass = new PacketReader((await gGm.waitForOpcode(S2C_OP.CHAT_MESSAGE)).payload, 3);
      expect([rChatPass.u16(), rChatPass.str()]).toEqual([S2C_OP.CHAT_MESSAGE, `${usrChar.nick} : /who`]);

      // 2. GM sending "/who" via C2S 16 executes /who quietly -> S2C 49 only to GM
      gGm.drainQueue();
      gGm.send(PacketWriter.base(C2S_OP.GLOBAL_OR_COMMAND_CHAT, 2).str("/who"));
      const rWho = new PacketReader((await gGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT)).payload, 3);
      expect(rWho.u16()).toBe(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(rWho.str()).toContain("線上人數：");

      // 3. GM single-string C2S 337 "/rank <char> <flag> <level>" updates target + emits S2C 241
      gGm.drainQueue();
      gUsr.drainQueue();
      gGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str(`/rank ${usrChar.char_id} 6 33`).str(""));
      const r241 = new PacketReader((await gUsr.waitForOpcode(S2C_OP.LADDER_RANK_NOTICE)).payload, 3);
      expect([r241.u16(), r241.str(), r241.i32(), r241.i32(), r241.i32(), r241.i32()]).toEqual([
        S2C_OP.LADDER_RANK_NOTICE,
        usrChar.char_id,
        6,
        0,
        6,
        1,
      ]);
      expect(store.getCharacterBySn(usrChar.sn)?.level).toBe(33);

      // 4. GM split C2S 337 ("/grant", "<char> 4011 2 15") + C2S 22 ("/slotpct 1 175 網咖加成")
      gUsr.drainQueue();
      gGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/grant").str(`${usrChar.char_id} 4011 2 15`));
      await gUsr.waitForOpcode(S2C_OP.INVENTORY_INCREMENTAL_DELTA);
      expect(store.getInventory(usrChar.sn).some((it) => it.item_id === 4011)).toBe(true);
      // Out-of-range or non-decimal GM /grant input is refused with the usage line and grants nothing (no silent clamp).
      const totalQty4011 = () =>
        store
          .getInventory(usrChar.sn)
          .filter((it) => it.item_id === 4011)
          .reduce((sum, it) => sum + it.qty, 0);
      const qtyBeforeRefusedGrants = totalQty4011();
      // The valid grant above also sends S2C 49 to the GM; let it land before sampling replies.
      await Bun.sleep(30);
      gGm.drainQueue();
      for (const bad of [
        `${usrChar.char_id} 4011 1000 15`,
        `${usrChar.char_id} 4011 0 15`,
        `${usrChar.char_id} 4011 2 3651`,
        `${usrChar.char_id} 4011 2 -1`,
        `${usrChar.char_id} 4011 1e1 15`,
        `${usrChar.char_id} 4011x 2 15`,
      ]) {
        gGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/grant").str(bad));
        await Bun.sleep(30);
        const replies = gGm
          .drainQueue()
          .filter((f) => f.opcode === S2C_OP.SYSTEM_CHAT_TEXT)
          .map((f) => {
            const rr = new PacketReader(f.payload, 3);
            rr.u16();
            return rr.str();
          });
        expect(replies.length).toBe(1);
        expect(replies[0]!.startsWith("格式：/grant")).toBe(true);
      }
      expect(totalQty4011()).toBe(qtyBeforeRefusedGrants);

      gUsr.drainQueue();
      gGm.send(PacketWriter.base(C2S_OP.STAGE_CHAT, 2).u8(0).str("/slotpct 1 175 網咖加成"));
      const r264Chat = new PacketReader((await gUsr.waitForOpcode(S2C_OP.SLOT_PERCENT_264)).payload, 3);
      expect([r264Chat.u16(), r264Chat.u8(), r264Chat.u8(), r264Chat.str(), r264Chat.u8(), r264Chat.remaining]).toEqual([
        S2C_OP.SLOT_PERCENT_264,
        1,
        175,
        "網咖加成",
        0,
        0,
      ]);

      // 5. Admin HTTP GET /api/{players,sessions,rooms,reports} + POST /api/{slot_percent,notice_ids}
      for (const path of ["/api/players", "/api/sessions", "/api/rooms", "/api/reports"]) {
        const res = await fetch(`http://127.0.0.1:${ports.adminPort}${path}`);
        expect(res.status).toBe(200);
      }
      gUsr.drainQueue();
      for (const payload of [
        { target: usrChar.char_id, percent: 200 },
        { target: usrChar.char_id, slot: 2 },
      ]) {
        const missingSlotPercent = await fetch(`http://127.0.0.1:${ports.adminPort}/api/slot_percent`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        expect(missingSlotPercent.status).toBe(400);
      }
      const spRes = (await fetch(`http://127.0.0.1:${ports.adminPort}/api/slot_percent`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: usrChar.char_id, slot: 2, percent: 200, message: "雙倍經驗" }),
      }).then((r) => r.json())) as { ok: boolean; delivered: number };
      expect([spRes.ok, spRes.delivered]).toEqual([true, 1]);
      const r264Api = new PacketReader((await gUsr.waitForOpcode(S2C_OP.SLOT_PERCENT_264)).payload, 3);
      expect([r264Api.u16(), r264Api.u8(), r264Api.u8(), r264Api.str()]).toEqual([
        S2C_OP.SLOT_PERCENT_264,
        2,
        200,
        "雙倍經驗",
      ]);

      gUsr.drainQueue();
      const niRes = (await fetch(`http://127.0.0.1:${ports.adminPort}/api/notice_ids`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: usrChar.char_id, title: "獲獎名單", ids: ["p23User", "p23Gm"] }),
      }).then((r) => r.json())) as { ok: boolean; count: number };
      expect([niRes.ok, niRes.count]).toEqual([true, 2]);
      const r267 = new PacketReader((await gUsr.waitForOpcode(S2C_OP.NOTICE_STRING_LIST_267)).payload, 3);
      expect([r267.u16(), r267.u8(), r267.u32(), r267.str(), r267.str(), r267.str(), r267.remaining]).toEqual([
        S2C_OP.NOTICE_STRING_LIST_267,
        1,
        2,
        "獲獎名單",
        "p23User",
        "p23Gm",
        0,
      ]);

      // GM hackban rejects malformed/negative minutes without kicking or persisting a restriction.
      gGm.drainQueue();
      gUsr.drainQueue();
      gGm.send(PacketWriter.base(C2S_OP.GLOBAL_OR_COMMAND_CHAT, 2).str(`/hackban ${usrChar.char_id} -1`));
      const invalidHackban = new PacketReader((await gGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT)).payload, 3);
      expect(invalidHackban.u16()).toBe(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(invalidHackban.str()).toContain("外掛處置分鐘須為 0..5256000 的整數");
      expect(gUsr.closed).toBe(false);
      expect(store.getAccountByUsername("p23User")!.banned_until).toBe(0);

      // 6. GM chat "/hackban p23User 10" emits S2C 191 + S2C 17 and bans account
      gUsr.drainQueue();
      gGm.send(PacketWriter.base(C2S_OP.GLOBAL_OR_COMMAND_CHAT, 2).str(`/hackban ${usrChar.char_id} 10`));
      const r191 = new PacketReader((await gUsr.waitForOpcode(S2C_OP.MUTE_OR_REPORT_SLOT_ACK)).payload, 3);
      expect([r191.u16(), r191.u8(), r191.remaining]).toEqual([S2C_OP.MUTE_OR_REPORT_SLOT_ACK, 0, 0]);
      await gUsr.waitForOpcode(S2C_OP.FORCE_LOGOUT_OR_DISCONNECT);
      expect((store.getAccountByUsername("p23User")?.banned_until ?? 0) > Date.now()).toBe(true);
    } finally {
      gGm.close();
      gUsr.close();
    }
  });

  test("Pass 24: START_STATUS S2C 112(2/0), C2S 93 Random Map (sub_4DF2EC) & C2S 122 in-match GM commands", async () => {
    const ports = server.ports;
    const store = server.store;
    const gmAuth = store.authenticateOrRegister("p24Gm", "pw", true);
    const guestAuth = store.authenticateOrRegister("p24Guest", "pw", true);
    if (!gmAuth.ok || !guestAuth.ok) throw new Error("seed failed");
    store.setAccountAuthFlag("p24Gm", AUTH_FLAG_MASK.NORMAL | AUTH_FLAG_MASK.GM);
    const gmChar = gmAuth.characters[0]!;
    const guestChar = guestAuth.characters[0]!;

    const gGm = await SimClient.connect("127.0.0.1", ports.gamePort);
    const gGuest = await SimClient.connect("127.0.0.1", ports.gamePort);

    try {
      for (const [cli, info] of [
        [gGm, gmChar],
        [gGuest, guestChar],
      ] as const) {
        authorizeFixtureChannelEnter(ports.gamePort, [{ charId: info.char_id, charSn: info.sn }]);
        cli.send(
          PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
            .u8(1)
            .str(info.char_id)
            .u32(info.sn).u32(0)
            .u8(0)
            .u32(info.sn)
            .u32(0),
        );
        await cli.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
        cli.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));
      }

      // 1. Create room; unready guest causes S2C 112 ALL_MUST_READY (2)
      gGm.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).u8(1).str("p24Room").str("").u8(1).u8(1).u8(ROOM_MODE.NORMAL));
      const s79 = await gGm.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
      const r79 = new PacketReader(s79.payload, 3);
      expect(r79.u16()).toBe(S2C_OP.CREATE_ROOM_RESULT);
      expect(r79.u8()).toBe(0);
      const roomIdx = r79.u16();
      const roomSn = r79.u32();

      gGuest.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(roomIdx).u32(roomSn).u8(0).u8(1).u8(1));
      await gGuest.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);

      gGm.drainQueue();
      gGm.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      const r112Fail = new PacketReader((await gGm.waitForOpcode(S2C_OP.ROOM_START_STATUS)).payload, 3);
      expect([r112Fail.u16(), r112Fail.u8(), r112Fail.remaining]).toEqual([
        S2C_OP.ROOM_START_STATUS,
        START_STATUS.ALL_MUST_READY,
        0,
      ]);

      // 2. Guest readies up; host sends full CA.exe sub_4DF2EC C2S 93 with resolved random mapId (orig=999)
      gGuest.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1).u32(0));
      await gGm.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      gGm.drainQueue();
      gGuest.drainQueue();
      const expectedMapId = server.smartData.maps.length > 1 ? 1 : 302;
      const expectedMapName = server.smartData.maps[expectedMapId] ?? "Village10";
      gGm.send(
        PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2)
          .u32(expectedMapId)
          .u32(0)
          .u8(0)
          .u32(999),
      );
      const r112Ok = new PacketReader((await gGm.waitForOpcode(S2C_OP.ROOM_START_STATUS)).payload, 3);
      expect([r112Ok.u16(), r112Ok.u8(), r112Ok.remaining]).toEqual([
        S2C_OP.ROOM_START_STATUS,
        START_STATUS.STARTING,
        0,
      ]);
      const r113 = new PacketReader((await gGm.waitForOpcode(S2C_OP.GAME_START_MATCH)).payload, 3);
      expect(r113.u16()).toBe(S2C_OP.GAME_START_MATCH);
      r113.u32(); // roomKey
      expect([r113.u16(), r113.str()]).toEqual([expectedMapId, expectedMapName]);

      await gGm.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      await gGuest.waitForOpcode(S2C_OP.GAME_INIT_SYNC);

      // 3. In-match C2S 122 GAME_CHAT_BALLOON runs GM slash command silently (does NOT leak balloon to guest)
      const beforeLucci = store.getCharacterBySn(guestChar.sn)!.lucci;
      gGuest.drainQueue();
      gGm.drainQueue();
      gGm.send(PacketWriter.base(C2S_OP.GAME_CHAT_BALLOON, 2).u8(0).str(`/lucci ${guestChar.char_id} 777`));
      const gmNotice = new PacketReader((await gGm.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT)).payload, 3);
      expect(gmNotice.u16()).toBe(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(gmNotice.str()).toContain("777");
      expect(store.getCharacterBySn(guestChar.sn)!.lucci).toBe(beforeLucci + 777);

      // Normal C2S 122 message broadcasts S2C 21 to room guest; leaked /lucci command must NOT arrive on guest
      gGm.send(PacketWriter.base(C2S_OP.GAME_CHAT_BALLOON, 2).u8(0).str("hi in game"));
      const r21 = new PacketReader((await gGuest.waitForOpcode(S2C_OP.CHAT_MESSAGE)).payload, 3);
      expect(r21.u16()).toBe(S2C_OP.CHAT_MESSAGE);
      expect(r21.str()).toContain("hi in game");

      // An invalid C2S 122 sender slot must not be attributed to the active/primary character.
      gGm.drainQueue();
      gGuest.drainQueue();
      gGm.send(PacketWriter.base(C2S_OP.GAME_CHAT_BALLOON, 2).u8(0xff).str("invalid sender slot"));
      await Bun.sleep(25);
      expect(gGuest.drainQueue().some((frame) => frame.opcode === S2C_OP.CHAT_MESSAGE)).toBe(false);
    } finally {
      gGm.close();
      gGuest.close();
    }
  });

  test("Pass 25: MannerFlag C2S 75->S2C 153, Joiner S2C 107/109 Sync, 2P Couple Slots, Multi-Socket GM Sync & 2P Hackban", async () => {
    const { store, ports } = server;
    const prevDelay = server.rooms.matchReturnDelayMs;
    server.rooms.matchReturnDelayMs = 20;

    const gmChar = store.createAccountWithCharacter("p25gm", "pw", "P25GM").characters[0]!;
    store.setAccountAuthFlag("p25gm", AUTH_FLAG_MASK.NORMAL | AUTH_FLAG_MASK.GM);
    const soloChar = store.createAccountWithCharacter("p25solo", "pw", "P25Solo").characters[0]!;
    const { account: p2Acc, characters: p2Chars } = store.createAccountWithCharacter("p25two", "pw", "P25Main");
    const p2Main = p2Chars[0]!;
    const p2Comp = store.ensureSecondaryChar(p2Acc.id)!;
    const { account: p2ApiAcc, characters: p2ApiChars } = store.createAccountWithCharacter("p25api", "pw", "P25ApiM");
    const p2ApiMain = p2ApiChars[0]!;
    const p2ApiComp = store.ensureSecondaryChar(p2ApiAcc.id)!;

    const cGm = await SimClient.connect("127.0.0.1", ports.gamePort);
    const cSolo = await SimClient.connect("127.0.0.1", ports.gamePort);
    const c2p = await SimClient.connect("127.0.0.1", ports.gamePort);
    const c2pApi = await SimClient.connect("127.0.0.1", ports.gamePort);
    let shopSock: SimClient | null = null;
    try {
      authorizeFixtureChannelEnter(ports.gamePort, [{ charId: gmChar.char_id, charSn: gmChar.sn }]);
      cGm.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(gmChar.char_id)
          .u32(gmChar.sn).u32(0)
          .u8(0)
          .u32(gmChar.sn)
          .u32(0),
      );
      await cGm.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      cGm.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));

      authorizeFixtureChannelEnter(ports.gamePort, [{ charId: soloChar.char_id, charSn: soloChar.sn }]);
      cSolo.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(soloChar.char_id)
          .u32(soloChar.sn).u32(0)
          .u8(0)
          .u32(soloChar.sn)
          .u32(0),
      );
      await cSolo.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      cSolo.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));

      authorizeFixtureChannelEnter(ports.gamePort, [
        { charId: p2Main.char_id, charSn: p2Main.sn },
        { charId: p2Comp.char_id, charSn: p2Comp.sn },
      ]);
      c2p.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(2)
          .str(p2Main.char_id)
          .u32(p2Main.sn).u32(0)
          .str(p2Comp.char_id)
          .u32(p2Comp.sn).u32(0)
          .u8(0)
          .u32(p2Main.sn)
          .u32(0),
      );
      await c2p.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      c2p.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));

      authorizeFixtureChannelEnter(ports.gamePort, [
        { charId: p2ApiMain.char_id, charSn: p2ApiMain.sn },
        { charId: p2ApiComp.char_id, charSn: p2ApiComp.sn },
      ]);
      c2pApi.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(2)
          .str(p2ApiMain.char_id)
          .u32(p2ApiMain.sn).u32(0)
          .str(p2ApiComp.char_id)
          .u32(p2ApiComp.sn).u32(0)
          .u8(0)
          .u32(p2ApiMain.sn)
          .u32(0),
      );
      await c2pApi.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      c2pApi.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));

      // 1. C2S 75 sub_4CD379 mannerFlag=1 + closed slot 7 + map/ruleFlags -> joiner receives S2C 107 & S2C 109, S2C 153 keeps mannerFlag=1
      cGm.drainQueue();
      cGm.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2)
          .str("MannerSyncRoom")
          .str("")
          .u8(1)
          .u8(1)
          .u8(1)
          .u8(ROOM_MODE.NORMAL)
          .u32(0),
      );
      const r79 = new PacketReader((await cGm.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      expect([r79.u16(), r79.u8()]).toEqual([S2C_OP.CREATE_ROOM_RESULT, 0]);
      const roomIdx = r79.u16();
      const roomSn = r79.u32();

      cGm.send(PacketWriter.base(C2S_OP.TOGGLE_SLOT_OPEN_MASK, 2).u8((7 << 4) | 1));
      await cGm.waitForOpcode(S2C_OP.ROOM_SLOT_OPEN_MASK);
      cGm.send(PacketWriter.base(C2S_OP.CHANGE_ROOM_MAP, 2).u16(1).u32(7));
      await cGm.waitForOpcode(S2C_OP.ROOM_MAP_CHANGE);

      cSolo.drainQueue();
      cSolo.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(roomIdx).u32(roomSn).u8(0).u8(1).u8(1));
      await cSolo.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      const s107Join = new PacketReader((await cSolo.waitForOpcode(S2C_OP.ROOM_SLOT_OPEN_MASK)).payload, 3);
      expect([s107Join.u16(), s107Join.u8()]).toEqual([
        S2C_OP.ROOM_SLOT_OPEN_MASK,
        (7 << 4) | SLOT_MASK_CLOSED.CLOSED,
      ]);
      const s109Join = new PacketReader((await cSolo.waitForOpcode(S2C_OP.ROOM_MAP_CHANGE)).payload, 3);
      expect([s109Join.u16(), s109Join.u16(), s109Join.u32()]).toEqual([S2C_OP.ROOM_MAP_CHANGE, 1, 7]);

      cSolo.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1).u32(0));
      await cGm.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      cGm.drainQueue();
      cSolo.drainQueue();
      cGm.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await cGm.waitForOpcode(S2C_OP.GAME_START_MATCH);
      sendPlayerElimination(cSolo, 1);
      const r153 = new PacketReader((await cGm.waitForOpcode(S2C_OP.GAME_RETURN_TO_ROOM)).payload, 3);
      expect([r153.u16(), r153.u8(), r153.u8(), r153.remaining]).toEqual([S2C_OP.GAME_RETURN_TO_ROOM, 0, 1, 0]);
      cSolo.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await cGm.waitForOpcode(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC);
      cGm.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await Bun.sleep(20);

      // 2. 2P Couple proposal & divorce use exact localSlot=1 + FIND_USER C2S 68 locates 2P companion
      c2p.drainQueue();
      cSolo.drainQueue();
      cSolo.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSE, 2).u8(0).str(p2Comp.char_id).str("2P告白"));
      const r251 = new PacketReader((await c2p.waitForOpcode(S2C_OP.COUPLE_PROPOSAL_RECEIVED)).payload, 3);
      expect([r251.u16(), r251.u8(), r251.str(), r251.str(), r251.u8()]).toEqual([
        S2C_OP.COUPLE_PROPOSAL_RECEIVED,
        1,
        soloChar.char_id,
        "2P告白",
        1,
      ]);

      // C2S 305 accepts only native actions 0/1; invalid actions must not implicitly accept.
      c2p.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSAL_REPLY, 2).u8(1).u8(2));
      c2p.send(PacketWriter.base(C2S_OP.COUPLE_PAGE_SYNC_ACK, 2));
      await c2p.waitForOpcode(S2C_OP.COUPLE_STATE_SYNC); // proves the invalid reply was processed first
      expect(store.getCouple(p2Main.sn)).toBeNull();
      expect(store.getCouple(p2Comp.sn)).toBeNull();

      // A reply for slot 0 must not retarget a proposal addressed to local slot 1.
      c2p.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSAL_REPLY, 2).u8(0).u8(COUPLE_REPLY_ACTION.ACCEPT));
      c2p.send(PacketWriter.base(C2S_OP.COUPLE_PAGE_SYNC_ACK, 2));
      await c2p.waitForOpcode(S2C_OP.COUPLE_STATE_SYNC); // preserves order without a timing-only assertion
      expect(store.getCouple(p2Main.sn)).toBeNull();
      expect(store.getCouple(p2Comp.sn)).toBeNull();
      c2p.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSAL_REPLY, 2).u8(1).u8(COUPLE_REPLY_ACTION.ACCEPT));
      const r252 = new PacketReader((await cSolo.waitForOpcode(S2C_OP.COUPLE_RESULT)).payload, 3);
      expect([r252.u16(), r252.u8(), r252.u8(), r252.str()]).toEqual([
        S2C_OP.COUPLE_RESULT,
        0,
        12,
        p2Comp.char_id,
      ]);
      expect(store.getCouple(p2Main.sn)).toBeNull();
      expect(store.getCouple(p2Comp.sn)?.partner_sn).toBe(soloChar.sn);

      cSolo.drainQueue();
      cSolo.send(PacketWriter.base(C2S_OP.FIND_USER, 2).str(p2Comp.char_id));
      const r71 = new PacketReader((await cSolo.waitForOpcode(S2C_OP.FIND_USER_RESULT)).payload, 3);
      expect([r71.u16(), r71.u8(), r71.str(), r71.u8()]).toEqual([
        S2C_OP.FIND_USER_RESULT,
        1,
        p2Comp.char_id,
        FIND_USER_SERVER_KIND.CHANNEL,
      ]);

      c2p.drainQueue();
      cSolo.send(PacketWriter.base(C2S_OP.COUPLE_DIVORCE, 2).u8(0));
      const r254 = new PacketReader((await c2p.waitForOpcode(S2C_OP.COUPLE_DIVORCE_NOTICE)).payload, 3);
      expect([r254.u16(), r254.u8(), r254.remaining]).toEqual([S2C_OP.COUPLE_DIVORCE_NOTICE, 1, 0]);

      // 3. Dedicated Shop + Channel multi-socket sync on GM /cash, /lucci, /grant & 2P /hackban + /api/hackban
      c2p.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0));
      const r48 = new PacketReader((await c2p.waitForOpcode(S2C_OP.SHOP_REDIRECT)).payload, 3);
      r48.u16();
      r48.u8();
      r48.u8();
      const shopTok = r48.u32();
      r48.u32();
      const shopPort = r48.u16();
      shopSock = await SimClient.connectShop("127.0.0.1", shopPort);
      shopSock.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(2)
          .u8(2)
          .str(p2Main.char_id)
          .u32(p2Main.sn)
          .str(p2Comp.char_id)
          .u32(p2Comp.sn)
          .u8(0)
          .u32(shopTok),
      );
      await shopSock.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      await shopSock.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);

      c2p.drainQueue();
      shopSock.drainQueue();
      const baseCash = p2Acc.cash;
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str(`/cash ${p2Comp.char_id} 500`).str(""));
      const r198Chan = new PacketReader((await c2p.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE)).payload, 3);
      const r198Shop = new PacketReader((await shopSock.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE)).payload, 3);
      expect(r198Chan.u16()).toBe(S2C_OP.CASH_BALANCE_UPDATE);
      expect(r198Chan.u32()).toBe(baseCash + 500);
      expect(r198Shop.u16()).toBe(S2C_OP.CASH_BALANCE_UPDATE);
      expect(r198Shop.u32()).toBe(baseCash + 500);

      c2p.drainQueue();
      const baseLucci1p = p2Main.lucci;
      const baseLucci = p2Comp.lucci;
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str(`/lucci ${p2Comp.char_id} 300`).str(""));
      const s19Chan = await c2p.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      expect(c2p.drainQueue().some((f) => f.opcode === S2C_OP.LUCCI_DELTA_SYNC)).toBe(false);
      const r19Lucci = new PacketReader(s19Chan.payload, 3);
      expect([r19Lucci.u16(), r19Lucci.u8()]).toEqual([S2C_OP.CHARACTER_INFO_SYNC, 2]);
      expect(store.getCharacterBySn(p2Comp.sn)!.lucci).toBe(baseLucci + 300);
      expect(store.getCharacterBySn(p2Main.sn)!.lucci).toBe(baseLucci1p);

      c2p.drainQueue();
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str(`/lucci ${p2Main.char_id} 150`).str(""));
      const r211Chan = new PacketReader((await c2p.waitForOpcode(S2C_OP.LUCCI_DELTA_SYNC)).payload, 3);
      expect([
        r211Chan.u16(),
        r211Chan.u32(),
        r211Chan.u8(),
        r211Chan.u32(),
        r211Chan.u8(),
        r211Chan.remaining,
      ]).toEqual([S2C_OP.LUCCI_DELTA_SYNC, baseLucci1p, 0, baseLucci1p + 150, 0, 0]);

      c2p.drainQueue();
      shopSock.drainQueue();
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str(`/grant ${p2Comp.char_id} 4012 1 10`).str(""));
      await c2p.waitForOpcode(S2C_OP.INVENTORY_INCREMENTAL_DELTA);
      await shopSock.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(store.getInventory(p2Comp.sn).some((it) => it.item_id === 4012)).toBe(true);

      c2p.drainQueue();
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str(`/hackban ${p2Comp.char_id} 5`).str(""));
      const r191Gm = new PacketReader((await c2p.waitForOpcode(S2C_OP.MUTE_OR_REPORT_SLOT_ACK)).payload, 3);
      expect([r191Gm.u16(), r191Gm.u8(), r191Gm.remaining]).toEqual([S2C_OP.MUTE_OR_REPORT_SLOT_ACK, 1, 0]);
      await c2p.waitForOpcode(S2C_OP.FORCE_LOGOUT_OR_DISCONNECT);

      c2pApi.drainQueue();
      const hbRes = (await fetch(`http://127.0.0.1:${ports.adminPort}/api/hackban`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: p2ApiComp.char_id, minutes: 5 }),
      }).then((r) => r.json())) as { ok: boolean; kicked: number };
      expect([hbRes.ok, hbRes.kicked]).toEqual([true, 1]);
      const r191Api = new PacketReader((await c2pApi.waitForOpcode(S2C_OP.MUTE_OR_REPORT_SLOT_ACK)).payload, 3);
      expect([r191Api.u16(), r191Api.u8(), r191Api.remaining]).toEqual([S2C_OP.MUTE_OR_REPORT_SLOT_ACK, 1, 0]);
      await c2pApi.waitForOpcode(S2C_OP.FORCE_LOGOUT_OR_DISCONNECT);
    } finally {
      server.rooms.matchReturnDelayMs = prevDelay;
      shopSock?.close();
      cGm.close();
      cSolo.close();
      c2p.close();
      c2pApi.close();
    }
  });

  test("Pass 26: Multi-socket /mute, /unmute, /rank, /kickoff, Report, Cross-socket Gift S2C 246 + Coupon, Shop->Room Sync & 2P Host Promotion", async () => {
    const { store, ports } = server;
    const loginUserToGame = async (chars: Array<{ charId: string; sn: number }>): Promise<SimClient> => {
      const gCli = await SimClient.connect("127.0.0.1", ports.gamePort);
      authorizeFixtureChannelEnter(ports.gamePort, chars.map((ch) => ({ charId: ch.charId, charSn: ch.sn })));
      const w6 = PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2).u8(chars.length);
      for (const ch of chars) w6.str(ch.charId).u32(ch.sn).u32(0);
      w6.u8(0).u32(chars[0]!.sn).u32(0);
      gCli.send(w6);
      await gCli.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      gCli.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));
      return gCli;
    };

    const openDedicatedShop = async (
      gCli: SimClient,
      chars: Array<{ charId: string; sn: number }>,
    ): Promise<SimClient> => {
      gCli.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0));
      const r48 = new PacketReader((await gCli.waitForOpcode(S2C_OP.SHOP_REDIRECT)).payload, 3);
      r48.u16();
      r48.u8();
      r48.u8();
      const shopTok = r48.u32();
      r48.u32();
      const shopPort = r48.u16();
      const sCli = await SimClient.connectShop("127.0.0.1", shopPort);
      const w38 = PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2).u8(2).u8(chars.length);
      for (const ch of chars) w38.str(ch.charId).u32(ch.sn);
      w38.u8(0).u32(shopTok);
      sCli.send(w38);
      await sCli.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      await sCli.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
      return sCli;
    };

    const gmChar = store.createAccountWithCharacter("p26gm", "pw", "P26GM").characters[0]!;
    store.setAccountAuthFlag("p26gm", 0x80);

    const tgtRes = store.createAccountWithCharacter("p26t", "pw", "P26T1");
    const tgt1 = tgtRes.characters[0]!;
    const tgt2 = store.ensureSecondaryChar(tgtRes.account.id)!;

    const sndChar = store.createAccountWithCharacter("p26snd", "pw", "P26Snd").characters[0]!;
    const rcpChar = store.createAccountWithCharacter("p26rcp", "pw", "P26Rcp").characters[0]!;

    const obsChar = store.createAccountWithCharacter("p26obs", "pw", "P26Obs").characters[0]!;
    const h2pChar = store.createAccountWithCharacter("p26h2p", "pw", "P26H2p").characters[0]!;

    const cGm = await loginUserToGame([{ charId: gmChar.char_id, sn: gmChar.sn }]);
    const cTgt = await loginUserToGame([
      { charId: tgt1.char_id, sn: tgt1.sn },
      { charId: tgt2.char_id, sn: tgt2.sn },
    ]);
    const sTgt = await openDedicatedShop(cTgt, [
      { charId: tgt1.char_id, sn: tgt1.sn },
      { charId: tgt2.char_id, sn: tgt2.sn },
    ]);

    const cSnd = await loginUserToGame([{ charId: sndChar.char_id, sn: sndChar.sn }]);
    const cRcp = await loginUserToGame([{ charId: rcpChar.char_id, sn: rcpChar.sn }]);
    const sRcp = await openDedicatedShop(cRcp, [{ charId: rcpChar.char_id, sn: rcpChar.sn }]);
    let sSnd: SimClient | null = null;
    let cH2p: SimClient | null = null;
    let cObs: SimClient | null = null;

    try {
      // 1. Multi-socket /mute, /unmute, REPORT_PLAYER CHAT_MUTE, /rank & 2P /kickoff
      cTgt.drainQueue();
      sTgt.drainQueue();
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str(`/mute ${tgt1.char_id} 2`).str(""));
      await cTgt.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await sTgt.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      const r185Ch = new PacketReader((await cTgt.waitForOpcode(S2C_OP.EVENT_QUEST_POPUP)).payload, 3);
      const r185Sh = new PacketReader((await sTgt.waitForOpcode(S2C_OP.EVENT_QUEST_POPUP)).payload, 3);
      expect([r185Ch.u16(), r185Ch.u16(), r185Ch.u8()]).toEqual([S2C_OP.EVENT_QUEST_POPUP, 1, 2]);
      expect([r185Sh.u16(), r185Sh.u16(), r185Sh.u8()]).toEqual([S2C_OP.EVENT_QUEST_POPUP, 1, 2]);

      cTgt.drainQueue();
      sTgt.drainQueue();
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str(`/unmute ${tgt1.char_id}`).str(""));
      await cTgt.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await sTgt.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);

      cTgt.drainQueue();
      sTgt.drainQueue();
      cGm.send(PacketWriter.base(C2S_OP.REPORT_PLAYER, 2).str(tgt1.char_id).u16(1021).u8(3).str("廣播刷頻"));
      await cTgt.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await sTgt.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      const repCh = new PacketReader((await cTgt.waitForOpcode(S2C_OP.EVENT_QUEST_POPUP)).payload, 3);
      const repSh = new PacketReader((await sTgt.waitForOpcode(S2C_OP.EVENT_QUEST_POPUP)).payload, 3);
      expect([repCh.u16(), repCh.u16(), repCh.u8()]).toEqual([S2C_OP.EVENT_QUEST_POPUP, 1, 3]);
      expect([repSh.u16(), repSh.u16(), repSh.u8()]).toEqual([S2C_OP.EVENT_QUEST_POPUP, 1, 3]);

      cTgt.drainQueue();
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str(`/rank ${tgt2.char_id} 5 25`).str(""));
      const r241 = new PacketReader((await cTgt.waitForOpcode(S2C_OP.LADDER_RANK_NOTICE)).payload, 3);
      expect([r241.u16(), r241.str(), r241.i32()]).toEqual([S2C_OP.LADDER_RANK_NOTICE, tgt2.char_id, 5]);
      expect(store.getCharacterBySn(tgt2.sn)!.level).toBe(25);

      cTgt.drainQueue();
      sTgt.drainQueue();
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str(`/kickoff ${tgt2.char_id}`).str(""));
      await cTgt.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await sTgt.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await cTgt.waitForOpcode(S2C_OP.FORCE_LOGOUT_OR_DISCONNECT);
      await sTgt.waitForOpcode(S2C_OP.FORCE_LOGOUT_OR_DISCONNECT);

      // 2. Cross-socket Shop Gift (S2C 194 on both channel+shop + S2C 246 new-mail flag) & Coupon Gift
      cRcp.drainQueue();
      sRcp.drainQueue();
      cSnd.send(PacketWriter.base(C2S_OP.SHOP_GIFT_OR_PRESENT_ITEM, 2).u32(2001).str(rcpChar.char_id).str("雙線禮").u8(1));
      await cSnd.waitForOpcode(S2C_OP.SHOP_PRESENT_RESULT);
      await cRcp.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      await sRcp.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      const r246 = new PacketReader((await cRcp.waitForOpcode(S2C_OP.MESSENGER_FLAG_246)).payload, 3);
      expect([r246.u16(), r246.u8(), r246.remaining]).toEqual([S2C_OP.MESSENGER_FLAG_246, 1, 0]);

      store.createCoupon({
        code: "P26GIFT",
        reward_item_id: 2002,
        reward_lucci: 100,
        reward_cash: 25,
        max_uses: 5,
        expires_at_ms: Date.now() + 60_000,
      });
      cRcp.drainQueue();
      sRcp.drainQueue();
      cSnd.send(PacketWriter.base(C2S_OP.REDEEM_COUPON, 2).str("P26GIFT").str(rcpChar.char_id));
      await cSnd.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
      await cRcp.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      await sRcp.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      await cRcp.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
      await sRcp.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);

      // 3. Dedicated-shop return directly to PREPARE room (`C2S 317` -> `S2C 99(12)` -> `C2S 82`) pushes S2C 194 + S2C 198
      cSnd.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2)
          .str("P26ShopRet")
          .str("")
          .u8(0)
          .u8(1)
          .u8(sndChar.char_type)
          .u8(ROOM_MODE.NORMAL)
          .u32(0),
      );
      const r79Snd = new PacketReader((await cSnd.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      expect([r79Snd.u16(), r79Snd.u8()]).toEqual([S2C_OP.CREATE_ROOM_RESULT, 0]);
      const retIdx = r79Snd.u16();
      const retSn = r79Snd.u32();
      sSnd = await openDedicatedShop(cSnd, [{ charId: sndChar.char_id, sn: sndChar.sn }]);
      const cashPreBuy = store.getAccountById(sndChar.account_id)!.cash;
      sSnd.drainQueue();
      sSnd.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(2003).u32(0));
      await sSnd.waitForOpcode(S2C_OP.SHOP_BUY_RESULT);
      await sSnd.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
      const cashPostBuy = store.getAccountById(sndChar.account_id)!.cash;
      expect(cashPostBuy).toBeLessThan(cashPreBuy);

      cSnd.drainQueue();
      sSnd.send(PacketWriter.base(C2S_OP.LEAVE_SHOP, 2).u8(0));
      await sSnd.waitForOpcode(S2C_OP.STAGE_REDIRECT);
      cSnd.send(PacketWriter.base(C2S_OP.RETURN_FROM_SHOP_OR_MARKET, 2).u16(retIdx).u32(retSn));
      await cSnd.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);
      await cSnd.waitForOpcode(S2C_OP.ROOM_TITLE_CHANGE);
      await cSnd.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      const r198Ret = new PacketReader((await cSnd.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE)).payload, 3);
      expect([r198Ret.u16(), r198Ret.u32()]).toEqual([S2C_OP.CASH_BALANCE_UPDATE, cashPostBuy]);

      // 4. Live 2P host promotion when room host leaves via C2S 78
      cSnd.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await Bun.sleep(20);
      expect(server.rooms.getRoom(retSn)).toBeUndefined();

      cH2p = await loginUserToGame([{ charId: h2pChar.char_id, sn: h2pChar.sn }]);
      cObs = await loginUserToGame([{ charId: obsChar.char_id, sn: obsChar.sn }]);

      cH2p.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2)
          .str("P26Promo")
          .str("")
          .u8(0)
          .u8(1)
          .u8(h2pChar.char_type)
          .u8(ROOM_MODE.NORMAL)
          .u32(0),
      );
      const r79Promo = new PacketReader((await cH2p.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      expect([r79Promo.u16(), r79Promo.u8()]).toEqual([S2C_OP.CREATE_ROOM_RESULT, 0]);
      const promoIdx = r79Promo.u16();
      const promoRoomSn = r79Promo.u32();
      const promoRoom = server.rooms.getRoom(promoRoomSn)!;

      const g2pRes = store.createAccountWithCharacter("p26g2p", "pw", "P26G2A");
      const g2p1 = g2pRes.characters[0]!;
      const g2p2 = store.ensureSecondaryChar(g2pRes.account.id)!;
      const cG2p = await loginUserToGame([
        { charId: g2p1.char_id, sn: g2p1.sn },
        { charId: g2p2.char_id, sn: g2p2.sn },
      ]);
      try {
        cG2p.send(
          PacketWriter.base(C2S_OP.JOIN_ROOM, 2)
            .u16(promoIdx)
            .u32(promoRoomSn)
            .u8(0)
            .u8(2)
            .u8(g2p1.char_type)
            .u8(g2p2.char_type),
        );
        await cG2p.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);

        cObs.send(
          PacketWriter.base(C2S_OP.JOIN_ROOM, 2)
            .u16(promoIdx)
            .u32(promoRoomSn)
            .u8(0)
            .u8(1)
            .u8(obsChar.char_type),
        );
        await cObs.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);

        cObs.drainQueue();
        cH2p.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
        const avA = new PacketReader((await cObs.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR)).payload, 3);
        const avB = new PacketReader((await cObs.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR)).payload, 3);
        avA.u16();
        avB.u16();
        const sA = avA.u8();
        const fA = avA.buffer(3)[0]!;
        const sB = avB.u8();
        const fB = avB.buffer(3)[0]!;
        expect([sA, fA & 0x07]).toEqual([1, 0x02]);
        expect([sB, fB & 0x07]).toEqual([2, 0x04]);
        expect(promoRoom.slots[1]!.ready).toBe(true);
        expect(promoRoom.slots[2]!.ready).toBe(true);
      } finally {
        cG2p.close();
      }
    } finally {
      sSnd?.close();
      sTgt.close();
      sRcp.close();
      cGm.close();
      cTgt.close();
      cSnd.close();
      cRcp.close();
      cH2p?.close();
      cObs?.close();
    }
  });

  test("Pass 27: Two-account 2P login/shop, C2S 329 current payer behavior, SaveFxItem sync, mute & UDP relay", async () => {
    const { store, smartData, ports } = server;

    const accA = store.createAccountWithCharacter("p27a", "pwA", "P27CharA");
    const accB = store.createAccountWithCharacter("p27b", "pwB", "P27CharB");
    const charA = accA.characters[0]!;
    const charB = accB.characters[0]!;
    const itemB = store.grantItemToChar(charB.sn, 2001, 1, 30)!;

    const gmChar = store.createAccountWithCharacter("p27gm", "pw", "P27GM").characters[0]!;
    store.setAccountAuthFlag("p27gm", 0x80);
    const peerChar = store.createAccountWithCharacter("p27peer", "pw", "P27Peer").characters[0]!;

    let login1: SimClient | null = null;
    let login2: SimClient | null = null;
    let cDual: SimClient | null = null;
    let sDual: SimClient | null = null;
    let cGm: SimClient | null = null;
    let cPeer: SimClient | null = null;
    let udpDual: Bun.udp.Socket<"buffer"> | null = null;
    let udpPeer: Bun.udp.Socket<"buffer"> | null = null;

    try {
      // 1. Two-account 2P login rejects bad secondary password and succeeds with [P27CharA, P27CharB]
      login1 = await SimClient.connect("127.0.0.1", ports.loginPort);
      login1.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(2)
          .encStr("p27a", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("pwA", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .encStr("p27b", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("wrongPwB", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .buffer(new Uint8Array(16))
          .u32(0),
      );
      const bad4 = new PacketReader((await login1.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([bad4.u16(), bad4.u8()]).toEqual([S2C_OP.LOGIN_RESULT, 1]);

      login1.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(2)
          .encStr("p27a", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("pwA", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .encStr("p27b", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("pwB", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .buffer(new Uint8Array(16))
          .u32(0),
      );
      const ok4 = await login1.waitForOpcode(S2C_OP.LOGIN_RESULT);
      const loginChars = parseS2C4Success(ok4);
      expect(loginChars.map((c) => c.charId)).toEqual([charA.char_id, charB.char_id]);

      login1.send(PacketWriter.base(C2S_OP.SELECT_CHANNEL_SERVER, 2).u8(10).u32(0));
      const r7 = new PacketReader((await login1.waitForOpcode(S2C_OP.CHANNEL_REDIRECT)).payload, 3);
      r7.u16();
      expect(r7.u8()).toBe(3); // status=3 -> ok branch in sub_56C0C8
      r7.u8();
      r7.u32();
      r7.u32();
      const gamePort = r7.u16();

      cDual = await SimClient.connect("127.0.0.1", gamePort);
      cDual.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(2)
          .str(charA.char_id)
          .u32(charA.sn).u32(0)
          .str(charB.char_id)
          .u32(charB.sn).u32(0)
          .u8(0)
          .u32(charA.sn)
          .u32(0),
      );
      const s19Dual = new PacketReader((await cDual.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).payload, 3);
      expect([s19Dual.u16(), s19Dual.u8()]).toEqual([S2C_OP.CHARACTER_INFO_SYNC, 2]);
      await cDual.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      cDual.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));

      // Dedicated Shop auth keeps both distinct-account localChars, handles 2P SaveFxItem (C2S 288) & C2S 274 sync
      cDual.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0));
      const r48 = new PacketReader((await cDual.waitForOpcode(S2C_OP.SHOP_REDIRECT)).payload, 3);
      r48.u16();
      r48.u8();
      r48.u8();
      const shopTok = r48.u32();
      r48.u32();
      const shopPort = r48.u16();

      sDual = await SimClient.connectShop("127.0.0.1", shopPort);
      sDual.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(2)
          .u8(2)
          .str(charA.char_id)
          .u32(charA.sn)
          .str(charB.char_id)
          .u32(charB.sn)
          .u8(1)
          .u32(shopTok),
      );
      const s19Shop = new PacketReader((await sDual.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).payload, 3);
      expect([s19Shop.u16(), s19Shop.u8()]).toEqual([S2C_OP.CHARACTER_INFO_SYNC, 2]);
      await sDual.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      await sDual.waitForOpcode(S2C_OP.SHOP_CATALOG_FXSTOCK);
      await sDual.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);

      // The authorized secondary account's character remains the inventory sender; cash is charged to primary account A.
      const payerCashBeforeGift = store.getAccountById(accA.account.id)!.cash;
      const senderLucciBeforeGift = store.getCharacterBySn(charB.sn)!.lucci;
      const recipientItemCountBefore = store.getInventory(peerChar.sn).length;
      sDual.send(
        PacketWriter.base(C2S_OP.SHOP_GIFT_OR_PRESENT_ITEM, 2)
          .u32(2003)
          .str(peerChar.char_id)
          .str("2P gift payer check")
          .u8(1),
      );
      const giftResult = new PacketReader((await sDual.waitForOpcode(S2C_OP.SHOP_PRESENT_RESULT)).payload, 3);
      giftResult.u16();
      expect(giftResult.str()).toBe("2P gift payer check");
      expect(giftResult.u32()).toBe(2003);
      giftResult.oleDate();
      expect(giftResult.u8()).toBe(0);
      giftResult.oleDate();
      expect(giftResult.remaining).toBe(0);
      await sDual.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
      expect(store.getAccountById(accA.account.id)!.cash).toBe(payerCashBeforeGift - 100);
      expect(store.getCharacterBySn(charB.sn)!.lucci).toBe(senderLucciBeforeGift);
      expect(store.getInventory(peerChar.sn)).toHaveLength(recipientItemCountBefore + 1);
      expect(store.getMemos(peerChar.char_id).some((memo) => memo.body.includes("2P gift payer check"))).toBe(true);

      // C2S 329 carries only local slot + amount. This records current server routing, not an official payer/rate rule:
      // primary account A pays, while the selected secondary account B character receives the Lucci at the current 100:1 rate.
      const cashABeforeExchange = store.getAccountById(accA.account.id)!.cash;
      const cashBBeforeExchange = store.getAccountById(accB.account.id)!.cash;
      const lucciABeforeExchange = store.getCharacterBySn(charA.sn)!.lucci;
      const lucciBBeforeExchange = store.getCharacterBySn(charB.sn)!.lucci;
      cDual.drainQueue();
      sDual.drainQueue();
      sDual.send(PacketWriter.base(C2S_OP.EXCHANGE_CASH_TO_LUCCI, 2).u8(1).u32(3));
      const r198Exchange = new PacketReader((await sDual.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE)).payload, 3);
      expect([r198Exchange.u16(), r198Exchange.u32(), r198Exchange.u8(), r198Exchange.remaining]).toEqual([
        S2C_OP.CASH_BALANCE_UPDATE,
        cashABeforeExchange - 3,
        0,
        0,
      ]);
      const r276Exchange = new PacketReader((await sDual.waitForOpcode(S2C_OP.EXCHANGE_LUCCI_RESULT)).payload, 3);
      expect([r276Exchange.u16(), r276Exchange.u16(), r276Exchange.u32(), r276Exchange.u32(), r276Exchange.remaining]).toEqual([
        S2C_OP.EXCHANGE_LUCCI_RESULT,
        0,
        lucciBBeforeExchange + 300,
        0,
        0,
      ]);
      expect(store.getAccountById(accA.account.id)!.cash).toBe(cashABeforeExchange - 3);
      expect(store.getAccountById(accB.account.id)!.cash).toBe(cashBBeforeExchange);
      expect(store.getCharacterBySn(charA.sn)!.lucci).toBe(lucciABeforeExchange);
      expect(store.getCharacterBySn(charB.sn)!.lucci).toBe(lucciBBeforeExchange + 300);
      const channelCharsAfterExchange = parseS2C19Chars(await cDual.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC));
      expect(channelCharsAfterExchange.find((entry) => entry.nick === charB.nick)?.lucci).toBe(lucciBBeforeExchange + 300);

      sDual.drainQueue();
      sDual.send(PacketWriter.base(C2S_OP.SHOP_CART_CHECKOUT_SAVE_FXITEM, 2).u32(0).u32(1).u32(itemB.sn).u32(1).u32(0));
      await sDual.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(sDual.drainQueue().some((f) => f.opcode === S2C_OP.COUPON_OR_BOX_RESULT)).toBe(false);

      sDual.send(PacketWriter.base(C2S_OP.MY_PAGE_AVATAR_OR_GUILD_REQ, 2).u8(1).u8(4));
      await Bun.sleep(25);
      expect(store.getCharacterBySn(charB.sn)!.char_type).toBe(4);

      // 2. GM /mute on 2P partner account P27CharB notifies session & blocks chat; /unmute restores
      const gmTok = await performFullLogin(ports.loginPort, "p27gm", "pw", 1);
      cGm = await SimClient.connect("127.0.0.1", gmTok.gamePort);
      cGm.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2).u8(1).str(gmChar.char_id).u32(gmChar.sn).u32(0).u8(0).u32(gmChar.sn).u32(0),
      );
      await cGm.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      cGm.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));

      const peerTok = await performFullLogin(ports.loginPort, "p27peer", "pw", 1);
      cPeer = await SimClient.connect("127.0.0.1", peerTok.gamePort);
      cPeer.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(peerChar.char_id)
          .u32(peerChar.sn).u32(0)
          .u8(0)
          .u32(peerChar.sn)
          .u32(0),
      );
      await cPeer.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      cPeer.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));

      cDual.drainQueue();
      sDual.drainQueue();
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str(`/mute ${charB.char_id} 1`).str(""));
      await cDual.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await cDual.waitForOpcode(S2C_OP.EVENT_QUEST_POPUP);
      await sDual.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await sDual.waitForOpcode(S2C_OP.EVENT_QUEST_POPUP);

      cPeer.drainQueue();
      cDual.drainQueue();
      cDual.send(PacketWriter.base(C2S_OP.GLOBAL_OR_COMMAND_CHAT, 2).str("P27MutedTest"));
      await cDual.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      await Bun.sleep(30);
      expect(cPeer.drainQueue().some((f) => f.opcode === S2C_OP.CHAT_MESSAGE)).toBe(false);

      cDual.drainQueue();
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str(`/unmute ${charB.char_id}`).str(""));
      await cDual.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);

      // 3. 2P room + canonical UDP hole punch [0x00, subtype, slot=1] & relay [0x01, senderSlot=1] reaches peer slot 2
      cDual.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2)
          .str("P27Udp2P")
          .str("")
          .u8(0)
          .u8(2)
          .u8(charA.char_type)
          .u8(charB.char_type)
          .u8(ROOM_MODE.NORMAL)
          .u32(0), // trailing u32 = selected map index (C2S 75/79 Normal layout); 0 = default Village10 (8 seats)
      );
      const r79 = new PacketReader((await cDual.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      expect([r79.u16(), r79.u8()]).toEqual([S2C_OP.CREATE_ROOM_RESULT, 0]);
      const rmIdx = r79.u16();
      const rmSn = r79.u32();
      expect(server.rooms.getRoom(rmSn)!.slots[1]!.avatar.charId).toBe(4);

      cPeer.send(
        PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rmIdx).u32(rmSn).u8(0).u8(1).u8(peerChar.char_type),
      );
      await cPeer.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      cPeer.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await cDual.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
      cDual.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await cDual.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await cPeer.waitForOpcode(S2C_OP.GAME_START_MATCH);

      const peerFrames: Uint8Array[] = [];
      let resolveRelay!: () => void;
      const relayDone = new Promise<void>((res, rej) => {
        resolveRelay = res;
        setTimeout(() => rej(new Error("2P slot 1 UDP relay timeout")), 2500);
      });
      udpPeer = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_sock, data) {
            for (const f of decodeMtudpFrames(Uint8Array.from(data))) {
              if (f[0] === 0x01 && f[1] === 1) {
                peerFrames.push(f);
                resolveRelay();
              }
            }
          },
        },
      });
      udpDual = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });

      // Bind peer slot 2 via canonical [0x00, subtype=0, slot=2], and the 2P host via partner slot 1 only.
      udpPeer.send(seatMatchEntry(server, rmSn, 2), ports.udpRelayPort, "127.0.0.1");
      udpDual.send(seatMatchEntry(server, rmSn, 1), ports.udpRelayPort, "127.0.0.1");
      await Bun.sleep(25);
      udpDual.send(
        encodeMtudpFrames([new Uint8Array([0x01, 1, 0xde, 0xad, 0xbe, 0xef])]),
        ports.udpRelayPort,
        "127.0.0.1",
      );
      await relayDone;
      expect(peerFrames[0]).toEqual(new Uint8Array([0x01, 1, 0xde, 0xad, 0xbe, 0xef]));

      // 4. Duplicate login targeting secondary account p27b returns code=3 and C2S 10 kicks existing session cleanly
      login2 = await SimClient.connect("127.0.0.1", ports.loginPort);
      login2.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(1)
          .encStr("p27b", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("pwB", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .buffer(new Uint8Array(16))
          .u32(0),
      );
      const dup4 = new PacketReader((await login2.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([dup4.u16(), dup4.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.ALREADY_LOGGED_IN]);

      cDual.drainQueue();
      login2.send(PacketWriter.base(C2S_OP.FORCE_KICK_DUPLICATE_LOGIN, 2));
      await cDual.waitForOpcode(S2C_OP.FORCE_LOGOUT_OR_DISCONNECT);
      const kicked4 = await login2.waitForOpcode(S2C_OP.LOGIN_RESULT);
      expect(parseS2C4Success(kicked4).map((c) => c.charId)).toEqual([charB.char_id]);
    } finally {
      udpDual?.close();
      udpPeer?.close();
      sDual?.close();
      cDual?.close();
      cGm?.close();
      cPeer?.close();
      login1?.close();
      login2?.close();
    }
  });

  test("Pass 28: 2P rescue & coin ownership, 2P Rabbit Catch, dual-2P rank notice flush on room/shop return, memo exact charId & 2P team chat", async () => {
    const ports = server.ports;
    server.store.createAccountWithCharacter("p28host", "pw", "P28H_1");
    server.store.createAccountWithCharacter("p28p2", "pw", "P28P_2");
    server.store.createAccountWithCharacter("p28ally", "pw", "P28Ally");
    // Give p28opp a nickname equal to p28ally's char_id to verify memo exact char_id resolution
    server.store.createAccountWithCharacter("p28opp", "pw", "p28ally");
    const gmAcc = server.store.createAccountWithCharacter("p28gm", "pw", "P28GM");
    server.store.setAccountAuthFlag(gmAcc.account.username, AUTH_FLAG_MASK.GM | 1);

    const h1 = server.store.getCharacterByCharId("p28host")!;
    const h2 = server.store.getCharacterByCharId("p28p2")!;
    const ally = server.store.getCharacterByCharId("p28ally")!;
    const opp = server.store.getCharacterByCharId("p28opp")!;

    // Give both 1P and 2P Rescue Coins (item_id = 3001)
    server.store.grantItemToChar(h1.sn, 3001, 2, 30);
    server.store.grantItemToChar(h2.sn, 3001, 2, 30);

    let login2p: SimClient | undefined;
    let c2pRef: SimClient | undefined;
    let cAllyRef: SimClient | undefined;
    let cOppRef: SimClient | undefined;
    let cGmRef: SimClient | undefined;

    try {
      login2p = await SimClient.connect("127.0.0.1", ports.loginPort);
      login2p.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(2)
          .encStr("p28host", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("pw", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .encStr("p28p2", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("pw", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .buffer(new Uint8Array(16))
          .u32(0),
      );
      await login2p.waitForOpcode(S2C_OP.LOGIN_RESULT);
      login2p.send(PacketWriter.base(C2S_OP.SELECT_CHANNEL_SERVER, 2).u8(10).u32(0));
      await login2p.waitForOpcode(S2C_OP.CHANNEL_REDIRECT);
      const c2p = await enterChannelClient(ports.gamePort, [
        { charId: h1.char_id, charSn: h1.sn },
        { charId: h2.char_id, charSn: h2.sn },
      ]).then((r) => r.client);
      c2pRef = c2p;

      const allyInfo = await performFullLogin(ports.loginPort, "p28ally", "pw");
      const cAlly = await enterChannelClient(allyInfo.gamePort, [
        { charId: ally.char_id, charSn: ally.sn },
      ]).then((r) => r.client);
      cAllyRef = cAlly;
      const oppInfo = await performFullLogin(ports.loginPort, "p28opp", "pw");
      const cOpp = await enterChannelClient(oppInfo.gamePort, [{ charId: opp.char_id, charSn: opp.sn }]).then(
        (r) => r.client,
      );
      cOppRef = cOpp;
      const gmInfo = await performFullLogin(ports.loginPort, "p28gm", "pw");
      const cGm = await enterChannelClient(gmInfo.gamePort, [
        { charId: gmAcc.characters[0]!.char_id, charSn: gmAcc.characters[0]!.sn },
      ]).then((r) => r.client);
      cGmRef = cGm;

      // 1. Exact char_id memo routing (nick collision with p28opp must NOT steal p28ally's S2C 246!)
      cAlly.drainQueue();
      cOpp.drainQueue();
      c2p.send(PacketWriter.base(C2S_OP.MEMO_SEND, 2).str(h1.char_id).str("p28ally").str("準確寄件者測試"));
      await c2p.waitForOpcode(S2C_OP.MEMO_ACTION_ACK);
      await cAlly.waitForOpcode(S2C_OP.MESSENGER_FLAG_246);
      await Bun.sleep(25);
      expect(cOpp.drainQueue().some((f) => f.opcode === S2C_OP.MESSENGER_FLAG_246)).toBe(false);

      // 2. StageClear co-op room: 2P (slot 1) rescues teammate (slot 2) & uses 2P Rescue Coin -> consumes h2's coin ONLY
      c2p.drainQueue();
      cAlly.drainQueue();
      c2p.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2)
          .str("P28Coop")
          .str("")
          .u8(0)
          .u8(1)
          .u8(1)
          .u8(ROOM_MODE.STAGE_CLEAR)
          .u32(0),
      );
      const r79 = new PacketReader((await c2p.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79.u16();
      r79.u8();
      const scIdx = r79.u16();
      const scSn = r79.u32();
      cAlly.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(scIdx).u32(scSn).u8(0).u8(1).u8(1));
      await cAlly.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      cAlly.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await c2p.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      // Verify GM /rank for BOTH 1P and 2P while inside a room flushes BOTH S2C 241 notices upon LEAVE_ROOM
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str(`/rank ${h1.char_id} 2`).str(""));
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str(`/rank ${h2.char_id} 3`).str(""));
      await Bun.sleep(40);
      c2p.drainQueue();

      c2p.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await c2p.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await cAlly.waitForOpcode(S2C_OP.GAME_START_MATCH);
      c2p.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      cAlly.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      await cAlly.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      cAlly.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | 2)
          .u16(40)
          .u16(80)
          .u8(255)
          .u8(0),
      );
      await c2p.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
      cAlly.drainQueue();
      // localSlot=1 (2P!) rescues dead slot 2
      c2p.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.RESCUE_TEAMMATE << 4) | 1)
          .u16(3)
          .u16(4)
          .u8(1)
          .u8(0),
      );
      const r161 = new PacketReader((await cAlly.waitForOpcode(S2C_OP.STAGE_CLEAR_STATE_161)).payload, 3);
      expect([r161.u16(), r161.u8(), r161.u8(), r161.u16(), r161.u16()]).toEqual([
        S2C_OP.STAGE_CLEAR_STATE_161,
        1,
        2,
        3,
        4,
      ]);

      // The first rescue revived slot 2. Record a second death before a second rescue can be authorized.
      c2p.drainQueue();
      cAlly.drainQueue();
      cAlly.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | 2)
          .u16(40)
          .u16(80)
          .u8(255)
          .u8(0),
      );
      await c2p.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
      c2p.drainQueue();
      cAlly.drainQueue();

      // localSlot=1 (2P!) uses Rescue Coin (item 3001) on dead teammate slot 2 -> decrements h2 only.
      c2p.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.RESCUE_COIN << 4) | 1)
          .u16(5)
          .u16(6)
          .u8(0)
          .u8(2)
          .u8(1)
          .u32(3001)
          .u8(0)
          .u8(0xff),
      );
      await cAlly.waitForOpcode(S2C_OP.STAGE_CLEAR_STATE_160);
      expect(server.store.getInventory(h1.sn).find((i) => i.item_id === 3001)!.qty).toBe(2);
      expect(server.store.getInventory(h2.sn).find((i) => i.item_id === 3001)!.qty).toBe(1);

      cAlly.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      c2p.drainQueue();
      c2p.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      const rankNoticeA = new PacketReader((await c2p.waitForOpcode(S2C_OP.LADDER_RANK_NOTICE)).payload, 3);
      const rankNoticeB = new PacketReader((await c2p.waitForOpcode(S2C_OP.LADDER_RANK_NOTICE)).payload, 3);
      rankNoticeA.u16();
      rankNoticeB.u16();
      expect([
        [rankNoticeA.str(), rankNoticeA.i32()],
        [rankNoticeB.str(), rankNoticeB.i32()],
      ]).toEqual([
        [h1.char_id, 2],
        [h2.char_id, 3],
      ]);

      // 3. Channel Shop stage (`C2S 38` on channel socket) -> `LEAVE_SHOP (C2S 289)` `redirectToStage(LOBBY)` flushes queued `S2C 241`
      c2p.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(2)
          .u8(2)
          .str(h1.char_id)
          .u32(h1.sn)
          .str(h2.char_id)
          .u32(h2.sn)
          .u8(0)
          .u32(0),
      );
      await c2p.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str(`/rank ${h1.char_id} 4`).str(""));
      await Bun.sleep(40);
      c2p.drainQueue();
      c2p.send(PacketWriter.base(C2S_OP.LEAVE_SHOP, 2).u8(0));
      await c2p.waitForOpcode(S2C_OP.STAGE_REDIRECT);
      const shopRank241 = new PacketReader((await c2p.waitForOpcode(S2C_OP.LADDER_RANK_NOTICE)).payload, 3);
      shopRank241.u16();
      expect([shopRank241.str(), shopRank241.i32()]).toEqual([h1.char_id, 4]);

      // 4. Rabbit Catch + 2P Team Chat (C2S 22): client catch claims cannot change score; team chat reaches ally & skips opp
      c2p.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2)
          .str("P28Rabbit")
          .str("")
          .u8(0)
          .u8(1)
          .u8(1)
          .u8(ROOM_MODE.RABBIT_CATCH)
          .u32(0),
      );
      const r79Rab = new PacketReader((await c2p.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79Rab.u16();
      r79Rab.u8();
      const rabIdx = r79Rab.u16();
      const rabSn = r79Rab.u32();
      cAlly.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rabIdx).u32(rabSn).u8(0).u8(1).u8(1));
      await cAlly.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      cOpp.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rabIdx).u32(rabSn).u8(0).u8(1).u8(1));
      await cOpp.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);

      // Put c2p (slots 0,1) + cAlly (slot 2) on color/team 0 and cOpp (slot 3) on color/team 1
      cAlly.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(0));
      cOpp.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(1));
      await Bun.sleep(25);
      cAlly.drainQueue();
      cOpp.drainQueue();
      c2p.send(PacketWriter.base(C2S_OP.TEAM_CHAT, 2).str("隊頻密語"));
      const teamChat = new PacketReader((await cAlly.waitForOpcode(S2C_OP.CHAT_MESSAGE)).payload, 3);
      expect([teamChat.u16(), teamChat.str()]).toEqual([S2C_OP.CHAT_MESSAGE, `${h1.nick} : 隊頻密語`]);
      await Bun.sleep(25);
      expect(cOpp.drainQueue().some((f) => f.opcode === S2C_OP.CHAT_MESSAGE)).toBe(false);

      cAlly.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      cOpp.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await Bun.sleep(25);
      c2p.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await c2p.waitForOpcode(S2C_OP.GAME_START_MATCH);
      c2p.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      cAlly.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      cOpp.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      await cAlly.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      cAlly.drainQueue();
      c2p.send(
        PacketWriter.base(C2S_OP.NPC_BOSS_OR_GHOST_ACTION, 2)
          .u8(RABBIT_CATCH_SUB_OP.CATCH)
          .u8(1)
          .u16(55)
          .u16(1)
          .u8(3)
          .u8(4),
      );
      const s155 = new PacketReader((await cAlly.waitForOpcode(S2C_OP.RABBIT_CATCH_SCORES)).payload, 3);
      expect([s155.u16(), s155.u16(), s155.u16(), s155.u16(), s155.u16(), s155.u16()]).toEqual([
        S2C_OP.RABBIT_CATCH_SCORES,
        0, // sender resolves to room slot 0; C2S's local-slot byte is not trusted
        0,
        RABBIT_CATCH_SUB_OP.CATCH,
        0,
        0,
      ]); // an unauthenticated client claim is cosmetic; only server-verified rabbit goals may score
      expect(ally.char_id).toBe("p28ally");
      expect(opp.char_id).toBe("p28opp");
    } finally {
      login2p?.close();
      c2pRef?.close();
      cAllyRef?.close();
      cOppRef?.close();
      cGmRef?.close();
    }
  });

  test("Pass 29: 2P C2S 271/283 bagIndex & secPass, separate-account 2P Shop->Channel Cash/Gacha sync, & C2S 113 0xC0/0xF0 parity", async () => {
    const ports = server.ports;
    const store = server.store;
    const p1 = store.createAccountWithCharacter("p29main", "pw29", "P29Main").characters[0]!;
    const p2 = store.createAccountWithCharacter("p29part", "pw29", "P29Part").characters[0]!;
    const ally = store.createAccountWithCharacter("p29ally", "pw29", "P29Ally").characters[0]!;
    expect(store.setCouple(p1.sn, p2.sn)).toBe(true);
    const p1CashBefore = store.getAccountById(p1.account_id)!.cash;

    let c2pRef: SimClient | null = null;
    let s2pRef: SimClient | null = null;
    let cAllyRef: SimClient | null = null;
    try {
      const { client: c2p } = await enterChannelClient(ports.gamePort, [
        { charId: p1.char_id, charSn: p1.sn },
        { charId: p2.char_id, charSn: p2.sn },
      ]);
      c2pRef = c2p;
      const { client: cAlly } = await enterChannelClient(ports.gamePort, [
        { charId: ally.char_id, charSn: ally.sn },
      ]);
      cAllyRef = cAlly;

      // 1. 2P C2S 271 { u32 itemId=2001, u32 bagIndex=1 } deletes 1P's bag index 1 (NOT 2P's 2001!),
      //    and optional `str secPass` before `bagIndex=0` deletes 1P's remaining 2001!
      const p1Slot0 = store.grantItemToChar(p1.sn, 2001, 1, 30)!;
      const p1Slot1 = store.grantItemToChar(p1.sn, 2001, 1, 30)!;
      const p1Slot2 = store.grantItemToChar(p1.sn, 2002, 1, 30)!;
      const p2ItemA = store.grantItemToChar(p2.sn, 2001, 1, 30)!;
      const p2ItemB = store.grantItemToChar(p2.sn, 2002, 1, 30)!;

      c2p.drainQueue();
      c2p.send(PacketWriter.base(C2S_OP.INVENTORY_DELETE_ITEM, 2).u32(2001).u32(1));
      await c2p.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(store.getInventoryItem(p1.sn, p1Slot1.sn)).toBeNull();
      expect(store.getInventoryItem(p1.sn, p1Slot0.sn)).not.toBeNull();
      expect(store.getInventoryItem(p2.sn, p2ItemA.sn)).not.toBeNull();

      c2p.drainQueue();
      c2p.send(PacketWriter.base(C2S_OP.INVENTORY_DELETE_ITEM, 2).u32(2001).str("pw29").u32(0));
      await c2p.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(store.getInventoryItem(p1.sn, p1Slot0.sn)).toBeNull();
      expect(store.getInventoryItem(p2.sn, p2ItemA.sn)).not.toBeNull();

      // 2. 2P C2S 283 { u32 itemId=2002, u32 bagIndex=1 } (with extra item at bagIndex 0) resells 1P's 2002, NOT 2P's!
      store.grantItemToChar(p1.sn, 1001, 1, 30); // now 1P unequipped: [2002 (idx0), 1001 (idx1)] -> put 1001 idx0 instead:
      store.deleteInventoryItem(p1.sn, p1Slot2.sn);
      const p1ResellTarget = store.grantItemToChar(p1.sn, 2002, 1, 30)!; // idx 1 after 1001
      const p1LucciBefore = store.getCharacterBySn(p1.sn)!.lucci;
      const p2LucciBefore = store.getCharacterBySn(p2.sn)!.lucci;
      c2p.drainQueue();
      c2p.send(PacketWriter.base(C2S_OP.INVENTORY_RESELL_ITEM, 2).u32(2002).u32(1));
      const r212 = new PacketReader((await c2p.waitForOpcode(S2C_OP.INVENTORY_RESELL_RESULT)).payload, 3);
      expect([r212.u16(), r212.u8()]).toEqual([S2C_OP.INVENTORY_RESELL_RESULT, 0]);
      await c2p.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(store.getInventoryItem(p1.sn, p1ResellTarget.sn)).toBeNull();
      expect(store.getInventoryItem(p2.sn, p2ItemB.sn)).not.toBeNull();
      expect(store.getCharacterBySn(p1.sn)!.lucci).toBe(p1LucciBefore + 1750);
      expect(store.getCharacterBySn(p2.sn)!.lucci).toBe(p2LucciBefore);

      // 3. Dedicated-shop Cash buy + Gachapon spin on separate-account 2P syncs BOTH 1P Cash & 2P inventory to channel
      c2p.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0));
      const r48 = new PacketReader((await c2p.waitForOpcode(S2C_OP.SHOP_REDIRECT)).payload, 3);
      r48.u16();
      r48.u8();
      r48.u8();
      const shopTok = r48.u32();
      r48.u32();
      const shopPort = r48.u16();

      const s2p = await SimClient.connectShop("127.0.0.1", shopPort);
      s2pRef = s2p;
      s2p.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(2)
          .u8(2)
          .str(p1.char_id)
          .u32(p1.sn)
          .str(p2.char_id)
          .u32(p2.sn)
          .u8(0)
          .u32(shopTok),
      );
      await s2p.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      await s2p.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);

      // Buy cash item 2003 (100 cash) for 2P (localSlot=1)
      s2p.drainQueue();
      c2p.drainQueue();
      s2p.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(2003).u32(1));
      await s2p.waitForOpcode(S2C_OP.SHOP_BUY_RESULT);
      await s2p.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(store.getAccountById(p1.account_id)!.cash).toBe(p1CashBefore - 100);
      expect(store.getInventory(p2.sn).some((it) => it.item_id === 2003)).toBe(true);

      // Channel session's cached 1P Cash must already be updated before LEAVE_SHOP (`payerAccId !== targetAccId` sync)
      c2p.send(PacketWriter.base(C2S_OP.REFRESH_CASH_BALANCE, 2));
      const r198Live = new PacketReader((await c2p.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE)).payload, 3);
      expect([r198Live.u16(), r198Live.u32()]).toEqual([S2C_OP.CASH_BALANCE_UPDATE, p1CashBefore - 100]);

      // 2P spins Gachapon with 2P's coin -> completeGachaSpin syncs 2P's account/char to channel
      const p2Coin = store.grantItemToChar(p2.sn, 3001, 1, 365)!;
      s2p.drainQueue();
      s2p.send(PacketWriter.base(C2S_OP.GACHAPON_SPIN, 2).u32(p2Coin.sn));
      const r255 = new PacketReader((await s2p.waitForOpcode(S2C_OP.GACHAPON_RESULT)).payload, 3);
      expect([r255.u16(), r255.u8()]).toEqual([S2C_OP.GACHAPON_RESULT, 1]);
      await s2p.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(store.getInventoryItem(p2.sn, p2Coin.sn)).toBeNull();

      // Returning via LEAVE_SHOP flushes synced 1P Cash and updated 2P inventory on channel socket
      c2p.drainQueue();
      c2p.send(PacketWriter.base(C2S_OP.LEAVE_SHOP, 2).u8(0));
      await c2p.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      const r198Ch = new PacketReader((await c2p.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE)).payload, 3);
      expect([r198Ch.u16(), r198Ch.u32()]).toEqual([S2C_OP.CASH_BALANCE_UPDATE, p1CashBefore - 100]);

      // 4. C2S 113 COUPLE_NEEDLE 9B CA.exe layout (u16 x, u16 y, u8 targetSlot, u32 itemId) & RESCUE_COIN 0xF0 S2C 144 normalization
      store.grantItemToChar(p1.sn, 3001, 2, 365);
      c2p.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2)
          .str("P29SC")
          .str("")
          .u8(0)
          .u8(1)
          .u8(1)
          .u8(ROOM_MODE.STAGE_CLEAR)
          .u32(0),
      );
      const r79 = new PacketReader((await c2p.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79.u16();
      r79.u8();
      const rmIdx = r79.u16();
      const rmSn = r79.u32();
      cAlly.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rmIdx).u32(rmSn).u8(0).u8(1).u8(1));
      await cAlly.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      cAlly.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await Bun.sleep(20);
      c2p.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await c2p.waitForOpcode(S2C_OP.GAME_START_MATCH);
      c2p.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      cAlly.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      await cAlly.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      const needleRoom = server.rooms.getRoom(rmSn)!;
      expect(needleRoom.slots[2]!.charSn).toBe(ally.sn);
      needleRoom.slots[2]!.alive = false;
      const needleQtyBeforeReject = store.getInventory(p1.sn).find((i) => i.item_id === 3001)!.qty;
      c2p.drainQueue();
      cAlly.drainQueue();
      c2p.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.COUPLE_NEEDLE << 4) | 0)
          .u16(1)
          .u16(2)
          .u8(2) // dead but not the rescuer's partner
          .u32(3001),
      );
      await Bun.sleep(20);
      const rejectedWrongPartner = [...c2p.drainQueue(), ...cAlly.drainQueue()];
      expect(rejectedWrongPartner.some((f) => f.opcode === S2C_OP.GAME_PLAYER_EVENT || f.opcode === S2C_OP.STAGE_CLEAR_STATE_160)).toBe(
        false,
      );
      expect(store.getInventory(p1.sn).find((i) => i.item_id === 3001)!.qty).toBe(needleQtyBeforeReject);
      needleRoom.slots[2]!.alive = true;

      // Kill slot 1 (2P) via C2S 113 subType=4, then 1P rescues via 9-byte COUPLE_NEEDLE
      c2p.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | 1)
          .u16(40)
          .u16(80)
          .u8(255)
          .u8(0),
      );
      await cAlly.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
      cAlly.drainQueue();
      c2p.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.COUPLE_NEEDLE << 4) | 0)
          .u16(12)
          .u16(34)
          .u8(1)
          .u32(3001),
      );
      const r144Needle = new PacketReader((await cAlly.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT)).payload, 3);
      expect([
        r144Needle.u16(),
        r144Needle.u8(),
        r144Needle.u16(),
        r144Needle.u16(),
        r144Needle.u8(),
        r144Needle.u32(),
      ]).toEqual([S2C_OP.GAME_PLAYER_EVENT, (GAME_EVENT_SUB_OP.COUPLE_NEEDLE << 4) | 0, 12, 34, 1, 3001]);
      const r160Needle = new PacketReader((await cAlly.waitForOpcode(S2C_OP.STAGE_CLEAR_STATE_160)).payload, 3);
      expect([r160Needle.u16(), r160Needle.u8(), r160Needle.u8()]).toEqual([S2C_OP.STAGE_CLEAR_STATE_160, 1, 1]);
      expect(store.getInventory(p1.sn).find((i) => i.item_id === 3001)!.qty).toBe(1);

      // Kill slot 1 again via C2S 113 subType=4, then 1P uses 11-byte CA.exe RESCUE_COIN -> S2C 144 normalized to [gx, gy, 1, 3001] + S2C 160
      c2p.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | 1)
          .u16(40)
          .u16(80)
          .u8(255)
          .u8(0),
      );
      await cAlly.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
      cAlly.drainQueue();
      c2p.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.RESCUE_COIN << 4) | 0)
          .u16(55)
          .u16(66)
          .u8(0)
          .u8(1)
          .u8(1)
          .u32(3001)
          .u8(0)
          .u8(0xff),
      );
      const r144Coin = new PacketReader((await cAlly.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT)).payload, 3);
      expect([
        r144Coin.u16(),
        r144Coin.u8(),
        r144Coin.u16(),
        r144Coin.u16(),
        r144Coin.u8(),
        r144Coin.u32(),
        r144Coin.remaining,
      ]).toEqual([S2C_OP.GAME_PLAYER_EVENT, (GAME_EVENT_SUB_OP.RESCUE_COIN << 4) | 0, 55, 66, 1, 3001, 0]);
      const r160Coin = new PacketReader((await cAlly.waitForOpcode(S2C_OP.STAGE_CLEAR_STATE_160)).payload, 3);
      expect([r160Coin.u16(), r160Coin.u8(), r160Coin.u8()]).toEqual([S2C_OP.STAGE_CLEAR_STATE_160, 1, 1]);
      expect(store.getInventory(p1.sn).find((i) => i.item_id === 3001)).toBeUndefined();
    } finally {
      c2pRef?.close();
      s2pRef?.close();
      cAllyRef?.close();
    }
  });

  test("Pass 30: Separate-account 2P /api/grant isolation, Dedicated Shop->Room S2C 106/121 peer sync, & C2S 113 DIE/ESCAPE length guard", async () => {
    const { store, ports } = server;
    const { account: acc1, characters: c1List } = store.createAccountWithCharacter("p30u1", "pw", "P30Char1");
    const { account: acc2, characters: c2List } = store.createAccountWithCharacter("p30u2", "pw", "P30Char2");
    const { characters: peerList } = store.createAccountWithCharacter("p30peer", "pw", "P30Peer");
    const p1 = c1List[0]!;
    const p2 = c2List[0]!;
    const peer = peerList[0]!;
    store.grantItemToChar(p1.sn, 2001, 1, 30);
    const inv2001 = store.getInventory(p1.sn).find((i) => i.item_id === 2001)!;

    let cDual: SimClient | null = null;
    let sDual: SimClient | null = null;
    let cPeer: SimClient | null = null;
    try {
      // 1. Two-account 2P login -> POST /api/grant on 2P must NOT overwrite 1P s.account.cash or send 1P S2C 211/198
      cDual = await SimClient.connect("127.0.0.1", ports.gamePort);
      authorizeFixtureChannelEnter(ports.gamePort, [
        { charId: p1.char_id, charSn: p1.sn },
        { charId: p2.char_id, charSn: p2.sn },
      ]);
      cDual.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(2)
          .str(p1.char_id)
          .u32(p1.sn).u32(0)
          .str(p2.char_id)
          .u32(p2.sn).u32(0)
          .u8(0)
          .u32(p1.sn)
          .u32(0),
      );
      await cDual.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      cDual.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));

      cPeer = await SimClient.connect("127.0.0.1", ports.gamePort);
      authorizeFixtureChannelEnter(ports.gamePort, [{ charId: peer.char_id, charSn: peer.sn }]);
      cPeer.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(peer.char_id)
          .u32(peer.sn).u32(0)
          .u8(0)
          .u32(peer.sn)
          .u32(0),
      );
      await cPeer.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      cPeer.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));

      const p1CashBefore = acc1.cash;
      const p2CashBefore = acc2.cash;
      const p2LucciBefore = p2.lucci;
      cDual.drainQueue();
      const g2Res = await fetch(`http://127.0.0.1:${ports.adminPort}/api/grant`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ charId: p2.char_id, deltaLucci: 777, deltaCash: 555, itemId: 2002 }),
      });
      expect(g2Res.status).toBe(200);
      const r19 = new PacketReader((await cDual.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).payload, 3);
      expect([r19.u16(), r19.u8()]).toEqual([S2C_OP.CHARACTER_INFO_SYNC, 2]);
      await cDual.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      await cDual.waitForOpcode(S2C_OP.INVENTORY_INCREMENTAL_DELTA);
      const leaked = cDual.drainQueue();
      expect(leaked.some((f) => f.opcode === S2C_OP.CASH_BALANCE_UPDATE)).toBe(false);
      expect(leaked.some((f) => f.opcode === S2C_OP.LUCCI_DELTA_SYNC)).toBe(false);
      expect(store.getAccountById(acc2.id)!.cash).toBe(p2CashBefore + 555);
      expect(store.getCharacterBySn(p2.sn)!.lucci).toBe(p2LucciBefore + 777);

      // Verify 1P's session account remained intact (C2S 271 returns 1P Cash, not 2P Cash)
      cDual.send(PacketWriter.base(C2S_OP.REFRESH_CASH_BALANCE, 2));
      const r198P1 = new PacketReader((await cDual.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE)).payload, 3);
      expect([r198P1.u16(), r198P1.u32()]).toEqual([S2C_OP.CASH_BALANCE_UPDATE, p1CashBefore]);

      // 2. Enter room with peer -> Dedicated Shop equips 2001, switches char_type=4, updates meta, exits via C2S 317 -> S2C 99(12) + C2S 82 -> room peer gets S2C 106 & S2C 121 (NO S2C 102)
      cPeer.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("P30ShopRoom").str("").u8(0).u8(1).u8(1).u8(ROOM_MODE.STAGE_CLEAR).u32(0));
      const r79 = new PacketReader((await cPeer.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79.u16();
      r79.u8();
      const rmIdx = r79.u16();
      const rmSn = r79.u32();

      cDual.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rmIdx).u32(rmSn).u8(0).u8(1).u8(1));
      await cDual.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      await cDual.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

      cDual.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0));
      const r48 = new PacketReader((await cDual.waitForOpcode(S2C_OP.SHOP_REDIRECT)).payload, 3);
      r48.u16();
      r48.u8();
      r48.u8();
      const shopTok = r48.u32();
      r48.u32();
      const shopPort = r48.u16();
      sDual = await SimClient.connectShop("127.0.0.1", shopPort);
      sDual.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(2)
          .u8(2)
          .str(p1.char_id)
          .u32(p1.sn)
          .str(p2.char_id)
          .u32(p2.sn)
          .u8(0)
          .u32(shopTok),
      );
      await sDual.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      await sDual.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);

      cDual.drainQueue();
      sDual.send(PacketWriter.base(C2S_OP.MY_PAGE_AVATAR_OR_GUILD_REQ, 2).u8(0).u8(4));
      sDual.send(PacketWriter.base(C2S_OP.EQUIP_BATCH_SYNC, 2).u8(1).u8(0).u16(1).u8(1).u32(inv2001.sn).u8(2).u8(1));
      await sDual.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      sDual.drainQueue();
      sDual.send(PacketWriter.base(C2S_OP.SET_CUSTOM_ITEM_META_TEXT, 2).u8(0).u8(1).u32(inv2001.sn).str("ShopTag"));
      await sDual.waitForOpcode(S2C_OP.INVENTORY_SYNC); // Dedicated shop C2S 275 syncs shop inventory & channel cache!
      expect(store.getInventoryItem(p1.sn, inv2001.sn)!.meta).toBe("ShopTag");

      sDual.drainQueue();
      sDual.send(PacketWriter.base(C2S_OP.LEAVE_SHOP, 2).u8(0));
      const r99Shop = new PacketReader((await sDual.waitForOpcode(S2C_OP.STAGE_REDIRECT)).payload, 3);
      expect([r99Shop.u16(), r99Shop.u16()]).toEqual([S2C_OP.STAGE_REDIRECT, STAGE_ID.PREPARE]);

      cPeer.drainQueue();
      cDual.drainQueue();
      cDual.send(PacketWriter.base(C2S_OP.RETURN_FROM_SHOP_OR_MARKET, 2).u16(rmIdx).u32(rmSn));
      await cDual.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);
      await cDual.waitForOpcode(S2C_OP.ROOM_TITLE_CHANGE);
      await cDual.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      await cDual.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
      await cDual.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);

      const r106Peer = new PacketReader((await cPeer.waitForOpcode(S2C_OP.ROOM_SLOT_CHARACTER)).payload, 3);
      expect([r106Peer.u16(), r106Peer.u8(), r106Peer.u8()]).toEqual([S2C_OP.ROOM_SLOT_CHARACTER, 1, 4]);
      const r121Peer = new PacketReader((await cPeer.waitForOpcode(S2C_OP.ROOM_QUICK_ACCESSORY_LIST)).payload, 3);
      expect([r121Peer.u16(), r121Peer.u8(), r121Peer.u16()]).toEqual([S2C_OP.ROOM_QUICK_ACCESSORY_LIST, 1, 3]);
      expect([r121Peer.u32(), r121Peer.u32(), r121Peer.u32()]).toEqual([12, 1, 2001]);
      expect([r121Peer.u32(), r121Peer.u32(), r121Peer.u32()]).toEqual([12, 2, 0]);
      expect([r121Peer.u32(), r121Peer.u32(), r121Peer.u32()]).toEqual([12, 3, 0]);
      expect(cPeer.drainQueue().some((f) => f.opcode === S2C_OP.ROOM_SLOT_JOIN)).toBe(false);

      // 3. C2S 113 in STAGE_CLEAR: 12B DIE (0x20) & 4B ESCAPE_BUBBLE (0x60) relay as S2C 144 without false S2C 161 rescue; 5B rescue trigger emits S2C 161
      cDual.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await Bun.sleep(20);
      cPeer.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await cPeer.waitForOpcode(S2C_OP.GAME_START_MATCH);
      cPeer.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      cDual.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      await cPeer.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      cDual.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | 1)
          .u16(40)
          .u16(80)
          .u8(255)
          .u8(0),
      );
      await cPeer.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);

      cPeer.drainQueue();
      // Decompilation-derived CA.exe 13B DIE (subType=2 + 12B tail) and 5B ESCAPE_BUBBLE (subType=6 + 4B tail)
      cDual.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.RESCUE_TEAMMATE << 4) | 1)
          .u32(1)
          .u32(2)
          .u32(3),
      );
      cDual.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.RESCUE_BUBBLE << 4) | 1)
          .u32(99),
      );
      await cPeer.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
      await cPeer.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
      await Bun.sleep(25);
      expect(cPeer.drainQueue().some((f) => f.opcode === S2C_OP.STAGE_CLEAR_STATE_161)).toBe(false);

      // A 5B tail (1 byte after x/y) is non-native and is rejected whole: no S2C 161
      cPeer.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.RESCUE_TEAMMATE << 4) | 0)
          .u16(8)
          .u16(9)
          .u8(1),
      );
      await Bun.sleep(25);
      expect(cPeer.drainQueue().some((f) => f.opcode === S2C_OP.STAGE_CLEAR_STATE_161)).toBe(false);

      // 6B native StageClear touch (u16 gx, u16 gy, u8 rescuer, u8 invulnFlag) DOES fire S2C 161
      cPeer.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.RESCUE_TEAMMATE << 4) | 0)
          .u16(8)
          .u16(9)
          .u8(0)
          .u8(0),
      );
      const r161 = new PacketReader((await cPeer.waitForOpcode(S2C_OP.STAGE_CLEAR_STATE_161)).payload, 3);
      expect([r161.u16(), r161.u8(), r161.u8()]).toEqual([S2C_OP.STAGE_CLEAR_STATE_161, 0, 1]);
    } finally {
      sDual?.close();
      cDual?.close();
      cPeer?.close();
    }
  });

  test("Pass 31: S2C 156 ghost/slot byte order, Lucci S2C 211/19 on shop ops, 2P basket coin, social guards & 2P admin", async () => {
    const { store, ports } = server;
    let cDual: SimClient | undefined;
    let cShop: SimClient | undefined;
    let cPeer: SimClient | undefined;
    let cThird: SimClient | undefined;
    try {
      const a1 = store.createAccountWithCharacter("p31_u1", "pw1", "P31U1", 1, 1);
      const a2 = store.createAccountWithCharacter("p31_u2", "pw2", "P31U2", 2, 2);
      const a3 = store.createAccountWithCharacter("p31_u3", "pw3", "P31U3", 3, 3);
      const a4 = store.createAccountWithCharacter("p31_u4", "pw4", "P31U4", 4, 4);
      const c1 = a1.characters[0]!;
      const c2 = a2.characters[0]!;
      const c3 = a3.characters[0]!;
      const c4 = a4.characters[0]!;

      store.upsertShopItem({
        item_id: 9311,
        name: "Pass31 Lucci Hat",
        slot_type: 2,
        part_slot: 1,
        price_lucci: 400,
        price_cash: 0,
        period_days: 30,
        qty: 1,
      });
      store.upsertShopItem({
        item_id: 9312,
        name: "Pass31 Title",
        slot_type: 36,
        part_slot: 0,
        price_lucci: 0,
        price_cash: 50,
        period_days: 30,
        qty: 1,
      });
      store.grantCurrency(c1.sn, 5000, 1000);
      store.grantCurrency(c2.sn, 5000, 0);
      const coin2P = store.grantItemToChar(c2.sn, 3001, 1, 30)!;

      cDual = await SimClient.connect("127.0.0.1", ports.gamePort);
      authorizeFixtureChannelEnter(ports.gamePort, [
        { charId: c1.char_id, charSn: c1.sn },
        { charId: c2.char_id, charSn: c2.sn },
      ]);
      cDual.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(2)
          .str(c1.char_id)
          .u32(c1.sn).u32(0)
          .str(c2.char_id)
          .u32(c2.sn).u32(0)
          .u8(0)
          .u32(c1.sn)
          .u32(0),
      );
      await cDual.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      cDual.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));

      cPeer = await SimClient.connect("127.0.0.1", ports.gamePort);
      authorizeFixtureChannelEnter(ports.gamePort, [{ charId: c3.char_id, charSn: c3.sn }]);
      cPeer.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(c3.char_id)
          .u32(c3.sn).u32(0)
          .u8(0)
          .u32(c3.sn)
          .u32(0),
      );
      await cPeer.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      cPeer.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));

      cThird = await SimClient.connect("127.0.0.1", ports.gamePort);
      authorizeFixtureChannelEnter(ports.gamePort, [{ charId: c4.char_id, charSn: c4.sn }]);
      cThird.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(c4.char_id)
          .u32(c4.sn).u32(0)
          .u8(0)
          .u32(c4.sn)
          .u32(0),
      );
      await cThird.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      cThird.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));

      // 1. Dedicated Shop Lucci purchase (1P -> S2C 211, 2P -> S2C 19), UserTitle meta, resell S2C 211, & FIND_USER SHOP
      cDual.drainQueue();
      cDual.send(
        PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2)
          .u8(STAGE_TRANSITION_TARGET.DEDICATED_SHOP_DEFAULT)
          .u32(0),
      );
      const r48 = new PacketReader((await cDual.waitForOpcode(S2C_OP.SHOP_REDIRECT)).payload, 3);
      r48.u16();
      r48.u8();
      expect(r48.u8()).toBe(1);
      const shopTok = r48.u32();
      r48.u32();
      const shopPort = r48.u16();

      cShop = await SimClient.connectShop("127.0.0.1", shopPort);
      cShop.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(2)
          .u8(2)
          .str(c1.char_id)
          .u32(c1.sn)
          .str(c2.char_id)
          .u32(c2.sn)
          .u8(0)
          .u32(shopTok),
      );
      await cShop.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);

      // FIND_USER while p31_u1 has an active shop session -> FIND_USER_SERVER_KIND.SHOP
      cPeer.drainQueue();
      cPeer.send(PacketWriter.base(C2S_OP.FIND_USER, 2).str(c1.char_id));
      const r71 = new PacketReader((await cPeer.waitForOpcode(S2C_OP.FIND_USER_RESULT)).payload, 3);
      expect([r71.u16(), r71.u8(), r71.str(), r71.u8()]).toEqual([
        S2C_OP.FIND_USER_RESULT,
        1,
        c1.char_id,
        FIND_USER_SERVER_KIND.SHOP,
      ]);

      // Buy Lucci item as 1P -> S2C 211 on BOTH shop & channel
      const before1PLucci = store.getCharacterBySn(c1.sn)!.lucci;
      cShop.drainQueue();
      cDual.drainQueue();
      cShop.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(9311).u32(0));
      const r211Shop = new PacketReader((await cShop.waitForOpcode(S2C_OP.LUCCI_DELTA_SYNC)).payload, 3);
      expect([
        r211Shop.u16(),
        r211Shop.u32(),
        r211Shop.u8(),
        r211Shop.u32(),
        r211Shop.u8(),
        r211Shop.remaining,
      ]).toEqual([S2C_OP.LUCCI_DELTA_SYNC, before1PLucci, 0, before1PLucci - 400, 0, 0]);
      const r211Chan = new PacketReader((await cDual.waitForOpcode(S2C_OP.LUCCI_DELTA_SYNC)).payload, 3);
      expect([
        r211Chan.u16(),
        r211Chan.u32(),
        r211Chan.u8(),
        r211Chan.u32(),
        r211Chan.u8(),
        r211Chan.remaining,
      ]).toEqual([S2C_OP.LUCCI_DELTA_SYNC, before1PLucci, 0, before1PLucci - 400, 0, 0]);
      expect(store.getCharacterBySn(c1.sn)!.lucci).toBe(before1PLucci - 400);

      // Buy Lucci item as 2P -> S2C 19 on channel & shop, plus UserTitle trailing meta on 1P
      cShop.drainQueue();
      cDual.drainQueue();
      cShop.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(9311).u32(1));
      await cShop.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      await cDual.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      expect(store.getCharacterBySn(c2.sn)!.lucci).toBe(105000 - 400);

      cShop.drainQueue();
      cShop.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(9312).u32(0).str("GM冠軍稱號"));
      await cShop.waitForOpcode(S2C_OP.SHOP_BUY_RESULT);
      await cShop.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(store.getInventory(c1.sn).some((it) => it.item_id === 9312 && it.meta === "GM冠軍稱號")).toBe(true);

      // Resell 1P's bought hat -> emits S2C 212 + S2C 211 (+200)
      const bought1PHat = store.getInventory(c1.sn).find((it) => it.item_id === 9311)!;
      const beforeResellLucci = store.getCharacterBySn(c1.sn)!.lucci;
      cShop.drainQueue();
      cShop.send(PacketWriter.base(C2S_OP.INVENTORY_RESELL_ITEM, 2).u32(bought1PHat.sn).u32(0));
      await cShop.waitForOpcode(S2C_OP.INVENTORY_RESELL_RESULT);
      const r211Resell = new PacketReader((await cShop.waitForOpcode(S2C_OP.LUCCI_DELTA_SYNC)).payload, 3);
      expect([
        r211Resell.u16(),
        r211Resell.u32(),
        r211Resell.u8(),
        r211Resell.u32(),
        r211Resell.u8(),
        r211Resell.remaining,
      ]).toEqual([S2C_OP.LUCCI_DELTA_SYNC, beforeResellLucci, 0, beforeResellLucci + 200, 0, 0]);

      // 2. 4-byte Basket Spin (C2S 312) resolves 2P's coin SN cleanly
      cShop.drainQueue();
      cShop.send(PacketWriter.base(C2S_OP.MAGIC_BASKET_SPIN, 2).u32(coin2P.sn));
      const r257 = new PacketReader((await cShop.waitForOpcode(S2C_OP.MAGIC_BASKET_RESULT)).payload, 3);
      expect([r257.u16(), r257.u8(), r257.u32()]).toEqual([S2C_OP.MAGIC_BASKET_RESULT, 1, coin2P.sn]);
      expect(store.getInventoryItem(c2.sn, coin2P.sn)).toBeNull();

      // Leave Shop -> clean S2C 99
      cShop.send(PacketWriter.base(C2S_OP.LEAVE_SHOP, 2).u8(0));
      await cShop.waitForOpcode(S2C_OP.STAGE_REDIRECT);
      cShop.close();
      cShop = undefined;

      // 3. Exchange guards: 2P session cannot enter C2S 101 exchange, and ACCEPT checks room-busy
      cDual.drainQueue();
      cDual.send(PacketWriter.base(C2S_OP.EXCHANGE_ENTER_TARGET, 2).str(c3.char_id));
      const r127Reject = new PacketReader((await cDual.waitForOpcode(S2C_OP.EXCHANGE_EVENT)).payload, 3);
      expect([r127Reject.u16(), r127Reject.u8()]).toEqual([S2C_OP.EXCHANGE_EVENT, EXCHANGE_EVENT.LEAVED]);

      cPeer.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(EXCHANGE_INVITE_REQ.INVITE).str(c4.char_id));
      await cThird.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT);
      // Requester enters a room before cThird accepts -> ACCEPT must reject with BUSY!
      cPeer.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2)
          .str("BusyRoom")
          .str("")
          .u8(0)
          .u8(1)
          .u8(1)
          .u8(ROOM_MODE.NORMAL)
          .u32(0),
      );
      const r79Busy = new PacketReader((await cPeer.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79Busy.u16();
      r79Busy.u8();
      const busyRoomIdx = r79Busy.u16();
      const busyRoomSn = r79Busy.u32();

      cThird.drainQueue();
      cPeer.drainQueue();
      cThird.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(EXCHANGE_INVITE_REQ.ACCEPT).str(c3.char_id));
      const r73Busy = new PacketReader((await cThird.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT)).payload, 3);
      expect([r73Busy.u16(), r73Busy.u8()]).toEqual([S2C_OP.EXCHANGE_INVITE_EVENT, EXCHANGE_INVITE_RESP.BUSY]);
      expect(cThird.drainQueue().some((f) => f.opcode === S2C_OP.STAGE_REDIRECT)).toBe(false);

      // 4. Couple proposal guards: cannot overwrite pending proposal, and ACCEPT checks ALREADY_COUPLE
      cPeer.drainQueue();
      cThird.drainQueue();
      cDual.drainQueue();
      cPeer.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSE, 2).u8(0).str(c4.char_id).str("first"));
      await cThird.waitForOpcode(S2C_OP.COUPLE_PROPOSAL_RECEIVED);
      cDual.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSE, 2).u8(0).str(c4.char_id).str("clobber"));
      const r252Busy = new PacketReader((await cDual.waitForOpcode(S2C_OP.COUPLE_RESULT)).payload, 3);
      expect([r252Busy.u16(), r252Busy.u8(), r252Busy.u8()]).toEqual([
        S2C_OP.COUPLE_RESULT,
        0,
        COUPLE_RESULT_CODE.NOT_SAME_CHANNEL,
      ]);
      // Simulate proposer became coupled in the meantime before cThird accepts
      store.setCouple(c3.sn, c2.sn, 1);
      cThird.send(PacketWriter.base(C2S_OP.COUPLE_PROPOSAL_REPLY, 2).u8(0).u8(COUPLE_REPLY_ACTION.ACCEPT));
      const r252Already = new PacketReader((await cThird.waitForOpcode(S2C_OP.COUPLE_RESULT)).payload, 3);
      expect([r252Already.u16(), r252Already.u8(), r252Already.u8()]).toEqual([
        S2C_OP.COUPLE_RESULT,
        0,
        COUPLE_RESULT_CODE.ALREADY_COUPLE,
      ]);
      expect(store.getCouple(c4.sn)).toBeNull();

      // 5. Admin /api/slot_percent, /api/notice_ids, /api/ping match 2P charId!
      const adminBase = `http://127.0.0.1:${ports.adminPort}`;
      cDual.drainQueue();
      const pSlot = await fetch(`${adminBase}/api/slot_percent`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: c2.char_id, slot: 1, percent: 150, message: "2P Bonus" }),
      });
      expect(pSlot.status).toBe(200);
      expect(((await pSlot.json()) as { delivered: number }).delivered).toBe(1);
      const r264 = new PacketReader((await cDual.waitForOpcode(S2C_OP.SLOT_PERCENT_264)).payload, 3);
      expect([r264.u16(), r264.u8(), r264.u8(), r264.str()]).toEqual([
        S2C_OP.SLOT_PERCENT_264,
        1,
        150,
        "2P Bonus",
      ]);

      const pNotice = await fetch(`${adminBase}/api/notice_ids`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: c2.char_id, title: "2P List", ids: [c2.char_id] }),
      });
      expect(((await pNotice.json()) as { delivered: number }).delivered).toBe(1);
      await cDual.waitForOpcode(S2C_OP.NOTICE_STRING_LIST_267);

      const pPing = await fetch(`${adminBase}/api/ping`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: c2.char_id, token: "p31-2p" }),
      });
      expect(((await pPing.json()) as { probed: number }).probed).toBe(1);
      await cDual.waitForOpcode(S2C_OP.SERVER_PING_ECHO);

      // 6. C2S 125 from 2P slot 1 -> S2C 156 has spawnerSlot first (6), (0x80 | roomSlot(1) = 0x81) second!
      cDual.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(busyRoomIdx).u32(busyRoomSn).u8(0).u8(1).u8(1));
      await cDual.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      cDual.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      cPeer.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await cPeer.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await cDual.waitForOpcode(S2C_OP.GAME_START_MATCH);
      cPeer.drainQueue();
      cDual.drainQueue();
      cDual.send(PacketWriter.base(C2S_OP.GAME_SPAWN_ACK, 2).u8(5).u8(7).u8(6).u8(0xff));
      const r156 = new PacketReader((await cPeer.waitForOpcode(S2C_OP.GAME_SLOT_SIGNED_STATUS)).payload, 3);
      expect([r156.u16(), r156.u8(), r156.u8(), r156.u8(), r156.u8()]).toEqual([
        S2C_OP.GAME_SLOT_SIGNED_STATUS,
        6,
        0x81,
        5,
        7,
      ]);
      // Clean up match & room
      cPeer.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      cDual.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await Bun.sleep(20);
    } finally {
      cShop?.close();
      cDual?.close();
      cPeer?.close();
      cThird?.close();
    }
  });

  test("Pass-33 Memo Capacity/200B/Unread-Poll/Delete-One & C2S 68 Lookup Parity", async () => {
    const ports = server.ports;
    const store = server.store;
    const lS = await performFullLogin(ports.loginPort, "p33Sender", "pw33");
    const lR = await performFullLogin(ports.loginPort, "p33Recv", "pw33");

    let cS: SimClient | undefined;
    let cR: SimClient | undefined;
    try {
      const eS = await enterChannelClient(ports.gamePort, [{ charId: "p33Sender", charSn: lS.chars[0]!.charSn }]);
      cS = eS.client;
      await cS.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      const eR = await enterChannelClient(ports.gamePort, [{ charId: "p33Recv", charSn: lR.chars[0]!.charSn }]);
      cR = eR.client;
      await cR.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      // 1. C2S 297 > 200 CP950 bytes -> WRONG_LENGTH (13), 200 CP950 bytes -> OK (10)
      cS.drainQueue();
      cS.send(PacketWriter.base(C2S_OP.MEMO_SEND, 2).str("p33Sender").str("p33Recv").str("中".repeat(101)));
      const r242Len = new PacketReader((await cS.waitForOpcode(S2C_OP.MEMO_ACTION_ACK)).payload, 3);
      expect([r242Len.u16(), r242Len.u8(), r242Len.remaining]).toEqual([
        S2C_OP.MEMO_ACTION_ACK,
        MEMO_ACK_CODE.WRONG_LENGTH,
        0,
      ]);

      cS.send(PacketWriter.base(C2S_OP.MEMO_SEND, 2).str("p33Sender").str("p33Recv").str("a".repeat(200)));
      const r242Ok = new PacketReader((await cS.waitForOpcode(S2C_OP.MEMO_ACTION_ACK)).payload, 3);
      expect([r242Ok.u16(), r242Ok.u8(), r242Ok.remaining]).toEqual([
        S2C_OP.MEMO_ACTION_ACK,
        MEMO_ACK_CODE.OK,
        0,
      ]);

      // 2. Fill inbox up to 20 -> 21st returns RECEIVER_BOX_FULL (14)
      for (let i = 2; i <= 20; i++) {
        store.sendMemo("p33Sender", "p33Recv", `memo-${i}`);
      }
      expect(store.getMemoCount("p33Recv")).toBe(20);
      expect(store.sendMemo("p33Sender", "p33Recv", "store-level overflow")).toBeNull();
      expect(store.getMemoCount("p33Recv")).toBe(20);
      cS.send(PacketWriter.base(C2S_OP.MEMO_SEND, 2).str("p33Sender").str("p33Recv").str("overflow-21"));
      const r242Full = new PacketReader((await cS.waitForOpcode(S2C_OP.MEMO_ACTION_ACK)).payload, 3);
      expect([r242Full.u16(), r242Full.u8(), r242Full.remaining]).toEqual([
        S2C_OP.MEMO_ACTION_ACK,
        MEMO_ACK_CODE.RECEIVER_BOX_FULL,
        0,
      ]);

      // Shop gifts share the same hard inbox cap; full-box rejection precedes all durable mutations.
      const senderCharacterBeforeFullGift = store.getCharacterBySn(lS.chars[0]!.charSn)!;
      const senderAccountBeforeFullGift = store.getAccountByUsername("p33Sender")!;
      const recipientInventoryBeforeFullGift = store.getInventory(lR.chars[0]!.charSn).length;
      cS.drainQueue();
      cR.drainQueue();
      cS.send(
        PacketWriter.base(C2S_OP.SHOP_GIFT_OR_PRESENT_ITEM, 2)
          .u32(2001)
          .str("p33Recv")
          .str("gift must not bypass inbox cap")
          .u8(1),
      );
      const r238Full = new PacketReader((await cS.waitForOpcode(S2C_OP.SHOP_PRESENT_RESULT)).payload, 3);
      expect(r238Full.u16()).toBe(S2C_OP.SHOP_PRESENT_RESULT);
      expect(r238Full.str()).toBe("gift must not bypass inbox cap");
      expect(r238Full.u32()).toBe(2001);
      r238Full.oleDate();
      expect(r238Full.u8()).toBe(SHOP_BUY_RESULT.ERROR_BUYING);
      expect(r238Full.remaining).toBe(0);
      await cS.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
      expect(store.getMemoCount("p33Recv")).toBe(20);
      expect(store.getCharacterBySn(lS.chars[0]!.charSn)!.lucci).toBe(senderCharacterBeforeFullGift.lucci);
      expect(store.getAccountByUsername("p33Sender")!.cash).toBe(senderAccountBeforeFullGift.cash);
      expect(store.getInventory(lR.chars[0]!.charSn).length).toBe(recipientInventoryBeforeFullGift);
      expect(
        cR.drainQueue().some((frame) =>
          frame.opcode === S2C_OP.INVENTORY_SYNC || frame.opcode === S2C_OP.MESSENGER_FLAG_246,
        ),
      ).toBe(false);

      // 3. C2S 298 reqType=1 unread poll (`S2C 246`), reqType=0 inbox open (`S2C 243` + marks read)
      cR.drainQueue();
      cR.send(PacketWriter.base(C2S_OP.MEMO_LIST_INBOX, 2).str("p33Recv").u8(1));
      const r246Unread = new PacketReader((await cR.waitForOpcode(S2C_OP.MESSENGER_FLAG_246)).payload, 3);
      expect([r246Unread.u16(), r246Unread.u8()]).toEqual([S2C_OP.MESSENGER_FLAG_246, 1]);
      expect(cR.drainQueue().some((f) => f.opcode === S2C_OP.MEMO_INBOX_LIST)).toBe(false);

      cR.send(PacketWriter.base(C2S_OP.MEMO_LIST_INBOX, 2).str("p33Recv").u8(0));
      const r243 = new PacketReader((await cR.waitForOpcode(S2C_OP.MEMO_INBOX_LIST)).payload, 3);
      expect([r243.u16(), r243.u8(), r243.u8()]).toEqual([S2C_OP.MEMO_INBOX_LIST, 15, 20]);
      const r246Read = new PacketReader((await cR.waitForOpcode(S2C_OP.MESSENGER_FLAG_246)).payload, 3);
      expect([r246Read.u16(), r246Read.u8()]).toEqual([S2C_OP.MESSENGER_FLAG_246, 0]);

      // 4. C2S 299 single-delete frees 1 slot -> new C2S 297 succeeds
      const oneMemoId = store.getMemos("p33Recv")[5]!.id;
      cR.send(PacketWriter.base(C2S_OP.MEMO_DELETE_ONE, 2).str("p33Recv").u32(oneMemoId));
      const r244One = new PacketReader((await cR.waitForOpcode(S2C_OP.MEMO_NOTIFY_244)).payload, 3);
      expect([r244One.u16(), r244One.u8()]).toEqual([S2C_OP.MEMO_NOTIFY_244, 1]);
      expect(store.getMemoCount("p33Recv")).toBe(19);

      cS.send(PacketWriter.base(C2S_OP.MEMO_SEND, 2).str("p33Sender").str("p33Recv").str("slot-freed"));
      const r242Freed = new PacketReader((await cS.waitForOpcode(S2C_OP.MEMO_ACTION_ACK)).payload, 3);
      expect([r242Freed.u16(), r242Freed.u8()]).toEqual([S2C_OP.MEMO_ACTION_ACK, MEMO_ACK_CODE.OK]);
      expect(store.getMemoCount("p33Recv")).toBe(20);

      // Free one more slot, then verify a long gift notification remains a valid <=200-byte CP950 memo.
      const giftSlotMemoId = store.getMemos("p33Recv")[0]!.id;
      cR.send(PacketWriter.base(C2S_OP.MEMO_DELETE_ONE, 2).str("p33Recv").u32(giftSlotMemoId));
      const r244GiftSlot = new PacketReader((await cR.waitForOpcode(S2C_OP.MEMO_NOTIFY_244)).payload, 3);
      expect([r244GiftSlot.u16(), r244GiftSlot.u8()]).toEqual([S2C_OP.MEMO_NOTIFY_244, 1]);
      expect(store.getMemoCount("p33Recv")).toBe(19);

      const recipientInventoryBeforeGift = store.getInventory(lR.chars[0]!.charSn).length;
      cS.drainQueue();
      cR.drainQueue();
      const longGiftMessage = "中".repeat(256);
      cS.send(
        PacketWriter.base(C2S_OP.SHOP_GIFT_OR_PRESENT_ITEM, 2)
          .u32(2001)
          .str("p33Recv")
          .str(longGiftMessage)
          .u8(1),
      );
      const r238Gift = new PacketReader((await cS.waitForOpcode(S2C_OP.SHOP_PRESENT_RESULT)).payload, 3);
      expect(r238Gift.u16()).toBe(S2C_OP.SHOP_PRESENT_RESULT);
      expect(r238Gift.str()).toBe(longGiftMessage);
      expect(r238Gift.u32()).toBe(2001);
      r238Gift.oleDate();
      expect(r238Gift.u8()).toBe(SHOP_BUY_RESULT.OK);
      r238Gift.oleDate();
      expect(r238Gift.remaining).toBe(0);
      await cS.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
      await cR.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      await cR.waitForOpcode(S2C_OP.MESSENGER_FLAG_246);
      expect(store.getInventory(lR.chars[0]!.charSn).length).toBe(recipientInventoryBeforeGift + 1);
      expect(store.getMemoCount("p33Recv")).toBe(20);
      const giftMemo = store.getMemos("p33Recv")[0]!;
      expect(giftMemo.body).toContain("[禮物:");
      expect(encodeCP950(giftMemo.body).length).toBeLessThanOrEqual(200);

      // 5. C2S 68 FIND_USER does NOT add friend or send unsolicited S2C 66
      cS.drainQueue();
      expect(store.getFriends(lS.chars[0]!.charSn).length).toBe(0);
      cS.send(PacketWriter.base(C2S_OP.FIND_USER, 2).str("p33Recv"));
      const r71 = new PacketReader((await cS.waitForOpcode(S2C_OP.FIND_USER_RESULT)).payload, 3);
      expect([r71.u16(), r71.u8(), r71.str(), r71.u8()]).toEqual([
        S2C_OP.FIND_USER_RESULT,
        1,
        "p33Recv",
        FIND_USER_SERVER_KIND.CHANNEL,
      ]);
      expect(cS.drainQueue().some((f) => f.opcode === S2C_OP.FRIEND_OR_GUILD_USER_LIST)).toBe(false);
      expect(store.getFriends(lS.chars[0]!.charSn).length).toBe(0);
    } finally {
      cS?.close();
      cR?.close();
    }
  });

  test("GuildIcon fetch for an unknown guild echoes the client's icon version (no 0 -> 1 rewrite)", async () => {
    const iconSock = await SimClient.connectGuildIcon("127.0.0.1", server.ports.guildIconPort);
    try {
      for (const ver of [0, 7]) {
        const unknownGuildId = 0x7ffffff0 + ver; // no guild row exists for this id
        iconSock.send(PacketWriter.base(C2S_OP.FETCH_GUILD_ICON_VIA_ICON_SOCKET, 2).u32(unknownGuildId).u16(ver));
        const r33 = new PacketReader((await iconSock.waitForOpcode(S2C_OP.GUILD_ICON_DATA)).payload, 3);
        r33.u16();
        expect([r33.u32(), r33.u16()]).toEqual([unknownGuildId, ver]);
        r33.buffer(r33.u32());
        expect(r33.remaining).toBe(0);
      }
    } finally {
      iconSock.close();
    }
  });

  test("REPORT_PLAYER with a missing, extra, or out-of-range field is ignored; no default mute is applied", async () => {
    const ports = server.ports;
    const lG = await performFullLogin(ports.loginPort, "rpGm", "pwRp");
    const lT = await performFullLogin(ports.loginPort, "rpTgt", "pwRp");
    // The account row is created by the login above; the flag must be written after it exists.
    server.store.setAccountAuthFlag("rpGm", AUTH_FLAG_MASK.NORMAL | AUTH_FLAG_MASK.GM);
    let cG: SimClient | undefined;
    let cT: SimClient | undefined;
    try {
      const eG = await enterChannelClient(ports.gamePort, [{ charId: "rpGm", charSn: lG.chars[0]!.charSn }]);
      cG = eG.client;
      await cG.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      const eT = await enterChannelClient(ports.gamePort, [{ charId: "rpTgt", charSn: lT.chars[0]!.charSn }]);
      cT = eT.client;
      await cT.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      const mutedUntil = () => server.store.getAccountByUsername("rpTgt")!.muted_until;
      const reportCount = () => server.store.listPlayerReports(1000).length;
      const mutedBefore = mutedUntil();
      const reportsBefore = reportCount();
      const send = (w: PacketWriter) => {
        cG!.send(w);
        return Bun.sleep(25);
      };
      // Each malformed form used to be completed with a default (CHAT_MUTE, 0 days, empty reason) or accepted out of range.
      await send(PacketWriter.base(C2S_OP.REPORT_PLAYER, 2).str("rpTgt")); // missing action/days/reason
      await send(PacketWriter.base(C2S_OP.REPORT_PLAYER, 2).str("rpTgt").u16(1021).u8(1)); // missing reason
      await send(PacketWriter.base(C2S_OP.REPORT_PLAYER, 2).str("rpTgt").u16(1021).u8(1).str("r").u8(0)); // trailing byte
      await send(PacketWriter.base(C2S_OP.REPORT_PLAYER, 2).str("rpTgt").u16(1025).u8(1).str("r")); // code past 1024
      await send(PacketWriter.base(C2S_OP.REPORT_PLAYER, 2).str("rpTgt").u16(1020).u8(1).str("r")); // code below 1021
      expect(mutedUntil()).toBe(mutedBefore);
      expect(reportCount()).toBe(reportsBefore);
      expect(cT.drainQueue().some((f) => f.opcode === S2C_OP.SYSTEM_CHAT_TEXT)).toBe(false);

      // The complete native form is accepted, so the observables above are meaningful.
      cT.drainQueue();
      cG.send(PacketWriter.base(C2S_OP.REPORT_PLAYER, 2).str("rpTgt").u16(1021).u8(1).str("有效檢舉"));
      await cT.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(mutedUntil()).toBeGreaterThan(mutedBefore);
      expect(reportCount()).toBe(reportsBefore + 1);
    } finally {
      cG?.close();
      cT?.close();
    }
  });

  test("C2S 113 ELIMINATE drops are all-or-nothing: a full 13x15 native count (195) is echoed; malformed drop sections are rejected whole", async () => {
    const ports = server.ports;
    const lA = await performFullLogin(ports.loginPort, "elimA", "pwEl");
    const lB = await performFullLogin(ports.loginPort, "elimB", "pwEl");
    let cA: SimClient | undefined;
    let cB: SimClient | undefined;
    try {
      const eA = await enterChannelClient(ports.gamePort, [{ charId: "elimA", charSn: lA.chars[0]!.charSn }]);
      cA = eA.client;
      await cA.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      const eB = await enterChannelClient(ports.gamePort, [{ charId: "elimB", charSn: lB.chars[0]!.charSn }]);
      cB = eB.client;
      await cB.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      cA.drainQueue();
      cA.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("elim房").str("").u8(0).u8(1).u8(1).u8(ROOM_MODE.NORMAL).u32(0),
      );
      const rc = new PacketReader((await cA.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      rc.u16();
      rc.u8();
      const elimIdx = rc.u16();
      const elimSn = rc.u32();
      cB.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(elimIdx).u32(elimSn).u8(0).u8(1).u8(1));
      await cB.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      cB.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await cA.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
      cA.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await cA.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await cB.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await cA.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      await cB.waitForOpcode(S2C_OP.GAME_INIT_SYNC);

      // Fixed head per CA.exe sub_4EE839: u8 header, u16 tx, u16 ty, u8 killer(255), u8 count, count x (row, col, kind).
      const head = (victim: number) =>
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | victim)
          .u16(160)
          .u16(200)
          .u8(255);
      const eliminatedFramesAfter = async (): Promise<number> => {
        await Bun.sleep(25);
        return cA!.drainQueue().filter((f) => f.opcode === S2C_OP.GAME_PLAYER_EVENT).length;
      };

      // Malformed payloads from the guest (victim slot 1). Each one must be rejected whole: no S2C 144 and no death.
      const overCount = head(1).u8(196);
      for (let i = 0; i < 196; i++) overCount.u8(1).u8(1).u8(1);
      cB.send(overCount); // count > 195 cells
      cB.send(head(1).u8(2).u8(1).u8(1).u8(1)); // declares 2, carries 1 (truncated)
      cB.send(head(1).u8(1).u8(1).u8(1).u8(1).u8(0)); // one trailing byte
      cB.send(head(1).u8(1).u8(13).u8(0).u8(1)); // row 13 is off the 13-row board
      cB.send(head(1)); // missing count byte
      expect(await eliminatedFramesAfter()).toBe(0);

      // A full board of native drops (13 x 15 = 195 distinct cells) is valid and must not be truncated to 64.
      const full = head(1).u8(195);
      const expected: Array<[number, number, number]> = [];
      for (let row = 0; row < 13; row++) {
        for (let col = 0; col < 15; col++) {
          const kind = 1 + ((row * 15 + col) % 100);
          full.u8(row).u8(col).u8(kind);
          expected.push([row, col, kind]);
        }
      }
      cB.send(full);
      const r144 = new PacketReader((await cA.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT)).payload, 3);
      expect([r144.u16(), r144.u8(), r144.u16(), r144.u16(), r144.u8(), r144.u8()]).toEqual([
        S2C_OP.GAME_PLAYER_EVENT,
        (GAME_EVENT_SUB_OP.ELIMINATE << 4) | 1,
        160,
        200,
        255,
        195,
      ]);
      const echoed: Array<[number, number, number]> = [];
      for (let i = 0; i < 195; i++) echoed.push([r144.u8(), r144.u8(), r144.u8()]);
      expect(echoed).toEqual(expected);
      expect(r144.remaining).toBe(0);
    } finally {
      cA?.close();
      cB?.close();
    }
  });

  test("Pass-34 Decompilation-derived CA.exe Wire Parity: C2S 113(4) w/ drops, Kart C2S 128/127 -> S2C 164/148, C2S 141 LucciPocketGold -> S2C 180, C2S 143 ItemGoldFlag, & Practice Random(12)/Mine99 S2C 113", async () => {
    const ports = server.ports;
    const store = server.store;
    const prevKartFinishLap = server.rooms.kartFinishLap;
    const prevKartMinProgressIntervalMs = server.rooms.kartMinProgressIntervalMs;
    const prevMatchReturnDelayMs = server.rooms.matchReturnDelayMs;
    const lH = await performFullLogin(ports.loginPort, "p34Host", "pw34");
    const lG = await performFullLogin(ports.loginPort, "p34Guest", "pw34");
    const lP = await performFullLogin(ports.loginPort, "p34Prac", "pw34");

    let cH: SimClient | undefined;
    let cG: SimClient | undefined;
    let cP: SimClient | undefined;
    try {
      const eH = await enterChannelClient(ports.gamePort, [{ charId: "p34Host", charSn: lH.chars[0]!.charSn }]);
      cH = eH.client;
      await cH.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      const eG = await enterChannelClient(ports.gamePort, [{ charId: "p34Guest", charSn: lG.chars[0]!.charSn }]);
      cG = eG.client;
      await cG.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      // 1. Kart mode room: C2S 128 lap/checkpoint -> S2C 164 rank sync, C2S 141 3B drop -> S2C 180, C2S 143 GoldFlag -> reports, C2S 127 finish -> S2C 148
      cH.drainQueue();
      cH.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("三十四卡丁車").str("").u8(0).u8(1).u8(1).u8(ROOM_MODE.KART).u32(0),
      );
      const r79Kart = new PacketReader((await cH.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79Kart.u16();
      r79Kart.u8();
      const kIdx = r79Kart.u16();
      const kSn = r79Kart.u32();
      cG.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(kIdx).u32(kSn).u8(0).u8(1).u8(1));
      await cG.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      cG.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await cH.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      // Start with the production default: no track-specific Kart finish target is configured.
      server.rooms.kartFinishLap = null;
      server.rooms.kartMinProgressIntervalMs = 10;
      server.rooms.matchReturnDelayMs = 15;
      cH.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await cH.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await cG.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await cH.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      await cG.waitForOpcode(S2C_OP.GAME_INIT_SYNC);

      // C2S 141 (sub_58585E 3B LucciPocketGold) -> S2C 180
      cG.drainQueue();
      const fakeDropLucciBeforeH = store.getCharacterBySn(lH.chars[0]!.charSn)!.lucci;
      const fakeDropLucciBeforeG = store.getCharacterBySn(lG.chars[0]!.charSn)!.lucci;
      const fakeDropInventoryBeforeG = store.getInventory(lG.chars[0]!.charSn).map((i) => [i.item_id, i.qty]);
      cH.send(PacketWriter.base(C2S_OP.GAME_ITEM_SYNC_MISMATCH, 2).u8(58).u8(7).u8(9));
      const r180 = new PacketReader((await cG.waitForOpcode(S2C_OP.GAME_SPAWN_NEW_ITEM)).payload, 3);
      expect(r180.u16()).toBe(S2C_OP.GAME_SPAWN_NEW_ITEM);
      const fakeCoinIdx = r180.u8();
      expect(fakeCoinIdx).toBeGreaterThanOrEqual(125);
      expect([r180.u8(), r180.u8(), r180.u8()]).toEqual([58, 7, 9]);
      // A claimed LucciPocketGold spawn/pickup is a visual sync only; it cannot mint persistent currency/items.
      cG.send(PacketWriter.base(C2S_OP.GAME_PICKUP_ITEM, 2).u8(0).u8(fakeCoinIdx).u8(7).u8(9));
      await cH.waitForOpcode(S2C_OP.GAME_ITEM_PICKUP);
      await cG.waitForOpcode(S2C_OP.GAME_ITEM_PICKUP);
      expect(store.getCharacterBySn(lH.chars[0]!.charSn)!.lucci).toBe(fakeDropLucciBeforeH);
      expect(store.getCharacterBySn(lG.chars[0]!.charSn)!.lucci).toBe(fakeDropLucciBeforeG);
      expect(store.getInventory(lG.chars[0]!.charSn).map((i) => [i.item_id, i.qty])).toEqual(fakeDropInventoryBeforeG);

      // C2S 143 (sub_587967 Item/ItemGoldFlag) -> cleanly logged in /api/reports
      cH.send(PacketWriter.base(C2S_OP.GAME_INTEGRITY_WARNING_LOG, 2).str("Item/ItemGoldFlag").u8(12).u8(85));
      await Bun.sleep(15);
      const repJson = (await fetch(`http://127.0.0.1:${ports.adminPort}/api/reports`).then((r) => r.json())) as {
        integrityWarnings: Array<{ message: string }>;
      };
      expect(repJson.integrityWarnings.some((w) => w.message === "GOLD_FLAG:Item/ItemGoldFlag(idx=12,kind=85)")).toBe(
        true,
      );

      // C2S 143 is budgeted per session (BNB_RATE_GAME_ITEM_WARNING_PER_SESSION, default 10 per 1 s game window).
      // After the window clears, 11 reports in one burst record exactly 10; the 11th is dropped without a record.
      await Bun.sleep(1100);
      const rateTag = `RateProbe${Date.now()}`;
      for (let i = 0; i < 11; i++) {
        cH.send(PacketWriter.base(C2S_OP.GAME_INTEGRITY_WARNING_LOG, 2).str(`${rateTag}-${i}`).u8(1).u8(1));
      }
      await Bun.sleep(60);
      const rateJson = (await fetch(`http://127.0.0.1:${ports.adminPort}/api/reports`).then((r) => r.json())) as {
        integrityWarnings: Array<{ message: string }>;
      };
      expect(rateJson.integrityWarnings.filter((w) => w.message.includes(rateTag)).length).toBe(10);

      // C2S 128 Kart lap/checkpoint progress -> S2C 164 rank sync (slot 0 ahead -> rank 1, slot 1 -> rank 2)
      cG.send(PacketWriter.base(C2S_OP.STAGE_CLEAR_CHECKPOINT, 2).u8(1).u8(0).u8(3));
      await cH.waitForOpcode(S2C_OP.GAME_SYNC_164);
      await cG.waitForOpcode(S2C_OP.GAME_SYNC_164);
      cG.drainQueue();
      cH.send(PacketWriter.base(C2S_OP.STAGE_CLEAR_CHECKPOINT, 2).u8(0).u8(1).u8(2));
      const r164 = new PacketReader((await cG.waitForOpcode(S2C_OP.GAME_SYNC_164)).payload, 3);
      expect([r164.u16(), r164.u8()]).toEqual([S2C_OP.GAME_SYNC_164, 0]);
      expect([r164.u8(), r164.u8()]).toEqual([1, 1]); // slot 0: rank 1, lap 1
      expect([r164.u8(), r164.u8()]).toEqual([2, 0]); // slot 1: rank 2, lap 0

      // Valid-looking client progress still cannot authorize C2S 127 while no lap policy is configured.
      const kartRoom = server.rooms.getRoom(kSn)!;
      const lucciBeforeDisabledFinishH = store.getCharacterBySn(lH.chars[0]!.charSn)!.lucci;
      const lucciBeforeDisabledFinishG = store.getCharacterBySn(lG.chars[0]!.charSn)!.lucci;
      cH.drainQueue();
      cG.drainQueue();
      cH.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      await Bun.sleep(20);
      const disabledFinishFrames = [...cH.drainQueue(), ...cG.drainQueue()];
      expect(
        disabledFinishFrames.some(
          (f) => f.opcode === S2C_OP.GAME_MATCH_END_RESULT || f.opcode === S2C_OP.GAME_RETURN_TO_ROOM,
        ),
      ).toBe(false);
      expect(kartRoom.stateFlag).toBe(ROOM_STATE_FLAG.PLAYING);
      expect(store.getCharacterBySn(lH.chars[0]!.charSn)!.lucci).toBe(lucciBeforeDisabledFinishH);
      expect(store.getCharacterBySn(lG.chars[0]!.charSn)!.lucci).toBe(lucciBeforeDisabledFinishG);

      // An explicit operator lap target enables the configured finish path for this fixture.
      server.rooms.kartFinishLap = 1;
      // C2S 127 finishes only after the explicitly configured lap target and minimum duration are met.
      const kartStartedAt = server.rooms.getRoom(kSn)!.matchStartMs;
      const requiredKartMs = server.rooms.kartFinishLap! * server.rooms.kartMinProgressIntervalMs;
      const elapsedKartMs = kartStartedAt === null ? 0 : Date.now() - kartStartedAt;
      if (elapsedKartMs < requiredKartMs) await Bun.sleep(requiredKartMs - elapsedKartMs + 5);
      cH.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      const r148Kart = new PacketReader((await cH.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT)).payload, 3);
      expect([r148Kart.u16(), r148Kart.u8(), r148Kart.u8(), r148Kart.u8(), r148Kart.u8()]).toEqual([
        S2C_OP.GAME_MATCH_END_RESULT,
        0,
        0,
        0,
        0,
      ]);
      await cH.waitForOpcode(S2C_OP.GAME_RETURN_TO_ROOM);
      await cG.waitForOpcode(S2C_OP.GAME_RETURN_TO_ROOM);

      // 2. Normal match: C2S 113 subType=4 (sub_4EE839) with killer=255 & 2 drops -> S2C 144 + S2C 148
      cH.send(PacketWriter.base(C2S_OP.UPDATE_ROOM_SETTINGS, 2).str("三十四一般房").str("").u8(0).u8(ROOM_MODE.NORMAL));
      await cH.waitForOpcode(S2C_OP.ROOM_INFO_CHANGED);
      cG.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await cH.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      cH.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await cH.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await cG.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await cH.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      await cG.waitForOpcode(S2C_OP.GAME_INIT_SYNC);

      cH.drainQueue();
      cG.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | 1)
          .u16(160)
          .u16(200)
          .u8(255)
          .u8(2)
          .u8(3)
          .u8(4)
          .u8(1)
          .u8(5)
          .u8(6)
          .u8(2),
      );
      const r144Drops = new PacketReader((await cH.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT)).payload, 3);
      expect([
        r144Drops.u16(),
        r144Drops.u8(),
        r144Drops.u16(),
        r144Drops.u16(),
        r144Drops.u8(),
        r144Drops.u8(),
        r144Drops.u8(),
        r144Drops.u8(),
        r144Drops.u8(),
        r144Drops.u8(),
        r144Drops.u8(),
        r144Drops.u8(),
        r144Drops.remaining,
      ]).toEqual([
        S2C_OP.GAME_PLAYER_EVENT,
        (GAME_EVENT_SUB_OP.ELIMINATE << 4) | 1,
        160,
        200,
        255,
        2,
        3,
        4,
        1,
        5,
        6,
        2,
        0,
      ]);
      await cH.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT);
      await cG.waitForOpcode(S2C_OP.GAME_RETURN_TO_ROOM);

      // 3. Practice room on 2-spawn map ("Mine99") with charId=12 (Random): S2C 113 includes human+AI and clamps spawnSpot < 2 & charId <= 7
      const eP = await enterChannelClient(ports.gamePort, [{ charId: "p34Prac", charSn: lP.chars[0]!.charSn }]);
      cP = eP.client;
      await cP.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      cP.send(PacketWriter.base(C2S_OP.CREATE_PRACTICE_ROOM, 2).u8(1).u8(1).u32(0));
      await cP.waitForOpcode(S2C_OP.PRACTICE_ROOM_RESULT);
      const mine99Id = server.smartData.maps.findIndex((m) => m === "Mine99");
      expect(mine99Id).toBeGreaterThanOrEqual(0);
      cP.send(PacketWriter.base(C2S_OP.CHANGE_ROOM_MAP, 2).u16(mine99Id).u32(0));
      cP.send(PacketWriter.base(C2S_OP.SELECT_SLOT_CHARACTER, 2).u8(0).u8(12)); // Random(12)
      await Bun.sleep(20);
      cP.drainQueue();

      cP.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      const r113Prac = new PacketReader((await cP.waitForOpcode(S2C_OP.GAME_START_MATCH)).payload, 3);
      expect(r113Prac.u16()).toBe(S2C_OP.GAME_START_MATCH);
      r113Prac.u32(); // roomKey
      expect(r113Prac.u16()).toBe(mine99Id);
      expect(r113Prac.str()).toBe("Mine99");
      r113Prac.u32();
      expect([r113Prac.u8(), r113Prac.u8()]).toEqual([ROOM_MODE.PRACTICE, 1]);
      expect(r113Prac.u8()).toBe(2); // human slot 0 + default AI slot 1
      for (let i = 0; i < 2; i++) {
        expect(r113Prac.u8()).toBe(i);
        expect(r113Prac.u8()).toBeLessThan(2); // Mine99 has only 2 spawns!
        expect(r113Prac.u8()).toBeLessThanOrEqual(10); // Random(12) resolved to valid 0..7!
        r113Prac.u8(); // colorId
        expect(r113Prac.u8()).toBe(0);
        expect(r113Prac.i32()).toBe(-1);
      }
      expect(r113Prac.u8()).toBe(0);
      expect(r113Prac.remaining).toBe(0);
    } finally {
      cH?.close();
      cG?.close();
      cP?.close();
      server.rooms.kartFinishLap = prevKartFinishLap;
      server.rooms.kartMinProgressIntervalMs = prevKartMinProgressIntervalMs;
      server.rooms.matchReturnDelayMs = prevMatchReturnDelayMs;
    }
  });

  test("Pass 36: Native CA.exe C2S 117 subCode parsing, C2S 119 u16 CGORabbit + -1 escape, C2S 113 0x00 consume & 0x30 blink norm", async () => {
    const { store, ports } = server;
    const acc1 = store.createAccountWithCharacter("p36_h1", "pw", "P36H1", 1, 1);
    const acc2 = store.createAccountWithCharacter("p36_g2", "pw", "P36G2", 2, 2);
    const hChar = acc1.characters[0]!;
    store.grantItemToChar(hChar.sn, 1001, 5, 30);

    let c1: SimClient | undefined;
    let c2: SimClient | undefined;
    try {
      const l1 = await performFullLogin(ports.loginPort, hChar.char_id, "pw");
      const l2 = await performFullLogin(ports.loginPort, "p36_g2", "pw");
      c1 = (await enterChannelClient(ports.gamePort, [{ charId: hChar.char_id, charSn: l1.chars[0]!.charSn }])).client;
      c2 = (await enterChannelClient(ports.gamePort, [{ charId: "p36_g2", charSn: l2.chars[0]!.charSn }])).client;
      await c1.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      await c2.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      c1.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2)
          .str("三十六原生協定房")
          .str("")
          .u8(0)
          .u8(1)
          .u8(1)
          .u8(ROOM_MODE.RABBIT_CATCH)
          .u32(0),
      );
      const r79 = new PacketReader((await c1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79.u16();
      r79.u8();
      const roomIdx = r79.u16();
      const roomSn = r79.u32();
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

      c2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(roomIdx).u32(roomSn).u8(0).u8(1).u8(1));
      await c2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      c1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await c1.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await c2.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await c1.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      await c2.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      // 1. Native C2S 117 variants (must NEVER throw RangeError on subCode 1/2/8/9/10 non-string payloads!)
      c2.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.NPC_SCRIPT_EMOTE, 2).u16(12).u16(0).str("hi"));
      c1.send(PacketWriter.base(C2S_OP.NPC_SCRIPT_EMOTE, 2).u16(12).u16(1).u8(7));
      c1.send(PacketWriter.base(C2S_OP.NPC_SCRIPT_EMOTE, 2).u16(12).u16(2).u32(0x12345678).u16(4));
      c1.send(PacketWriter.base(C2S_OP.NPC_SCRIPT_EMOTE, 2).u16(12).u16(2).u32(0x12345678).u16(6).u16(320).u16(240));
      c1.send(PacketWriter.base(C2S_OP.NPC_SCRIPT_EMOTE, 2).u16(12).u16(8).u16(160).u16(200));
      c1.send(PacketWriter.base(C2S_OP.NPC_SCRIPT_EMOTE, 2).u16(12).u16(9).u16(40).u16(80));
      c1.send(PacketWriter.base(C2S_OP.NPC_SCRIPT_EMOTE, 2).u16(12).u16(10).u16(120).u16(160));
      const seen149Coords: Array<[number, number, number]> = [];
      for (let i = 0; i < 7; i++) {
        const f149 = await c2.waitForOpcode(S2C_OP.GAME_PLAYER_DISCONNECTED);
        const r149 = new PacketReader(f149.payload, 3);
        expect(r149.u16()).toBe(S2C_OP.GAME_PLAYER_DISCONNECTED);
        expect(r149.u16()).toBe(12);
        seen149Coords.push([r149.u8(), r149.i16(), r149.i16()]);
        await c2.waitForOpcode(S2C_OP.ROOM_QUICK_ITEM_OR_GAME_SYNC);
      }
      expect(seen149Coords).toEqual([
        [0, 0, 0],
        [1, 0, 0],
        [2, 0, 0],
        [2, 320, 240],
        [8, 160, 200],
        [9, 40, 80],
        [10, 120, 160],
      ]);

      // 2. Native CA.exe u16 C2S 119 CGORabbit (16B CATCH -> slot 1, 10B HOP, 12B STEER, 10B GOAL, 16B CATCH -1 escape, 4B DESPAWN)
      c2.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.NPC_BOSS_OR_GHOST_ACTION, 2)
          .u16(RABBIT_CATCH_SUB_OP.CATCH)
          .u16(1)
          .u32(88)
          .u32(1)
          .u16(120)
          .u16(160),
      );
      const r149Catch = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_PLAYER_DISCONNECTED)).payload, 3);
      expect([r149Catch.u16(), r149Catch.u16(), r149Catch.u8(), r149Catch.i16(), r149Catch.i16()]).toEqual([
        S2C_OP.GAME_PLAYER_DISCONNECTED,
        88,
        RABBIT_CATCH_SUB_OP.CATCH,
        120,
        160,
      ]);
      const r155Catch = new PacketReader((await c2.waitForOpcode(S2C_OP.RABBIT_CATCH_SCORES)).payload, 3);
      expect([
        r155Catch.u16(),
        r155Catch.u16(),
        r155Catch.u16(),
        r155Catch.u16(),
        r155Catch.u16(),
        r155Catch.u16(),
      ]).toEqual([S2C_OP.RABBIT_CATCH_SCORES, 0, 0, RABBIT_CATCH_SUB_OP.CATCH, 0, 0]);

      c1.send(PacketWriter.base(C2S_OP.NPC_BOSS_OR_GHOST_ACTION, 2).u16(RABBIT_CATCH_SUB_OP.HOP).u32(88).u16(5).u16(6));
      const r149Hop = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_PLAYER_DISCONNECTED)).payload, 3);
      expect([r149Hop.u16(), r149Hop.u16(), r149Hop.u8(), r149Hop.i16(), r149Hop.i16()]).toEqual([
        S2C_OP.GAME_PLAYER_DISCONNECTED,
        88,
        RABBIT_CATCH_SUB_OP.HOP,
        5,
        6,
      ]);

      c1.send(
        PacketWriter.base(C2S_OP.NPC_BOSS_OR_GHOST_ACTION, 2)
          .u16(RABBIT_CATCH_SUB_OP.STEER)
          .u16(2)
          .u32(88)
          .u16(7)
          .u16(8),
      );
      const r149Steer = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_PLAYER_DISCONNECTED)).payload, 3);
      expect([r149Steer.u16(), r149Steer.u16(), r149Steer.u8(), r149Steer.i16(), r149Steer.i16()]).toEqual([
        S2C_OP.GAME_PLAYER_DISCONNECTED,
        88,
        RABBIT_CATCH_SUB_OP.STEER,
        7,
        8,
      ]);

      c1.send(PacketWriter.base(C2S_OP.NPC_BOSS_OR_GHOST_ACTION, 2).u16(RABBIT_CATCH_SUB_OP.GOAL).u32(88).u16(9).u16(10));
      const r149Goal = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_PLAYER_DISCONNECTED)).payload, 3);
      expect([r149Goal.u16(), r149Goal.u16(), r149Goal.u8(), r149Goal.i16(), r149Goal.i16()]).toEqual([
        S2C_OP.GAME_PLAYER_DISCONNECTED,
        88,
        RABBIT_CATCH_SUB_OP.GOAL,
        9,
        10,
      ]);
      const r155Goal = new PacketReader((await c2.waitForOpcode(S2C_OP.RABBIT_CATCH_SCORES)).payload, 3);
      expect([
        r155Goal.u16(),
        r155Goal.u16(),
        r155Goal.u16(),
        r155Goal.u16(),
        r155Goal.u16(),
        r155Goal.u16(),
      ]).toEqual([S2C_OP.RABBIT_CATCH_SCORES, 0, 0, RABBIT_CATCH_SUB_OP.GOAL, 0, 0]);

      c2.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.NPC_BOSS_OR_GHOST_ACTION, 2)
          .u16(RABBIT_CATCH_SUB_OP.CATCH)
          .u16(1)
          .u32(88)
          .u32(0xffffffff)
          .u16(11)
          .u16(12),
      );
      const r149Esc = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_PLAYER_DISCONNECTED)).payload, 3);
      expect([r149Esc.u16(), r149Esc.u16(), r149Esc.u8(), r149Esc.i16(), r149Esc.i16()]).toEqual([
        S2C_OP.GAME_PLAYER_DISCONNECTED,
        88,
        2,
        11,
        12,
      ]);

      c1.send(PacketWriter.base(C2S_OP.NPC_BOSS_OR_GHOST_ACTION, 2).u16(RABBIT_CATCH_SUB_OP.DESPAWN).u16(88));
      const r149Desp = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_PLAYER_DISCONNECTED)).payload, 3);
      expect([r149Desp.u16(), r149Desp.u16(), r149Desp.u8()]).toEqual([S2C_OP.GAME_PLAYER_DISCONNECTED, 88, 2]);
      expect(c2.drainQueue().some((f) => f.opcode === S2C_OP.RABBIT_CATCH_SCORES)).toBe(false);

      // 3. C2S 113 0x30 (NEEDLE_GHOST) 7B native teammate rescue ([x, y, rescuerSlot=1, invuln=0]) -> S2C 144 [x, y, 0]
      //    and needle escape ([x, y, 255, invuln=1]) -> S2C 144 [x, y, 1]
      c2.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.NEEDLE_GHOST << 4) | 0)
          .u16(240)
          .u16(320)
          .u8(1)
          .u8(0),
      );
      const r144Touch = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT)).payload, 3);
      expect([
        r144Touch.u16(),
        r144Touch.u8(),
        r144Touch.u16(),
        r144Touch.u16(),
        r144Touch.u8(),
        r144Touch.remaining,
      ]).toEqual([S2C_OP.GAME_PLAYER_EVENT, (GAME_EVENT_SUB_OP.NEEDLE_GHOST << 4) | 0, 240, 320, 0, 0]);

      c1.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.NEEDLE_GHOST << 4) | 0)
          .u16(260)
          .u16(340)
          .u8(255)
          .u8(1),
      );
      const r144Needle = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT)).payload, 3);
      expect([
        r144Needle.u16(),
        r144Needle.u8(),
        r144Needle.u16(),
        r144Needle.u16(),
        r144Needle.u8(),
        r144Needle.remaining,
      ]).toEqual([S2C_OP.GAME_PLAYER_EVENT, (GAME_EVENT_SUB_OP.NEEDLE_GHOST << 4) | 0, 260, 340, 1, 0]);

      // 4. C2S 113 0x00 (BUBBLE_TRAP) 12B native item consume ([x, y, freeUsed=0, kind=5, cashConsumed=2, u32 itemId=1001]) -> total 15 -> 13 (starter 10 -> 8)
      c1.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.BUBBLE_TRAP << 4) | 0)
          .u16(100)
          .u16(140)
          .u8(0)
          .u8(5)
          .u8(2)
          .u32(1001),
      );
      const r144ItemUse = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT)).payload, 3);
      expect([
        r144ItemUse.u16(),
        r144ItemUse.u8(),
        r144ItemUse.u16(),
        r144ItemUse.u16(),
        r144ItemUse.u8(),
        r144ItemUse.u8(),
        r144ItemUse.u8(),
      ]).toEqual([S2C_OP.GAME_PLAYER_EVENT, (GAME_EVENT_SUB_OP.BUBBLE_TRAP << 4) | 0, 100, 140, 0, 5, 2]);
      const qty1001 = store
        .getInventory(hChar.sn)
        .filter((it) => it.item_id === 1001)
        .reduce((acc, it) => acc + it.qty, 0);
      expect(qty1001).toBe(13);
    } finally {
      c1?.close();
      c2?.close();
    }
  });

  test("Pass 37: Full Audit Regression (C2S 5/6 ticket boundaries, C2S 38 token auth, slot_type=38 permanent changer, SaveFxItem collision, C2S 65/66/289 profile privacy, unauth social-list guards, C2S 147 udpIp, C2S 126->157, C2S 113 0xF0, C2S 295->103 & Admin player_reports)", async () => {
    const { store, ports } = server;
    const acc1 = store.createAccountWithCharacter("p37_h1", "pw", "P37H1", 1, 1);
    const acc2 = store.createAccountWithCharacter("p37_g2", "pw", "P37G2", 2, 2);
    const acc3 = store.createAccountWithCharacter("p37_i3", "pw", "P37I3", 1, 1);
    const hChar = acc1.characters[0]!;
    const iChar = acc3.characters[0]!;
    expect(store.setCouple(hChar.sn, iChar.sn)).toBe(true);
    expect(store.updateCoupleMessage(hChar.sn, "P37 couple message")).toBe(true);
    store.grantCurrency(hChar.sn, 5000, 1000);
    const timedInv = store.grantItemToChar(hChar.sn, 1001, 1, 7)!;
    expect(timedInv.expires_at_ms).toBeGreaterThan(0);

    // Seed slot_type=38 changer (item_id=9038) and colliding shop catalog item whose item_id === timedInv.sn
    store.upsertShopItem({
      item_id: 9038,
      name: "永久變更券",
      slot_type: 38,
      part_slot: 0,
      price_lucci: 100,
      price_cash: 0,
      period_days: 1,
      qty: 1,
    });
    store.upsertShopItem({
      item_id: timedInv.sn,
      name: "碰撞測試道具",
      slot_type: 2,
      part_slot: 0,
      price_lucci: 0,
      price_cash: 9999,
      period_days: 1,
      qty: 1,
    });

    let c1: SimClient | undefined;
    let c2: SimClient | undefined;
    let c3: SimClient | undefined;
    let unauthChannel: SimClient | undefined;
    let returnedChannel: SimClient | undefined;
    let unauthProfile: SimClient | undefined;
    let badShop0: SimClient | undefined;
    let badShopBadTok: SimClient | undefined;
    let goodShop: SimClient | undefined;
    try {
      // C2S 6 cannot authorize by guessing a character ID/SN; a C2S 5 redirect is required first.
      unauthChannel = await SimClient.connect("127.0.0.1", ports.gamePort);
      unauthChannel.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(hChar.char_id)
          .u32(hChar.sn)
          .u32(hChar.sn)
          .u8(0)
          .u32(0)
          .u32(0),
      );
      const rUnauthChannel = new PacketReader((await unauthChannel.waitForOpcode(S2C_OP.CHANNEL_ERROR)).payload, 3);
      expect([rUnauthChannel.u16(), rUnauthChannel.u8(), rUnauthChannel.str()]).toEqual([
        S2C_OP.CHANNEL_ERROR,
        0,
        "ErrChannelAuth",
      ]);
      expect(unauthChannel.drainQueue().some((f) => f.opcode === S2C_OP.CHARACTER_INFO_SYNC)).toBe(false);
      unauthChannel.close();
      unauthChannel = undefined;

      // Credentials alone on a channel socket do not replace the C2S 5 redirect ticket.
      unauthChannel = await SimClient.connect("127.0.0.1", ports.gamePort);
      unauthChannel.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(1)
          .encStr(hChar.char_id, SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("pw", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .buffer(new Uint8Array(16))
          .u32(0),
      );
      const rLoginOnChannelSocket = await unauthChannel.waitForOpcode(S2C_OP.LOGIN_RESULT);
      expect(parseS2C4Success(rLoginOnChannelSocket).map((c) => c.charSn)).toContain(hChar.sn);
      unauthChannel.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(hChar.char_id)
          .u32(hChar.sn)
          .u32(hChar.sn)
          .u8(0)
          .u32(0)
          .u32(0),
      );
      const rChannelLoginBypass = new PacketReader(
        (await unauthChannel.waitForOpcode(S2C_OP.CHANNEL_ERROR)).payload,
        3,
      );
      expect([rChannelLoginBypass.u16(), rChannelLoginBypass.u8(), rChannelLoginBypass.str()]).toEqual([
        S2C_OP.CHANNEL_ERROR,
        0,
        "ErrChannelAuth",
      ]);
      expect(unauthChannel.drainQueue().some((f) => f.opcode === S2C_OP.CHARACTER_INFO_SYNC)).toBe(false);
      unauthChannel.close();
      unauthChannel = undefined;

      // Unauthenticated login sockets cannot query profiles or user-page data.
      unauthProfile = await SimClient.connect("127.0.0.1", ports.loginPort);
      unauthProfile.send(PacketWriter.base(C2S_OP.QUERY_USER_INFO, 2).str(hChar.char_id).u8(1));
      const rUnauth70 = new PacketReader((await unauthProfile.waitForOpcode(S2C_OP.USER_INFO_RESULT)).payload, 3);
      expect([rUnauth70.u16(), rUnauth70.u32LE()]).toEqual([S2C_OP.USER_INFO_RESULT, 0]);
      unauthProfile.send(PacketWriter.base(C2S_OP.QUERY_USER_PAGE_PROFILE, 2).str(hChar.char_id));
      const rUnauth224 = new PacketReader((await unauthProfile.waitForOpcode(S2C_OP.MY_PAGE_PROFILE_RESULT)).payload, 3);
      expect([rUnauth224.u16(), rUnauth224.u8()]).toEqual([S2C_OP.MY_PAGE_PROFILE_RESULT, 0]);
      const rUnauth220 = new PacketReader((await unauthProfile.waitForOpcode(S2C_OP.USER_PAGE_AVATAR)).payload, 3);
      expect([rUnauth220.u16(), rUnauth220.u8(), rUnauth220.u16()]).toEqual([S2C_OP.USER_PAGE_AVATAR, 0, 0]);
      unauthProfile.send(PacketWriter.base(C2S_OP.QUERY_COUPLE_AVATAR_PAGE, 2).str(hChar.char_id));
      const rUnauth221 = new PacketReader((await unauthProfile.waitForOpcode(S2C_OP.COUPLE_PARTNER_AVATAR)).payload, 3);
      expect([
        rUnauth221.u16(),
        rUnauth221.u8(),
        rUnauth221.u16(),
        rUnauth221.u8(),
        rUnauth221.u16(),
        rUnauth221.u16(),
        rUnauth221.u32(),
        rUnauth221.u32(),
        rUnauth221.remaining,
      ]).toEqual([S2C_OP.COUPLE_PARTNER_AVATAR, 0, 0, 1, 0, 0, 0, 0, 0]);
      unauthProfile.send(PacketWriter.base(C2S_OP.QUERY_COUPLE_MESSAGE, 2).str(hChar.char_id));
      const rUnauth222 = new PacketReader((await unauthProfile.waitForOpcode(S2C_OP.COUPLE_PARTNER_MESSAGE)).payload, 3);
      expect([rUnauth222.u16(), rUnauth222.str(), rUnauth222.remaining]).toEqual([
        S2C_OP.COUPLE_PARTNER_MESSAGE,
        "",
        0,
      ]);
      unauthProfile.close();
      unauthProfile = undefined;

      // A valid login cannot mint a ticket for an exchange channel that is not configured.
      unauthProfile = await SimClient.connect("127.0.0.1", ports.loginPort);
      unauthProfile.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(1)
          .encStr(hChar.char_id, SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("pw", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .buffer(new Uint8Array(16))
          .u32(0),
      );
      expect(parseS2C4Success(await unauthProfile.waitForOpcode(S2C_OP.LOGIN_RESULT)).map((c) => c.charSn)).toContain(hChar.sn);
      unauthProfile.send(PacketWriter.base(C2S_OP.SELECT_CHANNEL_SERVER, 2).u8(CHANNEL_TYPE.EXCHANGE_MARKET).u32(0));
      const rUnconfiguredChannel = new PacketReader(
        (await unauthProfile.waitForOpcode(S2C_OP.CHANNEL_ERROR)).payload,
        3,
      );
      expect([rUnconfiguredChannel.u16(), rUnconfiguredChannel.u8(), rUnconfiguredChannel.str()]).toEqual([
        S2C_OP.CHANNEL_ERROR,
        0,
        "ErrChannelNotFound",
      ]);
      const rUnconfiguredRedirect = new PacketReader(
        (await unauthProfile.waitForOpcode(S2C_OP.CHANNEL_REDIRECT)).payload,
        3,
      );
      expect([rUnconfiguredRedirect.u16(), rUnconfiguredRedirect.u8()]).toEqual([S2C_OP.CHANNEL_REDIRECT, 0]);
      unauthProfile.close();
      unauthProfile = undefined;
      unauthChannel = await SimClient.connect("127.0.0.1", ports.gamePort);
      unauthChannel.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(hChar.char_id)
          .u32(hChar.sn)
          .u32(hChar.sn)
          .u8(0)
          .u32(0)
          .u32(0),
      );
      const rNoSpoofedTypeTicket = new PacketReader(
        (await unauthChannel.waitForOpcode(S2C_OP.CHANNEL_ERROR)).payload,
        3,
      );
      expect([rNoSpoofedTypeTicket.u16(), rNoSpoofedTypeTicket.u8(), rNoSpoofedTypeTicket.str()]).toEqual([
        S2C_OP.CHANNEL_ERROR,
        0,
        "ErrChannelAuth",
      ]);
      unauthChannel.close();
      unauthChannel = undefined;

      const l1 = await performFullLogin(ports.loginPort, hChar.char_id, "pw");
      const l2 = await performFullLogin(ports.loginPort, "p37_g2", "pw");
      const l3 = await performFullLogin(ports.loginPort, "p37_i3", "pw");
      c1 = (await enterChannelClient(ports.gamePort, [{ charId: hChar.char_id, charSn: l1.chars[0]!.charSn }])).client;
      c2 = (await enterChannelClient(ports.gamePort, [{ charId: "p37_g2", charSn: l2.chars[0]!.charSn }])).client;
      c3 = (await enterChannelClient(ports.gamePort, [{ charId: "p37_i3", charSn: l3.chars[0]!.charSn }])).client;
      await c1.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      await c2.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      await c3.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      // An already-active lobby session cannot mint another C2S 5 channel ticket.
      c1.send(PacketWriter.base(C2S_OP.SELECT_CHANNEL_SERVER, 2).u8(10).u32(0));
      const rLobbyC2S5 = new PacketReader((await c1.waitForOpcode(S2C_OP.CHANNEL_REDIRECT)).payload, 3);
      expect([rLobbyC2S5.u16(), rLobbyC2S5.u8()]).toEqual([S2C_OP.CHANNEL_REDIRECT, 0]);
      unauthChannel = await SimClient.connect("127.0.0.1", ports.gamePort);
      unauthChannel.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(hChar.char_id)
          .u32(hChar.sn)
          .u32(hChar.sn)
          .u8(0)
          .u32(0)
          .u32(0),
      );
      const rNoLobbyTicket = new PacketReader((await unauthChannel.waitForOpcode(S2C_OP.CHANNEL_ERROR)).payload, 3);
      expect([rNoLobbyTicket.u16(), rNoLobbyTicket.u8(), rNoLobbyTicket.str()]).toEqual([
        S2C_OP.CHANNEL_ERROR,
        0,
        "ErrChannelAuth",
      ]);
      unauthChannel.close();
      unauthChannel = undefined;

      // Unauthenticated lobby sockets cannot enumerate online/social users through C2S 64/296.
      unauthProfile = await SimClient.connect("127.0.0.1", ports.loginPort);
      unauthProfile.send(PacketWriter.base(C2S_OP.REQUEST_ONLINE_USER_LIST, 2).u16(0));
      const rUnauth69 = new PacketReader((await unauthProfile.waitForOpcode(S2C_OP.ONLINE_USER_LIST)).payload, 3);
      expect([rUnauth69.u16(), rUnauth69.u16(), rUnauth69.u8(), rUnauth69.remaining]).toEqual([
        S2C_OP.ONLINE_USER_LIST,
        0,
        0,
        0,
      ]);
      unauthProfile.send(PacketWriter.base(C2S_OP.REFRESH_LOBBY_SOCIAL_LISTS, 2));
      const rUnauth66 = new PacketReader((await unauthProfile.waitForOpcode(S2C_OP.FRIEND_OR_GUILD_USER_LIST)).payload, 3);
      expect([rUnauth66.u16(), rUnauth66.u16(), rUnauth66.u8(), rUnauth66.remaining]).toEqual([
        S2C_OP.FRIEND_OR_GUILD_USER_LIST,
        0,
        0,
        0,
      ]);
      const rUnauth69Refresh = new PacketReader((await unauthProfile.waitForOpcode(S2C_OP.ONLINE_USER_LIST)).payload, 3);
      expect([rUnauth69Refresh.u16(), rUnauth69Refresh.u16(), rUnauth69Refresh.u8(), rUnauth69Refresh.remaining]).toEqual([
        S2C_OP.ONLINE_USER_LIST,
        0,
        0,
        0,
      ]);
      const rUnauth240 = new PacketReader((await unauthProfile.waitForOpcode(S2C_OP.LOBBY_TOP_USERS)).payload, 3);
      expect([rUnauth240.u16(), rUnauth240.u8(), rUnauth240.remaining]).toEqual([S2C_OP.LOBBY_TOP_USERS, 0, 0]);
      unauthProfile.close();
      unauthProfile = undefined;

      // 1. Dedicated Shop C2S 38 rejects token=0 and invalid token, accepts issued C2S 37 token
      badShop0 = await SimClient.connectShop("127.0.0.1", ports.shopPort);
      badShop0.send(PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2).u8(1).u8(1).str(hChar.char_id).u32(hChar.sn).u8(0).u32(0));
      const rBad0 = new PacketReader((await badShop0.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).payload, 3);
      expect([rBad0.u16(), rBad0.u8()]).toEqual([S2C_OP.CHARACTER_INFO_SYNC, 1]);
      const cashBeforeUnauthShopBuy = store.getAccountById(acc1.account.id)!.cash;
      const itemQtyBeforeUnauthShopBuy = store.getInventory(hChar.sn).reduce((sum, it) => sum + it.qty, 0);
      badShop0.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(9038).u32(0).u32(timedInv.sn));
      await Bun.sleep(15);
      expect(badShop0.drainQueue().some((frame) => frame.opcode === S2C_OP.SHOP_BUY_RESULT)).toBe(false);
      expect(store.getAccountById(acc1.account.id)!.cash).toBe(cashBeforeUnauthShopBuy);
      expect(store.getInventory(hChar.sn).reduce((sum, it) => sum + it.qty, 0)).toBe(itemQtyBeforeUnauthShopBuy);

      badShopBadTok = await SimClient.connectShop("127.0.0.1", ports.shopPort);
      badShopBadTok.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2).u8(1).u8(1).str(hChar.char_id).u32(hChar.sn).u8(0).u32(0x12345678),
      );
      const rBadTok = new PacketReader((await badShopBadTok.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).payload, 3);
      expect([rBadTok.u16(), rBadTok.u8()]).toEqual([S2C_OP.CHARACTER_INFO_SYNC, 1]);
      const shopAuthRuntime = (server.router as unknown as {
        rt: { rateLimitBuckets: Map<string, { timestamps: number[] }> };
      }).rt;
      expect(shopAuthRuntime.rateLimitBuckets.get("shop-token-failure:ip:127.0.0.1")?.timestamps).toHaveLength(1);

      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0));
      const r48 = new PacketReader((await c1.waitForOpcode(S2C_OP.SHOP_REDIRECT)).payload, 3);
      expect([r48.u16(), r48.u8(), r48.u8()]).toEqual([S2C_OP.SHOP_REDIRECT, 1, 1]);
      const shopToken = r48.u32();
      expect(shopToken).not.toBe(0);

      goodShop = await SimClient.connectShop("127.0.0.1", ports.shopPort);
      goodShop.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(1)
          .u8(1)
          .str(hChar.char_id)
          .u32(hChar.sn)
          .u8(0)
          .u32(shopToken),
      );
      await goodShop.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      await goodShop.waitForOpcode(S2C_OP.INVENTORY_SYNC);

      // A Shop-scoped session cannot mint a channel ticket or escalate its token purpose.
      goodShop.send(PacketWriter.base(C2S_OP.SELECT_CHANNEL_SERVER, 2).u8(10).u32(0));
      const rShopC2S5 = new PacketReader((await goodShop.waitForOpcode(S2C_OP.CHANNEL_REDIRECT)).payload, 3);
      expect([rShopC2S5.u16(), rShopC2S5.u8()]).toEqual([S2C_OP.CHANNEL_REDIRECT, 0]);
      unauthChannel = await SimClient.connect("127.0.0.1", ports.gamePort);
      unauthChannel.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(hChar.char_id)
          .u32(hChar.sn)
          .u32(hChar.sn)
          .u8(0)
          .u32(0)
          .u32(0),
      );
      const rNoShopTicket = new PacketReader((await unauthChannel.waitForOpcode(S2C_OP.CHANNEL_ERROR)).payload, 3);
      expect([rNoShopTicket.u16(), rNoShopTicket.u8(), rNoShopTicket.str()]).toEqual([
        S2C_OP.CHANNEL_ERROR,
        0,
        "ErrChannelAuth",
      ]);
      unauthChannel.close();
      unauthChannel = undefined;

      // 2. SaveFxItem (`C2S 288`) checks owned inventory SN BEFORE shop_catalog (colliding ID must NOT spend 9999 cash!)
      const cashBeforeSaveFx = store.getAccountById(acc1.account.id)!.cash;
      goodShop.drainQueue();
      goodShop.send(PacketWriter.base(C2S_OP.SHOP_CART_CHECKOUT_SAVE_FXITEM, 2).u32(0).u32(1).u32(timedInv.sn).u32(0).u32(0));
      await goodShop.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(store.getAccountById(acc1.account.id)!.cash).toBe(cashBeforeSaveFx);

      // 3. Buy slot_type=38 changer (`item_id=9038`) targeting `timedInv.sn` -> turns permanent (OLE 100000.0) & consumes changer!
      goodShop.drainQueue();
      goodShop.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(9038).u32(0).u32(timedInv.sn));
      const r199 = new PacketReader((await goodShop.waitForOpcode(S2C_OP.SHOP_BUY_RESULT)).payload, 3);
      expect([r199.u16(), r199.u8()]).toEqual([S2C_OP.SHOP_BUY_RESULT, SHOP_BUY_RESULT.OK]);
      const f194AfterPerm = await goodShop.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      const r194Perm = new PacketReader(f194AfterPerm.payload, 3);
      r194Perm.u16();
      r194Perm.u8();
      const invCnt = r194Perm.u32();
      let foundPerm = false;
      let foundChanger = false;
      for (let i = 0; i < invCnt; i++) {
        const it = readInventoryItem(r194Perm);
        if (it.itemSn === timedInv.sn) {
          expect(it.expiresAtMs).toBeGreaterThan(Date.UTC(2170, 0, 1));
          foundPerm = true;
        }
        if (it.itemId === 9038) foundChanger = true;
      }
      expect(foundPerm).toBe(true);
      expect(foundChanger).toBe(false);
      expect(store.getInventoryItem(hChar.sn, timedInv.sn)!.expires_at_ms).toBe(0);
      goodShop.close();

      // 4. C2S 295 -> S2C 103 only when inShop === true (set via C2S 38 on channel TCP, cleared on C2S 317)
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.SHOP_ENTRY_SYNC_ACK, 2).u8(0));
      await Bun.sleep(20);
      expect(c1.drainQueue().some((f) => f.opcode === S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC)).toBe(false);

      c1.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2).u8(2).u8(1).str(hChar.char_id).u32(hChar.sn).u8(0).u32(0),
      );
      await c1.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.SHOP_ENTRY_SYNC_ACK, 2).u8(0));
      const r103Shop = new PacketReader((await c1.waitForOpcode(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC)).payload, 3);
      expect([r103Shop.u16(), r103Shop.u8(), r103Shop.u32()]).toEqual([S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC, 0, hChar.sn]);
      c1.send(PacketWriter.base(C2S_OP.LEAVE_SHOP, 2).u8(0));
      await c1.waitForOpcode(S2C_OP.STAGE_REDIRECT);
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.SHOP_ENTRY_SYNC_ACK, 2).u8(0));
      await Bun.sleep(20);
      expect(c1.drainQueue().some((f) => f.opcode === S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC)).toBe(false);

      // 5. C2S 65 full profile save + Room create/invite (`S2C 25` non-exchange omits invite_kind) + C2S 66 -> S2C 70 isSelf=1 vs 0 + roomName
      c1.send(
        PacketWriter.base(C2S_OP.SAVE_MY_PAGE_PROFILE, 2)
          .u8(0)
          .str("")
          .str("板橋小王")
          .u8(1)
          .str("大家好")
          .u8(0) // private profile; server must derive view permission, not trust C2S 66's self byte
          .str("新北市")
          .u16(0)
          .str("加油")
          .u8(0),
      );
      await c1.waitForOpcode(S2C_OP.MY_PAGE_PROFILE_RESULT);

      // Invalid local slots must not silently target the active character for profile writes.
      c1.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.SAVE_MY_PAGE_PROFILE, 2)
          .u8(0xff)
          .str("")
          .str("被拒絕的名字")
          .u8(1)
          .str("invalid-slot profile write")
          .u8(1)
          .str("invalid-slot comment")
          .u16(0)
          .str("")
          .u8(0),
      );
      await Bun.sleep(20);
      expect(store.getCharacterBySn(hChar.sn)?.intro).toBe("大家好");
      expect(store.getCharacterBySn(hChar.sn)?.profile_public).toBe(0);
      expect(c1.drainQueue().some((frame) => frame.opcode === S2C_OP.MY_PAGE_PROFILE_RESULT)).toBe(false);

      c1.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2)
          .str("三十七審計房")
          .str("")
          .u8(0)
          .u8(1)
          .u8(1)
          .u8(ROOM_MODE.STAGE_CLEAR)
          .u32(0),
      );
      const r79 = new PacketReader((await c1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79.u16();
      r79.u8();
      const roomIdx = r79.u16();
      const roomSn = r79.u32();
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

      c3.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.INVITE_USER_TO_ROOM_OR_EXCHANGE, 2).u16(roomIdx).u32(roomSn).str("p37_i3").u8(0));
      const r25 = new PacketReader((await c3.waitForOpcode(S2C_OP.ROOM_INVITE_RECEIVED)).payload, 3);
      expect([r25.u16(), r25.u16(), r25.u32(), r25.str(), r25.str(), r25.remaining]).toEqual([
        S2C_OP.ROOM_INVITE_RECEIVED,
        roomIdx,
        roomSn,
        hChar.nick,
        "",
        0,
      ]);

      c2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(roomIdx).u32(roomSn).u8(0).u8(1).u8(1));
      await c2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);

      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.QUERY_USER_INFO, 2).str(hChar.char_id).u8(1));
      const r70Self = new PacketReader((await c1.waitForOpcode(S2C_OP.USER_INFO_RESULT)).payload, 3);
      const u8S = () => r70Self.u8();
      expect([r70Self.u16(), r70Self.u32LE(), r70Self.u32LE(), u8S()]).toEqual([S2C_OP.USER_INFO_RESULT, 1, 1, 1]);
      expect([r70Self.str(), u8S(), r70Self.str(), r70Self.str(), u8S()]).toEqual(["板橋小王", 1, "大家好", "新北市", 0]);
      for (let i = 0; i < 5; i++) r70Self.u32LE();
      u8S(); // level
      r70Self.u32LE(); // channelIdx
      expect([r70Self.str(), r70Self.u16LE(), r70Self.str()]).toEqual(["自由頻道 1", roomIdx + 1, "三十七審計房"]);
      r70Self.u32LE(); u8S();
      for (let i = 0; i < 7; i++) r70Self.u32LE();
      for (let i = 0; i < 10; i++) { r70Self.u32LE(); u8S(); r70Self.u32LE(); }
      r70Self.u32LE(); r70Self.u32LE(); r70Self.str(); r70Self.u16LE();
      expect([r70Self.str(), r70Self.str(), r70Self.str()]).toEqual([
        hChar.char_id,
        hChar.nick,
        "",
      ]);

      c2.drainQueue();
      c2.send(PacketWriter.base(C2S_OP.QUERY_USER_INFO, 2).str(hChar.char_id).u8(1)); // Forged self flag is ignored.
      const r70Peer = new PacketReader((await c2.waitForOpcode(S2C_OP.USER_INFO_RESULT)).payload, 3);
      expect([r70Peer.u16(), r70Peer.u32LE(), r70Peer.u32LE()]).toEqual([S2C_OP.USER_INFO_RESULT, 1, 0]);
      expect([r70Peer.str(), r70Peer.u8(), r70Peer.str(), r70Peer.str(), r70Peer.u8()]).toEqual([
        "", // Private peer real name is withheld by the server as PII.
        0,
        "",
        "",
        0,
      ]);

      // C2S 293 must not bypass the target's private-profile setting for couple text.
      // C2S 290 still returns the avatar/record, consistent with C2S 289's public avatar response.
      c2.send(PacketWriter.base(C2S_OP.QUERY_COUPLE_AVATAR_PAGE, 2).str(hChar.char_id));
      const r221Private = new PacketReader((await c2.waitForOpcode(S2C_OP.COUPLE_PARTNER_AVATAR)).payload, 3);
      expect(r221Private.u16()).toBe(S2C_OP.COUPLE_PARTNER_AVATAR);
      const privateAvatarEquipCount = r221Private.u8();
      for (let i = 0; i < privateAvatarEquipCount; i++) {
        r221Private.u8();
        r221Private.u16();
      }
      r221Private.u16(); // effect item remains part of the public avatar response
      expect([
        r221Private.u8(),
        r221Private.u16(),
        r221Private.u16(),
        r221Private.u32(),
        r221Private.u32(),
        r221Private.remaining,
      ]).toEqual([hChar.char_type, 0, 0, hChar.wins, hChar.losses, 0]);
      c2.send(PacketWriter.base(C2S_OP.QUERY_COUPLE_MESSAGE, 2).str(hChar.char_id));
      const r222Private = new PacketReader((await c2.waitForOpcode(S2C_OP.COUPLE_PARTNER_MESSAGE)).payload, 3);
      expect([r222Private.u16(), r222Private.str(), r222Private.remaining]).toEqual([
        S2C_OP.COUPLE_PARTNER_MESSAGE,
        "",
        0,
      ]);

      // Invalid couple-write slots must not fall back to the primary character.
      c1.send(PacketWriter.base(C2S_OP.SAVE_COUPLE_MESSAGE, 2).u8(0xff).str("invalid-slot message"));
      await Bun.sleep(20);
      expect(store.getCouple(hChar.sn)?.message).toBe("P37 couple message");
      c1.send(PacketWriter.base(C2S_OP.COUPLE_DIVORCE, 2).u8(0xff));
      await Bun.sleep(20);
      expect(store.getCouple(hChar.sn)?.partner_sn).toBe(iChar.sn);

      // The owner may still view their own couple avatar and message on a private profile.
      c1.send(PacketWriter.base(C2S_OP.QUERY_COUPLE_AVATAR_PAGE, 2).str(hChar.char_id));
      const r221Self = new PacketReader((await c1.waitForOpcode(S2C_OP.COUPLE_PARTNER_AVATAR)).payload, 3);
      expect(r221Self.u16()).toBe(S2C_OP.COUPLE_PARTNER_AVATAR);
      const selfEquipCount = r221Self.u8();
      for (let i = 0; i < selfEquipCount; i++) {
        r221Self.u8();
        r221Self.u16();
      }
      expect([
        r221Self.u16(),
        r221Self.u8(),
        r221Self.u16(),
        r221Self.u16(),
        r221Self.u32(),
        r221Self.u32(),
        r221Self.remaining,
      ]).toEqual([0, hChar.char_type, 0, 0, hChar.wins, hChar.losses, 0]);
      c1.send(PacketWriter.base(C2S_OP.QUERY_COUPLE_MESSAGE, 2).str(hChar.char_id));
      const r222Self = new PacketReader((await c1.waitForOpcode(S2C_OP.COUPLE_PARTNER_MESSAGE)).payload, 3);
      expect([r222Self.u16(), r222Self.str(), r222Self.remaining]).toEqual([
        S2C_OP.COUPLE_PARTNER_MESSAGE,
        "P37 couple message",
        0,
      ]);

      // C2S 289 shares the privacy rule for intro, while keeping the page/avatar response available.
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.QUERY_USER_PAGE_PROFILE, 2).str(hChar.char_id));
      const r224Self = new PacketReader((await c1.waitForOpcode(S2C_OP.MY_PAGE_PROFILE_RESULT)).payload, 3);
      expect([r224Self.u16(), r224Self.u8()]).toEqual([S2C_OP.MY_PAGE_PROFILE_RESULT, 1]);
      r224Self.u32(); r224Self.u32(); r224Self.u32();
      expect([r224Self.str(), r224Self.i32(), r224Self.remaining]).toEqual(["大家好", 0, 0]);
      await c1.waitForOpcode(S2C_OP.USER_PAGE_AVATAR);

      c2.drainQueue();
      c2.send(PacketWriter.base(C2S_OP.QUERY_USER_PAGE_PROFILE, 2).str(hChar.char_id));
      const r224Private = new PacketReader((await c2.waitForOpcode(S2C_OP.MY_PAGE_PROFILE_RESULT)).payload, 3);
      expect([r224Private.u16(), r224Private.u8()]).toEqual([S2C_OP.MY_PAGE_PROFILE_RESULT, 1]);
      r224Private.u32(); r224Private.u32(); r224Private.u32();
      expect([r224Private.str(), r224Private.i32(), r224Private.remaining]).toEqual(["", 0, 0]);
      await c2.waitForOpcode(S2C_OP.USER_PAGE_AVATAR);

      // 6. Start StageClear match -> verify C2S 147 preserves udpIp, C2S 126 -> S2C 157, and reject an unverified live-slot free-rescue claim.
      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
      c1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await c1.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await c2.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await c1.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      await c2.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      const udpGotFromPeer: Uint8Array[] = [];
      let resolveUdp!: () => void;
      const udpWait = new Promise<void>((res, rej) => {
        resolveUdp = res;
        setTimeout(() => rej(new Error("Timed out waiting for UDP relay after C2S 147")), 3000);
      });
      const udp1 = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_s, buf) {
            for (const f of decodeMtudpFrames(Uint8Array.from(buf))) {
              if (f[0] === 0x01) {
                udpGotFromPeer.push(f);
                resolveUdp();
              }
            }
          },
        },
      });
      const udp2 = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
      try {
        udp1.send(seatMatchEntry(server, roomSn, 0), ports.udpRelayPort, "127.0.0.1");
        udp2.send(seatMatchEntry(server, roomSn, 1), ports.udpRelayPort, "127.0.0.1");
        await Bun.sleep(30);

        c1.send(PacketWriter.base(C2S_OP.P2P_DIRECT_CONNECT_ACK, 2).u8(1).u32(12345).u8(0));
        await Bun.sleep(20);

        const sessRes = await (await fetch(`http://127.0.0.1:${ports.adminPort}/api/sessions`)).json() as {
          sessions: Array<{ charId: string | null; p2pDirectPeers: number[] }>;
        };
        const c1Entry = sessRes.sessions.find((s) => s.charId === hChar.char_id);
        expect(c1Entry?.p2pDirectPeers).toContain(1);

        // If C2S 147 had overwritten c1's udpIp with 12345, this UDP relay to slot 0 would fail!
        udp2.send(
          encodeMtudpFrames([new Uint8Array([0x01, 0x01, 0x00, 0x00, 0x01, 0x10, 0x20, 0x30, 0x40, 0x09])]),
          ports.udpRelayPort,
          "127.0.0.1",
        );
        await udpWait;
        expect(udpGotFromPeer.length).toBeGreaterThanOrEqual(1);
      } finally {
        udp1.close();
        udp2.close();
      }

      c2.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.GAME_SUDDEN_DEATH_STAGE, 2).u8(1));
      const r157 = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_SUDDEN_DEATH_STAGE)).payload, 3);
      expect([r157.u16(), r157.u8(), r157.remaining]).toEqual([S2C_OP.GAME_SUDDEN_DEATH_STAGE, 1, 0]);

      store.grantItemToChar(hChar.sn, 3001, 1, 30);
      const rescueCoinQtyBeforeBubble = store.getInventory(hChar.sn).find((it) => it.item_id === 3001)!.qty;
      const bubbleQtyBefore = store.getInventory(hChar.sn).find((it) => it.item_id === 1001)!.qty;
      for (const [cashConsumed, itemId] of [[2, 3001], [1, 999999]] as const) {
        c1.drainQueue();
        c2.drainQueue();
        c1.send(
          PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
            .u8((GAME_EVENT_SUB_OP.BUBBLE_TRAP << 4) | 0)
            .u16(100)
            .u16(140)
            .u8(0)
            .u8(5)
            .u8(cashConsumed)
            .u32(itemId),
        );
        await Bun.sleep(20);
        const rejectedBubbleFrames = [...c1.drainQueue(), ...c2.drainQueue()];
        expect(rejectedBubbleFrames.some((f) => f.opcode === S2C_OP.GAME_PLAYER_EVENT)).toBe(false);
        expect(store.getInventory(hChar.sn).find((it) => it.item_id === 3001)!.qty).toBe(rescueCoinQtyBeforeBubble);
        expect(store.getInventory(hChar.sn).find((it) => it.item_id === 1001)!.qty).toBe(bubbleQtyBefore);
      }

      c1.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.BUBBLE_TRAP << 4) | 0)
          .u16(100)
          .u16(140)
          .u8(0)
          .u8(5)
          .u8(1)
          .u32(1001),
      );
      const bubbleUse = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT)).payload, 3);
      expect([
        bubbleUse.u16(),
        bubbleUse.u8(),
        bubbleUse.u16(),
        bubbleUse.u16(),
        bubbleUse.u8(),
        bubbleUse.u8(),
        bubbleUse.u8(),
      ]).toEqual([S2C_OP.GAME_PLAYER_EVENT, GAME_EVENT_SUB_OP.BUBBLE_TRAP << 4, 100, 140, 0, 5, 1]);
      expect(store.getInventory(hChar.sn).find((it) => it.item_id === 1001)!.qty).toBe(bubbleQtyBefore - 1);

      c1.drainQueue();
      c2.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.RESCUE_COIN << 4) | 0)
          .u16(150)
          .u16(250)
          .u8(0)
          .u8(0)
          .u8(1)
          .u32(3001)
          .u8(0)
          .u16(5), // malformed native char-ID tail: length exceeds the packet
      );
      await Bun.sleep(20);
      const rejectedMalformedCoin = [...c1.drainQueue(), ...c2.drainQueue()];
      expect(rejectedMalformedCoin.some((f) => f.opcode === S2C_OP.GAME_PLAYER_EVENT || f.opcode === S2C_OP.STAGE_CLEAR_STATE_160)).toBe(
        false,
      );
      expect(store.getInventory(hChar.sn).find((it) => it.item_id === 3001)!.qty).toBe(1);

      c1.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.RESCUE_COIN << 4) | 0)
          .u16(150)
          .u16(250)
          .u8(1)
          .u8(0)
          .u8(1)
          .u32(3001)
          .u8(0xff),
      );
      await Bun.sleep(20);
      const rejectedFeeFrames = [...c1.drainQueue(), ...c2.drainQueue()];
      expect(rejectedFeeFrames.some((f) => f.opcode === S2C_OP.GAME_PLAYER_EVENT || f.opcode === S2C_OP.STAGE_CLEAR_STATE_160)).toBe(
        false,
      );
      expect(store.getInventory(hChar.sn).find((it) => it.item_id === 3001)!.qty).toBe(1);

      c1.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.RESCUE_COIN << 4) | 0)
          .u16(150)
          .u16(250)
          .u8(0)
          .u8(0)
          .u8(1)
          .u32(999999)
          .u8(0xff),
      );
      await Bun.sleep(20);
      const rejectedPaidCoinFrames = [...c1.drainQueue(), ...c2.drainQueue()];
      expect(rejectedPaidCoinFrames.some((f) => f.opcode === S2C_OP.GAME_PLAYER_EVENT || f.opcode === S2C_OP.STAGE_CLEAR_STATE_160)).toBe(
        false,
      );
      expect(store.getInventory(hChar.sn).find((it) => it.item_id === 3001)!.qty).toBe(1);

      c1.drainQueue();
      c2.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.RESCUE_COIN << 4) | 0)
          .u16(150)
          .u16(250)
          .u8(1)
          .u8(0)
          .u8(0),
      );
      await Bun.sleep(20);
      const rejectedLiveRescue = [...c1.drainQueue(), ...c2.drainQueue()];
      expect(
        rejectedLiveRescue.some(
          (f) => f.opcode === S2C_OP.GAME_PLAYER_EVENT || f.opcode === S2C_OP.STAGE_CLEAR_STATE_160,
        ),
      ).toBe(false);
      expect(server.rooms.getRoom(roomSn)?.slots[0]?.alive).toBe(true);

      // 7. Admin HTML renders exact player_reports columns (`reason`, `action_code`, `period_days`, `created_at`)
      expect(ports.adminPort).not.toBeNull();
      const html = await (await fetch(`http://127.0.0.1:${ports.adminPort}/`)).text();
      expect(html).toContain("rp.reason");
      expect(html).toContain("rp.action_code");
      expect(html).toContain("rp.period_days");
      expect(html).toContain("rp.created_at");

      // Returning to SELECT_SERVER on a channel session still permits the native C2S 5 -> C2S 6 ticket flow.
      c3.send(PacketWriter.base(C2S_OP.LEAVE_CHANNEL_TO_SELECT_SERVER, 2));
      await Bun.sleep(20);
      c3.send(PacketWriter.base(C2S_OP.SELECT_CHANNEL_SERVER, 2).u8(10).u32(0));
      const rChannelReturnRedirect = new PacketReader(
        (await c3.waitForOpcode(S2C_OP.CHANNEL_REDIRECT)).payload,
        3,
      );
      rChannelReturnRedirect.u16();
      expect(rChannelReturnRedirect.u8()).toBe(3);
      rChannelReturnRedirect.u8();
      rChannelReturnRedirect.u32();
      rChannelReturnRedirect.u32();
      expect(rChannelReturnRedirect.u16()).toBe(ports.gamePort);

      returnedChannel = await SimClient.connect("127.0.0.1", ports.gamePort);
      returnedChannel.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(iChar.char_id)
          .u32(l3.chars[0]!.charSn)
          .u32(l3.chars[0]!.charSn)
          .u8(0)
          .u32(0)
          .u32(0),
      );
      expect(parseS2C19Chars(await returnedChannel.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).map((c) => c.nick)).toContain(
        iChar.nick,
      );
      await returnedChannel.waitForOpcode(S2C_OP.ENTER_LOBBY_STAGE);
    } finally {
      unauthChannel?.close();
      returnedChannel?.close();
      unauthProfile?.close();
      badShop0?.close();
      badShopBadTok?.close();
      goodShop?.close();
      c1?.close();
      c2?.close();
      c3?.close();
    }
  });

  test("Pass 38: C2S 270 slot_type=38 item_id resolution & pre-charge validation + C2S 279 confirmFlag=0/1 prompt", async () => {
    const { store, ports } = server;
    const accA = store.createAccountWithCharacter("p38_a", "pw", "P38A", 1, 1);
    const accB = store.createAccountWithCharacter("p38_b", "pw", "P38B", 2, 2);
    const chA = accA.characters[0]!;
    const chB = accB.characters[0]!;
    store.grantCurrency(chA.sn, 5000, 1000);
    store.upsertShopItem({
      item_id: 9039,
      name: "永久延長券38",
      slot_type: 38,
      part_slot: 0,
      price_lucci: 250,
      price_cash: 0,
      period_days: 1,
      qty: 1,
    });
    const timedHat = store.grantItemToChar(chA.sn, 2002, 1, 14)!;
    const permBalloons = store.grantItemToChar(chA.sn, 2001, 1, 0)!;
    // Recipient chB already owns non-consumable 2002
    store.grantItemToChar(chB.sn, 2002, 1, 30);

    let cA: SimClient | undefined;
    try {
      const lA = await performFullLogin(ports.loginPort, chA.char_id, "pw");
      cA = (await enterChannelClient(ports.gamePort, [{ charId: chA.char_id, charSn: lA.chars[0]!.charSn }])).client;
      await cA.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      cA.send(PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2).u8(2).u8(1).str(chA.char_id).u32(chA.sn).u8(0).u32(0));
      await cA.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      await cA.waitForOpcode(S2C_OP.INVENTORY_SYNC);

      // 1. Pre-charge guard: targeting an already-permanent item rejects with S2C 199 (5) WITHOUT charging Lucci or creating changer item!
      const lucciBefore = store.getCharacterBySn(chA.sn)!.lucci;
      cA.drainQueue();
      cA.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(9039).u32(0).u32(permBalloons.sn));
      const rBadPerm = new PacketReader((await cA.waitForOpcode(S2C_OP.SHOP_BUY_RESULT)).payload, 3);
      expect([rBadPerm.u16(), rBadPerm.u8()]).toEqual([S2C_OP.SHOP_BUY_RESULT, SHOP_BUY_RESULT.ERROR_BUYING_5]);
      await cA.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
      expect(store.getCharacterBySn(chA.sn)!.lucci).toBe(lucciBefore);
      expect(store.getInventory(chA.sn).some((it) => it.item_id === 9039)).toBe(false);

      // 2. Native CA.exe target by `item_id` (2002) converts `timedHat` to permanent (0) and consumes changer
      cA.drainQueue();
      cA.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(9039).u32(0).u32(2002));
      const rOkPerm = new PacketReader((await cA.waitForOpcode(S2C_OP.SHOP_BUY_RESULT)).payload, 3);
      expect([rOkPerm.u16(), rOkPerm.u8()]).toEqual([S2C_OP.SHOP_BUY_RESULT, SHOP_BUY_RESULT.OK]);
      await cA.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(store.getInventoryItem(chA.sn, timedHat.sn)!.expires_at_ms).toBe(0);
      expect(store.getInventory(chA.sn).some((it) => it.item_id === 9039)).toBe(false);
      expect(store.getCharacterBySn(chA.sn)!.lucci).toBe(lucciBefore - 250);

      // 3. C2S 279 with CA.exe confirmFlag=0 to recipient already owning 2002 returns S2C 238(4) without deducting Lucci,
      //    then confirmFlag=1 completes the gift (`S2C 238(0)`).
      const lucciPreGift = store.getCharacterBySn(chA.sn)!.lucci;
      cA.drainQueue();
      cA.send(PacketWriter.base(C2S_OP.SHOP_GIFT_OR_PRESENT_ITEM, 2).u32(2002).str(chB.char_id).str("二送一").u8(0));
      const r238Prompt = new PacketReader((await cA.waitForOpcode(S2C_OP.SHOP_PRESENT_RESULT)).payload, 3);
      expect([r238Prompt.u16(), r238Prompt.str(), r238Prompt.u32()]).toEqual([
        S2C_OP.SHOP_PRESENT_RESULT,
        "二送一",
        2002,
      ]);
      r238Prompt.f64LE();
      expect([
        r238Prompt.u8(),
        r238Prompt.u32(),
        r238Prompt.str(),
        r238Prompt.str(),
        r238Prompt.remaining,
      ]).toEqual([SHOP_BUY_RESULT.DUPLICATED_OR_PRESENT, 2002, chB.char_id, "二送一", 0]);
      expect(store.getCharacterBySn(chA.sn)!.lucci).toBe(lucciPreGift);

      cA.drainQueue();
      cA.send(PacketWriter.base(C2S_OP.SHOP_GIFT_OR_PRESENT_ITEM, 2).u32(2002).str(chB.char_id).str("二送一").u8(1));
      const r238Confirm = new PacketReader((await cA.waitForOpcode(S2C_OP.SHOP_PRESENT_RESULT)).payload, 3);
      expect([r238Confirm.u16(), r238Confirm.str(), r238Confirm.u32()]).toEqual([
        S2C_OP.SHOP_PRESENT_RESULT,
        "二送一",
        2002,
      ]);
      r238Confirm.f64LE();
      expect(r238Confirm.u8()).toBe(SHOP_BUY_RESULT.OK);
      expect(store.getInventory(chB.sn).filter((it) => it.item_id === 2002).length).toBe(2);
    } finally {
      cA?.close();
    }
  });

  test("Pass 39: S2C 197 before S2C 194/193, C2S 283 S2C 212 itemId, C2S 312 item_id=3001 + S2C 58(3002), & disabled C2S 285 fail-closed", async () => {
    const { store, ports } = server;
    const accA = store.createAccountWithCharacter("p39_a", "pass39", "P39玩家", 1, 1);
    const chA = accA.characters[0]!;
    store.grantCurrency(chA.sn, 20000, 1000);
    const ownedResellHat = store.grantItemToChar(chA.sn, 2002, 1, 30)!;
    store.grantItemToChar(chA.sn, 3001, 3, 30);
    // Grant an off-catalog custom item to verify `sendItemTemplates` also includes owned items
    store.grantItemToChar(chA.sn, 9399, 1, 30);

    let cA: SimClient | null = null;
    try {
      await performFullLogin(ports.loginPort, chA.char_id, "pass39");
      cA = (await enterChannelClient(ports.gamePort, [{ charId: chA.char_id, charSn: chA.sn }])).client;

      // 1. S2C 197 (`CUserItemMan` templates) arrives BEFORE S2C 194 & S2C 263 on channel enter
      const s197 = await cA.waitForOpcode(S2C_OP.ITEM_TEMPLATE_TABLE_197);
      const r197 = new PacketReader(s197.payload, 3);
      expect(r197.u16()).toBe(S2C_OP.ITEM_TEMPLATE_TABLE_197);
      const tCnt = r197.u16();
      const ids: number[] = [];
      for (let i = 0; i < tCnt; i++) {
        ids.push(r197.u32());
        r197.u8();
        r197.str();
        r197.u32();
        r197.u32();
        r197.u32();
        r197.str();
        r197.u16();
        r197.u8();
      }
      expect(r197.remaining).toBe(0);
      expect(ids).toContain(1001);
      expect(ids).toContain(2001);
      expect(ids).toContain(3001);
      expect(ids).toContain(3002);
      expect(ids).toContain(9399);

      await cA.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      cA.drainQueue();

      // 2. Shop Auth (`C2S 38`) also emits S2C 197 BEFORE S2C 194 & S2C 193
      cA.send(PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2).u8(2).u8(1).str(chA.char_id).u32(chA.sn).u8(0).u32(0));
      await cA.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      await cA.waitForOpcode(S2C_OP.ITEM_TEMPLATE_TABLE_197);
      await cA.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      await cA.waitForOpcode(S2C_OP.SHOP_CATALOG_FXSTOCK);
      cA.drainQueue();

      // 3. C2S 283 resell returns `item_id` (2002), NOT DB `sn` (`ownedResellHat.sn`)
      expect(ownedResellHat.sn).not.toBe(2002);
      cA.send(PacketWriter.base(C2S_OP.INVENTORY_RESELL_ITEM, 2).u32(ownedResellHat.sn).u32(0));
      const r212 = new PacketReader((await cA.waitForOpcode(S2C_OP.INVENTORY_RESELL_RESULT)).payload, 3);
      expect(r212.u16()).toBe(S2C_OP.INVENTORY_RESELL_RESULT);
      expect(r212.u8()).toBe(0);
      r212.str();
      expect(r212.u32()).toBe(2002);
      expect(r212.u32()).toBe(0);
      expect(r212.u32()).toBe(1750);

      // 3. C2S 285 fails closed while QMark is disabled by default; it cannot mint a Lucci payout.
      cA.drainQueue();
      const lucciPreQ = store.getCharacterBySn(chA.sn)!.lucci;
      cA.send(PacketWriter.base(C2S_OP.QMARK_SPIN_DRAW, 2));
      const r214 = new PacketReader((await cA.waitForOpcode(S2C_OP.QMARK_SPIN_RESULT)).payload, 3);
      expect([r214.u16(), r214.u32(), r214.remaining]).toEqual([S2C_OP.QMARK_SPIN_RESULT, 0, 0]);
      expect(store.getCharacterBySn(chA.sn)!.lucci).toBe(lucciPreQ);

      // 4. Native 17-byte C2S 312 Magic Basket spin with entryIdx=2, keyItemId=3001 consumes 3001 coin & echoes 3001
      cA.drainQueue();
      const coinsBefore = store.getInventory(chA.sn).find((it) => it.item_id === 3001)?.qty ?? 0;
      cA.send(PacketWriter.base(C2S_OP.MAGIC_BASKET_SPIN, 2).u8(0).u32(2).u32(3001).u32(0).u32(5));
      const r257 = new PacketReader((await cA.waitForOpcode(S2C_OP.MAGIC_BASKET_RESULT)).payload, 3);
      expect([r257.u16(), r257.u8(), r257.u32()]).toEqual([S2C_OP.MAGIC_BASKET_RESULT, 1, 3001]);
      r257.str();
      const s257Single = readSingleShopItemSmartStream(r257.smartStream());
      expect(s257Single.itemId).toBeGreaterThan(0);
      const coinsAfter = store.getInventory(chA.sn).find((it) => it.item_id === 3001)?.qty ?? 0;
      expect(coinsAfter).toBe(coinsBefore - 1);

      // If rare prize hit, S2C 58 uses Basket boxItemId=3002 (never 1)
      const qAfter = cA.drainQueue();
      const rareF = qAfter.find((f) => f.opcode === S2C_OP.RARE_PRIZE_BROADCAST);
      if (rareF) {
        const r58 = new PacketReader(rareF.payload, 3);
        expect([r58.u16(), r58.u32()]).toEqual([S2C_OP.RARE_PRIZE_BROADCAST, 3002]);
        expect(r58.u32()).toBe(s257Single.itemId);
      }

      // 5. C2S 276 fxstock.ini smartStream returns valid UserItem kinds (2/15/19) & u32 +272/+296 widths
      cA.send(PacketWriter.base(C2S_OP.REQUEST_SHOP_CATALOG_FXSTOCK, 2));
      await cA.waitForOpcode(S2C_OP.ITEM_TEMPLATE_TABLE_197);
      const r193 = new PacketReader((await cA.waitForOpcode(S2C_OP.SHOP_CATALOG_FXSTOCK)).payload, 3);
      r193.u16();
      const stock39 = readShopCatalogSmartStream(r193.smartStream());
      // Round 69: the non-Fx seed placeholders are hidden from the catalog; no seed id is listed.
      expect(stock39.some((x) => [1001, 1002, 1003, 2001, 2002, 2003, 3001].includes(x.itemId))).toBe(false);
    } finally {
      cA?.close();
    }
  });

  test("Pass 40: C2S 130(1) Death Loop, CAPTAIN Win, Item Pickup Dedupe, BanReflex Host Kick, Shop Bounds & Social Guards", async () => {
    const { store, ports } = server;
    const acc1 = store.createAccountWithCharacter("p40_a", "pw40", "P40甲", 1, 0);
    const acc2 = store.createAccountWithCharacter("p40_b", "pw40", "P40乙", 2, 1);
    const acc3 = store.createAccountWithCharacter("p40_c", "pw40", "P40丙", 3, 2);
    const ch1 = acc1.characters[0]!;
    const ch2 = acc2.characters[0]!;
    const ch3 = acc3.characters[0]!;

    // Seed BanReflex item (active for ch2), Resell/Cash items for ch1, and an existing guild for ch3
    const banReflexCatalog = store.upsertShopItem({
      item_id: 9040,
      name: "防踢卡BanReflex",
      slot_type: 2,
      part_slot: 0,
      price_lucci: 0,
      price_cash: 100,
      period_days: 30,
      qty: 1,
    });
    expect(banReflexCatalog.item_id).toBe(9040);
    store.grantItemToChar(ch2.sn, 9040, 1, 30);
    store.grantCurrency(ch1.sn, 50000, 1000);
    const gOrig = store.createGuild("OrigGuild40");
    store.setCharacterGuild(ch3.sn, gOrig.id);

    let c1: SimClient | null = null;
    let c2: SimClient | null = null;
    let c3: SimClient | null = null;
    try {
      await performFullLogin(ports.loginPort, ch1.char_id, "pw40");
      await performFullLogin(ports.loginPort, ch2.char_id, "pw40");
      await performFullLogin(ports.loginPort, ch3.char_id, "pw40");
      c1 = (await enterChannelClient(ports.gamePort, [{ charId: ch1.char_id, charSn: ch1.sn }])).client;
      c2 = (await enterChannelClient(ports.gamePort, [{ charId: ch2.char_id, charSn: ch2.sn }])).client;
      c3 = (await enterChannelClient(ports.gamePort, [{ charId: ch3.char_id, charSn: ch3.sn }])).client;
      await c1.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      await c2.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      await c3.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      // 1. C2S 65 guild hijack blocked + C2S 297 mute memo block
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.SAVE_MY_PAGE_PROFILE, 2).u8(0).str("OrigGuild40").str(""));
      const rSysGuild = new PacketReader((await c1.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT)).payload, 3);
      expect(rSysGuild.u16()).toBe(S2C_OP.SYSTEM_CHAT_TEXT);
      expect(rSysGuild.str()).toContain("已被使用");
      expect(store.getCharacterBySn(ch1.sn)!.guild_id).toBeNull();

      store.setAccountMute(acc1.account.username, Date.now() + 60_000);
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.MEMO_SEND, 2).str(ch1.char_id).str(ch2.char_id).str("禁言測試"));
      await c1.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      const rMemoAck = new PacketReader((await c1.waitForOpcode(S2C_OP.MEMO_ACTION_ACK)).payload, 3);
      expect([rMemoAck.u16(), rMemoAck.u8()]).toEqual([S2C_OP.MEMO_ACTION_ACK, MEMO_ACK_CODE.WRONG_LENGTH]);
      expect(store.getMemoCount(ch2.char_id)).toBe(0);
      store.setAccountMute(acc1.account.username, 0);

      // 2. C2S 79 password bypass blocked
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("P40秘室").str("secret40").u8(1).u8(1).u8(0).u8(ROOM_MODE.NORMAL).u32(0));
      const rCreate = new PacketReader((await c1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      expect([rCreate.u16(), rCreate.u8()]).toEqual([S2C_OP.CREATE_ROOM_RESULT, 0]);
      const roomIdx = rCreate.u16();
      const roomSn = rCreate.u32();

      c2.drainQueue();
      c2.send(PacketWriter.base(C2S_OP.FOLLOW_USER_INTO_ROOM, 2).str(ch1.char_id).u8(0).u8(1).u8(0).u8(0).u32(0));
      const rFollowDenied = new PacketReader((await c2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT)).payload, 3);
      expect([rFollowDenied.u16(), rFollowDenied.u8()]).toEqual([S2C_OP.JOIN_ROOM_RESULT, JOIN_ROOM_RESULT.WRONG_PASSWORD]);

      // Join legitimately with password + test Host kick blocked by active BanReflex
      c2.drainQueue();
      c2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(roomIdx).u32(roomSn).u8(1).str("secret40").u8(1).u8(0));
      const rJoinOk = new PacketReader((await c2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT)).payload, 3);
      expect([rJoinOk.u16(), rJoinOk.u8()]).toEqual([S2C_OP.JOIN_ROOM_RESULT, JOIN_ROOM_RESULT.OK]);

      c1.drainQueue();
      c2.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.KICK_ROOM_PLAYER, 2).u32(ch2.sn).u8(0));
      const rRef = new PacketReader((await c1.waitForOpcode(S2C_OP.ROOM_VOTE_KICK_STATUS)).payload, 3);
      expect([rRef.u16(), rRef.u8()]).toEqual([S2C_OP.ROOM_VOTE_KICK_STATUS, VOTE_KICK_STATUS.BAN_REFLECT]);
      expect(server.rooms.getRoom(roomSn)!.slots.some((s) => s.charSn === ch2.sn)).toBe(true);

      // 3. C2S 142 duplicate itemIdx dedupe + C2S 113(ELIMINATE) match finalization
      c1.drainQueue();
      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
      c1.drainQueue();
      c2.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2));
      await c1.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      await c2.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      c1.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      c2.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      await c1.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      c1.drainQueue();
      c2.drainQueue();
      // The item index must be one the server registered for this room. The Fx item table depends on the map and on
      // the room serial (roomKey), so a hardcoded index such as 42 exists only for some rooms; choose a real one.
      const pickupIdx = [...(server.rooms.getRoom(roomSn)?.itemKindByIdx?.keys() ?? [])][0];
      expect(pickupIdx).toBeDefined();
      // A known map item is not enough to let a client spoof a different/empty room slot.
      c1.send(PacketWriter.base(C2S_OP.GAME_PICKUP_ITEM, 2).u8(7).u8(pickupIdx!).u8(1).u8(1));
      await Bun.sleep(20);
      expect([...c1.drainQueue(), ...c2.drainQueue()].some((f) => f.opcode === S2C_OP.GAME_ITEM_PICKUP)).toBe(false);
      c1.send(PacketWriter.base(C2S_OP.GAME_PICKUP_ITEM, 2).u8(0).u8(pickupIdx!).u8(1).u8(1));
      c2.send(PacketWriter.base(C2S_OP.GAME_PICKUP_ITEM, 2).u8(0).u8(pickupIdx!).u8(1).u8(1));
      const p141 = await c1.waitForOpcode(S2C_OP.GAME_ITEM_PICKUP);
      expect(p141.opcode).toBe(S2C_OP.GAME_ITEM_PICKUP);
      await new Promise((res) => setTimeout(res, 25));
      expect(c1.drainQueue().filter((f) => f.opcode === S2C_OP.GAME_ITEM_PICKUP).length).toBe(0);

      c2.send(
        PacketWriter.base(C2S_OP.GAME_PLAYER_EVENT_ACTION, 2)
          .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | 1)
          .u16(0)
          .u16(0)
          .u8(0xff)
          .u8(0),
      );
      await c1.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
      await c1.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT);
      expect(server.rooms.getRoom(roomSn)!.stateFlag).toBe(0);

      // 4. CAPTAIN mode: killing non-captain keeps match alive; killing opponent captain immediately ends match
      c1.send(
        PacketWriter.base(C2S_OP.UPDATE_ROOM_SETTINGS, 2)
          .str("P40隊長")
          .str("")
          .u8(0)
          .u8(ROOM_MODE.CAPTAIN),
      );
      await c1.waitForOpcode(S2C_OP.ROOM_INFO_CHANGED);
      c3.drainQueue();
      c3.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(roomIdx).u32(roomSn).u8(0).u8(1).u8(0));
      await c3.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
      c1.drainQueue();
      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      c3.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      c1.drainQueue();
      c2.drainQueue();
      c3.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2));
      await c1.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      await c2.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      await c3.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      c1.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      c2.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      c3.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      await c1.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      const rmCap = server.rooms.getRoom(roomSn)!;
      const twoPlayerTeam = rmCap.slots.filter((s) => s.charSn !== null && s.team === 0).length >= 2 ? 0 : 1;
      const twoTeamSlots = rmCap.slots.filter((s) => s.charSn !== null && s.team === twoPlayerTeam);
      expect(twoTeamSlots.length).toBe(2);
      const nonCap = twoTeamSlots.find((s) => !s.avatar.readyOrStateBit)!;
      const cap = twoTeamSlots.find((s) => s.avatar.readyOrStateBit)!;
      const clientBySlot: SimClient[] = [c1!, c2!, c3!];
      c1.drainQueue();
      sendPlayerElimination(clientBySlot[nonCap.slotIndex]!, nonCap.slotIndex);
      await c1.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT);
      await new Promise((res) => setTimeout(res, 25));
      expect(rmCap.stateFlag).toBe(1);

      sendPlayerElimination(clientBySlot[cap.slotIndex]!, cap.slotIndex);
      await c1.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT);
      expect(rmCap.stateFlag).toBe(0);

      // 4b. Unverified StageClear C2S 128 is blocked; C2S 130(1) without a server-issued S2C 166 cannot advance/finish.
      c1.send(
        PacketWriter.base(C2S_OP.UPDATE_ROOM_SETTINGS, 2)
          .str("P40怪物")
          .str("")
          .u8(0)
          .u8(ROOM_MODE.STAGE_CLEAR),
      );
      await c1.waitForOpcode(S2C_OP.ROOM_INFO_CHANGED);
      c1.drainQueue();
      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      c3.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2));
      await c1.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      c1.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      c2.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      c3.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      await c1.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      c1.drainQueue();
      c2.drainQueue();
      c3.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.STAGE_CLEAR_CHECKPOINT, 2).u8(2).u8(0).u8(1));
      await new Promise((res) => setTimeout(res, 25));
      const rejectedWaveFrames = [...c1.drainQueue(), ...c2.drainQueue(), ...c3.drainQueue()];
      expect(
        rejectedWaveFrames.some((f) => f.opcode === S2C_OP.GAME_SUBSTAGE_LOAD || f.opcode === S2C_OP.STAGE_CLEAR_COMPLETE_PROMPT),
      ).toBe(false);
      c1.send(PacketWriter.base(C2S_OP.SUBSTAGE_CHANGE_LOAD_READY, 2).u8(1));
      await new Promise((res) => setTimeout(res, 25));
      const rejectedReadyFrames = [...c1.drainQueue(), ...c2.drainQueue(), ...c3.drainQueue()];
      expect(
        rejectedReadyFrames.some(
          (f) =>
            f.opcode === S2C_OP.GAME_SUBSTAGE_LOAD ||
            f.opcode === S2C_OP.GAME_MATCH_END_RESULT ||
            f.opcode === S2C_OP.GAME_RETURN_TO_ROOM,
        ),
      ).toBe(false);
      expect(server.rooms.getRoom(roomSn)?.stageClearState?.finishReady).toBe(false);
      server.rooms.forceEndMatch(server.rooms.getRoom(roomSn)!, 0);
      await c1.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT);

      // Leave room to test Shop & Exchange guards
      c1.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      c2.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      c3.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await new Promise((res) => setTimeout(res, 40));

      // 5. C2S 100 duplicate itemSn rejected (RESET_ON_ERROR)
      const invDup = store.grantItemToChar(ch1.sn, 2002, 1, 30)!;
      c1.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(0).str(ch2.char_id));
      await c2.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT);
      c2.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(1).str(ch1.char_id));
      await c1.waitForOpcode(S2C_OP.EXCHANGE_EVENT);
      await c2.waitForOpcode(S2C_OP.EXCHANGE_EVENT);

      c1.drainQueue();
      const dupOffer = PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(3).u32(0).u8(2);
      dupOffer.u32(invDup.sn);
      writeSystemTime(dupOffer, invDup.expires_at_ms);
      dupOffer.u32(invDup.sn);
      writeSystemTime(dupOffer, invDup.expires_at_ms);
      c1.send(dupOffer);
      const rExErr = new PacketReader((await c1.waitForOpcode(S2C_OP.EXCHANGE_EVENT)).payload, 3);
      expect([rExErr.u16(), rExErr.u8()]).toEqual([S2C_OP.EXCHANGE_EVENT, EXCHANGE_EVENT.RESET_ON_ERROR]);
      c1.send(PacketWriter.base(C2S_OP.EXCHANGE_STAGE_ACTION, 2).u8(6));
      await c2.waitForOpcode(S2C_OP.EXCHANGE_EVENT);

      // 6. C2S 270 pack-count validation + C2S 283 cash-item resell block
      c1.send(PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2).u8(2).u8(1).str(ch1.char_id).u32(ch1.sn).u8(0).u32(0));
      await c1.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      c1.drainQueue();

      const lucciPreShop = store.getCharacterBySn(ch1.sn)!.lucci;
      c1.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(1001).u32(100));
      const rOver = new PacketReader((await c1.waitForOpcode(S2C_OP.SHOP_BUY_RESULT)).payload, 3);
      expect([rOver.u16(), rOver.u8()]).toEqual([S2C_OP.SHOP_BUY_RESULT, SHOP_BUY_RESULT.ERROR_BUYING_5]);
      expect(store.getCharacterBySn(ch1.sn)!.lucci).toBe(lucciPreShop);

      const p1001 = store.getShopItem(1001)!.price_lucci;
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(1001).u32(3));
      const rPack3 = new PacketReader((await c1.waitForOpcode(S2C_OP.SHOP_BUY_RESULT)).payload, 3);
      expect([rPack3.u16(), rPack3.u8()]).toEqual([S2C_OP.SHOP_BUY_RESULT, SHOP_BUY_RESULT.OK]);
      expect(store.getCharacterBySn(ch1.sn)!.lucci).toBe(lucciPreShop - 3 * p1001);

      const cashOnly = store.grantItemToChar(ch1.sn, 2003, 1, 30)!;
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.INVENTORY_RESELL_ITEM, 2).u32(cashOnly.sn).u32(0));
      const rNoResell = new PacketReader((await c1.waitForOpcode(S2C_OP.INVENTORY_RESELL_RESULT)).payload, 3);
      expect([rNoResell.u16(), rNoResell.u8()]).toEqual([S2C_OP.INVENTORY_RESELL_RESULT, 1]);
      expect(store.getInventoryItem(ch1.sn, cashOnly.sn)).not.toBeNull();
    } finally {
      c1?.close();
      c2?.close();
      c3?.close();
    }
  });

  test("Pass 41: Host-Idle S2C 116 Warn/Kick, Rabbit Catch Round Timeout, Timebomb Fuse Detonation, Keepalive & Idle Sweep", async () => {
    const { store, ports, rooms } = server;
    const prevWarnDelay = rooms.hostIdleWarnDelayMs;
    const prevGraceDelay = rooms.hostIdleGraceMs;
    const prevRoundSec = rooms.roundTimeSec;
    const prevFuseMs = rooms.timebombFuseMs;
    const prevMatchReturnDelayMs = rooms.matchReturnDelayMs;

    const acc1 = store.createAccountWithCharacter("p41_a", "pw41", "P41甲", 1, 0);
    const acc2 = store.createAccountWithCharacter("p41_b", "pw41", "P41乙", 2, 1);
    const acc3 = store.createAccountWithCharacter("p41_c", "pw41", "P41丙", 3, 2);
    const ch1 = acc1.characters[0]!;
    const ch2 = acc2.characters[0]!;
    const ch3 = acc3.characters[0]!;

    let c1: SimClient | null = null;
    let c2: SimClient | null = null;
    let c3: SimClient | null = null;
    try {
      await performFullLogin(ports.loginPort, ch1.char_id, "pw41");
      await performFullLogin(ports.loginPort, ch2.char_id, "pw41");
      await performFullLogin(ports.loginPort, ch3.char_id, "pw41");
      c1 = (await enterChannelClient(ports.gamePort, [{ charId: ch1.char_id, charSn: ch1.sn }])).client;
      c2 = (await enterChannelClient(ports.gamePort, [{ charId: ch2.char_id, charSn: ch2.sn }])).client;
      c3 = (await enterChannelClient(ports.gamePort, [{ charId: ch3.char_id, charSn: ch3.sn }])).client;
      await c1.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      await c2.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      await c3.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      // 1. Keepalive ping updates lastKeepaliveAtMs visible in /api/sessions
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.KEEPALIVE_PING, 2).u32(777).u32(1));
      await c1.waitForOpcode(S2C_OP.KEEPALIVE_PONG);
      const sessRes = await fetch(`http://127.0.0.1:${ports.adminPort}/api/sessions`);
      const sessJson = (await sessRes.json()) as {
        sessions: Array<{ charId: string | null; connectedAtMs: number; lastFrameAtMs: number; lastKeepaliveAtMs: number | null }>;
      };
      const c1Info = sessJson.sessions.find((s) => s.charId === ch1.char_id);
      expect(c1Info).toBeDefined();
      expect(c1Info!.connectedAtMs).toBeGreaterThan(0);
      expect(c1Info!.lastFrameAtMs).toBeGreaterThanOrEqual(c1Info!.connectedAtMs);
      expect(c1Info!.lastKeepaliveAtMs).not.toBeNull();

      // Malformed keepalive (one u32 instead of the native two) is dropped whole: no pong is sent.
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.KEEPALIVE_PING, 2).u32(9));
      await Bun.sleep(50);
      expect(c1.drainQueue().map((f) => f.opcode)).not.toContain(S2C_OP.KEEPALIVE_PONG);

      // 2. Host-idle warning (S2C 116 code 0) -> kick (S2C 116 code 2 + S2C 103 + S2C 99 LOBBY) -> guest promoted
      rooms.hostIdleWarnDelayMs = 60;
      rooms.hostIdleGraceMs = 50;
      c1.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("P41掛機房").str("").u8(0).u8(1).u8(0).u8(ROOM_MODE.NORMAL).u32(0),
      );
      const rCreate = new PacketReader((await c1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      expect([rCreate.u16(), rCreate.u8()]).toEqual([S2C_OP.CREATE_ROOM_RESULT, 0]);
      const roomIdx = rCreate.u16();
      const roomSn = rCreate.u32();

      c2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(roomIdx).u32(roomSn).u8(0).u8(1).u8(1));
      await c2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      c1.drainQueue();
      c2.drainQueue();

      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      const s116Warn = await c1.waitForOpcode(S2C_OP.ROOM_BAN_CHIEF_OR_START_WARN);
      const rWarn = new PacketReader(s116Warn.payload, 3);
      expect([rWarn.u16(), rWarn.u8(), rWarn.u16()]).toEqual([S2C_OP.ROOM_BAN_CHIEF_OR_START_WARN, 0, 1]);

      const s116Kick = await c1.waitForOpcode(S2C_OP.ROOM_BAN_CHIEF_OR_START_WARN);
      const rKick = new PacketReader(s116Kick.payload, 3);
      expect([rKick.u16(), rKick.u8(), rKick.remaining]).toEqual([S2C_OP.ROOM_BAN_CHIEF_OR_START_WARN, 2, 0]);
      const rLeave = new PacketReader((await c1.waitForOpcode(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC)).payload, 3);
      expect([rLeave.u16(), rLeave.u8(), rLeave.u32(), rLeave.u8()]).toEqual([
        S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC,
        0,
        ch1.sn,
        SLOT_LEAVE_REASON.KICKED,
      ]);
      const rRedir = new PacketReader((await c1.waitForOpcode(S2C_OP.STAGE_REDIRECT)).payload, 3);
      expect([rRedir.u16(), rRedir.u16()]).toEqual([S2C_OP.STAGE_REDIRECT, STAGE_ID.LOBBY]);
      expect(rooms.getRoom(roomSn)!.hostSlot).toBe(1);

      rooms.hostIdleWarnDelayMs = 45_000;
      c2.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await new Promise((res) => setTimeout(res, 30));

      // 3. Rabbit Catch round timeout draws when client C2S 119 claims are unauthenticated and score remains zero.
      rooms.matchReturnDelayMs = 15;
      rooms.roundTimeSec = 0.14;
      c1.drainQueue();
      c2.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("P41兔房").str("").u8(0).u8(1).u8(0).u8(ROOM_MODE.RABBIT_CATCH).u32(0),
      );
      const rRc = new PacketReader((await c1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      expect([rRc.u16(), rRc.u8()]).toEqual([S2C_OP.CREATE_ROOM_RESULT, 0]);
      const rcIdx = rRc.u16();
      const rcSn = rRc.u32();

      c2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rcIdx).u32(rcSn).u8(0).u8(1).u8(1));
      await c2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      c1.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(0));
      c2.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(1));
      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await new Promise((res) => setTimeout(res, 25));
      c1.drainQueue();
      c2.drainQueue();

      c1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2));
      await c1.waitForOpcode(S2C_OP.GAME_START_MATCH);
      c1.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      c2.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      await c2.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      c2.send(
        PacketWriter.base(C2S_OP.NPC_BOSS_OR_GHOST_ACTION, 2)
          .u16(RABBIT_CATCH_SUB_OP.CATCH)
          .u16(1)
          .u32(88)
          .u32(3)
          .u32(3),
      );
      const r155Rabbit = new PacketReader((await c1.waitForOpcode(S2C_OP.RABBIT_CATCH_SCORES)).payload, 3);
      expect([r155Rabbit.u16(), r155Rabbit.u16(), r155Rabbit.u16(), r155Rabbit.u16(), r155Rabbit.u16(), r155Rabbit.u16()]).toEqual([
        S2C_OP.RABBIT_CATCH_SCORES,
        1,
        0,
        RABBIT_CATCH_SUB_OP.CATCH,
        1,
        0,
      ]);
      expect(rooms.getRoom(rcSn)?.rabbitState?.teamScores).toEqual([0, 0]);

      const s148Rabbit = await c1.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT);
      const r148Rabbit = new PacketReader(s148Rabbit.payload, 3);
      expect([r148Rabbit.u16(), r148Rabbit.u8(), r148Rabbit.u8(), r148Rabbit.u8(), r148Rabbit.u8()]).toEqual([
        S2C_OP.GAME_MATCH_END_RESULT,
        0,
        0,
        0,
        0,
      ]);
      await c1.waitForOpcode(S2C_OP.GAME_RETURN_TO_ROOM);

      c1.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      c2.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await new Promise((res) => setTimeout(res, 30));

      // 4. Timebomb server-side fuse fallback eliminates stalled holder + transitions to determining (S2C 183(1))
      rooms.roundTimeSec = 30;
      rooms.timebombFuseMs = 60;
      c1.drainQueue();
      c2.drainQueue();
      c3.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("P41炸彈").str("").u8(0).u8(1).u8(0).u8(ROOM_MODE.TIMEBOMB).u32(0),
      );
      const rTb = new PacketReader((await c1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      expect([rTb.u16(), rTb.u8()]).toEqual([S2C_OP.CREATE_ROOM_RESULT, 0]);
      const tbIdx = rTb.u16();
      const tbSn = rTb.u32();

      c2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(tbIdx).u32(tbSn).u8(0).u8(1).u8(1));
      await c2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      c3.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(tbIdx).u32(tbSn).u8(0).u8(1).u8(1));
      await c3.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      c1.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(0));
      c2.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(1));
      c3.send(PacketWriter.base(C2S_OP.SELECT_SLOT_COLOR_TEAM, 2).u8(2));
      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      c3.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await new Promise((res) => setTimeout(res, 25));

      c1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2));
      await c1.waitForOpcode(S2C_OP.GAME_START_MATCH);
      c1.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      c2.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      c3.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      await c1.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);
      c1.drainQueue();

      c1.send(PacketWriter.base(C2S_OP.TIMEBOMB_ACTION, 2).u8(1));
      await c1.waitForOpcode(S2C_OP.TIMEBOMB_STATE);
      c1.send(PacketWriter.base(C2S_OP.TIMEBOMB_ACTION, 2).u8(2));
      const rPicked = new PacketReader((await c1.waitForOpcode(S2C_OP.TIMEBOMB_STATE)).payload, 3);
      expect(rPicked.u16()).toBe(S2C_OP.TIMEBOMB_STATE);
      expect(rPicked.u32LE()).toBe(2);
      const pickedSlot = rPicked.u32LE();
      const forcedHolder = pickedSlot === 0 ? 2 : 0; // team 0 so team 0 + team 1 still remain after holder dies
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.TIMEBOMB_ACTION, 2).u8(3).u8(forcedHolder));
      const rPass = new PacketReader((await c1.waitForOpcode(S2C_OP.TIMEBOMB_STATE)).payload, 3);
      expect([rPass.u16(), rPass.u32LE(), rPass.u32LE()]).toEqual([S2C_OP.TIMEBOMB_STATE, 3, forcedHolder]);

      const rElim = new PacketReader((await c1.waitForOpcode(S2C_OP.GAME_PLAYER_EVENT)).payload, 3);
      expect([rElim.u16(), rElim.u8()]).toEqual([
        S2C_OP.GAME_PLAYER_EVENT,
        (GAME_EVENT_SUB_OP.ELIMINATE << 4) | forcedHolder,
      ]);
      const rRespin = new PacketReader((await c1.waitForOpcode(S2C_OP.TIMEBOMB_STATE)).payload, 3);
      expect([rRespin.u16(), rRespin.u32LE()]).toEqual([S2C_OP.TIMEBOMB_STATE, 1]);

      rooms.forceEndMatch(rooms.getRoom(tbSn)!, 0);
      await c1.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT);

      // 5. Isolated GameServer with idleSessionTimeoutMs automatically sweeps silent clients out of rooms
      const idleServer = new GameServer({
        dbPath: ":memory:",
        loginPort: 0,
        gamePort: 0,
        shopPort: 0,
        guildIconPort: 0,
        adminPort: -1,
        idleSessionTimeoutMs: 500,
      });
      await idleServer.start();
      let cIdle: SimClient | null = null;
      try {
        const iAcc = idleServer.store.createAccountWithCharacter("p41_idle", "pw41", "閒置", 1, 0);
        const iCh = iAcc.characters[0]!;
        await performFullLogin(idleServer.ports.loginPort, iCh.char_id, "pw41");
        cIdle = (await enterChannelClient(idleServer.ports.gamePort, [{ charId: iCh.char_id, charSn: iCh.sn }])).client;
        await cIdle.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
        cIdle.send(
          PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("SweepRoom").str("").u8(0).u8(1).u8(0).u8(ROOM_MODE.NORMAL).u32(0),
        );
        await cIdle.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
        expect(idleServer.rooms.listRooms().length).toBe(1);
        await new Promise((res) => setTimeout(res, 650));
        expect(idleServer.rooms.listRooms().length).toBe(0);
      } finally {
        cIdle?.close();
        idleServer.stop();
      }
    } finally {
      rooms.hostIdleWarnDelayMs = prevWarnDelay;
      rooms.hostIdleGraceMs = prevGraceDelay;
      rooms.roundTimeSec = prevRoundSec;
      rooms.timebombFuseMs = prevFuseMs;
      rooms.matchReturnDelayMs = prevMatchReturnDelayMs;
      c1?.close();
      c2?.close();
      c3?.close();
    }
  });

  test("Pass 42: Duplicate channel eviction (preserve shop), C2S 73/103 S2C 106 room sync, bag-scoped C2S 274, C2S 283 MAX_LUCCI & C2S 126 bounds", async () => {
    const ports = server.ports;
    const accA = server.store.createAccountWithCharacter("p42a", "pw42", "四十二A", 1, 0);
    const accB = server.store.createAccountWithCharacter("p42b", "pw42", "四十二B", 1, 0);
    const chA = accA.characters[0]!;
    const chB = accB.characters[0]!;

    let cOld: SimClient | null = null;
    let cNew: SimClient | null = null;
    let cPeer: SimClient | null = null;
    let sShop: SimClient | null = null;
    let udpA: Bun.udp.Socket<"buffer"> | null = null;
    let udpB: Bun.udp.Socket<"buffer"> | null = null;
    try {
      await performFullLogin(ports.loginPort, chA.char_id, "pw42");
      await performFullLogin(ports.loginPort, chB.char_id, "pw42");

      cOld = (await enterChannelClient(ports.gamePort, [{ charId: chA.char_id, charSn: chA.sn }])).client;
      cPeer = (await enterChannelClient(ports.gamePort, [{ charId: chB.char_id, charSn: chB.sn }])).client;

      // Open a dedicated shop socket for chA before duplicate channel login
      cOld.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0));
      const r48 = new PacketReader((await cOld.waitForOpcode(S2C_OP.SHOP_REDIRECT)).payload, 3);
      r48.u16();
      r48.u8();
      r48.u8();
      const shopTok = r48.u32();
      r48.u32();
      const shopPort = r48.u16();
      sShop = await SimClient.connectShop("127.0.0.1", shopPort);
      sShop.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2).u8(2).u8(1).str(chA.char_id).u32(chA.sn).u8(0).u32(shopTok),
      );
      await sShop.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      await sShop.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);

      // cOld enters cPeer's WAITING room
      cPeer.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("P42Dup").str("").u8(0).u8(1).u8(0).u8(ROOM_MODE.NORMAL).u32(0),
      );
      const rCr = new PacketReader((await cPeer.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      expect([rCr.u16(), rCr.u8()]).toEqual([S2C_OP.CREATE_ROOM_RESULT, 0]);
      const rmIdx = rCr.u16();
      const rmSn = rCr.u32();

      cOld.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rmIdx).u32(rmSn).u8(0).u8(1).u8(1));
      await cOld.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      await cPeer.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

      // 1. New channel socket entering with chA.sn evicts stale cOld out of the room (+ S2C 17) while sShop stays open
      cOld.drainQueue();
      cPeer.drainQueue();
      cNew = (await enterChannelClient(ports.gamePort, [{ charId: chA.char_id, charSn: chA.sn }])).client;
      const s17Evict = await cOld.waitForOpcode(S2C_OP.FORCE_LOGOUT_OR_DISCONNECT);
      expect(s17Evict.opcode).toBe(S2C_OP.FORCE_LOGOUT_OR_DISCONNECT);
      const s103Peer = await cPeer.waitForOpcode(S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC);
      const r103 = new PacketReader(s103Peer.payload, 3);
      expect([r103.u16(), r103.u8(), r103.u32()]).toEqual([S2C_OP.ROOM_SLOT_LEAVE_OR_SHOP_SYNC, 1, chA.sn]);

      // Verify dedicated shop socket sShop remained healthy & responsive
      sShop.drainQueue();
      sShop.send(PacketWriter.base(C2S_OP.REFRESH_CASH_BALANCE, 2));
      await sShop.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);

      // 2. cNew joins cPeer's room; C2S 73 & dedicated-shop C2S 103 both sync S2C 106 to cPeer
      cNew.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rmIdx).u32(rmSn).u8(0).u8(1).u8(1));
      await cNew.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      await cPeer.waitForOpcode(S2C_OP.ROOM_SLOT_JOIN);

      cPeer.drainQueue();
      cNew.send(PacketWriter.base(C2S_OP.SET_LOCAL_CHAR_TYPE, 2).u8(1).u8(4));
      const r106From73 = new PacketReader((await cPeer.waitForOpcode(S2C_OP.ROOM_SLOT_CHARACTER)).payload, 3);
      expect([r106From73.u16(), r106From73.u8(), r106From73.u8()]).toEqual([S2C_OP.ROOM_SLOT_CHARACTER, 1, 4]);

      cPeer.drainQueue();
      sShop.send(PacketWriter.base(C2S_OP.MY_PAGE_AVATAR_OR_GUILD_REQ, 2).u8(0).u8(6));
      const r106From103 = new PacketReader((await cPeer.waitForOpcode(S2C_OP.ROOM_SLOT_CHARACTER)).payload, 3);
      expect([r106From103.u16(), r106From103.u8(), r106From103.u8()]).toEqual([S2C_OP.ROOM_SLOT_CHARACTER, 1, 6]);
      expect(server.store.getCharacterBySn(chA.sn)!.char_type).toBe(6);

      cPeer.drainQueue();
      sShop.send(PacketWriter.base(C2S_OP.MY_PAGE_AVATAR_OR_GUILD_REQ, 2).u8(0).u8(99));
      await Bun.sleep(25);
      expect(server.store.getCharacterBySn(chA.sn)!.char_type).toBe(6);
      expect(cPeer.drainQueue().map((frame) => frame.opcode)).not.toContain(S2C_OP.ROOM_SLOT_CHARACTER);

      // 3. Equipping 2001 (slot_type=2) in part_slot=1 preserves starter 1001 (slot_type=1, part_slot=1)
      const inv2001 = server.store.grantItemToChar(chA.sn, 2001, 1, 30)!;
      sShop.drainQueue();
      sShop.send(PacketWriter.base(C2S_OP.EQUIP_OR_UNEQUIP_ITEM, 2).u8(0).u8(1).u32(inv2001.sn));
      const eq194 = await sShop.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      const rEq194 = new PacketReader(eq194.payload, 3);
      rEq194.u16();
      rEq194.u8();
      const eqCnt = rEq194.u32();
      const equippedMap = new Map<number, number>();
      for (let i = 0; i < eqCnt; i++) {
        const it = readInventoryItem(rEq194);
        equippedMap.set(it.itemId, it.equipFlag);
      }
      expect(equippedMap.get(1001)).toBe(1);
      expect(equippedMap.get(2001)).toBe(1);

      // 4. Reselling beyond MAX_LUCCI (3,000,000) returns S2C 212(1 FAIL) without clearing the equipped reference
      const extraSell = server.store.grantItemToChar(chA.sn, 2001, 1, 30)!;
      expect(server.store.equipItem(chA.sn, 1, extraSell.sn).ok).toBe(true);
      expect(server.store.getCharacterBySn(chA.sn)!.equip_1).toBe(2001);
      const curLucci = server.store.getCharacterBySn(chA.sn)!.lucci;
      server.store.grantCurrency(chA.sn, MAX_LUCCI - curLucci - 100, 0);
      sShop.drainQueue();
      sShop.send(PacketWriter.base(C2S_OP.INVENTORY_RESELL_ITEM, 2).u32(extraSell.sn).u32(0));
      const r212Fail = new PacketReader((await sShop.waitForOpcode(S2C_OP.INVENTORY_RESELL_RESULT)).payload, 3);
      expect([r212Fail.u16(), r212Fail.u8(), r212Fail.remaining]).toEqual([S2C_OP.INVENTORY_RESELL_RESULT, 1, 0]);
      expect(server.store.getInventoryItem(chA.sn, extraSell.sn)?.equipped).toBe(1);
      expect(server.store.getCharacterBySn(chA.sn)!.equip_1).toBe(2001);

      // 5. Start match: C2S 126 with victimSlot >= 8 is dropped, valid victimSlot=1 relays, & UDP slot spoof is dropped
      cNew.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await cPeer.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
      cPeer.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2));
      await cPeer.waitForOpcode(S2C_OP.GAME_START_MATCH);
      cPeer.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      cNew.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      await cNew.waitForOpcode(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE);

      cNew.drainQueue();
      cPeer.send(PacketWriter.base(C2S_OP.GAME_SUDDEN_DEATH_STAGE, 2).u8(8));
      cPeer.send(PacketWriter.base(C2S_OP.GAME_SUDDEN_DEATH_STAGE, 2).u8(1));
      const r157 = new PacketReader((await cNew.waitForOpcode(S2C_OP.GAME_SUDDEN_DEATH_STAGE)).payload, 3);
      expect([r157.u16(), r157.u8(), r157.remaining]).toEqual([S2C_OP.GAME_SUDDEN_DEATH_STAGE, 1, 0]);

      const peerGotUdp: Uint8Array[] = [];
      let resolveValidUdp!: () => void;
      const validUdpWait = new Promise<void>((res, rej) => {
        resolveValidUdp = res;
        setTimeout(() => rej(new Error("Timed out waiting for valid UDP relay in Pass 42")), 3000);
      });
      const sockA = await Bun.udpSocket({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
      const sockB = await Bun.udpSocket({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(_s, buf) {
            for (const f of decodeMtudpFrames(Uint8Array.from(buf))) {
              if (f[0] === 0x01) {
                peerGotUdp.push(f);
                resolveValidUdp();
              }
            }
          },
        },
      });
      udpA = sockA;
      udpB = sockB;
      sockB.send(seatMatchEntry(server, rmSn, 0), ports.udpRelayPort, "127.0.0.1");
      sockA.send(seatMatchEntry(server, rmSn, 1), ports.udpRelayPort, "127.0.0.1");
      await Bun.sleep(30);

      // cNew (slot 1) spoofing senderSlot=0 must NOT be relayed to cPeer
      sockA.send(encodeMtudpFrames([new Uint8Array([0x01, 0x00, 0xba, 0xad])]), ports.udpRelayPort, "127.0.0.1");
      sockA.send(encodeMtudpFrames([new Uint8Array([0x01, 0x01, 0xca, 0xfe])]), ports.udpRelayPort, "127.0.0.1");
      await validUdpWait;
      await Bun.sleep(30);
      expect(peerGotUdp.map((x) => Array.from(x))).toEqual([[0x01, 0x01, 0xca, 0xfe]]);
    } finally {
      udpA?.close();
      udpB?.close();
      sShop?.close();
      cOld?.close();
      cNew?.close();
      cPeer?.close();
    }
  });

  test("Pass 43: Dedicated-shop C2S 329 S2C 211 sync & MAX_LUCCI cap, GM /grant S2C 197, C2S 82 inShop reset & C2S 6 dedup", async () => {
    const ports = server.ports;
    server.store.createAccountWithCharacter("p43gm", "pw", "P43GM", 1, 1);
    server.store.createAccountWithCharacter("p43shop", "pw", "P43Shop", 2, 2);
    const gmAcc = server.store.getAccountByUsername("p43gm")!;
    server.store.setAccountAuthFlag("p43gm", AUTH_FLAG_MASK.GM);
    const gmCh = server.store.getCharactersByAccount(gmAcc.id)[0]!;
    const shopCh = server.store.getCharacterByCharId("p43shop")!;
    const shopAcc = server.store.getAccountById(shopCh.account_id)!;
    server.store.grantCurrency(shopCh.sn, MAX_LUCCI - shopCh.lucci - 500, 0); // room for at most 5 Cash

    let cGm: SimClient | null = null;
    let cShopChan: SimClient | null = null;
    let sShop: SimClient | null = null;
    try {
      cGm = (await enterChannelClient(ports.gamePort, [{ charId: gmCh.char_id, charSn: gmCh.sn }])).client;
      cShopChan = (await enterChannelClient(ports.gamePort, [{ charId: shopCh.char_id, charSn: shopCh.sn }])).client;

      // 1. Dedicated shop socket: C2S 37 -> S2C 48 -> C2S 38 -> S2C 16
      cShopChan.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(STAGE_TRANSITION_TARGET.DEDICATED_SHOP_DEFAULT).u32(0));
      const s48 = await cShopChan.waitForOpcode(S2C_OP.SHOP_REDIRECT);
      const r48 = new PacketReader(s48.payload, 3);
      r48.u16();
      expect(r48.u8()).toBe(1);
      r48.u8(); // err=0
      const shopToken = r48.u32();

      sShop = await SimClient.connectShop("127.0.0.1", ports.shopPort);
      sShop.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(2)
          .u8(1)
          .str(shopCh.char_id)
          .u32(shopCh.sn)
          .u8(0)
          .u32(shopToken),
      );
      await sShop.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      await sShop.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);

      // C2S 329 exceeding MAX_LUCCI returns S2C 198(cash, 1) + S2C 276(ERROR=1) with no DB mutation
      sShop.drainQueue();
      cShopChan.drainQueue();
      sShop.send(PacketWriter.base(C2S_OP.EXCHANGE_CASH_TO_LUCCI, 2).u8(0).u32(6));
      const r198Err = new PacketReader((await sShop.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE)).payload, 3);
      expect([r198Err.u16(), r198Err.u32(), r198Err.u8()]).toEqual([
        S2C_OP.CASH_BALANCE_UPDATE,
        shopAcc.cash,
        1,
      ]);
      const r276Err = new PacketReader((await sShop.waitForOpcode(S2C_OP.EXCHANGE_LUCCI_RESULT)).payload, 3);
      expect([r276Err.u16(), r276Err.u16(), r276Err.u32()]).toEqual([
        S2C_OP.EXCHANGE_LUCCI_RESULT,
        1,
        MAX_LUCCI - 500,
      ]);

      // Valid C2S 329 on dedicated shop socket emits S2C 198 + S2C 276 on shop AND pushes S2C 211 to paired channel
      sShop.drainQueue();
      cShopChan.drainQueue();
      sShop.send(PacketWriter.base(C2S_OP.EXCHANGE_CASH_TO_LUCCI, 2).u8(0).u32(5));
      await sShop.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
      const r276Ok = new PacketReader((await sShop.waitForOpcode(S2C_OP.EXCHANGE_LUCCI_RESULT)).payload, 3);
      expect([r276Ok.u16(), r276Ok.u16(), r276Ok.u32()]).toEqual([
        S2C_OP.EXCHANGE_LUCCI_RESULT,
        0,
        MAX_LUCCI,
      ]);
      const r211Chan = new PacketReader((await cShopChan.waitForOpcode(S2C_OP.LUCCI_DELTA_SYNC)).payload, 3);
      expect([r211Chan.u16(), r211Chan.u32(), r211Chan.u8(), r211Chan.u32(), r211Chan.u8()]).toEqual([
        S2C_OP.LUCCI_DELTA_SYNC,
        MAX_LUCCI - 500,
        0,
        MAX_LUCCI,
        0,
      ]);
      sShop.close();
      sShop = null;

      // 2. Channel in-place Shop entry -> C2S 82 RETURN_FROM_SHOP_OR_MARKET resets session.inShop
      cShopChan.drainQueue();
      cShopChan.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(2)
          .u8(1)
          .str(shopCh.char_id)
          .u32(shopCh.sn)
          .u8(0)
          .u32(0),
      );
      await cShopChan.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      const serverSessions = (server as unknown as { sessions: Map<number, ClientSession> }).sessions;
      const shopSessRef = Array.from(serverSessions.values()).find(
        (s) => !s.closed && s.role === "channel" && s.activeChar?.sn === shopCh.sn,
      )!;
      expect(shopSessRef.inShop).toBe(true);
      cShopChan.send(PacketWriter.base(C2S_OP.RETURN_FROM_SHOP_OR_MARKET, 2).u16(STAGE_ID.LOBBY).u32(0));
      const r99Lobby = new PacketReader((await cShopChan.waitForOpcode(S2C_OP.STAGE_REDIRECT)).payload, 3);
      expect([r99Lobby.u16(), r99Lobby.u16()]).toEqual([S2C_OP.STAGE_REDIRECT, STAGE_ID.LOBBY]);
      expect(shopSessRef.inShop).toBe(false);
      expect(shopSessRef.pendingShopExit).toBe(false);

      // 3. GM /grant for uncatalogued itemId=9955 sends S2C 197 template BEFORE S2C 194 inventory sync
      cShopChan.drainQueue();
      cGm.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/grant").str(`${shopCh.char_id} 9955 2 7`));
      const s197Custom = await cShopChan.waitForOpcode(S2C_OP.ITEM_TEMPLATE_TABLE_197);
      const s194Custom = await cShopChan.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(s197Custom.opcode).toBe(S2C_OP.ITEM_TEMPLATE_TABLE_197);
      const r197 = new PacketReader(s197Custom.payload, 3);
      r197.u16();
      const tplCnt = r197.u16();
      const tplIds: number[] = [];
      for (let i = 0; i < tplCnt; i++) {
        tplIds.push(r197.u32());
        r197.u8();
        r197.str();
        r197.u32();
        r197.u32();
        r197.u32();
        r197.str();
        r197.u16();
        r197.u8();
      }
      expect(tplIds).toContain(9955);
      const r194 = new PacketReader(s194Custom.payload, 3);
      r194.u16();
      r194.u8();
      const invCnt = r194.u32();
      const ids: number[] = [];
      for (let i = 0; i < invCnt; i++) ids.push(readInventoryItem(r194).itemId);
      expect(ids).toContain(9955);

      // 4. Same-socket C2S 6 re-entry cleans active room & deduplicates duplicate charId entries
      cShopChan.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("P43Clean").str("").u8(0).u8(1).u8(1).u8(0).u32(0));
      await cShopChan.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT);
      expect(shopSessRef.roomSn).not.toBeNull();

      cShopChan.drainQueue();
      cShopChan.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(2)
          .str(shopCh.char_id)
          .u32(shopCh.sn)
          .str(shopCh.char_id)
          .u32(shopCh.sn)
          .u8(0),
      );
      const r19Dedup = new PacketReader((await cShopChan.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).payload, 3);
      r19Dedup.u16();
      expect(r19Dedup.u8()).toBe(1); // deduplicated from 2 identical entries to 1!
      expect(shopSessRef.roomSn).toBeNull();
      expect(shopSessRef.localChars.length).toBe(1);
    } finally {
      sShop?.close();
      cGm?.close();
      cShopChan?.close();
    }
  });

  test("Pass 44: Meta spoofing guard, C2S 38 cross-account token auth, PvP C2S 153 guard, C2S 47 SSN validation, Admin periodDays=0/guilds/friends, & Multi-Channel Exchange 12 slots", async () => {
    const ports = server.ports;
    const store = server.store;

    const a1 = store.createAccountWithCharacter("p44_u1", "pw44", "P44一", 1, 0);
    const a2 = store.createAccountWithCharacter("p44_u2", "pw44", "P44二", 2, 1);
    const a3 = store.createAccountWithCharacter("p44_u3", "pw44", "P44三", 3, 2);
    store.db.prepare("UPDATE accounts SET ssn = ? WHERE id = ?").run("A123456789", a1.account.id);
    const c1Info = a1.characters[0]!;
    const c1UnlistedSecondChar = store.ensureSecondaryChar(a1.account.id)!;
    const c2Info = a2.characters[0]!;
    const c3Info = a3.characters[0]!;
    store.grantCurrency(c1Info.sn, 50_000, 50_000);
    store.upsertShopItem({
      item_id: 2801,
      name: "PlainTag",
      slot_type: 36,
      part_slot: 0,
      price_lucci: 500,
      price_cash: 0,
      period_days: 0,
      qty: 1,
    });
    const plainInv = store.grantItemToChar(c2Info.sn, 2001, 1, 0)!;

    let c1: SimClient | null = null;
    let c2: SimClient | null = null;
    let sShop: SimClient | null = null;
    let multiSvr: GameServer | null = null;
    let cMulti: SimClient | null = null;
    try {
      c1 = (await enterChannelClient(ports.gamePort, [{ charId: c1Info.char_id, charSn: c1Info.sn }])).client;
      c2 = (await enterChannelClient(ports.gamePort, [{ charId: c2Info.char_id, charSn: c2Info.sn }])).client;
      await c1.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      await c2.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      // 1. C2S 275 / C2S 274 / C2S 279 cannot spoof SuperChief/BanReflex in inventory meta
      c2.send(
        PacketWriter.base(C2S_OP.SET_CUSTOM_ITEM_META_TEXT, 2).u8(0).u8(1).u32(plainInv.sn).str("SuperChief"),
      );
      c2.send(
        PacketWriter.base(C2S_OP.EQUIP_OR_UNEQUIP_ITEM, 2).u8(0).u8(1).u32(plainInv.sn).str("防踢卡"),
      );
      c1.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(2801).u32(0).str("BanReflex"));
      await c1.waitForOpcode(S2C_OP.SHOP_BUY_RESULT);
      await new Promise((res) => setTimeout(res, 25));

      expect(store.getInventoryItem(c2Info.sn, plainInv.sn)!.meta).not.toMatch(/superchief|防踢/i);
      const boughtTitle = store.getInventory(c1Info.sn).find((i) => i.item_id === 2801)!;
      expect(boughtTitle.expires_at_ms).toBe(0);
      expect(boughtTitle.meta).not.toMatch(/banreflex/i);

      // Legitimate non-reserved custom meta still succeeds
      c2.drainQueue();
      c2.send(
        PacketWriter.base(C2S_OP.SET_CUSTOM_ITEM_META_TEXT, 2).u8(0).u8(1).u32(plainInv.sn).str("MyCoolTag"),
      );
      await c2.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(store.getInventoryItem(c2Info.sn, plainInv.sn)!.meta).toBe("MyCoolTag");

      // 2. C2S 47 CHECK_SSN validates empty vs stored mismatch vs matching SSN
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.CHECK_SSN, 2).str("").str("A123456789"));
      const r62Empty = new PacketReader((await c1.waitForOpcode(S2C_OP.SSN_CHECK_RESULT)).payload, 3);
      expect([r62Empty.u16(), r62Empty.u8()]).toEqual([S2C_OP.SSN_CHECK_RESULT, SSN_CHECK_RESULT.ERROR_CHECK_SSN]);

      c1.send(PacketWriter.base(C2S_OP.CHECK_SSN, 2).str("RealUser").str("B999999999"));
      const r62Wrong = new PacketReader((await c1.waitForOpcode(S2C_OP.SSN_CHECK_RESULT)).payload, 3);
      expect([r62Wrong.u16(), r62Wrong.u8()]).toEqual([S2C_OP.SSN_CHECK_RESULT, SSN_CHECK_RESULT.ERROR_CHECK_SSN]);

      c1.send(PacketWriter.base(C2S_OP.CHECK_SSN, 2).str("RealUser").str("A123456789"));
      const r62Ok = new PacketReader((await c1.waitForOpcode(S2C_OP.SSN_CHECK_RESULT)).payload, 3);
      expect([r62Ok.u16(), r62Ok.u8()]).toEqual([S2C_OP.SSN_CHECK_RESULT, SSN_CHECK_RESULT.OK]);

      // 3 invalid/valid attempts above count toward the per-account window: attempts 4..9
      // may be rejected for mismatch, attempt 10 may still verify, and attempt 11 is throttled.
      for (let attempt = 0; attempt < 6; attempt++) {
        c1.send(PacketWriter.base(C2S_OP.CHECK_SSN, 2).str("RealUser").str("B999999999"));
        const r62Limited = new PacketReader((await c1.waitForOpcode(S2C_OP.SSN_CHECK_RESULT)).payload, 3);
        expect([r62Limited.u16(), r62Limited.u8()]).toEqual([
          S2C_OP.SSN_CHECK_RESULT,
          SSN_CHECK_RESULT.ERROR_CHECK_SSN,
        ]);
      }
      c1.send(PacketWriter.base(C2S_OP.CHECK_SSN, 2).str("RealUser").str("A123456789"));
      const r62LastAllowed = new PacketReader((await c1.waitForOpcode(S2C_OP.SSN_CHECK_RESULT)).payload, 3);
      expect([r62LastAllowed.u16(), r62LastAllowed.u8()]).toEqual([S2C_OP.SSN_CHECK_RESULT, SSN_CHECK_RESULT.OK]);
      c1.send(PacketWriter.base(C2S_OP.CHECK_SSN, 2).str("RealUser").str("A123456789"));
      const r62Throttled = new PacketReader((await c1.waitForOpcode(S2C_OP.SSN_CHECK_RESULT)).payload, 3);
      expect([r62Throttled.u16(), r62Throttled.u8()]).toEqual([
        S2C_OP.SSN_CHECK_RESULT,
        SSN_CHECK_RESULT.ERROR_CHECK_SSN,
      ]);

      // 3. Dedicated Shop C2S 38 token authorizes ONLY the 1P charSn when C2S 37 was single-char; rejects hijacked 3rd-party charSn
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(STAGE_TRANSITION_TARGET.SHOP).u32(0));
      const r48 = new PacketReader((await c1.waitForOpcode(S2C_OP.SHOP_REDIRECT)).payload, 3);
      r48.u16();
      r48.u8();
      r48.u8();
      const shopTok = r48.u32();
      sShop = await SimClient.connectShop("127.0.0.1", ports.shopPort);
      sShop.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(1)
          .u8(2)
          .str(c1Info.char_id)
          .u32(c1Info.sn)
          .str(c3Info.char_id)
          .u32(c3Info.sn)
          .u8(0)
          .u32(shopTok),
      );
      const r19Shop = new PacketReader((await sShop.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).payload, 3);
      r19Shop.u16();
      expect(r19Shop.u8()).toBe(1); // only the authorized c1Info is included; c3Info is filtered
      sShop.close();
      sShop = null;

      // An unauthorized primary entry cannot fall through to the legacy `[ch]` fallback.
      c1.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(STAGE_TRANSITION_TARGET.SHOP).u32(0));
      const r48Fallback = new PacketReader((await c1.waitForOpcode(S2C_OP.SHOP_REDIRECT)).payload, 3);
      r48Fallback.u16();
      r48Fallback.u8();
      r48Fallback.u8();
      const fallbackShopTok = r48Fallback.u32();
      sShop = await SimClient.connectShop("127.0.0.1", ports.shopPort);
      sShop.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(1)
          .u8(1)
          .str(c3Info.char_id)
          .u32(c3Info.sn)
          .u8(0)
          .u32(fallbackShopTok),
      );
      const r19Fallback = new PacketReader((await sShop.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).payload, 3);
      expect([r19Fallback.u16(), r19Fallback.u8(), r19Fallback.remaining]).toEqual([
        S2C_OP.CHARACTER_INFO_SYNC,
        1,
        0,
      ]);
      sShop.close();
      sShop = null;

      // Same-account slot 1 is also excluded when C2S 37 authorized only the requested primary character.
      c1.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(STAGE_TRANSITION_TARGET.SHOP).u32(0));
      const r48Hidden = new PacketReader((await c1.waitForOpcode(S2C_OP.SHOP_REDIRECT)).payload, 3);
      r48Hidden.u16();
      r48Hidden.u8();
      r48Hidden.u8();
      const hiddenShopTok = r48Hidden.u32();
      sShop = await SimClient.connectShop("127.0.0.1", ports.shopPort);
      sShop.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(1)
          .u8(1)
          .str(c1UnlistedSecondChar.char_id)
          .u32(c1UnlistedSecondChar.sn)
          .u8(0)
          .u32(hiddenShopTok),
      );
      const r19Hidden = new PacketReader((await sShop.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).payload, 3);
      expect([r19Hidden.u16(), r19Hidden.u8(), r19Hidden.remaining]).toEqual([
        S2C_OP.CHARACTER_INFO_SYNC,
        1,
        0,
      ]);
      sShop.close();
      sShop = null;

      // 4. Multi-session PvP room blocks forged C2S 153 instant-win while recording an integrity warning
      c1.drainQueue();
      c2.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("P44PvP").str("").u8(0).u8(1).u8(0).u8(ROOM_MODE.NORMAL).u32(0));
      const rCreate = new PacketReader((await c1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      rCreate.u16();
      rCreate.u8();
      const rmIdx = rCreate.u16();
      const rmSn = rCreate.u32();
      c2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rmIdx).u32(rmSn).u8(0).u8(1).u8(1));
      await c2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      c1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await c1.waitForOpcode(S2C_OP.GAME_START_MATCH);
      c1.send(PacketWriter.base(C2S_OP.GAME_MATCH_START_READY_ACK, 2).u8(1));
      c2.send(PacketWriter.base(C2S_OP.GAME_MATCH_START_READY_ACK, 2).u8(1));
      await c1.waitForOpcode(S2C_OP.GAME_INIT_SYNC);

      const warnBefore = server.rooms.listIntegrityWarnings(50).length;
      c2.send(PacketWriter.base(C2S_OP.STAGE_CLEAR_FINISH, 2).u8(0).u8(1).u8(1));
      await new Promise((res) => setTimeout(res, 40));
      expect(server.rooms.getRoom(rmSn)!.stateFlag).toBe(1); // still playing!
      expect(server.rooms.listIntegrityWarnings(50).length).toBeGreaterThan(warnBefore);
      server.rooms.forceEndMatch(server.rooms.getRoom(rmSn)!, 0);

      // 5. Admin API: periodDays=0 permanent grant & shop upsert + guilds notice + friends add/remove
      const grantPermRes = await fetch(`http://127.0.0.1:${ports.adminPort}/api/grant`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ charId: c1Info.char_id, itemId: 2001, qty: 1, periodDays: 0 }),
      });
      expect(grantPermRes.status).toBe(200);
      expect(store.getInventory(c1Info.sn).some((i) => i.item_id === 2001 && i.expires_at_ms === 0)).toBe(true);

      const shopPermRes = await fetch(`http://127.0.0.1:${ports.adminPort}/api/shop`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          item_id: 2802,
          name: "PermShopItem",
          slot_type: 2,
          part_slot: 0,
          price_lucci: 10,
          price_cash: 0,
          period_days: 0,
          qty: 1,
        }),
      });
      expect(shopPermRes.status).toBe(200);
      expect(store.getShopItem(2802)!.period_days).toBe(0);

      const guildNoticeRes = await fetch(`http://127.0.0.1:${ports.adminPort}/api/guilds`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "P44公會", charId: c1Info.char_id, notice: "P44公告" }),
      });
      expect(guildNoticeRes.status).toBe(200);
      const guildNoticeJson = (await guildNoticeRes.json()) as { guild: { id: number; notice: string } };
      expect(guildNoticeJson.guild.notice).toBe("P44公告");

      const friendAddRes = await fetch(`http://127.0.0.1:${ports.adminPort}/api/friends`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ charId: c1Info.char_id, targetCharId: c2Info.char_id, action: "add" }),
      });
      expect(friendAddRes.status).toBe(200);
      expect(store.getFriends(c1Info.sn).some((f) => f.sn === c2Info.sn)).toBe(true);

      const friendRemRes = await fetch(`http://127.0.0.1:${ports.adminPort}/api/friends`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ charId: c1Info.char_id, targetCharId: c2Info.char_id, action: "remove" }),
      });
      expect(friendRemRes.status).toBe(200);
      expect(store.getFriends(c1Info.sn).some((f) => f.sn === c2Info.sn)).toBe(false);

      // 6. Multi-channel C2S 5 selection binds the channel ticket; native C2S 6 still carries the actual character SN.
      multiSvr = new GameServer({
        bindHost: "127.0.0.1",
        publicIp: "127.0.0.1",
        loginPort: 0,
        gamePort: 0,
        shopPort: 0,
        guildIconPort: 0,
        udpProbePort: 0,
        udpRelayPort: 0,
        adminPort: -1,
        dbPath: ":memory:",
        channels: [
          { name: "自由1", chType: CHANNEL_TYPE.LADDER_SOLO, tabIndex: 0 },
          { name: "交易市場", chType: CHANNEL_TYPE.EXCHANGE_MARKET, tabIndex: 1 },
        ],
      });
      await multiSvr.start();
      const ma = multiSvr.store.createAccountWithCharacter("p44_mx", "pw44", "P44市", 1, 0);
      const mch = ma.characters[0]!;
      const cLogin = await SimClient.connect("127.0.0.1", multiSvr.ports.loginPort);
      cLogin.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(1)
          .encStr("p44_mx", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("pw44", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .buffer(new Uint8Array(16))
          .u32(0),
      );
      const loginChars = parseS2C4Success(await cLogin.waitForOpcode(S2C_OP.LOGIN_RESULT));
      expect(loginChars[0]!.charSn).toBe(mch.sn);
      cLogin.send(PacketWriter.base(C2S_OP.SELECT_CHANNEL_SERVER, 2).u8(CHANNEL_TYPE.EXCHANGE_MARKET).u32(0));
      const r7 = new PacketReader((await cLogin.waitForOpcode(S2C_OP.CHANNEL_REDIRECT)).payload, 3);
      r7.u16();
      expect(r7.u8()).toBe(3); // REDIRECT_STATUS.OK
      expect(r7.u8()).toBe(CHANNEL_TYPE.EXCHANGE_MARKET);
      cLogin.close();

      const tokEntry = Array.from(
        (multiSvr as unknown as { tokens: Map<number, { token: number; channelType: number }> }).tokens.values(),
      )[0]!;
      expect(tokEntry.channelType).toBe(CHANNEL_TYPE.EXCHANGE_MARKET);

      cMulti = await SimClient.connect("127.0.0.1", multiSvr.ports.gamePort);
      cMulti.send(
        PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
          .u8(1)
          .str(mch.char_id)
          .u32(mch.sn)
          .u32(mch.sn) // sub_5D893D per-entry field7 is not used as the auth ticket
          .u8(0)
          .u32(0) // sub_5D893D file-integrity value
          .u32(0), // sub_5D893D memory-integrity value
      );
      await cMulti.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
      cMulti.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));
      cMulti.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("P44Market").str("").u8(0).u8(1).u8(0).u8(0).u32(0));
      const rCreateM = new PacketReader((await cMulti.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      rCreateM.u16();
      rCreateM.u8();
      const mIdx = rCreateM.u16();
      const mSn = rCreateM.u32();

      cMulti.drainQueue();
      cMulti.send(PacketWriter.base(C2S_OP.QUERY_ROOM_DETAIL, 2).u16(mIdx).u32(mSn));
      const r83 = new PacketReader((await cMulti.waitForOpcode(S2C_OP.LOBBY_ROOM_DETAIL)).payload, 3);
      r83.u16();
      expect(r83.u8()).toBe(1);
      let occ12 = 0;
      for (let i = 0; i < 12; i++) {
        if (r83.u8() !== 0) {
          occ12++;
          r83.u8();
          r83.str();
          r83.u16();
          r83.u8();
          r83.u8();
        }
      }
      expect(occ12).toBe(1);
      r83.u32(); // elapsedMs
      expect(r83.remaining).toBe(0); // EXCHANGE_MARKET emits exact 12 slots + u32 elapsedMs!
    } finally {
      cMulti?.close();
      multiSvr?.stop();
      sShop?.close();
      c1?.close();
      c2?.close();
    }
  });

  test("Pass 45: Kart C2S 127 Slot Ownership Guard, S2C 237 Reset, C2S 11 Whitespace Guard, C2S 138 Bounds & Multi-Channel C2S 68/32", async () => {
    const ports = server.ports;
    const prevKartFinishLap = server.rooms.kartFinishLap;
    const prevKartMinProgressIntervalMs = server.rooms.kartMinProgressIntervalMs;
    const prevMatchReturnDelayMs = server.rooms.matchReturnDelayMs;
    let g1: SimClient | undefined;
    let g2: SimClient | undefined;
    let multiSvr: GameServer | undefined;
    let cG1: SimClient | undefined;
    let cG2: SimClient | undefined;
    let sMultiShop: SimClient | undefined;
    try {
      // 1. C2S 11 WEB_TOKEN_LOGIN whitespace username is rejected (`LOGIN_RESULT.NOT_REGISTERED`)
      const cWeb = await SimClient.connect("127.0.0.1", ports.loginPort);
      cWeb.send(
        PacketWriter.base(C2S_OP.WEB_TOKEN_LOGIN, 2)
          .encStr("   ", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("tok45", SOCKET_CONSTANTS.ENC_STR_KEY_GI)
          .buffer(new Uint8Array(16))
          .u32(1),
      );
      const r4Bad = new PacketReader((await cWeb.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([r4Bad.u16(), r4Bad.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.NOT_REGISTERED]);
      cWeb.close();

      // 2. C2S 6 emits S2C 237 (count=0) reset, C2S 138 enforces <64 tile bounds, and Kart C2S 127 prevents cross-slot win spoof
      const l1 = await performFullLogin(ports.loginPort, "p45_k1", "pw45");
      const l2 = await performFullLogin(ports.loginPort, "p45_k2", "pw45");
      g1 = await SimClient.connect("127.0.0.1", ports.gamePort);
      g2 = await SimClient.connect("127.0.0.1", ports.gamePort);
      for (const [cli, summary] of [
        [g1, l1.chars[0]!],
        [g2, l2.chars[0]!],
      ] as const) {
        cli.send(
          PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
            .u8(1)
            .str(summary.charId)
            .u32(summary.charSn)
            .u32(summary.charSn)
            .u8(0)
            .u32(summary.charSn)
            .u32(0),
        );
        const r237 = new PacketReader((await cli.waitForOpcode(S2C_OP.STAGE_QUAD_TABLE_237)).payload, 3);
        expect([r237.u16(), r237.u16(), r237.remaining]).toEqual([S2C_OP.STAGE_QUAD_TABLE_237, 0, 0]);
        await cli.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
        cli.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));
      }

      g1.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("P45Kart").str("").u8(0).u8(1).u8(1).u8(ROOM_MODE.KART).u32(0));
      const r79 = new PacketReader((await g1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79.u16();
      r79.u8();
      const kIdx = r79.u16();
      const kSn = r79.u32();
      g2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(kIdx).u32(kSn).u8(0).u8(1).u8(1));
      await g2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      g2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await g1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      // Configure a short, explicit lap target so this test exercises valid finish-path slot resolution.
      server.rooms.kartFinishLap = 1;
      server.rooms.kartMinProgressIntervalMs = 10;
      server.rooms.matchReturnDelayMs = 15;
      g1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await g1.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await g2.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await g1.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      await g2.waitForOpcode(S2C_OP.GAME_INIT_SYNC);

      // C2S 138 skips row/col >= 64 and broadcasts valid (5, 6)
      g2.drainQueue();
      g1.send(PacketWriter.base(C2S_OP.GAME_BATCH_DESTROY_TILES, 2).u8(0).u8(2).u8(99).u8(99).u8(5).u8(6));
      const r142 = new PacketReader((await g2.waitForOpcode(S2C_OP.GAME_TILE_DESTROY)).payload, 3);
      expect([r142.u16(), r142.u8(), r142.u8(), r142.u8()]).toEqual([S2C_OP.GAME_TILE_DESTROY, 0, 5, 6]);

      // Explicitly invalid slot 255 and an oversized batch must not be remapped/fanned out;
      // local ordinal 0 still resolves g2's owned room slot 1.
      g1.drainQueue();
      g2.drainQueue();
      g2.send(PacketWriter.base(C2S_OP.GAME_BATCH_DESTROY_TILES, 2).u8(0xff).u8(1).u8(5).u8(6));
      g2.send(
        PacketWriter.base(C2S_OP.GAME_BATCH_DESTROY_TILES, 2)
          .u8(0)
          .u8(65)
          .buffer(new Uint8Array(65 * 2)),
      );
      g2.send(PacketWriter.base(C2S_OP.GAME_BATCH_DESTROY_TILES, 2).u8(0).u8(1).u8(6).u8(7));
      const strictSlot142 = new PacketReader((await g1.waitForOpcode(S2C_OP.GAME_TILE_DESTROY)).payload, 3);
      expect([strictSlot142.u16(), strictSlot142.u8(), strictSlot142.u8(), strictSlot142.u8()]).toEqual([
        S2C_OP.GAME_TILE_DESTROY,
        1,
        6,
        7,
      ]);
      g1.drainQueue();
      g2.drainQueue();

      // g2 (slot 1, team 1) claims localSlot=0 in C2S 128; server resolves progress to its owned slot 1.
      g1.drainQueue();
      g2.drainQueue();
      g2.send(PacketWriter.base(C2S_OP.STAGE_CLEAR_CHECKPOINT, 2).u8(0).u8(1).u8(2));
      await g1.waitForOpcode(S2C_OP.GAME_SYNC_164);
      await g2.waitForOpcode(S2C_OP.GAME_SYNC_164);
      const kartRoom = server.rooms.getRoom(kSn)!;
      const requiredKartMs = server.rooms.kartFinishLap! * server.rooms.kartMinProgressIntervalMs;
      const elapsedKartMs = kartRoom.matchStartMs === null ? 0 : Date.now() - kartRoom.matchStartMs;
      if (elapsedKartMs < requiredKartMs) await Bun.sleep(requiredKartMs - elapsedKartMs + 5);
      // g2 (slot 1, team 1) spoofs C2S 127(slot=0): server resolves caller's own slot 1 -> winTeam=1.
      g1.drainQueue();
      g2.send(PacketWriter.base(C2S_OP.GAME_CLIENT_LOAD_COMPLETE, 2).u8(0));
      const r148 = new PacketReader((await g1.waitForOpcode(S2C_OP.GAME_MATCH_END_RESULT)).payload, 3);
      expect([r148.u16(), r148.u8(), r148.u8(), r148.u8(), r148.u8()]).toEqual([
        S2C_OP.GAME_MATCH_END_RESULT,
        0,
        0,
        0,
        1,
      ]);
      await g1.waitForOpcode(S2C_OP.GAME_RETURN_TO_ROOM);
      await g2.waitForOpcode(S2C_OP.GAME_RETURN_TO_ROOM);

      // 3. Multi-channel server: S2C 12 reports per-channel counts [1, 1] and C2S 68 resolves target's active channelName
      multiSvr = new GameServer({
        bindHost: "127.0.0.1",
        publicIp: "127.0.0.1",
        loginPort: 0,
        gamePort: 0,
        shopPort: 0,
        guildIconPort: 0,
        udpProbePort: 0,
        udpRelayPort: 0,
        adminPort: -1,
        dbPath: ":memory:",
        // Legacy separate Shop TCP path (C2S 37 -> S2C 48 -> Shop socket); the default is single-server mode.
        singleServerShopMode: false,
        channels: [
          { name: "自由頻道 A", chType: CHANNEL_TYPE.NORMAL, tabIndex: 0 },
          { name: "公會頻道 X", chType: CHANNEL_TYPE.GUILD, tabIndex: 1 },
          { name: "天梯頻道 B", chType: CHANNEL_TYPE.NORMAL, tabIndex: 0 },
        ],
      });
      await multiSvr.start();
      const activeMultiSvr = multiSvr;

      const enterMulti = async (user: string, chIdx: number, chType: number, expectedEntryIndex = chIdx) => {
        const cL = await SimClient.connect("127.0.0.1", activeMultiSvr.ports.loginPort);
        cL.send(
          PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
            .u8(1)
            .encStr(user, SOCKET_CONSTANTS.ENC_STR_KEY_ID)
            .encStr("pw45", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
            .buffer(new Uint8Array(16))
            .u32(0),
        );
        const s4 = await cL.waitForOpcode(S2C_OP.LOGIN_RESULT);
        const char = parseS2C4Success(s4)[0]!;
        cL.send(PacketWriter.base(C2S_OP.SELECT_CHANNEL_SERVER, 2).u8(chType).u32(chIdx));
        await cL.waitForOpcode(S2C_OP.CHANNEL_REDIRECT);
        cL.close();
        const tok = Array.from(
          (
            activeMultiSvr as unknown as {
              tokens: Map<number, { token: number; charSn: number; channelEntryIndex?: number }>;
            }
          ).tokens.values(),
        ).find((t) => t.charSn === char.charSn)!;
        expect(tok.channelEntryIndex).toBe(expectedEntryIndex);
        const cG = await SimClient.connect("127.0.0.1", activeMultiSvr.ports.gamePort);
        cG.send(
          PacketWriter.base(C2S_OP.ENTER_CHANNEL_AUTH, 2)
            .u8(1)
            .str(char.charId)
            .u32(char.charSn)
            .u32(char.charSn) // field7 is native character metadata, not an auth ticket
            .u8(0)
            .u32(0) // C2S 6 integrity footer, never a token
            .u32(0),
        );
        await cG.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC);
        cG.send(PacketWriter.base(C2S_OP.LOBBY_VERIFY_ACK, 2));
        return { cG, char };
      };

      // CA.exe normalizes NORMAL(18) to C2S 5 type 10; indexes are ordinals within that type group.
      const u1 = await enterMulti("p45_c1", 0, CHANNEL_TYPE.LADDER_SOLO);
      const u2 = await enterMulti("p45_c2", 1, CHANNEL_TYPE.LADDER_SOLO, 2);
      cG1 = u1.cG;
      cG2 = u2.cG;

      // Login C2S 9 reports S2C 12 with per-entry counts; channel B is global entry 2.
      const cProbe = await SimClient.connect("127.0.0.1", activeMultiSvr.ports.loginPort);
      cProbe.send(PacketWriter.base(C2S_OP.CLIENT_CHECKSUM_REPORT, 2).u32(0));
      const r12 = new PacketReader((await cProbe.waitForOpcode(S2C_OP.CHANNEL_POPULATION_LIST)).payload, 3);
      expect([r12.u16(), r12.u16(), r12.u16(), r12.u16(), r12.u16()]).toEqual([
        S2C_OP.CHANNEL_POPULATION_LIST,
        3,
        1,
        0,
        1,
      ]);
      cProbe.close();

      // An index-less legacy session cannot be assigned to one of two same-type entries by iteration order.
      const channel2Session = Array.from(
        (activeMultiSvr as unknown as {
          sessions: Map<number, { activeChar?: { sn: number } | null; channelEntryIndex: number | null }>;
        }).sessions.values(),
      ).find((entry) => entry.activeChar?.sn === u2.char.charSn)!;
      const savedEntryIndex = channel2Session.channelEntryIndex;
      channel2Session.channelEntryIndex = null;
      const ambiguousProbe = await SimClient.connect("127.0.0.1", activeMultiSvr.ports.loginPort);
      ambiguousProbe.send(PacketWriter.base(C2S_OP.CLIENT_CHECKSUM_REPORT, 2).u32(0));
      const ambiguousCounts = new PacketReader(
        (await ambiguousProbe.waitForOpcode(S2C_OP.CHANNEL_POPULATION_LIST)).payload,
        3,
      );
      expect([
        ambiguousCounts.u16(),
        ambiguousCounts.u16(),
        ambiguousCounts.u16(),
        ambiguousCounts.u16(),
        ambiguousCounts.u16(),
      ]).toEqual([S2C_OP.CHANNEL_POPULATION_LIST, 3, 1, 0, 0]);
      ambiguousProbe.close();

      // Without an entry index, duplicate channel types cannot identify B; search must not
      // mislabel the target as the first NORMAL entry.
      cG1.drainQueue();
      cG1.send(PacketWriter.base(C2S_OP.FIND_USER, 2).str(u2.char.charId));
      const r71Ambiguous = new PacketReader((await cG1.waitForOpcode(S2C_OP.FIND_USER_RESULT)).payload, 3);
      expect([r71Ambiguous.u16(), r71Ambiguous.u8(), r71Ambiguous.str(), r71Ambiguous.u8()]).toEqual([
        S2C_OP.FIND_USER_RESULT,
        1,
        u2.char.charId,
        FIND_USER_SERVER_KIND.CHANNEL,
      ]);
      r71Ambiguous.u32(); // index placeholder is not resolved without a unique channel mapping
      expect(r71Ambiguous.str()).toBe("");
      channel2Session.channelEntryIndex = savedEntryIndex;

      // A dedicated Shop ticket keeps its originating logical channel entry through C2S 38.
      cG2.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0));
      const r48MultiShop = new PacketReader((await cG2.waitForOpcode(S2C_OP.SHOP_REDIRECT)).payload, 3);
      expect([r48MultiShop.u16(), r48MultiShop.u8(), r48MultiShop.u8()]).toEqual([
        S2C_OP.SHOP_REDIRECT,
        1,
        1,
      ]);
      const multiShopToken = r48MultiShop.u32();
      r48MultiShop.u32(); // shop IP
      const multiShopPort = r48MultiShop.u16();
      const multiShopTicket = Array.from(
        (activeMultiSvr as unknown as {
          tokens: Map<number, { token: number; purpose: string; channelType?: number; channelEntryIndex?: number }>;
        }).tokens.values(),
      ).find((entry) => entry.token === multiShopToken);
      expect(multiShopTicket?.purpose).toBe("shop");
      expect(multiShopTicket?.channelType).toBe(CHANNEL_TYPE.NORMAL);
      expect(multiShopTicket?.channelEntryIndex).toBe(2);
      sMultiShop = await SimClient.connectShop("127.0.0.1", multiShopPort);
      sMultiShop.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(2)
          .u8(1)
          .str(u2.char.charId)
          .u32(u2.char.charSn)
          .u8(0)
          .u32(multiShopToken),
      );
      await sMultiShop.waitForOpcode(S2C_OP.SHOP_ENTER_INFO);
      const multiShopSession = Array.from(
        (activeMultiSvr as unknown as {
          sessions: Map<number, { role: string; activeChar?: { sn: number } | null; channelType: number; channelEntryIndex: number | null }>;
        }).sessions.values(),
      ).find((entry) => entry.role === "shop" && entry.activeChar?.sn === u2.char.charSn);
      expect(multiShopSession?.channelType).toBe(CHANNEL_TYPE.NORMAL);
      expect(multiShopSession?.channelEntryIndex).toBe(2);

      // C2S 66 profile and C2S 68 location searches are directory lookups across logical
      // channels. Both report B's C2S 5 ordinal (1), not its global BNB_CHANNELS entry index (2).
      cG1.drainQueue();
      cG1.send(PacketWriter.base(C2S_OP.QUERY_USER_INFO, 2).str(u2.char.charId).u8(0));
      const r70 = new PacketReader((await cG1.waitForOpcode(S2C_OP.USER_INFO_RESULT)).payload, 3);
      expect(r70.u16()).toBe(S2C_OP.USER_INFO_RESULT);
      expect([r70.u32LE(), r70.u32LE()]).toEqual([1, 0]); // found, isSelf
      r70.str(); r70.u8(); r70.str(); r70.str(); r70.u8(); // profile
      for (let i = 0; i < 5; i++) r70.u32LE();
      r70.u8(); // level
      expect([r70.u32LE(), r70.str()]).toEqual([1, "天梯頻道 B"]);

      cG1.send(PacketWriter.base(C2S_OP.FIND_USER, 2).str(u2.char.charId));
      const r71Multi = new PacketReader((await cG1.waitForOpcode(S2C_OP.FIND_USER_RESULT)).payload, 3);
      expect([
        r71Multi.u16(),
        r71Multi.u8(),
        r71Multi.str(),
        r71Multi.u8(),
        r71Multi.u32(),
        r71Multi.str(),
        r71Multi.u16(),
        r71Multi.str(),
      ]).toEqual([
        S2C_OP.FIND_USER_RESULT,
        1,
        u2.char.charId,
        FIND_USER_SERVER_KIND.SHOP,
        1,
        "天梯頻道 B",
        0xffff,
        "",
      ]);

      // Duplicate channel types still identify distinct configured entries: room discovery and
      // joining are confined to the selected logical channel even though they share one listener.
      cG1.drainQueue();
      cG2.drainQueue();
      cG1.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2)
          .str("P45-Isolated")
          .str("")
          .u8(0)
          .u8(1)
          .u8(0)
          .u8(ROOM_MODE.NORMAL).u32(0),
      );
      const r79Isolated = new PacketReader((await cG1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      expect([r79Isolated.u16(), r79Isolated.u8()]).toEqual([S2C_OP.CREATE_ROOM_RESULT, 0]);
      const isolatedRoomIdx = r79Isolated.u16();
      const isolatedRoomSn = r79Isolated.u32();
      await Bun.sleep(30);
      expect(cG2.drainQueue().some((frame) => frame.opcode === S2C_OP.LOBBY_ROOM_ADDED)).toBe(false);

      cG2.send(PacketWriter.base(C2S_OP.QUERY_ROOM_DETAIL, 2).u16(isolatedRoomIdx).u32(isolatedRoomSn));
      const r83CrossChannel = new PacketReader((await cG2.waitForOpcode(S2C_OP.LOBBY_ROOM_DETAIL)).payload, 3);
      expect([r83CrossChannel.u16(), r83CrossChannel.u8()]).toEqual([S2C_OP.LOBBY_ROOM_DETAIL, 0]);
      cG2.send(
        PacketWriter.base(C2S_OP.JOIN_ROOM, 2)
          .u16(isolatedRoomIdx)
          .u32(isolatedRoomSn)
          .u8(0)
          .u8(1)
          .u8(0),
      );
      const r80CrossChannel = new PacketReader((await cG2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT)).payload, 3);
      expect([r80CrossChannel.u16(), r80CrossChannel.u8()]).toEqual([
        S2C_OP.JOIN_ROOM_RESULT,
        JOIN_ROOM_RESULT.CANT_JOIN_ROOM,
      ]);

      cG2.drainQueue();
      cG1.send(PacketWriter.base(C2S_OP.CHANGE_ROOM_TITLE_OR_EXCHANGE_CHAT, 2).str("P45-Isolated-Renamed"));
      await Bun.sleep(30);
      expect(cG2.drainQueue().some((frame) => frame.opcode === S2C_OP.LOBBY_ROOM_DELTA)).toBe(false);

      // Quick join, follow, and invite must not treat another configured entry as the same channel.
      cG2.send(PacketWriter.base(C2S_OP.QUICK_JOIN_ROOM, 2).u8(0).u8(0));
      const r81CrossChannel = new PacketReader((await cG2.waitForOpcode(S2C_OP.QUICK_JOIN_RESULT)).payload, 3);
      expect([r81CrossChannel.u16(), r81CrossChannel.u8()]).toEqual([
        S2C_OP.QUICK_JOIN_RESULT,
        QUICK_JOIN_RESULT.NO_EMPTY_SLOT,
      ]);
      cG2.send(PacketWriter.base(C2S_OP.FOLLOW_USER_INTO_ROOM, 2).str(u1.char.charId).u8(0).u8(1).u8(0).u8(0).u32(0));
      const r80FollowCrossChannel = new PacketReader(
        (await cG2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT)).payload,
        3,
      );
      expect([r80FollowCrossChannel.u16(), r80FollowCrossChannel.u8()]).toEqual([
        S2C_OP.JOIN_ROOM_RESULT,
        JOIN_ROOM_RESULT.CANT_JOIN_ROOM,
      ]);
      cG1.drainQueue();
      cG2.drainQueue();
      cG1.send(
        PacketWriter.base(C2S_OP.INVITE_USER_TO_ROOM_OR_EXCHANGE, 2)
          .u16(isolatedRoomIdx)
          .u32(u1.char.charSn)
          .str(u2.char.charId)
          .u8(ROOM_INVITE_KIND.NORMAL),
      );
      await Bun.sleep(30);
      expect(cG2.drainQueue().some((frame) => frame.opcode === S2C_OP.ROOM_INVITE_RECEIVED)).toBe(false);

      // Lobby chat and whispers are also scoped to the logical channel entry.
      cG1.send(PacketWriter.base(C2S_OP.LEAVE_ROOM, 2));
      await Bun.sleep(30);
      cG1.drainQueue();
      cG2.drainQueue();
      cG1.send(PacketWriter.base(C2S_OP.GLOBAL_OR_COMMAND_CHAT, 2).str("P45-Channel-Scoped-Chat"));
      await Bun.sleep(30);
      expect(cG2.drainQueue().some((frame) => frame.opcode === S2C_OP.CHAT_MESSAGE)).toBe(false);
      cG1.send(PacketWriter.base(C2S_OP.WHISPER_CHAT, 2).str(u2.char.charId).str("P45-Channel-Scoped-Whisper"));
      const r24CrossChannel = new PacketReader((await cG1.waitForOpcode(S2C_OP.WHISPER_ERROR)).payload, 3);
      expect([r24CrossChannel.u16(), r24CrossChannel.u8(), r24CrossChannel.str()]).toEqual([
        S2C_OP.WHISPER_ERROR,
        WHISPER_ERR.NOT_IN_SAME_CHANNEL,
        u2.char.charId,
      ]);
      await Bun.sleep(30);
      expect(cG2.drainQueue().some((frame) => frame.opcode === S2C_OP.WHISPER_MESSAGE)).toBe(false);
    } finally {
      sMultiShop?.close();
      cG1?.close();
      cG2?.close();
      multiSvr?.stop();
      g1?.close();
      g2?.close();
      server.rooms.kartFinishLap = prevKartFinishLap;
      server.rooms.kartMinProgressIntervalMs = prevKartMinProgressIntervalMs;
      server.rooms.matchReturnDelayMs = prevMatchReturnDelayMs;
    }
  });

  test("Pass 46: Expired Equip Guard, GM /grant days=0, Random Map 0xffff, Bounds/SyncObj Guards, String Clamps & Admin Validation/Sync", async () => {
    const ports = server.ports;
    const adminBase = `http://127.0.0.1:${ports.adminPort}`;
    let c1: SimClient | undefined;
    let c2: SimClient | undefined;
    try {
      server.store.authenticateOrRegister("p46Host", "pw46", true);
      server.store.setAccountAuthFlag("p46Host", AUTH_FLAG_MASK.GM);
      const l1 = await performFullLogin(ports.loginPort, "p46Host", "pw46");
      const l2 = await performFullLogin(ports.loginPort, "p46Guest", "pw46");
      const a1 = await enterChannelClient(ports.gamePort, l1.chars);
      const a2 = await enterChannelClient(ports.gamePort, l2.chars);
      c1 = a1.client;
      c2 = a2.client;
      const ch1 = server.store.getCharacterBySn(l1.chars[0]!.charSn)!;
      const ch2 = server.store.getCharacterBySn(l2.chars[0]!.charSn)!;

      // 1. Expired inventory item cannot be equipped via C2S 271 or C2S 273
      const expInv = server.store.grantItemToChar(ch1.sn, 2002, 1, -1)!;
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.EQUIP_OR_UNEQUIP_ITEM, 2).u8(0).u8(5).u32(expInv.sn));
      await c1.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(server.store.getInventoryItem(ch1.sn, expInv.sn)!.equipped).toBe(0);

      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.EQUIP_BATCH_SYNC, 2).u8(0).u8(0).u16(1).u8(5).u32(expInv.sn));
      await c1.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(server.store.getInventoryItem(ch1.sn, expInv.sn)!.equipped).toBe(0);

      // 2. GM /grant with days=0 creates a permanent (expires_at_ms=0) item
      c1.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.GM_COMMAND, 2).str("/grant").str(`${ch2.char_id} 2002 1 0`));
      await c1.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      const permGranted = server.store.getInventory(ch2.sn).find((i) => i.item_id === 2002);
      expect(permGranted).toBeDefined();
      expect(permGranted!.expires_at_ms).toBe(0);

      // 3. Admin /api/ban and /api/mute reject negative & overflow minutes with HTTP 400
      for (const ep of ["/api/ban", "/api/mute"]) {
        for (const badMin of [-5, 1.5, 9_999_999]) {
          const res = await fetch(`${adminBase}${ep}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username: "p46Guest", minutes: badMin }),
          });
          expect(res.status).toBe(400);
        }
        for (const body of [{ username: "p46Guest" }, { username: "p46Guest", minutes: null }]) {
          const res = await fetch(`${adminBase}${ep}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body),
          });
          expect(res.status).toBe(400);
        }
      }

      // 4. Admin /api/friends pushes S2C 66 and /api/guilds notice update pushes S2C 256+65 to online member
      c1.drainQueue();
      const friendRes = await fetch(`${adminBase}/api/friends`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ charId: ch1.char_id, targetCharId: ch2.char_id, action: "add" }),
      });
      expect(friendRes.status).toBe(200);
      const r66 = new PacketReader((await c1.waitForOpcode(S2C_OP.FRIEND_OR_GUILD_USER_LIST)).payload, 3);
      expect([r66.u16(), r66.u16(), r66.u8(), r66.str()]).toEqual([
        S2C_OP.FRIEND_OR_GUILD_USER_LIST,
        0,
        1,
        ch2.char_id,
      ]);
      const invalidFriendAction = await fetch(`${adminBase}/api/friends`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ charId: ch1.char_id, targetCharId: ch2.char_id, action: "addd" }),
      });
      expect(invalidFriendAction.status).toBe(400);

      const orphanGuildName = "P46InvalidTargetGuild";
      const guildCountBeforeInvalidTarget = server.store.listGuilds().length;
      const invalidGuildTarget = await fetch(`${adminBase}/api/guilds`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: orphanGuildName, charId: "missing-p46-character" }),
      });
      expect(invalidGuildTarget.status).toBe(404);
      expect(server.store.getGuildByName(orphanGuildName)).toBeNull();
      expect(server.store.listGuilds()).toHaveLength(guildCountBeforeInvalidTarget);

      const gRes1 = await fetch(`${adminBase}/api/guilds`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "P46Guild", charId: ch1.char_id }),
      });
      expect(gRes1.status).toBe(200);
      const gJson = (await gRes1.json()) as { guild: { id: number } };
      c1.drainQueue();
      const gRes2 = await fetch(`${adminBase}/api/guilds`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guildId: gJson.guild.id, notice: "公會公告測試" }),
      });
      expect(gRes2.status).toBe(200);
      await c1.waitForOpcode(S2C_OP.LOCAL_USER_GUILD_SYNC);
      await c1.waitForOpcode(S2C_OP.GUILD_ICON_META);

      // 5. MyPage & Speaker/Chat string clamping
      c1.drainQueue();
      c1.send(
        PacketWriter.base(C2S_OP.SAVE_MY_PAGE_PROFILE, 2)
          .u8(0)
          .str("")
          .str("R".repeat(40))
          .u8(1)
          .str("I".repeat(140))
          .u8(1)
          .str("C".repeat(100))
          .u16(0)
          .str("")
          .u8(0),
      );
      await c1.waitForOpcode(S2C_OP.MY_PAGE_PROFILE_RESULT);
      const savedProfile = server.store.getCharacterBySn(ch1.sn)!;
      expect(savedProfile.real_name!.length).toBe(24);
      expect(savedProfile.intro!.length).toBe(90);
      expect(savedProfile.profile_comment!.length).toBe(64);

      server.store.db.prepare("DELETE FROM inventory WHERE char_sn = ? AND (item_id = 3001 OR slot_type = 15)").run(ch1.sn);
      c1.drainQueue();
      c2.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.SPEAKER_MEGAPHONE_SEND, 2).u8(0).u8(1).str("unowned-speaker"));
      await Bun.sleep(25);
      expect(c2.drainQueue().some((frame) => frame.opcode === S2C_OP.SPEAKER_BANNER)).toBe(false);

      const unrelatedGachaToken = server.store.grantItemToChar(ch1.sn, 3001, 1, 30)!;
      c1.send(PacketWriter.base(C2S_OP.SPEAKER_MEGAPHONE_SEND, 2).u8(0).u8(1).str("not-a-speaker-token"));
      await Bun.sleep(25);
      expect(c2.drainQueue().some((frame) => frame.opcode === S2C_OP.SPEAKER_BANNER)).toBe(false);
      expect(server.store.getInventoryItem(ch1.sn, unrelatedGachaToken.sn)).not.toBeNull();

      server.store.upsertShopItem({
        item_id: 59046,
        name: "P46TestSpeaker",
        slot_type: 15,
        part_slot: 1,
        price_lucci: 0,
        price_cash: 0,
        period_days: 30,
        qty: 1,
      });
      server.store.grantItemToChar(ch1.sn, 59046, 1, 30);
      c1.send(PacketWriter.base(C2S_OP.SPEAKER_MEGAPHONE_SEND, 2).u8(0).u8(1).str("S".repeat(300)));
      const r77 = new PacketReader((await c2.waitForOpcode(S2C_OP.SPEAKER_BANNER)).payload, 3);
      r77.u16();
      r77.u8();
      expect(r77.str()).toBe(`${ch1.nick} : ${"S".repeat(200)}`);

      // 6. C2S 87(0xffff) Random map + C2S 93 resolves real map, and in-game bounds/SyncObj ownership hold
      c1.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("P46Room").str("").u8(0).u8(1).u8(1).u8(ROOM_MODE.NORMAL).u32(0));
      const r79 = new PacketReader((await c1.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79.u16();
      r79.u8();
      const rIdx = r79.u16();
      const rSn = r79.u32();
      c2.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rIdx).u32(rSn).u8(0).u8(1).u8(1));
      await c2.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      c2.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await c1.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);

      c1.send(PacketWriter.base(C2S_OP.CHANGE_ROOM_MAP, 2).u16(0xffff).u32(0));
      await c2.waitForOpcode(S2C_OP.ROOM_MAP_CHANGE);
      c1.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0xffff).u32(0).u8(0).u32(0xffff));
      await c1.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await c2.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await c1.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      await c2.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      const startedRoom = server.rooms.getRoom(rSn)!;
      expect(startedRoom.mapId).not.toBe(0xffff);
      expect(startedRoom.mapId).toBeLessThan(server.smartData.maps.length);

      // These three variable-length C2S batches must be complete before any spawn/index is committed.
      const itemTableBeforeTruncatedBatches = Array.from(startedRoom.itemKindByIdx ?? []);
      c2.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.GAME_SPAWN_DROPPED_ITEMS, 2).u8(2).u8(5).u8(2).u8(3).u8(6));
      c1.send(
        PacketWriter.base(C2S_OP.GAME_SPAWN_TILE_ITEM_BATCH, 2)
          .u8(2)
          .u16(3000)
          .u16(7)
          .u8(9)
          .u16(0)
          .u8(1)
          .u8(2)
          .u8(3),
      );
      c1.send(
        PacketWriter.base(C2S_OP.GAME_SPAWN_TIMED_TILE_ITEM, 2)
          .u8(11)
          .u32(1500)
          .u32(500)
          .u8(6)
          .u8(7)
          .u8(8),
      );
      // CA.exe can emit the fixed 9-byte header with zero cells; it is valid but has no spawn effect.
      c1.send(PacketWriter.base(C2S_OP.GAME_SPAWN_TIMED_TILE_ITEM, 2).u8(11).u32(1500).u32(500));
      await Bun.sleep(25);
      const truncatedBatchFrames = c2.drainQueue();
      const dynamicSpawnOpcodes = new Set<number>([
        S2C_OP.GAME_SPAWN_NEW_ITEM,
        S2C_OP.GAME_ITEM_BATCH_SPAWN,
        S2C_OP.GAME_TIMED_ITEM_SPAWN,
      ]);
      expect(truncatedBatchFrames.filter((frame) => dynamicSpawnOpcodes.has(frame.opcode)).map((frame) => frame.opcode)).toEqual([]);
      expect(Array.from(startedRoom.itemKindByIdx ?? [])).toEqual(itemTableBeforeTruncatedBatches);

      // Local per-frame caps and the 125-index live pool also reject whole oversized batches.
      const oversized131 = PacketWriter.base(C2S_OP.GAME_SPAWN_DROPPED_ITEMS, 2).u8(65);
      for (let i = 0; i < 65; i++) oversized131.u8(5).u8(2).u8(3);
      c1.send(oversized131);
      const oversized132 = PacketWriter.base(C2S_OP.GAME_SPAWN_TILE_ITEM_BATCH, 2)
        .u8(126)
        .u16(3000)
        .u16(7)
        .u8(9)
        .u16(0);
      for (let i = 0; i < 126; i++) oversized132.u8(2).u8(3);
      c1.send(oversized132);
      const oversized133 = PacketWriter.base(C2S_OP.GAME_SPAWN_TIMED_TILE_ITEM, 2)
        .u8(11)
        .u32(1500)
        .u32(500);
      for (let i = 0; i < 65; i++) oversized133.u8(2).u8(3);
      c1.send(oversized133);
      await Bun.sleep(25);
      const oversizedBatchFrames = c2.drainQueue();
      expect(oversizedBatchFrames.filter((frame) => dynamicSpawnOpcodes.has(frame.opcode)).map((frame) => frame.opcode)).toEqual([]);
      expect(Array.from(startedRoom.itemKindByIdx ?? [])).toEqual(itemTableBeforeTruncatedBatches);

      // Out-of-bounds bomb (64,0), item drops (70,70), and mismatch sync (13,0) are ignored while valid (2,3) broadcasts
      c2.drainQueue();
      c1.send(PacketWriter.base(C2S_OP.GAME_PLACE_BOMB, 2).u8(0).u32(10).u8(64).u8(0).u8(1).u8(0));
      c1.send(PacketWriter.base(C2S_OP.GAME_SPAWN_DROPPED_ITEMS, 2).u8(1).u8(2).u8(70).u8(70));
      c1.send(PacketWriter.base(C2S_OP.GAME_ITEM_SYNC_MISMATCH, 2).u8(2).u8(70).u8(70));
      // row 13 is one past the 13-row tile grid (CA.exe sub_58585E sends row, col from the 13x15 board).
      c1.send(PacketWriter.base(C2S_OP.GAME_ITEM_SYNC_MISMATCH, 2).u8(2).u8(13).u8(0));
      c1.send(PacketWriter.base(C2S_OP.GAME_PLACE_BOMB, 2).u8(0).u32(11).u8(2).u8(3).u8(1).u8(0));
      const r138 = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_BOMB_PLACE)).payload, 3);
      expect([r138.u16(), r138.u8()]).toEqual([S2C_OP.GAME_BOMB_PLACE, 0]);
      r138.u32(); r138.u32(); r138.u32();
      expect([r138.u8(), r138.u8()]).toEqual([2, 3]);
      expect(c2.drainQueue().some((f) => f.opcode === S2C_OP.GAME_SPAWN_NEW_ITEM)).toBe(false);

      // Dynamic item spawns accept the highest Fx.idd kind, reject one-past-the-end, and pickup indices must exist.
      const fxItemKindCount = server.smartData.fxGameData?.items.length ?? 131;
      expect(fxItemKindCount).toBeGreaterThan(0);
      c1.send(PacketWriter.base(C2S_OP.GAME_SPAWN_ACK, 2).u8(2).u8(3).u8(8).u8(0)); // no 9th spawner slot
      c1.send(PacketWriter.base(C2S_OP.GAME_SPAWN_DROPPED_ITEMS, 2).u8(1).u8(fxItemKindCount).u8(2).u8(3));
      c1.send(
        PacketWriter.base(C2S_OP.GAME_SPAWN_TILE_ITEM_BATCH, 2)
          .u8(1)
          .u16(3000)
          .u16(7)
          .u8(fxItemKindCount)
          .u16(0)
          .u8(2)
          .u8(3),
      );
      c1.send(
        PacketWriter.base(C2S_OP.GAME_SPAWN_TIMED_TILE_ITEM, 2)
          .u8(fxItemKindCount)
          .u32(1500)
          .u32(500)
          .u8(2)
          .u8(3),
      );
      c1.send(PacketWriter.base(C2S_OP.GAME_ITEM_SYNC_MISMATCH, 2).u8(fxItemKindCount).u8(2).u8(3));
      c1.send(PacketWriter.base(C2S_OP.GAME_SPAWN_ACK, 2).u8(2).u8(3).u8(0).u8(fxItemKindCount));
      c1.send(PacketWriter.base(C2S_OP.GAME_PICKUP_ITEM, 2).u8(0).u8(250).u8(2).u8(3));
      const r156InvalidKind = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_SLOT_SIGNED_STATUS)).payload, 3);
      expect([r156InvalidKind.u16(), r156InvalidKind.u8(), r156InvalidKind.u8(), r156InvalidKind.u8(), r156InvalidKind.u8()]).toEqual([
        S2C_OP.GAME_SLOT_SIGNED_STATUS,
        0,
        0x80,
        2,
        3,
      ]);
      await Bun.sleep(25);
      const rejectedDynamicFrames = c2.drainQueue();
      const rejectedDynamicOpcodes = new Set<number>([
        S2C_OP.GAME_SPAWN_NEW_ITEM,
        S2C_OP.GAME_ITEM_BATCH_SPAWN,
        S2C_OP.GAME_TIMED_ITEM_SPAWN,
        S2C_OP.GAME_ITEM_PICKUP,
      ]);
      expect(rejectedDynamicFrames.some((f) => rejectedDynamicOpcodes.has(f.opcode))).toBe(false);
      expect(rejectedDynamicFrames.some((f) => f.opcode === S2C_OP.GAME_SLOT_SIGNED_STATUS)).toBe(false);

      c1.send(
        PacketWriter.base(C2S_OP.GAME_SPAWN_DROPPED_ITEMS, 2)
          .u8(1)
          .u8(fxItemKindCount - 1)
          .u8(2)
          .u8(3),
      );
      const r180HighestKind = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_SPAWN_NEW_ITEM)).payload, 3);
      expect([r180HighestKind.u16(), r180HighestKind.u8(), r180HighestKind.u8(), r180HighestKind.u8(), r180HighestKind.u8()]).toEqual([
        S2C_OP.GAME_SPAWN_NEW_ITEM,
        125,
        fxItemKindCount - 1,
        2,
        3,
      ]);
      c1.send(PacketWriter.base(C2S_OP.GAME_PICKUP_ITEM, 2).u8(0).u8(125).u8(2).u8(3));
      const r141HighestKind = new PacketReader((await c2.waitForOpcode(S2C_OP.GAME_ITEM_PICKUP)).payload, 3);
      expect([r141HighestKind.u16(), r141HighestKind.u8(), r141HighestKind.u8(), r141HighestKind.u8()]).toEqual([
        S2C_OP.GAME_ITEM_PICKUP,
        0,
        125,
        fxItemKindCount - 1,
      ]);

      // SyncObj created by Host (slot 0) cannot be destroyed by Guest (slot 1), only by Host/owner
      c1.send(PacketWriter.base(C2S_OP.NET_SYNC_CREATE_OBJECT, 2).u16(55).buffer(new Uint8Array(20)));
      const r175 = new PacketReader((await c2.waitForOpcode(S2C_OP.NET_SYNC_OBJECT_CREATE)).payload, 3);
      r175.u16();
      const objId = r175.u16();

      c1.drainQueue();
      c2.send(PacketWriter.base(C2S_OP.NET_SYNC_DESTROY_OBJECT, 2).u16(objId).u32(7));
      await Bun.sleep(40);
      expect(c1.drainQueue().some((f) => f.opcode === S2C_OP.NET_SYNC_OBJECT_DESTROY)).toBe(false);

      c1.send(PacketWriter.base(C2S_OP.NET_SYNC_DESTROY_OBJECT, 2).u16(objId).u32(8));
      const r177 = new PacketReader((await c2.waitForOpcode(S2C_OP.NET_SYNC_OBJECT_DESTROY)).payload, 3);
      expect([r177.u16(), r177.u16(), r177.u32()]).toEqual([S2C_OP.NET_SYNC_OBJECT_DESTROY, objId, 8]);

      c1.drainQueue();
      c2.send(PacketWriter.base(C2S_OP.NET_SYNC_DESTROY_OBJECT, 2).u16(objId).u32(9));
      await Bun.sleep(25);
      expect(c1.drainQueue().some((frame) => frame.opcode === S2C_OP.NET_SYNC_OBJECT_DESTROY)).toBe(false);
      expect(startedRoom.syncObjOwners?.has(objId)).toBe(false);
    } finally {
      c1?.close();
      c2?.close();
    }
  });

  test("Pass 47: Registration/ShopAuth Ban Guards, Busy Caller Exchange, Room/In-Game Coord & Array Caps, & Admin Bounds", async () => {
    const ports = server.ports;
    const adminBase = `http://127.0.0.1:${ports.adminPort}`;

    // 1. Registration rejects overly long loginId (>32) or password (>64)
    const regClient = await SimClient.connect("127.0.0.1", ports.loginPort);
    try {
      regClient.send(
        PacketWriter.base(C2S_OP.REGISTER_ACCOUNT_AND_PT_ID, 2)
          .str("u".repeat(33))
          .str("pw")
          .str("Nick")
          .str("")
          .str("")
          .u8(0)
          .str("")
          .str(""),
      );
      const rLongId = new PacketReader((await regClient.waitForOpcode(S2C_OP.REGISTER_RESULT)).payload, 3);
      expect([rLongId.u16(), rLongId.u8()]).toEqual([S2C_OP.REGISTER_RESULT, REGISTER_RESULT.ERROR]);

      regClient.send(
        PacketWriter.base(C2S_OP.REGISTER_ACCOUNT_AND_PT_ID, 2)
          .str("p47Valid")
          .str("p".repeat(65))
          .str("Nick")
          .str("")
          .str("")
          .u8(0)
          .str("")
          .str(""),
      );
      const rLongPw = new PacketReader((await regClient.waitForOpcode(S2C_OP.REGISTER_RESULT)).payload, 3);
      expect([rLongPw.u16(), rLongPw.u8()]).toEqual([S2C_OP.REGISTER_RESULT, REGISTER_RESULT.ERROR]);
    } finally {
      regClient.close();
    }

    // 2. Banned account cannot auth into dedicated Shop server even with a previously issued token
    const lBan = await performFullLogin(ports.loginPort, "p47BanShop", "pw");
    const lHost = await performFullLogin(ports.loginPort, "p47Host", "pw");
    const lGuest = await performFullLogin(ports.loginPort, "p47Guest", "pw");
    const banCh = server.store.getCharacterBySn(lBan.chars[0]!.charSn)!;
    const hostCh = server.store.getCharacterBySn(lHost.chars[0]!.charSn)!;
    const guestCh = server.store.getCharacterBySn(lGuest.chars[0]!.charSn)!;

    let cBanChan: SimClient | undefined;
    let cBanShop: SimClient | undefined;
    let cHost: SimClient | undefined;
    let cGuest: SimClient | undefined;
    try {
      cBanChan = (await enterChannelClient(ports.gamePort, [{ charId: banCh.char_id, charSn: banCh.sn }])).client;
      await cBanChan.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      cBanChan.send(PacketWriter.base(C2S_OP.STAGE_TRANSITION_REQUEST, 2).u8(11).u32(0));
      const r48 = new PacketReader((await cBanChan.waitForOpcode(S2C_OP.SHOP_REDIRECT)).payload, 3);
      expect([r48.u16(), r48.u8(), r48.u8()]).toEqual([S2C_OP.SHOP_REDIRECT, 1, 1]);
      const shopTok = r48.u32();

      server.store.setAccountBan(banCh.char_id, Date.now() + 60_000);
      cBanShop = await SimClient.connectShop("127.0.0.1", ports.shopPort);
      cBanShop.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2).u8(1).u8(1).str(banCh.char_id).u32(banCh.sn).u8(0).u32(shopTok),
      );
      const r19Fail = new PacketReader((await cBanShop.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).payload, 3);
      expect([r19Fail.u16(), r19Fail.u8()]).toEqual([S2C_OP.CHARACTER_INFO_SYNC, 1]);

      // 3. Admin /api/hackban & /api/grant overflow validation
      const badHackban = await fetch(`${adminBase}/api/hackban`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: hostCh.char_id, minutes: 5_256_001 }),
      });
      expect(badHackban.status).toBe(400);
      for (const body of [{ target: hostCh.char_id }, { target: hostCh.char_id, minutes: null }]) {
        const res = await fetch(`${adminBase}/api/hackban`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
        expect(res.status).toBe(400);
      }

      for (const badGrantBody of [
        { charId: hostCh.char_id, itemId: 2001, qty: 1000 },
        { charId: hostCh.char_id, itemId: 2001, periodDays: 3651 },
        { charId: hostCh.char_id, deltaLucci: 100_000_001 },
      ]) {
        const badGrant = await fetch(`${adminBase}/api/grant`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(badGrantBody),
        });
        expect(badGrant.status).toBe(400);
      }

      // 4. SET_LOCAL_CHAR_TYPE bounds, ROOM_QUICK_ACCESSORY_SYNC 32-item cap (over-cap dropped whole), & busy-caller Exchange invite guard
      cHost = (await enterChannelClient(ports.gamePort, [{ charId: hostCh.char_id, charSn: hostCh.sn }])).client;
      cGuest = (await enterChannelClient(ports.gamePort, [{ charId: guestCh.char_id, charSn: guestCh.sn }])).client;
      await cHost.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      await cGuest.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);

      cHost.send(PacketWriter.base(C2S_OP.SET_LOCAL_CHAR_TYPE, 2).u8(1).u8(5));
      cHost.send(PacketWriter.base(C2S_OP.SET_LOCAL_CHAR_TYPE, 2).u8(1).u8(99));
      await Bun.sleep(25);
      expect(server.store.getCharacterBySn(hostCh.sn)!.char_type).toBe(5);

      cHost.send(PacketWriter.base(C2S_OP.CREATE_ROOM, 2).str("P47Room").str("").u8(0).u8(1).u8(1).u8(ROOM_MODE.NORMAL).u32(0));
      const r79 = new PacketReader((await cHost.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      r79.u16(); r79.u8();
      const rmIdx = r79.u16();
      const rmSn = r79.u32();

      // Caller inside a room cannot initiate exchange invite
      cHost.drainQueue();
      cHost.send(PacketWriter.base(C2S_OP.EXCHANGE_INVITE_ACTION, 2).u8(0).str(guestCh.char_id));
      const r73Busy = new PacketReader((await cHost.waitForOpcode(S2C_OP.EXCHANGE_INVITE_EVENT)).payload, 3);
      expect([r73Busy.u16(), r73Busy.u8()]).toEqual([S2C_OP.EXCHANGE_INVITE_EVENT, EXCHANGE_INVITE_RESP.BUSY]);

      cGuest.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(rmIdx).u32(rmSn).u8(0).u8(1).u8(1));
      await cGuest.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);

      // Over-cap (50 > 32) is dropped whole: no truncated prefix is relayed.
      const bigAcc = PacketWriter.base(C2S_OP.ROOM_QUICK_ACCESSORY_SYNC, 2).u8(0).u16(50);
      for (let i = 0; i < 50; i++) bigAcc.u32(i + 1).u32(0).u32(0);
      cGuest.drainQueue();
      cHost.send(bigAcc);
      await Bun.sleep(100);
      expect(cGuest.drainQueue().some((f) => f.opcode === S2C_OP.ROOM_QUICK_ACCESSORY_LIST)).toBe(false);
      // Exactly 32 entries is relayed with count 32.
      const acc32 = PacketWriter.base(C2S_OP.ROOM_QUICK_ACCESSORY_SYNC, 2).u8(0).u16(32);
      for (let i = 0; i < 32; i++) acc32.u32(i + 1).u32(0).u32(0);
      cHost.send(acc32);
      const r121 = new PacketReader((await cGuest.waitForOpcode(S2C_OP.ROOM_QUICK_ACCESSORY_LIST)).payload, 3);
      r121.u16(); r121.u8();
      expect(r121.u16()).toBe(32);

      // 5. In-game out-of-bounds guards (`>= 64` dropped, `< 64` relayed) + String/Report clamps
      cGuest.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await cHost.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
      cHost.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await cHost.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      await cGuest.waitForOpcode(S2C_OP.GAME_INIT_SYNC);

      cGuest.drainQueue();
      cHost.send(PacketWriter.base(C2S_OP.GAME_BOMB_MOVE_OR_PUSH, 2).u8(0x20).u16(1).u8(1).u8(1).u8(64).u8(5).u16(0));
      cHost.send(PacketWriter.base(C2S_OP.GAME_KICK_BOMB, 2).u8(1).u8(70).u8(3));
      cHost.send(PacketWriter.base(C2S_OP.GAME_BUBBLE_POP_NEEDLE, 2).u8(65).u8(2).u8(1));
      cHost.send(PacketWriter.base(C2S_OP.GAME_SPAWN_ACK, 2).u8(64).u8(1).u8(0).u8(5));
      cHost.send(PacketWriter.base(C2S_OP.GAME_THROW_OR_DROP_ITEM, 2).u8(0x10).u8(4).u8(1).u8(2).u8(64).u8(2).u16(0));
      cHost.send(PacketWriter.base(C2S_OP.GAME_KICK_BOMB, 2).u8(2).u8(4).u8(5));
      const r146 = new PacketReader((await cGuest.waitForOpcode(S2C_OP.GAME_KICK_BOMB)).payload, 3);
      expect([r146.u16(), r146.u8(), r146.u8(), r146.u8()]).toEqual([S2C_OP.GAME_KICK_BOMB, 2, 4, 5]);
      const leaked = cGuest.drainQueue().map((f) => f.opcode);
      expect(leaked).not.toContain(S2C_OP.GAME_BOMB_MOVE);
      expect(leaked).not.toContain(S2C_OP.GAME_BUBBLE_POP_NEEDLE);
      expect(leaked).not.toContain(S2C_OP.GAME_SPAWN_NEW_ITEM);
      expect(leaked).not.toContain(S2C_OP.GAME_ITEM_THROW_TRANSFER);

      // Diagnostic & Report string clamping
      cHost.send(PacketWriter.base(C2S_OP.CLIENT_DIAGNOSTIC_LOG, 2).str("D".repeat(400)));
      cHost.send(
        PacketWriter.base(C2S_OP.REPORT_PLAYER, 2)
          .str(guestCh.char_id)
          .u16(REPORT_ACTION_CODE.CHAT_MUTE)
          .u8(1)
          .str("R".repeat(400)),
      );
      await Bun.sleep(25);
      expect(server.rooms.listIntegrityWarnings(5)[0]!.message.length).toBe(256);
      expect(server.store.listPlayerReports(5)[0]!.reason.length).toBe(256);
      // C2S 7 native layout is exactly one str: a packet with trailing bytes is rejected whole.
      cHost.send(PacketWriter.base(C2S_OP.CLIENT_DIAGNOSTIC_LOG, 2).str("TRAILER-PROBE").u8(1));
      await Bun.sleep(25);
      expect(server.rooms.listIntegrityWarnings(5).some((w) => w.message === "TRAILER-PROBE")).toBe(false);
    } finally {
      cBanChan?.close();
      cBanShop?.close();
      cHost?.close();
      cGuest?.close();
    }
  });

  test("Pass 48: credential bounds, invalid equipment/local-character slots, & dual-account coupon redemption", async () => {
    const ports = server.ports;

    // 1. C2S 11 WEB_TOKEN_LOGIN rejects >32 char username or >64 char token
    const webBad = await SimClient.connect("127.0.0.1", ports.loginPort);
    try {
      webBad.send(
        PacketWriter.base(C2S_OP.WEB_TOKEN_LOGIN, 2)
          .encStr("w".repeat(33), SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("tok", SOCKET_CONSTANTS.ENC_STR_KEY_GI)
          .buffer(new Uint8Array(16))
          .u32(1),
      );
      const rLongU = new PacketReader((await webBad.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([rLongU.u16(), rLongU.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.NOT_REGISTERED]);

      webBad.send(
        PacketWriter.base(C2S_OP.WEB_TOKEN_LOGIN, 2)
          .encStr("p48WebBad", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("g".repeat(65), SOCKET_CONSTANTS.ENC_STR_KEY_GI)
          .buffer(new Uint8Array(16))
          .u32(1),
      );
      const rLongTok = new PacketReader((await webBad.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
      expect([rLongTok.u16(), rLongTok.u8()]).toEqual([S2C_OP.LOGIN_RESULT, LOGIN_RESULT.NOT_REGISTERED]);
      expect(server.store.getAccountByUsername("p48WebBad")).toBeNull();
    } finally {
      webBad.close();
    }

    // 2. Dual-account 2P login, equipSlot bounds (>23 ignored), & coupon redemption for 2P companion emits single S2C 198
    await performFullLogin(ports.loginPort, "p48P1", "pw1");
    await performFullLogin(ports.loginPort, "p48P2", "pw2");
    const c1p = server.store.getCharacterByCharId("p48P1")!;
    const c2p = server.store.getCharacterByCharId("p48P2")!;
    const hatItem = server.store.grantItemToChar(c1p.sn, 2002, 1, 30)!;

    server.store.createCoupon({
      code: "P48DUAL",
      reward_item_id: 2003,
      reward_lucci: 0,
      reward_cash: 250,
      max_uses: 10,
      expires_at_ms: Date.now() + 60_000,
    });

    // Dual login on Login port authorizes both chars into one channel session
    const lDual = await SimClient.connect("127.0.0.1", ports.loginPort);
    let dualChan: SimClient | undefined;
    try {
      lDual.send(
        PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
          .u8(2)
          .encStr("p48P1", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("pw1", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .encStr("p48P2", SOCKET_CONSTANTS.ENC_STR_KEY_ID)
          .encStr("pw2", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
          .buffer(new Uint8Array(16))
          .u32(1),
      );
      await lDual.waitForOpcode(S2C_OP.LOGIN_RESULT);
      lDual.send(PacketWriter.base(C2S_OP.SELECT_CHANNEL_SERVER, 2).u8(CHANNEL_TYPE.LADDER_SOLO).u32(0));
      await lDual.waitForOpcode(S2C_OP.CHANNEL_REDIRECT);
      lDual.close();

      dualChan = (
        await enterChannelClient(ports.gamePort, [
          { charId: c1p.char_id, charSn: c1p.sn },
          { charId: c2p.char_id, charSn: c2p.sn },
        ])
      ).client;
      await dualChan.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      dualChan.drainQueue();

      // C2S 38 must reject an over-limit entry count before parsing a truncated prefix.
      dualChan.send(PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2).u8(2).u8(9));
      const rTooManyShopAuthChars = new PacketReader((await dualChan.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).payload, 3);
      expect([rTooManyShopAuthChars.u16(), rTooManyShopAuthChars.u8(), rTooManyShopAuthChars.remaining]).toEqual([
        S2C_OP.CHARACTER_INFO_SYNC,
        1,
        0,
      ]);

      // C2S 38's requested local character slot must be valid; it cannot silently clamp to slot 0.
      dualChan.send(
        PacketWriter.base(C2S_OP.SHOP_SERVER_AUTH, 2)
          .u8(2)
          .u8(2)
          .str(c1p.char_id)
          .u32(c1p.sn)
          .str(c2p.char_id)
          .u32(c2p.sn)
          .u8(0xff)
          .u32(0),
      );
      const rInvalidShopAuthSlot = new PacketReader((await dualChan.waitForOpcode(S2C_OP.CHARACTER_INFO_SYNC)).payload, 3);
      expect([rInvalidShopAuthSlot.u16(), rInvalidShopAuthSlot.u8(), rInvalidShopAuthSlot.remaining]).toEqual([
        S2C_OP.CHARACTER_INFO_SYNC,
        1,
        0,
      ]);
      await Bun.sleep(25);
      expect(dualChan.drainQueue().some((frame) => frame.opcode === S2C_OP.SHOP_ENTER_INFO)).toBe(false);

      let localQuestId = 9_500_048;
      while (server.store.getQuests(c2p.sn, 0).some((quest) => quest.quest_id === localQuestId)) localQuestId++;
      const localQuestFixture = {
        char_sn: c2p.sn,
        tab: 0,
        quest_id: localQuestId,
        log1: 21,
        log2: 22,
        log3: 23,
        log4: 24,
        log5: 25,
        log6: 26,
        updated_at: 1_700_000_001,
      };
      server.store.db
        .prepare(
          "INSERT INTO character_quests (char_sn, tab, quest_id, log1, log2, log3, log4, log5, log6, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .run(
          localQuestFixture.char_sn,
          localQuestFixture.tab,
          localQuestFixture.quest_id,
          localQuestFixture.log1,
          localQuestFixture.log2,
          localQuestFixture.log3,
          localQuestFixture.log4,
          localQuestFixture.log5,
          localQuestFixture.log6,
          localQuestFixture.updated_at,
        );
      try {
        dualChan.drainQueue();
        dualChan.send(PacketWriter.base(C2S_OP.REQUEST_QUEST_DATA, 2).u8(1).u32(localQuestId).u32(0));
        const rSlot1Quest = new PacketReader((await dualChan.waitForOpcode(S2C_OP.QUEST_LOG_SYNC)).payload, 3);
        expect(rSlot1Quest.u16()).toBe(S2C_OP.QUEST_LOG_SYNC);
        expect(rSlot1Quest.u8()).toBe(1);
        expect(rSlot1Quest.u32()).toBe(localQuestId);
        expect(rSlot1Quest.i32()).toBe(1);
        expect([
          rSlot1Quest.u32LE(),
          rSlot1Quest.u32LE(),
          rSlot1Quest.u32LE(),
          rSlot1Quest.u32LE(),
          rSlot1Quest.u32LE(),
          rSlot1Quest.u32LE(),
          rSlot1Quest.u32LE(),
        ]).toEqual([localQuestId, 21, 22, 23, 24, 25, 26]);
        expect(rSlot1Quest.remaining).toBe(0);
      } finally {
        server.store.db
          .prepare("DELETE FROM character_quests WHERE char_sn = ? AND tab = ? AND quest_id = ?")
          .run(c2p.sn, 0, localQuestId);
      }

      // A refused purchase must not charge, and must not change inventory (no silent fallback to slot 0).
      const cashBeforeInvalidSlotBuy = server.store.getAccountById(c1p.account_id)!.cash;
      const inventoryBeforeInvalidSlotBuy = server.store.getInventory(c1p.sn).length;
      // opt >= 2 is a quantity on the native 8-byte layout; 255 exceeds the 99 cap and is refused without a charge.
      dualChan.send(PacketWriter.base(C2S_OP.SHOP_BUY_ITEM, 2).u32(2001).u32(0xff));
      const r199InvalidSlotBuy = new PacketReader((await dualChan.waitForOpcode(S2C_OP.SHOP_BUY_RESULT)).payload, 3);
      expect([r199InvalidSlotBuy.u16(), r199InvalidSlotBuy.u8()]).toEqual([
        S2C_OP.SHOP_BUY_RESULT,
        SHOP_BUY_RESULT.ERROR_BUYING_5,
      ]);
      const r198InvalidSlotBuy = new PacketReader((await dualChan.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE)).payload, 3);
      r198InvalidSlotBuy.u16();
      expect([r198InvalidSlotBuy.u32(), r198InvalidSlotBuy.u8()]).toEqual([cashBeforeInvalidSlotBuy, 1]);
      expect(server.store.getInventory(c1p.sn)).toHaveLength(inventoryBeforeInvalidSlotBuy);

      const invalidCartItemId = 950_049;
      server.store.upsertShopItem({
        item_id: invalidCartItemId,
        name: "Pass 48 invalid cart slot fixture",
        slot_type: 2,
        part_slot: 1,
        price_lucci: 0,
        price_cash: 100,
        period_days: 30,
        qty: 1,
      });
      const cashBeforeInvalidCart = server.store.getAccountById(c1p.account_id)!.cash;
      const invalidCartInventoryCount = server.store.getInventory(c1p.sn).length;
      dualChan.drainQueue();
      dualChan.send(
        PacketWriter.base(C2S_OP.SHOP_CART_CHECKOUT_SAVE_FXITEM, 2)
          .u32(0xff)
          .u32(1)
          .u32(invalidCartItemId)
          .u32(1)
          .u32(0),
      );
      await dualChan.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
      await dualChan.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
      expect(server.store.getAccountById(c1p.account_id)!.cash).toBe(cashBeforeInvalidCart);
      expect(server.store.getInventory(c1p.sn)).toHaveLength(invalidCartInventoryCount);

      // An incomplete declared cart count must fail atomically instead of buying its parsed prefix.
      const cashBeforeShortCart = server.store.getAccountById(c1p.account_id)!.cash;
      const inventoryBeforeShortCart = server.store.getInventory(c1p.sn).length;
      dualChan.drainQueue();
      dualChan.send(
        PacketWriter.base(C2S_OP.SHOP_CART_CHECKOUT_SAVE_FXITEM, 2)
          .u32(0)
          .u32(2)
          .u32(invalidCartItemId)
          .u32(1)
          .u32(0),
      );
      await dualChan.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
      await dualChan.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
      expect(server.store.getAccountById(c1p.account_id)!.cash).toBe(cashBeforeShortCart);
      expect(server.store.getInventory(c1p.sn)).toHaveLength(inventoryBeforeShortCart);
      server.store.db.prepare("DELETE FROM shop_catalog WHERE item_id = ?").run(invalidCartItemId);

      const originalHatState = server.store.getInventoryItem(c1p.sn, hatItem.sn)!;
      dualChan.drainQueue();
      dualChan.send(PacketWriter.base(C2S_OP.EQUIP_OR_UNEQUIP_ITEM, 2).u8(0xff).u8(2).u32(hatItem.sn));
      await dualChan.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(server.store.getInventoryItem(c1p.sn, hatItem.sn)).toMatchObject({
        equipped: originalHatState.equipped,
        part_slot: originalHatState.part_slot,
      });

      dualChan.drainQueue();
      dualChan.send(PacketWriter.base(C2S_OP.EQUIP_BATCH_SYNC, 2).u8(0).u8(0xff).u16(1).u8(2).u32(hatItem.sn));
      await dualChan.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(server.store.getInventoryItem(c1p.sn, hatItem.sn)).toMatchObject({
        equipped: originalHatState.equipped,
        part_slot: originalHatState.part_slot,
      });

      // A truncated C2S 273 count cannot partially apply an otherwise valid first pair.
      dualChan.drainQueue();
      dualChan.send(PacketWriter.base(C2S_OP.EQUIP_BATCH_SYNC, 2).u8(0).u8(0).u16(2).u8(2).u32(hatItem.sn));
      await dualChan.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(server.store.getInventoryItem(c1p.sn, hatItem.sn)).toMatchObject({
        equipped: originalHatState.equipped,
        part_slot: originalHatState.part_slot,
      });

      const originalMeta = server.store.getInventoryItem(c1p.sn, hatItem.sn)!.meta;
      const originalCharType = server.store.getCharacterBySn(c1p.sn)!.char_type;
      dualChan.drainQueue();
      dualChan.send(PacketWriter.base(C2S_OP.SET_CUSTOM_ITEM_META_TEXT, 2).u8(0xff).u8(1).u32(hatItem.sn).str("invalid-slot"));
      dualChan.send(PacketWriter.base(C2S_OP.MY_PAGE_AVATAR_OR_GUILD_REQ, 2).u8(0xff).u8(4));
      await Bun.sleep(25);
      expect(server.store.getInventoryItem(c1p.sn, hatItem.sn)!.meta).toBe(originalMeta);
      expect(server.store.getCharacterBySn(c1p.sn)!.char_type).toBe(originalCharType);

      // A malformed C2S 275 batch must not save a parsed prefix before its declared count is met.
      dualChan.drainQueue();
      dualChan.send(
        PacketWriter.base(C2S_OP.SET_CUSTOM_ITEM_META_TEXT, 2)
          .u8(0)
          .u8(2)
          .u32(hatItem.sn)
          .str("partial-meta"),
      );
      await Bun.sleep(25);
      expect(server.store.getInventoryItem(c1p.sn, hatItem.sn)!.meta).toBe(originalMeta);

      const originalSingleShopMode = server.config.singleServerShopMode;
      server.config.singleServerShopMode = true;
      try {
        dualChan.drainQueue();
        dualChan.send(PacketWriter.base(C2S_OP.SINGLE_SERVER_ENTER_SHOP, 2).u8(0xff));
        const r261InvalidSlot = new PacketReader((await dualChan.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC)).payload, 3);
        expect([r261InvalidSlot.u16(), r261InvalidSlot.u8()]).toEqual([S2C_OP.LOBBY_OR_SHOP_READY_SYNC, 0]);
      } finally {
        server.config.singleServerShopMode = originalSingleShopMode;
      }

      const expiredSlotItem = server.store.grantItemToChar(c1p.sn, 2002, 1, -1)!;
      dualChan.drainQueue();
      dualChan.send(PacketWriter.base(C2S_OP.SHOP_SLOT_CONFIRM, 2).u8(0xff));
      await Bun.sleep(25);
      expect(server.store.getInventoryItem(c1p.sn, expiredSlotItem.sn)).not.toBeNull();
      server.store.db.prepare("DELETE FROM inventory WHERE sn = ?").run(expiredSlotItem.sn);

      const speakerItemId = 950_048;
      server.store.upsertShopItem({
        item_id: speakerItemId,
        name: "Pass 48 speaker slot fixture",
        slot_type: 15,
        part_slot: 1,
        price_lucci: 0,
        price_cash: 0,
        period_days: 30,
        qty: 1,
      });
      const speakerItem = server.store.grantItemToChar(c1p.sn, speakerItemId, 1, 30)!;
      dualChan.drainQueue();
      dualChan.send(PacketWriter.base(C2S_OP.SPEAKER_MEGAPHONE_SEND, 2).u8(0xff).u8(1).str("invalid local slot"));
      await Bun.sleep(25);
      expect(server.store.getInventoryItem(c1p.sn, speakerItem.sn)?.qty).toBe(1);
      expect(dualChan.drainQueue().some((frame) => frame.opcode === S2C_OP.SPEAKER_BANNER)).toBe(false);
      server.store.db.prepare("DELETE FROM inventory WHERE sn = ?").run(speakerItem.sn);
      server.store.db.prepare("DELETE FROM shop_catalog WHERE item_id = ?").run(speakerItemId);

      // Invalid C2S 312 localSlot must not consume the primary character's valid Basket token.
      const basketToken = server.store.grantItemToChar(c1p.sn, 3001, 1, 30)!;
      const lucciBeforeInvalidBasket = server.store.getCharacterBySn(c1p.sn)!.lucci;
      const inventoryBeforeInvalidBasket = server.store.getInventory(c1p.sn).length;
      dualChan.drainQueue();
      dualChan.send(
        PacketWriter.base(C2S_OP.MAGIC_BASKET_SPIN, 2)
          .u8(0xff)
          .u32(basketToken.sn)
          .u32(3001)
          .u32(0)
          .u32(5),
      );
      const r257InvalidSlot = new PacketReader((await dualChan.waitForOpcode(S2C_OP.MAGIC_BASKET_RESULT)).payload, 3);
      expect([r257InvalidSlot.u16(), r257InvalidSlot.u8()]).toEqual([S2C_OP.MAGIC_BASKET_RESULT, 0]);
      const r198InvalidBasket = new PacketReader((await dualChan.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE)).payload, 3);
      r198InvalidBasket.u16();
      expect([r198InvalidBasket.u32(), r198InvalidBasket.u8()]).toEqual([
        server.store.getAccountById(c1p.account_id)!.cash,
        1,
      ]);
      expect(server.store.getInventoryItem(c1p.sn, basketToken.sn)?.qty).toBe(1);
      expect(server.store.getCharacterBySn(c1p.sn)!.lucci).toBe(lucciBeforeInvalidBasket);
      expect(server.store.getInventory(c1p.sn)).toHaveLength(inventoryBeforeInvalidBasket);

      dualChan.drainQueue();
      // Out-of-range equipSlot (200) must not persist into inventory.part_slot
      dualChan.send(PacketWriter.base(C2S_OP.EQUIP_OR_UNEQUIP_ITEM, 2).u8(0).u8(200).u32(hatItem.sn));
      await dualChan.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(server.store.getInventoryItem(c1p.sn, hatItem.sn)!.equipped).toBe(0);
      expect(server.store.getInventoryItem(c1p.sn, hatItem.sn)!.part_slot).not.toBe(200);

      dualChan.send(PacketWriter.base(C2S_OP.EQUIP_BATCH_SYNC, 2).u8(0).u8(0).u16(1).u8(200).u32(hatItem.sn));
      await dualChan.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(server.store.getInventoryItem(c1p.sn, hatItem.sn)!.equipped).toBe(0);

      // Valid equipSlot (2) works cleanly
      dualChan.send(PacketWriter.base(C2S_OP.EQUIP_OR_UNEQUIP_ITEM, 2).u8(0).u8(2).u32(hatItem.sn));
      await dualChan.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      expect(server.store.getInventoryItem(c1p.sn, hatItem.sn)!.equipped).toBe(1);
      expect(server.store.getInventoryItem(c1p.sn, hatItem.sn)!.part_slot).toBe(2);

      // Redeem coupon for 2P companion: exactly one S2C 198 emitted to dualChan + 2P inventory updated
      dualChan.drainQueue();
      dualChan.send(PacketWriter.base(C2S_OP.REDEEM_COUPON, 2).str("P48DUAL").str(c2p.char_id));
      await dualChan.waitForOpcode(S2C_OP.COUPON_OR_BOX_RESULT);
      await dualChan.waitForOpcode(S2C_OP.CASH_BALANCE_UPDATE);
      await dualChan.waitForOpcode(S2C_OP.INVENTORY_SYNC);
      await Bun.sleep(25);
      const frames = dualChan.drainQueue();
      const cashUpdatesAfter = frames.filter((f) => f.opcode === S2C_OP.CASH_BALANCE_UPDATE);
      expect(cashUpdatesAfter.length).toBe(0);
      expect(server.store.getInventory(c2p.sn).some((it) => it.item_id === 2003)).toBe(true);
    } finally {
      lDual.close();
      dualChan?.close();
    }
  });

  test("Pass 49: Admin reward-pool and item-coupon UI/API CRUD validates explicit catalog fixtures", async () => {
    const { store } = server;
    const adminPort = server.ports.adminPort;
    if (adminPort === null) throw new Error("Admin API is disabled in the E2E fixture");
    const adminBase = `http://127.0.0.1:${adminPort}`;
    const originalPool = store.listRewardPool("gachapon");
    let fixtureItemId = 900_000;
    while (store.getShopItem(fixtureItemId) || store.getItemCouponRule(fixtureItemId)) fixtureItemId++;
    const originalFixtureItem = store.getShopItem(fixtureItemId);
    const originalCouponRule = store.getItemCouponRule(fixtureItemId);

    try {
      store.upsertShopItem({
        item_id: fixtureItemId,
        name: "Disposable admin API fixture",
        slot_type: 2,
        part_slot: 0,
        price_lucci: 0,
        price_cash: 0,
        period_days: 30,
        qty: 1,
      });

      const [htmlRes, poolsRes, couponsRes] = await Promise.all([
        fetch(`${adminBase}/`),
        fetch(`${adminBase}/api/reward-pools`),
        fetch(`${adminBase}/api/item-coupons`),
      ]);
      expect([htmlRes.status, poolsRes.status, couponsRes.status]).toEqual([200, 200, 200]);
      const html = await htmlRes.text();
      for (const control of [
        'id="rewardPoolName"',
        'id="rewardPoolItems"',
        'id="couponItemId"',
        'id="couponRewardItemId"',
      ]) {
        expect(html).toContain(control);
      }
      const pools = (await poolsRes.json()) as { gachapon: unknown[]; basket: unknown[] };
      expect(pools.gachapon.length).toBeGreaterThan(0);
      expect(pools.basket.length).toBeGreaterThan(0);
      const couponList = (await couponsRes.json()) as { itemCouponRules: unknown[] };
      expect(Array.isArray(couponList.itemCouponRules)).toBe(true);

      const poolWrite = await fetch(`${adminBase}/api/reward-pools`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          pool: "gachapon",
          items: [{ slot: 0, item_id: fixtureItemId, qty: 2, weight: 7, label: "Temporary test reward" }],
        }),
      });
      expect(poolWrite.status).toBe(200);
      const poolWriteBody = (await poolWrite.json()) as {
        ok: boolean;
        pool: string;
        items: Array<{ slot: number; item_id: number; qty: number; weight: number; label: string }>;
      };
      expect([poolWriteBody.ok, poolWriteBody.pool, poolWriteBody.items.length, poolWriteBody.items[0]?.item_id]).toEqual([
        true,
        "gachapon",
        1,
        fixtureItemId,
      ]);

      const oversizedPoolWrite = await fetch(`${adminBase}/api/reward-pools`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          pool: "gachapon",
          items: Array.from({ length: 101 }, (_, slot) => ({ slot, item_id: fixtureItemId, qty: 1, weight: 1, label: "" })),
        }),
      });
      expect(oversizedPoolWrite.status).toBe(400);
      expect(store.listRewardPool("gachapon").map((entry) => [entry.slot, entry.item_id, entry.qty, entry.weight])).toEqual([
        [0, fixtureItemId, 2, 7],
      ]);

      // A bad entry must reject the whole replacement without losing the previously configured pool.
      const invalidPoolWrite = await fetch(`${adminBase}/api/reward-pools`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          pool: "gachapon",
          items: [
            { slot: 0, item_id: fixtureItemId, qty: 1, weight: 1, label: "Valid prefix" },
            { slot: 1, item_id: 0, qty: 1, weight: 1, label: "Invalid catalog ID" },
          ],
        }),
      });
      expect(invalidPoolWrite.status).toBe(400);
      expect(store.listRewardPool("gachapon").map((entry) => [entry.slot, entry.item_id, entry.qty, entry.weight])).toEqual([
        [0, fixtureItemId, 2, 7],
      ]);

      const couponWrite = await fetch(`${adminBase}/api/item-coupons`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "set",
          coupon_item_id: fixtureItemId,
          reward_item_id: 2002,
          reward_qty: 2,
          period_days: 14,
        }),
      });
      expect(couponWrite.status).toBe(200);
      const couponWriteBody = (await couponWrite.json()) as {
        ok: boolean;
        rule: { coupon_item_id: number; reward_item_id: number; reward_qty: number; period_days: number };
      };
      expect([couponWriteBody.ok, couponWriteBody.rule]).toEqual([
        true,
        { coupon_item_id: fixtureItemId, reward_item_id: 2002, reward_qty: 2, period_days: 14 },
      ]);

      const invalidCouponWrite = await fetch(`${adminBase}/api/item-coupons`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "set",
          coupon_item_id: 0,
          reward_item_id: 2002,
          reward_qty: 1,
          period_days: 30,
        }),
      });
      expect(invalidCouponWrite.status).toBe(400);
      expect(store.getItemCouponRule(fixtureItemId)).toEqual({
        coupon_item_id: fixtureItemId,
        reward_item_id: 2002,
        reward_qty: 2,
        period_days: 14,
      });
      const unknownCouponAction = await fetch(`${adminBase}/api/item-coupons`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "removee",
          coupon_item_id: fixtureItemId,
          reward_item_id: 2001,
          reward_qty: 1,
          period_days: 30,
        }),
      });
      expect(unknownCouponAction.status).toBe(400);
      expect(store.getItemCouponRule(fixtureItemId)).toEqual({
        coupon_item_id: fixtureItemId,
        reward_item_id: 2002,
        reward_qty: 2,
        period_days: 14,
      });

      const couponRemove = await fetch(`${adminBase}/api/item-coupons`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "remove", coupon_item_id: fixtureItemId }),
      });
      expect(couponRemove.status).toBe(200);
      expect(await couponRemove.json()).toEqual({ ok: true, removed: true });
      expect(store.getItemCouponRule(fixtureItemId)).toBeNull();
    } finally {
      if (originalFixtureItem) store.upsertShopItem(originalFixtureItem);
      else store.db.prepare("DELETE FROM shop_catalog WHERE item_id = ?").run(fixtureItemId);
      store.removeItemCouponRule(fixtureItemId);
      if (originalCouponRule) store.setItemCouponRule(originalCouponRule);
      if (originalPool.length > 0) {
        store.replaceRewardPool(
          "gachapon",
          originalPool.map(({ slot, item_id, qty, weight, label }) => ({ slot, item_id, qty, weight, label })),
        );
      } else {
        store.db.prepare("DELETE FROM reward_pool_items WHERE pool_name = ?").run("gachapon");
      }
    }
  });

  test("Pass 50: Login failures and explicit/automatic registrations are throttled per source", async () => {
    const limitedServer = new GameServer({
      bindHost: "127.0.0.1",
      publicIp: "127.0.0.1",
      loginPort: 0,
      gamePort: 0,
      shopPort: 0,
      guildIconPort: 0,
      udpProbePort: 0,
      udpRelayPort: 0,
      adminPort: -1,
      dbPath: ":memory:",
      autoRegister: true,
      seedDevelopmentData: false,
    });
    await limitedServer.start();
    let login: SimClient | null = null;
    try {
      login = await SimClient.connect("127.0.0.1", limitedServer.ports.loginPort);
      const sendCredentialLogin = async (username: string, password: string): Promise<number> => {
        // Each successful credential authentication consumes its fresh login session; reconnect
        // for the next attempt while keeping the source IP constant for the limiter assertions.
        const client = await SimClient.connect("127.0.0.1", limitedServer.ports.loginPort);
        try {
          client.send(
            PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
              .u8(1)
              .encStr(username, SOCKET_CONSTANTS.ENC_STR_KEY_ID)
              .encStr(password, SOCKET_CONSTANTS.ENC_STR_KEY_PW).buffer(new Uint8Array(16)).u32(0),
          );
          const result = new PacketReader((await client.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
          expect(result.u16()).toBe(S2C_OP.LOGIN_RESULT);
          return result.u8();
        } finally {
          client.close();
        }
      };

      // The explicit-registration and C2S 2 auto-registration paths share one per-IP creation budget.
      for (let i = 0; i < 10; i++) {
        const username = `limit-reg-${i}`;
        login.send(PacketWriter.base(C2S_OP.REGISTER_PT_ID, 2).str("pw-limit").str(username).u8(0));
        const result = new PacketReader((await login.waitForOpcode(S2C_OP.REGISTER_RESULT)).payload, 3);
        expect([result.u16(), result.u8()]).toEqual([S2C_OP.REGISTER_RESULT, REGISTER_RESULT.OK]);
      }
      for (let i = 0; i < 10; i++) {
        expect(await sendCredentialLogin(`limit-auto-${i}`, "pw-limit")).toBe(LOGIN_RESULT.OK);
      }

      expect(await sendCredentialLogin("limit-auto-rejected", "pw-limit")).toBe(LOGIN_RESULT.NOT_REGISTERED);
      expect(limitedServer.store.getAccountByUsername("limit-auto-rejected")).toBeNull();
      login.send(PacketWriter.base(C2S_OP.REGISTER_PT_ID, 2).str("pw-limit").str("limit-reg-rejected").u8(0));
      const rejectedRegistration = new PacketReader(
        (await login.waitForOpcode(S2C_OP.REGISTER_RESULT)).payload,
        3,
      );
      expect([rejectedRegistration.u16(), rejectedRegistration.u8()]).toEqual([
        S2C_OP.REGISTER_RESULT,
        REGISTER_RESULT.ERROR,
      ]);
      expect(limitedServer.store.getAccountByUsername("limit-reg-rejected")).toBeNull();

      // Ten bad passwords throttle only this account from this IP; no account-wide lockout bucket is shared.
      for (let i = 0; i < 10; i++) {
        expect(await sendCredentialLogin("limit-reg-0", `wrong-${i}`)).toBe(LOGIN_RESULT.NOT_REGISTERED);
      }
      expect(await sendCredentialLogin("limit-reg-0", "pw-limit")).toBe(LOGIN_RESULT.NOT_REGISTERED);
    } finally {
      login?.close();
      limitedServer.stop();
    }
  });

  test("C2S 297 memo sends share the per-account social-message rate limit", async () => {
    const limitedServer = new GameServer({
      bindHost: "127.0.0.1",
      publicIp: "127.0.0.1",
      loginPort: 0,
      gamePort: 0,
      shopPort: 0,
      guildIconPort: 0,
      udpProbePort: 0,
      udpRelayPort: 0,
      adminPort: -1,
      dbPath: ":memory:",
      seedDevelopmentData: false,
    });
    await limitedServer.start();
    let senderClient: SimClient | undefined;
    try {
      const sender = limitedServer.store.createAccountWithCharacter("memoRateSender", "pw", "紙條限流者");
      limitedServer.store.createAccountWithCharacter("memoRateTarget", "pw", "紙條收件者");
      const login = await performFullLogin(limitedServer.ports.loginPort, "memoRateSender", "pw");
      senderClient = (
        await enterChannelClient(limitedServer.ports.gamePort, [
          { charId: login.chars[0]!.charId, charSn: sender.characters[0]!.sn },
        ])
      ).client;
      await senderClient.waitForOpcode(S2C_OP.LOBBY_OR_SHOP_READY_SYNC);
      senderClient.drainQueue();

      for (let i = 0; i < 60; i++) {
        senderClient.send(
          PacketWriter.base(C2S_OP.MEMO_SEND, 2)
            .str("memoRateSender")
            .str("memoRateTarget")
            .str(`rate-${i}`),
        );
        const ack = new PacketReader((await senderClient.waitForOpcode(S2C_OP.MEMO_ACTION_ACK)).payload, 3);
        expect([ack.u16(), ack.u8()]).toEqual([
          S2C_OP.MEMO_ACTION_ACK,
          i < MAX_MEMOS_PER_CHARACTER ? MEMO_ACK_CODE.OK : MEMO_ACK_CODE.RECEIVER_BOX_FULL,
        ]);
      }
      expect(limitedServer.store.getMemoCount("memoRateTarget")).toBe(MAX_MEMOS_PER_CHARACTER);

      senderClient.send(
        PacketWriter.base(C2S_OP.MEMO_SEND, 2)
          .str("memoRateSender")
          .str("memoRateTarget")
          .str("account-rate-limit"),
      );
      const rateNotice = new PacketReader((await senderClient.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT)).payload, 3);
      expect([rateNotice.u16(), rateNotice.str()]).toEqual([
        S2C_OP.SYSTEM_CHAT_TEXT,
        "發言過於頻繁，請稍後再試",
      ]);
      expect(senderClient.drainQueue().some((frame) => frame.opcode === S2C_OP.MEMO_ACTION_ACK)).toBe(false);
      expect(limitedServer.store.getMemoCount("memoRateTarget")).toBe(MAX_MEMOS_PER_CHARACTER);
    } finally {
      senderClient?.close();
      limitedServer.stop();
    }
  });

  test("Registration master switch blocks all account-creation paths but preserves existing logins", async () => {
    const registrationDisabledServer = new GameServer({
      bindHost: "127.0.0.1",
      publicIp: "127.0.0.1",
      loginPort: 0,
      gamePort: 0,
      shopPort: 0,
      guildIconPort: 0,
      udpProbePort: 0,
      udpRelayPort: 0,
      adminPort: -1,
      dbPath: ":memory:",
      registrationEnabled: false,
      autoRegister: true,
      seedDevelopmentData: false,
    });
    await registrationDisabledServer.start();
    let registrationClient: SimClient | null = null;
    try {
      expect([
        registrationDisabledServer.config.registrationEnabled,
        registrationDisabledServer.config.autoRegister,
      ]).toEqual([false, false]);
      registrationDisabledServer.store.createAccountWithCharacter("existing-disabled-test", "pw", "既有帳號");

      const loginStatus = async (username: string): Promise<number> => {
        const client = await SimClient.connect("127.0.0.1", registrationDisabledServer.ports.loginPort);
        try {
          client.send(
            PacketWriter.base(C2S_OP.LOGIN_REQUEST, 2)
              .u8(1)
              .encStr(username, SOCKET_CONSTANTS.ENC_STR_KEY_ID)
              .encStr("pw", SOCKET_CONSTANTS.ENC_STR_KEY_PW)
              .buffer(new Uint8Array(16))
              .u32(0),
          );
          const result = new PacketReader((await client.waitForOpcode(S2C_OP.LOGIN_RESULT)).payload, 3);
          expect(result.u16()).toBe(S2C_OP.LOGIN_RESULT);
          return result.u8();
        } finally {
          client.close();
        }
      };
      expect(await loginStatus("existing-disabled-test")).toBe(LOGIN_RESULT.OK);
      expect(await loginStatus("must-not-auto-register")).toBe(LOGIN_RESULT.NOT_REGISTERED);
      expect(registrationDisabledServer.store.getAccountByUsername("must-not-auto-register")).toBeNull();

      registrationClient = await SimClient.connect("127.0.0.1", registrationDisabledServer.ports.loginPort);
      registrationClient.send(
        PacketWriter.base(C2S_OP.CHECK_CHAR_ID_AVAILABILITY, 2).str("disabled-legacy-check").u8(0),
      );
      const legacyCheck = new PacketReader(
        (await registrationClient.waitForOpcode(S2C_OP.CHECK_ID_RESULT)).payload,
        3,
      );
      expect([legacyCheck.u16(), legacyCheck.u8(), legacyCheck.u8()]).toEqual([
        S2C_OP.CHECK_ID_RESULT,
        CHECK_ID_RESULT.IN_CHECKING,
        0,
      ]);
      // Bytes beyond the native `str [u8]` layout drop the whole packet: no CHECK_ID_RESULT is sent.
      registrationClient.drainQueue();
      registrationClient.send(PacketWriter.base(C2S_OP.CHECK_CHAR_ID_AVAILABILITY, 2).str("trailer-probe").u8(0).u8(0));
      await Bun.sleep(50);
      expect(registrationClient.drainQueue().map((f) => f.opcode)).not.toContain(S2C_OP.CHECK_ID_RESULT);

      registrationClient.send(
        PacketWriter.base(C2S_OP.CHECK_REGISTER_ID_OR_PT_ID, 2).u8(1).str("disabled-pt-check"),
      );
      const ptCheck = new PacketReader((await registrationClient.waitForOpcode(S2C_OP.CHECK_ID_RESULT)).payload, 3);
      expect([ptCheck.u16(), ptCheck.u8(), ptCheck.u8()]).toEqual([
        S2C_OP.CHECK_ID_RESULT,
        CHECK_ID_RESULT.IN_CHECKING,
        1,
      ]);

      const expectRegistrationDenied = async (packet: PacketWriter): Promise<void> => {
        registrationClient!.send(packet);
        const result = new PacketReader((await registrationClient!.waitForOpcode(S2C_OP.REGISTER_RESULT)).payload, 3);
        expect([result.u16(), result.u8(), result.remaining]).toEqual([
          S2C_OP.REGISTER_RESULT,
          REGISTER_RESULT.ERROR,
          0,
        ]);
      };
      await expectRegistrationDenied(
        PacketWriter.base(C2S_OP.CREATE_ACCOUNT_REQUEST, 2)
          .str("disabled-legacy-create")
          .str("pw")
          .str("停用註冊")
          .str("")
          .str("")
          .u8(0),
      );
      await expectRegistrationDenied(
        PacketWriter.base(C2S_OP.REGISTER_ACCOUNT_AND_PT_ID, 2)
          .str("disabled-account-create")
          .str("pw")
          .str("停用註冊")
          .str("")
          .str("")
          .u8(0)
          .str("")
          .str(""),
      );
      await expectRegistrationDenied(
        PacketWriter.base(C2S_OP.REGISTER_PT_ID, 2).str("pw").str("disabled-pt-create").u8(0),
      );
      for (const username of [
        "disabled-legacy-create",
        "disabled-account-create",
        "disabled-pt-create",
      ]) {
        expect(registrationDisabledServer.store.getAccountByUsername(username)).toBeNull();
      }
    } finally {
      registrationClient?.close();
      registrationDisabledServer.stop();
    }
  });

  test("Pass 51: C2S 105 report writes are rate-limited per account", async () => {
    const account = server.store.createAccountWithCharacter(`reportLimit${Date.now()}`, "pw", "Report Limit");
    const character = account.characters[0]!;
    const { client } = await enterChannelClient(server.ports.gamePort, [
      { charId: character.char_id, charSn: character.sn },
    ]);
    const reportsByCharacter = () =>
      server.store.listPlayerReports(1000).filter((report) => report.reporter_char_sn === character.sn);
    const submitReport = (reason: string) => {
      client.send(
        PacketWriter.base(C2S_OP.REPORT_PLAYER, 2)
          .str("missing-target")
          .u16(REPORT_ACTION_CODE.CHAT_MUTE)
          .u8(1)
          .str(reason),
      );
    };

    try {
      for (let i = 0; i < 10; i++) {
        submitReport(`report-${i}`);
        await client.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT);
      }
      expect(reportsByCharacter()).toHaveLength(10);

      submitReport("rate-limited");
      const notice = new PacketReader((await client.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT)).payload, 3);
      expect([notice.u16(), notice.str()]).toEqual([
        S2C_OP.SYSTEM_CHAT_TEXT,
        "檢舉操作過於頻繁，請稍後再試",
      ]);
      expect(reportsByCharacter()).toHaveLength(10);
    } finally {
      client.close();
    }
  });

  test("Pass 52: chat output is rate-limited per account with one notice per source IP", async () => {
    const account = server.store.createAccountWithCharacter(`chatLimit${Date.now()}`, "pw", "Chat Limit");
    const character = account.characters[0]!;
    const { client } = await enterChannelClient(server.ports.gamePort, [
      { charId: character.char_id, charSn: character.sn },
    ]);

    try {
      client.drainQueue();
      for (let i = 0; i < 60; i++) {
        client.send(PacketWriter.base(C2S_OP.GLOBAL_OR_COMMAND_CHAT, 2).str(`allowed-${i}`));
      }
      for (let i = 0; i < 60; i++) {
        const chat = new PacketReader((await client.waitForOpcode(S2C_OP.CHAT_MESSAGE)).payload, 3);
        expect([chat.u16(), chat.str()]).toEqual([S2C_OP.CHAT_MESSAGE, `${character.nick} : allowed-${i}`]);
      }

      client.send(PacketWriter.base(C2S_OP.GLOBAL_OR_COMMAND_CHAT, 2).str("blocked-60"));
      client.send(PacketWriter.base(C2S_OP.GLOBAL_OR_COMMAND_CHAT, 2).str("blocked-61"));
      const notice = new PacketReader((await client.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT)).payload, 3);
      expect([notice.u16(), notice.str()]).toEqual([S2C_OP.SYSTEM_CHAT_TEXT, "發言過於頻繁，請稍後再試"]);
      await expect(client.waitForOpcode(S2C_OP.SYSTEM_CHAT_TEXT, 100)).rejects.toThrow("Timed out waiting for S2C");
      await expect(client.waitForOpcode(S2C_OP.CHAT_MESSAGE, 100)).rejects.toThrow("Timed out waiting for S2C");
    } finally {
      client.close();
    }
  });

  test("Pass 53: C2S 136 sync-object creation is owner-bound and rate-limited", async () => {
    const syncObjectLimit = 60; // The server's documented local per-session limit per one-second window.
    const suffix = Date.now();
    const lHost = await performFullLogin(server.ports.loginPort, `syncRateHost${suffix}`, "pw", 1);
    const lGuest = await performFullLogin(server.ports.loginPort, `syncRateGuest${suffix}`, "pw", 1);
    let cHost: SimClient | null = null;
    let cGuest: SimClient | null = null;
    try {
      cHost = (await enterChannelClient(server.ports.gamePort, lHost.chars)).client;
      cGuest = (await enterChannelClient(server.ports.gamePort, lGuest.chars)).client;
      cHost.send(
        PacketWriter.base(C2S_OP.CREATE_ROOM, 2)
          .str("Sync object rate")
          .str("")
          .u8(0)
          .u8(1)
          .u8(1)
          .u8(ROOM_MODE.NORMAL)
          .u32(0),
      );
      const create = new PacketReader((await cHost.waitForOpcode(S2C_OP.CREATE_ROOM_RESULT)).payload, 3);
      create.u16();
      create.u8();
      const roomIdx = create.u16();
      const roomSn = create.u32();
      cGuest.send(PacketWriter.base(C2S_OP.JOIN_ROOM, 2).u16(roomIdx).u32(roomSn).u8(0).u8(1).u8(1));
      await cGuest.waitForOpcode(S2C_OP.JOIN_ROOM_RESULT);
      cGuest.send(PacketWriter.base(C2S_OP.TOGGLE_READY_STATE, 2).u8(1));
      await cHost.waitForOpcode(S2C_OP.ROOM_SLOT_AVATAR);
      cHost.send(PacketWriter.base(C2S_OP.START_MATCH_REQUEST, 2).u32(0));
      await cHost.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await cGuest.waitForOpcode(S2C_OP.GAME_START_MATCH);
      await cHost.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      await cGuest.waitForOpcode(S2C_OP.GAME_INIT_SYNC);
      const room = server.rooms.getRoom(roomSn)!;
      cHost.drainQueue();
      cGuest.drainQueue();

      const state20 = new Uint8Array(20);
      for (let i = 0; i < syncObjectLimit + 1; i++) {
        cHost.send(PacketWriter.base(C2S_OP.NET_SYNC_CREATE_OBJECT, 2).u16(i).buffer(state20));
      }
      const objectIds: number[] = [];
      for (let i = 0; i < syncObjectLimit; i++) {
        const createFrame = await cGuest.waitForOpcode(S2C_OP.NET_SYNC_OBJECT_CREATE);
        const reader = new PacketReader(createFrame.payload, 3);
        expect(reader.u16()).toBe(S2C_OP.NET_SYNC_OBJECT_CREATE);
        objectIds.push(reader.u16());
      }
      await Bun.sleep(25);
      expect(objectIds).toEqual(Array.from({ length: syncObjectLimit }, (_, i) => i + 1));
      expect(room.syncObjOwners?.size).toBe(syncObjectLimit);
      expect(cGuest.drainQueue().some((frame) => frame.opcode === S2C_OP.NET_SYNC_OBJECT_CREATE)).toBe(false);
    } finally {
      cHost?.close();
      cGuest?.close();
    }
  });
});
