import type { AccountRow, CharacterRow } from "../../db/store.ts";
import {
  AUTH_FLAG_MASK,
  GM_PERMISSION_PROFILE_ID,
  LOGIN_RESULT,
  PASSWORD_CHANGE_RESULT,
  PASSWORD_RECOVERY_RESULT,
  REDIRECT_STATUS,
  ROOM_INVITE_KIND,
  S2C_OP,
  SSN_CHECK_RESULT,
  WHISPER_ERR,
} from "../../protocol/opcodes.ts";
import { PacketWriter } from "../../protocol/packet.ts";

/** S2C 1 — multisvr.ssd update (`sub_5D7E8E`) */
import { wireCount } from "../../protocol/packet.ts";
export function buildS2C1MultiSvr(changed: boolean, smart?: Uint8Array): PacketWriter {
  const w = PacketWriter.base(S2C_OP.MULTISVR_RESOURCE_SYNC).u8(changed ? 1 : 0);
  if (changed && smart) w.smartStream(smart);
  return w;
}

/** S2C 2 — csysstr.ssd (`CStringMan`, `sub_5D00B9`) */
export function buildS2C2SysStrings(changed: boolean, smart?: Uint8Array): PacketWriter {
  const w = PacketWriter.base(S2C_OP.SYS_STRINGS_RESOURCE_SYNC).u8(changed ? 1 : 0);
  if (changed && smart) w.smartStream(smart);
  return w;
}

/** S2C 53 — filterstr.ssd (`CCurseFilter`, `sub_5C8BE3`) */
export function buildS2C53CurseFilter(changed: boolean, smart?: Uint8Array): PacketWriter {
  const w = PacketWriter.base(S2C_OP.CURSE_FILTER_RESOURCE_SYNC).u8(changed ? 1 : 0);
  if (changed && smart) w.smartStream(smart);
  return w;
}

/** S2C 189 — fxdynimginfo.ssd update (`sub_49E093`) */
export function buildS2C189DynImg(hasData: boolean, smart?: Uint8Array): PacketWriter {
  const w = PacketWriter.base(S2C_OP.DYN_IMG_RESOURCE_SYNC).u8(hasData ? 1 : 0);
  if (hasData && smart) w.smartStream(smart);
  return w;
}

/** S2C 4 — Login Failure (`sub_567B0F` / `sub_567400` TW nation=8) */
export function buildS2C4LoginFailure(code: 1 | 2 | 3 | 4 | 5 | 6, bannedUntilMs = 0): PacketWriter {
  const w = PacketWriter.base(S2C_OP.LOGIN_RESULT).u8(code);
  if (code === LOGIN_RESULT.BANNED_UNTIL) {
    // TW `sub_5CDBF2(64) == 0` (`L321190..321208`): reads u8 type, u16 unbanMonth, u16 unbanDay
    // for ErrLoginConnectionForbiddenUntil (`"%d月%d號後將會解除鎖定。"`).
    const taipeiDate = new Date(Math.max(Date.now(), bannedUntilMs) + 8 * 3_600_000);
    const month = taipeiDate.getUTCMonth() + 1;
    const day = taipeiDate.getUTCDate();
    w.u8(1).u16(month).u16(day);
  } else if (code === LOGIN_RESULT.CONNECTION_FORBIDDEN) {
    // L321130..321150 (`v3 == 5`): reads u8 cnt, cnt * u8
    w.u8(1).u8(0);
  }
  return w;
}

/** S2C 4 — Login Success (`sub_566E08` + `sub_5D9F00` + `sub_5CC5C1`, exact TW nation=8 layout) */
export function buildS2C4LoginSuccess(account: AccountRow, chars: CharacterRow[]): PacketWriter {
  const isGm = (account.auth_flag & AUTH_FLAG_MASK.GM) !== 0;
  const gmPermId = isGm ? GM_PERMISSION_PROFILE_ID : 0;
  const w = PacketWriter.base(S2C_OP.LOGIN_RESULT)
    .u8(LOGIN_RESULT.OK)
    .u16(account.auth_flag || 1) // != 0 allows login
    .u8(wireCount(chars.length, 0xff, "chars.length")); // cnt (must match C2S 2 cnt)

  for (const ch of chars) {
    w.u32(gmPermId) // sub_5ED36F: permission ID 0
      .u32(0) // sub_5ED389: permission ID 1
      .u32(gmPermId) // sub_5ED3F2: permission ID 2 (`sub_5ED617` checks bit 0)
      .u32(ch.sn) // sub_5ED702: charSn
      .str(ch.char_id) // sub_5ED75F: charId
      .u8(ch.gender) // sub_5D93E6: slot gender/flag
      .u32(ch.sn || 1) // sub_5D9300: must be != 0 for valid slot entry
      .str(ch.nick) // sub_5ED73D: nick
      .u32(0) // sub_5ED327: VIP pass hours
      .u8(0) // sub_561F62: premium flag (0|1)
      .u16(ch.level) // sub_5ED30E: character level
      .u8(Math.min(10, Math.max(0, ch.rank_flag))) // sub_5ED2DC: ladder grade (0..10)
      .u8(0) // sub_5D943F: NexClub status (2 triggers NexClubRegNotice block!)
      .u8(0) // sub_5D9459: NexClub sub-flag
      .u32(0) // sub_5D9425: CUserDynamicInfo +400
      .u16(0); // sub_5D9272
  }

  // Trailing TW login metadata (L320987..320996) + sub_5CC5C1 (`feat 9=1` in TW)
  w.u8(account.pcbang).u8(0).u8(0).u8(0).u16(0).u8(0).u32(0);
  return w;
}

/** S2C 7 — Redirect to Game/Channel server (`sub_56C0C8` -> `sub_5D82E1`) */
export function buildS2C7Redirect(
  ok: boolean,
  chType: number,
  chIdx: number,
  ipHostOrder: number,
  portHostOrder: number,
  errCode: number = REDIRECT_STATUS.FAIL,
): PacketWriter {
  if (!ok) {
    return PacketWriter.base(S2C_OP.CHANNEL_REDIRECT).u8(errCode);
  }
  return PacketWriter.base(S2C_OP.CHANNEL_REDIRECT)
    .u8(REDIRECT_STATUS.OK) // status=3 -> default ok branch in sub_56C0C8
    .u8(chType)
    .u32(chIdx)
    .u32(ipHostOrder)
    .u16(portHostOrder);
}

/** S2C 10 — Channel list SmartStream (`sub_5D42CF` -> `sub_5D3E91`: channel2_??.ssd) */
export function buildS2C10ChannelList(changed: boolean, smart?: Uint8Array): PacketWriter {
  const w = PacketWriter.base(S2C_OP.CHANNEL_LIST_SYNC).u8(changed ? 1 : 0);
  if (changed && smart) w.smartStream(smart);
  return w;
}

/** S2C 11 — Login notice + UDP probe trigger (`sub_567B0F` TW `feat 17=1`) */
export function buildS2C11LoginNotice(notice = "", portA = 0, portB = 0, flag = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.LOGIN_SERVER_NOTICE)
    .str(notice)
    .u16(portA)
    .u16(portB)
    .u16(flag)
    .u8(0) // != 1 skips string pair in TW feat 17
    .u16(0) // count = 0
    .u16(0);
}

/** S2C 12 — Channel online player counts (`sub_5D4139`: u16 cnt, cnt * u16 online) */
export function buildS2C12ChannelUsers(counts: number[]): PacketWriter {
  const w = PacketWriter.base(S2C_OP.CHANNEL_POPULATION_LIST).u16(wireCount(counts.length, 0xffff, "counts.length"));
  for (const c of counts) w.u16(c);
  return w;
}

/** S2C 13 — Channel Enter Stage Transition to `CLobbyStage (11)` (`sub_56A9DA` -> `sub_4B96B1`, TW `feat 22=1`) */
export function buildS2C13EnterLobby(flag = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.ENTER_LOBBY_STAGE).u8(flag);
}

/** S2C 16 — Enter Cash Shop (`CStage::sub_4BB82A` -> transitions to CShopStageNew stage 14 & marks Shop ready via `sub_529A84`) */
export function buildS2C16ShopEnter(opts: {
  localSlot: number;
  level?: number;
  wp?: number;
  unk1?: number;
  unk2?: number;
  lucci: number;
  fxstockCrc: number;
  stringtableCrc: number;
  packagemapCrc: number;
  shopNotice?: string;
  emblems?: Array<{ slotIdx: number; emblemId: number; text: string }>;
}): PacketWriter {
  const w = PacketWriter.base(S2C_OP.SHOP_ENTER_INFO)
    .u8(opts.localSlot)
    .u8(opts.level ?? opts.unk1 ?? 0)
    .u32(opts.wp ?? opts.unk2 ?? 0)
    .u32(opts.lucci)
    .u32(opts.fxstockCrc)
    .u32(opts.stringtableCrc)
    .u32(opts.packagemapCrc)
    .str(opts.shopNotice ?? "");
  const emblems = opts.emblems ?? [];
  w.i32(emblems.length);
  for (const em of emblems) {
    w.u8(em.slotIdx).u32(em.emblemId).str(em.text);
  }
  return w;
}

/** S2C 18 — Keepalive Pong (`CStage::sub_4BDBF5` -> `sub_5AA025`: u32 clientTimeGetTime, u32 seq) */
export function buildS2C18Keepalive(clientTimeMs: number, seq = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.KEEPALIVE_PONG).u32(clientTimeMs).u32(seq);
}

/** S2C 19 — Channel/Shop Character Info Sync (`sub_4BA3BA` -> `sub_5ED779`, exact 16 fields/char) */
export function buildS2C19EnterSuccess(chars: CharacterRow[], account?: Pick<AccountRow, "auth_flag"> | null): PacketWriter {
  const gmPermId = account && (account.auth_flag & AUTH_FLAG_MASK.GM) !== 0 ? GM_PERMISSION_PROFILE_ID : 0;
  const w = PacketWriter.base(S2C_OP.CHARACTER_INFO_SYNC).u8(wireCount(chars.length, 0xff, "chars.length"));
  for (const ch of chars) {
    w.u16(ch.level) // `sub_5ED30E`: character level
      .u8(Math.min(10, Math.max(0, ch.rank_flag))) // `sub_5ED196` / `sub_5ED1EA`: Shop & Channel grade
      .u32(0) // `sub_5ED1B2`: WP (Win Points)
      .u8(Math.min(6, Math.max(0, ch.rank_flag))) // `sub_5ED1CE`: ladder subStep (0..6)
      .u8(1) // valid slot flag (`sub_58BF04`)
      .u32(ch.lucci) // `sub_5ED522`: Lucci
      .u32(0) // `sub_5ED327`: VIP pass hours
      .u8(0) // `sub_561F62`: premium flag (0|1)
      .u32(gmPermId) // `sub_5ED36F`: permission ID (`CPermissionMan` profile ID)
      .u8(ch.char_type) // `sub_5ED3A3`: selected character type (12 = Random)
      .u16(0) // `sub_58A56C`: extra quick-slot count
      .u8(0) // `sub_58A586`: extra bag count
      .u8(0) // `sub_536871`: QMark spin active flag (non-zero auto-fires C2S 285 on Shop entry!)
      .str(ch.nick)
      .u8(0)
      .u8(0);
  }
  return w;
}

/** S2C 20 的伺服器筆數上限（本地政策；客戶端固定陣列長度未證實，見 OPEN_ITEMS 7.25）。 */
export const MAX_GUILD_ICON_SERVERS = 10;

/** S2C 20 — Guild Icon Server Endpoints (`sub_4B9D2B`, raw network-order sin_addr IP + host-order port) */
export function buildS2C20GuildIconServers(servers: Array<{ ipNet: number; port: number }>): PacketWriter {
  const count = Math.min(MAX_GUILD_ICON_SERVERS, servers.length);
  const w = PacketWriter.base(S2C_OP.GUILD_ICON_SERVERS).u8(count);
  for (let i = 0; i < count; i++) {
    w.u32(servers[i]!.ipNet).u16(servers[i]!.port);
  }
  return w;
}

/** S2C 21 — Chat Message (`sub_4B070C` / `sub_4B719E`) */
export function buildS2C21Chat(text: string, flag = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.CHAT_MESSAGE).str(text).u8(flag);
}

/** S2C 23 — Whisper Message (`sub_4A8727`: str formatted with `:`, ` `, etc. within 20B for `sub_5D1E14`) */
export function buildS2C23Whisper(fromNick: string, msg: string): PacketWriter {
  const safeNick = fromNick.replace(/[, :\t\n]/g, "_").slice(0, 18) || "player";
  return PacketWriter.base(S2C_OP.WHISPER_MESSAGE).str(`${safeNick} : ${msg}`);
}

/** S2C 24 — Whisper Error (`sub_4AE106`: u8 code; 0 -> str target `"NotInSameChannel"`) */
export function buildS2C24WhisperError(target: string, errCode: number = WHISPER_ERR.NOT_IN_SAME_CHANNEL): PacketWriter {
  const w = PacketWriter.base(S2C_OP.WHISPER_ERROR).u8(errCode);
  if (errCode === WHISPER_ERR.NOT_IN_SAME_CHANNEL) w.str(target);
  return w;
}

/**
 * S2C 25 — Room / Exchange Invite Received (`sub_4C7D37`).
 * `u8 inviteKind` and `u8 chIdx` are ONLY read by `CA.exe` on Exchange channels (`sub_59DBD9() == 128`);
 * normal/ladder/guild channels (`channelKind !== 128`) read `[u16 roomIdx, u32 roomSn, str fromNick, str password]`.
 */
export function buildS2C25RoomInvite(
  roomIdx: number,
  roomSn: number,
  fromNick: string,
  password: string,
  chIdx = 0,
  inviteKind: 0 | 1 = ROOM_INVITE_KIND.NORMAL,
  isExchangeChannel = false,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.ROOM_INVITE_RECEIVED)
    .u16(roomIdx)
    .u32(roomSn)
    .str(fromNick);
  if (isExchangeChannel) {
    w.u8(inviteKind);
  }
  w.str(password);
  if (isExchangeChannel) {
    w.u8(chIdx);
  }
  return w;
}

/** S2C 32 — Channel Error (`u8 0, str key`) */
export function buildS2C32ChannelError(errKey: string): PacketWriter {
  return PacketWriter.base(S2C_OP.CHANNEL_ERROR).u8(0).str(errKey);
}

/** S2C 33 — Guild Icon `.i16` Payload (`CStage::sub_4B8D5F` / `CGuildIconSocket::sub_5AD7DE` -> `sub_59D0D4`) */
export function buildS2C33GuildIconData(guildId: number, iconVer: number, i16Bytes: Uint8Array): PacketWriter {
  return PacketWriter.base(S2C_OP.GUILD_ICON_DATA).u32(guildId).u16(iconVer).u32(wireCount(i16Bytes.length, 0xffffffff, "i16Bytes.length")).buffer(i16Bytes);
}

/** S2C 34 — Change Password Result (`sub_46BBB1`: 0=ok) */
export function buildS2C34PasswordChange(errCode: number = PASSWORD_CHANGE_RESULT.OK): PacketWriter {
  return PacketWriter.base(S2C_OP.PASSWORD_CHANGE_RESULT).u8(errCode);
}

/** S2C 61 — Password Recovery Query Result (`CLoginStage::sub_567CCD`: 0 -> username + password) */
export function buildS2C61PasswordRecovery(status: number, username = "", password = ""): PacketWriter {
  const w = PacketWriter.base(S2C_OP.PASSWORD_RECOVERY_RESULT).u8(status);
  if (status === PASSWORD_RECOVERY_RESULT.OK) {
    w.str(username).str(password);
  }
  return w;
}

/** S2C 49 — Direct Chat-Box System Text (`CChatStage::sub_4ABB7B`: str msg) */
export function buildS2C49System(text: string): PacketWriter {
  return PacketWriter.base(S2C_OP.SYSTEM_CHAT_TEXT).str(text);
}

/** S2C 62 — Check SSN Result (`CCheckSSNDlg::sub_4944F3` -> `sub_494079`: 0=ok, non-zero=ErrorCheckSSN) */
export function buildS2C62SsnResult(errCode: number = SSN_CHECK_RESULT.OK): PacketWriter {
  return PacketWriter.base(S2C_OP.SSN_CHECK_RESULT).u8(errCode);
}

/** S2C 65 — Guild Icon Metadata (`sub_4B976C` -> `sub_4A03EB` -> `sub_49F066`) */
export function buildS2C65GuildIconMeta(guildId: number, name: string, iconVer: number): PacketWriter {
  return PacketWriter.base(S2C_OP.GUILD_ICON_META).u32(guildId).str(name).u16(iconVer);
}

/** S2C 207 — Channel Mode info (`sub_4BCABF`) */
export function buildS2C207ChannelMode(chMode = 0, dynMapVersion = 0): PacketWriter {
  // u32 = `fxdynmapinfo.ssd` version (`sub_4BCABF` -> `sub_4E0207` stores it at `this+8`; `sub_4DFE20` compares it).
  return PacketWriter.base(S2C_OP.CHANNEL_MODE_INFO).u8(chMode).u32(dynMapVersion >>> 0).u8(0).u16(0).u32(0).u8(0);
}

/** S2C 260 — Stage Transition Ack (`vtable[+300]`) */
export function buildS2C260StageAck(arg: number): PacketWriter {
  return PacketWriter.base(S2C_OP.STAGE_TRANSITION_ACK).u8(arg);
}

/** S2C 26 — Server Announcement Banner (`CChatStage::sub_4AC937`: str msg, u8 isSysKey) */
export function buildS2C26Announcement(text: string, isSysKey = false): PacketWriter {
  return PacketWriter.base(S2C_OP.ANNOUNCEMENT_BANNER).str(text).u8(isSysKey ? 1 : 0);
}

/** S2C 50 — GM Permission Table (`CPermissionMan::sub_4A27CB`: repeated [u32 permId, 15 * u8 flags]) */
export function buildS2C50PermissionTable(
  entries: Array<{ permId: number; flags: number[] }> = [
    { permId: GM_PERMISSION_PROFILE_ID, flags: new Array(15).fill(1) },
  ],
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.PERMISSION_TABLE);
  for (const e of entries) {
    w.u32(e.permId);
    for (let i = 0; i < 15; i++) {
      w.u8(e.flags[i] ?? 0);
    }
  }
  return w;
}

/** S2C 261 — Lobby Sync (`sub_4C133B`) */
export function buildS2C261LobbySync(ok = 1): PacketWriter {
  return PacketWriter.base(S2C_OP.LOBBY_OR_SHOP_READY_SYNC).u8(ok);
}

/** S2C 235 — Premium / PC-Room Slot Sync (`CStage::sub_4B9D05 -> sub_5ED3F2`: u32 localSlot, u32 value) */
export function buildS2C235PremiumSlotSync(localSlot: number, value: number): PacketWriter {
  return PacketWriter.base(S2C_OP.SERVER_PARAM_SYNC_235)
    .u32(localSlot >>> 0)
    .u32(value >>> 0);
}

/** S2C 253 — Couple Status Notice (`sub_5BBAA7`: u8 localSlot, u8 statusCode, str detail) */
export function buildS2C253CoupleStatus(localSlot: number, statusCode: number, detail = ""): PacketWriter {
  return PacketWriter.base(S2C_OP.COUPLE_STATUS_253)
    .u8(localSlot & 0xff)
    .u8(statusCode & 0xff)
    .str(detail);
}

/** S2C 265 — Server Ping Echo Probe (`CStage::sub_4BB408`: u32 tick, str token, u32 seq -> triggers `C2S 320`) */
export function buildS2C265PingEcho(sentTick: number, token: string, seq: number): PacketWriter {
  return PacketWriter.base(S2C_OP.SERVER_PING_ECHO)
    .u32(sentTick >>> 0)
    .str(token)
    .u32(seq >>> 0);
}

/** S2C 281 — Client telemetry report request (`CStage::sub_4B8F3F`: triggers `C2S 332(u32)`) */
export function buildS2C281TelemetryChallenge(): PacketWriter {
  return PacketWriter.base(S2C_OP.TELEMETRY_CHALLENGE_281);
}

/** S2C 284 — Client telemetry echo request (`CStage::sub_4BAE58`: triggers `C2S 333(u32)`) */
export function buildS2C284TelemetryChallenge(): PacketWriter {
  return PacketWriter.base(S2C_OP.TELEMETRY_CHALLENGE_284);
}

/** S2C 9 — Crash Dump Seek / Chunk ACK (`CStage::sub_4B8D42 -> sub_5D06FA`: u32 nextOffset) */
export function buildS2C9CrashDumpAck(nextOffset = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.CRASH_DUMP_CHUNK_ACK).u32(nextOffset >>> 0);
}

/** S2C 237 — Runtime Character Stat Delta Modifiers (`CStage::sub_4BA3ED`: u16 cnt, cnt*(u16 charIdx, u16 deltaSpeed, u16 deltaBombs, u16 deltaPower); cnt=0 disables modifiers) */
export function buildS2C237CharStatMod(
  entries: Array<{ charIdx: number; maxBombs: number; maxPower: number; maxSpeed: number }>,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.STAGE_QUAD_TABLE_237).u16(wireCount(entries.length, 0xffff, "entries.length"));
  for (const e of entries) {
    w.u16(e.charIdx & 0xffff)
      .u16(e.maxBombs & 0xffff)
      .u16(e.maxPower & 0xffff)
      .u16(e.maxSpeed & 0xffff);
  }
  return w;
}

/** S2C 289 — Ladder Restriction Status (`CStage::sub_55F830`: u8 mode, 0=allowed) */
export function buildS2C289LadderRestrictStatus(mode = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.LADDER_RESTRICT_STATUS).u8(mode & 0xff);
}

/** S2C 14 — Keepalive / Ping Reply (`PING_REPLY_14`: u32 tick) */
export function buildS2C14PingReply(tick = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.PING_REPLY_14).u32(tick >>> 0);
}

/** S2C 17 — Force Logout / Clean Stage Disconnect (`sub_4B96E5` -> `sub_5AAA5C(16)`) */
export function buildS2C17ForceDisconnect(): PacketWriter {
  return PacketWriter.base(S2C_OP.FORCE_LOGOUT_OR_DISCONNECT);
}

/** S2C 264 — Slot Percent Bonus + Announcement (`CLobbyStage` `sub_5ED411` + `sub_4AC937`: u8 slot, u8 pct, str msg, u8 sysKey) */
export function buildS2C264SlotPercent(
  localSlot: number,
  percent: number,
  bannerMsg = "",
  isSysKey = false,
): PacketWriter {
  return PacketWriter.base(S2C_OP.SLOT_PERCENT_264)
    .u8(localSlot & 0xff)
    .u8(percent & 0xff)
    .str(bannerMsg)
    .u8(isSysKey ? 1 : 0);
}

/** S2C 267 — Game ID List Dialog (`sub_465521`: u8 found; if 1 -> u32 count, str title, count * str gameId) */
/** 名單公告的條目上限（伺服器政策；S2C 267 計數為 u32，協定本身不限制）。管理 API 超限即拒絕，不截斷。 */
export const MAX_NOTICE_ID_LIST_ENTRIES = 1024;
/** 名單公告單一 ID 的字元上限（與角色 ID／暱稱上限 32 一致）。 */
export const MAX_NOTICE_ID_CHARS = 32;

export function buildS2C267NoticeIdList(title: string, ids: string[]): PacketWriter {
  const capped = ids.slice(0, MAX_NOTICE_ID_LIST_ENTRIES);
  if (capped.length === 0) {
    return PacketWriter.base(S2C_OP.NOTICE_STRING_LIST_267).u8(0);
  }
  const w = PacketWriter.base(S2C_OP.NOTICE_STRING_LIST_267)
    .u8(1)
    .u32(capped.length >>> 0)
    .str(title);
  for (const id of capped) {
    w.str(id);
  }
  return w;
}

const MAX_CLIENT_INTEGRITY_PROBE_ENTRIES = 100;

function assertProbeNumber(value: number, label: string, max: number): void {
  if (!Number.isSafeInteger(value) || value < 0 || value > max) {
    throw new RangeError(`${label} must be an integer in 0..${max}, got ${value}`);
  }
}

function assertProbeCount(count: number): void {
  if (count > MAX_CLIENT_INTEGRITY_PROBE_ENTRIES) {
    throw new RangeError(`Client integrity probe count exceeds ${MAX_CLIENT_INTEGRITY_PROBE_ENTRIES}: ${count}`);
  }
}

/**
 * S2C 282 wire layout: `u16 count, count * u32 value, u32 echoValue` (`sub_4BAD83`).
 * The native handler narrows these fields through `char` locals into client-side integrity state;
 * this is a probe payload, not a server-verified integrity check.
 */
export function buildS2C282TelemetryValues(values: number[], echoValue = 0): PacketWriter {
  assertProbeCount(values.length);
  assertProbeNumber(echoValue, "Integrity probe echo value", 0x7f);
  const w = PacketWriter.base(S2C_OP.STAGE_U32_LIST_282).u16(wireCount(values.length, 0xffff, "values.length"));
  for (const value of values) {
    assertProbeNumber(value, "Integrity probe value", 0xff);
    w.u32(value);
  }
  return w.u32(echoValue);
}

/**
 * S2C 283 wire layout: `u16 count, count * u32 offset, count * u32 value, u32 echoValue`
 * (`sub_4BDA18`). The native handler narrows entries through `char` locals and applies
 * byte values at offsets in its client-side integrity accumulator; this is not server-verified.
 */
export function buildS2C283TelemetryPairs(
  entries: Array<{ offset: number; value: number }>,
  echoValue = 0,
): PacketWriter {
  assertProbeCount(entries.length);
  assertProbeNumber(echoValue, "Integrity probe echo value", 0x7f);
  const w = PacketWriter.base(S2C_OP.STAGE_U32_PAIR_LIST_283).u16(wireCount(entries.length, 0xffff, "entries.length"));
  for (const entry of entries) {
    assertProbeNumber(entry.offset, "Integrity probe byte offset", 0x7f);
    w.u32(entry.offset);
  }
  for (const entry of entries) {
    assertProbeNumber(entry.value, "Integrity probe byte value", 0xff);
    w.u32(entry.value);
  }
  return w.u32(echoValue);
}

/** S2C 89 — VIP / Special Pass Hours (`sub_4B992F`: u8 localSlot, u32 hours) */
export function buildS2C89VipPassHours(localSlot: number, hours: number): PacketWriter {
  return PacketWriter.base(S2C_OP.STATUS_VALUE_89).u8(localSlot & 0xff).u32(hours >>> 0);
}

/** S2C 122 — Admin / Stage Broadcast (`sub_4BB3AE`: u8 mode, u32 id, str text) */
export function buildS2C122AdminBroadcast(mode: number, id: number, text: string): PacketWriter {
  return PacketWriter.base(S2C_OP.ADMIN_BROADCAST).u8(mode & 0xff).u32(id >>> 0).str(text);
}

/** S2C 133 — Session Slot Pairs (`CSessionStage::sub_4B722D`: 8 * [u8 a, u8 b]) */
export function buildS2C133SessionSlotPairs(pairs: Array<{ a: number; b: number }> = []): PacketWriter {
  const w = PacketWriter.base(S2C_OP.SESSION_SLOT_PAIRS);
  for (let i = 0; i < 8; i++) {
    const p = pairs[i];
    w.u8((p?.a ?? 0) & 0xff).u8((p?.b ?? 0) & 0xff);
  }
  return w;
}

/** S2C 134 — Session State Flag (`CSessionStage`: u8 state) */
export function buildS2C134SessionState(state: number): PacketWriter {
  return PacketWriter.base(S2C_OP.SESSION_STATE_134).u8(state & 0xff);
}

/** S2C 185 — User Restriction Notice (`CStage::sub_4BC508`: u16 restrictType, u8 days; days=0 -> UserRestrictEternal%d) */
export function buildS2C185UserRestrict(restrictType: number, days: number): PacketWriter {
  return PacketWriter.base(S2C_OP.EVENT_QUEST_POPUP).u16(restrictType & 0xffff).u8(days & 0xff);
}

/** S2C 186 — Stage Permission ID Pair (`sub_4B93FD`: u32 permA, u32 permB) */
export function buildS2C186PermPair(permA: number, permB: number): PacketWriter {
  return PacketWriter.base(S2C_OP.STAGE_PAIR_186).u32(permA >>> 0).u32(permB >>> 0);
}

/** S2C 187 — Session Active Slot (`CSessionStage::sub_4B72A9`: u8 localSlot) */
export function buildS2C187SessionSlotActive(localSlot: number): PacketWriter {
  return PacketWriter.base(S2C_OP.SESSION_SLOT_187).u8(localSlot & 0xff);
}

/** S2C 213 — Nexon Club ID Change Result (`CStage::sub_4BC337`: u8 ok, u8 localSlot, if ok!=0: str nxClubId) */
export function buildS2C213NxClubChange(ok: boolean, localSlot: number, nxClubId = ""): PacketWriter {
  const w = PacketWriter.base(S2C_OP.SLOT_TEXT_NOTICE).u8(ok ? 1 : 0).u8(localSlot & 0xff);
  if (ok) w.str(nxClubId);
  return w;
}

/** S2C 226 — Chat Zzang Notice (`CChatStage::sub_4A83B3`: u8 flag, str msg, u32 val) */
export function buildS2C226ZzangNotice(flag: number, msg: string, val = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.CHAT_NOTICE_226).u8(flag & 0xff).str(msg).u32(val >>> 0);
}

/** S2C 227 — Chat Zzang Error (`CChatStage::sub_4A7C9F`: u8 flag) */
export function buildS2C227ZzangError(flag: number): PacketWriter {
  return PacketWriter.base(S2C_OP.CHAT_NOTICE_227).u8(flag & 0xff);
}

/** S2C 228/229/230 — Chat Stage Notice (`sub_4A7DA0`/`4A7F72`/`4A8144`: u8 flag, str msg) */
export function buildS2C228ChatNotice(
  opcode: typeof S2C_OP.CHAT_NOTICE_228 | typeof S2C_OP.CHAT_NOTICE_229 | typeof S2C_OP.CHAT_NOTICE_230,
  flag: number,
  msg: string,
): PacketWriter {
  return PacketWriter.base(opcode).u8(flag & 0xff).str(msg);
}

/** S2C 232 — Stage Permission ID Pair (`CStage::sub_4B9423`: u32 permA, u32 permB) */
export function buildS2C232PermPair(permA: number, permB: number): PacketWriter {
  return PacketWriter.base(S2C_OP.STAGE_PAIR_232).u32(permA >>> 0).u32(permB >>> 0);
}

/** S2C 22 — Whisper / Channel Ladder Notice (`CStage::sub_4BB98F`: u8 kind, 0->str, 1->u32 ladderSeconds) */
export function buildS2C22ChannelNotice(kind: 0 | 1, arg: string | number): PacketWriter {
  const w = PacketWriter.base(S2C_OP.WHISPER_OR_BROADCAST_STATUS).u8(kind);
  return kind === 0 ? w.str(String(arg)) : w.u32(Number(arg) >>> 0);
}

/** S2C 27 — Event Flag Notice (`CChatStage::sub_4AC9BE`: u8 subType, str arg) */
export function buildS2C27EventFlagNotice(subType: number, arg: string): PacketWriter {
  return PacketWriter.base(S2C_OP.EVENT_FLAG_NOTICE).u8(subType & 0xff).str(arg);
}

/** S2C 28 — Chat Popup Notice (`CChatStage::sub_4AA81D`: str msg) */
export function buildS2C28ChatPopupNotice(msg: string): PacketWriter {
  return PacketWriter.base(S2C_OP.CHAT_POPUP_NOTICE).str(msg);
}

/** S2C 31 — Chat Event List (`CChatStage::sub_4AE20E`: u16 cnt, cnt * str text) */
export function buildS2C31ChatEventList(events: string[]): PacketWriter {
  const w = PacketWriter.base(S2C_OP.CHAT_STRING_LIST).u16(wireCount(events.length, 0xffff, "events.length"));
  for (const ev of events) {
    w.str(ev);
  }
  return w;
}

/** S2C 57 — Event Schedule Table (`CChatStage::sub_4A9D9E`: 14 * i32 schedule values) */
export function buildS2C57EventSchedule(values14: number[]): PacketWriter {
  const w = PacketWriter.base(S2C_OP.EVENT_SCHEDULE_TABLE);
  for (let i = 0; i < 14; i++) {
    w.i32(values14[i] ?? 0);
  }
  return w;
}

/** S2C 60 — Config Key-Value Table (`sub_5D9F0B`: u32 cnt, cnt * [u32 id, str val]) */
export function buildS2C60ConfigKvSync(entries: Array<{ id: number; val: string }>): PacketWriter {
  const w = PacketWriter.base(S2C_OP.CONFIG_KV_SYNC).u32(entries.length >>> 0);
  for (const e of entries) {
    w.u32(e.id >>> 0).str(e.val);
  }
  return w;
}

/** S2C 75 — User Refresh Trigger + KV Table (`sub_4B94A6` -> `sub_5D9F0B`: u32 cnt, cnt * [u32 id, str val]) */
export function buildS2C75UserRefreshTrigger(entries: Array<{ id: number; val: string }> = []): PacketWriter {
  const w = PacketWriter.base(S2C_OP.USER_REFRESH_TRIGGER).u32(entries.length >>> 0);
  for (const e of entries) {
    w.u32(e.id >>> 0).str(e.val);
  }
  return w;
}

/**
 * S2C 76 — Channel Version Check (`sub_4B945F`: u32 version).
 * 客戶端只在版本與本機相符時（`sub_4B945F` → `sub_5D42CF` → `sub_5D3E91`）再讀一個 u8 旗標；
 * 旗標非 0 才接著讀 SmartStream。`matchedFlag` 未提供時維持版本不符路徑的原格式（僅 u32）。
 */
/**
 * CA.exe `sub_4B945F`: `u32 version`; only when it equals the client's table value does the client read `u8 flag`
 * (`sub_5D3E91`, which reads the flag byte via `sub_6974B0`). A non-zero flag is followed by a SmartStream
 * (`sub_697660`). The caller must supply that SmartStream as `smartBlob`; a non-zero flag without it is refused, so
 * the builder never emits a packet the client would misparse.
 */
export function buildS2C76ChannelVersionCheck(version: number, matchedFlag?: number, smartBlob?: Uint8Array): PacketWriter {
  if (matchedFlag !== undefined && matchedFlag !== 0) {
    if (!smartBlob) {
      throw new RangeError("S2C 76 matchedFlag != 0 requires a SmartStream payload (smartBlob)");
    }
    return PacketWriter.base(S2C_OP.CHANNEL_VERSION_CHECK)
      .u32(version >>> 0)
      .u8(matchedFlag & 0xff)
      .smartStream(smartBlob);
  }
  const w = PacketWriter.base(S2C_OP.CHANNEL_VERSION_CHECK).u32(version >>> 0);
  if (matchedFlag !== undefined) {
    w.u8(0);
  }
  return w;
}

/** S2C 78 — Preset Name List (`sub_4B990D` -> `sub_5935DC`: u32 cnt, cnt * [u8 slot, u32 val, str name]) */
export function buildS2C78PresetNameList(entries: Array<{ slot: number; val: number; name: string }>): PacketWriter {
  const w = PacketWriter.base(S2C_OP.PRESET_NAME_LIST).u32(entries.length >>> 0);
  for (const e of entries) {
    w.u8(e.slot & 0xff).u32(e.val >>> 0).str(e.name);
  }
  return w;
}

/** S2C 123 — Stage Local Slot Flags (`sub_4B956B`: u8 cnt, cnt * [u8 localSlot, u8 val]) */
export function buildS2C123StageSlotFlags(entries: Array<{ localSlot: number; val: number }>): PacketWriter {
  const w = PacketWriter.base(S2C_OP.STAGE_SLOT_FLAGS).u8(wireCount(entries.length, 0xff, "entries.length"));
  for (const e of entries) {
    w.u8(e.localSlot & 0xff).u8(e.val & 0xff);
  }
  return w;
}

/** S2C 233 — SchoolZzang Status (`CChatStage::sub_4A8CBB`: str charId, u8 found, u8 rank) */
export function buildS2C233SchoolZzangNotice(charId: string, found: boolean, schoolRank = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.CHAT_STATUS_233)
    .str(charId)
    .u8(found ? 1 : 0)
    .u8(schoolRank & 0xff);
}

/** S2C 234 — Chat User Status (`CChatStage::sub_4A84B5`: str charId, u32 val) */
export function buildS2C234ChatStatus234(charId: string, val: number): PacketWriter {
  return PacketWriter.base(S2C_OP.CHAT_USER_STATUS_234).str(charId).u32(val >>> 0);
}

/** S2C 249 — Chat NOP (`CChatStage`: empty) */
export function buildS2C249ChatNop(): PacketWriter {
  return PacketWriter.base(S2C_OP.CHAT_NOP_249);
}

/** S2C 268 — Stage Triple Stat List (`sub_4B9E20`: u8 cnt, cnt * [u32 n, n * (u32 a, u32 b, u32 c)]) */
export function buildS2C268StageTripleStatList(
  groups: Array<Array<{ a: number; b: number; c: number }>>,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.STAGE_TRIPLE_STAT_LIST).u8(wireCount(groups.length, 0xff, "groups.length"));
  for (const g of groups) {
    w.u32(g.length >>> 0);
    for (const row of g) {
      w.u32(row.a >>> 0).u32(row.b >>> 0).u32(row.c >>> 0);
    }
  }
  return w;
}

/** S2C 286 — Chat Config Quest Prompt (`CChatStage`: empty) */
export function buildS2C286NexonClubPrompt(): PacketWriter {
  return PacketWriter.base(S2C_OP.NEXON_CLUB_DIALOG_PROMPT);
}

/** S2C 287 — Open Nexon Club Registration Dialog (`CChatStage` -> C2S 322: empty) */
export function buildS2C287NexonClubDlg(): PacketWriter {
  return PacketWriter.base(S2C_OP.CHAT_STRING_287);
}

/** S2C 288 — Toggle Item Unlimited Mode (`CChatStage`: 0 payload bytes, toggles `sub_4A6D37`) */
export function buildS2C288ToggleItemUnlimited(): PacketWriter {
  return PacketWriter.base(S2C_OP.CHAT_DETAIL_288);
}

/** S2C 52 — Select-Server Parameter Sync (`CSelectServerStage::sub_56D2FB -> sub_4B9D05`: u32 paramIdx, u32 value) */
export function buildS2C52ServerParamSync(paramIdx: number, value: number): PacketWriter {
  return PacketWriter.base(S2C_OP.SERVER_PARAM_SYNC_52)
    .u32(paramIdx >>> 0)
    .u32(value >>> 0);
}

/** S2C 59 — Login Stage Alert Message (`CLoginStage::sub_565F02`: u8 flag, str message) */
export function buildS2C59LoginAlert(message: string, flag = 1): PacketWriter {
  return PacketWriter.base(S2C_OP.LOGIN_ALERT_MESSAGE)
    .u8(flag & 0xff)
    .str(message);
}
