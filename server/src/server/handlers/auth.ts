import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { ipv4ToUint32, ipv4ToUint32Net, normalizeC2S5ChannelType, resolveChannelEntries } from "../../config.ts";
import type { AccountRow, CharacterRow } from "../../db/store.ts";
import { SOCKET_CONSTANTS } from "../../protocol/cipher.ts";
import { traceShop } from "../shop-trace.ts";
import { buildGuildIconI16 } from "../../protocol/guildicon.ts";
import {
  AUTH_FLAG_MASK,
  C2S_OP,
  CHANNEL_TYPE,
  CHECK_ID_RESULT,
  EXCHANGE_ACTION,
  LOGIN_RESULT,
  PASSWORD_CHANGE_RESULT,
  PASSWORD_RECOVERY_RESULT,
  REDIRECT_STATUS,
  REGISTER_CHECK_SLOT,
  REGISTER_RESULT,
  S2C_OP,
  SLOT_LEAVE_REASON,
  SSN_CHECK_RESULT,
  STAGE_ID,
  STAGE_TRANSITION_TARGET,
} from "../../protocol/opcodes.ts";
import { type PacketReader, PacketWriter } from "../../protocol/packet.ts";
import { smartStreamVersion } from "../../protocol/smartstream.ts";
import {
  buildS2C1MultiSvr,
  buildS2C2SysStrings,
  buildS2C4LoginFailure,
  buildS2C4LoginSuccess,
  buildS2C7Redirect,
  buildS2C9CrashDumpAck,
  buildS2C10ChannelList,
  buildS2C11LoginNotice,
  buildS2C12ChannelUsers,
  buildS2C13EnterLobby,
  buildS2C17ForceDisconnect,
  buildS2C18Keepalive,
  buildS2C19EnterSuccess,
  buildS2C20GuildIconServers,
  buildS2C32ChannelError,
  buildS2C33GuildIconData,
  buildS2C34PasswordChange,
  buildS2C48ShopRedirect,
  buildS2C50PermissionTable,
  buildS2C53CurseFilter,
  buildS2C61PasswordRecovery,
  buildS2C62SsnResult,
  buildS2C189DynImg,
  buildS2C194Inventory,
  buildS2C207ChannelMode,
  buildS2C231RoomPasswordChanged,
  buildS2C237CharStatMod,
  buildS2C246NewMailFlag,
  buildS2C248QuestSync,
  buildS2C261LobbySync,
  buildS2C263ShopMode,
} from "../packets.ts";
import { toSessionAccount, type ClientSession } from "../session.ts";
import { type RouterRuntime, toStageId } from "./context.ts";
import {
  MAX_ACCOUNT_NAME_CHARS,
  MAX_GI_TOKEN_CHARS,
  MAX_LOCAL_CHARS_PER_SESSION,
  MAX_PASSWORD_CHARS,
} from "../../limits";

const PENDING_FORCE_LOGIN_HMAC_KEY = randomBytes(32);
const MAX_CRASH_DUMP_ACK_OFFSET = 0xffff_ffff; // S2C 9 carries the cumulative next offset as u32.
const MAX_CRASH_DUMP_CHUNK_BYTES = 0x3e80; // Native sender reads at most 0x3E80 bytes per chunk (CA.exe.c L419454 ReadFile).

function authenticateLoginCredentials(
  rt: RouterRuntime,
  session: ClientSession,
  username: string,
  password: string,
  autoRegister: boolean,
) {
  const cleanUsername = username.trim();
  const account =
    rt.ctx.store.getAccountByUsername(username) ??
    (cleanUsername !== username ? rt.ctx.store.getAccountByUsername(cleanUsername) : null);
  const ipKey = `login-failure:ip:${session.remoteIp}`;
  const accountIpKey = account ? `login-failure:account-ip:${account.id}:${session.remoteIp}` : null;
  const registrationKey = `registration:ip:${session.remoteIp}`;
  const now = Date.now();
  if (
    rt.isRateLimitedAction(ipKey, rt.ctx.config.rateLimits.loginFailurePerIp, rt.ctx.config.rateLimitWindows.authWindowMs, now) ||
    (accountIpKey !== null &&
      rt.isRateLimitedAction(accountIpKey, rt.ctx.config.rateLimits.loginFailurePerAccountIp, rt.ctx.config.rateLimitWindows.authWindowMs, now)) ||
    (!account &&
      autoRegister &&
      rt.isRateLimitedAction(registrationKey, rt.ctx.config.rateLimits.registrationPerIp, rt.ctx.config.rateLimitWindows.authWindowMs, now))
  ) {
    return { ok: false as const, code: LOGIN_RESULT.NOT_REGISTERED };
  }

  const result = rt.ctx.store.authenticateOrRegister(username, password, autoRegister);
  if (result.ok) {
    if (accountIpKey !== null) rt.clearRateLimitedAction(accountIpKey);
    if (!account && autoRegister) {
      rt.allowRateLimitedAction(registrationKey, rt.ctx.config.rateLimits.registrationPerIp, rt.ctx.config.rateLimitWindows.authWindowMs, now);
    }
  } else {
    rt.allowRateLimitedAction(ipKey, rt.ctx.config.rateLimits.loginFailurePerIp, rt.ctx.config.rateLimitWindows.authWindowMs, now);
    if (accountIpKey !== null) {
      rt.allowRateLimitedAction(accountIpKey, rt.ctx.config.rateLimits.loginFailurePerAccountIp, rt.ctx.config.rateLimitWindows.authWindowMs, now);
    }
  }
  return result;
}

type SuccessfulLoginAuth = Extract<ReturnType<typeof authenticateLoginCredentials>, { ok: true }>;
type PendingForceLoginState = NonNullable<ClientSession["pendingForceLogin"]>;
type PendingForceLoginAuthCheck =
  | { ok: true; value: SuccessfulLoginAuth }
  | {
      ok: false;
      code: typeof LOGIN_RESULT.NOT_REGISTERED | typeof LOGIN_RESULT.BANNED_UNTIL;
      bannedUntil?: number;
    };
type PendingForceLoginResolution =
  | { ok: true; primary: SuccessfulLoginAuth; secondary: SuccessfulLoginAuth | null }
  | {
      ok: false;
      code: typeof LOGIN_RESULT.NOT_REGISTERED | typeof LOGIN_RESULT.BANNED_UNTIL;
      bannedUntil?: number;
    };

function credentialTag(account: AccountRow): string {
  return createHmac("sha256", PENDING_FORCE_LOGIN_HMAC_KEY)
    .update(String(account.id))
    .update(":")
    .update(account.password_hash)
    .digest("hex");
}

function matchesCredentialTag(account: AccountRow, tag: string): boolean {
  const expected = Buffer.from(credentialTag(account), "hex");
  const supplied = Buffer.from(tag, "hex");
  return supplied.length === expected.length && timingSafeEqual(supplied, expected);
}

function makePendingForceLoginState(
  rt: RouterRuntime,
  primary: SuccessfulLoginAuth,
  cnt: number,
  secondary: SuccessfulLoginAuth | null,
): PendingForceLoginState | null {
  // Keep only an HMAC tag of the current password hash, never the submitted password or
  // password hash itself. A changed/reset credential invalidates this one-shot grant.
  const primaryAccount = rt.ctx.store.getAccountById(primary.account.id);
  const secondaryAccount = secondary ? rt.ctx.store.getAccountById(secondary.account.id) : null;
  if (!primaryAccount || (secondary && !secondaryAccount)) return null;

  return {
    primaryAccountId: primaryAccount.id,
    primaryUsername: primary.account.username,
    primaryCredentialTag: credentialTag(primaryAccount),
    cnt,
    ...(secondaryAccount
      ? { secondaryAccountId: secondaryAccount.id, secondaryCredentialTag: credentialTag(secondaryAccount) }
      : {}),
    expiresAtMs: Date.now() + rt.ctx.config.pendingForceLoginTtlMs,
  };
}

function resolvePendingForceLoginAccount(
  rt: RouterRuntime,
  accountId: number,
  tag: string,
  now: number,
): PendingForceLoginAuthCheck {
  const account = rt.ctx.store.getAccountById(accountId);
  if (!account) return { ok: false, code: LOGIN_RESULT.NOT_REGISTERED };
  if (account.banned_until > now) {
    return { ok: false, code: LOGIN_RESULT.BANNED_UNTIL, bannedUntil: account.banned_until };
  }
  if (!matchesCredentialTag(account, tag)) return { ok: false, code: LOGIN_RESULT.NOT_REGISTERED };
  return {
    ok: true,
    value: { ok: true, account, characters: rt.ctx.store.getCharactersByAccount(account.id) },
  };
}

function resolvePendingForceLogin(
  rt: RouterRuntime,
  pending: PendingForceLoginState,
  now = Date.now(),
): PendingForceLoginResolution {
  if (
    pending.expiresAtMs <= now ||
    (pending.cnt !== 1 && pending.cnt !== 2) ||
    ((pending.secondaryAccountId === undefined) !== (pending.secondaryCredentialTag === undefined))
  ) {
    return { ok: false, code: LOGIN_RESULT.NOT_REGISTERED };
  }

  const primary = resolvePendingForceLoginAccount(
    rt,
    pending.primaryAccountId,
    pending.primaryCredentialTag,
    now,
  );
  if (!primary.ok) return primary;

  let secondary: SuccessfulLoginAuth | null = null;
  if (pending.secondaryAccountId !== undefined && pending.secondaryCredentialTag !== undefined) {
    const secondaryResult = resolvePendingForceLoginAccount(
      rt,
      pending.secondaryAccountId,
      pending.secondaryCredentialTag,
      now,
    );
    if (!secondaryResult.ok) return secondaryResult;
    secondary = secondaryResult.value;
  }

  return { ok: true, primary: primary.value, secondary };
}

/**
 * C2S 4 CREATE_ACCOUNT_REQUEST. CA.exe has two native layouts (CA.exe.c):
 *  - B (004985CD, sub_5D2621 password-check path): `str loginId, str password, str f3, str f4, str f5, u8 gender`.
 *  - A (00496D15, else branch of sub_5CDBF2(4), the TW path): `u8 flag, str loginId, u8 flag, [str password, u8 flag]`.
 *    The trailing `str u8` is present only when this+5148 != 0; this is not visible on the wire, so both are accepted.
 * Each layout must consume the payload exactly; anything else is dropped whole.
 * Layout B is tried first (it is the one the tests and earlier builds use). An ambiguous payload that matches both
 * would be read as B.
 */
export function parseCreateAccountRequest(r: PacketReader): {
  loginId: string;
  password: string;
  nick: string;
  gender: number;
  recovery?: { ssn?: string; email?: string };
} | null {
  const start = r.mark();
  const strs: string[] = [];
  for (let i = 0; i < 5; i++) {
    const v = r.tryStr();
    if (v === null) break;
    strs.push(v);
  }
  if (strs.length === 5 && r.remaining === 1) {
    const gender = r.u8();
    const loginId = strs[0]!.trim();
    const f3 = strs[2]!;
    const f4 = strs[3]!;
    const f5 = strs[4]!;
    const nick = f3.trim() || f4.trim() || f5.trim() || loginId;
    return { loginId, password: strs[1]!, nick, gender, recovery: { ssn: f4, email: f5 } };
  }

  r.reset(start);
  if (r.remaining < 1) return null;
  r.u8();
  const loginRaw = r.tryStr();
  if (loginRaw === null || r.remaining < 1) {
    r.reset(start);
    return null;
  }
  r.u8();
  const loginId = loginRaw.trim();
  if (r.remaining === 0) {
    return { loginId, password: "", nick: loginId, gender: 0 };
  }
  const password = r.tryStr();
  if (password === null || r.remaining !== 1) {
    r.reset(start);
    return null;
  }
  r.u8();
  return { loginId, password, nick: loginId, gender: 0 };
}

function registerAccount(
  rt: RouterRuntime,
  session: ClientSession,
  loginId: string,
  password: string,
  nick: string,
  gender = 0,
  recovery?: { ssn?: string; email?: string },
): void {
  if (!rt.ctx.config.registrationEnabled) {
    session.sendPacket(PacketWriter.base(S2C_OP.REGISTER_RESULT).u8(REGISTER_RESULT.ERROR));
    return;
  }
  const cleanId = loginId.trim();
  if (!cleanId || cleanId.length > MAX_ACCOUNT_NAME_CHARS || !password || password.length > MAX_PASSWORD_CHARS) {
    session.sendPacket(PacketWriter.base(S2C_OP.REGISTER_RESULT).u8(REGISTER_RESULT.ERROR));
    return;
  }
  const cleanNick = (nick.trim() || cleanId).slice(0, 32);
  const cleanRecovery = recovery
    ? {
        ssn: recovery.ssn?.slice(0, 64),
        email: recovery.email?.slice(0, 64),
      }
    : undefined;
  if (
    rt.ctx.store.getAccountByUsername(cleanId) !== null ||
    rt.ctx.store.getCharacterByCharId(cleanId) !== null
  ) {
    session.sendPacket(PacketWriter.base(S2C_OP.REGISTER_RESULT).u8(REGISTER_RESULT.ALREADY_EXISTS));
    return;
  }
  const registrationKey = `registration:ip:${session.remoteIp}`;
  const now = Date.now();
  if (rt.isRateLimitedAction(registrationKey, rt.ctx.config.rateLimits.registrationPerIp, rt.ctx.config.rateLimitWindows.authWindowMs, now)) {
    session.sendPacket(PacketWriter.base(S2C_OP.REGISTER_RESULT).u8(REGISTER_RESULT.ERROR));
    return;
  }
  try {
    rt.ctx.store.createAccountWithCharacter(cleanId, password, cleanNick, 1, 1, gender, cleanRecovery);
    rt.allowRateLimitedAction(registrationKey, rt.ctx.config.rateLimits.registrationPerIp, rt.ctx.config.rateLimitWindows.authWindowMs, now);
    session.sendPacket(PacketWriter.base(S2C_OP.REGISTER_RESULT).u8(REGISTER_RESULT.OK));
  } catch {
    session.sendPacket(PacketWriter.base(S2C_OP.REGISTER_RESULT).u8(REGISTER_RESULT.ERROR));
  }
}

function findDuplicateSessions(
  rt: RouterRuntime,
  accountIds: Set<number>,
  excludeId: number,
  fallbackUsername?: string,
): ClientSession[] {
  const out: ClientSession[] = [];
  for (const s of rt.ctx.getAllSessions()) {
    if (s.id === excludeId || s.closed) continue;
    const matchesId =
      (s.account !== null && accountIds.has(s.account.id)) ||
      s.localChars.some((c) => accountIds.has(c.account_id));
    const matchesUsername = fallbackUsername !== undefined && s.account?.username === fallbackUsername;
    if (matchesId || matchesUsername) {
      out.push(s);
    }
  }
  return out;
}

function forceLogoutAccountSessions(rt: RouterRuntime, accountId: number, username: string): void {
  for (const duplicate of findDuplicateSessions(rt, new Set([accountId]), -1, username)) {
    duplicate.sendPacket(buildS2C17ForceDisconnect());
    duplicate.close();
  }
}

function resolveSecondaryAuth(
  rt: RouterRuntime,
  session: ClientSession,
  primaryAccId: number,
  primaryUsername: string,
  secondary?: { username: string; password: string },
) {
  if (
    !secondary ||
    !secondary.username ||
    secondary.username === primaryUsername ||
    secondary.username === `${primaryUsername}_2P`
  ) {
    return null;
  }
  const secAcc = rt.ctx.store.getAccountByUsername(secondary.username);
  if (!secAcc || secAcc.id === primaryAccId) return null;
  return authenticateLoginCredentials(rt, session, secondary.username, secondary.password, false);
}

function finishAuthenticatedLogin(
  rt: RouterRuntime,
  session: ClientSession,
  auth: SuccessfulLoginAuth,
  cnt: number,
  secAuth: SuccessfulLoginAuth | null,
): void {
  let chars = auth.characters;
  let localChars: typeof chars;

  if (cnt === 2 && secAuth && secAuth.characters.length > 0 && chars.length > 0) {
    localChars = [chars[0]!, secAuth.characters[0]!];
    const seenSn = new Set(chars.map((c) => c.sn));
    chars = [...chars, ...secAuth.characters.filter((c) => !seenSn.has(c.sn))];
  } else {
    if (cnt === 2 && chars.length < 2) {
      rt.ctx.store.ensureSecondaryChar(auth.account.id);
      chars = rt.ctx.store.getCharactersByAccount(auth.account.id);
    }
    localChars = chars.slice(0, cnt);
  }

  session.pendingForceLogin = null;
  session.account = toSessionAccount(auth.account);
  session.characters = chars;
  session.localChars = localChars;
  session.activeChar = localChars[0] ?? chars[0] ?? null;
  session.channelEntryRevoked = session.role === "channel";
  session.channelResumeAllowed = false;
  session.stage = STAGE_ID.SELECT_SERVER;

  session.sendPacket(buildS2C4LoginSuccess(auth.account, session.localChars));
}

function completeLogin(
  rt: RouterRuntime,
  session: ClientSession,
  username: string,
  password: string,
  cnt: number,
  secondUsername?: string,
  secondPassword?: string,
): void {
  const auth = authenticateLoginCredentials(rt, session, username, password, rt.ctx.config.autoRegister);
  if (!auth.ok) {
    session.sendPacket(buildS2C4LoginFailure(auth.code, auth.bannedUntil ?? 0));
    return;
  }

  const secAuth =
    cnt === 2 && secondUsername !== undefined
      ? resolveSecondaryAuth(rt, session, auth.account.id, username, {
          username: secondUsername,
          password: secondPassword ?? "",
        })
      : null;
  if (secAuth && !secAuth.ok) {
    session.sendPacket(buildS2C4LoginFailure(secAuth.code, secAuth.bannedUntil ?? 0));
    return;
  }

  finishAuthenticatedLogin(rt, session, auth, cnt, secAuth?.ok ? secAuth : null);
}

function handleBootSync(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  const dynImgCrc = r.u32();
  const sysStrCrc = r.u32();
  const multiSvrCrc = r.u32();
  const filterStrCrc = r.u32();

  const dynVer = smartStreamVersion(rt.ctx.smartData.dynimg);
  const sysStrVer = smartStreamVersion(rt.ctx.smartData.csysstr);
  const multiVer = smartStreamVersion(rt.ctx.smartData.multisvr);
  const filterVer = smartStreamVersion(rt.ctx.smartData.filterstr);

  session.sendPacket(buildS2C189DynImg(dynVer !== 0 && dynImgCrc !== dynVer, rt.ctx.smartData.dynimg));
  session.sendPacket(buildS2C2SysStrings(sysStrVer !== 0 && sysStrCrc !== sysStrVer, rt.ctx.smartData.csysstr));
  session.sendPacket(buildS2C1MultiSvr(multiVer !== 0 && multiSvrCrc !== multiVer, rt.ctx.smartData.multisvr));
  session.sendPacket(
    buildS2C53CurseFilter(filterVer !== 0 && filterStrCrc !== filterVer, rt.ctx.smartData.filterstr),
  );
}

function canStartCredentialAuth(session: ClientSession): boolean {
  // Credential auth is limited to fresh login-stage sockets. Never let an authenticated session
  // replace its account while retaining character, room, or shop state.
  return (
    (session.role === "login" || session.role === "channel") &&
    session.stage === STAGE_ID.LOGIN &&
    session.account === null
  );
}

function canUseRegistrationFlow(session: ClientSession): boolean {
  // Account creation and registration checks belong only to a fresh primary login connection.
  return session.role === "login" && session.stage === STAGE_ID.LOGIN && session.account === null;
}

function handleLoginAuth(rt: RouterRuntime, session: ClientSession, r: PacketReader, withHwidTail: boolean): void {
  // A new credential attempt supersedes any outstanding duplicate-login authorization.
  session.pendingForceLogin = null;
  // Shop and GuildIcon listeners are not primary credential-auth endpoints.
  if (!canStartCredentialAuth(session)) {
    session.sendPacket(buildS2C4LoginFailure(LOGIN_RESULT.NOT_REGISTERED));
    return;
  }

  const cnt = r.u8();
  if (cnt < 1 || cnt > MAX_LOCAL_CHARS_PER_SESSION) {
    session.sendPacket(buildS2C4LoginFailure(LOGIN_RESULT.NOT_REGISTERED));
    return;
  }

  const credentials: Array<{ username: string; password: string }> = [];
  for (let i = 0; i < cnt; i++) {
    const username = tryEncStr(r, SOCKET_CONSTANTS.ENC_STR_KEY_ID);
    if (username === null) {
      session.sendPacket(buildS2C4LoginFailure(LOGIN_RESULT.NOT_REGISTERED));
      return;
    }
    const password = tryEncStr(r, SOCKET_CONSTANTS.ENC_STR_KEY_PW);
    if (password === null) {
      session.sendPacket(buildS2C4LoginFailure(LOGIN_RESULT.NOT_REGISTERED));
      return;
    }
    credentials.push({ username, password });
  }
  // Native C2S 2 (CA.exe `sub_5D8BD8`, TW region mask 8): the raw 16-byte HWID and the u32 pcbang tag are always written
  // after the credentials (`sub_695710(buf, hwid, 16)`, `sub_695670(buf, pcbang)`); the `sub_5CDBD9(2|4)` alternates are
  // JP/CN-only. Any other tail is rejected as a whole packet before any side effect.
  const tailBytes = withHwidTail ? 20 : 0;
  if (!r.hasExactly(tailBytes)) {
    session.sendPacket(buildS2C4LoginFailure(LOGIN_RESULT.NOT_REGISTERED));
    return;
  }
  if (withHwidTail) r.skip(20); // HWID (16) + pcbang (u32); neither is used for authentication

  const primary = credentials[0]!;
  const auth = authenticateLoginCredentials(rt, session, primary.username, primary.password, rt.ctx.config.autoRegister);
  if (!auth.ok) {
    session.sendPacket(buildS2C4LoginFailure(auth.code, auth.bannedUntil ?? 0));
    return;
  }

  const secondary = cnt === 2 ? credentials[1] : undefined;
  const secAuth = resolveSecondaryAuth(rt, session, auth.account.id, primary.username, secondary);
  if (secAuth && !secAuth.ok) {
    session.sendPacket(buildS2C4LoginFailure(secAuth.code, secAuth.bannedUntil ?? 0));
    return;
  }

  const accountIds = new Set<number>([auth.account.id]);
  if (secAuth?.ok) accountIds.add(secAuth.account.id);
  const existing = findDuplicateSessions(rt, accountIds, session.id, auth.account.username);
  if (existing.length > 0) {
    const pending = makePendingForceLoginState(rt, auth, cnt, secAuth?.ok ? secAuth : null);
    if (!pending) {
      session.sendPacket(buildS2C4LoginFailure(LOGIN_RESULT.NOT_REGISTERED));
      return;
    }
    session.pendingForceLogin = pending;
    session.sendPacket(buildS2C4LoginFailure(LOGIN_RESULT.REQUIRE_DISCONNECT_EXISTING));
    return;
  }

  completeLogin(
    rt,
    session,
    primary.username,
    primary.password,
    cnt,
    secAuth?.ok ? secondary?.username : undefined,
    secAuth?.ok ? secondary?.password : undefined,
  );
}

/** Read one u16-prefixed encrypted string only if its full body is present (never throws). */
function tryEncStr(r: PacketReader, key: number): string | null {
  if (r.remaining < 2) return null;
  if (r.remaining < 2 + r.peekU16At(0)) return null;
  return r.encStr(key);
}

function handleWebTokenLogin(_rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  session.pendingForceLogin = null;
  // Native sender C2S 11 (CA.exe `sub_5D85A0`): enc_str(id, 0x11223344), enc_str(GI, 0xAABBCCDD),
  // raw 16 HWID bytes (`sub_695710`), u32 pcbang tag. Any other body is dropped.
  // The `GI=` value has no verified issuer, signature check, expiry/replay contract, or trusted
  // service-side validation. It is parsed for framing only; a bearer token is never reinterpreted
  // as a local account password or used to create an account via auto-registration.
  const idRaw = tryEncStr(r, SOCKET_CONSTANTS.ENC_STR_KEY_ID);
  if (idRaw === null) return;
  const giRaw = tryEncStr(r, SOCKET_CONSTANTS.ENC_STR_KEY_GI);
  if (giRaw === null) return;
  if (!r.hasExactly(20)) return;
  r.skip(20);
  const username = idRaw.trim();
  const giToken = giRaw.trim();
  if (!username || username.length > MAX_ACCOUNT_NAME_CHARS || !giToken || giToken.length > MAX_GI_TOKEN_CHARS) {
    session.sendPacket(buildS2C4LoginFailure(LOGIN_RESULT.NOT_REGISTERED));
    return;
  }
  session.sendPacket(buildS2C4LoginFailure(LOGIN_RESULT.NOT_REGISTERED));
}

function getChannelCounts(rt: RouterRuntime): number[] {
  const entries = resolveChannelEntries(rt.ctx.config);
  if (entries.length <= 1) return [rt.getOnlineCharSessions().length];
  const counts = entries.map(() => 0);
  for (const s of rt.getOnlineCharSessions()) {
    // The shared resolver accepts a missing/stale index only when the channel type is unique;
    // duplicated types are never guessed or counted against an arbitrary entry.
    const idx = rt.resolveSessionChannelEntryIndex(s, entries);
    if (idx === null) continue;
    counts[idx] = (counts[idx] ?? 0) + 1;
  }
  return counts;
}

function c2s5ChannelType(chType: number): number {
  return normalizeC2S5ChannelType(chType);
}

function resolveC2s5Channel(
  channels: ReturnType<typeof resolveChannelEntries>,
  requestedType: number,
  requestedIndex: number,
) {
  const globalEntry = channels[requestedIndex];
  if (requestedType === 0) return globalEntry; // Legacy zero-type clients used a global index.

  if (requestedType === CHANNEL_TYPE.NORMAL) {
    // Compatibility for non-native clients that send raw type 18 instead of sub_5D4071's 10.
    const exactTypeEntry = channels.filter((channel) => channel.chType === requestedType)[requestedIndex];
    if (exactTypeEntry) return exactTypeEntry;
  }

  // Native C2S 5 carries a zero-based ordinal among entries with the same normalized type.
  const wireType = c2s5ChannelType(requestedType);
  const entriesOfType = channels.filter((channel) => c2s5ChannelType(channel.chType) === wireType);
  const nativeEntry = entriesOfType[requestedIndex];
  if (nativeEntry) return nativeEntry;

  // Preserve the prior global-index form only when that entry is actually in the requested type group.
  return globalEntry && c2s5ChannelType(globalEntry.chType) === wireType ? globalEntry : undefined;
}

function getChannelReplacementSessionIds(
  rt: RouterRuntime,
  channelEntryIndex: number,
  enteringCharSns: ReadonlySet<number>,
  currentSessionId: number,
): Set<number> {
  const replacing = new Set<number>([currentSessionId]);
  if (enteringCharSns.size === 0) return replacing;
  for (const peer of rt.ctx.getAllSessions()) {
    if (
      peer.closed ||
      peer.id === currentSessionId ||
      peer.role !== "channel" ||
      peer.channelEntryRevoked ||
      peer.activeChar === null ||
      peer.channelEntryIndex !== channelEntryIndex
    ) {
      continue;
    }
    if (
      enteringCharSns.has(peer.activeChar.sn) ||
      peer.localChars.some((character) => enteringCharSns.has(character.sn))
    ) {
      // A successful duplicate-character channel entry will evict this session below.
      replacing.add(peer.id);
    }
  }
  return replacing;
}

function handleSelectChannel(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  // Native sender (C2S 5, 0056AF39 L324963-L324982): `u8 u32`, plus a `u16` only when sub_5CEA88(6) != 0.
  // Any other length is rejected as a whole packet; the former defaults were not native.
  if (!r.hasExactly(5) && !r.hasExactly(7)) return;
  const chType = r.u8();
  const channelIdx = r.u32();
  if (r.hasExactly(2)) r.u16(); // gated trailing u16: value not established, not used
  const channels = resolveChannelEntries(rt.ctx.config);
  // Only authenticated login/channel sessions at the server-selection stage may mint channel tickets.
  const canSelectChannel =
    (session.role === "login" || session.role === "channel") && session.stage === STAGE_ID.SELECT_SERVER;
  if (!canSelectChannel || !session.account || !session.activeChar) {
    session.sendPacket(buildS2C7Redirect(false, chType, channelIdx, 0, 0, REDIRECT_STATUS.FAIL));
    return;
  }
  const selectedChannel = resolveC2s5Channel(channels, chType, channelIdx);
  if (!selectedChannel) {
    session.sendPacket(buildS2C32ChannelError("ErrChannelNotFound"));
    session.sendPacket(buildS2C7Redirect(false, chType, channelIdx, 0, 0, REDIRECT_STATUS.FAIL));
    return;
  }
  if (session.role === "channel") {
    session.channelEntryRevoked = true;
    session.channelResumeAllowed = false;
  }
  const resolvedChType = selectedChannel.chType;
  const channelEntryIndex = channels.indexOf(selectedChannel);
  const enteringCharSns = new Set(session.activeChars.map((character) => character.sn));
  const excludedSessions = getChannelReplacementSessionIds(rt, channelEntryIndex, enteringCharSns, session.id);
  if (rt.ctx.getActiveChannelCount(channelEntryIndex, excludedSessions) >= selectedChannel.maxUsers) {
    // S2C 7 status=FAIL is a known native redirect failure; avoid inventing an unverified "full" error key.
    session.sendPacket(buildS2C7Redirect(false, chType, channelIdx, 0, 0, REDIRECT_STATUS.FAIL));
    return;
  }
  session.channelType = resolvedChType;
  session.channelEntryIndex = channelEntryIndex;
  rt.issueToken(
    session.account.id,
    session.activeChar.sn,
    "channel",
    session.remoteIp,
    session.localChars.map((c) => c.sn),
    resolvedChType,
    channelEntryIndex,
  );
  const ports = rt.ctx.getPortInfo();
  session.sendPacket(
    buildS2C7Redirect(true, chType || resolvedChType, channelIdx, ipv4ToUint32(rt.ctx.config.publicIp), ports.gamePort),
  );
}

/** One C2S 6 character entry. `field7` is the opaque per-entry word of layout A (not used for authorization). */
type ChannelEnterEntry = { charId: string; charSn: number; field7: number };

/** Read `cnt` C2S 6 entries; null when a string or word is short. `withField7` selects layout A. */
function readChannelEnterEntries(r: PacketReader, cnt: number, withField7: boolean): ChannelEnterEntry[] | null {
  const entries: ChannelEnterEntry[] = [];
  for (let i = 0; i < cnt; i++) {
    const charId = r.tryStr();
    if (charId === null || r.remaining < (withField7 ? 8 : 4)) return null;
    const charSn = r.u32();
    const field7 = withField7 ? r.u32() : 0;
    entries.push({ charId, charSn, field7 });
  }
  return entries;
}

function handleChannelEnter(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  rt.pruneExpiredTokens();
  if (session.role !== "channel") {
    session.sendPacket(buildS2C32ChannelError("ErrChannelAuth"));
    return;
  }
  const cnt = r.u8();
  if (cnt < 1 || cnt > MAX_LOCAL_CHARS_PER_SESSION) {
    session.sendPacket(buildS2C32ChannelError("ErrChannelAuth"));
    return;
  }

  // Native C2S 6 (PROTOCOL_SPEC §6.1). Exactly one of these two layouts is accepted; anything else is rejected:
  //   A (`sub_5D893D`): per entry [str charId, u32 charSn, u32 field7], footer u8 state, u32 file checksum,
  //     u32 memory checksum (9 bytes). The checksums are integrity metadata, not an auth token.
  //   B (`sub_5D8A3F`): per entry [str charId, u32 charSn], footer u8 (1 byte).
  // `sub_5D8879` (no footer) has no direct caller in CA.exe and is not accepted. `field7` is opaque and never used.
  const mark = r.mark();
  let entries = readChannelEnterEntries(r, cnt, true);
  if (entries !== null && r.hasExactly(9)) {
    r.skip(9);
  } else {
    r.reset(mark);
    entries = readChannelEnterEntries(r, cnt, false);
    if (entries === null || !r.hasExactly(1)) {
      session.sendPacket(buildS2C32ChannelError("ErrChannelAuth"));
      return;
    }
    r.skip(1);
  }

  const primaryEntry = entries[0]!;
  const primaryBySn = primaryEntry.charSn > 0 ? rt.ctx.store.getCharacterBySn(primaryEntry.charSn) : null;
  const primaryById = primaryEntry.charId ? rt.ctx.store.getCharacterByCharId(primaryEntry.charId) : null;
  if (!primaryBySn || !primaryById || primaryBySn.sn !== primaryById.sn) {
    session.sendPacket(buildS2C32ChannelError("ErrChannelAuth"));
    return;
  }

  // No value in the examined C2S 6 layouts has been verified as an auth ticket.
  // A new socket requires a recent one-use C2S 5 ticket for this SN/IP. A channel session
  // that already completed channel entry may only re-enter with its own active character(s).
  const priorAccount = session.account;
  const priorLocalSns = new Set(session.localChars.map((c) => c.sn));
  const isSameSessionReentry =
    priorAccount !== null &&
    !session.channelEntryRevoked &&
    session.stage !== STAGE_ID.SELECT_SERVER &&
    session.activeChar?.sn === primaryBySn.sn &&
    primaryBySn.account_id === priorAccount.id &&
    priorLocalSns.has(primaryBySn.sn) &&
    entries.every((entry) => {
      const bySn = entry.charSn > 0 ? rt.ctx.store.getCharacterBySn(entry.charSn) : null;
      const byId = entry.charId ? rt.ctx.store.getCharacterByCharId(entry.charId) : null;
      return bySn !== null && byId !== null && bySn.sn === byId.sn && priorLocalSns.has(bySn.sn);
    });
  const tok = rt.consumePendingChannelToken(primaryBySn.sn, session.remoteIp);
  const useExistingSession = tok === undefined && isSameSessionReentry;
  const authAccountId = tok?.accountId ?? (useExistingSession ? priorAccount?.id : undefined);
  const authorizedSn = tok?.charSn ?? (useExistingSession ? primaryBySn.sn : undefined);
  const ch = authorizedSn !== undefined ? rt.ctx.store.getCharacterBySn(authorizedSn) : null;
  const acc = authAccountId !== undefined ? rt.ctx.store.getAccountById(authAccountId) : null;
  const tokAllowedSns = tok
    ? new Set(tok.authorizedCharSns ?? [tok.charSn])
    : useExistingSession
      ? priorLocalSns
      : new Set<number>();

  if (
    (!tok && !useExistingSession) ||
    (tok !== undefined && tok.charSn !== primaryBySn.sn) ||
    !tokAllowedSns.has(primaryBySn.sn) ||
    !ch ||
    ch.sn !== primaryBySn.sn ||
    (tok !== undefined && ch.account_id !== tok.accountId) ||
    !acc ||
    acc.banned_until > Date.now()
  ) {
    session.sendPacket(buildS2C32ChannelError("ErrChannelAuth"));
    return;
  }

  const nextAccount = toSessionAccount(acc);
  const nextCharacters = rt.ctx.store.getCharactersByAccount(acc.id);
  const nextChannelType = tok?.channelType ?? (useExistingSession ? session.channelType : rt.ctx.config.channelType);
  const configuredChannels = resolveChannelEntries(rt.ctx.config);
  const ticketChannelEntryIndex = tok?.channelEntryIndex;
  const fallbackChannelEntryIndex = configuredChannels.findIndex((entry) => entry.chType === nextChannelType);
  let nextChannelEntryIndex: number | null = null;
  if (
    ticketChannelEntryIndex !== undefined &&
    configuredChannels[ticketChannelEntryIndex]?.chType === nextChannelType
  ) {
    nextChannelEntryIndex = ticketChannelEntryIndex;
  } else if (useExistingSession && session.channelEntryIndex !== null) {
    nextChannelEntryIndex = session.channelEntryIndex;
  } else if (fallbackChannelEntryIndex >= 0) {
    nextChannelEntryIndex = fallbackChannelEntryIndex;
  }

  const nowMs = Date.now();
  const localList = entries
    .map((e) => {
      const bySn = e.charSn > 0 ? rt.ctx.store.getCharacterBySn(e.charSn) : null;
      const byId = e.charId ? rt.ctx.store.getCharacterByCharId(e.charId) : null;
      if (!bySn || !byId || bySn.sn !== byId.sn || !tokAllowedSns.has(bySn.sn)) return null;
      const crossAcc = rt.ctx.store.getAccountById(bySn.account_id);
      if (!crossAcc || crossAcc.banned_until > nowMs) return null;
      return bySn;
    })
    .filter((c): c is NonNullable<typeof c> => c !== null);
  const seenCharSn = new Set(nextCharacters.map((c) => c.sn));
  const uniqueLocalList: CharacterRow[] = [];
  const seenLocalSn = new Set<number>();
  for (const lc of localList) {
    if (!seenLocalSn.has(lc.sn)) {
      seenLocalSn.add(lc.sn);
      uniqueLocalList.push(lc);
    }
    if (!seenCharSn.has(lc.sn)) {
      seenCharSn.add(lc.sn);
      nextCharacters.push(lc);
    }
  }
  const nextLocalChars = uniqueLocalList.length > 0 ? uniqueLocalList : [ch];
  if (nextChannelEntryIndex !== null) {
    const channel = configuredChannels[nextChannelEntryIndex];
    if (channel) {
      const enteringCharSns = new Set(nextLocalChars.map((character) => character.sn));
      const excludedSessions = getChannelReplacementSessionIds(rt, nextChannelEntryIndex, enteringCharSns, session.id);
      if (rt.ctx.getActiveChannelCount(nextChannelEntryIndex, excludedSessions) >= channel.maxUsers) {
        // C2S 5 checked before redirect; this second check closes the concurrent-ticket race without changing socket state.
        session.sendPacket(buildS2C32ChannelError("ErrChannelAuth"));
        return;
      }
    }
  }

  session.account = nextAccount;
  session.characters = nextCharacters;
  session.channelType = nextChannelType;
  session.channelEntryIndex = nextChannelEntryIndex;
  rt.clearPendingSocialRequests(session);
  if (session.exchange) rt.cleanupExchange(session, EXCHANGE_ACTION.LEAVE_11);
  if (session.roomSn !== null) rt.ctx.rooms.leaveRoom(session, SLOT_LEAVE_REASON.LEFT);
  session.localChars = nextLocalChars;
  session.activeChar = session.localChars[0]!;
  session.channelEntryRevoked = false;
  session.channelResumeAllowed = true;
  session.stage = STAGE_ID.LOBBY;

  // Evict stale channel sessions already holding any of the entering characters
  const enteringCharSns = new Set(session.localChars.map((c) => c.sn));
  for (const peer of Array.from(rt.ctx.getAllSessions())) {
    if (peer.closed || peer.id === session.id || peer.role !== "channel") continue;
    const overlaps =
      (peer.activeChar !== null && enteringCharSns.has(peer.activeChar.sn)) ||
      peer.localChars.some((c) => enteringCharSns.has(c.sn));
    if (!overlaps) continue;
    if (peer.exchange) rt.cleanupExchange(peer, EXCHANGE_ACTION.LEAVE_11);
    if (peer.roomSn !== null) rt.ctx.rooms.leaveRoom(peer, SLOT_LEAVE_REASON.LEFT);
    peer.sendPacket(buildS2C17ForceDisconnect());
    peer.close();
  }

  session.sendPacket(buildS2C19EnterSuccess(session.localChars, acc));
  if ((acc.auth_flag & AUTH_FLAG_MASK.GM) !== 0) {
    session.sendPacket(buildS2C50PermissionTable());
  }
  session.sendPacket(buildS2C13EnterLobby(0));
  session.sendPacket(buildS2C207ChannelMode(0, smartStreamVersion(rt.ctx.smartData.dynmapinfo)));
  // Populate `CUserItemMan` (`dword_929C70`) BEFORE `S2C 194` (`sub_595272`) and `S2C 263`/`193` (`sub_593FF6`)
  rt.sendItemTemplates(session);
  session.sendPacket(buildS2C194Inventory(session.localChars.map((c) => rt.ctx.store.getInventory(c.sn))));

  const stockCrc = smartStreamVersion(rt.ctx.smartData.fxstock);
  session.sendPacket(buildS2C263ShopMode(rt.ctx.config.singleServerShopMode, stockCrc));
  session.sendPacket(buildS2C261LobbySync(1));
  session.sendPacket(buildS2C237CharStatMod([]));
  rt.pushCoupleSync(session);
  rt.pushGuildSync(session);
  const ports = rt.ctx.getPortInfo();
  session.sendPacket(
    buildS2C20GuildIconServers([{ ipNet: ipv4ToUint32Net(rt.ctx.config.publicIp), port: ports.guildIconPort }]),
  );
  for (let slotIdx = 0; slotIdx < session.localChars.length; slotIdx++) {
    const quests = rt.ctx.store.getQuests(session.localChars[slotIdx]!.sn, 0);
    session.sendPacket(buildS2C248QuestSync(slotIdx, quests[0]?.quest_id ?? 1, quests));
  }
  if (session.localChars.some((c) => rt.ctx.store.getMemos(c.char_id).some((m) => m.is_read === 0))) {
    session.sendPacket(buildS2C246NewMailFlag(true));
  }
  rt.ctx.rooms.syncLobbyListTo(session);
}

export function handleAuthPacket(rt: RouterRuntime, session: ClientSession, op: number, r: PacketReader): boolean {
  switch (op) {
    case C2S_OP.BOOT_RESOURCE_CRC_CHECK:
      handleBootSync(rt, session, r);
      return true;

    case C2S_OP.LOGIN_REQUEST:
      handleLoginAuth(rt, session, r, true);
      return true;

    case C2S_OP.CHANNEL_REAUTH_CREDENTIALS:
      // Native builder `sub_5D8494` (C2S 31) writes only `u8 cnt` + encrypted credentials; it has no recovered caller
      // (OPEN_ITEMS 3.10). The body must therefore end right after the credentials; the C2S 2 tail is not accepted.
      handleLoginAuth(rt, session, r, false);
      return true;

    case C2S_OP.WEB_TOKEN_LOGIN:
      handleWebTokenLogin(rt, session, r);
      return true;

    case C2S_OP.CHECK_CHAR_ID_AVAILABILITY: {
      if (!canUseRegistrationFlow(session)) return true;
      // Native senders (C2S 3: CA.exe 00496AA6 writes `str u8`, 00498367 writes `str`): one str, then an optional u8.
      const nickRaw = r.tryStr();
      if (nickRaw === null || (r.remaining !== 0 && r.remaining !== 1)) return true;
      const nick = nickRaw.trim();
      const slotIdx = r.remaining === 1 ? r.u8() : 0;
      if (!rt.ctx.config.registrationEnabled || !nick) {
        session.sendPacket(PacketWriter.base(S2C_OP.CHECK_ID_RESULT).u8(CHECK_ID_RESULT.IN_CHECKING).u8(slotIdx));
        return true;
      }
      const exists =
        rt.ctx.store.getAccountByUsername(nick) !== null || rt.ctx.store.getCharacterByCharId(nick) !== null;
      session.sendPacket(
        PacketWriter.base(S2C_OP.CHECK_ID_RESULT)
          .u8(exists ? CHECK_ID_RESULT.ALREADY_EXISTS : CHECK_ID_RESULT.AVAILABLE)
          .u8(slotIdx),
      );
      return true;
    }

    case C2S_OP.CREATE_ACCOUNT_REQUEST: {
      if (!canUseRegistrationFlow(session)) return true;
      const req = parseCreateAccountRequest(r);
      if (!req) return true;
      registerAccount(rt, session, req.loginId, req.password, req.nick, req.gender, req.recovery);
      return true;
    }

    case C2S_OP.CHECK_REGISTER_ID_OR_PT_ID: {
      if (!canUseRegistrationFlow(session) || r.remaining < 3) return true;
      const slotIdx = r.u8();
      const nick = r.str().trim();
      if (!rt.ctx.config.registrationEnabled || !nick) {
        session.sendPacket(
          PacketWriter.base(S2C_OP.CHECK_ID_RESULT).u8(CHECK_ID_RESULT.IN_CHECKING).u8(slotIdx),
        );
        return true;
      }
      const exists =
        (slotIdx === REGISTER_CHECK_SLOT.CHAR_ID || slotIdx === REGISTER_CHECK_SLOT.PT_ID) &&
        (rt.ctx.store.getAccountByUsername(nick) !== null || rt.ctx.store.getCharacterByCharId(nick) !== null);
      session.sendPacket(
        PacketWriter.base(S2C_OP.CHECK_ID_RESULT)
          .u8(exists ? CHECK_ID_RESULT.ALREADY_EXISTS : CHECK_ID_RESULT.AVAILABLE)
          .u8(slotIdx),
      );
      return true;
    }

    case C2S_OP.REGISTER_ACCOUNT_AND_PT_ID: {
      // Native sender (C2S 35, CA.exe 0049AB07, linear, no branch): str×5, u8, str×2. Any other length is dropped
      // before any side effect. The u8 is a state-derived flag in the native code (`this+1780 == 4`); it is still read
      // as `gender` here, which is unproven (OPEN_ITEMS).
      if (!canUseRegistrationFlow(session)) return true;
      const f0 = r.tryStr();
      const f1 = f0 === null ? null : r.tryStr();
      const f2 = f1 === null ? null : r.tryStr();
      const f3 = f2 === null ? null : r.tryStr();
      const f4 = f3 === null ? null : r.tryStr();
      if (f0 === null || f1 === null || f2 === null || f3 === null || f4 === null || r.remaining < 1) return true;
      const gender = r.u8();
      const t0 = r.tryStr();
      const t1 = t0 === null ? null : r.tryStr();
      if (t0 === null || t1 === null || !r.hasExactly(0)) return true;
      const loginId = f0.trim();
      const password = f1;
      const ptId = f2.trim();
      const nick = ptId || f3.trim() || f4.trim() || loginId;
      registerAccount(rt, session, loginId, password, nick, gender, { ssn: f3, email: f4 });
      return true;
    }

    case C2S_OP.REGISTER_PT_ID: {
      if (!canUseRegistrationFlow(session)) return true;
      // Native sender (C2S 36, CA.exe 0049B6E4): exactly `str password, str ptId, u8 gender`. Any other length is
      // dropped before any side effect (round 40 decision: strict).
      const password = r.tryStr();
      const ptIdRaw = password === null ? null : r.tryStr();
      if (password === null || ptIdRaw === null || r.remaining !== 1) return true;
      const ptId = ptIdRaw.trim();
      const gender = r.u8();
      registerAccount(rt, session, ptId, password, ptId, gender);
      return true;
    }

    case C2S_OP.SELECT_CHANNEL_SERVER:
      handleSelectChannel(rt, session, r);
      return true;

    case C2S_OP.ENTER_CHANNEL_AUTH:
      handleChannelEnter(rt, session, r);
      return true;

    case C2S_OP.CLIENT_DIAGNOSTIC_LOG: {
      // Native sender (C2S 7, CA.exe sites 005A885A / 005D090B) writes exactly one str and nothing else.
      // It carries no severity byte, so the stored severity is the constant 0.
      const text = r.str();
      if (r.remaining !== 0) return true;
      rt.ctx.rooms.addIntegrityWarning({
        atMs: Date.now(),
        username: session.account?.username ?? "",
        charId: session.activeChar?.char_id ?? "",
        severity: 0,
        message: text.slice(0, 256) || "CLIENT_DIAG",
      });
      return true;
    }

    case C2S_OP.CRASH_DUMP_CHUNK_UPLOAD: {
      // Native senders (CA.exe.c `sub_5D06FA` L419482 and `sub_5D137C` L420066, both `possible_ctor_or_dtor_2(v, 8)`):
      //   mode 1, file chunk: u8 1, u32 n, raw[n] with n <= 0x3E80; the client resumes from the S2C 9 offset it receives.
      //   mode 0, announce:   u8 0, u32 total (no data).
      // Only the n data bytes advance the cumulative offset. Any other shape is dropped without an ACK or side effect.
      if (r.remaining < 5) return true;
      const mode = r.u8();
      const declared = r.u32();
      let chunkLen: number;
      if (mode === 1) {
        if (declared > MAX_CRASH_DUMP_CHUNK_BYTES || r.remaining !== declared) return true;
        chunkLen = declared;
      } else if (mode === 0) {
        if (r.remaining !== 0) return true;
        chunkLen = 0;
      } else {
        return true;
      }
      const nextOffset = session.crashDumpBytes + chunkLen;
      if (!Number.isSafeInteger(nextOffset) || nextOffset > MAX_CRASH_DUMP_ACK_OFFSET) {
        // S2C 9 cannot represent a wrapped offset; close instead of acknowledging an ambiguous position.
        session.close();
        return true;
      }
      if (chunkLen > 0) r.skip(chunkLen);
      session.crashDumpBytes = nextOffset;
      session.sendPacket(buildS2C9CrashDumpAck(session.crashDumpBytes));
      return true;
    }

    case C2S_OP.ACCOUNT_DATA_ACK:
      session.accountAckReceived = true;
      return true;

    case C2S_OP.CLIENT_SETTINGS_SYNC:
      if (r.remaining >= 4) session.clientSettingsMask = r.u32();
      else if (r.remaining >= 1) session.clientSettingsMask = r.u8();
      return true;

    case C2S_OP.RECOVER_PASSWORD_QUERY: {
      session.pendingForceLogin = null;
      const canRecover =
        rt.ctx.config.passwordRecoveryEnabled &&
        session.role === "login" && session.stage === STAGE_ID.LOGIN && session.account === null;
      // Native sender (C2S 46, 00495C32 L135215-L135250) always writes three strs (the second is CMD5-encrypted
      // only under sub_5CDBF2(64)). Any other payload is rejected as a whole packet; the former empty defaults were not native.
      const loginId = r.tryStr();
      const ssn = loginId === null ? null : r.tryStr();
      const email = ssn === null ? null : r.tryStr();
      if (loginId === null || ssn === null || email === null || !r.hasExactly(0)) return true;
      const now = Date.now();
      const ipAllowed = rt.allowRateLimitedAction(
        `password-recovery:ip:${session.remoteIp}`,
        rt.ctx.config.rateLimits.passwordRecoveryPerIp,
        rt.ctx.config.rateLimitWindows.authWindowMs,
        now,
      );
      const userKey = loginId.trim().toLowerCase().slice(0, 64);
      // Once the source IP is blocked, do not allocate a fresh bucket for each attacker-chosen username.
      const userAllowed = ipAllowed && rt.allowRateLimitedAction(
        `password-recovery:user:${userKey}`,
        rt.ctx.config.rateLimits.passwordRecoveryPerUser,
        rt.ctx.config.rateLimitWindows.authWindowMs,
        now,
      );
      const res =
        canRecover && ipAllowed && userAllowed
          ? rt.ctx.store.recoverAccountPassword(loginId, ssn, email)
          : { status: PASSWORD_RECOVERY_RESULT.FAILED };
      if (res.status === PASSWORD_RECOVERY_RESULT.OK) {
        rt.revokeTokensForAccount(res.accountId);
        forceLogoutAccountSessions(rt, res.accountId, res.username);
      }
      session.sendPacket(
        res.status === PASSWORD_RECOVERY_RESULT.OK
          ? buildS2C61PasswordRecovery(res.status, res.username, res.password)
          : buildS2C61PasswordRecovery(res.status),
      );
      return true;
    }

    case C2S_OP.LEAVE_CHANNEL_TO_SELECT_SERVER: {
      rt.clearPendingSocialRequests(session);
      if (session.exchange !== null) rt.cleanupExchange(session);
      if (session.roomSn !== null) rt.ctx.rooms.leaveRoom(session, 0);
      if (session.role === "channel") {
        session.channelEntryRevoked = true;
        session.stage = STAGE_ID.SELECT_SERVER;
      }
      return true;
    }

    case C2S_OP.CLIENT_CHECKSUM_REPORT: {
      // Native sender (C2S 9) writes exactly one u32 at all four send sites.
      if (r.remaining !== 4) return true;
      const clientCrc = r.u32();
      const serverCrc = smartStreamVersion(rt.ctx.smartData.channelList);
      const changed = serverCrc !== 0 && clientCrc !== serverCrc;
      session.sendPacket(buildS2C10ChannelList(changed, rt.ctx.smartData.channelList));
      session.sendPacket(buildS2C12ChannelUsers(getChannelCounts(rt)));
      session.sendPacket(buildS2C11LoginNotice("", 0, 0, 0));
      return true;
    }

    case C2S_OP.FORCE_KICK_DUPLICATE_LOGIN: {
      if (!canStartCredentialAuth(session)) return true;
      const pending = session.pendingForceLogin;
      if (!pending) return true;
      // Consume first, including on expiry/revalidation failure, so this grant can never be replayed.
      session.pendingForceLogin = null;
      const auth = resolvePendingForceLogin(rt, pending);
      if (!auth.ok) {
        session.sendPacket(buildS2C4LoginFailure(auth.code, auth.bannedUntil ?? 0));
        return true;
      }

      const dupAccountIds = new Set<number>([auth.primary.account.id]);
      if (auth.secondary) dupAccountIds.add(auth.secondary.account.id);
      for (const dup of findDuplicateSessions(rt, dupAccountIds, session.id, pending.primaryUsername)) {
        dup.sendPacket(buildS2C17ForceDisconnect());
        dup.close();
      }
      finishAuthenticatedLogin(rt, session, auth.primary, pending.cnt, auth.secondary);
      return true;
    }

    case C2S_OP.KEEPALIVE_PING: {
      // Native sender (C2S 14) writes exactly two u32 values.
      if (r.remaining !== 8) return true;
      session.lastKeepaliveAtMs = Date.now();
      const t = r.u32();
      const seq = r.u32();
      session.sendPacket(buildS2C18Keepalive(t, seq));
      return true;
    }

    case C2S_OP.REFRESH_CHANNEL_POPULATION:
      session.sendPacket(buildS2C12ChannelUsers(getChannelCounts(rt)));
      return true;

    case C2S_OP.FETCH_GUILD_ICON_VIA_ICON_SOCKET:
    case C2S_OP.FETCH_GUILD_ICON_PRIMARY: {
      if (r.remaining < 6) return true;
      const guildId = r.u32();
      const reqVer = r.u16();
      const guild = rt.ctx.store.getGuild(guildId);
      // An unknown guild gets the deterministic built-in icon. Echo the client's version: CA.exe `sub_59D0D4`
      // sends an extra C2S 28 only when the received version is newer than its cache, so a rewritten 0 -> 1 costs a round trip.
      const iconVer = guild ? guild.icon_ver : reqVer;
      const blob = guild?.icon_blob && guild.icon_blob.length > 0 ? guild.icon_blob : buildGuildIconI16(guildId);
      session.sendPacket(buildS2C33GuildIconData(guildId, iconVer, blob));
      return true;
    }

    case C2S_OP.CHANGE_PASSWORD: {
      if (!session.account) {
        session.sendPacket(buildS2C34PasswordChange(PASSWORD_CHANGE_RESULT.FAIL));
        return true;
      }
      const oldPw = r.str();
      const newPw = r.str();
      const accountId = session.account.id;
      const now = Date.now();
      const ipAllowed = rt.allowRateLimitedAction(
        `password-change:ip:${session.remoteIp}`,
        rt.ctx.config.rateLimits.passwordChangePerIp,
        rt.ctx.config.rateLimitWindows.authWindowMs,
        now,
      );
      const accountAllowed =
        ipAllowed &&
        rt.allowRateLimitedAction(
          `password-change:account-ip:${accountId}:${session.remoteIp}`,
          rt.ctx.config.rateLimits.passwordChangePerAccountIp,
          rt.ctx.config.rateLimitWindows.authWindowMs,
          now,
        );
      const ok =
        ipAllowed &&
        accountAllowed &&
        oldPw.length <= MAX_PASSWORD_CHARS &&
        newPw.length > 0 &&
        newPw.length <= MAX_PASSWORD_CHARS &&
        rt.ctx.store.changePassword(accountId, oldPw, newPw);
      if (ok) {
        const freshAccount = rt.ctx.store.getAccountById(accountId);
        if (freshAccount) session.account = toSessionAccount(freshAccount);
        rt.revokeTokensForAccount(accountId);
      }
      session.sendPacket(buildS2C34PasswordChange(ok ? PASSWORD_CHANGE_RESULT.OK : PASSWORD_CHANGE_RESULT.FAIL));
      if (session.roomSn !== null) {
        session.sendPacket(buildS2C231RoomPasswordChanged(ok));
      }
      return true;
    }

    case C2S_OP.STAGE_TRANSITION_REQUEST: {
      // Native sender (C2S 37, CA.exe sub_529AFB) writes exactly u8 + u32 (the u32 is always 0).
      if (r.remaining !== 5) return true;
      const arg = r.u8();
      r.u32();
      if (arg === STAGE_TRANSITION_TARGET.DEDICATED_SHOP_DEFAULT || arg === STAGE_TRANSITION_TARGET.SHOP) {
        session.pendingShopExit = false;
        if (!session.account || !session.activeChar || !rt.canEnterShop(session)) {
          traceShop(
            session,
            `C2S 37 arg=${arg} denied: account=${session.account ? 1 : 0} activeChar=${session.activeChar ? 1 : 0} canEnterShop=${session.account && session.activeChar ? (rt.canEnterShop(session) ? 1 : 0) : 0} stage=${session.stage} -> S2C 48 ok=0`,
          );
          session.sendPacket(buildS2C48ShopRedirect(false, 0, 0, 0));
          return true;
        }
        if (rt.ctx.config.singleServerShopMode) {
          traceShop(session, `C2S 37 arg=${arg} single-server mode -> S2C 261(1)`);
          session.sendPacket(buildS2C261LobbySync(1));
        } else {
          const shopToken = rt.issueToken(
            session.account.id,
            session.activeChar.sn,
            "shop",
            session.remoteIp,
            session.localChars.map((c) => c.sn),
            session.channelType,
            session.channelEntryIndex ?? undefined,
          );
          const ports = rt.ctx.getPortInfo();
          traceShop(
            session,
            `C2S 37 arg=${arg} separate-shop mode -> S2C 48 ok=1 publicIp=${rt.ctx.config.publicIp} shopPort=${ports.shopPort} (ticket issued, value not logged)`,
          );
          session.sendPacket(
            buildS2C48ShopRedirect(true, shopToken, ipv4ToUint32(rt.ctx.config.publicIp), ports.shopPort),
          );
        }
        return true;
      }
      rt.redirectToStage(session, toStageId(arg));
      return true;
    }

    case C2S_OP.REQUEST_PERMISSION_TABLE:
      session.sendPacket(buildS2C50PermissionTable());
      return true;

    case C2S_OP.CHECK_SSN: {
      // Native sender (C2S 47, CA.exe sub_493A3F) writes exactly two str values.
      const realNameRaw = r.tryStr();
      const ssnRaw = realNameRaw === null ? null : r.tryStr();
      if (realNameRaw === null || ssnRaw === null || r.remaining !== 0) return true;
      const realName = realNameRaw.trim();
      const ssn = ssnRaw.trim();
      const account = session.account;
      const storedSsn = account ? (rt.ctx.store.getAccountSsn(account.id) ?? "").trim() : "";
      const now = Date.now();
      const ipAllowed = rt.allowRateLimitedAction(
        `ssn-check:ip:${session.remoteIp}`,
        rt.ctx.config.rateLimits.ssnCheckPerIp,
        rt.ctx.config.rateLimitWindows.authWindowMs,
        now,
      );
      const accountAllowed = account
        ? rt.allowRateLimitedAction(
            `ssn-check:account:${account.id}`,
            rt.ctx.config.rateLimits.ssnCheckPerAccount,
            rt.ctx.config.rateLimitWindows.authWindowMs,
            now,
          )
        : false;
      // Account data has no trusted, verified legal-name field: this only confirms the exact
      // registered SSN and requires a non-empty name for wire completeness; it does not verify that name.
      // Accounts without a registered SSN fail closed. Charge failed as well as successful attempts.
      const ok =
        ipAllowed &&
        accountAllowed &&
        realName.length > 0 &&
        ssn.length > 0 &&
        storedSsn.length > 0 &&
        storedSsn === ssn;
      session.sendPacket(buildS2C62SsnResult(ok ? SSN_CHECK_RESULT.OK : SSN_CHECK_RESULT.ERROR_CHECK_SSN));
      return true;
    }

    default:
      return false;
  }
}
