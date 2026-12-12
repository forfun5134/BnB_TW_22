import {
  accountRestrictionUntilMs,
  MAX_MEMO_BODY_CP950_BYTES,
  type CharacterRow,
} from "../../db/store.ts";
import {
  AUTH_FLAG_MASK,
  C2S_OP,
  COUPLE_REPLY_ACTION,
  COUPLE_RESULT_CODE,
  EXCHANGE_ACTION,
  EXCHANGE_EVENT,
  EXCHANGE_INVITE_REQ,
  EXCHANGE_INVITE_RESP,
  EXCHANGE_UI_STATE,
  FIND_USER_ROOM_NUM,
  FIND_USER_SERVER_KIND,
  ITEM_PART_SLOT,
  MEMO_ACK_CODE,
  REPORT_ACTION_CODE,
  ROOM_MODE,
  STAGE_ID,
} from "../../protocol/opcodes.ts";
import { MAX_LOCAL_CHARS_PER_SESSION } from "../../limits.ts";
import { encodeCP950 } from "../../protocol/cp950.ts";
import { type PacketReader, readSystemTime } from "../../protocol/packet.ts";
import { smartStreamVersion } from "../../protocol/smartstream.ts";
import {
  buildCharacterAccessory,
  buildS2C17ForceDisconnect,
  buildS2C49System,
  buildS2C65GuildIconMeta,
  buildS2C70UserInfo,
  buildS2C71FindUserResult,
  buildS2C73ExchangeInvite,
  buildS2C99StageRedirect,
  buildS2C102SlotJoin,
  buildS2C126ExchangeReset,
  buildS2C127ExchangeState,
  buildS2C128ExchangeContainer,
  EXCHANGE_SIDE_CAPACITY,
  buildS2C129ExchangeEquipList,
  buildS2C185UserRestrict,
  buildS2C198CashUpdate,
  buildS2C220UserAvatar,
  buildS2C221CoupleAvatar,
  buildS2C222CoupleMsg,
  buildS2C224MyPageResult,
  buildS2C242MemoAck,
  buildS2C243MemoList,
  buildS2C244MemoDeleteAck,
  buildS2C245MemoDeleteAck,
  buildS2C246NewMailFlag,
  buildS2C248QuestSync,
  buildS2C251CoupleProposal,
  buildS2C252CoupleResult,
  buildS2C254CoupleDivorce,
} from "../packets.ts";
import type { ClientSession } from "../session.ts";
import type { ExchangeOfferItem } from "../types.ts";
import type { RouterRuntime } from "./context.ts";

// C2S 105 writes a durable report row and may invoke GM moderation actions. These are server-side
// resource limits, not CA.exe protocol limits; keep ordinary reports usable while preventing one
// account or source from creating unbounded writes in a short burst.
// Server policy: ephemeral social requests must not remain actionable indefinitely.
// CA.exe CQuestWnd exposes selectors for button IDs 1003..1022 (0..19).
const MAX_CA_QUEST_SELECTOR = 19;

type AuthenticatedSocialSession = ClientSession & {
  account: NonNullable<ClientSession["account"]>;
  activeChar: CharacterRow;
};

/**
 * Social writes belong to an entered character connection, not merely a credential-authenticated
 * login socket. A dedicated Shop socket is accepted only after its C2S 38 ticket was consumed.
 */
function canUseCharacterSocialActions(session: ClientSession): session is AuthenticatedSocialSession {
  if (!session.account || !session.activeChar) return false;
  if (session.role === "channel") {
    return (
      !session.channelEntryRevoked &&
      session.channelEntryIndex !== null &&
      session.stage !== STAGE_ID.BOOT &&
      session.stage !== STAGE_ID.LOGIN &&
      session.stage !== STAGE_ID.CREDIT &&
      session.stage !== STAGE_ID.SELECT_SERVER
    );
  }
  return session.role === "shop" && session.stage === STAGE_ID.SHOP && session.inShop;
}

/** C2S 73 is also sent by CSelectServerStage; permit that one login-stage client path explicitly. */
function canUpdateLocalCharTypes(session: ClientSession): session is AuthenticatedSocialSession {
  if (!session.account || !session.activeChar) return false;
  if (session.role === "login") return session.stage === STAGE_ID.SELECT_SERVER;
  if (session.role === "shop") return session.stage === STAGE_ID.SHOP && session.inShop;
  if (session.role !== "channel" || session.channelEntryIndex === null) return false;
  if (session.channelEntryRevoked) return session.stage === STAGE_ID.SELECT_SERVER;
  return (
    session.stage === STAGE_ID.SELECT_SERVER ||
    session.stage === STAGE_ID.LOBBY ||
    session.stage === STAGE_ID.PREPARE ||
    session.stage === STAGE_ID.PREPARE_PRACTICE ||
    (session.stage === STAGE_ID.SHOP && session.inShop)
  );
}

function buildFanfareArgs(rt: RouterRuntime, charSn: number) {
  const inv = rt.ctx.store.getInventory(charSn);
  const equips = inv
    .filter((i) => i.equipped !== 0 && i.part_slot >= 0 && i.part_slot <= ITEM_PART_SLOT.MAX_EQUIP_PART_SLOT)
    .map((i) => ({ partSlot: i.part_slot, itemId: i.item_id }));
  const effectItem = inv.find((i) => i.equipped !== 0 && i.slot_type === 6);
  return { equips, effectItemId: effectItem?.item_id ?? 0 };
}

function canViewPrivateCharacterProfile(session: ClientSession, target: CharacterRow): boolean {
  return session.activeChars.some((char) => char.sn === target.sn) || (target.profile_public ?? 1) === 1;
}

function buildUserInfoCoupleArg(rt: RouterRuntime, ch: CharacterRow) {
  const cpl = rt.ctx.store.getCouple(ch.sn);
  if (!cpl) return null;
  return {
    ringLevel: cpl.ring_level,
    partnerCharId: cpl.partner_char_id,
    anniversaryDays: Math.floor(Math.max(0, Date.now() - cpl.created_at) / 86_400_000),
    bio: cpl.bio,
    message: cpl.message,
  };
}

function startExchangeSession(rt: RouterRuntime, initiator: ClientSession, acceptor: ClientSession): void {
  if (
    initiator.role !== "channel" ||
    acceptor.role !== "channel" ||
    !canUseCharacterSocialActions(initiator) ||
    !canUseCharacterSocialActions(acceptor) ||
    initiator.channelEntryIndex !== acceptor.channelEntryIndex
  ) {
    return;
  }
  if (initiator.exchange) rt.cleanupExchange(initiator, EXCHANGE_ACTION.LEAVE_11);
  if (acceptor.exchange) rt.cleanupExchange(acceptor, EXCHANGE_ACTION.LEAVE_11);

  const chA = initiator.activeChar;
  const chB = acceptor.activeChar;
  initiator.exchange = {
    partnerSessionId: acceptor.id,
    partnerCharSn: chB.sn,
    partnerCharId: chB.char_id,
    mySlot: 0,
    locked: false,
    confirmed: false,
    offerLucci: 0,
    offerItems: [],
  };
  acceptor.exchange = {
    partnerSessionId: initiator.id,
    partnerCharSn: chA.sn,
    partnerCharId: chA.char_id,
    mySlot: 1,
    locked: false,
    confirmed: false,
    offerLucci: 0,
    offerItems: [],
  };
  initiator.stage = STAGE_ID.EXCHANGE;
  acceptor.stage = STAGE_ID.EXCHANGE;

  const invA = rt.ctx.store.getInventory(chA.sn);
  const invB = rt.ctx.store.getInventory(chB.sn);
  const rawCplA = rt.ctx.store.getCouple(chA.sn);
  const rawCplB = rt.ctx.store.getCouple(chB.sn);
  const cplA = rawCplA ? { partnerNick: rawCplA.partner_nick, ringLevel: rawCplA.ring_level } : null;
  const cplB = rawCplB ? { partnerNick: rawCplB.partner_nick, ringLevel: rawCplB.ring_level } : null;

  for (const s of [initiator, acceptor]) {
    s.sendPacket(buildS2C99StageRedirect(STAGE_ID.EXCHANGE));
    s.sendPacket(
      buildS2C102SlotJoin(0, chA, { ready: false, charId: chA.char_type, colorId: chA.char_color, isHost: true }, true, cplA, invA),
    );
    s.sendPacket(
      buildS2C102SlotJoin(1, chB, { ready: false, charId: chB.char_type, colorId: chB.char_color, isHost: false }, true, cplB, invB),
    );
    s.sendPacket(
      buildS2C129ExchangeEquipList([buildCharacterAccessory(chA, invA), buildCharacterAccessory(chB, invB)]),
    );
    s.sendPacket(buildS2C126ExchangeReset(EXCHANGE_UI_STATE.TRADING));
  }
  initiator.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.JOINED, chB.char_id));
  acceptor.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.JOINED, chA.char_id));
}

function handleExchangeEnter(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if (!canUseCharacterSocialActions(session) || session.role !== "channel") return;
  // Native sender (C2S 101, CA.exe 0055B5B0): exactly one str. Other lengths are dropped.
  const targetId = r.tryStr();
  if (targetId === null || !r.hasExactly(0) || !targetId) return;
  if (session.exchange && session.exchange.partnerCharId === targetId) {
    const partner = rt.getSessionById(session.exchange.partnerSessionId);
    if (partner?.activeChar) {
      session.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.JOINED, partner.activeChar.char_id));
    }
    return;
  }
  if (
    session.localChars.length > 1 ||
    session.roomSn !== null ||
    session.exchange !== null ||
    session.stage === STAGE_ID.SHOP
  ) {
    session.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.LEAVED, targetId));
    return;
  }
  const partner = rt.findOnlineByChar(targetId, session.id);
  if (
    !partner ||
    !partner.activeChar ||
    partner.role !== "channel" ||
    partner.channelEntryIndex !== session.channelEntryIndex ||
    partner.localChars.length > 1 ||
    partner.roomSn !== null ||
    partner.exchange !== null ||
    partner.stage === STAGE_ID.SHOP
  ) {
    session.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.LEAVED, targetId));
    return;
  }
  startExchangeSession(rt, session, partner);
}

function handleExchangeAction(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  const ex = session.exchange;
  if (!ex || !session.activeChar || r.remaining < 1) return;
  const act = r.u8();
  const partner = rt.getSessionById(ex.partnerSessionId);
  if (!partner || !partner.exchange || !partner.activeChar) {
    rt.cleanupExchange(session, EXCHANGE_ACTION.LEAVE_11);
    return;
  }
  const pEx = partner.exchange;
  const myCharId = session.activeChar.char_id;

  // `act=1` (`ExUnlocked`) and `act=2` (`sub_55B374` Cancel in state 3/4 OR `sub_558278` `CExchangeDlg` NO in state 4)
  if (act === EXCHANGE_ACTION.UNLOCK || act === EXCHANGE_ACTION.CANCEL_CONFIRM_OR_UNLOCK) {
    ex.locked = false;
    ex.confirmed = false;
    ex.offerLucci = 0;
    ex.offerItems = [];
    pEx.locked = false;
    pEx.confirmed = false;
    pEx.offerLucci = 0;
    pEx.offerItems = [];
    session.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.EX_UNLOCKED, myCharId));
    partner.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.EX_UNLOCKED, myCharId));
    session.sendPacket(buildS2C126ExchangeReset(EXCHANGE_UI_STATE.TRADING));
    partner.sendPacket(buildS2C126ExchangeReset(EXCHANGE_UI_STATE.TRADING));
    return;
  }

  if (act === EXCHANGE_ACTION.LOCK_OFFER) {
    if (r.remaining < 5) {
      session.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.RESET_ON_ERROR));
      return;
    }
    const offerLucci = r.u32();
    const declaredCount = r.u8();
    if (declaredCount > EXCHANGE_SIDE_CAPACITY || r.remaining < declaredCount * 20) {
      session.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.RESET_ON_ERROR));
      return;
    }
    const offerItems: ExchangeOfferItem[] = [];
    for (let i = 0; i < declaredCount; i++) {
      const itemSn = r.u32();
      const expiresAtMs = readSystemTime(r);
      offerItems.push({ itemSn, expiresAtMs });
    }
    const ch = rt.ctx.store.getCharacterBySn(session.activeChar.sn);
    if (!ch || offerLucci > ch.lucci) {
      session.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.ILLEGAL_LUCCI));
      return;
    }
    const nowMs = Date.now();
    const seenOfferSns = new Set<number>();
    for (const it of offerItems) {
      const inv = rt.ctx.store.resolveInventoryItem(ch.sn, it.itemSn, false);
      if (!inv || seenOfferSns.has(inv.sn) || (inv.expires_at_ms > 0 && inv.expires_at_ms <= nowMs)) {
        session.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.RESET_ON_ERROR));
        return;
      }
      seenOfferSns.add(inv.sn);
      it.itemSn = inv.sn;
      if (it.expiresAtMs === 0) it.expiresAtMs = inv.expires_at_ms;
    }
    ex.offerLucci = offerLucci;
    ex.offerItems = offerItems;
    ex.locked = true;
    ex.confirmed = false;
    pEx.confirmed = false;

    partner.sendPacket(buildS2C128ExchangeContainer(ex.mySlot, ex.offerLucci, ex.offerItems));
    session.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.CONFIRM, myCharId));
    partner.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.CONFIRM, myCharId));
    if (ex.locked && pEx.locked) {
      session.sendPacket(buildS2C126ExchangeReset(EXCHANGE_UI_STATE.BOTH_LOCKED_CONFIRM));
      partner.sendPacket(buildS2C126ExchangeReset(EXCHANGE_UI_STATE.BOTH_LOCKED_CONFIRM));
    } else {
      session.sendPacket(buildS2C126ExchangeReset(EXCHANGE_UI_STATE.SELF_LOCKED));
    }
    return;
  }

  // `act=5` is native `CExchangeDlg` YES (`sub_558278` L308568); `4`/`8` retained for test/compat callers.
  if (act === 4 || act === EXCHANGE_ACTION.CONFIRM_EXCHANGE || act === 8) {
    ex.confirmed = true;
    session.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.EXCHANGE_PRESSED, myCharId));
    partner.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.EXCHANGE_PRESSED, myCharId));
    if (ex.confirmed && pEx.confirmed) {
      const slot0 = ex.mySlot === 0 ? { s: session, ex } : { s: partner, ex: pEx };
      const slot1 = ex.mySlot === 0 ? { s: partner, ex: pEx } : { s: session, ex };
      const xfer = rt.ctx.store.transferExchangeAssets(
        slot0.s.activeChar!.sn,
        slot0.ex.offerLucci,
        slot0.ex.offerItems.map((i) => i.itemSn),
        slot1.s.activeChar!.sn,
        slot1.ex.offerLucci,
        slot1.ex.offerItems.map((i) => i.itemSn),
      );
      if (!xfer.ok) {
        ex.locked = false;
        ex.confirmed = false;
        ex.offerLucci = 0;
        ex.offerItems = [];
        pEx.locked = false;
        pEx.confirmed = false;
        pEx.offerLucci = 0;
        pEx.offerItems = [];
        session.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.RESET_ON_ERROR));
        partner.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.RESET_ON_ERROR));
        session.sendPacket(buildS2C126ExchangeReset(EXCHANGE_UI_STATE.TRADING));
        partner.sendPacket(buildS2C126ExchangeReset(EXCHANGE_UI_STATE.TRADING));
        return;
      }
      const containers = [
        { lucci: slot0.ex.offerLucci, items: slot0.ex.offerItems },
        { lucci: slot1.ex.offerLucci, items: slot1.ex.offerItems },
      ];
      for (const side of [slot0.s, slot1.s]) {
        rt.refreshSessionCharState(side, side.activeChar!.sn);
        side.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.COMMIT_EXCHANGE, "", 0, 0, containers));
        side.sendPacket(buildS2C198CashUpdate(side.account?.cash ?? 0, 0));
        rt.sendSessionInventory(side);
      }
      ex.locked = false;
      ex.confirmed = false;
      ex.offerLucci = 0;
      ex.offerItems = [];
      pEx.locked = false;
      pEx.confirmed = false;
      pEx.offerLucci = 0;
      pEx.offerItems = [];
    } else {
      session.sendPacket(buildS2C126ExchangeReset(EXCHANGE_UI_STATE.WAIT_PARTNER_CONFIRM));
    }
    return;
  }

  if (act === EXCHANGE_ACTION.LEAVE_6 || act === EXCHANGE_ACTION.LEAVE_11) {
    rt.cleanupExchange(session, act);
    return;
  }

  if (act === EXCHANGE_ACTION.RESET_OFFER) {
    ex.locked = false;
    ex.confirmed = false;
    ex.offerLucci = 0;
    ex.offerItems = [];
    pEx.locked = false;
    pEx.confirmed = false;
    pEx.offerLucci = 0;
    pEx.offerItems = [];
    session.sendPacket(buildS2C126ExchangeReset(EXCHANGE_UI_STATE.TRADING));
    partner.sendPacket(buildS2C126ExchangeReset(EXCHANGE_UI_STATE.TRADING));
    session.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.RESET, myCharId));
    partner.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.RESET, myCharId));
  }
}

function handleMyPageOrGuildSave(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if (!canUseCharacterSocialActions(session)) return;
  // Native C2S 65 (CA.exe `CMyPageDialog::sub_5495CD`, the only sender) is exactly 10 fields:
  //   u8 localSlot, str passwordDialogValue, str realName, u8 gender, str intro, u8 publicFlag,
  //   str comment, u16 0, str coupleBio, u8 flag.
  // Guild creation is a second, non-native shape kept by decision: u8 localSlot, str name, str notice, nothing after.
  // Any other body is dropped before any side effect.
  if (r.remaining < 1) return;
  const localSlot = r.u8();
  const ch = session.localChars[localSlot];
  if (!ch) return;
  const firstStr = r.tryStr();
  if (firstStr === null) return;
  const secondStr = r.tryStr();
  if (secondStr === null) return;
  if (r.remaining === 0) {
    handleGuildCreate(rt, session, ch, firstStr, secondStr);
    return;
  }
  // The first two strings are the password-dialog value and the real name (see above); they are not authentication.
  if (r.remaining < 1) return;
  const gender = r.u8();
  const intro = r.tryStr();
  if (intro === null || r.remaining < 1) return;
  const publicFlag = r.u8();
  const comment = r.tryStr();
  if (comment === null || r.remaining < 2) return;
  r.u16();
  const coupleBio = r.tryStr();
  if (coupleBio === null || !r.hasExactly(1)) return;
  r.u8();
  const introText = intro.slice(0, 90);
  const commentText = comment.slice(0, 64);
  const coupleBioText = coupleBio.slice(0, 128);
  const updated = rt.ctx.store.updateCharacterProfile(ch.sn, {
    realName: secondStr.slice(0, 24),
    gender,
    intro: introText,
    comment: commentText,
    publicFlag,
  });
  if (updated) session.updateCachedChar(updated);
  if (coupleBioText.length > 0 && rt.ctx.store.getCouple(ch.sn)) {
    rt.ctx.store.updateCoupleBio(ch.sn, coupleBioText);
  }
  rt.syncAfterInventoryChange(session, ch.sn, false);
  session.sendPacket(
    buildS2C224MyPageResult(
      true,
      introText,
      smartStreamVersion(rt.ctx.smartData.fxstock),
      smartStreamVersion(rt.ctx.smartData.stringtable),
      smartStreamVersion(rt.ctx.smartData.packagemap),
    ),
  );
  rt.pushGuildSync(session);
}

function handleGuildCreate(
  rt: RouterRuntime,
  session: ClientSession,
  ch: { sn: number; char_id: string },
  firstStr: string,
  secondStr: string,
): void {
  const cleanGuildName = firstStr.trim().slice(0, 32);
  if (cleanGuildName.length > 0) {
    if (rt.ctx.store.getGuildByName(cleanGuildName)) {
      session.sendPacket(buildS2C49System(`公會名稱 [${cleanGuildName}] 已被使用`));
      return;
    }
    const guild = rt.ctx.store.createGuild(cleanGuildName);
    const noticeText = secondStr.trim().slice(0, 256);
    if (noticeText.length > 0) {
      rt.ctx.store.setGuildNotice(guild.id, noticeText, ch.char_id);
    }
    const updated = rt.ctx.store.setCharacterGuild(ch.sn, guild.id);
    if (updated) session.updateCachedChar(updated);
    rt.syncAfterInventoryChange(session, ch.sn, false);
    rt.pushGuildSync(session);
    session.sendPacket(buildS2C49System(`已建立並加入公會 [${guild.name}]`));
  }
}

function handleExchangeInvite(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if (!session.activeChar || r.remaining < 3) return;
  const mode = r.u8();
  const targetId = r.str();
  if (!targetId) return;
  if (!canUseCharacterSocialActions(session) || session.role !== "channel") {
    session.sendPacket(buildS2C73ExchangeInvite(EXCHANGE_INVITE_RESP.BUSY, session.activeChar.char_id));
    return;
  }

  if (mode === EXCHANGE_INVITE_REQ.INVITE) {
    if (session.localChars.length > 1) {
      session.sendPacket(buildS2C73ExchangeInvite(EXCHANGE_INVITE_RESP.ASK_EX_2P_USER, session.activeChar.char_id));
      return;
    }
    if (session.roomSn !== null || session.exchange !== null || session.stage === STAGE_ID.SHOP) {
      session.sendPacket(buildS2C73ExchangeInvite(EXCHANGE_INVITE_RESP.BUSY, session.activeChar.char_id));
      return;
    }
    const peer = rt.findOnlineByChar(targetId, session.id);
    if (!peer || !peer.activeChar) {
      session.sendPacket(buildS2C73ExchangeInvite(EXCHANGE_INVITE_RESP.NO_USER, targetId));
      return;
    }
    if (peer.localChars.length > 1) {
      session.sendPacket(buildS2C73ExchangeInvite(EXCHANGE_INVITE_RESP.ASK_EX_2P_USER, peer.activeChar.char_id));
      return;
    }
    const nowMs = Date.now();
    if (peer.pendingExchangeInvite && peer.pendingExchangeInvite.expiresAtMs <= nowMs) {
      peer.pendingExchangeInvite = null;
    }
    if (
      !canUseCharacterSocialActions(peer) ||
      peer.role !== "channel" ||
      peer.channelEntryIndex !== session.channelEntryIndex ||
      peer.roomSn !== null ||
      peer.exchange !== null ||
      peer.pendingExchangeInvite !== null ||
      peer.stage === STAGE_ID.SHOP
    ) {
      session.sendPacket(buildS2C73ExchangeInvite(EXCHANGE_INVITE_RESP.BUSY, peer.activeChar.char_id));
      return;
    }
    peer.pendingExchangeInvite = {
      fromSessionId: session.id,
      fromCharSn: session.activeChar.sn,
      fromCharId: session.activeChar.char_id,
      fromNick: session.activeChar.nick,
      expiresAtMs: nowMs + rt.ctx.config.socialRequestTtlMs,
    };
    peer.sendPacket(buildS2C73ExchangeInvite(EXCHANGE_INVITE_RESP.ASK_EXCHANGE, session.activeChar.char_id, 0));
    return;
  }

  if (mode === EXCHANGE_INVITE_REQ.ACCEPT) {
    const inv = session.pendingExchangeInvite;
    session.pendingExchangeInvite = null;
    const requester = inv ? rt.getSessionById(inv.fromSessionId) : undefined;
    const invitationIsCurrent =
      inv !== null &&
      inv.expiresAtMs > Date.now() &&
      requester !== undefined &&
      requester.role === "channel" &&
      canUseCharacterSocialActions(requester) &&
      requester.channelEntryIndex === session.channelEntryIndex &&
      requester.activeChar?.sn === inv.fromCharSn &&
      requester.activeChar.char_id === inv.fromCharId &&
      targetId === inv.fromCharId;
    if (!invitationIsCurrent || !requester || !requester.activeChar) {
      session.sendPacket(buildS2C127ExchangeState(EXCHANGE_EVENT.LEAVED, targetId));
      return;
    }
    const requesterBusy =
      requester.localChars.length > 1 ||
      requester.roomSn !== null ||
      requester.exchange !== null ||
      requester.stage === STAGE_ID.SHOP;
    const acceptorBusy =
      session.localChars.length > 1 ||
      session.roomSn !== null ||
      session.exchange !== null ||
      session.stage === STAGE_ID.SHOP;
    if (requesterBusy || acceptorBusy) {
      session.sendPacket(buildS2C73ExchangeInvite(EXCHANGE_INVITE_RESP.BUSY, requester.activeChar.char_id));
      requester.sendPacket(buildS2C73ExchangeInvite(EXCHANGE_INVITE_RESP.ANSWER_NO, session.activeChar.char_id));
      return;
    }
    requester.sendPacket(buildS2C73ExchangeInvite(EXCHANGE_INVITE_RESP.ANSWER_YES, session.activeChar.char_id));
    startExchangeSession(rt, requester, session);
    return;
  }

  if (mode === EXCHANGE_INVITE_REQ.DECLINE) {
    const inv = session.pendingExchangeInvite;
    session.pendingExchangeInvite = null;
    if (!inv || inv.expiresAtMs <= Date.now() || targetId !== inv.fromCharId) return;
    const requester = rt.getSessionById(inv.fromSessionId);
    if (
      requester?.role === "channel" &&
      requester.activeChar?.sn === inv.fromCharSn &&
      requester.activeChar.char_id === inv.fromCharId
    ) {
      requester.sendPacket(buildS2C73ExchangeInvite(EXCHANGE_INVITE_RESP.ANSWER_NO, session.activeChar.char_id));
    }
  }
}

function handleSendMemo(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if (!canUseCharacterSocialActions(session)) return;
  if (rt.isSessionMuted(session)) {
    session.sendPacket(buildS2C49System("您目前處於禁言狀態，無法寄送紙條"));
    session.sendPacket(buildS2C242MemoAck(MEMO_ACK_CODE.WRONG_LENGTH));
    return;
  }
  const from = r.str();
  const to = r.str();
  const body = r.str();
  const sender = session.localChars.find((c) => c.char_id === from) ?? session.activeChar;
  if (to === sender.char_id) {
    session.sendPacket(buildS2C242MemoAck(MEMO_ACK_CODE.CANNOT_SEND_SELF));
    return;
  }
  if (body.length === 0 || encodeCP950(body).length > MAX_MEMO_BODY_CP950_BYTES) {
    session.sendPacket(buildS2C242MemoAck(MEMO_ACK_CODE.WRONG_LENGTH));
    return;
  }
  if (!rt.allowChatMessage(session)) return;
  const recipient = rt.ctx.store.getCharacterByCharId(to);
  if (!recipient) {
    session.sendPacket(buildS2C242MemoAck(MEMO_ACK_CODE.WRONG_ID));
    return;
  }
  const result = rt.ctx.store.trySendMemo(sender.char_id, recipient.char_id, body);
  if (!result.ok) {
    const ackCode =
      result.reason === "receiver_box_full"
        ? MEMO_ACK_CODE.RECEIVER_BOX_FULL
        : result.reason === "body_too_long"
          ? MEMO_ACK_CODE.WRONG_LENGTH
          : MEMO_ACK_CODE.WRONG_ID;
    session.sendPacket(buildS2C242MemoAck(ackCode));
    return;
  }
  session.sendPacket(buildS2C242MemoAck(MEMO_ACK_CODE.OK));
  rt.findOnlineByCharSn(recipient.sn)?.sendPacket(buildS2C246NewMailFlag(true));
}

function handleCoupleProposal(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if (!canUseCharacterSocialActions(session) || session.role !== "channel") return;
  // Native sender (C2S 304, CA.exe 005BA82D, linear): u8 slot, str target, str message. Other lengths are dropped.
  if (r.remaining < 1) return;
  const localSlot = r.u8();
  const targetId = r.tryStr();
  const msgRaw = targetId === null ? null : r.tryStr();
  if (targetId === null || msgRaw === null || !r.hasExactly(0)) return;
  const msg = msgRaw.slice(0, 200);
  const proposer = session.localChars[localSlot];
  if (!proposer) return;
  const targetChar = rt.ctx.store.getCharacterByCharId(targetId) ?? rt.ctx.store.getCharacterByNick(targetId);
  if (!targetChar) {
    session.sendPacket(buildS2C252CoupleResult(localSlot, COUPLE_RESULT_CODE.INVALID_ID, targetId, ""));
    return;
  }
  if (targetChar.sn === proposer.sn || session.localChars.some((c) => c.sn === targetChar.sn)) {
    session.sendPacket(
      buildS2C252CoupleResult(localSlot, COUPLE_RESULT_CODE.CANT_PROPOSE_SELF, targetChar.char_id, targetChar.nick),
    );
    return;
  }
  if (rt.ctx.store.getCouple(proposer.sn)) {
    session.sendPacket(
      buildS2C252CoupleResult(localSlot, COUPLE_RESULT_CODE.CANT_COUPLE_COUPLE, targetChar.char_id, targetChar.nick),
    );
    return;
  }
  if (rt.ctx.store.getCouple(targetChar.sn)) {
    session.sendPacket(
      buildS2C252CoupleResult(localSlot, COUPLE_RESULT_CODE.ALREADY_COUPLE, targetChar.char_id, targetChar.nick),
    );
    return;
  }
  const peer = rt.findOnlineByCharSn(targetChar.sn, session.id);
  if (peer?.pendingCoupleProposal && peer.pendingCoupleProposal.expiresAtMs <= Date.now()) {
    peer.pendingCoupleProposal = null;
  }
  if (
    !peer ||
    !canUseCharacterSocialActions(peer) ||
    peer.role !== "channel" ||
    peer.channelEntryIndex !== session.channelEntryIndex ||
    peer.pendingCoupleProposal !== null
  ) {
    session.sendPacket(
      buildS2C252CoupleResult(localSlot, COUPLE_RESULT_CODE.NOT_SAME_CHANNEL, targetChar.char_id, targetChar.nick),
    );
    return;
  }
  const targetSlot = peer.localChars.findIndex((c) => c.sn === targetChar.sn);
  if (targetSlot < 0) {
    session.sendPacket(
      buildS2C252CoupleResult(localSlot, COUPLE_RESULT_CODE.NOT_SAME_CHANNEL, targetChar.char_id, targetChar.nick),
    );
    return;
  }
  peer.pendingCoupleProposal = {
    proposerSessionId: session.id,
    proposerSn: proposer.sn,
    proposerCharId: proposer.char_id,
    proposerNick: proposer.nick,
    proposerSlot: localSlot,
    recipientSn: targetChar.sn,
    recipientSlot: targetSlot,
    expiresAtMs: Date.now() + rt.ctx.config.socialRequestTtlMs,
  };
  peer.sendPacket(buildS2C251CoupleProposal(targetSlot, proposer.char_id, msg, 1));
}

function handleCoupleResponse(rt: RouterRuntime, session: ClientSession, r: PacketReader): void {
  if (
    !canUseCharacterSocialActions(session) ||
    session.role !== "channel" ||
    !session.pendingCoupleProposal ||
    r.remaining < 2
  ) {
    return;
  }
  const localSlot = r.u8();
  const replyAction = r.u8();
  const prop = session.pendingCoupleProposal;
  if (prop.expiresAtMs <= Date.now()) {
    session.pendingCoupleProposal = null;
    return;
  }
  // Native `sub_5BDD63` replies with the slot saved from S2C 251. Never let a C2S 305
  // localSlot retarget a proposal to another character in this multi-character session.
  if (
    localSlot !== prop.recipientSlot ||
    (replyAction !== COUPLE_REPLY_ACTION.DECLINE && replyAction !== COUPLE_REPLY_ACTION.ACCEPT)
  ) {
    return;
  }
  const acceptor = session.localChars[prop.recipientSlot];
  if (!acceptor || acceptor.sn !== prop.recipientSn) {
    session.pendingCoupleProposal = null;
    return;
  }
  const accept = replyAction === COUPLE_REPLY_ACTION.ACCEPT;
  session.pendingCoupleProposal = null;
  const proposerSession = rt.getSessionById(prop.proposerSessionId);
  const proposerChar = proposerSession?.localChars[prop.proposerSlot];
  const proposerIsCurrent =
    proposerSession?.role === "channel" &&
    canUseCharacterSocialActions(proposerSession) &&
    proposerSession.channelEntryIndex === session.channelEntryIndex &&
    proposerChar?.sn === prop.proposerSn &&
    proposerChar.char_id === prop.proposerCharId;
  if (!proposerIsCurrent) {
    session.sendPacket(
      buildS2C252CoupleResult(
        prop.recipientSlot,
        COUPLE_RESULT_CODE.NOT_SAME_CHANNEL,
        prop.proposerCharId,
        prop.proposerNick,
      ),
    );
    return;
  }
  if (!accept) {
    proposerSession?.sendPacket(
      buildS2C252CoupleResult(prop.proposerSlot, COUPLE_RESULT_CODE.DECLINED, acceptor.char_id, acceptor.nick),
    );
    return;
  }
  if (rt.ctx.store.getCouple(prop.proposerSn) || rt.ctx.store.getCouple(acceptor.sn)) {
    session.sendPacket(
      buildS2C252CoupleResult(prop.recipientSlot, COUPLE_RESULT_CODE.ALREADY_COUPLE, prop.proposerCharId, prop.proposerNick),
    );
    proposerSession?.sendPacket(
      buildS2C252CoupleResult(prop.proposerSlot, COUPLE_RESULT_CODE.ALREADY_COUPLE, acceptor.char_id, acceptor.nick),
    );
    return;
  }
  rt.ctx.store.setCouple(prop.proposerSn, acceptor.sn, 1);
  session.sendPacket(
    buildS2C252CoupleResult(prop.recipientSlot, COUPLE_RESULT_CODE.ACCEPTED, prop.proposerCharId, prop.proposerNick, 1),
  );
  proposerSession?.sendPacket(
    buildS2C252CoupleResult(prop.proposerSlot, COUPLE_RESULT_CODE.ACCEPTED, acceptor.char_id, acceptor.nick, 1),
  );
  rt.pushCoupleSync(session);
  if (proposerSession) rt.pushCoupleSync(proposerSession);
}

export function handleSocialPacket(rt: RouterRuntime, session: ClientSession, op: number, r: PacketReader): boolean {
  switch (op) {
    case C2S_OP.REQUEST_QUEST_DATA: {
      if (!session.activeChar || r.remaining < 9) return true;
      const localSlot = r.u8();
      const questId = r.u32() & 0x7fffffff;
      const questSelector = r.u32();
      // CA.exe `CQuestWnd::sub_551AE2` sends the selected button index (0..19), not client progress.
      // Keep this a read-only query and require the requested local character to be authorized.
      if (questSelector > MAX_CA_QUEST_SELECTOR) return true;
      if (!rt.allowRateLimitedAction(`quest-query:${session.id}`, rt.ctx.config.rateLimits.questQueryPerSession, rt.ctx.config.rateLimitWindows.questWindowMs)) return true;
      const targetChar = session.localChars[localSlot];
      if (!targetChar) return true;
      const entries = rt.ctx.store.getQuests(targetChar.sn, questSelector);
      session.sendPacket(buildS2C248QuestSync(localSlot, questId, entries));
      return true;
    }

    case C2S_OP.REQUEST_ONLINE_USER_LIST: {
      // Native sender (C2S 64) writes exactly one u16.
      if (r.remaining !== 2) return true;
      const page = r.u16();
      rt.sendOnlineUsers(session, page);
      return true;
    }

    case C2S_OP.SAVE_MY_PAGE_PROFILE:
      if (canUseCharacterSocialActions(session)) handleMyPageOrGuildSave(rt, session, r);
      return true;

    case C2S_OP.QUERY_USER_INFO: {
      if (r.remaining < 2) return true;
      const targetId = r.str();
      if (r.remaining >= 1) r.u8(); // Never trust the client-supplied `isSelf` flag.
      if (!session.account || !session.activeChar) {
        session.sendPacket(buildS2C70UserInfo(false));
        return true;
      }
      const ch = rt.ctx.store.getCharacterByCharId(targetId) ?? rt.ctx.store.getCharacterByNick(targetId);
      if (!ch) {
        session.sendPacket(buildS2C70UserInfo(false));
        return true;
      }
      const guild = ch.guild_id ? rt.ctx.store.getGuild(ch.guild_id) : null;
      const isSelf = session.activeChars.some((c) => c.sn === ch.sn);
      const canViewPrivate = canViewPrivateCharacterProfile(session, ch);
      const targetOnline = rt.findOnlineByCharSn(ch.sn);
      const rm = targetOnline?.roomSn !== null && targetOnline?.roomSn !== undefined
        ? rt.ctx.rooms.getRoomForSession(targetOnline, targetOnline.roomSn)
        : undefined;
      const channelLocation = targetOnline ? rt.getSessionChannelLocation(targetOnline) : null;
      const channelName = targetOnline
        ? channelLocation?.channelName ?? ""
        : rt.ctx.config.channelName;
      session.sendPacket(
        buildS2C70UserInfo(true, ch, guild?.name ?? "", canViewPrivate ? buildUserInfoCoupleArg(rt, ch) : null, {
          isSelf,
          channelIdx: channelLocation?.channelIdx ?? 0,
          channelName,
          roomIdx: rm ? rm.roomIdx + 1 : 0,
          roomName: rm?.title ?? ch.title,
          expPerLevel: rt.ctx.store.economy.expPerLevel,
        }),
      );
      return true;
    }

    case C2S_OP.FIND_USER: {
      if (!session.activeChar || r.remaining < 2) return true;
      const targetId = r.str();
      // These are read-only directory lookups across the configured channel entries. User-facing
      // actions (whispers, room invites, and room joins) enforce same-entry isolation separately.
      const peer = rt.findOnlineByChar(targetId);
      if (peer?.activeChar) {
        const channelLocation = rt.getSessionChannelLocation(peer);
        let hasShopSession = peer.role === "shop" || peer.stage === STAGE_ID.SHOP;
        if (!hasShopSession) {
          for (const s of rt.ctx.getAllSessions()) {
            if (
              !s.closed &&
              s.role === "shop" &&
              (s.activeChar?.char_id === targetId ||
                s.activeChar?.nick === targetId ||
                s.localChars.some((c) => c.char_id === targetId || c.nick === targetId))
            ) {
              hasShopSession = true;
              break;
            }
          }
        }
        const rm = peer.roomSn !== null ? rt.ctx.rooms.getRoomForSession(peer, peer.roomSn) : undefined;
        const roomNum =
          peer.stage === STAGE_ID.GAME
            ? FIND_USER_ROOM_NUM.IN_GAME
            : rm
              ? rm.roomIdx + 1
              : FIND_USER_ROOM_NUM.IN_LOBBY;
        const roomName =
          peer.exchange ? "Exchange" : rm?.mode === ROOM_MODE.PRACTICE ? "Practice" : (rm?.title ?? "");
        session.sendPacket(
          buildS2C71FindUserResult({
            found: true,
            targetId,
            serverKind: hasShopSession
              ? FIND_USER_SERVER_KIND.SHOP
              : peer.role === "login"
                ? FIND_USER_SERVER_KIND.LOGIN
                : FIND_USER_SERVER_KIND.CHANNEL,
            channelIdx: channelLocation?.channelIdx ?? 0,
            serverName: channelLocation?.channelName ?? "",
            roomNum,
            roomName,
          }),
        );
      } else {
        const exists =
          rt.ctx.store.getCharacterByCharId(targetId) ?? rt.ctx.store.getCharacterByNick(targetId);
        session.sendPacket(
          buildS2C71FindUserResult(
            exists
              ? {
                  found: true,
                  targetId,
                  serverKind: FIND_USER_SERVER_KIND.OFFLINE,
                  serverName: rt.ctx.config.channelName,
                  roomNum: 0,
                  roomName: "",
                }
              : { found: false },
          ),
        );
      }
      return true;
    }

    case C2S_OP.QUERY_GUILD_ICON_META: {
      if (r.remaining < 4) return true;
      const guildId = r.u32();
      const guild = rt.ctx.store.getGuild(guildId);
      session.sendPacket(buildS2C65GuildIconMeta(guildId, guild?.name ?? "", guild?.icon_ver ?? 0));
      return true;
    }

    case C2S_OP.EXCHANGE_INVITE_ACTION:
      handleExchangeInvite(rt, session, r);
      return true;

    case C2S_OP.CHANNEL_CHAT_TOGGLE:
      // C2S 71 is the exchange selection index, not a whisper toggle. Its only native sender is CA.exe `sub_4A63C9`
      // (`push 0x47` + CSendPacket ctor at 0x4A63DD), which writes one u8 taken from `dword_929D6C+120` (the result
      // of the selection dialog `sub_4CAB0D`; -1 on cancel). Exactly one byte is required; whisper state is unchanged.
      if (r.remaining !== 1) return true;
      r.u8();
      return true;

    case C2S_OP.SET_LOCAL_CHAR_TYPE: {
      if (!canUpdateLocalCharTypes(session)) return true;
      if (r.remaining < 1) return true;
      // CA.exe sub_4BABFF writes `u8 count` (the local character count, sent only when non-zero) then exactly `count`
      // bytes. An out-of-range count or a length mismatch is dropped whole, never applied as a truncated prefix.
      const cnt = r.u8();
      if (cnt < 1 || cnt > MAX_LOCAL_CHARS_PER_SESSION || r.remaining !== cnt) return true;
      for (let i = 0; i < cnt; i++) {
        const charType = r.u8();
        if (charType > 12) continue;
        const ch = session.localChars[i];
        if (!ch) continue;
        rt.updateCharTypeAndSyncRoom(session, ch.sn, charType);
      }
      return true;
    }

    case C2S_OP.REQUEST_FRIEND_OR_GUILD_LIST: {
      // Native sender (C2S 80) writes exactly one u16.
      if (r.remaining !== 2) return true;
      const page = r.u16();
      rt.sendFriendsAndGuildList(session, page);
      return true;
    }

    case C2S_OP.REQUEST_LOCAL_GUILD_AND_USER_SYNC:
      rt.pushGuildSync(session);
      return true;

    case C2S_OP.EXCHANGE_STAGE_ACTION:
      if (session.exchange) handleExchangeAction(rt, session, r);
      return true;

    case C2S_OP.EXCHANGE_ENTER_TARGET:
      handleExchangeEnter(rt, session, r);
      return true;

    case C2S_OP.REPORT_PLAYER: {
      if (!canUseCharacterSocialActions(session)) return true;
      // CA.exe `sub_476AD6` writes exactly `str target, u16 action (1021..1024), u8 days, str reason`.
      // A missing, extra, or out-of-range field is malformed and is ignored whole. No default is substituted:
      // a defaulted CHAT_MUTE would apply a real mute to a GM's target.
      if (r.remaining < 2) return true;
      const targetId = r.str().trim().slice(0, 32);
      if (r.remaining < 3) return true;
      const actionCode = r.u16();
      const periodDays = r.u8();
      if (r.remaining < 2) return true;
      const reason = r.str().trim().slice(0, 256);
      if (r.remaining !== 0) return true;
      if (actionCode < REPORT_ACTION_CODE.CHAT_MUTE || actionCode > REPORT_ACTION_CODE.ACCOUNT_BAN_1024) return true;
      if (!session.activeChar || !targetId) return true;

      const reportIpAllowed = rt.allowRateLimitedAction(
        `player-report:ip:${session.remoteIp}`,
        rt.ctx.config.rateLimits.reportPlayerPerIp,
        rt.ctx.config.rateLimitWindows.reportWindowMs,
      );
      const reportAccountAllowed =
        reportIpAllowed &&
        rt.allowRateLimitedAction(
          `player-report:account:${session.activeChar.account_id}`,
          rt.ctx.config.rateLimits.reportPlayerPerAccount,
          rt.ctx.config.rateLimitWindows.reportWindowMs,
        );
      if (!reportAccountAllowed) {
        session.sendPacket(buildS2C49System("檢舉操作過於頻繁，請稍後再試"));
        return true;
      }

      rt.ctx.store.recordPlayerReport(session.activeChar.sn, targetId, actionCode, periodDays, reason);

      const isGm = ((session.account?.auth_flag ?? 0) & AUTH_FLAG_MASK.GM) !== 0;
      const targetChar =
        rt.ctx.store.getCharacterByCharId(targetId) ?? rt.ctx.store.getCharacterByNick(targetId);
      const targetAcc = targetChar ? rt.ctx.store.getAccountById(targetChar.account_id) : null;

      if (isGm && targetAcc) {
        const untilMs = accountRestrictionUntilMs(periodDays);
        if (actionCode === REPORT_ACTION_CODE.CHAT_MUTE) {
          rt.ctx.store.setAccountMute(targetAcc.username, untilMs);
          rt.syncAccountStateForSessions(targetAcc.id);
          const daysClamped = Math.min(255, Math.max(0, periodDays));
          const muteMsg = `[系統] 您已被管理員禁言${periodDays > 0 ? ` ${periodDays} 天` : ""}：${reason || "違反規定"}`;
          for (const onlinePeer of rt.ctx.getAllSessions()) {
            if (onlinePeer.closed) continue;
            if (
              onlinePeer.account?.id === targetAcc.id ||
              onlinePeer.localChars.some((c) => c.account_id === targetAcc.id)
            ) {
              onlinePeer.sendPacket(buildS2C49System(muteMsg));
              onlinePeer.sendPacket(buildS2C185UserRestrict(1, daysClamped));
            }
          }
          session.sendPacket(
            buildS2C49System(`已對 ${targetId} 執行禁言${periodDays > 0 ? ` (${periodDays} 天)` : ""}`),
          );
          return true;
        }
        if (actionCode >= REPORT_ACTION_CODE.ACCOUNT_BAN_1022 && actionCode <= REPORT_ACTION_CODE.ACCOUNT_BAN_1024) {
          rt.ctx.store.setAccountBan(targetAcc.username, untilMs);
          rt.syncAccountStateForSessions(targetAcc.id);
          for (const onlinePeer of rt.ctx.getAllSessions()) {
            if (onlinePeer.closed) continue;
            if (
              onlinePeer.account?.id === targetAcc.id ||
              onlinePeer.localChars.some((c) => c.account_id === targetAcc.id)
            ) {
              onlinePeer.sendPacket(
                buildS2C49System(
                  `[系統] 帳號已被管理員停權${periodDays > 0 ? ` ${periodDays} 天` : ""}：${reason || "違反規定"}`,
                ),
              );
              onlinePeer.sendPacket(buildS2C17ForceDisconnect());
              onlinePeer.close();
            }
          }
          session.sendPacket(
            buildS2C49System(`已對 ${targetId} 執行帳號停權${periodDays > 0 ? ` (${periodDays} 天)` : ""}`),
          );
          return true;
        }
      }

      session.sendPacket(buildS2C49System(`已收到對 ${targetId} 的檢舉`));
      return true;
    }

    case C2S_OP.NEXON_CLUB_OR_COMPAT_WHISPER:
      // Native CNexonClubDlg submits a web ID and secret in the same string layout as the
      // historical compat-whisper shim. There is no verified discriminator, so never parse,
      // echo, log, or relay these fields. C2S 20 is the unambiguous native whisper route.
      return true;

    case C2S_OP.QUERY_USER_PAGE_PROFILE: {
      // Native sender (C2S 289, CA.exe 00549904) writes exactly one str, unconditionally.
      const targetCharIdRaw = r.tryStr();
      if (targetCharIdRaw === null || r.remaining !== 0) return true;
      if (!session.account || !session.activeChar) {
        session.sendPacket(buildS2C224MyPageResult(false));
        session.sendPacket(buildS2C220UserAvatar([]));
        return true;
      }
      const targetCharId = targetCharIdRaw;
      const target = (targetCharId ? rt.ctx.store.getCharacterByCharId(targetCharId) : null) ?? session.activeChar;
      if (!target) {
        session.sendPacket(buildS2C224MyPageResult(false));
        session.sendPacket(buildS2C220UserAvatar([]));
        return true;
      }
      // The native CUserPageDialog reads profile_public/isSelf before it sends C2S 289.
      // Keep the page/avatar response available, but do not let S2C 224 re-expose a
      // private intro that C2S 66 intentionally omitted for another user.
      const canViewPrivate = canViewPrivateCharacterProfile(session, target);
      session.sendPacket(
        buildS2C224MyPageResult(
          true,
          canViewPrivate ? (target.intro ?? "") : "",
          smartStreamVersion(rt.ctx.smartData.fxstock),
          smartStreamVersion(rt.ctx.smartData.stringtable),
          smartStreamVersion(rt.ctx.smartData.packagemap),
        ),
      );
      const { equips, effectItemId } = buildFanfareArgs(rt, target.sn);
      session.sendPacket(buildS2C220UserAvatar(equips, effectItemId, target.char_type));
      return true;
    }

    case C2S_OP.QUERY_COUPLE_AVATAR_PAGE: {
      if (!session.account || !session.activeChar) {
        session.sendPacket(buildS2C221CoupleAvatar([], 0, 1, 0, 0));
        return true;
      }
      if (r.remaining < 2) return true;
      const targetId = r.str();
      const target = rt.ctx.store.getCharacterByCharId(targetId) ?? rt.ctx.store.getCharacterByNick(targetId);
      if (!target) return true;
      const { equips, effectItemId } = buildFanfareArgs(rt, target.sn);
      session.sendPacket(buildS2C221CoupleAvatar(equips, effectItemId, target.char_type, target.wins, target.losses));
      return true;
    }

    case C2S_OP.SAVE_COUPLE_MESSAGE: {
      if (!canUseCharacterSocialActions(session) || r.remaining < 3) return true;
      const localSlot = r.u8();
      const coupleMsg = r.str().slice(0, 120);
      const ch = session.localChars[localSlot];
      if (!ch) return true;
      rt.ctx.store.updateCoupleMessage(ch.sn, coupleMsg);
      return true;
    }

    case C2S_OP.QUERY_COUPLE_MESSAGE: {
      if (!session.account || !session.activeChar) {
        session.sendPacket(buildS2C222CoupleMsg(""));
        return true;
      }
      if (r.remaining < 2) return true;
      const targetId = r.str();
      const ch = rt.ctx.store.getCharacterByCharId(targetId) ?? rt.ctx.store.getCharacterByNick(targetId);
      const cpl = ch && canViewPrivateCharacterProfile(session, ch) ? rt.ctx.store.getCouple(ch.sn) : null;
      session.sendPacket(buildS2C222CoupleMsg(cpl?.message ?? ""));
      return true;
    }

    case C2S_OP.LOBBY_STATS_CHECK:
      rt.ensureLobbyStageIfChannelSelect(session);
      return true;

    case C2S_OP.REFRESH_LOBBY_SOCIAL_LISTS: {
      rt.ensureLobbyStageIfChannelSelect(session);
      rt.sendFriendsAndGuildList(session, 0);
      rt.sendOnlineUsers(session, 0);
      rt.sendTopUsers(session);
      return true;
    }

    case C2S_OP.MEMO_SEND:
      handleSendMemo(rt, session, r);
      return true;

    case C2S_OP.MEMO_LIST_INBOX: {
      if (!canUseCharacterSocialActions(session)) return true;
      // Native sender (C2S 298) writes exactly str reqId, u8 reqType.
      if (r.remaining < 2) return true;
      const reqId = r.str();
      if (r.remaining !== 1) return true;
      const reqType = r.u8();
      const targetChar = session.localChars.find((c) => c.char_id === reqId) ?? session.activeChar;
      if (reqType === 1) {
        const hasUnread = session.localChars.some((c) => rt.ctx.store.getMemos(c.char_id).some((m) => m.is_read === 0));
        session.sendPacket(buildS2C246NewMailFlag(hasUnread));
        return true;
      }
      const memos = rt.ctx.store.getMemos(targetChar.char_id);
      session.sendPacket(buildS2C243MemoList(memos));
      rt.ctx.store.markMemoRead(targetChar.char_id);
      const hasUnread = session.localChars.some((c) => rt.ctx.store.getMemos(c.char_id).some((m) => m.is_read === 0));
      session.sendPacket(buildS2C246NewMailFlag(hasUnread));
      return true;
    }

    case C2S_OP.MEMO_DELETE_ONE: {
      if (!canUseCharacterSocialActions(session)) return true;
      // Native sender (C2S 299, CA.exe 0047FDCB) writes exactly str + u32.
      const targetIdRaw = r.tryStr();
      if (targetIdRaw === null || r.remaining !== 4) return true;
      const targetId = targetIdRaw;
      const memoId = r.u32();
      const allowedId = session.localChars.find((c) => c.char_id === targetId)?.char_id ?? session.activeChar.char_id;
      const deleted = memoId !== undefined && memoId > 0 ? rt.ctx.store.deleteMemo(allowedId, memoId) : false;
      session.sendPacket(buildS2C244MemoDeleteAck(deleted));
      const hasUnread = session.localChars.some((c) => rt.ctx.store.getMemos(c.char_id).some((m) => m.is_read === 0));
      session.sendPacket(buildS2C246NewMailFlag(hasUnread));
      return true;
    }

    case C2S_OP.MEMO_DELETE: {
      if (!canUseCharacterSocialActions(session)) return true;
      // Native sender (C2S 300, CA.exe 0047F5F7) writes exactly one str.
      const targetIdRaw = r.tryStr();
      if (targetIdRaw === null || r.remaining !== 0) return true;
      const targetId = targetIdRaw;
      const allowedId = session.localChars.find((c) => c.char_id === targetId)?.char_id ?? session.activeChar.char_id;
      rt.ctx.store.deleteMemos(allowedId);
      session.sendPacket(buildS2C245MemoDeleteAck(true));
      const hasUnread = session.localChars.some((c) => rt.ctx.store.getMemos(c.char_id).some((m) => m.is_read === 0));
      session.sendPacket(buildS2C246NewMailFlag(hasUnread));
      return true;
    }

    case C2S_OP.COUPLE_PAGE_SYNC_ACK:
      // Native sender (C2S 302) sends an empty payload.
      if (r.remaining !== 0) return true;
      rt.pushCoupleSync(session);
      return true;

    case C2S_OP.COUPLE_PROPOSE:
      handleCoupleProposal(rt, session, r);
      return true;

    case C2S_OP.COUPLE_PROPOSAL_REPLY:
      handleCoupleResponse(rt, session, r);
      return true;

    case C2S_OP.COUPLE_DIVORCE: {
      // Native sender CA.exe 005BA899: exactly one u8 (local slot). Any other length is dropped.
      if (!r.hasExactly(1)) return true;
      if (!canUseCharacterSocialActions(session)) return true;
      const localSlot = r.u8();
      const ch = session.localChars[localSlot];
      if (!ch) return true;
      const partnerSn = rt.ctx.store.divorceCouple(ch.sn);
      session.sendPacket(buildS2C254CoupleDivorce(localSlot));
      rt.pushCoupleSync(session);
      if (partnerSn !== null) {
        const partner = rt.findOnlineByCharSn(partnerSn);
        if (partner) {
          const partnerSlot = partner.localChars.findIndex((c) => c.sn === partnerSn);
          // Unlocatable partner character: skip the slot-addressed notice (previously fell back to slot 0,
          // which would tell the wrong character). Couple state is still re-synced.
          if (partnerSlot >= 0) partner.sendPacket(buildS2C254CoupleDivorce(partnerSlot));
          rt.pushCoupleSync(partner);
        }
      }
      return true;
    }

    default:
      return false;
  }
}
