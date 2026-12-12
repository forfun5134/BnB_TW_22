import { timingSafeEqual } from "node:crypto";
import {
  assertAdminAccessConfig,
  assertAdminTlsConfig,
  isLoopbackBindHost,
  resolveAdminBindHost,
  type ServerConfig,
} from "../config.ts";
import { readFileSync } from "node:fs";
import {
  MAX_CASH,
  MAX_LUCCI,
  MAX_ACCOUNT_RESTRICTION_MINUTES,
  temporaryAccountRestrictionUntilMs,
  MAX_CHARACTER_LEVEL,
  MAX_SHOP_ITEM_QTY,
  MAX_SHOP_PERIOD_DAYS,
  MS_PER_DAY,
  DELETED_CHAR_ID_MARKER,
  MAX_U8,
  MAX_U16,
  MAX_U32,
  type CharacterRow,
  type GameStore,
} from "../db/store.ts";
import { STAGE_ID } from "../protocol/opcodes.ts";
import { ADMIN_HTML } from "./adminHtml.ts";
import { MAX_NOTICE_ID_CHARS, MAX_NOTICE_ID_LIST_ENTRIES } from "./packets/auth.ts";
import { buildCatalogItemTemplates, buildShopCatalogBytes } from "./handlers/context.ts";
import {
  buildS2C17ForceDisconnect,
  buildS2C19EnterSuccess,
  buildS2C21Chat,
  buildS2C26Announcement,
  buildS2C29EventNotice,
  buildS2C49System,
  buildS2C65GuildIconMeta,
  buildS2C66Friends,
  buildS2C120ChatSlotNotice,
  buildS2C122AdminBroadcast,
  buildS2C185UserRestrict,
  buildS2C191BannedByHack,
  buildS2C194Inventory,
  buildS2C197ItemTemplateTable,
  buildS2C198CashUpdate,
  buildS2C203InventoryDelta,
  buildS2C211LucciUpdate,
  buildS2C241LadderRankNotice,
  buildS2C256GuildSync,
  buildS2C264SlotPercent,
  buildS2C265PingEcho,
  buildS2C267NoticeIdList,
  buildS2C281TelemetryChallenge,
  buildS2C282TelemetryValues,
  buildS2C283TelemetryPairs,
  buildS2C284TelemetryChallenge,
  extractIdDecoItemId,
} from "./packets.ts";
import type { RoomManager } from "./rooms.ts";
import { toSessionAccount, type ClientSession } from "./session.ts";
import { maskRemoteIpForAudit } from "./auditIp.ts";
import type { UdpServerStats } from "./udp.ts";
import { MAX_COUPON_CODE_CHARS } from "../limits";

export interface AdminContext {
  config: ServerConfig;
  store: GameStore;
  rooms: RoomManager;
  startedAt: number;
  getAllSessions: () => Iterable<ClientSession>;
  getPorts: () => {
    loginPort: number;
    gamePort: number;
    shopPort: number;
    guildIconPort: number;
    udpProbePort: number;
    udpRelayPort: number;
    adminPort: number | null;
  };
  getUdpStats?: () => UdpServerStats | null;
  refreshShopCatalog: () => void;
}

export interface AdminServerHandle {
  port: number;
  stop: () => void;
}

export const MAX_ADMIN_REQUEST_BODY_BYTES = 256 * 1024;
/** Coupon defaults when the admin form omits them (the admin HTML shows the same values). */
export const DEFAULT_COUPON_DAYS = 90;
export const DEFAULT_COUPON_MAX_USES = 100;

function parseFiniteInt(raw: unknown, fallback: number, min = -Infinity, max = Number.MAX_SAFE_INTEGER): number | null {
  const value = raw ?? fallback;
  if ((typeof value !== "number" && typeof value !== "string") || (typeof value === "string" && value.trim() === "")) {
    return null;
  }
  // Strings must be plain decimal digits: Number() would also accept "1e3" or "0x10". Numbers must be safe integers.
  const parsed = typeof value === "string" ? (/^-?\d+$/.test(value.trim()) ? Number(value.trim()) : Number.NaN) : value;
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) return null;
  return parsed;
}

export function startAdminServer(ctx: AdminContext): AdminServerHandle | null {
  if (ctx.config.adminPort < 0) return null;
  assertAdminAccessConfig(ctx.config);
  assertAdminTlsConfig(ctx.config);
  // Optional HTTPS for the Admin API. Files are read once at startup; a missing or unreadable file fails the boot.
  const tls =
    ctx.config.adminTlsCertFile && ctx.config.adminTlsKeyFile
      ? {
          cert: readFileSync(ctx.config.adminTlsCertFile, "utf8"),
          key: readFileSync(ctx.config.adminTlsKeyFile, "utf8"),
        }
      : undefined;

  const adminToken = ctx.config.adminToken.trim();
  const expectedAuthorization = Buffer.from(`Bearer ${adminToken}`, "utf8");
  const checkAuth = (req: Request): boolean => {
    if (!adminToken) return true;
    const providedAuthorization = Buffer.from(req.headers.get("authorization") ?? "", "utf8");
    return (
      providedAuthorization.length === expectedAuthorization.length &&
      timingSafeEqual(providedAuthorization, expectedAuthorization)
    );
  };

  // Per-source-IP failed-token limiter. Once an IP has BNB_RATE_ADMIN_AUTH_FAILURE_PER_IP 401s inside
  // BNB_RATE_WINDOW_AUTH_MS, its /api requests get 429 (even with the right token) until the window slides.
  // Memory is bounded by BNB_MAX_RATE_LIMIT_BUCKETS: the oldest-inserted source is evicted at the cap.
  const adminAuthFailures = new Map<string, number[]>();
  const adminAuthLimit = ctx.config.rateLimits.adminAuthFailurePerIp;
  const adminAuthWindowMs = ctx.config.rateLimitWindows.authWindowMs;
  const recentAdminAuthFailures = (ip: string, nowMs: number): number[] => {
    const recent = (adminAuthFailures.get(ip) ?? []).filter((t) => nowMs - t < adminAuthWindowMs);
    if (recent.length > 0) adminAuthFailures.set(ip, recent);
    else adminAuthFailures.delete(ip);
    return recent;
  };
  const adminAuthBlocked = (ip: string, nowMs: number): boolean =>
    recentAdminAuthFailures(ip, nowMs).length >= adminAuthLimit;
  const recordAdminAuthFailure = (ip: string, nowMs: number): void => {
    if (!adminAuthFailures.has(ip) && adminAuthFailures.size >= ctx.config.maxRateLimitBuckets) {
      const oldest = adminAuthFailures.keys().next().value;
      if (oldest !== undefined) adminAuthFailures.delete(oldest);
    }
    adminAuthFailures.set(ip, [...recentAdminAuthFailures(ip, nowMs), nowMs]);
  };

  const json = (data: unknown, status = 200): Response =>
    new Response(JSON.stringify(data), {
      status,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
      },
    });

  const updateSessionsForChar = (
    updated: CharacterRow,
    acc: ReturnType<typeof ctx.store.getAccountById> | undefined,
    onSession: (s: ClientSession) => void,
  ) => {
    for (const s of ctx.getAllSessions()) {
      if (s.closed) continue;
      const matches =
        s.activeChar?.sn === updated.sn ||
        s.localChars.some((c) => c.sn === updated.sn) ||
        s.characters.some((c) => c.sn === updated.sn);
      if (!matches && s.account?.id !== updated.account_id) continue;
      s.updateCachedChar(updated);
      if (acc && (!s.account || s.account.id === acc.id)) s.account = toSessionAccount(acc);
      onSession(s);
    }
  };

  let nextPingSeq = 1;

  const listSessions = () => {
    const out: Array<{
      sessionId: number;
      role: string;
      stage: number;
      remoteIp: string;
      accountUsername: string | null;
      charId: string | null;
      roomSn: number | null;
      roomSlot: number | null;
      lastPingRttMs: number | null;
      lastGameTiming: [number, number, number, number, number] | null;
      p2pDirectPeers: number[];
      lastTelemetry332: number | null;
      lastTelemetry333: number | null;
      slotHoldBusy: boolean;
      shopModalState: number;
      whisperEnabled: boolean;
      clientSettingsMask: number;
      crashDumpBytes: number;
      lastDesyncReport: ClientSession["lastDesyncReport"];
      connectedAtMs: number;
      lastFrameAtMs: number;
      lastKeepaliveAtMs: number | null;
      udpIp: number | null;
      udpPort: number | null;
      udpLastActivityAtMs: number | null;
    }> = [];
    for (const s of ctx.getAllSessions()) {
      if (s.closed) continue;
      out.push({
        sessionId: s.id,
        role: s.role,
        stage: s.stage,
        remoteIp: s.remoteIp,
        accountUsername: s.account?.username ?? null,
        charId: s.activeChar?.char_id ?? null,
        roomSn: s.roomSn,
        roomSlot: s.roomSlot,
        lastPingRttMs: s.lastPingRttMs,
        lastGameTiming: s.lastGameTiming,
        p2pDirectPeers: Array.from(s.p2pDirectPeers),
        lastTelemetry332: s.lastTelemetry332,
        lastTelemetry333: s.lastTelemetry333,
        slotHoldBusy: s.slotHoldBusy,
        shopModalState: s.shopModalState,
        whisperEnabled: s.whisperEnabled,
        clientSettingsMask: s.clientSettingsMask,
        crashDumpBytes: s.crashDumpBytes,
        lastDesyncReport: s.lastDesyncReport,
        connectedAtMs: s.connectedAtMs,
        lastFrameAtMs: s.lastFrameAtMs,
        lastKeepaliveAtMs: s.lastKeepaliveAtMs,
        udpIp: s.udpIp,
        udpPort: s.udpPort,
        udpLastActivityAtMs: s.udpLastActivityAtMs,
      });
    }
    return out;
  };

  const buildSnapshot = () => {
    const onlinePlayers: Array<{
      sessionId: number;
      charSn: number;
      charId: string;
      nick: string;
      level: number;
      lucci: number;
      stage: number;
      roomSn: number | null;
      lastPingRttMs: number | null;
    }> = [];
    for (const s of ctx.getAllSessions()) {
      if (s.role === "channel" && s.activeChar && !s.closed) {
        onlinePlayers.push({
          sessionId: s.id,
          charSn: s.activeChar.sn,
          charId: s.activeChar.char_id,
          nick: s.activeChar.nick,
          level: s.activeChar.level,
          lucci: s.activeChar.lucci,
          stage: s.stage,
          roomSn: s.roomSn,
          lastPingRttMs: s.lastPingRttMs,
        });
      }
    }
    const rooms = ctx.rooms.listRooms().map((rm) => ({
      roomSn: rm.roomSn,
      roomIdx: rm.roomIdx,
      title: rm.title,
      mapId: rm.mapId,
      mode: rm.mode,
      stateFlag: rm.stateFlag,
      curPlayers: rm.slots.filter((sl) => sl.charSn !== null).length,
      maxPlayers: rm.maxPlayers,
    }));
    return {
      uptimeMs: Date.now() - ctx.startedAt,
      ports: ctx.getPorts(),
      udp: ctx.getUdpStats?.() ?? null,
      onlineCount: onlinePlayers.length,
      roomCount: rooms.length,
      onlinePlayers,
      sessions: listSessions(),
      rooms,
      accounts: ctx.store.listAccounts(),
      shopItems: ctx.store.listShopItems(),
      coupons: ctx.store.listCoupons(),
      guilds: ctx.store.listGuilds(),
      recentMatches: ctx.store.listMatchHistory(20),
      playerReports: ctx.store.listPlayerReports(50),
      integrityWarnings: ctx.rooms.listIntegrityWarnings(50),
    };
  };

  const handleGet = (pathname: string): Response | null => {
    switch (pathname) {
      case "/api/stats":
        return json(buildSnapshot());
      case "/api/players":
        return json({ onlinePlayers: buildSnapshot().onlinePlayers });
      case "/api/sessions":
        return json({ sessions: listSessions() });
      case "/api/udp":
        return json({ udp: ctx.getUdpStats?.() ?? null });
      case "/api/rooms":
        return json({ rooms: buildSnapshot().rooms });
      case "/api/shop":
        return json({ shopItems: ctx.store.listShopItems() });
      case "/api/coupons":
        return json({ coupons: ctx.store.listCoupons() });
      case "/api/reward-pools":
        return json({
          gachapon: ctx.store.listRewardPool("gachapon"),
          basket: ctx.store.listRewardPool("basket"),
        });
      case "/api/item-coupons":
        return json({ itemCouponRules: ctx.store.listItemCouponRules() });
      case "/api/guilds":
        return json({ guilds: ctx.store.listGuilds() });
      case "/api/audit":
        return json({ entries: ctx.store.listAdminAudit(100) });
      case "/api/reports":
        return json({
          reports: ctx.store.listPlayerReports(100),
          integrityWarnings: ctx.rooms.listIntegrityWarnings(100),
        });
      default:
        return null;
    }
  };

  const handlePost = (pathname: string, body: Record<string, unknown>): Response | null => {
    switch (pathname) {
      case "/api/ping": {
        const target = String(body.target ?? "").trim();
        const challenge = String(body.challenge ?? "ping").toLowerCase();
        if (!["ping", "all", "281", "282", "283", "284"].includes(challenge)) {
          return json({ error: "Invalid ping challenge" }, 400);
        }
        const seq = (nextPingSeq++ >>> 0) || 1;
        // S2C 282/283 handlers narrow their u32 echo field to a signed char; keep it
        // positive and representable so S2C 284 can elicit the same C2S 333 value.
        const probeEchoValue = ((seq - 1) % 0x7f) + 1;
        const sentTick = Math.max(0, Date.now() - ctx.startedAt) >>> 0;
        const token = String(body.token ?? `ping-${seq}`).slice(0, 64);
        let probed = 0;
        for (const s of ctx.getAllSessions()) {
          if (s.closed || s.role !== "channel" || !s.activeChar) continue;
          if (target) {
            const matches =
              s.activeChars.some((c) => c.char_id === target || c.nick === target) ||
              s.account?.username === target ||
              String(s.id) === target;
            if (!matches) continue;
          }
          if (challenge === "281") {
            s.sendPacket(buildS2C281TelemetryChallenge());
          } else if (challenge === "282") {
            s.sendPacket(buildS2C282TelemetryValues([0x41, 0x42], probeEchoValue));
            s.sendPacket(buildS2C284TelemetryChallenge());
          } else if (challenge === "283") {
            s.sendPacket(buildS2C283TelemetryPairs([{ offset: 4, value: 0x41 }], probeEchoValue));
            s.sendPacket(buildS2C284TelemetryChallenge());
          } else if (challenge === "284") {
            s.sendPacket(buildS2C284TelemetryChallenge());
          } else {
            s.pendingPing = { seq, token, sentAtMs: Date.now(), sentTick };
            s.sendPacket(buildS2C265PingEcho(sentTick, token, seq));
            if (challenge === "all") {
              s.sendPacket(buildS2C281TelemetryChallenge());
              s.sendPacket(buildS2C282TelemetryValues([0x41, 0x42], probeEchoValue));
              s.sendPacket(buildS2C283TelemetryPairs([{ offset: 4, value: 0x41 }], probeEchoValue));
              s.sendPacket(buildS2C284TelemetryChallenge());
            }
          }
          probed++;
        }
        return json({ ok: true, probed, seq, token, sentTick });
      }

      case "/api/slot_percent": {
        const target = String(body.target ?? "").trim();
        if (body.slot === undefined || body.slot === null || body.percent === undefined || body.percent === null) {
          return json({ error: "slot and percent are required" }, 400);
        }
        const slot = parseFiniteInt(body.slot, 0, 0);
        const percent = parseFiniteInt(body.percent, 100, 0, MAX_U8);
        const message = String(body.message ?? "").trim().slice(0, 256);
        if (slot === null || slot > 7 || percent === null || percent > MAX_U8) {
          return json({ error: "Invalid slot or percent" }, 400);
        }
        let delivered = 0;
        for (const s of ctx.getAllSessions()) {
          if (s.closed || s.role !== "channel" || !s.activeChar) continue;
          if (
            target &&
            !s.activeChars.some((c) => c.char_id === target || c.nick === target) &&
            s.account?.username !== target
          ) {
            continue;
          }
          s.sendPacket(buildS2C264SlotPercent(slot, percent, message, false));
          delivered++;
        }
        return json({ ok: true, delivered, message: `已發送加成狀態 (${percent}%) 給 ${delivered} 位玩家` });
      }

      case "/api/notice_ids": {
        const target = String(body.target ?? "").trim();
        const title = (String(body.title ?? "名單公告").trim() || "名單公告").slice(0, 120);
        const rawIds = Array.isArray(body.ids) ? body.ids.map((x) => String(x).trim()) : [];
        if (rawIds.length > MAX_NOTICE_ID_LIST_ENTRIES) {
          return json({ error: `ids must contain at most ${MAX_NOTICE_ID_LIST_ENTRIES} entries` }, 400);
        }
        if (rawIds.some((x) => x.length > MAX_NOTICE_ID_CHARS)) {
          return json({ error: `each id must be at most ${MAX_NOTICE_ID_CHARS} characters` }, 400);
        }
        const ids = rawIds.filter(Boolean);
        let delivered = 0;
        for (const s of ctx.getAllSessions()) {
          if (s.closed || s.role !== "channel" || !s.activeChar) continue;
          if (
            target &&
            !s.activeChars.some((c) => c.char_id === target || c.nick === target) &&
            s.account?.username !== target
          ) {
            continue;
          }
          s.sendPacket(buildS2C267NoticeIdList(title, ids));
          delivered++;
        }
        return json({ ok: true, delivered, count: ids.length, message: `已發送名單彈窗給 ${delivered} 位玩家` });
      }

      case "/api/broadcast": {
        const msg = String(body.message ?? "").trim().slice(0, 512);
        if (!msg) return json({ error: "Missing message" }, 400);
        const requestedStyle = body.style ?? "system";
        if (
          typeof requestedStyle !== "string" ||
          !["system", "speaker", "banner", "admin122", "slot120"].includes(requestedStyle)
        ) {
          return json({ error: "Invalid broadcast style" }, 400);
        }
        const style = requestedStyle;
        let delivered = 0;
        for (const s of ctx.getAllSessions()) {
          if (s.role === "channel" && s.activeChar && !s.closed) {
            if (style === "speaker") {
              s.sendPacket(buildS2C21Chat(`[GM] : ${msg}`, 1));
            } else if (style === "banner") {
              s.sendPacket(buildS2C26Announcement(msg, false));
            } else if (style === "admin122") {
              s.sendPacket(buildS2C122AdminBroadcast(1, 0, msg));
            } else if (style === "slot120") {
              s.sendPacket(buildS2C120ChatSlotNotice({ kind: 0, message: msg }));
            } else {
              s.sendPacket(buildS2C49System(`[系統公告] ${msg}`));
            }
            delivered++;
          }
        }
        return json({ ok: true, delivered, message: `已推播至 ${delivered} 位玩家` });
      }

      case "/api/rank": {
        const charId = String(body.charId ?? "").trim();
        const rankFlag = parseFiniteInt(body.rankFlag, -1, 0);
        const level = body.level !== undefined ? parseFiniteInt(body.level, 1, 1, MAX_CHARACTER_LEVEL) : undefined;
        if (!charId || rankFlag === null || rankFlag > 10 || level === null) {
          return json({ error: "Invalid rank request" }, 400);
        }
        const ch = ctx.store.getCharacterByCharId(charId);
        if (!ch) return json({ error: `找不到角色 ${charId}` }, 404);
        const prevGrade = ch.rank_flag;
        const updated = ctx.store.setCharacterRank(ch.sn, rankFlag, level);
        if (!updated) return json({ error: "Rank update failed" }, 500);
        const acc = ctx.store.getAccountById(updated.account_id) ?? undefined;
        const delta = updated.rank_flag - prevGrade;
        const direction = delta > 0 ? 1 : delta < 0 ? -1 : 0;
        updateSessionsForChar(updated, acc, (s) => {
          const isLocalChar = s.activeChar?.sn === updated.sn || s.localChars.some((c) => c.sn === updated.sn);
          if (isLocalChar && s.role === "channel" && direction !== 0) {
            if (s.stage === STAGE_ID.LOBBY) {
              s.sendPacket(
                buildS2C241LadderRankNotice(updated.char_id, updated.rank_flag, prevGrade, delta, direction, 0, 0, 0),
              );
            } else {
              s.queueRankNotice({
                charId: updated.char_id,
                newGrade: updated.rank_flag,
                prevGrade,
                delta,
                direction,
              });
            }
          }
        });
        return json({
          ok: true,
          rankFlag: updated.rank_flag,
          level: updated.level,
          message: `已更新 ${updated.char_id} 階級為 ${updated.rank_flag}`,
        });
      }

      case "/api/event_notice": {
        const title = String(body.title ?? "").trim().slice(0, 120);
        const text = String(body.body ?? "").trim().slice(0, 1024);
        if (!title || !text) return json({ error: "Missing title or body" }, 400);
        if (body.itemIds !== undefined && !Array.isArray(body.itemIds)) {
          return json({ error: "itemIds must be an array of 0..8 unsigned 16-bit integers" }, 400);
        }
        const rawItems = Array.isArray(body.itemIds) ? body.itemIds : [];
        if (
          rawItems.length > 8 ||
          rawItems.some((n) => typeof n !== "number" || !Number.isSafeInteger(n) || n < 0 || n > MAX_U16)
        ) {
          return json({ error: "itemIds must contain at most 8 unsigned 16-bit integers" }, 400);
        }
        const itemIds = rawItems as number[];
        let delivered = 0;
        for (const s of ctx.getAllSessions()) {
          if (s.role === "channel" && s.activeChar && !s.closed) {
            s.sendPacket(buildS2C29EventNotice(title, text, itemIds));
            delivered++;
          }
        }
        return json({ ok: true, delivered, message: `已發送活動彈窗給 ${delivered} 位玩家` });
      }

      case "/api/grant": {
        const charId = String(body.charId ?? "").trim();
        if (!charId) return json({ error: "Missing charId" }, 400);
        const ch = ctx.store.getCharacterByCharId(charId);
        if (!ch) return json({ error: `找不到角色 ${charId}` }, 404);
        const deltaLucci = parseFiniteInt(body.deltaLucci, 0);
        const deltaCash = parseFiniteInt(body.deltaCash, 0);
        const itemId = parseFiniteInt(body.itemId, 0, 0, MAX_U32);
        const qty = parseFiniteInt(body.qty, 1, 1);
        const periodDays = parseFiniteInt(body.periodDays, ctx.store.economy.defaultItemPeriodDays, 0);
        if (
          deltaLucci === null ||
          Math.abs(deltaLucci) > ctx.config.adminMaxGrantDelta ||
          deltaCash === null ||
          Math.abs(deltaCash) > ctx.config.adminMaxGrantDelta ||
          itemId === null ||
          qty === null ||
          qty > MAX_SHOP_ITEM_QTY ||
          periodDays === null ||
          periodDays > MAX_SHOP_PERIOD_DAYS
        ) {
          return json({ error: "Invalid numeric parameter" }, 400);
        }

        // Currency and item are granted in one transaction; a full bag refuses the whole grant (no partial grant).
        const prevLucci = ch.lucci;
        const granted = ctx.store.grantCurrencyAndItem({
          charSn: ch.sn,
          deltaLucci,
          deltaCash,
          itemId,
          qty,
          periodDays,
        });
        if (!granted.ok) {
          return granted.reason === "bag_full"
            ? json({ error: "Inventory full" }, 409)
            : json({ error: `找不到角色 ${charId}` }, 404);
        }
        const cur = granted;

        updateSessionsForChar(cur.ch, cur.acc, (s) => {
          const ownsAcc = !s.account || s.account.id === cur.acc.id;
          const isLocalChar = s.activeChar?.sn === cur.ch.sn || s.localChars.some((c) => c.sn === cur.ch.sn);
          const isPrimaryChar = (s.localChars[0]?.sn ?? s.activeChar?.sn) === cur.ch.sn;
          if (ownsAcc) {
            s.sendPacket(buildS2C198CashUpdate(cur.acc.cash, 0));
          }
          if (!isLocalChar) return;
          if (deltaLucci !== 0) {
            if (isPrimaryChar) {
              s.sendPacket(buildS2C211LucciUpdate(prevLucci, cur.ch.lucci));
            } else {
              s.sendPacket(buildS2C19EnterSuccess(s.activeChars, s.account));
            }
          }
          if (itemId > 0 && !ctx.store.getShopItem(itemId)) {
            s.sendPacket(buildS2C197ItemTemplateTable(buildCatalogItemTemplates(ctx.store, [{ itemId }]), false));
          }
          s.sendPacket(buildS2C194Inventory(s.activeChars.map((c) => ctx.store.getInventory(c.sn))));
          if (itemId > 0) {
            s.sendPacket(
              buildS2C203InventoryDelta(
                s.activeChars.map((c) =>
                  c.sn === cur.ch.sn
                    ? [{ kind: 201, itemId, qtyOrVal: qty, isReceive: true, senderOrTarget: "[系統]" }]
                    : [],
                ),
              ),
            );
          }
        });
        return json({
          ok: true,
          lucci: cur.ch.lucci,
          cash: cur.acc.cash,
          message: `已發放給 ${ch.char_id}`,
        });
      }

      case "/api/hackban": {
        const target = String(body.target ?? "").trim();
        const minutes = parseFiniteInt(body.minutes, Number.NaN, 0);
        if (!target || minutes === null || minutes > MAX_ACCOUNT_RESTRICTION_MINUTES) {
          return json({ error: "Invalid hackban request" }, 400);
        }
        const until = temporaryAccountRestrictionUntilMs(minutes * 60_000);
        const targetChar = ctx.store.getCharacterByCharId(target) ?? ctx.store.getCharacterByNick(target);
        const targetAcc = targetChar
          ? ctx.store.getAccountById(targetChar.account_id)
          : ctx.store.getAccountByUsername(target);
        if (until > 0 && targetAcc) {
          ctx.store.setAccountBan(targetAcc.username, until);
        }
        let kicked = 0;
        for (const s of ctx.getAllSessions()) {
          if (s.closed) continue;
          const matchedSlot = s.localChars.findIndex((c) => c.char_id === target || c.nick === target);
          if (
            matchedSlot >= 0 ||
            s.activeChar?.char_id === target ||
            s.activeChar?.nick === target ||
            s.account?.username === target
          ) {
            s.sendPacket(buildS2C191BannedByHack(matchedSlot >= 0 ? matchedSlot : 0));
            s.sendPacket(buildS2C17ForceDisconnect());
            s.close();
            kicked++;
          }
        }
        return json({
          ok: true,
          kicked,
          bannedUntil: until,
          message: `已對 ${target} 發送外掛處置並中斷 ${kicked} 個連線`,
        });
      }

      case "/api/kick": {
        const target = String(body.target ?? "").trim();
        if (!target) return json({ error: "Missing target" }, 400);
        let kicked = 0;
        for (const s of ctx.getAllSessions()) {
          if (
            !s.closed &&
            (s.localChars.some((c) => c.char_id === target || c.nick === target) ||
              s.activeChar?.char_id === target ||
              s.activeChar?.nick === target ||
              s.account?.username === target)
          ) {
            s.sendPacket(buildS2C17ForceDisconnect());
            s.close();
            kicked++;
          }
        }
        return json({ ok: true, kicked, message: `已中斷 ${kicked} 個連線` });
      }

      case "/api/account/delete": {
        // Destructive hard delete. Requires `confirm` to equal the exact username so a stray request cannot erase data.
        const username = String(body.username ?? "").trim();
        if (!username || body.confirm !== username) {
          return json({ error: "Set confirm to the exact username to delete the account" }, 400);
        }
        const acc = ctx.store.getAccountByUsername(username);
        if (!acc) return json({ error: "Account not found" }, 404);
        // Disconnect every live socket that owns one of its characters, including a 2P primary holding a secondary account's character.
        const ownedSns = new Set(ctx.store.getCharactersByAccount(acc.id).map((c) => c.sn));
        let disconnected = 0;
        for (const s of ctx.getAllSessions()) {
          if (s.closed) continue;
          const ownsSession =
            s.account?.id === acc.id ||
            s.localChars.some((c) => ownedSns.has(c.sn)) ||
            (s.activeChar !== null && ownedSns.has(s.activeChar.sn));
          if (!ownsSession) continue;
          s.sendPacket(buildS2C17ForceDisconnect());
          s.close();
          disconnected++;
        }
        const result = ctx.store.deleteAccount(acc.id);
        if (!result.ok) return json({ error: "Account not found" }, 404);
        return json({
          ok: true,
          deletedCharacters: result.characters,
          disconnected,
          message: `已刪除帳號 ${username}（${result.characters} 個角色），中斷 ${disconnected} 個連線`,
        });
      }

      case "/api/ban": {
        const username = String(body.username ?? "").trim();
        const minutes = parseFiniteInt(body.minutes, Number.NaN, 0);
        if (!username || minutes === null || minutes > MAX_ACCOUNT_RESTRICTION_MINUTES) {
          return json({ error: "Invalid ban request" }, 400);
        }
        const until = temporaryAccountRestrictionUntilMs(minutes * 60_000);
        if (!ctx.store.setAccountBan(username, until)) {
          return json({ error: `找不到帳號 ${username}` }, 404);
        }
        const fresh = ctx.store.getAccountByUsername(username);
        if (until > 0 && fresh) {
          for (const s of ctx.getAllSessions()) {
            if (
              !s.closed &&
              (s.account?.id === fresh.id || s.localChars.some((c) => c.account_id === fresh.id))
            ) {
              s.sendPacket(buildS2C17ForceDisconnect());
              s.close();
            }
          }
        }
        return json({ ok: true, bannedUntil: until, message: until > 0 ? `已封鎖 ${username}` : `已解鎖 ${username}` });
      }

      case "/api/mute": {
        const username = String(body.username ?? "").trim();
        const minutes = parseFiniteInt(body.minutes, Number.NaN, 0);
        if (!username || minutes === null || minutes > MAX_ACCOUNT_RESTRICTION_MINUTES) {
          return json({ error: "Invalid mute request" }, 400);
        }
        const until = temporaryAccountRestrictionUntilMs(minutes * 60_000);
        if (!ctx.store.setAccountMute(username, until)) {
          return json({ error: `找不到帳號 ${username}` }, 404);
        }
        const fresh = ctx.store.getAccountByUsername(username);
        if (fresh) {
          for (const s of ctx.getAllSessions()) {
            if (s.closed) continue;
            if (s.account?.id === fresh.id || s.localChars.some((c) => c.account_id === fresh.id)) {
              if (s.account?.id === fresh.id) s.account = toSessionAccount(fresh);
              s.sendPacket(
                buildS2C49System(until > 0 ? `[系統] 您已被管理員禁言 ${minutes} 分鐘` : "[系統] 您的禁言已解除"),
              );
              if (until > 0) {
                const days = minutes === 0 ? 0 : Math.min(MAX_U8, Math.max(1, Math.ceil(minutes / 1440)));
                s.sendPacket(buildS2C185UserRestrict(1, days));
              }
            }
          }
        }
        return json({ ok: true, mutedUntil: until, message: until > 0 ? `已禁言 ${username}` : `已解除禁言 ${username}` });
      }

      case "/api/shop": {
        if (
          body.price_lucci === undefined ||
          body.price_lucci === null ||
          body.price_cash === undefined ||
          body.price_cash === null
        ) {
          return json({ error: "price_lucci and price_cash are required" }, 400);
        }
        const itemId = parseFiniteInt(body.item_id, -1, 1, MAX_U32);
        const name = (String(body.name ?? "新道具").trim() || "新道具").slice(0, 64);
        const slotType = parseFiniteInt(body.slot_type, 2, 0, MAX_U16);
        const partSlot = parseFiniteInt(body.part_slot, 1, 0, MAX_U8);
        const priceLucci = parseFiniteInt(body.price_lucci, 0, 0, MAX_U32);
        const priceCash = parseFiniteInt(body.price_cash, 0, 0, MAX_CASH);
        const periodDays = parseFiniteInt(body.period_days, ctx.store.economy.defaultItemPeriodDays, 0, MAX_SHOP_PERIOD_DAYS);
        const qty = parseFiniteInt(body.qty, 1, 1, MAX_SHOP_ITEM_QTY);
        if (
          itemId === null ||
          slotType === null ||
          partSlot === null ||
          priceLucci === null ||
          priceCash === null ||
          periodDays === null ||
          qty === null
        ) {
          return json({ error: "Invalid shop item payload" }, 400);
        }
        const nextItem = {
          item_id: itemId,
          name,
          slot_type: slotType,
          part_slot: partSlot,
          price_lucci: priceLucci,
          price_cash: priceCash,
          period_days: periodDays,
          qty,
        };
        let item: ReturnType<GameStore["upsertShopItem"]>;
        try {
          // Preflight the exact resulting SmartStream before committing the catalog row. A count/size
          // overflow must not persist a change that cannot be sent to clients or survive restart.
          buildShopCatalogBytes(ctx.store, nextItem);
          item = ctx.store.upsertShopItem(nextItem);
        } catch (error) {
          if (error instanceof RangeError) {
            return json({ error: "Invalid shop item payload or catalog exceeds SmartStream limits" }, 400);
          }
          throw error;
        }
        ctx.refreshShopCatalog();
        const itemTemplatesPkt = buildS2C197ItemTemplateTable(buildCatalogItemTemplates(ctx.store), false);
        for (const s of ctx.getAllSessions()) {
          if (!s.closed && (s.role === "channel" || s.role === "shop") && s.activeChar) {
            s.sendPacket(itemTemplatesPkt);
          }
        }
        return json({ ok: true, item, message: `已更新商品 #${item.item_id} 並重建 fxstock.ini` });
      }

      case "/api/reward-pools": {
        const poolName = String(body.pool ?? "").trim();
        if (poolName !== "gachapon" && poolName !== "basket") {
          return json({ error: 'pool must be "gachapon" or "basket"' }, 400);
        }
        if (!Array.isArray(body.items)) return json({ error: "items must be an array" }, 400);
        const items: Array<{ slot: number; item_id: number; qty: number; weight: number; label: string; rare: boolean }> = [];
        for (const raw of body.items.slice(0, 101)) {
          if (raw === null || typeof raw !== "object") return json({ error: "Invalid reward pool item" }, 400);
          const item = raw as Record<string, unknown>;
          if (
            typeof item.slot !== "number" || !Number.isInteger(item.slot) ||
            typeof item.item_id !== "number" || !Number.isInteger(item.item_id) ||
            typeof item.qty !== "number" || !Number.isInteger(item.qty) ||
            typeof item.weight !== "number" || !Number.isInteger(item.weight)
          ) {
            return json({ error: "slot, item_id, qty, and weight must be integers" }, 400);
          }
          if (item.rare !== undefined && typeof item.rare !== "boolean") {
            return json({ error: "rare must be a boolean when present" }, 400);
          }
          items.push({
            slot: item.slot,
            item_id: item.item_id,
            qty: item.qty,
            weight: item.weight,
            label: typeof item.label === "string" ? item.label.trim().slice(0, 64) : "",
            rare: item.rare === true,
          });
        }
        if (items.length !== body.items.length || items.length === 0) {
          return json({ error: "Reward pool must contain 1..100 entries" }, 400);
        }
        try {
          const updated = ctx.store.replaceRewardPool(poolName, items);
          return json({ ok: true, pool: poolName, items: updated });
        } catch (error) {
          return json({ error: String(error) }, 400);
        }
      }

      case "/api/item-coupons": {
        const action = String(body.action ?? "set").trim().toLowerCase();
        if (action !== "set" && action !== "remove") return json({ error: 'action must be "set" or "remove"' }, 400);
        const couponItemId = parseFiniteInt(body.coupon_item_id, 0, 1, MAX_U32);
        if (couponItemId === null) return json({ error: "Invalid coupon_item_id" }, 400);
        if (action === "remove") {
          const removed = ctx.store.removeItemCouponRule(couponItemId);
          return json({ ok: true, removed });
        }
        const rewardItemId = parseFiniteInt(body.reward_item_id, 0, 1, MAX_U32);
        const rewardQty = parseFiniteInt(body.reward_qty, 1, 1);
        const periodDays = parseFiniteInt(body.period_days, ctx.store.economy.defaultItemPeriodDays, 0);
        if (rewardItemId === null || rewardQty === null || rewardQty > MAX_SHOP_ITEM_QTY || periodDays === null || periodDays > MAX_SHOP_PERIOD_DAYS) {
          return json({ error: "Invalid item coupon rule" }, 400);
        }
        try {
          const rule = ctx.store.setItemCouponRule({
            coupon_item_id: couponItemId,
            reward_item_id: rewardItemId,
            reward_qty: rewardQty,
            period_days: periodDays,
          });
          return json({ ok: true, rule });
        } catch (error) {
          return json({ error: String(error) }, 400);
        }
      }

      case "/api/coupons": {
        const code = String(body.code ?? "").trim().toUpperCase();
        if (!code) return json({ error: "Missing coupon code" }, 400);
        if (code.length > MAX_COUPON_CODE_CHARS) return json({ error: `Coupon code must be at most ${MAX_COUPON_CODE_CHARS} characters` }, 400);
        const days = parseFiniteInt(body.days, DEFAULT_COUPON_DAYS, 1, MAX_SHOP_PERIOD_DAYS);
        const rewardItemId = parseFiniteInt(body.reward_item_id, 0, 0, MAX_U32);
        const rewardLucci = parseFiniteInt(body.reward_lucci, 0, 0, ctx.store.economy.maxLucci);
        const rewardCash = parseFiniteInt(body.reward_cash, 0, 0, MAX_CASH);
        const maxUses = parseFiniteInt(body.max_uses, DEFAULT_COUPON_MAX_USES, 1, MAX_U32);
        if (
          days === null ||
          days > MAX_SHOP_PERIOD_DAYS ||
          rewardItemId === null ||
          rewardLucci === null ||
          rewardCash === null ||
          maxUses === null
        ) {
          return json({ error: "Invalid coupon payload" }, 400);
        }
        try {
          const coupon = ctx.store.createCoupon({
            code,
            reward_item_id: rewardItemId,
            reward_lucci: rewardLucci,
            reward_cash: rewardCash,
            max_uses: maxUses,
            expires_at_ms: Date.now() + days * MS_PER_DAY,
          });
          return json({ ok: true, coupon, message: `已建立序號 ${coupon.code}` });
        } catch (error) {
          if (error instanceof RangeError) return json({ error: "Invalid coupon payload" }, 400);
          throw error;
        }
      }

      case "/api/guilds": {
        const guildIdParam = body.guildId !== undefined ? parseFiniteInt(body.guildId, 0, 1) : null;
        if (body.guildId !== undefined && guildIdParam === null) return json({ error: "Invalid guildId" }, 400);
        const notice = body.notice !== undefined ? String(body.notice).trim().slice(0, 256) : undefined;
        const name = String(body.name ?? "").trim().slice(0, 32);
        const charId = String(body.charId ?? "").trim();
        const character = charId ? ctx.store.getCharacterByCharId(charId) : null;
        if (charId && !character) return json({ error: `找不到角色 ${charId}` }, 404);
        if (!name && guildIdParam === null) return json({ error: "Missing guild name or guildId" }, 400);
        let guild =
          guildIdParam !== null
            ? ctx.store.getGuild(guildIdParam)
            : name
              ? ctx.store.createGuild(name)
              : null;
        if (!guild) return json({ error: "Guild not found" }, 404);
        if (notice !== undefined) {
          ctx.store.setGuildNotice(guild.id, notice);
          guild = ctx.store.getGuild(guild.id) ?? guild;
          for (const s of ctx.getAllSessions()) {
            if (s.closed || s.role !== "channel" || !s.activeChar) continue;
            if (!s.activeChars.some((c) => c.guild_id === guild!.id)) continue;
            s.sendPacket(
              buildS2C256GuildSync(
                s.activeChars.map((c) => ({
                  char: c,
                  guildIconVer: c.guild_id ? (ctx.store.getGuild(c.guild_id)?.icon_ver ?? 0) : 0,
                  idDecoItemId: extractIdDecoItemId(ctx.store.getInventory(c.sn)),
                })),
              ),
            );
            s.sendPacket(buildS2C65GuildIconMeta(guild.id, guild.name, guild.icon_ver));
          }
        }
        if (character) {
          const updated = ctx.store.setCharacterGuild(character.sn, guild.id)!;
          updateSessionsForChar(updated, undefined, (s) => {
            if (s.activeChar?.sn !== updated.sn && !s.localChars.some((c) => c.sn === updated.sn)) return;
            s.sendPacket(
              buildS2C256GuildSync(
                s.activeChars.map((c) => ({
                  char: c,
                  guildIconVer: c.guild_id ? (ctx.store.getGuild(c.guild_id)?.icon_ver ?? 0) : 0,
                  idDecoItemId: extractIdDecoItemId(ctx.store.getInventory(c.sn)),
                })),
              ),
            );
            s.sendPacket(buildS2C65GuildIconMeta(guild.id, guild.name, guild.icon_ver));
          });
        }
        return json({ ok: true, guild, message: `公會 ${guild.name} 已更新` });
      }

      case "/api/friends": {
        const charId = String(body.charId ?? "").trim();
        const targetCharId = String(body.targetCharId ?? "").trim();
        const action = String(body.action ?? "add").trim().toLowerCase();
        if (action !== "add" && action !== "remove") return json({ error: 'action must be "add" or "remove"' }, 400);
        if (!charId || !targetCharId) return json({ error: "Missing charId or targetCharId" }, 400);
        const owner = ctx.store.getCharacterByCharId(charId);
        const target = ctx.store.getCharacterByCharId(targetCharId);
        if (!owner || !target) return json({ error: "找不到角色" }, 404);
        if (action === "remove") {
          ctx.store.removeFriend(owner.sn, target.sn);
        } else {
          if (owner.sn === target.sn) return json({ error: "無法加自己為好友" }, 400);
          ctx.store.addFriend(owner.sn, target.char_id);
        }
        const onlineCharSns = new Set<number>();
        for (const peer of ctx.getAllSessions()) {
          if (peer.closed || peer.role !== "channel" || peer.stage === STAGE_ID.SELECT_SERVER) continue;
          for (const lc of peer.activeChars) onlineCharSns.add(lc.sn);
        }
        for (const s of ctx.getAllSessions()) {
          if (s.closed || s.role !== "channel" || !s.activeChar) continue;
          if (s.activeChar.sn !== owner.sn && !s.localChars.some((c) => c.sn === owner.sn)) continue;
          const merged: CharacterRow[] = [];
          const seen = new Set<number>();
          for (const f of ctx.store.getFriends(s.activeChar.sn)) {
            if (!seen.has(f.sn)) {
              seen.add(f.sn);
              merged.push(f);
            }
          }
          if (s.activeChar.guild_id) {
            for (const gm of ctx.store.getGuildMembers(s.activeChar.guild_id)) {
              if (gm.sn !== s.activeChar.sn && !seen.has(gm.sn)) {
                seen.add(gm.sn);
                merged.push(gm);
              }
            }
          }
          s.sendPacket(
            buildS2C66Friends(
              0,
              merged.slice(0, 11).map((c) => ({
                char: c,
                isOnline: onlineCharSns.has(c.sn),
                guildIconVer: c.guild_id ? (ctx.store.getGuild(c.guild_id)?.icon_ver ?? 0) : 0,
                idDecoItemId: extractIdDecoItemId(ctx.store.getInventory(c.sn)),
              })),
            ),
          );
        }
        return json({
          ok: true,
          message:
            action === "remove"
              ? `已移除 ${owner.char_id} 的好友 ${target.char_id}`
              : `已將 ${target.char_id} 加為 ${owner.char_id} 的好友`,
        });
      }

      default:
        return null;
    }
  };

  const adminHost = resolveAdminBindHost(ctx.config);
  const srv = Bun.serve({
    hostname: adminHost,
    port: ctx.config.adminPort,
    tls,
    maxRequestBodySize: ctx.config.adminMaxBodyBytes,
    async fetch(req, server) {
      const url = new URL(req.url);
      const remoteIp = server.requestIP(req)?.address ?? "";
      // Audit every mutating or unauthenticated admin request. Only the route, outcome and the operator-named
      // identifier are stored; bodies, tokens and passwords never reach the audit table.
      const audit = (status: number, target = ""): void => {
        try {
          ctx.store.recordAdminAudit({
            remoteIp: maskRemoteIpForAudit(remoteIp, ctx.config.adminAuditIpMode),
            method: req.method,
            route: url.pathname,
            status,
            target,
          });
        } catch (err) {
          console.error("[admin-audit] failed to record request:", err);
        }
      };
      // Origin equality alone is vulnerable to DNS rebinding when the loopback-only admin has no token:
      // both Host-derived `url.origin` and Origin can be the attacker's hostname.
      if (isLoopbackBindHost(adminHost) && !isLoopbackBindHost(url.hostname)) {
        return json({ error: "Forbidden" }, 403);
      }
      const origin = req.headers.get("origin");
      if (origin && origin !== url.origin) return json({ error: "Forbidden" }, 403);
      if (req.method === "OPTIONS") return new Response(null, { status: 204 });

      if (req.method === "GET" && url.pathname === "/") {
        return new Response(ADMIN_HTML, {
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "frame-ancestors 'none'",
            "Referrer-Policy": "no-referrer",
          },
        });
      }

      if (url.pathname.startsWith("/api/")) {
        const nowMs = Date.now();
        if (adminAuthBlocked(remoteIp, nowMs)) {
          audit(429);
          return json({ error: "Too Many Requests" }, 429);
        }
        if (!checkAuth(req)) {
          recordAdminAuthFailure(remoteIp, nowMs);
          audit(401);
          return json({ error: "Unauthorized" }, 401);
        }
      }

      if (req.method === "GET") {
        return handleGet(url.pathname) ?? json({ error: "Not Found" }, 404);
      }
      if (req.method === "POST") {
        let parsedBody: unknown;
        try {
          parsedBody = await req.json();
        } catch {
          return json({ error: "Invalid JSON body" }, 400);
        }
        if (!parsedBody || typeof parsedBody !== "object" || Array.isArray(parsedBody)) {
          return json({ error: "Request body must be a JSON object" }, 400);
        }
        const body = parsedBody as Record<string, unknown>;
        const response = handlePost(url.pathname, body) ?? json({ error: "Not Found" }, 404);
        const identifier = [body.username, body.charId, body.target, body.pool, body.code].find(
          (v) => typeof v === "string" && v.length > 0,
        );
        let auditTarget = typeof identifier === "string" ? identifier : "";
        // The audit row is written after the handler runs, so a deleted account's name would survive in it.
        // For account deletion, keep the name only while it still names a live account (the scrub inside
        // deleteAccount cannot reach rows written afterwards).
        if (url.pathname === "/api/account/delete") {
          const named = typeof body.username === "string" ? body.username.trim() : "";
          if (named && !ctx.store.getAccountByUsername(named)) auditTarget = DELETED_CHAR_ID_MARKER;
        }
        audit(response.status, auditTarget);
        return response;
      }

      return json({ error: "Not Found" }, 404);
    },
  });

  return {
    port: srv.port ?? ctx.config.adminPort,
    stop: () => srv.stop(true),
  };
}
