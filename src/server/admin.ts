import { assertAdminAccessConfig, isLoopbackBindHost, type ServerConfig } from "../config.ts";
import type { CharacterRow, GameStore } from "../db/store.ts";
import { STAGE_ID } from "../protocol/opcodes.ts";
import { ADMIN_HTML } from "./adminHtml.ts";
import { buildCatalogItemTemplates } from "./handlers/context.ts";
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
  buildS2C282TelemetryRegions,
  buildS2C283TelemetryPairs,
  buildS2C284TelemetryChallenge,
  extractIdDecoItemId,
} from "./packets.ts";
import type { RoomManager } from "./rooms.ts";
import type { ClientSession } from "./session.ts";
import type { UdpServerStats } from "./udp.ts";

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

function parseFiniteInt(raw: unknown, fallback: number, min = -Infinity): number | null {
  const n = Number(raw ?? fallback);
  if (!Number.isFinite(n)) return null;
  const v = Math.trunc(n);
  return v < min ? null : v;
}

export function startAdminServer(ctx: AdminContext): AdminServerHandle | null {
  if (ctx.config.adminPort < 0) return null;
  assertAdminAccessConfig(ctx.config);

  const checkAuth = (req: Request): boolean =>
    !ctx.config.adminToken || (req.headers.get("authorization") ?? "") === `Bearer ${ctx.config.adminToken}`;

  const json = (data: unknown, status = 200): Response =>
    new Response(JSON.stringify(data), {
      status,
      headers: { "Content-Type": "application/json; charset=utf-8" },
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
      if (acc && (!s.account || s.account.id === acc.id)) s.account = acc;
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
        const seq = (nextPingSeq++ >>> 0) || 1;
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
            s.sendPacket(buildS2C282TelemetryRegions([0x401000, 0x402000], seq));
            s.sendPacket(buildS2C284TelemetryChallenge());
          } else if (challenge === "283") {
            s.sendPacket(buildS2C283TelemetryPairs([{ size: 256, addr: 0x401000 }], seq));
            s.sendPacket(buildS2C284TelemetryChallenge());
          } else if (challenge === "284") {
            s.sendPacket(buildS2C284TelemetryChallenge());
          } else {
            s.pendingPing = { seq, token, sentAtMs: Date.now(), sentTick };
            s.sendPacket(buildS2C265PingEcho(sentTick, token, seq));
            if (challenge === "all") {
              s.sendPacket(buildS2C281TelemetryChallenge());
              s.sendPacket(buildS2C282TelemetryRegions([0x401000, 0x402000], seq));
              s.sendPacket(buildS2C283TelemetryPairs([{ size: 256, addr: 0x401000 }], seq));
              s.sendPacket(buildS2C284TelemetryChallenge());
            }
          }
          probed++;
        }
        return json({ ok: true, probed, seq, token, sentTick });
      }

      case "/api/slot_percent": {
        const target = String(body.target ?? "").trim();
        const slot = parseFiniteInt(body.slot, 0, 0);
        const percent = parseFiniteInt(body.percent, 100, 0);
        const message = String(body.message ?? "").trim().slice(0, 256);
        if (slot === null || slot > 7 || percent === null || percent > 255) {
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
        const ids = Array.isArray(body.ids)
          ? body.ids.map((x) => String(x).trim().slice(0, 32)).filter(Boolean).slice(0, 1024)
          : [];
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
        const style =
          body.style === "speaker"
            ? "speaker"
            : body.style === "banner"
              ? "banner"
              : body.style === "admin122"
                ? "admin122"
                : body.style === "slot120"
                  ? "slot120"
                  : "system";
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
        const level = body.level !== undefined ? parseFiniteInt(body.level, 1, 1) : undefined;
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
        const rawItems = Array.isArray(body.itemIds) ? body.itemIds : [];
        const itemIds = rawItems
          .map((n) => Number(n))
          .filter((n) => Number.isFinite(n) && n >= 0)
          .slice(0, 8);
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
        const itemId = parseFiniteInt(body.itemId, 0, 0);
        const qty = parseFiniteInt(body.qty, 1, 1);
        const periodDays = parseFiniteInt(body.periodDays, 30, 0);
        if (
          deltaLucci === null ||
          Math.abs(deltaLucci) > 100_000_000 ||
          deltaCash === null ||
          Math.abs(deltaCash) > 100_000_000 ||
          itemId === null ||
          qty === null ||
          qty > 999 ||
          periodDays === null ||
          periodDays > 3650
        ) {
          return json({ error: "Invalid numeric parameter" }, 400);
        }

        const prevLucci = ch.lucci;
        const cur = ctx.store.grantCurrency(ch.sn, deltaLucci, deltaCash)!;
        if (itemId > 0) ctx.store.grantItemToChar(ch.sn, itemId, qty, periodDays);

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
        const minutes = parseFiniteInt(body.minutes, 0, 0);
        if (!target || minutes === null || minutes > 5_256_000) {
          return json({ error: "Invalid hackban request" }, 400);
        }
        const until = minutes > 0 ? Date.now() + minutes * 60_000 : 0;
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

      case "/api/ban": {
        const username = String(body.username ?? "").trim();
        const minutes = parseFiniteInt(body.minutes, 0, 0);
        if (!username || minutes === null || minutes > 5_256_000) {
          return json({ error: "Invalid ban request" }, 400);
        }
        const until = minutes > 0 ? Date.now() + minutes * 60_000 : 0;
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
        const minutes = parseFiniteInt(body.minutes, 0, 0);
        if (!username || minutes === null || minutes > 5_256_000) {
          return json({ error: "Invalid mute request" }, 400);
        }
        const until = minutes > 0 ? Date.now() + minutes * 60_000 : 0;
        if (!ctx.store.setAccountMute(username, until)) {
          return json({ error: `找不到帳號 ${username}` }, 404);
        }
        const fresh = ctx.store.getAccountByUsername(username);
        if (fresh) {
          for (const s of ctx.getAllSessions()) {
            if (s.closed) continue;
            if (s.account?.id === fresh.id || s.localChars.some((c) => c.account_id === fresh.id)) {
              if (s.account?.id === fresh.id) s.account = fresh;
              s.sendPacket(
                buildS2C49System(until > 0 ? `[系統] 您已被管理員禁言 ${minutes} 分鐘` : "[系統] 您的禁言已解除"),
              );
              if (until > 0) {
                const days = minutes === 0 ? 0 : Math.min(255, Math.max(1, Math.ceil(minutes / 1440)));
                s.sendPacket(buildS2C185UserRestrict(1, days));
              }
            }
          }
        }
        return json({ ok: true, mutedUntil: until, message: until > 0 ? `已禁言 ${username}` : `已解除禁言 ${username}` });
      }

      case "/api/shop": {
        const itemId = parseFiniteInt(body.item_id, -1, 1);
        const name = (String(body.name ?? "新道具").trim() || "新道具").slice(0, 64);
        const slotType = parseFiniteInt(body.slot_type, 2, 0);
        const partSlot = parseFiniteInt(body.part_slot, 1, 0);
        const priceLucci = parseFiniteInt(body.price_lucci, 0, 0);
        const priceCash = parseFiniteInt(body.price_cash, 0, 0);
        const periodDays = parseFiniteInt(body.period_days, 30, 0);
        const qty = parseFiniteInt(body.qty, 1, 1);
        if (
          itemId === null ||
          slotType === null ||
          partSlot === null ||
          priceLucci === null ||
          priceCash === null ||
          periodDays === null ||
          periodDays > 3650 ||
          qty === null ||
          qty > 999
        ) {
          return json({ error: "Invalid shop item payload" }, 400);
        }
        const item = ctx.store.upsertShopItem({
          item_id: itemId,
          name,
          slot_type: slotType,
          part_slot: partSlot,
          price_lucci: priceLucci,
          price_cash: priceCash,
          period_days: periodDays,
          qty,
        });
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
        const items: Array<{ slot: number; item_id: number; qty: number; weight: number; label: string }> = [];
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
          items.push({
            slot: item.slot,
            item_id: item.item_id,
            qty: item.qty,
            weight: item.weight,
            label: typeof item.label === "string" ? item.label.trim().slice(0, 64) : "",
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
        const couponItemId = parseFiniteInt(body.coupon_item_id, 0, 1);
        if (couponItemId === null) return json({ error: "Invalid coupon_item_id" }, 400);
        if (action === "remove") {
          const removed = ctx.store.removeItemCouponRule(couponItemId);
          return json({ ok: true, removed });
        }
        const rewardItemId = parseFiniteInt(body.reward_item_id, 0, 1);
        const rewardQty = parseFiniteInt(body.reward_qty, 1, 1);
        const periodDays = parseFiniteInt(body.period_days, 30, 0);
        if (rewardItemId === null || rewardQty === null || rewardQty > 999 || periodDays === null || periodDays > 3650) {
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
        const code = String(body.code ?? "").trim().toUpperCase().slice(0, 64);
        if (!code) return json({ error: "Missing coupon code" }, 400);
        const days = parseFiniteInt(body.days, 90, 1);
        const rewardItemId = parseFiniteInt(body.reward_item_id, 0, 0);
        const rewardLucci = parseFiniteInt(body.reward_lucci, 0, 0);
        const rewardCash = parseFiniteInt(body.reward_cash, 0, 0);
        const maxUses = parseFiniteInt(body.max_uses, 100, 1);
        if (
          days === null ||
          days > 3650 ||
          rewardItemId === null ||
          rewardLucci === null ||
          rewardCash === null ||
          maxUses === null
        ) {
          return json({ error: "Invalid coupon payload" }, 400);
        }
        const coupon = ctx.store.createCoupon({
          code,
          reward_item_id: rewardItemId,
          reward_lucci: rewardLucci,
          reward_cash: rewardCash,
          max_uses: maxUses,
          expires_at_ms: Date.now() + days * 86_400_000,
        });
        return json({ ok: true, coupon, message: `已建立序號 ${coupon.code}` });
      }

      case "/api/guilds": {
        const guildIdParam = body.guildId !== undefined ? parseFiniteInt(body.guildId, 0, 1) : null;
        if (body.guildId !== undefined && guildIdParam === null) return json({ error: "Invalid guildId" }, 400);
        const notice = body.notice !== undefined ? String(body.notice).trim().slice(0, 256) : undefined;
        const name = String(body.name ?? "").trim().slice(0, 32);
        const charId = String(body.charId ?? "").trim();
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
        if (charId) {
          const ch = ctx.store.getCharacterByCharId(charId);
          if (!ch) return json({ error: `找不到角色 ${charId}` }, 404);
          const updated = ctx.store.setCharacterGuild(ch.sn, guild.id)!;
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

  const srv = Bun.serve({
    hostname: ctx.config.bindHost,
    port: ctx.config.adminPort,
    async fetch(req) {
      const url = new URL(req.url);
      // Origin equality alone is vulnerable to DNS rebinding when the loopback-only admin has no token:
      // both Host-derived `url.origin` and Origin can be the attacker's hostname.
      if (isLoopbackBindHost(ctx.config.bindHost) && !isLoopbackBindHost(url.hostname)) {
        return json({ error: "Forbidden" }, 403);
      }
      const origin = req.headers.get("origin");
      if (origin && origin !== url.origin) return json({ error: "Forbidden" }, 403);
      if (req.method === "OPTIONS") return new Response(null, { status: 204 });

      if (req.method === "GET" && url.pathname === "/") {
        return new Response(ADMIN_HTML, {
          headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
        });
      }

      if (url.pathname.startsWith("/api/") && !checkAuth(req)) {
        return json({ error: "Unauthorized" }, 401);
      }

      if (req.method === "GET") {
        return handleGet(url.pathname) ?? json({ error: "Not Found" }, 404);
      }
      if (req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as Record<string, unknown>;
        return handlePost(url.pathname, body) ?? json({ error: "Not Found" }, 404);
      }

      return json({ error: "Not Found" }, 404);
    },
  });

  return {
    port: srv.port ?? ctx.config.adminPort,
    stop: () => srv.stop(true),
  };
}
