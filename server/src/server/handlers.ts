import { C2S_OP, type EXCHANGE_ACTION, type StageId, formatC2SOp } from "../protocol/opcodes.ts";
import { type DecodedFrame, PacketReader, PacketTruncatedError } from "../protocol/packet.ts";
import { handleAuthPacket } from "./handlers/auth.ts";
import { RouterRuntime, type ServerRouterContext } from "./handlers/context.ts";
import { handleGamePacket } from "./handlers/game.ts";
import { handleLobbyPacket } from "./handlers/lobby.ts";
import { handleShopPacket } from "./handlers/shop.ts";
import { handleSocialPacket } from "./handlers/social.ts";
import type { ClientSession } from "./session.ts";
import { SHOP_TRACE_OPS, traceShop } from "./shop-trace.ts";

export type { ServerRouterContext } from "./handlers/context.ts";

// A channel listener keeps its TCP socket after C2S 12. Until a valid re-entry path
// completes, only native same-channel Lobby resume (296/301), select-server character
// sync, and explicit shop-denial probes may reach non-auth handlers.
const REVOKED_CHANNEL_ALLOWED_OPS = new Set<number>([
  C2S_OP.REFRESH_LOBBY_SOCIAL_LISTS,
  C2S_OP.SET_LOCAL_CHAR_TYPE,
  C2S_OP.LOBBY_VERIFY_ACK,
  C2S_OP.SHOP_SERVER_AUTH,
  C2S_OP.SINGLE_SERVER_ENTER_SHOP,
]);

export class PacketRouter {
  private readonly rt: RouterRuntime;

  constructor(ctx: ServerRouterContext) {
    this.rt = new RouterRuntime(ctx);
  }

  redirectToStage(session: ClientSession, stage: StageId, force = false): void {
    this.rt.redirectToStage(session, stage, force);
  }

  cleanupExchange(
    session: ClientSession,
    reasonAct?: typeof EXCHANGE_ACTION.LEAVE_6 | typeof EXCHANGE_ACTION.LEAVE_11,
  ): void {
    this.rt.cleanupExchange(session, reasonAct);
  }

  clearSessionRateLimits(sessionId: number): void {
    this.rt.clearSessionRateLimits(sessionId);
  }

  clearPendingSocialRequests(session: ClientSession): void {
    this.rt.clearPendingSocialRequests(session);
  }

  dispatch(session: ClientSession, frame: DecodedFrame): boolean {
    if (session.closed) return false;
    if (frame.payload.length < 2) {
      console.warn(
        `[router:${session.id}/${session.role}] malformed C2S frame: missing 2-byte opcode (len=${frame.payload.length})`,
      );
      session.close();
      return true;
    }
    const r = new PacketReader(frame.payload, frame.degree);
    const op = r.u16();

    if (SHOP_TRACE_OPS.has(op)) {
      traceShop(
        session,
        `recv ${formatC2SOp(op)} len=${frame.payload.length} stage=${session.stage} account=${session.account ? 1 : 0} activeChar=${session.activeChar ? 1 : 0}`,
      );
    }

    try {
      if (handleAuthPacket(this.rt, session, op, r)) return true;
      if (
        session.role === "channel" &&
        session.channelEntryRevoked &&
        !REVOKED_CHANNEL_ALLOWED_OPS.has(op)
      ) {
        return true;
      }
      if (handleLobbyPacket(this.rt, session, op, r)) return true;
      if (handleSocialPacket(this.rt, session, op, r)) return true;
      if (handleShopPacket(this.rt, session, op, r)) return true;
      if (handleGamePacket(this.rt, session, op, r, frame)) return true;
      if (SHOP_TRACE_OPS.has(op)) traceShop(session, `unhandled ${formatC2SOp(op)} (no handler accepted it)`);
      return false;
    } catch (err) {
      if (err instanceof PacketTruncatedError) {
        console.warn(`[router:${session.id}/${session.role}] truncated C2S ${formatC2SOp(op)}: ${err.message}`);
        // A complete TCP frame with an incomplete opcode body is malformed, not a partial
        // stream read. Stop this session so later frames cannot continue after a failed parse.
        session.close();
        return true;
      }
      throw err;
    }
  }
}
