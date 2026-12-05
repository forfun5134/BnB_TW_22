import { type EXCHANGE_ACTION, type StageId, formatC2SOp } from "../protocol/opcodes.ts";
import { type DecodedFrame, PacketReader } from "../protocol/packet.ts";
import { handleAuthPacket } from "./handlers/auth.ts";
import { RouterRuntime, type ServerRouterContext } from "./handlers/context.ts";
import { handleGamePacket } from "./handlers/game.ts";
import { handleLobbyPacket } from "./handlers/lobby.ts";
import { handleShopPacket } from "./handlers/shop.ts";
import { handleSocialPacket } from "./handlers/social.ts";
import type { ClientSession } from "./session.ts";

export type { ServerRouterContext } from "./handlers/context.ts";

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

  dispatch(session: ClientSession, frame: DecodedFrame): boolean {
    if (frame.payload.length < 2) return false;
    const r = new PacketReader(frame.payload, frame.degree);
    const op = r.u16();

    try {
      if (handleAuthPacket(this.rt, session, op, r)) return true;
      if (handleLobbyPacket(this.rt, session, op, r)) return true;
      if (handleSocialPacket(this.rt, session, op, r)) return true;
      if (handleShopPacket(this.rt, session, op, r)) return true;
      if (handleGamePacket(this.rt, session, op, r, frame)) return true;
      return false;
    } catch (err) {
      if (err instanceof RangeError) {
        console.warn(`[router:${session.id}/${session.role}] truncated C2S ${formatC2SOp(op)}: ${err.message}`);
        return true;
      }
      throw err;
    }
  }
}
