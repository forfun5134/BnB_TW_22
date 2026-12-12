import { C2S_OP } from "../protocol/opcodes.ts";

/**
 * Diagnostic trace for the shop entry path (C2S 37 / 38 / 269 / 316 / 317).
 *
 * Shop clicks are rare, so these lines are always emitted. They record which packet arrived,
 * the session stage, and which branch the server took. They never include tickets, tokens,
 * passwords, or payload bytes.
 */
export interface ShopTraceSession {
  readonly id: number;
  readonly role: string;
}

/** Opcodes whose arrival is traced in `dispatch` before any handler runs. */
export const SHOP_TRACE_OPS: ReadonlySet<number> = new Set<number>([
  C2S_OP.STAGE_TRANSITION_REQUEST,
  C2S_OP.SHOP_SERVER_AUTH,
  C2S_OP.SHOP_OPEN_OR_TAB_READY,
  C2S_OP.SINGLE_SERVER_ENTER_SHOP,
  C2S_OP.LEAVE_SHOP,
]);

export function traceShop(session: ShopTraceSession, message: string): void {
  console.log(`[shop:${session.id}/${session.role}] ${message}`);
}
