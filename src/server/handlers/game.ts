import {
  C2S_OP,
  GAME_EVENT_SUB_OP,
  NPC_AI_ACTION,
  RABBIT_CATCH_SUB_OP,
  ROOM_MODE,
  ROOM_STATE_FLAG,
  S2C_OP,
  TIMEBOMB_SUB_OP,
} from "../../protocol/opcodes.ts";
import { type DecodedFrame, type PacketReader, PacketWriter } from "../../protocol/packet.ts";
import { TILE_BOARD_COLS, TILE_BOARD_ROWS } from "../../protocol/fxidx.ts";
import {
  buildS2C21Chat,
  buildS2C49System,
  buildS2C137BombExplode,
  buildS2C138BombPlace,
  buildS2C139BombMove,
  buildS2C140BombChain,
  buildS2C141TrapBubble,
  buildS2C142TileDestroy,
  buildS2C145Dart,
  buildS2C146KickBomb,
  buildS2C151ItemBatch,
  buildS2C154BubblePop,
  buildS2C156SpawnSync,
  buildS2C157SuddenDeath,
  buildS2C170TimedItem,
  buildS2C171ItemThrow,
  buildS2C175SyncObjCreate,
  buildS2C177SyncObjDestroy,
  buildS2C178BulaSync,
  buildS2C179BulaCapture,
  buildS2C180SpawnItem,
} from "../packets.ts";
import type { ClientSession } from "../session.ts";
import type { RoomState } from "../types.ts";
import type { RouterRuntime } from "./context.ts";
import { executeGmCommand } from "./shop.ts";

/** Used only when Fx.idd is unavailable. Verified against the repository's TW v22 Fx.idd (131 items, kinds 0..130) by tests/fx-assets.test.ts. */
export const FALLBACK_FX_ITEM_KIND_COUNT = 131;
// Per-frame limits are local resource protections, not CA.exe protocol maxima.
const MAX_DYNAMIC_ITEM_SPAWN_BATCH_CELLS = 64;
// C2S 138 count is a u8; cap fan-out per request as a local resource policy.
const MAX_GAME_TILE_DESTROY_BATCH_COUNT = 64;
/** 每房間同步物件 owner 表上限（本地記憶體政策；超過即忽略新建立的同步物件）。 */
const MAX_SYNC_OBJECT_OWNERS_PER_ROOM = 512;
/** GAME_INTEGRITY_WARNING_LOG 的道具名稱字串上限（位元組，本地解析政策）。 */
const MAX_INTEGRITY_ITEM_NAME_BYTES = 64;
// CA.exe `sub_4E1424` emits at most one drop per 13x15 board cell (`TILE_BOARD_ROWS * TILE_BOARD_COLS`).
const MAX_ELIMINATE_DROPS = TILE_BOARD_ROWS * TILE_BOARD_COLS;

const GAME_RELAY_RATE_LIMITED_OPS = new Set<number>([
  C2S_OP.GAME_PLACE_BOMB,
  C2S_OP.GAME_BOMB_MOVE_OR_PUSH,
  C2S_OP.GAME_BOMB_EXPLODE,
  C2S_OP.GAME_BOMB_CHAIN_SYNC,
  C2S_OP.GAME_TRAP_OR_ITEM_TRIGGER,
  C2S_OP.GAME_DESTROY_TILE,
  C2S_OP.GAME_PLAYER_EVENT_ACTION,
  C2S_OP.STAGE_CLEAR_MAP_SYNC,
  C2S_OP.NPC_STATE_SYNC_115,
  C2S_OP.NPC_ACTION_FLAG,
  C2S_OP.NPC_SCRIPT_EMOTE,
  C2S_OP.NPC_AI_EVENT,
  C2S_OP.NPC_BOSS_OR_GHOST_ACTION,
  C2S_OP.GAME_SPAWN_ACK,
  C2S_OP.GAME_ITEM_SYNC_MISMATCH,
  C2S_OP.GAME_DIAGNOSTIC_REPORT,
  C2S_OP.GAME_INTEGRITY_WARNING_LOG,
  C2S_OP.GAME_THROW_DART,
  C2S_OP.GAME_KICK_BOMB,
  C2S_OP.GAME_CHAT_BALLOON,
  C2S_OP.GAME_BUBBLE_POP_NEEDLE,
  C2S_OP.GAME_SUDDEN_DEATH_STAGE,
  C2S_OP.GAME_CLIENT_LOAD_COMPLETE,
  C2S_OP.GAME_SPAWN_DROPPED_ITEMS,
  C2S_OP.GAME_SPAWN_TILE_ITEM_BATCH,
  C2S_OP.GAME_SPAWN_TIMED_TILE_ITEM,
  C2S_OP.GAME_THROW_OR_DROP_ITEM,
  C2S_OP.NET_SYNC_CREATE_OBJECT,
  C2S_OP.NET_SYNC_DESTROY_OBJECT,
  C2S_OP.GAME_BATCH_DESTROY_TILES,
  C2S_OP.BULA_CAPTURE_TERRITORY,
  C2S_OP.BULA_REQUEST_BOARD_SYNC,
  C2S_OP.GAME_PICKUP_ITEM,
  C2S_OP.GAME_PLAYER_ELIMINATED,
  C2S_OP.TIMEBOMB_ACTION,
  C2S_OP.REQUEST_UDP_SERVER_RELAY,
  C2S_OP.STAGE_CLEAR_FINISH,
]);

function allowDynamicItemEvent(rt: RouterRuntime, session: ClientSession): boolean {
  return rt.allowRateLimitedAction(
    `game-item-spawn:${session.id}`,
    rt.ctx.config.rateLimits.gameDynamicItemEventPerSession,
    rt.ctx.config.rateLimitWindows.gameWindowMs,
  );
}

function isValidFxItemKind(rt: RouterRuntime, itemKind: number): boolean {
  const itemKindCount = rt.ctx.smartData.fxGameData?.items.length ?? FALLBACK_FX_ITEM_KIND_COUNT;
  return Number.isInteger(itemKind) && itemKind >= 0 && itemKind < itemKindCount;
}

function getCoinExtra(rt: RouterRuntime, itemKind: number): { mult: number; pcRoomBonus: number } | undefined {
  const cat = rt.ctx.smartData.fxGameData?.items[itemKind]?.category;
  const isCoin = cat !== undefined ? cat === 97 || cat === 99 : itemKind >= 58 && itemKind <= 72;
  return isCoin ? { mult: 1, pcRoomBonus: 0 } : undefined;
}

function getActiveRoom(rt: RouterRuntime, session: ClientSession, requirePlaying = true): RoomState | null {
  if (session.roomSn === null) return null;
  const rm = rt.ctx.rooms.getRoomForSession(session, session.roomSn);
  if (!rm) return null;
  if (requirePlaying && rm.stateFlag !== ROOM_STATE_FLAG.PLAYING) return null;
  return rm;
}

function handleBombPlace(rt: RouterRuntime, session: ClientSession, rm: RoomState, r: PacketReader): void {
  const localSlot = r.u8();
  const tick = r.u32();
  const row = r.u8();
  const col = r.u8();
  const bombStyle = r.u8();
  const flags = r.u8();
  if (row >= TILE_BOARD_ROWS || col >= TILE_BOARD_COLS) return;
  let throwF1 = 0;
  let throwF2 = 0;
  let throwF3 = 0;
  let extra = 0;
  if ((flags & 0x20) !== 0 && r.remaining >= 5) {
    throwF1 = r.u8();
    throwF2 = r.u8();
    throwF3 = r.u8();
    extra = r.u16();
  }
  const roomSlot = rt.resolveOwnedRoomSlot(rm, session, localSlot);
  if (roomSlot === null) return;
  const bombId = (rm.nextBombId & 0xffff) || 1;
  rm.nextBombId = (bombId % 0xffff) + 1;
  rt.ctx.rooms.broadcastRoom(rm, () =>
    buildS2C138BombPlace({
      slot: roomSlot,
      tick,
      px: col * 40 + 20,
      py: row * 40 + 39,
      row,
      col,
      bombStyle,
      flags,
      bombId,
      extra,
      throwF1,
      throwF2,
      throwF3,
    }),
  );
}

function handleDynamicItemBatch(rt: RouterRuntime, session: ClientSession, rm: RoomState, r: PacketReader): void {
  const cellCnt = r.u8();
  const param5 = r.u16();
  const param4 = r.u16();
  const itemKind = r.u8();
  r.u16(); // param9
  // CA.exe sub_4F165D writes exactly cnt coordinate pairs; never apply a truncated prefix or tail.
  if (r.remaining !== cellCnt * 2 || !isValidFxItemKind(rt, itemKind)) return;

  const validCells: Array<{ row: number; col: number }> = [];
  for (let i = 0; i < cellCnt; i++) {
    const row = r.u8();
    const col = r.u8();
    if (row < TILE_BOARD_ROWS && col < TILE_BOARD_COLS) validCells.push({ row, col });
  }
  if (validCells.length === 0 || !allowDynamicItemEvent(rt, session)) return;

  const itemIdxs = rt.ctx.rooms.allocateDynamicItemIdxs(rm, validCells.map(() => itemKind));
  if (!itemIdxs) return;
  const cells = validCells.map((cell, i) => ({ ...cell, itemIdx: itemIdxs[i]! }));
  rt.ctx.rooms.broadcastRoom(rm, () => buildS2C151ItemBatch(param4, param5, [{ itemKind, cells }]));
}

function handleBulaCapture(rt: RouterRuntime, session: ClientSession, rm: RoomState, r: PacketReader): void {
  if (rm.mode !== ROOM_MODE.BULA) return;

  // C2S 139 carries the actual room slot (see `sub_4FAF56`). Never resolve a foreign occupied slot
  // as though it belonged to the sender: the value is also echoed to every client as territory owner.
  const slotArg = r.u8();
  const slot = rm.slots[slotArg];
  if (!slot || slot.sessionId !== session.id || slot.charSn === null) return;
  const roomSlot = slotArg;

  const cellCnt = r.u8();
  if (r.remaining < cellCnt * 2 + 1) return; // include the trailing drop-count byte
  const cells: Array<{ row: number; col: number }> = [];
  const seenCellKeys = new Set<number>();
  for (let i = 0; i < cellCnt; i++) {
    const row = r.u8();
    const col = r.u8();
    // `CBulaComponent::sub_4F93D6` indexes a 13x15 stack bitmap as `15 * row + col` before
    // checking the tile. Do not echo out-of-board coordinates to clients (e.g. row=13,col=1).
    if (row >= TILE_BOARD_ROWS || col >= TILE_BOARD_COLS) continue;
    const cellKey = row * TILE_BOARD_COLS + col;
    // The native sender emits each newly captured cell only once; reject duplicates and replays
    // to avoid multiplying the client-side `cell_count * pts` score on an already-owned tile.
    if (seenCellKeys.has(cellKey) || rm.bulaOwners?.get(cellKey) === roomSlot) continue;
    seenCellKeys.add(cellKey);
    cells.push({ row, col });
  }
  // Native `sub_4FAF56` only emits C2S 139 when at least one territory cell was captured.
  // Without a valid cell, an untrusted packet must not be usable as a drop-only spawn request.
  if (cells.length === 0) return;

  const declaredDropCnt = r.u8();
  // Local resource cap, not a CA.exe count limit; reject rather than relay only a valid prefix.
  if (
    declaredDropCnt > MAX_DYNAMIC_ITEM_SPAWN_BATCH_CELLS ||
    r.remaining !== declaredDropCnt * 3
  ) return;
  const rawDrops: Array<{ itemKind: number; row: number; col: number }> = [];
  for (let i = 0; i < declaredDropCnt; i++) {
    const itemKind = r.u8();
    const row = r.u8();
    const col = r.u8();
    // `sub_5856A4` returns an Fx item kind (or 0xFF for no drop); do not relay invalid item IDs.
    if (!isValidFxItemKind(rt, itemKind) || row >= TILE_BOARD_ROWS || col >= TILE_BOARD_COLS) continue;
    rawDrops.push({ itemKind, row, col });
  }

  if (!allowDynamicItemEvent(rt, session)) return;
  const itemIdxs = rt.ctx.rooms.allocateDynamicItemIdxs(rm, rawDrops.map((drop) => drop.itemKind));
  if (!itemIdxs) return;
  const drops = rawDrops.map((drop, i) => ({ ...drop, itemIdx: itemIdxs[i]! }));

  if (!rm.bulaOwners) rm.bulaOwners = new Map();
  for (const cell of cells) {
    rm.bulaOwners.set(cell.row * 15 + cell.col, roomSlot);
  }
  rt.ctx.rooms.broadcastRoom(rm, () => buildS2C179BulaCapture(roomSlot, cells, 1, drops));
}

export function handleGamePacket(
  rt: RouterRuntime,
  session: ClientSession,
  op: number,
  r: PacketReader,
  frame: DecodedFrame,
): boolean {
  if (
    GAME_RELAY_RATE_LIMITED_OPS.has(op) &&
    !rt.allowRateLimitedAction(
      `game-relay:${session.id}`,
      rt.ctx.config.rateLimits.gameRelayPerSession,
      rt.ctx.config.rateLimitWindows.gameWindowMs,
    )
  ) {
    return true;
  }

  switch (op) {
    case C2S_OP.GAME_PLACE_BOMB: {
      if (r.remaining < 9) return true;
      const rm = getActiveRoom(rt, session);
      if (rm) handleBombPlace(rt, session, rm, r);
      return true;
    }

    case C2S_OP.GAME_BOMB_MOVE_OR_PUSH: {
      if (r.remaining < 9) return true;
      const rm = getActiveRoom(rt, session);
      if (!rm) return true;
      const packed = r.u8();
      const bombId = r.u16();
      r.u8(); // r1
      r.u8(); // c1
      const r2 = r.u8();
      const c2 = r.u8();
      r.u16();
      if (r2 >= TILE_BOARD_ROWS || c2 >= TILE_BOARD_COLS) return true;
      const action = (packed >> 4) & 0x0f;
      const roomSlot = rt.resolveOwnedRoomSlot(rm, session, packed & 0x0f);
      if (roomSlot === null) return true;
      rt.ctx.rooms.broadcastRoom(rm, () => buildS2C139BombMove(roomSlot, action, bombId, r2, c2));
      return true;
    }

    case C2S_OP.GAME_BOMB_EXPLODE: {
      if (r.remaining < 4) return true;
      const rm = getActiveRoom(rt, session);
      if (!rm) return true;
      const bombId = r.u16();
      r.u8();
      r.u8();
      const delayMs = r.remaining >= 2 ? r.u16() : 0;
      rt.ctx.rooms.broadcastRoom(rm, () => buildS2C137BombExplode([{ bombId, flag: 0, delayMs }]));
      return true;
    }

    case C2S_OP.GAME_BOMB_CHAIN_SYNC: {
      if (r.remaining < 6) return true;
      const rm = getActiveRoom(rt, session);
      if (!rm) return true;
      const b0 = r.u8();
      const b1 = r.u8();
      const b2 = r.u8();
      const b3 = r.u8();
      const b4 = r.u8();
      const roomSlot = rt.resolveOwnedRoomSlot(rm, session, r.u8());
      if (roomSlot === null) return true;
      rt.ctx.rooms.broadcastRoom(rm, () => buildS2C140BombChain(b0, b1, b2, b3, b4, roomSlot));
      return true;
    }

    case C2S_OP.GAME_TRAP_OR_ITEM_TRIGGER:
    case C2S_OP.GAME_DESTROY_TILE: {
      if (r.remaining < 3) return true;
      const rm = getActiveRoom(rt, session, false);
      if (!rm) return true;
      const roomSlot = rt.resolveOwnedRoomSlot(rm, session, r.u8());
      const a = r.u8();
      const b = r.u8();
      if (roomSlot === null) return true;
      rt.ctx.rooms.broadcastRoom(
        rm,
        () =>
          op === C2S_OP.GAME_TRAP_OR_ITEM_TRIGGER
            ? buildS2C141TrapBubble(roomSlot, a, b, getCoinExtra(rt, b))
            : buildS2C142TileDestroy(roomSlot, a, b),
      );
      return true;
    }

    case C2S_OP.GAME_PLAYER_EVENT_ACTION: {
      if (r.remaining < 5) return true;
      const rm = getActiveRoom(rt, session);
      if (!rm) return true;
      const packed = r.u8();
      const subType = (packed >> 4) & 0x0f;
      const rawSlotNibble = packed & 0x0f;
      const ownedRoomSlot = rt.resolveOwnedRoomSlot(rm, session, rawSlotNibble);
      if (subType !== GAME_EVENT_SUB_OP.ELIMINATE && ownedRoomSlot === null) return true;
      const roomSlot = ownedRoomSlot ?? session.roomSlot ?? 0;
      if (subType === GAME_EVENT_SUB_OP.ELIMINATE) {
        // Real CA.exe `sub_4EE839` (`references/decompilation/CA.exe.c:213733`): `u16 tx, u16 ty, u8 killerSlot (255=none), u8 dropCnt, dropCnt x (u8 row, u8 col, u8 kind)`.
        // The payload is fixed-size by construction, so a short or long payload is malformed and is rejected whole.
        if (r.remaining < 4) return true;
        const tx = r.u16();
        const ty = r.u16();
        // Native `sub_4EE839` always writes 0xff here; ignore client-supplied kill credit.
        if (r.remaining < 2) return true;
        r.u8();
        const dropCnt = r.u8();
        // `sub_4E1424` visits each 13x15 cell at most once, so a native count never exceeds 195. No truncated prefix is applied.
        if (dropCnt > MAX_ELIMINATE_DROPS || r.remaining !== dropCnt * 3) return true;
        const drops: Array<{ row: number; col: number; itemKind: number }> = [];
        for (let i = 0; i < dropCnt; i++) {
          // `sub_4E1424` writes (row, col, kind): the inner loop variable (row) is written before the outer one (col).
          const row = r.u8();
          const col = r.u8();
          const itemKind = r.u8();
          // Native drops are always on the board; an off-board entry means the payload is malformed.
          if (row >= TILE_BOARD_ROWS || col >= TILE_BOARD_COLS) return true;
          drops.push({ row, col, itemKind });
        }
        // The low nibble is the victim slot. Do not remap invalid or foreign targets to the sender.
        // RoomManager authorizes the target against this session (with the Practice AI exception).
        const victimSlot = rawSlotNibble;
        rt.ctx.rooms.reportPlayerDeath(session, victimSlot, { tx, ty, drops });
      } else if (subType === GAME_EVENT_SUB_OP.COUPLE_NEEDLE) {
        let gx = 0;
        let gy = 0;
        let rawTarget = -1;
        let itemId = 0;
        let mode: "9b" | "6b" | "1b" | "raw" = "raw";
        let consumeFlag = 0;
        let rawTailBytes: Uint8Array = new Uint8Array(0);
        if (r.remaining >= 9) {
          // Real CA.exe `C2S 113 0xC0` (`references/decompilation/CA.exe.c:74772`): `{ u16 x, u16 y, u8 targetSlot, u32 itemId }`
          mode = "9b";
          gx = r.u16();
          gy = r.u16();
          rawTarget = r.u8();
          itemId = r.u32();
        } else if (r.remaining >= 6) {
          mode = "6b";
          rawTarget = r.u8();
          consumeFlag = r.u8();
          itemId = r.u32();
          if (consumeFlag === 0) itemId = 0;
        } else if (r.remaining >= 1) {
          mode = "1b";
          rawTarget = r.u8();
          rawTailBytes = r.raw(r.remaining);
        }
        const targetSlot =
          rawTarget >= 0 && rawTarget < rm.slots.length && rm.slots[rawTarget]?.charSn !== null ? rawTarget : -1;
        const completeRescue = rt.ctx.rooms.prepareRescueEvent(session, subType, targetSlot, gx, gy, itemId, roomSlot);
        if (!completeRescue) return true;
        rt.ctx.rooms.broadcastRoom(rm, () => {
          const pw = PacketWriter.base(S2C_OP.GAME_PLAYER_EVENT).u8((subType << 4) | (roomSlot & 0x0f));
          if (mode === "9b") {
            return pw.u16(gx).u16(gy).u8(targetSlot).u32(itemId);
          }
          if (mode === "6b") {
            return pw.u8(rawTarget).u8(consumeFlag).u32(itemId);
          }
          if (mode === "1b") {
            return pw.u8(rawTarget).raw(rawTailBytes);
          }
          return pw;
        });
        completeRescue();
      } else if (
        subType === GAME_EVENT_SUB_OP.RESCUE_COIN ||
        ((subType === GAME_EVENT_SUB_OP.RESCUE_TEAMMATE || subType === GAME_EVENT_SUB_OP.RESCUE_BUBBLE) &&
          rm.mode === ROOM_MODE.STAGE_CLEAR &&
          (r.remaining === 5 || (subType === GAME_EVENT_SUB_OP.RESCUE_TEAMMATE && r.remaining === 6)))
      ) {
        const gx = r.remaining >= 2 ? r.u16() : 0;
        const gy = r.remaining >= 2 ? r.u16() : 0;
        let targetSlot = roomSlot;
        let rescuerSlot = roomSlot;
        let itemId = 0;
        let invulnFlag = 0;
        let normalizeRescueCoinS2C = false;
        let malformedRescueCoin = false;
        let isNativeStageClearTouch = false;
        let hasCompatTargetByte = false;
        let compatTargetByte = 0;
        let compatExtraTail: Uint8Array = new Uint8Array(0);
        if (subType === GAME_EVENT_SUB_OP.RESCUE_COIN) {
          normalizeRescueCoinS2C = true;
          if (r.remaining >= 8) {
            // Real CA.exe paid `C2S 113 0xF0`: freeUsed=0 and cashConsumed=1; reject contradictory claims.
            const freeUsed = r.u8();
            r.u8(); // itemKind
            const cashConsumed = r.u8();
            const rawItemId = r.u32();
            const charIdx = r.u8();
            if (freeUsed !== 0 || cashConsumed !== 1 || rawItemId === 0) {
              malformedRescueCoin = true;
            } else {
              itemId = rawItemId;
            }
            if (charIdx !== 0xff) {
              if (r.remaining < 2) {
                malformedRescueCoin = true;
              } else {
                const charIdLength = r.u16();
                if (charIdLength > r.remaining) malformedRescueCoin = true;
                else r.skip(charIdLength);
              }
            }
          } else if (r.remaining === 7) {
            const rawTarget = r.u8();
            r.u8(); // compatibility item-kind byte
            const consumeFlag = r.u8();
            const rawItemId = r.u32();
            // Legacy synthetic shape: `{ targetSlot, itemKind, consumeFlag=1, u32 itemId }`.
            if (consumeFlag !== 1 || rawItemId === 0) malformedRescueCoin = true;
            if (rawTarget < rm.slots.length && rm.slots[rawTarget]?.charSn !== null) targetSlot = rawTarget;
            itemId = rawItemId;
          } else if (r.remaining >= 3 && r.remaining <= 4) {
            // Real CA.exe free rescue: `{ freeUsed=1, itemKind, cashConsumed=0[, charIdx] }`.
            const freeUsed = r.u8();
            r.u8(); // itemKind
            const cashConsumed = r.u8();
            if (freeUsed !== 1 || cashConsumed !== 0) malformedRescueCoin = true;
            if (r.remaining === 1) r.u8(); // optional charIdx
          } else if (r.remaining === 5) {
            const consumeFlag = r.u8();
            const rawItemId = r.u32();
            if (consumeFlag !== 1 || rawItemId === 0) malformedRescueCoin = true;
            itemId = rawItemId;
          } else {
            malformedRescueCoin = true;
          }
        } else if (subType === GAME_EVENT_SUB_OP.RESCUE_TEAMMATE && r.remaining === 2) {
          // Real CA.exe StageClear `C2S 113 0x30` (`L218006` / `L218307`): `{ x, y, u8 rescuerSlot, u8 invulnFlag }`
          isNativeStageClearTouch = true;
          const rawRescuer = r.u8();
          invulnFlag = r.u8();
          if (rawRescuer < rm.slots.length && rm.slots[rawRescuer]?.sessionId === session.id && rm.slots[rawRescuer]?.charSn !== null) {
            rescuerSlot = rawRescuer;
          }
          const deadMate = rm.slots.find((candidate) => candidate.charSn !== null && !candidate.alive && candidate.slotIndex !== rescuerSlot);
          if (!deadMate) return true;
          targetSlot = deadMate.slotIndex;
        } else {
          if (r.remaining >= 1) {
            hasCompatTargetByte = true;
            compatTargetByte = r.u8();
            if (compatTargetByte < rm.slots.length && rm.slots[compatTargetByte]?.charSn !== null) {
              targetSlot = compatTargetByte;
            }
            compatExtraTail = r.raw(r.remaining);
          } else {
            const deadMate = rm.slots.find((s) => s.charSn !== null && !s.alive);
            if (deadMate) targetSlot = deadMate.slotIndex;
          }
        }
        if (malformedRescueCoin) return true;
        const completeRescue = rt.ctx.rooms.prepareRescueEvent(
          session,
          subType,
          targetSlot,
          gx,
          gy,
          itemId,
          rescuerSlot,
        );
        if (!completeRescue) return true;
        rt.ctx.rooms.broadcastRoom(rm, () => {
          const pw = PacketWriter.base(S2C_OP.GAME_PLAYER_EVENT).u8((subType << 4) | (roomSlot & 0x0f));
          if (normalizeRescueCoinS2C) {
            pw.u16(gx).u16(gy).u8(itemId > 0 ? 1 : 0);
            if (itemId > 0) pw.u32(itemId);
            return pw;
          }
          if (isNativeStageClearTouch) {
            return pw.u16(gx).u16(gy).u8(invulnFlag);
          }
          pw.u16(gx).u16(gy);
          if (hasCompatTargetByte) pw.u8(compatTargetByte).raw(compatExtraTail);
          return pw;
        });
        completeRescue();
      } else {
        let bubbleTrapBody: { gx: number; gy: number; freeUsed: number; itemKind: number; cashConsumed: number } | null = null;
        let needleCoords: { gx: number; gy: number; invulnFlag: number } | null = null;
        let passthroughTail: Uint8Array | null = null;
        if (subType === GAME_EVENT_SUB_OP.BUBBLE_TRAP) {
          // Real CA.exe `C2S 113 0x00` (`L74605` / `L236565` / `L256611`): `{ u16 x, u16 y, u8 freeUsed, u8 itemKind, u8 cashConsumed[, u32 itemId] }`.
          // S2C 144 case 0 (`L216969`) reads ONLY `{ u16 x, u16 y, u8 freeUsed, u8 itemKind, u8 cashConsumed }`.
          if (r.remaining < 7) return true;
          const gx = r.u16();
          const gy = r.u16();
          const freeUsed = r.u8();
          const itemKind = r.u8();
          const cashConsumed = r.u8();
          const actor = rm.slots[roomSlot];
          if (!actor || actor.sessionId !== session.id || actor.charSn === null) return true;
          if (cashConsumed > 0) {
            if (r.remaining < 4) return true;
            const itemId = r.u32();
            if (itemId === 0 || !rt.ctx.store.consumeItemByItemId(actor.charSn, itemId, cashConsumed)) return true;
          }
          bubbleTrapBody = { gx, gy, freeUsed, itemKind, cashConsumed };
        } else if (subType === GAME_EVENT_SUB_OP.NEEDLE_GHOST && r.remaining === 6) {
          // Real CA.exe `C2S 113 0x30` (`L218006` / `L218307`): `{ u16 x, u16 y, u8 rescuerSlot, u8 invulnFlag }` -> `S2C 144 case 3` reads `{ x, y, invulnFlag }`
          needleCoords = { gx: r.u16(), gy: r.u16(), invulnFlag: (r.u8(), r.u8()) };
        } else {
          passthroughTail = r.raw(r.remaining);
        }
        rt.ctx.rooms.broadcastRoom(rm, () => {
          const pw = PacketWriter.base(S2C_OP.GAME_PLAYER_EVENT).u8((subType << 4) | (roomSlot & 0x0f));
          if (bubbleTrapBody) {
            return pw
              .u16(bubbleTrapBody.gx)
              .u16(bubbleTrapBody.gy)
              .u8(bubbleTrapBody.freeUsed)
              .u8(bubbleTrapBody.itemKind)
              .u8(bubbleTrapBody.cashConsumed);
          }
          if (needleCoords) {
            return pw.u16(needleCoords.gx).u16(needleCoords.gy).u8(needleCoords.invulnFlag);
          }
          return pw.raw(passthroughTail!);
        });
      }
      return true;
    }

    case C2S_OP.STAGE_CLEAR_MAP_SYNC: {
      if (r.remaining < 6 || !rt.allowRateLimitedAction(`stage-clear-map:${session.id}`, rt.ctx.config.rateLimits.stageClearMapPerSession, rt.ctx.config.rateLimitWindows.gameWindowMs)) return true;
      const s1 = r.u16();
      const s2 = r.u16();
      const cnt = r.u16();
      // CA.exe sub_50EA21 writes `u16 s1, u16 s2, u16 cnt, cnt * [u8, u8]` exactly.
      // 256 entries is a local processing cap; malformed/oversized batches are not applied by prefix.
      if (cnt > 256 || r.remaining !== cnt * 2) return true;
      const tiles: Array<{ row: number; col: number }> = [];
      for (let i = 0; i < cnt; i++) {
        const row = r.u8();
        const col = r.u8();
        if (row < TILE_BOARD_ROWS && col < TILE_BOARD_COLS) tiles.push({ row, col });
      }
      rt.ctx.rooms.handleStageClearMapInfo(session, s1, s2, tiles);
      return true;
    }

    case C2S_OP.NPC_STATE_SYNC_115: {
      if (r.remaining < 4 || !rt.allowRateLimitedAction(`npc-state:${session.id}`, rt.ctx.config.rateLimits.npcStatePerSession, rt.ctx.config.rateLimitWindows.gameWindowMs)) return true;
      const objId = r.u16();
      const state = r.u16();
      rt.ctx.rooms.handleNpcAction(session, objId, state & 0xff, 0, 0);
      return true;
    }

    case C2S_OP.NPC_ACTION_FLAG: {
      if (r.remaining < 3 || !rt.allowRateLimitedAction(`npc-script:${session.id}`, rt.ctx.config.rateLimits.npcScriptPerSession, rt.ctx.config.rateLimitWindows.gameWindowMs)) return true;
      const objId = r.u8();
      const actionFlag = r.u16();
      rt.ctx.rooms.handleNpcAction(session, objId, actionFlag & 0xff, 0, 0, actionFlag, 0);
      return true;
    }

    case C2S_OP.NPC_SCRIPT_EMOTE: {
      if (r.remaining < 4 || !rt.allowRateLimitedAction(`npc-script:${session.id}`, rt.ctx.config.rateLimits.npcScriptPerSession, rt.ctx.config.rateLimitWindows.gameWindowMs)) return true;
      const objId = r.u16();
      const subCode = r.u16();
      let x = 0;
      let y = 0;
      if (subCode === 0) {
        if (r.remaining >= 2 && 2 + r.peekU16At(0) <= r.remaining) r.str();
      } else if (subCode === 1) {
        if (r.remaining >= 1) r.u8();
      } else if (subCode === 2) {
        if (r.remaining >= 6) {
          r.u32();
          const kind = r.u16();
          if (kind === 6 && r.remaining >= 4) {
            x = r.u16();
            y = r.u16();
          }
        }
      } else if (subCode === 8 || subCode === 9 || subCode === 10) {
        if (r.remaining >= 4) {
          x = r.u16();
          y = r.u16();
        }
      }
      rt.ctx.rooms.handleNpcAction(session, objId, subCode & 0xff, x, y, objId, subCode);
      return true;
    }

    case C2S_OP.NPC_AI_EVENT: {
      if (r.remaining < 2) return true;
      const rm = getActiveRoom(rt, session);
      if (!rm || !rt.ctx.rooms.authorizeNpcEvent(session, "npc-ai")) return true;
      if (!rt.allowRateLimitedAction(`npc-ai:${session.id}`, rt.ctx.config.rateLimits.npcAiPerSession, rt.ctx.config.rateLimitWindows.gameWindowMs)) return true;
      const npcIdx = r.u8();
      const subOp = r.u8();
      if (subOp === NPC_AI_ACTION.BOMB_ATTACK && r.remaining >= 4) {
        const row = r.u8();
        const col = r.u8();
        const bombStyle = r.u8();
        const flags = r.u8();
        if (row >= TILE_BOARD_ROWS || col >= TILE_BOARD_COLS) return true;
        const bombId = (rm.nextBombId & 0xffff) || 1;
        rm.nextBombId = (bombId % 0xffff) + 1;
        rt.ctx.rooms.broadcastRoom(rm, () =>
          buildS2C138BombPlace({
            slot: npcIdx,
            tick: 0,
            px: col * 40 + 20,
            py: row * 40 + 39,
            row,
            col,
            bombStyle,
            flags,
            bombId,
          }),
        );
        rt.ctx.rooms.handleNpcAction(session, npcIdx, subOp, col, row);
      } else if ((subOp === NPC_AI_ACTION.HIT || subOp === NPC_AI_ACTION.STATE) && r.remaining >= 3) {
        const stateOrDmg = r.u8();
        const col = r.u8();
        const row = r.u8();
        if (row >= TILE_BOARD_ROWS || col >= TILE_BOARD_COLS) return true;
        rt.ctx.rooms.handleNpcAction(session, npcIdx, stateOrDmg, col, row);
      } else if (subOp === NPC_AI_ACTION.MOVE && r.remaining >= 8) {
        const styleFlags = r.u8();
        const throwF1 = r.u8();
        const throwF2 = r.u8();
        const throwF3 = r.u8();
        const extra = r.u16();
        const col = r.u8();
        const row = r.u8();
        if (row >= TILE_BOARD_ROWS || col >= TILE_BOARD_COLS) return true;
        const bombId = (rm.nextBombId & 0xffff) || 1;
        rm.nextBombId = (bombId % 0xffff) + 1;
        rt.ctx.rooms.broadcastRoom(rm, () =>
          buildS2C138BombPlace({
            slot: npcIdx,
            tick: 0,
            px: col * 40 + 20,
            py: row * 40 + 39,
            row,
            col,
            bombStyle: styleFlags & 0x1f,
            flags: styleFlags,
            bombId,
            extra,
            throwF1,
            throwF2,
            throwF3,
          }),
        );
        rt.ctx.rooms.handleNpcAction(session, npcIdx, styleFlags, col, row);
      }
      return true;
    }

    case C2S_OP.NPC_BOSS_OR_GHOST_ACTION: {
      if (r.remaining < 1 || !rt.allowRateLimitedAction(`npc-boss:${session.id}`, rt.ctx.config.rateLimits.npcBossPerSession, rt.ctx.config.rateLimitWindows.gameWindowMs)) return true;
      const rem = r.remaining;
      const headU16 = rem >= 2 ? r.peekU16At(0) : -1;
      const isNativeRabbitU16 =
        (headU16 === RABBIT_CATCH_SUB_OP.CATCH && rem === 16) ||
        (headU16 === RABBIT_CATCH_SUB_OP.HOP && rem === 10) ||
        (headU16 === RABBIT_CATCH_SUB_OP.DESPAWN && rem === 4) ||
        (headU16 === RABBIT_CATCH_SUB_OP.STEER && rem === 12) ||
        (headU16 === RABBIT_CATCH_SUB_OP.GOAL && rem === 10);

      let subOp = 0;
      let objId = 0;
      let val1 = 0;
      let gx = 0;
      let gy = 0;
      if (isNativeRabbitU16) {
        subOp = r.u16();
        if (subOp === RABBIT_CATCH_SUB_OP.CATCH) {
          r.u16(); // trap/event type
          objId = r.u32();
          val1 = r.u32();
          gx = r.u16();
          gy = r.u16();
        } else if (subOp === RABBIT_CATCH_SUB_OP.HOP || subOp === RABBIT_CATCH_SUB_OP.GOAL) {
          objId = r.u32();
          gx = r.u16();
          gy = r.u16();
        } else if (subOp === RABBIT_CATCH_SUB_OP.DESPAWN) {
          objId = r.u16();
        } else if (subOp === RABBIT_CATCH_SUB_OP.STEER) {
          val1 = r.u16();
          objId = r.u32();
          gx = r.u16();
          gy = r.u16();
        }
      } else {
        subOp = r.u8();
        if (subOp === RABBIT_CATCH_SUB_OP.CATCH && r.remaining >= 7) {
          r.u8();
          objId = r.u16();
          val1 = r.u16();
          gx = r.u8();
          gy = r.u8();
        } else if ((subOp === RABBIT_CATCH_SUB_OP.HOP || subOp === RABBIT_CATCH_SUB_OP.GOAL) && r.remaining >= 4) {
          objId = r.u16();
          gx = r.u8();
          gy = r.u8();
        } else if (subOp === RABBIT_CATCH_SUB_OP.DESPAWN && r.remaining >= 1) {
          objId = r.u8();
        } else if (subOp === RABBIT_CATCH_SUB_OP.STEER && r.remaining >= 5) {
          val1 = r.u8();
          objId = r.u16();
          gx = r.u8();
          gy = r.u8();
        }
      }
      rt.ctx.rooms.handleRabbitAction(session, subOp, objId, val1, gx, gy);
      return true;
    }

    case C2S_OP.STAGE_CLEAR_CHECKPOINT: {
      const action = r.remaining >= 1 ? r.u8() : 0;
      const param1 = r.remaining >= 1 ? r.u8() : 0;
      const param2 = r.remaining >= 1 ? r.u8() : 0;
      const rm = getActiveRoom(rt, session);
      if (rm && rm.mode === ROOM_MODE.KART) {
        rt.ctx.rooms.handleKartProgress(session, action, param1, param2);
      } else {
        rt.ctx.rooms.handleStageClearProgress(session, action, param1, param2);
      }
      return true;
    }

    case C2S_OP.SUBSTAGE_BONUS_LOAD_READY:
    case C2S_OP.SUBSTAGE_CHANGE_LOAD_READY: {
      const code = r.remaining >= 1 ? r.u8() : 1;
      const val = r.remaining >= 1 ? r.u8() : 0;
      rt.ctx.rooms.handleStageClearState(session, code, val, op === C2S_OP.SUBSTAGE_CHANGE_LOAD_READY);
      return true;
    }

    case C2S_OP.GAME_SPAWN_ACK: {
      if (r.remaining !== 4) return true;
      const rm = getActiveRoom(rt, session);
      if (!rm || !allowDynamicItemEvent(rt, session)) return true;
      const row = r.u8();
      const col = r.u8();
      const spawnerSlot = r.u8();
      const itemKind = r.u8();
      if (row >= TILE_BOARD_ROWS || col >= TILE_BOARD_COLS || spawnerSlot >= 8) return true;
      // C2S 125 has no character-slot selector; attribute S2C 156 to this session's local ordinal 0.
      // Do not use a stale primary-slot fallback if the session no longer owns a room member.
      const roomSlot = rt.resolveOwnedRoomSlot(rm, session, 0);
      if (roomSlot === null) return true;
      if (itemKind !== 0xff && isValidFxItemKind(rt, itemKind)) {
        const itemIdx = rt.ctx.rooms.allocateDynamicItemIdx(rm, itemKind);
        if (itemIdx !== null) {
          rt.ctx.rooms.broadcastRoom(rm, () => buildS2C180SpawnItem(itemIdx, itemKind, row, col));
        }
      }
      rt.ctx.rooms.broadcastRoom(rm, () =>
        buildS2C156SpawnSync(spawnerSlot, roomSlot, row < 32 && col < 32 ? { row, col } : undefined),
      );
      return true;
    }

    case C2S_OP.GAME_ITEM_SYNC_MISMATCH: {
      if (r.remaining === 3) {
        // Real CA.exe `sub_58585E`: `{ u8 itemKind, u8 gy, u8 gx }` ("LucciPocketGold" drop on soul/NPC removal)
        const itemKind = r.u8();
        const row = r.u8();
        const col = r.u8();
        const rm = getActiveRoom(rt, session);
        if (
          rm &&
          itemKind !== 0xff &&
          isValidFxItemKind(rt, itemKind) &&
          row < TILE_BOARD_ROWS &&
          col < TILE_BOARD_COLS &&
          allowDynamicItemEvent(rt, session)
        ) {
          const itemIdx = rt.ctx.rooms.allocateDynamicItemIdx(rm, itemKind);
          if (itemIdx !== null) {
            rt.ctx.rooms.broadcastRoom(rm, () => buildS2C180SpawnItem(itemIdx, itemKind, row, col));
          }
        }
        return true;
      }
      if (!rt.allowRateLimitedAction(`game-item-warning:${session.id}`, rt.ctx.config.rateLimits.gameItemWarningPerSession, rt.ctx.config.rateLimitWindows.gameWindowMs)) {
        return true;
      }
      const reason = r.remaining >= 1 ? r.u8() : 0;
      rt.ctx.rooms.addIntegrityWarning({
        atMs: Date.now(),
        username: session.account?.username ?? "",
        charId: session.activeChar?.char_id ?? "",
        severity: reason,
        message: `ITEM_SYNC_MISMATCH:${reason}`,
      });
      return true;
    }

    case C2S_OP.GAME_DIAGNOSTIC_REPORT: {
      const slotOrReason = r.remaining >= 1 ? r.u8() : 0;
      const hasFull = r.remaining >= 5;
      const charSn = hasFull ? r.u32() : (session.activeChar?.sn ?? 0);
      const code = hasFull ? r.u8() : slotOrReason;
      session.lastDesyncReport = { targetSlot: slotOrReason, charSn, code, atMs: Date.now() };
      rt.ctx.rooms.addIntegrityWarning({
        atMs: Date.now(),
        username: session.account?.username ?? "",
        charId: session.activeChar?.char_id ?? "",
        severity: code,
        message: `DIAGNOSTIC:${code}(slot=${slotOrReason},sn=${charSn})`,
      });
      return true;
    }

    case C2S_OP.GAME_INTEGRITY_WARNING_LOG: {
      if (r.remaining >= 4) {
        const strLen = r.peekU16At(0);
        if (strLen > 0 && strLen <= MAX_INTEGRITY_ITEM_NAME_BYTES && 2 + strLen + 2 === r.remaining) {
          // Real CA.exe `sub_587967`: `{ str itemName ("Item/ItemGoldFlag"), u8 itemIdx, u8 itemKind }`
          const itemName = r.str();
          const itemIdx = r.u8();
          const itemKind = r.u8();
          rt.ctx.rooms.addIntegrityWarning({
            atMs: Date.now(),
            username: session.account?.username ?? "",
            charId: session.activeChar?.char_id ?? "",
            severity: 0,
            message: `GOLD_FLAG:${itemName}(idx=${itemIdx},kind=${itemKind})`,
          });
          return true;
        }
      }
      const severity = r.remaining >= 1 ? r.u8() : 0;
      const msg = (r.remaining >= 2 ? r.str() : "").slice(0, 256);
      rt.ctx.rooms.addIntegrityWarning({
        atMs: Date.now(),
        username: session.account?.username ?? "",
        charId: session.activeChar?.char_id ?? "",
        severity,
        message: msg || `INTEGRITY_WARN:${severity}`,
      });
      return true;
    }

    case C2S_OP.GAME_MATCH_START_READY_ACK: {
      const readyFlag = r.remaining >= 1 ? r.u8() : 1;
      if (readyFlag !== 0) {
        rt.ctx.rooms.markPlayerLoaded(session);
      }
      return true;
    }

    case C2S_OP.P2P_DIRECT_CONNECT_ACK:
      if (r.remaining >= 6) {
        // Real CA.exe `CUDPPeerMan::sub_57BEF6` (`L339027`): `{ u8 peerSlot, u32 elapsedMs, u8 flag }` (NOT an IPv4 address!)
        const peerSlot = r.u8();
        r.u32(); // elapsedMs punch latency
        r.u8(); // echoed raw S2C 135 relay_mode byte (CA.exe sub_57BEF6 reads this+1896)
        session.p2pDirectPeers.add(peerSlot);
      }
      return true;

    case C2S_OP.GAME_THROW_DART: {
      if (r.remaining < 8) return true;
      const rm = getActiveRoom(rt, session);
      if (!rm) return true;
      const opByte = r.u8();
      const x = r.u16();
      const y = r.u16();
      const dir = r.u8();
      const extra = r.u16();
      rt.ctx.rooms.broadcastRoom(rm, () => buildS2C145Dart(opByte, x, y, dir, extra));
      return true;
    }

    case C2S_OP.GAME_KICK_BOMB: {
      if (r.remaining < 3) return true;
      const rm = getActiveRoom(rt, session);
      if (!rm) return true;
      const dirFlags = r.u8();
      const row = r.u8();
      const col = r.u8();
      if (row >= TILE_BOARD_ROWS || col >= TILE_BOARD_COLS) return true;
      rt.ctx.rooms.broadcastRoom(rm, () => buildS2C146KickBomb(dirFlags, row, col));
      return true;
    }

    case C2S_OP.GAME_CHAT_BALLOON: {
      if (!session.activeChar) return true;
      if (rt.isSessionMuted(session)) {
        session.sendPacket(buildS2C49System("您目前處於禁言狀態，無法發言"));
        return true;
      }
      const rm = getActiveRoom(rt, session, false);
      if (!rm) return true;
      const localSlot = r.u8();
      const text = r.str();
      const directSlot = rm.slots[localSlot];
      const ownedSlots = rm.slots.filter((slot) => slot.sessionId === session.id && slot.charSn !== null);
      const senderSlot =
        directSlot?.sessionId === session.id && directSlot.charSn !== null
          ? directSlot
          : ownedSlots[localSlot];
      if (!senderSlot?.charSn) return true;
      const sender = rt.ctx.store.getCharacterBySn(senderSlot.charSn);
      if (!sender || !rt.allowChatMessage(session)) return true;
      if (executeGmCommand(rt, session, text, "", true)) return true;
      const clampedText = text.slice(0, 256);
      rt.ctx.rooms.broadcastRoom(rm, () => buildS2C21Chat(`${sender.nick} : ${clampedText}`, 0));
      return true;
    }

    case C2S_OP.GAME_BUBBLE_POP_NEEDLE: {
      if (r.remaining < 3) return true;
      const rm = getActiveRoom(rt, session);
      if (!rm) return true;
      const row = r.u8();
      const col = r.u8();
      const packed = r.u8();
      if (row >= TILE_BOARD_ROWS || col >= TILE_BOARD_COLS) return true;
      const roomSlot = rt.resolveOwnedRoomSlot(rm, session, (packed >> 4) & 0x0f);
      if (roomSlot === null) return true;
      const kind = packed & 0x0f;
      rt.ctx.rooms.broadcastRoom(rm, () => buildS2C154BubblePop(row, col, roomSlot, kind));
      return true;
    }

    case C2S_OP.GAME_SUDDEN_DEATH_STAGE: {
      if (r.remaining < 1) return true;
      const rm = getActiveRoom(rt, session, false);
      if (!rm) return true;
      const victimSlot = r.u8();
      if (victimSlot >= rm.slots.length) return true;
      rt.ctx.rooms.broadcastRoom(rm, () => buildS2C157SuddenDeath(victimSlot));
      return true;
    }

    case C2S_OP.GAME_CLIENT_LOAD_COMPLETE: {
      const rm = getActiveRoom(rt, session, false);
      if (rm && rm.mode === ROOM_MODE.KART && rm.matchInitialized) {
        // C2S 127 is a Kart finish signal only; validate configured lap progress before settlement.
        const slotArg = r.remaining >= 1 ? r.u8() : (session.roomSlot ?? 0);
        rt.ctx.rooms.handleKartFinish(session, slotArg);
        return true;
      }
      rt.ctx.rooms.markPlayerLoaded(session);
      return true;
    }

    case C2S_OP.GAME_SPAWN_DROPPED_ITEMS: {
      if (r.remaining < 1) return true;
      const rm = getActiveRoom(rt, session);
      if (!rm) return true;
      const cnt = r.u8();
      // CA.exe sub_4F1525 sends exactly cnt triples. 64 is a local per-packet cap, not the wire maximum.
      if (cnt > MAX_DYNAMIC_ITEM_SPAWN_BATCH_CELLS || r.remaining !== cnt * 3) return true;
      const entries: Array<{ itemKind: number; row: number; col: number }> = [];
      for (let i = 0; i < cnt; i++) {
        const itemKind = r.u8();
        const row = r.u8();
        const col = r.u8();
        if (!isValidFxItemKind(rt, itemKind) || row >= TILE_BOARD_ROWS || col >= TILE_BOARD_COLS) continue;
        entries.push({ itemKind, row, col });
      }
      if (entries.length === 0 || !allowDynamicItemEvent(rt, session)) return true;
      const itemIdxs = rt.ctx.rooms.allocateDynamicItemIdxs(rm, entries.map((entry) => entry.itemKind));
      if (!itemIdxs) return true;
      for (let i = 0; i < entries.length; i++) {
        const entry = entries[i]!;
        const itemIdx = itemIdxs[i]!;
        rt.ctx.rooms.broadcastRoom(rm, () =>
          buildS2C180SpawnItem(itemIdx, entry.itemKind, entry.row, entry.col),
        );
      }
      return true;
    }

    case C2S_OP.GAME_SPAWN_TILE_ITEM_BATCH: {
      if (r.remaining < 8) return true;
      const rm = getActiveRoom(rt, session);
      if (rm) handleDynamicItemBatch(rt, session, rm, r);
      return true;
    }

    case C2S_OP.GAME_SPAWN_TIMED_TILE_ITEM: {
      // CA.exe sub_50CC40 writes a 9-byte header followed by 0..N complete {row,col} pairs; no count byte exists.
      if (r.remaining < 9) return true;
      const rm = getActiveRoom(rt, session);
      if (!rm) return true;
      const itemKind = r.u8();
      const lifetimeA = r.u32();
      const lifetimeB = r.u32();
      if (
        !isValidFxItemKind(rt, itemKind) ||
        r.remaining % 2 !== 0 ||
        r.remaining > MAX_DYNAMIC_ITEM_SPAWN_BATCH_CELLS * 2
      ) return true;

      const cells: Array<{ row: number; col: number }> = [];
      while (r.remaining > 0) {
        const row = r.u8();
        const col = r.u8();
        if (row < TILE_BOARD_ROWS && col < TILE_BOARD_COLS) cells.push({ row, col });
      }
      if (cells.length === 0 || !allowDynamicItemEvent(rt, session)) return true;
      const itemIdxs = rt.ctx.rooms.allocateDynamicItemIdxs(rm, cells.map(() => itemKind));
      if (!itemIdxs) return true;
      for (let i = 0; i < cells.length; i++) {
        const cell = cells[i]!;
        const itemIdx = itemIdxs[i]!;
        rt.ctx.rooms.broadcastRoom(rm, () =>
          buildS2C170TimedItem(itemKind, itemIdx, lifetimeA, lifetimeB, cell.row, cell.col),
        );
      }
      return true;
    }

    case C2S_OP.GAME_THROW_OR_DROP_ITEM: {
      if (r.remaining < 8) return true;
      const rm = getActiveRoom(rt, session);
      if (!rm) return true;
      const packed = r.u8();
      const itemKind = r.u8();
      const r1 = r.u8();
      const c1 = r.u8();
      const r2 = r.u8();
      const c2 = r.u8();
      r.u16();
      if (r1 >= TILE_BOARD_ROWS || c1 >= TILE_BOARD_COLS || r2 >= TILE_BOARD_ROWS || c2 >= TILE_BOARD_COLS) return true;
      const action = (packed >> 4) & 0x0f;
      const roomSlot = rt.resolveOwnedRoomSlot(rm, session, packed & 0x0f);
      if (roomSlot === null) return true;
      rt.ctx.rooms.broadcastRoom(rm, () => buildS2C171ItemThrow(roomSlot, action, itemKind, r1, c1, r2, c2));
      return true;
    }

    case C2S_OP.GAME_LATENCY_TIMING_SYNC: {
      if (r.remaining >= 20) {
        session.lastGameTiming = [r.u32(), r.u32(), r.u32(), r.u32(), r.u32()];
      } else if (r.remaining >= 12) {
        session.lastGameTiming = [
          r.u32(),
          r.u32(),
          r.u32(),
          r.remaining >= 4 ? r.u32() : 0,
          r.remaining >= 4 ? r.u32() : 0,
        ];
      }
      return true;
    }

    case C2S_OP.NET_SYNC_CREATE_OBJECT: {
      // CA.exe sub_578D03 writes exactly `u16 obj_kind + raw[20]`.
      if (r.remaining !== 22) return true;
      const rm = getActiveRoom(rt, session);
      if (!rm || !rt.allowRateLimitedAction(
        `game-sync-create:${session.id}`,
        rt.ctx.config.rateLimits.gameSyncObjectPerSession,
        rt.ctx.config.rateLimitWindows.gameWindowMs,
      )) return true;
      if (!rm.syncObjOwners) rm.syncObjOwners = new Map();
      if (rm.syncObjOwners.size >= MAX_SYNC_OBJECT_OWNERS_PER_ROOM) return true;
      const ownerSlot = session.roomSlot;
      if (ownerSlot === null) return true;
      const owner = rm.slots[ownerSlot];
      if (!owner || owner.sessionId !== session.id || owner.charSn === null) return true;
      const objKind = r.u16();
      const state20 = r.buffer(20);
      const objId = rt.ctx.rooms.allocateSyncObjId(rm);
      if (objId === null) return true;
      rm.syncObjOwners.set(objId, ownerSlot);
      rt.ctx.rooms.broadcastRoom(rm, () => buildS2C175SyncObjCreate(objId, ownerSlot, objKind, state20));
      return true;
    }

    case C2S_OP.NET_SYNC_DESTROY_OBJECT: {
      // CA.exe sub_579EE3 writes exactly `u16 obj_id + u32 param`.
      if (r.remaining !== 6) return true;
      const rm = getActiveRoom(rt, session);
      if (!rm) return true;
      const objId = r.u16();
      const param = r.u32();
      const trackedOwnerSlot = rm.syncObjOwners?.get(objId);
      // Native sub_579EE3 sends destroy only for a locally tracked object; unknown IDs are not relayed.
      if (trackedOwnerSlot === undefined) return true;
      const isOwner = rm.slots[trackedOwnerSlot]?.sessionId === session.id;
      const isHost = rm.slots[rm.hostSlot]?.sessionId === session.id;
      if (!isOwner && !isHost) return true;
      if (!rt.allowRateLimitedAction(
        `game-sync-destroy:${session.id}`,
        rt.ctx.config.rateLimits.gameSyncObjectPerSession,
        rt.ctx.config.rateLimitWindows.gameWindowMs,
      )) return true;
      rm.syncObjOwners?.delete(objId);
      rt.ctx.rooms.broadcastRoom(rm, () => buildS2C177SyncObjDestroy(objId, param));
      return true;
    }

    case C2S_OP.GAME_BATCH_DESTROY_TILES: {
      if (r.remaining < 2) return true;
      const rm = getActiveRoom(rt, session);
      if (!rm) return true;
      const rawSlot = r.u8();
      const roomSlot = rt.resolveOwnedRoomSlot(rm, session, rawSlot);
      const cnt = r.u8();
      if (roomSlot === null || cnt > MAX_GAME_TILE_DESTROY_BATCH_COUNT || r.remaining !== cnt * 2) return true;
      const cells: Array<{ row: number; col: number }> = [];
      for (let i = 0; i < cnt; i++) {
        const row = r.u8();
        const col = r.u8();
        if (row < TILE_BOARD_ROWS && col < TILE_BOARD_COLS) cells.push({ row, col });
      }
      if (cells.length === 0 || !rt.allowRateLimitedAction(
        `game-tile-destroy:${session.id}`,
        rt.ctx.config.rateLimits.gameTileDestroyPerSession,
        rt.ctx.config.rateLimitWindows.gameWindowMs,
      )) return true;
      for (const cell of cells) {
        rt.ctx.rooms.broadcastRoom(rm, () => buildS2C142TileDestroy(roomSlot, cell.row, cell.col));
      }
      return true;
    }

    case C2S_OP.BULA_CAPTURE_TERRITORY: {
      if (r.remaining < 2) return true;
      const rm = getActiveRoom(rt, session);
      if (rm) handleBulaCapture(rt, session, rm, r);
      return true;
    }

    case C2S_OP.BULA_REQUEST_BOARD_SYNC: {
      const rm = getActiveRoom(rt, session);
      if (!rm || rm.mode !== ROOM_MODE.BULA) return true;
      const tiles: Array<{ row: number; col: number; slot: number }> = [];
      if (rm.bulaOwners) {
        for (const [key, slot] of rm.bulaOwners) {
          tiles.push({ row: Math.floor(key / 15), col: key % 15, slot });
        }
      }
      session.sendPacket(buildS2C178BulaSync(tiles));
      return true;
    }

    case C2S_OP.GAME_PICKUP_ITEM: {
      if (r.remaining < 4) return true;
      const rm = getActiveRoom(rt, session);
      if (!rm) return true;
      const localSlot = r.u8();
      const itemIdx = r.u8();
      // CA.exe `sub_4E8A8A` (C2S 142) sends `gy` = row and `gx` = col from the client's 13x15 tile grid
      // (`sub_4E154E` scans this+19133 rows × this+19130 cols). Off-board coordinates cannot come from a real client.
      const gy = r.u8();
      const gx = r.u8();
      if (gy >= TILE_BOARD_ROWS || gx >= TILE_BOARD_COLS) return true;
      // A pickup must refer to an item registered from the Fx map table or an in-match spawn; do not
      // reinterpret an unrecognized client index as item kind 1 and rebroadcast a fabricated pickup.
      const itemKind = rm.itemKindByIdx?.get(itemIdx);
      if (itemKind === undefined) return true;
      const ownedSlots = rm.slots.filter((slot) => slot.sessionId === session.id && slot.charSn !== null);
      const claimedSlot = rm.slots[localSlot];
      const roomSlot =
        claimedSlot?.sessionId === session.id && claimedSlot.charSn !== null
          ? claimedSlot.slotIndex
          : ownedSlots[localSlot]?.slotIndex;
      if (roomSlot === undefined) return true;
      const slot = rm.slots[roomSlot];
      if (!slot || !slot.alive || slot.sessionId !== session.id) return true;
      if (!rm.pickedItemIdxs) rm.pickedItemIdxs = new Set();
      if (rm.pickedItemIdxs.has(itemIdx)) return true;
      rm.pickedItemIdxs.add(itemIdx);
      rt.ctx.rooms.broadcastRoom(rm, () => buildS2C141TrapBubble(roomSlot, itemIdx, itemKind, getCoinExtra(rt, itemKind)));
      return true;
    }

    case C2S_OP.GAME_PLAYER_ELIMINATED: {
      const rm = getActiveRoom(rt, session);
      if (!rm || r.remaining < 1) return true;
      const targetSlot = r.u8();
      if (rm.mode !== ROOM_MODE.SURVIVAL && rm.mode !== ROOM_MODE.STAGE_CLEAR) return true;
      const slot = rm.slots[targetSlot];
      if (!slot || slot.sessionId !== session.id || slot.charSn === null) return true;
      // CA.exe `sub_506A9B` / `sub_50E5BE` sends C2S 144 only for a locally controlled character.
      // The byte is a room slot, not an arbitrary victim selector; C2S 113 carries elimination events.
      rt.ctx.rooms.handleRespawnEvent(session, targetSlot);
      return true;
    }

    case C2S_OP.TIMEBOMB_ACTION: {
      if (r.remaining < 1) return true;
      const subOp = r.u8();
      let targetSlot: number | undefined;
      if (subOp === TIMEBOMB_SUB_OP.PASS_HOLDER && r.remaining >= 1) {
        targetSlot = r.u8();
      } else if (subOp === TIMEBOMB_SUB_OP.PASS_HOLDER_U32 && r.remaining >= 4) {
        targetSlot = r.u32();
      } else if (subOp === TIMEBOMB_SUB_OP.DIAGNOSTIC_LOG && r.remaining >= 2) {
        r.str(); // diagnostic log
      }
      rt.ctx.rooms.handleTimebombEvent(session, subOp, targetSlot);
      return true;
    }

    case C2S_OP.REQUEST_UDP_SERVER_RELAY:
      if (r.remaining >= 1) rt.ctx.rooms.requestRelayPeer(session, r.u8());
      return true;

    case C2S_OP.STAGE_CLEAR_FINISH: {
      const rm = getActiveRoom(rt, session);
      if (!rm) return true;
      const localSlot = r.remaining >= 1 ? r.u8() : 0;
      let stageIdx: number | null = null;
      let winFlag = 1;
      if (r.remaining >= 2) {
        stageIdx = r.u8();
        winFlag = r.u8();
      } else if (r.remaining === 1) {
        winFlag = r.u8();
      }
      const slot = rm.slots[localSlot];
      const state = rm.stageClearState;
      if (
        rm.mode !== ROOM_MODE.STAGE_CLEAR ||
        !state?.finishReady ||
        !slot ||
        slot.sessionId !== session.id ||
        slot.charSn === null ||
        winFlag !== 1 ||
        (stageIdx !== null && stageIdx !== state.stage)
      ) {
        rt.ctx.rooms.addIntegrityWarning({
          atMs: Date.now(),
          username: session.account?.username ?? "",
          charId: session.activeChar?.char_id ?? "",
          severity: 2,
          message: `BLOCKED_UNVERIFIED_STAGE_CLEAR_FINISH:room=${rm.roomSn},mode=${rm.mode},slot=${localSlot}`,
        });
        return true;
      }
      rt.ctx.rooms.forceEndMatch(rm, slot.team);
      return true;
    }

    default:
      return false;
  }
}
