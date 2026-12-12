import { GAME_EVENT_SUB_OP, S2C_OP, TIMEBOMB_SUB_OP } from "../../protocol/opcodes.ts";
import { PacketWriter } from "../../protocol/packet.ts";
import { SmartBodyWriter } from "../../protocol/smartstream.ts";

/** S2C 125 — Enable UDP Relay for Peer Slot (`CGameStage` L220180) */
import { wireCount } from "../../protocol/packet.ts";
export function buildS2C125RelayPeer(peerSlot: number): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_ENABLE_UDP_RELAY_PEER).u8(peerSlot);
}

/**
 * S2C 135 — Match Start Seed, Seconds & P2P/Relay Slots (`CGameStage::sub_4F2065`)
 * Note CA.exe byte orders:
 * - `relayIpNet`: `sub_4F2065` reads via `sub_697580` then calls `htonl()`, storing host-order into `cHost` (for `sub_693100` `htonl`) -> MUST be `ipv4ToUint32Net(ip)`.
 * - `slotEndpoints[i].ipHostOrder`: `sub_4F2065` skips `htonl()` and stores directly into `cHost` -> MUST be `ipv4ToUint32(ip)`.
 */
export function buildS2C135GameInit(
  mapSeed: number,
  roundSec = 180,
  suddenSec = 150,
  relayIpNet = 0,
  relayPort = 0,
  relayMode = 0,
  slotEndpoints: Array<{ ipHostOrder: number; port: number } | null> = [],
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.GAME_INIT_SYNC)
    .u32(mapSeed)
    .u32(0)
    .u32(roundSec)
    .u32(suddenSec)
    .u32(roundSec)
    .u8(0) // time-override flag
    .u32(relayIpNet)
    .u16(relayPort)
    .u8(relayMode);

  for (let slot = 0; slot < 10; slot++) {
    const ep = slotEndpoints[slot] ?? null;
    if (!ep) {
      w.u8(0);
      continue;
    }
    w.u8(1);
    for (let k = 0; k < 3; k++) {
      w.u32(ep.ipHostOrder).u16(ep.port);
    }
  }
  return w;
}

/** S2C 136 — Slot UDP/Load Ready Ack (`CGameStage::sub_4EA206`: clears `sub_4ED400` 1s polling & brightens slot HUD) */
export function buildS2C136SlotReady(slot: number): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_SLOT_LOAD_READY).u8(slot);
}

/** S2C 137 — Load Complete / Bomb Explode (`sub_4EC8CB`) */
export function buildS2C137BombExplode(
  events: Array<{ bombId: number; flag?: number; delayMs?: number }>,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.GAME_BOMB_EXPLODE_OR_LOAD_DONE).u8(wireCount(events.length, 0xff, "events.length"));
  for (const ev of events) {
    const flag = ev.flag ?? 0;
    w.u16(ev.bombId).u8(flag);
    if (flag === 0) w.u32(ev.delayMs ?? 0);
  }
  return w;
}

/** S2C 138 — Place Bomb (`sub_4EC331` + `CBombOwner::sub_4387EA`) */
export function buildS2C138BombPlace(params: {
  slot: number;
  tick: number;
  px: number;
  py: number;
  row: number;
  col: number;
  bombStyle: number;
  flags: number;
  bombId: number;
  extra?: number;
  mode?: number;
  throwF1?: number;
  throwF2?: number;
  throwF3?: number;
}): PacketWriter {
  const w = PacketWriter.base(S2C_OP.GAME_BOMB_PLACE)
    .u8(params.slot)
    .u32(params.tick)
    .u32(params.px)
    .u32(params.py)
    .u8(params.row)
    .u8(params.col)
    .u8(params.bombStyle)
    .u8(params.flags);
  if ((params.flags & 0x20) !== 0) {
    w.u8(params.throwF1 ?? 0)
      .u8(params.throwF2 ?? 0)
      .u8(params.throwF3 ?? 0);
  }
  return w
    .u16(params.bombId)
    .u16(params.extra ?? 0)
    .u8(params.mode ?? 0);
}

/** S2C 139 — Move / Push / Throw Bomb (`sub_4EC6AE` -> `sub_442542` / `sub_4425CF`) */
export function buildS2C139BombMove(
  slot: number,
  action: number,
  bombId: number,
  row: number,
  col: number,
): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_BOMB_MOVE)
    .u8(((action & 0x0f) << 4) | (slot & 0x0f))
    .u16(bombId)
    .u8(row)
    .u8(col);
}

/** S2C 140 — Bomb Chain / Tile State (`sub_4EC806`: 6*u8 ending with roomSlot) */
export function buildS2C140BombChain(
  b0: number,
  b1: number,
  b2: number,
  b3: number,
  b4: number,
  slot: number,
): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_BOMB_CHAIN).u8(b0).u8(b1).u8(b2).u8(b3).u8(b4).u8(slot);
}

/** S2C 141 — Item Pickup Sync (`sub_4ECAAA`: u8 slot, u8 itemIdx, u8 itemKind[, u8 mult, u8 pcRoomBonus]) */
export function buildS2C141TrapBubble(
  slot: number,
  itemType: number,
  action: number,
  coinExtra?: { mult: number; pcRoomBonus: number },
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.GAME_ITEM_PICKUP).u8(slot).u8(itemType).u8(action);
  if (coinExtra) {
    w.u8(coinExtra.mult).u8(coinExtra.pcRoomBonus);
  }
  return w;
}

/** S2C 142 — Destroy Tile (`sub_4EB01C`: u8 slot, u8 row, u8 col) */
export function buildS2C142TileDestroy(slot: number, row: number, col: number): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_TILE_DESTROY).u8(slot).u8(row).u8(col);
}

/** S2C 144 (subType=4) — Player Eliminated (`CGameStage::sub_4F267E` case 4) */
export function buildS2C144Eliminate(
  victimSlot: number,
  killerSlot: number,
  tx = 0,
  ty = 0,
  drops: Array<{ row: number; col: number; itemKind: number }> = [],
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.GAME_PLAYER_EVENT)
    .u8((GAME_EVENT_SUB_OP.ELIMINATE << 4) | (victimSlot & 0x0f))
    .u16(tx)
    .u16(ty)
    .u8(killerSlot & 0xff)
    .u8(wireCount(drops.length, 0xff, "drops.length"));
  for (const d of drops) {
    // CA.exe `sub_4E1424` writes each drop as (row, col, kind); the order must match the reader.
    w.u8(d.row).u8(d.col).u8(d.itemKind);
  }
  return w;
}

/** S2C 145 — Dart Throw (`sub_4EA9CC` `CGODart`) */
export function buildS2C145Dart(opByte: number, x: number, y: number, dir: number, extra: number): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_THROW_DART).u8(opByte).u16(x).u16(y).u8(dir).u16(extra);
}

/** S2C 146 — Kick Bomb (`sub_4EEB75`: u8 dirFlags, u8 row, u8 col) */
export function buildS2C146KickBomb(dirFlags: number, row: number, col: number): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_KICK_BOMB).u8(dirFlags).u8(row).u8(col);
}

/** S2C 151 — Dynamic Item/Map Action Batch (`sub_4F24A6`: u16 param4, u16 param5, u8 groupCnt, ...; wire coords col, row) */
export function buildS2C151ItemBatch(
  param4: number,
  param5: number,
  groups: Array<{ itemKind: number; cells: Array<{ itemIdx: number; row: number; col: number }> }>,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.GAME_ITEM_BATCH_SPAWN).u16(param4).u16(param5).u8(wireCount(groups.length, 0xff, "groups.length"));
  for (const g of groups) {
    w.u8(wireCount(g.cells.length, 0xff, "g.cells.length")).u16(g.itemKind);
    for (const c of g.cells) {
      w.u8(c.itemIdx).u8(c.col).u8(c.row);
    }
  }
  return w;
}

/** S2C 154 — Bubble Pop / Needle (`sub_4ECD11`: u8 row, u8 col, u8 ((slot<<4)|kind)) */
export function buildS2C154BubblePop(row: number, col: number, slot: number, kind: number): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_BUBBLE_POP_NEEDLE)
    .u8(row)
    .u8(col)
    .u8(((slot & 0x0f) << 4) | (kind & 0x0f));
}

/** S2C 156 — Ghost/Respawn Slot Sync (`CGameStage::sub_4ECDDB` -> `sub_456811`: u8 spawnerSlot, u8 (spawnFlag|ownerRoomSlot)[, u8 row, u8 col]) */
export function buildS2C156SpawnSync(
  spawnerSlot: number,
  roomSlot: number,
  pos?: { row: number; col: number },
): PacketWriter {
  const packed = ((pos ? 0x80 : 0) | (roomSlot & 0x0f)) & 0xff;
  const w = PacketWriter.base(S2C_OP.GAME_SLOT_SIGNED_STATUS).u8(spawnerSlot & 0xff).u8(packed);
  if (pos) {
    w.u8(pos.row & 0xff).u8(pos.col & 0xff);
  }
  return w;
}

/** S2C 157 — Sudden Death Block Crush Victim (`sub_4ECEF0`: u8 victimSlot) */
export function buildS2C157SuddenDeath(victimSlot: number): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_SUDDEN_DEATH_STAGE).u8(victimSlot);
}

/** S2C 168 — Timing Sync (`sub_4F4461`) */
export function buildS2C168TimingSync(a: number, b: number, c: number, d: number): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_LATENCY_FREEZE_WARN).u32(a).u32(b).u32(c).u8(d);
}

/** S2C 170 — Timed / Lucci Block Item Spawn (`sub_4EAA9C` -> `sub_4E2338`) */
export function buildS2C170TimedItem(
  itemKind: number,
  itemIdx: number,
  lifetimeA: number,
  lifetimeB: number,
  row: number,
  col: number,
): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_TIMED_ITEM_SPAWN)
    .u8(itemKind)
    .u8(itemIdx)
    .u32(lifetimeA)
    .u32(lifetimeB)
    .u8(row)
    .u8(col);
}

/** S2C 171 — Item Throw/Transfer (`sub_4EC561`) */
export function buildS2C171ItemThrow(
  slot: number,
  action: number,
  itemKind: number,
  r1: number,
  c1: number,
  r2: number,
  c2: number,
): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_ITEM_THROW_TRANSFER)
    .u8(((action & 0x0f) << 4) | (slot & 0x0f))
    .u8(itemKind)
    .u8(r1)
    .u8(c1)
    .u8(r2)
    .u8(c2);
}

/** S2C 175 — SyncGameObject Create (`CNetSyncMan::sub_57B430` -> `sub_57AF53`: u16 objId, u8 ownerSlot, u16 objKind, raw[20]) */
export function buildS2C175SyncObjCreate(
  objId: number,
  ownerSlot: number,
  objKind: number,
  state20: Uint8Array,
): PacketWriter {
  const buf = new Uint8Array(20);
  buf.set(state20.subarray(0, 20));
  return PacketWriter.base(S2C_OP.NET_SYNC_OBJECT_CREATE).u16(objId).u8(ownerSlot).u16(objKind).buffer(buf);
}

/** S2C 177 — SyncGameObject Destroy (`CNetSyncMan::sub_57B430` -> `sub_57A653`: u16 objId, u32 param) */
export function buildS2C177SyncObjDestroy(objId: number, param: number): PacketWriter {
  return PacketWriter.base(S2C_OP.NET_SYNC_OBJECT_DESTROY).u16(objId).u32(param);
}

/** S2C 178 — Bula Territory Board Sync (`CBulaComponent::sub_4F88AD`: u8 cnt, cnt*(u8 row, u8 col, u8 roomSlot)) */
export function buildS2C178BulaSync(tiles: Array<{ row: number; col: number; slot: number }>): PacketWriter {
  const w = PacketWriter.base(S2C_OP.BULA_TERRITORY_INIT).u8(wireCount(tiles.length, 0xff, "tiles.length"));
  for (const t of tiles) {
    w.u8(t.row).u8(t.col).u8(t.slot);
  }
  return w;
}

/** S2C 179 — Bula Territory Capture (`CBulaComponent::sub_4F93D6`: u8 roomSlot, u8 cellCnt, ..., u8 pts, u8 dropCnt, ...) */
export function buildS2C179BulaCapture(
  slot: number,
  cells: Array<{ row: number; col: number }>,
  pointsPerTile = 1,
  drops: Array<{ itemKind: number; itemIdx: number; row: number; col: number }> = [],
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.BULA_TERRITORY_CAPTURE).u8(slot).u8(wireCount(cells.length, 0xff, "cells.length"));
  for (const c of cells) {
    w.u8(c.row).u8(c.col);
  }
  w.u8(pointsPerTile).u8(wireCount(drops.length, 0xff, "drops.length"));
  for (const d of drops) {
    w.u8(d.itemKind).u8(d.itemIdx).u8(d.row).u8(d.col);
  }
  return w;
}

/** S2C 180 — Spawn New Item (`sub_4EAC86` -> `sub_4E2338`: allocates/registers `itemIdx` + `itemKind` on grid) */
export function buildS2C180SpawnItem(itemIdx: number, itemKind: number, row: number, col: number): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_SPAWN_NEW_ITEM).u8(itemIdx).u8(itemKind).u8(row).u8(col);
}

/** S2C 181 — Spawn Existing Tile Item (`sub_4EEC85`) */
export function buildS2C181SpawnItem(slot: number, itemIdx: number, row: number, col: number): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_SPAWN_EXISTING_ITEM).u8(slot).u8(itemIdx).u8(row).u8(col);
}

/**
 * S2C 183 — Timebomb State (`PTimebombServer` / `CTimebombComponent::sub_509870`).
 * The typed packet reads raw LE u32 values; subtypes 2 and 3 require `holderSlot`.
 */
export function buildS2C183Timebomb(subType: number, holderSlot?: number): PacketWriter {
  const hasHolderSlot = subType === TIMEBOMB_SUB_OP.SET_HOLDER_2 || subType === TIMEBOMB_SUB_OP.PASS_HOLDER;
  if (hasHolderSlot) {
    if (holderSlot === undefined) {
      throw new RangeError(`S2C 183 subtype ${subType} requires holderSlot`);
    }
    return PacketWriter.base(S2C_OP.TIMEBOMB_STATE).u32LE(subType).u32LE(holderSlot);
  }
  return PacketWriter.base(S2C_OP.TIMEBOMB_STATE).u32LE(subType);
}

/** S2C 149 — NPC / SyncGameObject Action (`sub_4EB0BB` -> `CSyncGameObject::sub_57B857`: u16 objId, u8 state, i16 x, i16 y) */
export function buildS2C149NpcAction(objId: number, state: number, x = 0, y = 0): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_PLAYER_DISCONNECTED)
    .u16(objId & 0xffff)
    .u8(state & 0xff)
    .i16(x)
    .i16(y);
}

/** S2C 150 — StageClear Map Layout Prompt (`CStageClearComponent::sub_50EA21`: triggers `C2S 114`) */
export function buildS2C150StageClearMapPrompt(): PacketWriter {
  return PacketWriter.base(S2C_OP.STAGE_CLEAR_MAP_PROMPT);
}

/** S2C 152 — Survival Kill & Life Alert (`CSurvivalComponent::sub_507072`: 5 * u8) */
export function buildS2C152SurvivalAlert(
  victimSlot: number,
  killerSlot: number,
  victimLives: number,
  killerKills: number,
  killerScore: number,
): PacketWriter {
  return PacketWriter.base(S2C_OP.SURVIVAL_ALERT)
    .u8(victimSlot & 0xff)
    .u8(killerSlot & 0xff)
    .u8(victimLives & 0xff)
    .u8(killerKills & 0xff)
    .u8(killerScore & 0xff);
}

/** S2C 155 — Rabbit Catch Scores (`CRabbitCatchComponent::sub_523C6A`: 5 * u16) */
export function buildS2C155RabbitCatchScores(
  slot: number,
  teamScore: number,
  action: number,
  teamId: number,
  totalScore: number,
): PacketWriter {
  return PacketWriter.base(S2C_OP.RABBIT_CATCH_SCORES)
    .u16(slot & 0xffff)
    .u16(teamScore & 0xffff)
    .u16(action & 0xffff)
    .u16(teamId & 0xffff)
    .u16(totalScore & 0xffff);
}

/** S2C 158 — Rebirth to Ghost (`CGameStage::sub_4F13F5`: u8 slot) */
export function buildS2C158RebirthToGhost(slot: number): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_REBIRTH_TO_GHOST).u8(slot & 0xff);
}

/** S2C 159 — Survival Score & Life Sync (`CSurvivalComponent::sub_50676D`: u8 slot, u8 state, u32 scoreOrMs) */
export function buildS2C159SurvivalScore(slot: number, stateOrLives: number, scoreOrMs: number): PacketWriter {
  return PacketWriter.base(S2C_OP.SURVIVAL_SCORE)
    .u8(slot & 0xff)
    .u8(stateOrLives & 0xff)
    .u32(scoreOrMs >>> 0);
}

/** S2C 160 — StageClear Self Resurrection (`CStageClearComponent::sub_50EFA6`: u8 slot, u8 flag, u32 timerMs) */
export function buildS2C160StageClearResurrect(slot: number, flag: number, timerMs = 3000): PacketWriter {
  return PacketWriter.base(S2C_OP.STAGE_CLEAR_STATE_160)
    .u8(slot & 0xff)
    .u8(flag & 0xff)
    .u32(timerMs >>> 0);
}

/** S2C 161 — StageClear Teammate Rescue (`CStageClearComponent::sub_50EDF7`: u8 rescuer, u8 target, u16 gx, u16 gy, u32 timerMs) */
export function buildS2C161StageClearRescue(
  rescuerSlot: number,
  targetSlot: number,
  gx: number,
  gy: number,
  timerMs = 3000,
): PacketWriter {
  return PacketWriter.base(S2C_OP.STAGE_CLEAR_STATE_161)
    .u8(rescuerSlot & 0xff)
    .u8(targetSlot & 0xff)
    .u16(gx & 0xffff)
    .u16(gy & 0xffff)
    .u32(timerMs >>> 0);
}

/** S2C 164 — HurryUp / Slot Status Sync (`CGameStage::sub_4EE5E6`: u8 globalState + 8 * [u8 val, u8 sub]) */
export function buildS2C164HurryUpSync(
  globalState: number,
  slotStates: Array<{ val: number; sub: number }> = [],
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.GAME_SYNC_164).u8(globalState & 0xff);
  for (let i = 0; i < 8; i++) {
    const s = slotStates[i];
    w.u8((s?.val ?? 0) & 0xff).u8((s?.sub ?? 0) & 0xff);
  }
  return w;
}

/** S2C 165 — NPC / Stage Script Event (`CGameStage::sub_4EAC12` / `CPrepareStage::sub_4D2C53`: u8 slot, u16 p1, u16 p2) */
export function buildS2C165NpcScriptEvent(slot: number, param1: number, param2: number): PacketWriter {
  return PacketWriter.base(S2C_OP.ROOM_QUICK_ITEM_OR_GAME_SYNC)
    .u8(slot & 0xff)
    .u16(param1 & 0xffff)
    .u16(param2 & 0xffff);
}

/** S2C 166 — StageClear Sub-Mode / Wave Transition (`CGameStage::sub_4F59E4`) */
export function buildS2C166SubStageLoad(
  subMode: number,
  timeMs: number,
  stageId = 0,
  slotFlags: number[] = [],
  extraByte = 1,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.GAME_SUBSTAGE_LOAD)
    .u8(subMode & 0xff)
    .u32(timeMs >>> 0);
  if (subMode === 1) {
    w.u16(stageId & 0xffff);
    for (let i = 0; i < 8; i++) {
      w.u8((slotFlags[i] ?? 0) & 0xff);
    }
  } else if (subMode >= 2 && subMode <= 5) {
    w.u16(stageId & 0xffff).u8(extraByte & 0xff);
  }
  return w;
}

/** S2C 167 — Bonus Stage Trigger (`CGameStage::sub_4EE4DF`: u32 durationMs, u8 count, count * u8 slots) */
export function buildS2C167BonusStage(durationMs: number, slots: number[]): PacketWriter {
  const w = PacketWriter.base(S2C_OP.GAME_TICK_SLOTS)
    .u32(durationMs >>> 0)
    .u8(wireCount(slots.length, 0xff, "slots.length"));
  for (const sl of slots) {
    w.u8(sl & 0xff);
  }
  return w;
}

/** S2C 169 — Batch Character / Grid Path Sync (`CGameStage::sub_4F65C3`) */
export function buildS2C169BatchMove(
  slot: number,
  timeMs: number,
  entries: Array<{ row: number; col: number; kind: number; itemIdx: number }>,
): PacketWriter {
  const capped = entries.slice(0, 15);
  const w = PacketWriter.base(S2C_OP.GAME_BATCH_STATE_169)
    .u8(slot & 0xff)
    .u32(timeMs >>> 0)
    .u8(wireCount(capped.length, 0xff, "capped.length"));
  for (const e of capped) {
    w.u8(e.row & 0xff)
      .u8(e.col & 0xff)
      .u8(e.kind & 0xff)
      .u8(e.itemIdx & 0xff);
  }
  return w;
}

/** S2C 173 — RLE Tile Layout Update (`CGameStage::sub_4EE764`) */
export function buildS2C173RleTileUpdate(
  fieldA: number,
  fieldB: number,
  state: number,
  runs: Array<{ tileVal: number; repeatLen: number }>,
): PacketWriter {
  const w = PacketWriter.base(S2C_OP.GAME_RLE_TILE_UPDATE)
    .u32(fieldA >>> 0)
    .u32(fieldB >>> 0)
    .u8(state & 0xff)
    .u8(wireCount(runs.length, 0xff, "runs.length"));
  for (const r of runs) {
    w.u8(r.tileVal & 0xff).u8(r.repeatLen & 0xff);
  }
  return w;
}

/** S2C 182 — Match Ready Prompt (`CGameStage::sub_4EA141`: triggers `C2S 145(1)`) */
export function buildS2C182ReadyPrompt(): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_START_READY_PROMPT);
}

/** S2C 266 — StageClear Completion Prompt (`CStageClearComponent::sub_50E705`: triggers `C2S 153`) */
export function buildS2C266StageClearPrompt(): PacketWriter {
  return PacketWriter.base(S2C_OP.STAGE_CLEAR_COMPLETE_PROMPT);
}

/** S2C 190 — Bad Network Warning (`CGameStage::sub_4F054D`: flashes client & prints `"BadNetwork"`) */
export function buildS2C190BadNetworkWarn(): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_BAD_NETWORK_WARN);
}

/** S2C 191 — Banned By Hack Notice (`CGameStage::sub_4F0621`: u8 slot) */
export function buildS2C191BannedByHack(slot: number): PacketWriter {
  return PacketWriter.base(S2C_OP.MUTE_OR_REPORT_SLOT_ACK).u8(slot & 0xff);
}

/** S2C 174 — Game Word Value Event (`CGameStage::sub_4EA592`: u16 val) */
export function buildS2C174GameWordValue(val: number): PacketWriter {
  return PacketWriter.base(S2C_OP.GAME_WORD_VALUE_174).u16(val & 0xffff);
}

/** S2C 176 — Net Sync Object Owner Reassignment (`CNetSyncMan::sub_57B430 -> sub_57A702`: u16 objId, u8 ownerSlot) */
export function buildS2C176SyncObjOwner(objId: number, ownerSlot: number): PacketWriter {
  return PacketWriter.base(S2C_OP.NET_SYNC_OBJECT_OWNER)
    .u16(objId & 0xffff)
    .u8(ownerSlot & 0xff);
}

/** S2C 205 — Dynamic Map Info SmartStream Sync (`CGameStage::sub_4E0131`: SmartStream -> fxdynmapinfo.ssd) */
export function buildS2C205DynMapInfo(smart: Uint8Array): PacketWriter {
  return PacketWriter.base(S2C_OP.DYNMAP_INFO_SYNC).smartStream(smart);
}

/** S2C 206 — StageClear Script Table Sync (`sub_5180A6`: SmartStream[u16 cnt, cnt*(u32 id, u32 a, u32 b, str script)]) */
export function buildS2C206StageClearScriptSync(
  entries: Array<{ id: number; a: number; b: number; script: string }>,
): PacketWriter {
  const ss = new SmartBodyWriter().u16(wireCount(entries.length, 0xffff, "entries.length"));
  for (const e of entries) {
    ss.u32(e.id >>> 0).u32(e.a >>> 0).u32(e.b >>> 0).str(e.script);
  }
  return PacketWriter.base(S2C_OP.STAGE_CLEAR_SCRIPT_SYNC).smartStream(ss.toSmartStream());
}
