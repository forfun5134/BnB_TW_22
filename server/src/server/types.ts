import type { FxGameData } from "../protocol/fxidx.ts";
import type { StageId } from "../protocol/opcodes.ts";
import type { SlotAvatar3B } from "../protocol/structs.ts";

export type SessionRole = "login" | "channel" | "shop" | "guildicon";

export type { StageId };

export interface ExchangeOfferItem {
  itemSn: number;
  expiresAtMs: number;
}

export interface ExchangeSessionState {
  partnerSessionId: number;
  partnerCharSn: number;
  partnerCharId: string;
  mySlot: number; // 0 or 1
  locked: boolean;
  confirmed: boolean;
  offerLucci: number;
  offerItems: ExchangeOfferItem[];
}

export interface AuthTokenEntry {
  token: number;
  accountId: number;
  charSn: number;
  authorizedCharSns?: number[];
  channelType?: number;
  /** Configured channel-entry index selected by C2S 5; keeps same-type channels distinct. */
  channelEntryIndex?: number;
  purpose: "channel" | "shop";
  sourceIp: string;
  createdAt: number;
}

export interface RoomSlotState {
  slotIndex: number; // 0..7
  open: boolean;
  sessionId: number | null;
  charSn: number | null;
  ready: boolean;
  team: number;
  avatar: SlotAvatar3B;
  loaded: boolean;
  alive: boolean;
  aiLevel?: number;
}

export interface RoomVoteKickState {
  targetSn: number;
  targetNick: string;
  requesterSessionId: number;
  voters: number[];
  votes: Map<number, boolean>;
}

export interface RoomSurvivalState {
  livesBySlot: Map<number, number>;
  killsBySlot: Map<number, number>;
  scoresBySlot: Map<number, number>;
  deadAtMsBySlot: Map<number, number>;
}

export interface RoomRabbitState {
  /** Bounded cosmetic holder tracking only; client-reported Rabbit actions never authorize scores. */
  holderByRabbitId: Map<number, number>;
  scoresBySlot: Map<number, number>;
  teamScores: [number, number];
}

export interface RoomStageClearState {
  stage: number;
  wave: number;
  tiles: Array<{ row: number; col: number }>;
  livesUsedBySlot: Map<number, number>;
  respawnAtMsBySlot: Map<number, number>;
  /** Remains false until a verified server-side stage objective exists. */
  finishReady: boolean;
}

export interface RoomNpcState {
  state: number;
  x: number;
  y: number;
}

export interface RoomKartProgress {
  lap: number;
  checkpoint: number;
  updatedAtMs: number;
  rank: number;
}

export interface RoomKartState {
  progressBySlot: Map<number, RoomKartProgress>;
}

export interface IntegrityWarningEntry {
  atMs: number;
  username: string;
  charId: string;
  severity: number;
  message: string;
}

export interface RoomState {
  roomSn: number;
  roomIdx: number; // index sent in S2C 82 / 79 / 80
  /** Logical channel-list entry owning this room; prevents cross-channel room discovery/joining. */
  channelEntryIndex: number;
  title: string;
  password: string;
  mannerFlag: boolean;
  mode: number;
  mapSub: number;
  mapId: number;
  stateFlag: number; // 0 = waiting, 1 = playing
  maxPlayers: number;
  /** Capacity requested at creation (2..8); `maxPlayers` is min(this, the selected map's BMD spawn-point count). */
  requestedMaxPlayers: number;
  ruleFlags: number;
  itemMode: number;
  hostSlot: number;
  roomKey: number;
  nextBombId: number;
  slots: RoomSlotState[];
  matchStartMs: number | null;
  matchInitialized: boolean;
  /** True once an accepted client-reported death can affect this match's result; suppress persistent rewards/history. */
  hasUnverifiedClientDeath: boolean;
  itemKindByIdx?: Map<number, number>;
  pickedItemIdxs?: Set<number>;
  nextDynamicItemIdx?: number;
  timebombPhase?: "idle" | "determining" | "determined";
  timebombHolderSlot?: number | null;
  bulaOwners?: Map<number, number>;
  nextSyncObjId?: number;
  syncObjOwners?: Map<number, number>;
  activeVoteKick?: RoomVoteKickState | null;
  survivalState?: RoomSurvivalState;
  rabbitState?: RoomRabbitState;
  stageClearState?: RoomStageClearState;
  npcStates?: Map<number, RoomNpcState>;
  kartState?: RoomKartState;
}

export interface SmartDataCache {
  csysstr: Uint8Array;
  filterstr: Uint8Array;
  stringtable: Uint8Array;
  fxstock: Uint8Array;
  packagemap: Uint8Array;
  multisvr: Uint8Array;
  dynimg: Uint8Array;
  /** `fxdynmapinfo.ssd` SmartStream (S2C 205); its adler version is announced in S2C 207. */
  dynmapinfo: Uint8Array;
  channelList: Uint8Array;
  maps: string[];
  fxGameData?: FxGameData | null;
}
