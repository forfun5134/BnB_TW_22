import { existsSync, fstatSync, openSync, closeSync, readSync } from "node:fs";
import { DYNAMIC_ITEM_INDEX } from "./opcodes.ts";
import { decodeCP950 } from "./cp950.ts";

/**
 * Fx.idx & Fx.idd reader (`sub_673110` + `sub_6731A0`) plus `CA.exe` `CItemMan` LCG drop-table simulator
 * (`sub_5868BD` + `sub_585F0F` + `sub_4E55F8` / `sub_58605B` / `sub_586B82` / `sub_585B7F`).
 */

export const FX_IDX_KEY = 0x719cab30;
export const FX_IDD_KEY = 0x9c6c95ce;
export const DEFAULT_TW_MAP_ID = 302; // "Village10" in TW v22 Fx.idx
// Local parser/allocation guards; native Fx.idx/BMD format maxima have not been established.
export const MAX_FX_IDX_FILE_BYTES = 64 * 1024 * 1024;
export const MAX_FX_IDD_ENTRY_BYTES = 32 * 1024 * 1024;
const MAX_FX_IDX_ENTRIES = 100_000;
const MAX_FX_RESOURCE_NAME_BYTES = 1024;
const MAX_FX_BMD_DIMENSION = 256;
/**
 * 圖格棋盤尺寸（列 × 欄）。`.bmd` 地圖標頭解析結果：TW v22 的 319 張地圖**全部**為 13 列 × 15 欄
 * （`server/tests/board-bounds.test.ts` 會對照 Fx 資產驗證）。`CBulaComponent::sub_4F93D6` 也以 13×15 bitmap 索引（`15*row+col`）。
 * 協定封包的 `row/col` 只能落在此範圍內；超出即拒絕，不得以 64 這類寬鬆的 u8 上限替代。
 */
export const TILE_BOARD_ROWS = 13;
export const TILE_BOARD_COLS = 15;
export const MAX_FX_BMD_SPAWN_POINTS = 256;
export const MAX_FX_BMD_RULE_ENTRIES = 512;
export const MAX_FX_BMD_RULE_NAME_BYTES = 1024;
export const MAX_FX_BMD_CACHE_ENTRIES = 512;
const FX_DROP_KIND_EMPTY = 0xff;
const warnedAssetFallbacks = new Set<string>();

function warnAssetFallback(key: string, message: string): void {
  if (warnedAssetFallbacks.has(key)) return;
  warnedAssetFallbacks.add(key);
  console.warn(`[assets] ${message}`);
}

export interface FxIdxEntryMeta {
  offset: number;
  size: number;
  maskId: number;
  flags: number;
}

/** Local allocation guard for a single Fx.idd resource; native format maxima are unknown. */
export function assertFxIddEntrySize(size: number): void {
  if (!Number.isSafeInteger(size) || size < 0 || size > MAX_FX_IDD_ENTRY_BYTES) {
    throw new RangeError(`Fx.idd entry size ${size} exceeds local limit ${MAX_FX_IDD_ENTRY_BYTES}`);
  }
}

export interface FxItemAttrEntry {
  kind: number;
  name1: string;
  name2: string;
  stripped1: string;
  weight: number;
  category: number;
}

export interface FxBmdMapData {
  rows: number;
  cols: number;
  spawnCount: number;
  /** BMD header `maxPlayers` (ver >= 1000); 0 when the legacy header carries no value. */
  maxPlayers: number;
  /** BMD header `teamMode` (ver >= 1000); 0 when the legacy header carries no value. */
  teamMode: number;
  /** Row-major tile kind (`0` = obstacle/passable, `1` = empty `block=-1`, `2` = destructible Box `category=2`) */
  tileMask: Uint8Array;
  overrides: Array<{ name: string; weight: number }>;
  rate: number;
  fixedDrops: Array<{ name: string; col: number; row: number; chance: number }>;
}

export interface FxBomberAttr {
  key: string;
  charIdx: number;
  stats: readonly number[];
}

export interface FxBomberStatCaps {
  charIdx: number;
  initSpeed: number;
  maxSpeed: number;
  initBombs: number;
  maxBombs: number;
  initPower: number;
  maxPower: number;
}

export interface FxGameData {
  fxIddPath: string;
  entries: Map<string, FxIdxEntryMeta>;
  items: FxItemAttrEntry[];
  objectNames: string[];
  tileCategories: Map<string, number>;
  bombers?: Map<string, FxBomberAttr>;
  mapGroups?: Map<string, string[]>;
  bmdCache: Map<string, FxBmdMapData | null>;
}

const FALLBACK_TW_MAPS: Record<number, string> = {
  0: "Bonus01",
  1: "Bonus02",
  18: "Camp01",
  25: "Camp08",
  75: "Factory07",
  86: "Forest07",
  269: "Patrit01",
  273: "Patrit14",
  293: "Tomb12",
  298: "Village00",
  301: "Village09",
  302: "Village10",
};

/** Decrypt `Fx.idx` buffer using `sub_673110` little-endian 32-bit CBC-XOR (`state = plain` + tail XOR). */
export function decryptFxIdx(raw: Uint8Array, key = FX_IDX_KEY): Uint8Array {
  const out = Buffer.from(raw);
  const aligned = out.length & ~3;
  let state = key >>> 0;
  for (let off = 0; off < aligned; off += 4) {
    const cipher = out.readUInt32LE(off);
    const plain = (cipher ^ state) >>> 0;
    out.writeUInt32LE(plain, off);
    state = plain;
  }
  const rem = out.length & 3;
  for (let j = 0; j < rem; j++) {
    out[aligned + j] = out[aligned + j]! ^ ((state >>> (8 * j)) & 0xff);
  }
  return Uint8Array.from(out);
}

/**
 * Decrypt an `Fx.idd` payload slice via `CA.exe` `sub_6731A0`.
 * Entries with `maskId === 0` (`flags === 0`) are stored plaintext in `Fx.idd`.
 */
export function decryptFxIdd(raw: Uint8Array, maskId: number): Uint8Array {
  if (maskId === 0) return Uint8Array.from(raw);
  const out = Buffer.from(raw);
  const dwords = out.length >>> 2;
  const tail = out.length & 3;
  let prev = maskId >>> 0;
  if (dwords > 0) {
    const p0 = ((maskId >>> 0) ^ out.readUInt32LE(0) ^ FX_IDD_KEY) >>> 0;
    out.writeUInt32LE(p0, 0);
    prev = p0;
    for (let i = 1; i < dwords; i++) {
      const cipher = out.readUInt32LE(i * 4);
      const t1 = Math.imul(i, i) >>> 0;
      const t2 = Math.imul(t1, (i + 966) >>> 0) >>> 0;
      const k = Math.imul(t2, (i + 2020) >>> 0) >>> 0;
      const plain = (prev ^ cipher ^ k ^ FX_IDD_KEY) >>> 0;
      out.writeUInt32LE(plain, i * 4);
      prev = plain;
    }
  }
  for (let j = 0; j < tail; j++) {
    out[dwords * 4 + j] = out[dwords * 4 + j]! ^ ((prev >>> (8 * j)) & 0xff);
  }
  return Uint8Array.from(out);
}

/** Parse decrypted `Fx.idx` into full entry metadata keyed by CP950 resource path. */
export function parseFxIdxEntries(rawIdxBytes: Uint8Array): Map<string, FxIdxEntryMeta> {
  if (rawIdxBytes.byteLength > MAX_FX_IDX_FILE_BYTES) {
    throw new RangeError(`Fx.idx file exceeds local size limit: ${rawIdxBytes.byteLength}`);
  }
  const entries = new Map<string, FxIdxEntryMeta>();
  const dec = decryptFxIdx(rawIdxBytes);
  const buf = Buffer.from(dec.buffer, dec.byteOffset, dec.byteLength);
  if (buf.length < 12) return entries;

  const count = buf.readUInt32LE(8);
  if (count > MAX_FX_IDX_ENTRIES) return entries;
  let pos = 12;

  for (let i = 0; i < count && pos + 4 <= buf.length; i++) {
    const slen = buf.readUInt32LE(pos);
    pos += 4;
    if (slen > MAX_FX_RESOURCE_NAME_BYTES || pos + slen + 16 > buf.length) break;
    const rawNameSlice = buf.subarray(pos, pos + slen);
    const nulIdx = rawNameSlice.indexOf(0);
    const name = decodeCP950(nulIdx >= 0 ? rawNameSlice.subarray(0, nulIdx) : rawNameSlice);
    const offset = buf.readUInt32LE(pos + slen);
    const size = buf.readUInt32LE(pos + slen + 4);
    const maskId = buf.readUInt32LE(pos + slen + 8);
    const flags = buf.readUInt32LE(pos + slen + 12);
    pos += slen + 16;
    entries.set(name, { offset, size, maskId, flags });
  }
  return entries;
}

/** Parse decrypted `Fx.idx` and return ordered `"Map/*"` names (prefix `"Map/"` stripped). */
export function parseFxIdxMaps(rawIdxBytes: Uint8Array): string[] {
  const entries = parseFxIdxEntries(rawIdxBytes);
  const maps: string[] = [];
  for (const name of entries.keys()) {
    if (name.startsWith("Map/")) {
      maps.push(name.slice(4));
    }
  }
  return maps;
}

function readFxIdxFile(filePath: string): Uint8Array {
  const fd = openSync(filePath, "r");
  try {
    const fileSize = fstatSync(fd).size;
    if (!Number.isSafeInteger(fileSize) || fileSize < 0 || fileSize > MAX_FX_IDX_FILE_BYTES) {
      throw new RangeError(`Fx.idx file size ${fileSize} exceeds local limit ${MAX_FX_IDX_FILE_BYTES}`);
    }
    const bytes = Buffer.allocUnsafe(fileSize);
    let total = 0;
    while (total < fileSize) {
      const read = readSync(fd, bytes, total, fileSize - total, total);
      if (read <= 0) throw new Error("Unexpected EOF while reading Fx.idx");
      total += read;
    }
    return bytes;
  } finally {
    closeSync(fd);
  }
}

/** Load `"Map/*"` table from workspace `Fx.idx`, returning `[]` if file is absent/unreadable. */
export function loadFxIdxMaps(filePath = "Fx.idx"): string[] {
  if (!existsSync(filePath)) {
    warnAssetFallback(`maps:${filePath}`, `${filePath} is missing; map selection will use only the embedded fallback table`);
    return [];
  }
  try {
    const maps = parseFxIdxMaps(readFxIdxFile(filePath));
    if (maps.length === 0) warnAssetFallback(`maps-empty:${filePath}`, `${filePath} contains no readable Map/* entries`);
    return maps;
  } catch (error) {
    warnAssetFallback(`maps-error:${filePath}`, `${filePath} could not be read (${String(error)}); map selection will be limited`);
    return [];
  }
}

/** Resolve `mapId` to a valid `Fx.idx` `Map/*` relative name for `S2C 113`. */
export function resolveTwMapPath(mapId: number, maps: readonly string[]): string {
  if (mapId >= 0 && mapId < maps.length && maps[mapId]) {
    return maps[mapId]!;
  }
  if (FALLBACK_TW_MAPS[mapId]) {
    warnAssetFallback(`map-id:${mapId}`, `mapId ${mapId} is not present in Fx.idx; using embedded fallback ${FALLBACK_TW_MAPS[mapId]}`);
    return FALLBACK_TW_MAPS[mapId]!;
  }
  const fallback = maps[DEFAULT_TW_MAP_ID] ?? FALLBACK_TW_MAPS[DEFAULT_TW_MAP_ID] ?? "Village10";
  warnAssetFallback(`map-id:${mapId}`, `mapId ${mapId} is not present in Fx.idx; using fallback ${fallback}`);
  return fallback;
}

function readFxEntry(fxIddPath: string, meta: FxIdxEntryMeta): Uint8Array {
  const fd = openSync(fxIddPath, "r");
  try {
    const fileSize = fstatSync(fd).size;
    if (
      !Number.isSafeInteger(meta.offset) ||
      meta.offset < 0 ||
      !Number.isSafeInteger(meta.size) ||
      meta.size < 0 ||
      !Number.isSafeInteger(fileSize) ||
      fileSize < 0 ||
      meta.offset > fileSize ||
      meta.size > fileSize - meta.offset
    ) {
      throw new RangeError(
        `Fx.idd entry range is outside the file: offset=${meta.offset}, size=${meta.size}, fileSize=${fileSize}`,
      );
    }
    assertFxIddEntrySize(meta.size);

    // Validate the index-provided range before allocating: Fx.idx metadata must not trigger an
    // allocation larger than the actual Fx.idd file or make a truncated resource look valid.
    const raw = Buffer.allocUnsafe(meta.size);
    let total = 0;
    while (total < meta.size) {
      const n = readSync(fd, raw, total, meta.size - total, meta.offset + total);
      if (n <= 0) {
        throw new Error(`Unexpected end of Fx.idd while reading entry at offset ${meta.offset}`);
      }
      total += n;
    }
    return decryptFxIdd(raw, meta.maskId);
  } finally {
    closeSync(fd);
  }
}

function stripItemPrefix(s: string): string {
  const nul = s.indexOf("\0");
  const clean = (nul >= 0 ? s.slice(0, nul) : s).trim();
  const low = clean.toLowerCase();
  if (low.startsWith("item/item")) return clean.slice(9).toLowerCase();
  if (low.startsWith("item/")) return clean.slice(5).toLowerCase();
  return low;
}

function parseItemAttr(raw: Uint8Array): FxItemAttrEntry[] {
  const buf = Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);
  if (buf.length < 12) return [];
  const shipCnt = buf.readInt32LE(8);
  let pos = 12;
  for (let i = 0; i < shipCnt && pos + 8 <= buf.length; i++) {
    pos += 4;
    const sl = buf.readInt32LE(pos);
    pos += 4 + Math.max(0, sl) + 32;
  }
  const items: FxItemAttrEntry[] = [];
  while (pos + 8 <= buf.length) {
    const sl1 = buf.readInt32LE(pos);
    pos += 4;
    if (sl1 < 0 || pos + sl1 + 4 > buf.length) break;
    const name1 = decodeCP950(buf.subarray(pos, pos + sl1));
    pos += sl1;
    const sl2 = buf.readInt32LE(pos);
    pos += 4;
    if (sl2 < 0 || pos + sl2 + 32 > buf.length) break;
    const name2 = decodeCP950(buf.subarray(pos, pos + sl2));
    pos += sl2;
    const weight = buf.readInt32LE(pos);
    const category = buf.readInt32LE(pos + 8);
    pos += 32;
    items.push({
      kind: items.length,
      name1,
      name2,
      stripped1: stripItemPrefix(name1),
      weight,
      category,
    });
  }
  return items;
}

function parseObjectTable(raw: Uint8Array): string[] {
  const buf = Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);
  if (buf.length < 4) return [];
  const cnt = buf.readInt32LE(0);
  let pos = 4;
  const names: string[] = [];
  for (let i = 0; i < cnt && pos + 4 <= buf.length; i++) {
    const sl = buf.readInt32LE(pos);
    pos += 4;
    if (sl < 0 || pos + sl + 4 > buf.length) break;
    const slice = buf.subarray(pos, pos + sl);
    const nul = slice.indexOf(0);
    names.push(decodeCP950(nul >= 0 ? slice.subarray(0, nul) : slice));
    pos += sl + 4;
  }
  return names;
}

function parseTileCategories(raw: Uint8Array): Map<string, number> {
  const cats = new Map<string, number>();
  const buf = Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);
  if (buf.length < 4) return cats;
  const xmlLen = buf.readUInt32LE(0);
  const xml = decodeCP950(buf.subarray(4, Math.min(buf.length, 4 + xmlLen)));
  const re = /<Tile\s+Name="([^"]+)"\s+Data="([0-9A-Fa-f]+)"/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(xml)) !== null) {
    const hex = m[2]!;
    if (hex.length >= 8) {
      const cat = Buffer.from(hex.slice(0, 8), "hex").readUInt32LE(0);
      cats.set(m[1]!, cat);
    }
  }
  return cats;
}

/** Parse a `Map/*.bmd` entry (`sub_4E55F8` / `sub_5868BD`) into dimensions, Box mask, and item drop rules. */
export function parseBmdMap(
  raw: Uint8Array,
  objectNames: readonly string[],
  tileCategories: ReadonlyMap<string, number>,
): FxBmdMapData | null {
  const buf = Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);
  if (buf.length < 72) return null;
  let pos = 0;
  const ver = buf.readInt32LE(pos);
  pos += 4;
  let cols: number;
  let maxPlayers = 0;
  let teamMode = 0;
  if (ver >= 1000) {
    maxPlayers = buf.readInt32LE(pos);
    teamMode = buf.readInt32LE(pos + 4);
    pos += 8;
    cols = buf.readInt32LE(pos);
    pos += 4;
  } else {
    cols = ver;
  }
  const rows = buf.readInt32LE(pos);
  pos += 4;
  if (cols <= 0 || rows <= 0 || cols > MAX_FX_BMD_DIMENSION || rows > MAX_FX_BMD_DIMENSION) return null;
  const spCnt = buf.readInt32LE(pos);
  if (spCnt < 0 || spCnt > MAX_FX_BMD_SPAWN_POINTS) return null;
  const spawnCount = spCnt;
  const spawnSectionBytes = 56 + spCnt * 8;
  if (!Number.isSafeInteger(spawnSectionBytes) || pos + spawnSectionBytes + 4 > buf.length) return null;
  pos += spawnSectionBytes;

  const v20 = buf.readInt32LE(pos);
  if (v20 < 0) return null;
  const auxiliarySectionBytes = v20 * 16;
  if (!Number.isSafeInteger(auxiliarySectionBytes) || pos + 4 + auxiliarySectionBytes > buf.length) return null;
  pos += 4 + auxiliarySectionBytes;

  const totalTiles = rows * cols;
  if (pos + totalTiles * 8 + 4 > buf.length) return null;

  const tileMask = new Uint8Array(totalTiles);
  for (let i = 0; i < totalTiles; i++) {
    const blockIdx = buf.readInt32LE(pos + 4);
    pos += 8;
    if (blockIdx === -1) {
      tileMask[i] = 1;
    } else if (blockIdx >= 0 && blockIdx < objectNames.length) {
      const objName = objectNames[blockIdx]!;
      if (tileCategories.get(objName) === 2) {
        tileMask[i] = 2;
      }
    }
  }

  if (pos + 4 > buf.length) return null;
  const ovCnt = buf.readInt32LE(pos);
  pos += 4;
  if (ovCnt < 0 || ovCnt > MAX_FX_BMD_RULE_ENTRIES) return null;
  const overrides: Array<{ name: string; weight: number }> = [];
  for (let i = 0; i < ovCnt; i++) {
    if (pos + 4 > buf.length) return null;
    const sl = buf.readInt32LE(pos);
    pos += 4;
    if (sl < 0 || sl > MAX_FX_BMD_RULE_NAME_BYTES || pos + sl + 4 > buf.length) return null;
    const rawStr = decodeCP950(buf.subarray(pos, pos + sl));
    const nul = rawStr.indexOf("\0");
    const name = nul >= 0 ? rawStr.slice(0, nul) : rawStr;
    pos += sl;
    const weight = buf.readInt32LE(pos);
    pos += 4;
    overrides.push({ name, weight });
  }

  if (pos + 8 > buf.length) return null;
  const rate = buf.readInt32LE(pos);
  pos += 4;
  const fixedCnt = buf.readInt32LE(pos);
  pos += 4;
  if (fixedCnt < 0 || fixedCnt > MAX_FX_BMD_RULE_ENTRIES) return null;
  const fixedDrops: Array<{ name: string; col: number; row: number; chance: number }> = [];
  for (let i = 0; i < fixedCnt; i++) {
    if (pos + 4 > buf.length) return null;
    const sl = buf.readInt32LE(pos);
    pos += 4;
    if (sl < 0 || sl > MAX_FX_BMD_RULE_NAME_BYTES || pos + sl + 3 > buf.length) return null;
    const rawStr = decodeCP950(buf.subarray(pos, pos + sl));
    const nul = rawStr.indexOf("\0");
    const name = nul >= 0 ? rawStr.slice(0, nul) : rawStr;
    pos += sl;
    const col = buf[pos]!;
    const row = buf[pos + 1]!;
    const chance = buf[pos + 2]!;
    pos += 3;
    fixedDrops.push({ name, col, row, chance });
  }

  return { rows, cols, spawnCount, maxPlayers, teamMode, tileMask, overrides, rate, fixedDrops };
}

function parseBomberAttr(raw: Uint8Array): Map<string, FxBomberAttr> {
  const bombers = new Map<string, FxBomberAttr>();
  const buf = Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);
  let pos = 0;
  while (pos + 4 <= buf.length) {
    const sl = buf.readInt32LE(pos);
    pos += 4;
    if (sl <= 0 || sl > 64 || pos + sl > buf.length) break;
    const rawKey = decodeCP950(buf.subarray(pos, pos + sl));
    const nul = rawKey.indexOf("\0");
    const key = (nul >= 0 ? rawKey.slice(0, nul) : rawKey).trim();
    pos += sl;
    const stats: number[] = [];
    for (let i = 0; i < 10 && pos + 4 <= buf.length; i++) {
      stats.push(buf.readInt32LE(pos));
      pos += 4;
    }
    const idxMatch = /C(\d+)$/i.exec(key);
    const charIdx = idxMatch ? Number.parseInt(idxMatch[1]!, 10) : bombers.size;
    bombers.set(key, { key, charIdx, stats });
  }
  return bombers;
}

function parseMapGroups(raw: Uint8Array): Map<string, string[]> {
  const groups = new Map<string, string[]>();
  const buf = Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);
  if (buf.length < 4) return groups;
  const cnt = buf.readInt32LE(0);
  let pos = 4;
  for (let g = 0; g < cnt && pos + 4 <= buf.length; g++) {
    const gl = buf.readInt32LE(pos);
    pos += 4;
    if (gl < 0 || pos + gl + 4 > buf.length) break;
    const rawName = decodeCP950(buf.subarray(pos, pos + gl));
    const nulG = rawName.indexOf("\0");
    const groupName = (nulG >= 0 ? rawName.slice(0, nulG) : rawName).trim();
    pos += gl;
    const mapCnt = buf.readInt32LE(pos);
    pos += 4;
    const mapList: string[] = [];
    for (let m = 0; m < mapCnt && pos + 4 <= buf.length; m++) {
      const ml = buf.readInt32LE(pos);
      pos += 4;
      if (ml < 0 || pos + ml > buf.length) break;
      const rawMap = decodeCP950(buf.subarray(pos, pos + ml));
      const nulM = rawMap.indexOf("\0");
      mapList.push((nulM >= 0 ? rawMap.slice(0, nulM) : rawMap).trim());
      pos += ml;
    }
    groups.set(groupName, mapList);
  }
  return groups;
}

/** Return parsed `Attr/BomberAttr` entry for character index (`0..10`) or `"Character/Cxx"` key. */
export function getBomberAttr(data: FxGameData | null | undefined, charIdxOrKey: number | string): FxBomberAttr | null {
  if (!data?.bombers) return null;
  if (typeof charIdxOrKey === "string") {
    return data.bombers.get(charIdxOrKey) ?? null;
  }
  const suffix = `C${String(charIdxOrKey).padStart(2, "0")}`;
  return (
    data.bombers.get(`Character/${suffix}`) ??
    Array.from(data.bombers.values()).find((b) => b.charIdx === charIdxOrKey) ??
    null
  );
}

/** Return parsed `Attr/BomberAttr` stat caps for character index (`0..10`), mapped from `CA.exe` `CBomberAttr::sub_5C6BA5`. */
export function getBomberStatCaps(data: FxGameData | null | undefined, charIdx: number): FxBomberStatCaps | null {
  const attr = getBomberAttr(data, charIdx);
  if (!attr || attr.stats.length < 7) return null;
  return {
    charIdx: attr.charIdx,
    initSpeed: attr.stats[1]!,
    maxSpeed: attr.stats[2]!,
    initBombs: attr.stats[3]!,
    maxBombs: attr.stats[4]!,
    initPower: attr.stats[5]!,
    maxPower: attr.stats[6]!,
  };
}

/** Return parsed map names for a `Attr/MapGroup` group (e.g. `"LadderMapGroup"`, `"PraticeMapGroup"`). */
export function getMapGroup(data: FxGameData | null | undefined, groupName: string): readonly string[] {
  return data?.mapGroups?.get(groupName) ?? [];
}

/** Resolve `Attr/MapGroup` patterns (including trailing `?`/`*` wildcards) to numeric indices in `allMaps`. */
export function resolveGroupMapIds(
  data: FxGameData | null | undefined,
  groupName: string,
  allMaps: readonly string[],
): number[] {
  const patterns = getMapGroup(data, groupName);
  if (patterns.length === 0 || allMaps.length === 0) return [];
  const normalizedMaps = allMaps.map((m) =>
    (m.toLowerCase().startsWith("map/") ? m.slice(4) : m).replace(/\.bmd$/i, "").toLowerCase(),
  );
  const out: number[] = [];
  const seen = new Set<number>();
  for (const pat of patterns) {
    const clean = pat.trim().toLowerCase();
    if (!clean) continue;
    if (clean.endsWith("?") || clean.endsWith("*")) {
      const prefix = clean.slice(0, -1);
      for (let i = 0; i < normalizedMaps.length; i++) {
        if (normalizedMaps[i]!.startsWith(prefix) && !seen.has(i)) {
          seen.add(i);
          out.push(i);
        }
      }
    } else {
      const idx = normalizedMaps.indexOf(clean);
      if (idx >= 0 && !seen.has(idx)) {
        seen.add(idx);
        out.push(idx);
      }
    }
  }
  return out;
}

/** Load static game data from `Fx.idx` + `Fx.idd` (`ItemAttr`, `ObjectTable`, `TileInfo`, `BomberAttr`, `MapGroup`). */
export function loadFxGameData(fxIdxPath = "Fx.idx", fxIddPath = "Fx.idd"): FxGameData | null {
  if (!existsSync(fxIdxPath) || !existsSync(fxIddPath)) {
    warnAssetFallback(`game-data:${fxIdxPath}:${fxIddPath}`, `Fx.idx/Fx.idd are unavailable; item-drop and map metadata simulation is disabled`);
    return null;
  }
  try {
    const entries = parseFxIdxEntries(readFxIdxFile(fxIdxPath));
    const itemMeta = entries.get("Attr/ItemAttr");
    const objMeta = entries.get("ObjectTable/ObjectTable");
    const tileMeta = entries.get("TileInfo/TileInfoList");
    if (!itemMeta || !objMeta || !tileMeta) {
      warnAssetFallback(`game-data-entries:${fxIdxPath}:${fxIddPath}`, `required Fx.idx metadata is missing; item-drop and map metadata simulation is disabled`);
      return null;
    }
    const items = parseItemAttr(readFxEntry(fxIddPath, itemMeta));
    const objectNames = parseObjectTable(readFxEntry(fxIddPath, objMeta));
    const tileCategories = parseTileCategories(readFxEntry(fxIddPath, tileMeta));
    const bomberMeta = entries.get("Attr/BomberAttr");
    const mapGroupMeta = entries.get("Attr/MapGroup");
    const bombers = bomberMeta ? parseBomberAttr(readFxEntry(fxIddPath, bomberMeta)) : new Map<string, FxBomberAttr>();
    const mapGroups = mapGroupMeta ? parseMapGroups(readFxEntry(fxIddPath, mapGroupMeta)) : new Map<string, string[]>();
    return {
      fxIddPath,
      entries,
      items,
      objectNames,
      tileCategories,
      bombers,
      mapGroups,
      bmdCache: new Map(),
    };
  } catch (error) {
    warnAssetFallback(`game-data-error:${fxIdxPath}:${fxIddPath}`, `Fx game data could not be parsed (${String(error)}); item-drop and map metadata simulation is disabled`);
    return null;
  }
}

function resolveItemKind(items: readonly FxItemAttrEntry[], rawName: string): number {
  const clean = (rawName.includes("\0") ? rawName.slice(0, rawName.indexOf("\0")) : rawName).trim();
  const cleanLow = clean.toLowerCase();
  const targetStripped = stripItemPrefix(clean);
  for (const it of items) {
    const n1Clean = (it.name1.includes("\0") ? it.name1.slice(0, it.name1.indexOf("\0")) : it.name1).trim();
    if (n1Clean.toLowerCase() === cleanLow || it.stripped1 === targetStripped) {
      return it.kind;
    }
  }
  return -1;
}

function cacheBmdMap(data: FxGameData, key: string, value: FxBmdMapData | null): void {
  data.bmdCache.delete(key);
  data.bmdCache.set(key, value);
  while (data.bmdCache.size > MAX_FX_BMD_CACHE_ENTRIES) {
    const oldestKey = data.bmdCache.keys().next().value;
    if (oldestKey === undefined) break;
    data.bmdCache.delete(oldestKey);
  }
}

function getBmdMap(data: FxGameData, mapName: string): FxBmdMapData | null {
  const key = mapName.startsWith("Map/") ? mapName : `Map/${mapName}`;
  if (data.bmdCache.has(key)) {
    const cached = data.bmdCache.get(key) ?? null;
    cacheBmdMap(data, key, cached); // Touch the entry to keep this Map insertion-ordered cache LRU.
    return cached;
  }
  const meta = data.entries.get(key);
  if (!meta) {
    cacheBmdMap(data, key, null);
    return null;
  }
  let parsed: FxBmdMapData | null;
  try {
    parsed = parseBmdMap(readFxEntry(data.fxIddPath, meta), data.objectNames, data.tileCategories);
  } catch (error) {
    warnAssetFallback(
      `bmd-error:${data.fxIddPath}:${key}`,
      `${key} could not be read or parsed (${String(error)}); map metadata simulation is disabled`,
    );
    parsed = null;
  }
  cacheBmdMap(data, key, parsed);
  return parsed;
}

/** Return the `.bmd` tile-grid size (rows × cols) for a map, or null when the map is unavailable. */
export function getMapBoardSize(
  data: FxGameData | null | undefined,
  mapName: string,
): { rows: number; cols: number } | null {
  if (!data) return null;
  const bmd = getBmdMap(data, mapName);
  return bmd ? { rows: bmd.rows, cols: bmd.cols } : null;
}

/** Lobby map-profile values for the S2C 205 record: BMD `maxPlayers` (1..255) and `teamMode` (1..255). */
export interface FxMapLobbyProfile {
  maxPlayers: number;
  teamMode: number;
}

/**
 * Lobby profile for a map. Falls back to 8 players / team mode 1 (the most frequent values in the shipped
 * Fx.idx) when the `.bmd` is unavailable or the header value is outside the u8 range the client stores.
 */
export function getMapLobbyProfile(data: FxGameData | null | undefined, mapName: string): FxMapLobbyProfile {
  const fallback: FxMapLobbyProfile = { maxPlayers: 8, teamMode: 1 };
  if (!data) return fallback;
  const bmd = getBmdMap(data, mapName);
  if (!bmd) return fallback;
  const inU8 = (v: number) => Number.isInteger(v) && v >= 1 && v <= 255;
  return {
    maxPlayers: inU8(bmd.maxPlayers) ? bmd.maxPlayers : fallback.maxPlayers,
    teamMode: inU8(bmd.teamMode) ? bmd.teamMode : fallback.teamMode,
  };
}

/**
 * Theme key for a map's thumbnail (`"Theme/" + theme`, S2C 205 +156). The base name is the map name without trailing
 * digits; when Fx.idx stores that key with different casing (e.g. `forest` vs `Theme/Forest`), the archive's exact
 * spelling is returned so the client looks up an entry that exists. Falls back to the base name when no entry matches.
 */
export function themeKeyFor(name: string, data: FxGameData | null | undefined): string {
  const theme = name.replace(/\d+$/, "");
  if (!data) return theme;
  if (data.entries.has("Theme/" + theme)) return theme;
  const want = ("Theme/" + theme).toLowerCase();
  for (const key of data.entries.keys()) {
    if (key.toLowerCase() === want) return key.slice("Theme/".length);
  }
  return theme;
}

/** Builds the S2C 205 map table entries: id = index in `maps` (the mapId space used by `setMap`). */
export function buildDynMapEntries(
  maps: readonly string[],
  data: FxGameData | null | undefined,
): Array<{ name: string; maxPlayers: number; teamMode: number; theme: string }> {
  return maps.map((name) => ({ name, ...getMapLobbyProfile(data, name), theme: themeKeyFor(name, data) }));
}

/** Return the `.bmd` player spawn point count (`2`, `4`, `6`, or `8`, defaulting to `8` if unavailable). */
export function getMapSpawnCount(data: FxGameData | null | undefined, mapName: string): number {
  if (!data) return 8;
  const bmd = getBmdMap(data, mapName);
  return bmd && bmd.spawnCount > 0 ? bmd.spawnCount : 8;
}

/**
 * Simulate `CA.exe` `CItemMan::sub_5868BD` + `sub_4E55F8` seeded by `roomKey` (from `S2C 113`)
 * so `C2S 142` item pickup broadcasts exact `itemKind` inside `S2C 141`.
 */
export function simulateMatchItemTable(
  data: FxGameData,
  mapName: string,
  roomKey: number,
  excludePracticeForbidden87 = false,
): Map<number, number> {
  const result = new Map<number, number>();
  const bmd = getBmdMap(data, mapName);
  if (!bmd) return result;

  const ovWeight = new Int32Array(data.items.length).fill(-1);
  for (const ov of bmd.overrides) {
    const kind = resolveItemKind(data.items, ov.name);
    if (kind !== -1) ovWeight[kind] = ov.weight;
  }

  // `sub_585F0F`: 0x8000 LUT filled with weighted itemKind bytes (0xFF = empty)
  const lut = new Uint8Array(0x8000).fill(0xff);
  let cursor = 0;
  for (let i = 0; i < data.items.length; i++) {
    let w = Math.trunc((data.items[i]!.weight * bmd.rate) / 100.0);
    if (ovWeight[i]! !== -1) w = ovWeight[i]!;
    if (w <= 0) continue;
    const end = cursor + w;
    if (end > 0x7fff) break;
    lut.fill(i & 0xff, cursor, end);
    cursor = end;
  }

  // Pre-resolve fixed drop entries preserving .bmd definition order
  const resolvedFixed: Array<{ kind: number; col: number; row: number; chance: number }> = [];
  let fixedValid = true;
  for (const fd of bmd.fixedDrops) {
    const kind = resolveItemKind(data.items, fd.name);
    if (kind === -1) {
      fixedValid = false;
      break;
    }
    resolvedFixed.push({ kind, col: fd.col & 0xff, row: fd.row & 0xff, chance: fd.chance & 0xff });
  }

  let lcg = roomKey | 0;
  let nextIdx = 0;

  const tryFixedAt = (row: number, col: number): boolean => {
    if (nextIdx >= DYNAMIC_ITEM_INDEX.START) return false;
    if (!fixedValid || resolvedFixed.length === 0) return false;
    const pool = new Uint8Array(100).fill(FX_DROP_KIND_EMPTY);
    let poolLen = 0;
    let forcedKind = FX_DROP_KIND_EMPTY;
    for (const fd of resolvedFixed) {
      if (fd.col !== (col & 0xff) || fd.row !== (row & 0xff)) continue;
      if (fd.chance === 100) {
        poolLen = 100;
        forcedKind = fd.kind & 0xff;
        break;
      }
      if (fd.chance < 1 || fd.chance > 99) break;
      for (let k = 0; k < fd.chance && poolLen < 100; k++) {
        pool[poolLen++] = fd.kind & 0xff;
      }
    }
    if (poolLen <= 0) return false;
    let kind = forcedKind;
    if (kind === FX_DROP_KIND_EMPTY) {
      lcg = (Math.imul(214013, lcg) + 2531011) | 0;
      const idx = ((lcg >>> 16) & 0x7fff) % 100;
      kind = pool[idx]!;
      if (kind === FX_DROP_KIND_EMPTY) return false;
    }
    result.set(nextIdx++, kind);
    return true;
  };

  for (let row = 0; row < bmd.rows; row++) {
    for (let col = 0; col < bmd.cols; col++) {
      const tileKind = bmd.tileMask[row * bmd.cols + col]!;
      if (tileKind === 1) {
        tryFixedAt(row, col);
        continue;
      }
      if (tileKind !== 2) continue;
      if (nextIdx >= DYNAMIC_ITEM_INDEX.SENTINEL_UNSET) continue;
      if (!tryFixedAt(row, col)) {
        if (nextIdx >= DYNAMIC_ITEM_INDEX.START) continue;
        lcg = (Math.imul(214013, lcg) + 2531011) | 0;
        const kind = lut[(lcg >>> 16) & 0x7fff]!;
        if (kind === FX_DROP_KIND_EMPTY) continue;
        if (excludePracticeForbidden87 && kind === 87) continue; // CA.exe sub_585B7F (`j[1959] != 0` in Practice mode)
        result.set(nextIdx++, kind);
      }
    }
  }

  return result;
}
