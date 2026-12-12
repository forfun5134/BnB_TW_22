import { deflateSync, inflateSync } from "node:zlib";
import { decodeCP950, encodeCP950 } from "./cp950.ts";
import { adler32 } from "./crc.ts";

/**
 * CISmartStream (0x18) & ssi1 file codec.
 * Verified against sub_6984C0, sub_6985C0, sub_6989C0, and real TW v22 .ssd/.ini files.
 */

export const SMART_STREAM_MAGIC = 0x18;
export const MAX_SMART_STREAM_UNCOMPRESSED_BYTES = 16 * 1024 * 1024;
// Local on-disk allowance for headers and incompressible-deflate overhead above the decoded limit.
export const MAX_SSI1_FILE_BYTES = MAX_SMART_STREAM_UNCOMPRESSED_BYTES + 1024 * 1024;
const MAX_SMART_STREAM_U8_COUNT = 0xff;
const MAX_SMART_STREAM_U16_COUNT = 0xffff;

/** Outer `ssi1` file header checksum (`file[4..7]`, `sub_699410` / `sub_6989C0` = `adler32(smartStream, 0)`). */
export function ssi1Checksum(smartStream: Uint8Array): number {
  if (smartStream.length < 5 || smartStream[0] !== SMART_STREAM_MAGIC) {
    return 0;
  }
  return adler32(smartStream, 0);
}

/**
 * `CISmartStream::GetVersion()` (`sub_6984B0` via `sub_6991E0` -> `sub_6984C0`).
 * Hashes payload bytes AFTER the 5-byte `0x18 + u32LE len` header: `adler32(smartStream[5..5+rem], 0)`.
 */
export function smartStreamVersion(smartStream: Uint8Array): number {
  if (smartStream.length < 5 || smartStream[0] !== SMART_STREAM_MAGIC) {
    return 0;
  }
  const view = new DataView(smartStream.buffer, smartStream.byteOffset, smartStream.byteLength);
  const rem = view.getUint32(1, true);
  if (rem === 0 || 5 + rem > smartStream.length) {
    return 0;
  }
  return adler32(smartStream.subarray(5, 5 + rem), 0);
}

export function buildSmartStream(rawBody: Uint8Array, compress = true): Uint8Array {
  if (rawBody.length > MAX_SMART_STREAM_UNCOMPRESSED_BYTES) {
    throw new RangeError(`CISmartStream uncompressed size exceeds limit: ${rawBody.length}`);
  }
  if (!compress) {
    const out = Buffer.allocUnsafe(6 + rawBody.length);
    out[0] = SMART_STREAM_MAGIC;
    out.writeUInt32LE(1 + rawBody.length, 1);
    out[5] = 0x00;
    out.set(rawBody, 6);
    return Uint8Array.from(out);
  }

  const deflated = deflateSync(rawBody, { level: 1 });
  const rem = 5 + deflated.length;
  const out = Buffer.allocUnsafe(5 + rem);
  out[0] = SMART_STREAM_MAGIC;
  out.writeUInt32LE(rem, 1);
  out[5] = 0x01;
  out.writeUInt32LE(rawBody.length, 6);
  out.set(deflated, 10);
  return Uint8Array.from(out);
}

export function unpackSmartStream(smartStream: Uint8Array): Uint8Array {
  if (smartStream.length < 5 || smartStream[0] !== SMART_STREAM_MAGIC) {
    throw new Error(`Invalid CISmartStream magic: 0x${(smartStream[0] ?? 0).toString(16)}`);
  }
  const view = new DataView(smartStream.buffer, smartStream.byteOffset, smartStream.byteLength);
  const rem = view.getUint32(1, true);
  // CA.exe `CISmartStream::SetBuffer` (sub_6991E0): rem == 0 is a valid empty stream (buffer cleared, no compFlag byte).
  if (rem === 0) return new Uint8Array();
  if (smartStream.length < 6) {
    throw new Error(`Truncated CISmartStream header: len=${smartStream.length}`);
  }
  if (5 + rem > smartStream.length) {
    throw new Error(`Truncated CISmartStream: rem=${rem}, len=${smartStream.length}`);
  }
  const compFlag = smartStream[5]!;
  if (compFlag === 0) {
    if (rem - 1 > MAX_SMART_STREAM_UNCOMPRESSED_BYTES) {
      throw new RangeError(`CISmartStream payload too large: ${rem - 1}`);
    }
    return Uint8Array.from(smartStream.subarray(6, 5 + rem));
  }
  if (compFlag === 1) {
    if (rem < 5) {
      throw new Error(`Truncated compressed CISmartStream header: rem=${rem}`);
    }
    const uncompLen = view.getUint32(6, true);
    if (uncompLen > MAX_SMART_STREAM_UNCOMPRESSED_BYTES) {
      throw new RangeError(`CISmartStream uncompressed size exceeds limit: ${uncompLen}`);
    }
    // zlib requires maxOutputLength >= 1; permit at most one byte for a declared empty
    // payload, then retain the exact-length check below to reject any nonempty output.
    const raw = inflateSync(smartStream.subarray(10, 5 + rem), { maxOutputLength: Math.max(1, uncompLen) });
    if (raw.length !== uncompLen) {
      throw new Error(`CISmartStream decompressed len ${raw.length} != header ${uncompLen}`);
    }
    return Uint8Array.from(raw);
  }
  throw new Error(`Unsupported CISmartStream compFlag=${compFlag}`);
}

export function parseSsi1File(fileBytes: Uint8Array): { adler: number; smartStream: Uint8Array } {
  if (fileBytes.length > MAX_SSI1_FILE_BYTES) {
    throw new RangeError(`ssi1 file exceeds local size limit: ${fileBytes.length}`);
  }
  if (
    fileBytes.length < 14 ||
    fileBytes[0] !== 0x73 ||
    fileBytes[1] !== 0x73 ||
    fileBytes[2] !== 0x69 ||
    fileBytes[3] !== 0x31
  ) {
    throw new Error("Invalid ssi1 header");
  }
  const view = new DataView(fileBytes.buffer, fileBytes.byteOffset, fileBytes.byteLength);
  const storedAdler = view.getUint32(4, true);
  const smartStream = fileBytes.subarray(8);
  const calc = adler32(smartStream, 0);
  if (storedAdler !== calc) {
    throw new Error(`ssi1 adler32 mismatch: file=0x${storedAdler.toString(16)} calc=0x${calc.toString(16)}`);
  }
  return { adler: storedAdler, smartStream: Uint8Array.from(smartStream) };
}

export function buildSsi1File(smartStream: Uint8Array): Uint8Array {
  if (smartStream.length > MAX_SSI1_FILE_BYTES - 8) {
    throw new RangeError(`ssi1 payload exceeds local file size limit: ${smartStream.length}`);
  }
  const out = Buffer.allocUnsafe(8 + smartStream.length);
  out.write("ssi1", 0, "ascii");
  out.writeUInt32LE(ssi1Checksum(smartStream), 4);
  out.set(smartStream, 8);
  return Uint8Array.from(out);
}

/** COSmartStream little-endian writer matching sub_6995D0..sub_6997B0 */
export class SmartBodyWriter {
  private buf = Buffer.allocUnsafe(256);
  private len = 0;

  private ensure(extra: number): void {
    const required = this.len + extra;
    if (!Number.isSafeInteger(extra) || extra < 0 || !Number.isSafeInteger(required) || required > MAX_SMART_STREAM_UNCOMPRESSED_BYTES) {
      throw new RangeError(`SmartBodyWriter payload exceeds ${MAX_SMART_STREAM_UNCOMPRESSED_BYTES} bytes`);
    }
    if (required <= this.buf.length) return;
    let cap = this.buf.length;
    while (cap < required) cap = Math.min(MAX_SMART_STREAM_UNCOMPRESSED_BYTES, cap * 2);
    const next = Buffer.allocUnsafe(cap);
    this.buf.copy(next, 0, 0, this.len);
    this.buf = next;
  }

  u8(v: number): this {
    this.ensure(1);
    this.buf[this.len++] = v & 0xff;
    return this;
  }

  u16(v: number): this {
    this.ensure(2);
    this.buf.writeUInt16LE(v & 0xffff, this.len);
    this.len += 2;
    return this;
  }

  u32(v: number): this {
    this.ensure(4);
    this.buf.writeUInt32LE(v >>> 0, this.len);
    this.len += 4;
    return this;
  }

  /** `CISmartStream::EncodeStr` (`sub_6997B0` counterpart): `u32LE byteLen || CP950 bytes`. */
  str(s: string): this {
    // Every UTF-16 code unit emits at least one CP950 byte (unmapped surrogates become '?'),
    // so reject impossible values before constructing the encoded byte array.
    if (!Number.isSafeInteger(this.len + 4 + s.length) || this.len + 4 + s.length > MAX_SMART_STREAM_UNCOMPRESSED_BYTES) {
      throw new RangeError(`SmartBodyWriter payload exceeds ${MAX_SMART_STREAM_UNCOMPRESSED_BYTES} bytes`);
    }
    const raw = encodeCP950(s);
    this.ensure(4 + raw.length);
    this.buf.writeUInt32LE(raw.length, this.len);
    this.len += 4;
    this.buf.set(raw, this.len);
    this.len += raw.length;
    return this;
  }

  toSmartStream(compress = true): Uint8Array {
    return buildSmartStream(this.buf.subarray(0, this.len), compress);
  }
}

/** COSmartStream little-endian reader matching sub_6995D0..sub_6997B0 */
export class SmartBodyReader {
  private readonly buf: Buffer;
  private off = 0;

  constructor(rawBody: Uint8Array) {
    this.buf = Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  }

  get remaining(): number {
    return Math.max(0, this.buf.length - this.off);
  }

  private need(bytes: number): void {
    if (this.off + bytes > this.buf.length) {
      throw new RangeError(`SmartBodyReader EOF at ${this.off}, need ${bytes}, len=${this.buf.length}`);
    }
  }

  u8(): number {
    this.need(1);
    return this.buf[this.off++]!;
  }

  u16(): number {
    this.need(2);
    const v = this.buf.readUInt16LE(this.off);
    this.off += 2;
    return v;
  }

  u32(): number {
    this.need(4);
    const v = this.buf.readUInt32LE(this.off);
    this.off += 4;
    return v >>> 0;
  }

  /** `CISmartStream::DecodeStr` (`sub_6997B0`): `u32LE byteLen || CP950 bytes`. */
  str(): string {
    const len = this.u32();
    if (len === 0) return "";
    this.need(len);
    const slice = this.buf.subarray(this.off, this.off + len);
    this.off += len;
    return decodeCP950(slice);
  }
}

export interface ShopCatalogSmartEntry {
  stockSn: number;
  kind: number;
  name: string;
  tab?: number;
  subtab?: number;
  itemId: number;
  qtyOrDays: number;
  desc: string;
  priceLucci: number;
  priceCash: number;
  payType: number; // 1=lucci, 2=cash
  saleFlags?: number; // sale-flag word at +296 (bit 0 = client tab 1 fallback; 0x4|0x8|0x20 hidden; see shop-placement.ts)
  currency?: number; // +260: 0 = Gash (cash group), 1 = Lucci
}

export function writeShopCatalogSmartFields(w: SmartBodyWriter, it: ShopCatalogSmartEntry): void {
  w.u32(it.stockSn)
    .u8(it.kind)
    .str(it.name)
    .u16(it.tab ?? 1)
    .u16(it.subtab ?? 1)
    .u32(it.itemId)
    .u32(it.qtyOrDays)
    .str(it.desc)
    .u32(it.priceLucci)
    .u32(it.priceCash)
    .u16(0) // +176
    .u8(it.payType) // +188
    .u16(0) // +200
    .u16(0) // +212
    .u16(0) // +224
    .u32(1) // +236 stock flag
    .u8(0) // +248
    .u8(it.payType === 2 ? 0 : 1) // +260 currency group: 0 = Gash (`sub_48BC39`), 1 = Lucci
    .u32(0) // +272 (`sub_588ED2` L351828 `sub_699610`)
    .u16(0) // +284 (`sub_588ED2` L351835 `sub_6995F0`)
    .u32(it.saleFlags ?? 1); // +296 (`sub_588ED2` L351841 `sub_699610` bit0=on sale)
}

export function readShopCatalogSmartFields(r: SmartBodyReader): ShopCatalogSmartEntry {
  const stockSn = r.u32();
  const kind = r.u8();
  const name = r.str();
  const tab = r.u16();
  const subtab = r.u16();
  const itemId = r.u32();
  const qtyOrDays = r.u32();
  const desc = r.str();
  const priceLucci = r.u32();
  const priceCash = r.u32();
  r.u16();
  const payType = r.u8();
  r.u16();
  r.u16();
  r.u16();
  r.u32();
  r.u8();
  const currency = r.u8();
  r.u32();
  r.u16();
  const saleFlags = r.u32();
  return {
    stockSn,
    kind,
    name,
    tab,
    subtab,
    itemId,
    qtyOrDays,
    desc,
    priceLucci,
    priceCash,
    payType,
    saleFlags,
    currency,
  };
}

/** Builds a populated fxstock.ini SmartStream matching CA.exe sub_593FF6 + sub_588ED2 */
export function buildShopCatalogSmartStream(items: ShopCatalogSmartEntry[], compress = true): Uint8Array {
  if (items.length > MAX_SMART_STREAM_U16_COUNT) {
    throw new RangeError(`Shop catalog entry count exceeds u16: ${items.length}`);
  }
  const w = new SmartBodyWriter().u16(items.length);
  for (const it of items) {
    writeShopCatalogSmartFields(w, it);
  }
  return w.toSmartStream(compress);
}

/** Builds a single-entry ShopItem SmartStream (sub_5891E4 / sub_5915C1, no leading count) for S2C 255 / 257 */
export function buildSingleShopItemSmartStream(it: ShopCatalogSmartEntry, compress = false): Uint8Array {
  const w = new SmartBodyWriter();
  writeShopCatalogSmartFields(w, it);
  return w.toSmartStream(compress);
}

/** Parses a single-entry ShopItem SmartStream written by buildSingleShopItemSmartStream */
export function readSingleShopItemSmartStream(smartStream: Uint8Array): ShopCatalogSmartEntry {
  const r = new SmartBodyReader(unpackSmartStream(smartStream));
  return readShopCatalogSmartFields(r);
}

/** Parses fxstock.ini SmartStream entries written by buildShopCatalogSmartStream */
export function readShopCatalogSmartStream(smartStream: Uint8Array): ShopCatalogSmartEntry[] {
  const r = new SmartBodyReader(unpackSmartStream(smartStream));
  const count = r.u16();
  const out: ShopCatalogSmartEntry[] = [];
  for (let i = 0; i < count; i++) {
    out.push(readShopCatalogSmartFields(r));
  }
  return out;
}

/** Builds an empty valid packagemap.ini SmartStream (`sub_59426D`) */
export function buildEmptyPackageMapSmartStream(): Uint8Array {
  return new SmartBodyWriter().u16(0).toSmartStream(true);
}

export interface MultiSvrGroupEntry {
  name: string;
  desc: string;
  attr?: number;
}

export interface MultiSvrServerEntry {
  ipNet: number; // uint32 big-endian / inet_addr layout read by CA.exe
  port: number;
  groupIdx: number;
}

/** Builds `multisvr.ssd` SmartStream matching `CA.exe` `sub_5D782C`. */
export function buildMultiSvrSmartStream(
  groups: MultiSvrGroupEntry[],
  servers: MultiSvrServerEntry[],
  flag = 0,
  compress = false,
): Uint8Array {
  if (groups.length > MAX_SMART_STREAM_U8_COUNT) {
    throw new RangeError(`MultiSvr group count exceeds u8: ${groups.length}`);
  }
  if (servers.length > MAX_SMART_STREAM_U16_COUNT) {
    throw new RangeError(`MultiSvr server count exceeds u16: ${servers.length}`);
  }
  const w = new SmartBodyWriter().u8(groups.length);
  for (const g of groups) {
    w.str(g.name).str(g.desc).u32(g.attr ?? 0);
  }
  w.u16(servers.length);
  for (const s of servers) {
    w.u32(s.ipNet).u16(s.port).u8(s.groupIdx);
  }
  w.u8(flag);
  return w.toSmartStream(compress);
}

/** Parses `multisvr.ssd` SmartStream matching `CA.exe` `sub_5D782C`. */
export function readMultiSvrSmartStream(smartStream: Uint8Array): {
  groups: Required<MultiSvrGroupEntry>[];
  servers: MultiSvrServerEntry[];
  flag: number;
} {
  const r = new SmartBodyReader(unpackSmartStream(smartStream));
  const groupCount = r.u8();
  const groups: Required<MultiSvrGroupEntry>[] = [];
  for (let i = 0; i < groupCount; i++) {
    groups.push({ name: r.str(), desc: r.str(), attr: r.u32() });
  }
  const serverCount = r.u16();
  const servers: MultiSvrServerEntry[] = [];
  for (let i = 0; i < serverCount; i++) {
    servers.push({ ipNet: r.u32(), port: r.u16(), groupIdx: r.u8() });
  }
  const flag = r.remaining >= 1 ? r.u8() : 0;
  return { groups, servers, flag };
}

export interface ChannelListSmartEntry {
  name: string; // max 31 bytes in CP950
  maxUsers: number; // u16 (`sub_5D3D3F` -> `sub_56AAB6`)
  channelKind?: number; // u8 (`sub_56AACC`: 0/2=Normal, 50..65=Ladder, 76=GuildBattle, 77=Guild, 78=Monster, 128=Exchange)
  chType?: number; // u8 (`sub_56AAF8` / `sub_5D4071`: 10=Normal, 18=Beginners/Slow)
  communityTag?: number; // u16 (`sub_56AAE2`: 0=unrestricted)
  restrictionFlags?: number; // u8 (`sub_56AB24`: bit0=Adult, bit1=Female, 0=none)
  tabIndex?: number; // u8 (`sub_56AB0E`: 0..3 in TW)
  minGrade?: number; // u8 (`sub_56AB3A`)
  maxGrade?: number; // u8 (`sub_56AB50`)
  minLevel?: number; // u16 (`sub_56AB66`)
  maxLevel?: number; // u16 (`sub_56AB7C`)
}

/**
 * 頻道「不限制」的等級／階級上限。255 不小於角色等級上限（`MAX_CHARACTER_LEVEL` = 255），
 * 因此不會擋住任何合法角色；舊值 250 會擋住 251..255 等級。
 * 客戶端比較方向已反編譯證實（`CA.exe.c` L324351 附近）：`value > maxLevel` 才拒絕，即上限含端點；
 * 但被比較的 `sub_5ED43B(n0xB, i)`（12 位元組記錄的 +20 欄）是否即角色等級，尚未證實（OPEN_ITEMS §18）。
 */
export const CHANNEL_NO_LIMIT_MAX = 255;

/** Builds `channel2_??.ssd` SmartStream sent inside `S2C 10` (`sub_5D3E91` -> `sub_5D3D3F` -> `sub_5D42CF`). */
export function buildChannelListSmartStream(channels: ChannelListSmartEntry[], compress = true): Uint8Array {
  if (channels.length > MAX_SMART_STREAM_U16_COUNT) {
    throw new RangeError(`Channel count exceeds u16: ${channels.length}`);
  }
  const w = new SmartBodyWriter().u16(channels.length);
  for (const ch of channels) {
    w.str(ch.name)
      .u16(ch.maxUsers)
      .u8(ch.channelKind ?? 2)
      .u8(ch.chType ?? 10)
      .u16(ch.communityTag ?? 0)
      .u8(ch.restrictionFlags ?? 0)
      .u8(ch.tabIndex ?? 0)
      .u8(ch.minGrade ?? 0)
      .u8(ch.maxGrade ?? CHANNEL_NO_LIMIT_MAX)
      .u16(ch.minLevel ?? 0)
      .u16(ch.maxLevel ?? CHANNEL_NO_LIMIT_MAX);
  }
  return w.toSmartStream(compress);
}

/** Parses `channel2_??.ssd` SmartStream matching `sub_5D3D3F` -> `sub_5D42CF`. */
export function readChannelListSmartStream(smartStream: Uint8Array): Required<ChannelListSmartEntry>[] {
  const r = new SmartBodyReader(unpackSmartStream(smartStream));
  const count = r.u16();
  const out: Required<ChannelListSmartEntry>[] = [];
  for (let i = 0; i < count; i++) {
    out.push({
      name: r.str(),
      maxUsers: r.u16(),
      channelKind: r.u8(),
      chType: r.u8(),
      communityTag: r.u16(),
      restrictionFlags: r.u8(),
      tabIndex: r.u8(),
      minGrade: r.u8(),
      maxGrade: r.u8(),
      minLevel: r.u16(),
      maxLevel: r.u16(),
    });
  }
  return out;
}

/**
 * Builds the `fxdynmapinfo.ssd` SmartStream carried by S2C 205 (`CGameStage::sub_4DFE20`).
 *
 * Wire layout (verified against CA.exe `sub_4DFE20` @ 004DFE20 and the 236-byte record copier `sub_4DEE75`):
 *   u16 count, then per entry:
 *     u32 id (+0) | u8 category (+4) | str name (+8) | str name (+80) | u8 state (+152) | u8 sub (+153)
 *     str theme (+156, image path `Theme/<theme>`) | str (+180) | u8 (+204) | u8 (+205)
 *     u32 colorRGB (+208, `sub_66C560`) | u8 gate (+212) | u8 (+213) | u8 key (+214)
 *     u32 (+216) | u8 (+220) | u32 (+224)
 * `maxPlayers` is written to +205 and `teamMode` to +213: the client rejects a map when either is 0
 * (`sub_4DDD7B`, `sub_4DDF5F` via `sub_4DE664`/`sub_4DE6DB`). Both come from the `.bmd` header (`fxidx.ts`).
 * `sub_4DFD98` keeps records whose category equals the channel class (`this+18`), `sub_4DDDAC`
 * accepts state 1/5/6/7, so every entry uses category 0 (all server channel types map to class 0),
 * state 1 (selectable), +212 gate 0 (no premium gate). `id` equals the index in `Fx.idx` (`maps`), which is
 * the mapId space used by `setMap`. The theme is the map family (name without trailing digits).
 */
/** One S2C 205 map record. `maxPlayers` → +205 (nonzero gate in `sub_4DE664`/`sub_4DE6DB`); `teamMode` → +213. */
export interface DynMapEntry {
  name: string;
  maxPlayers: number;
  teamMode: number;
  /** Thumbnail theme key (`Theme/<theme>`); defaults to the name without trailing digits. */
  theme?: string;
}

export function buildDynMapInfoSmartStream(entries: readonly DynMapEntry[], compress = true): Uint8Array {
  if (entries.length > 0xffff) {
    throw new RangeError(`fxdynmapinfo entry count exceeds u16: ${entries.length}`);
  }
  const ss = new SmartBodyWriter().u16(entries.length);
  entries.forEach((entry, id) => {
    const name = entry.name;
    const theme = entry.theme ?? name.replace(/\d+$/, "");
    ss.u32(id)
      .u8(0) // +4 category
      .str(name) // +8
      .str(name) // +80
      .u8(1) // +152 state (1 = selectable)
      .u8(0) // +153
      .str(theme) // +156
      .str("") // +180
      .u8(0) // +204 level cap (sub_4DDC87 vs sub_5ED43B(0xB,0) in sub_4DE786); 0 = no restriction
      .u8(entry.maxPlayers) // +205 (nonzero required: sub_4DE664 / sub_4DE6DB reject 0)
      .u32(0) // +208 RGB (sub_66C560; 0 = default)
      .u8(0) // +212 (written 0; semantics unverified)
      .u8(entry.teamMode) // +213 (nonzero required for mode 1 in sub_4DE664)
      .u8(0) // +214 group key (sub_4DDD19; merged by sub_4DF0AF)
      .u32(id) // +216 map index (client sub_4DDB1E → sub_4E7D30 capacity lookup; written = mapId, index match unverified at runtime)
      .u8(0) // +220 (written 0; semantics unverified)
      .u32(0); // +224 (written 0; semantics unverified)
  });
  return ss.toSmartStream(compress);
}

/** Builds an empty valid fxdynimginfo.ssd SmartStream (`sub_49DF97`) */
export function buildEmptyDynImgSmartStream(): Uint8Array {
  return new SmartBodyWriter().u16(0).toSmartStream(true);
}

/** Parses `csysstr.ssd` SmartStream (`CStringMan::sub_5CFE6C`). */
export function readSysStringsSmartStream(smartStream: Uint8Array): { key: string; value: string }[] {
  const r = new SmartBodyReader(unpackSmartStream(smartStream));
  const count = r.u16();
  const out: { key: string; value: string }[] = [];
  for (let i = 0; i < count; i++) {
    out.push({ key: r.str(), value: r.str() });
  }
  return out;
}

/** Parses `filterstr.ssd` SmartStream (`CCurseFilter::sub_5C89D7`). */
export function readCurseFilterSmartStream(
  smartStream: Uint8Array,
): { kind: number; pattern: string; replacement: string }[] {
  const r = new SmartBodyReader(unpackSmartStream(smartStream));
  const count = r.u16();
  const out: { kind: number; pattern: string; replacement: string }[] = [];
  for (let i = 0; i < count; i++) {
    out.push({ kind: r.u8(), pattern: r.str(), replacement: r.str() });
  }
  return out;
}

/** Parses `stringtable.ini` SmartStream (`sub_594136`). */
export function readStringTableSmartStream(smartStream: Uint8Array): { id: number; text: string }[] {
  const r = new SmartBodyReader(unpackSmartStream(smartStream));
  const count = r.u16();
  const out: { id: number; text: string }[] = [];
  for (let i = 0; i < count; i++) {
    out.push({ id: r.u32(), text: r.str() });
  }
  return out;
}
