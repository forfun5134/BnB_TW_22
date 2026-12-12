import { randomBytes, randomInt } from "node:crypto";
import { Database } from "bun:sqlite";
import { chmodSync, existsSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { encodeCP950 } from "../protocol/cp950.ts";
import { COUPON_RESULT, ITEM_PART_SLOT, LOGIN_RESULT, PASSWORD_RECOVERY_RESULT } from "../protocol/opcodes.ts";
import { DEFAULT_ECONOMY_POLICY, DEFAULT_PASSWORD_HASH_COST, type EconomyPolicy } from "../config.ts";
import { initSchema } from "./schema.ts";
import { isSealedWith, openField, sealField } from "./fieldCrypto.ts";
import { MAX_ACCOUNT_NAME_CHARS, MAX_PASSWORD_CHARS, MAX_REWARD_LABEL_CHARS } from "../limits";

export const MAX_LUCCI = DEFAULT_ECONOMY_POLICY.maxLucci;
export const MAX_U8 = 0xff;
export const MAX_U16 = 0xffff;
/** Maximum value representable by native `u32` fields; not a guessed in-game economy cap. */
export const MAX_U32 = 0xffff_ffff;
export const MAX_CASH = MAX_U32;
/** Highest character level this server assigns (exp curve and rank/level writes). Values above it are rejected, not clamped. */
export const MAX_CHARACTER_LEVEL = 255;
export const MAX_SHOP_PERIOD_DAYS = 3650;
export const MAX_SHOP_ITEM_QTY = 999;
/** Server-side memo inbox policy; counts all retained memos, read or unread. */
export const MAX_MEMOS_PER_CHARACTER = DEFAULT_ECONOMY_POLICY.maxMemosPerCharacter; // default; runtime uses economy.maxMemosPerCharacter
/** Replaces a deleted character ID inside retained match history so totals stay intact without the identifier. */
export const DELETED_CHAR_ID_MARKER = "(deleted)";
export const MAX_RECORD_RETENTION_DAYS = 3650;
/**
 * Local per-character bag cap (number of inventory rows). S2C 194/188 send every row of every local
 * character in one TCP frame (limit 131,070 bytes). With 2 local characters and up to 128 bytes of
 * custom meta per row (64 chars x 2 CP950 bytes, the C2S 275/`metaText` cap), 400 rows/character
 * need about 123 KB, which fits. This is a local policy, not a CA.exe or official server maximum.
 */
/** Wire ceiling: S2C 194 must stay within one TCP frame (see docs). The live cap is economy.maxInventoryItemsPerCharacter. */
export const MAX_INVENTORY_ITEMS_PER_CHARACTER = 400;
/**
 * Inventory `meta` is sent verbatim in every S2C 194/203 item (`str16`). Shop names come from admin input
 * and fxstock.ini, so every write is clamped to this many CP950 bytes. With 400 items x 2 characters the
 * worst-case S2C 194 body (24 fixed bytes + 128 meta per item) stays under the 131,070-byte frame limit.
 */
export const MAX_INVENTORY_META_BYTES = 128;

/** Clamps text to at most MAX_INVENTORY_META_BYTES CP950 bytes, never splitting a code point. */
export function clampInventoryMeta(text: string): string {
  if (encodeCP950(text).length <= MAX_INVENTORY_META_BYTES) return text;
  let out = "";
  let bytes = 0;
  for (const ch of text) {
    const size = encodeCP950(ch).length;
    if (bytes + size > MAX_INVENTORY_META_BYTES) break;
    out += ch;
    bytes += size;
  }
  return out;
}
/** CA.exe memo body limit, measured in encoded CP950 bytes rather than UTF-16 code units. */
export const MAX_MEMO_BODY_CP950_BYTES = 200;
const RECOVERY_TEMP_PASSWORD_RANDOM_BYTES = 16; // 128 bits from the OS CSPRNG; hex output is within the 64-char password limit.

function truncateCp950Bytes(value: string, maxBytes: number): string {
  let result = "";
  let byteLength = 0;
  for (const character of value) {
    const characterBytes = encodeCP950(character).length;
    if (byteLength + characterBytes > maxBytes) break;
    result += character;
    byteLength += characterBytes;
  }
  return result;
}

/**
 * Mirrors CA.exe `sub_598C89` + `sub_58525C` equip bag grouping so equipping
 * items from distinct UI bags (e.g. quickslot `1001` bag 8 vs bomb `2001` bag 7)
 * does not unequip items in other bags sharing the same `part_slot`.
 */
export function equipBagGroup(slotType: number): number {
  switch (slotType) {
    case 1:
    case 3:
      return 8;
    case 2:
    case 9:
    case 20:
    case 33:
    case 36:
      return 7;
    case 4:
    case 5:
    case 6:
    case 10:
    case 18:
    case 28:
    case 29:
      return 9;
    case 12:
    case 14:
      return 10;
    case 16:
      return 6;
    case 19:
      return 5;
    default:
      return 0;
  }
}

export interface AccountRow {
  id: number;
  username: string;
  password_hash: string;
  banned_until: number;
  muted_until: number;
  pcbang: number;
  cash: number;
  auth_flag: number;
  ssn: string;
  email: string;
  created_at: number;
}

export interface PlayerReportRow {
  id: number;
  reporter_char_sn: number;
  target_id: string;
  action_code: number;
  period_days: number;
  reason: string;
  created_at: number;
}

export interface CharacterRow {
  sn: number;
  account_id: number;
  slot: number;
  char_id: string;
  nick: string;
  gender: number;
  char_type: number;
  char_color: number;
  lucci: number;
  exp: number;
  level: number;
  rank_flag: number;
  wins: number;
  draws: number;
  losses: number;
  guild_id: number | null;
  equip_1: number;
  equip_2: number;
  equip_3: number;
  title: string;
  intro?: string;
  real_name?: string;
  profile_comment?: string;
  profile_public?: number;
}

/** 大聲公類型 1..5 額外消耗一個基礎大聲公（客戶端 `sub_4A3E36` 第 51 行）。 */
export const MAX_SPEAKER_TYPE_WITH_BASE_TOKEN = 5;

export interface InventoryRow {
  sn: number;
  char_sn: number;
  item_id: number;
  slot_type: number;
  meta: string;
  expires_at_ms: number;
  qty: number;
  equipped: number;
  part_slot: number;
}

export interface MemoRow {
  id: number;
  from_id: string;
  to_id: string;
  body: string;
  sent_at: number;
  is_read: number;
}

export interface GuildRow {
  id: number;
  name: string;
  icon_ver: number;
  icon_blob: Uint8Array | null;
  notice?: string;
  notice_author_char_id?: string;
  created_at: number;
}

export interface QuestRow {
  char_sn: number;
  tab: number;
  quest_id: number;
  log1: number;
  log2: number;
  log3: number;
  log4: number;
  log5: number;
  log6: number;
  updated_at: number;
}

export interface ShopCatalogRow {
  item_id: number;
  name: string;
  slot_type: number;
  part_slot: number;
  price_lucci: number;
  price_cash: number;
  period_days: number;
  qty: number;
}

export type RewardPoolName = "gachapon" | "basket";

export interface RewardPoolItem {
  pool_name: RewardPoolName;
  slot: number;
  item_id: number;
  qty: number;
  weight: number;
  label: string;
  /** 1 = operator-marked rare prize (announced to all online characters via S2C 58); 0 = not announced. */
  rare: number;
}

export interface ItemCouponRule {
  coupon_item_id: number;
  reward_item_id: number;
  reward_qty: number;
  period_days: number;
}

export interface CouponRow {
  code: string;
  reward_item_id: number;
  reward_lucci: number;
  reward_cash: number;
  max_uses: number;
  uses: number;
  expires_at_ms: number;
}

export interface CoupleRow {
  char_sn: number;
  partner_sn: number;
  ring_level: number;
  message: string;
  bio: string;
  created_at: number;
}

export interface AdminAuditRow {
  id: number;
  at_ms: number;
  remote_ip: string;
  method: string;
  route: string;
  status: number;
  target: string;
}

export interface MatchHistoryRow {
  id: number;
  map_id: number;
  mode: number;
  win_team: number;
  duration_ms: number;
  players_json: string;
  finished_at: number;
}

export const MS_PER_DAY = 86_400_000;
export const MAX_ACCOUNT_RESTRICTION_DAYS = 3650;
export const MAX_ACCOUNT_RESTRICTION_MINUTES = MAX_ACCOUNT_RESTRICTION_DAYS * 24 * 60;
/** A year-9999 UTC deadline is safely representable by Date and acts as a persistent permanent-ban/mute sentinel. */
export const PERMANENT_RESTRICTION_UNTIL_MS = Date.UTC(9999, 11, 31);

/** Convert a positive temporary duration to a stored deadline; zero explicitly means no active restriction. */
export function temporaryAccountRestrictionUntilMs(durationMs: number, nowMs = Date.now()): number {
  if (!Number.isSafeInteger(durationMs) || durationMs < 0 || !Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new RangeError("Invalid temporary account restriction duration or clock value");
  }
  if (durationMs === 0) return 0;
  const untilMs = nowMs + durationMs;
  if (!Number.isSafeInteger(untilMs) || untilMs >= PERMANENT_RESTRICTION_UNTIL_MS) {
    throw new RangeError("Account restriction deadline exceeds supported timestamp range");
  }
  return untilMs;
}

/** Convert the local moderation policy's `0 = permanent` / positive-day duration to a stored deadline. */
export function accountRestrictionUntilMs(durationDays: number, nowMs = Date.now()): number {
  if (
    !Number.isSafeInteger(durationDays) ||
    durationDays < 0 ||
    durationDays > MAX_ACCOUNT_RESTRICTION_DAYS ||
    !Number.isSafeInteger(nowMs) ||
    nowMs < 0
  ) {
    throw new RangeError("Invalid account restriction duration or clock value");
  }
  if (durationDays === 0) return PERMANENT_RESTRICTION_UNTIL_MS;
  return temporaryAccountRestrictionUntilMs(durationDays * MS_PER_DAY, nowMs);
}

/** Period `0` denotes a permanent (`expires_at_ms = 0`) item; negative values create pre-expired fixtures. */
function calcExpiresAtMs(nowMs: number, periodDays: number): number {
  return periodDays === 0 ? 0 : nowMs + periodDays * MS_PER_DAY;
}

function hashPassword(password: string, cost: number): string {
  return Bun.password.hashSync(password, { algorithm: "bcrypt", cost });
}

function bcryptCost(hash: string): number | null {
  const match = /^\$2[aby]\$(\d\d)\$/.exec(hash);
  return match ? Number(match[1]) : null;
}

function verifyPassword(password: string, hash: string): boolean {
  return Bun.password.verifySync(password, hash);
}

function restrictSqliteFilePermissions(dbPath: string): void {
  if (process.platform === "win32") return; // POSIX mode bits do not express Windows ACL policy.
  for (const filePath of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`, `${dbPath}-journal`]) {
    if (existsSync(filePath)) chmodSync(filePath, 0o600);
  }
}

export function withRestrictiveSqliteUmask<T>(operation: () => T): T {
  if (process.platform === "win32") return operation();
  const previousUmask = process.umask(0o077);
  try {
    return operation();
  } finally {
    process.umask(previousUmask);
  }
}

function openSqliteDatabase(dbPath: string): Database {
  if (dbPath === ":memory:") return new Database(dbPath);
  // Protect pre-existing DB/sidecar files before opening, and create new SQLite files under a
  // restrictive umask. Restore the caller's umask immediately after the synchronous open.
  restrictSqliteFilePermissions(dbPath);
  return withRestrictiveSqliteUmask(() => new Database(dbPath));
}

export interface GameStoreOptions {
  /** 32-byte AES key for `accounts.ssn`/`accounts.email`; `null` keeps legacy plaintext storage. */
  fieldKey?: Buffer | null;
  economy?: EconomyPolicy;
}

/**
 * Non-Fx seed placeholders (round 69, operator decision: not sold). The rows stay in `shop_catalog` because gachapon /
 * basket reward pools and coupon rules reference them; they are hidden from the S2C 193 catalog only.
 */
export const UNLISTED_SHOP_ITEM_IDS: ReadonlySet<number> = new Set([1001, 1002, 1003, 2001, 2002, 2003, 3001]);

export class GameStore {
  public readonly db: Database;
  public readonly passwordHashCost: number;
  private readonly fieldKey: Buffer | null;
  public readonly economy: EconomyPolicy;

  constructor(
    dbPath: string,
    seedDevelopmentData = true,
    passwordHashCost = DEFAULT_PASSWORD_HASH_COST,
    options: GameStoreOptions = {},
  ) {
    if (!Number.isSafeInteger(passwordHashCost) || passwordHashCost < 10 || passwordHashCost > 15) {
      throw new Error("passwordHashCost must be an integer in 10..15");
    }
    this.passwordHashCost = passwordHashCost;
    this.fieldKey = options.fieldKey ?? null;
    this.economy = options.economy ?? DEFAULT_ECONOMY_POLICY;
    if (dbPath !== ":memory:") mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
    this.db = openSqliteDatabase(dbPath);
    try {
      withRestrictiveSqliteUmask(() => {
        initSchema(this.db);
        this.sealLegacyAccountFields();
        // Cash is serialized as a native u32; repair legacy balances that could not be represented on wire.
        this.db
          .prepare(
            "UPDATE accounts SET cash = MIN(?, MAX(0, CAST(cash AS INTEGER))) WHERE typeof(cash) != 'integer' OR cash < 0 OR cash > ?",
          )
          .run(MAX_CASH, MAX_CASH);
        if (seedDevelopmentData) this.seedDefaults();
      });
      if (dbPath !== ":memory:") restrictSqliteFilePermissions(dbPath);
    } catch (error) {
      this.db.close();
      throw error;
    }
  }

  close(): void {
    this.db.close();
  }

  private seedDefaults(): void {
    const shopCount = this.db.query<{ c: number }, []>("SELECT COUNT(*) AS c FROM shop_catalog").get();
    if (!shopCount || shopCount.c === 0) {
      const insertItem = this.db.prepare(
        "INSERT INTO shop_catalog (item_id, name, slot_type, part_slot, price_lucci, price_cash, period_days, qty) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      );
      const defaults: Array<[number, string, number, number, number, number, number, number]> = [
        [1001, "針 (Needle)", 1, 1, 500, 0, 30, 10],
        [1002, "護盾 (Shield)", 1, 2, 800, 0, 30, 10],
        [1003, "飛鏢 (Dart)", 1, 3, 600, 0, 30, 10],
        [2001, "經典水球造型", 2, 1, 2000, 0, 30, 1],
        [2002, "海盜帽", 2, 2, 3500, 0, 30, 1],
        [2003, "黃金水球特效", 2, 3, 0, 100, 30, 1],
        [3001, "轉蛋代幣", 3, 0, 1000, 0, 365, 5],
      ];
      this.db.transaction(() => {
        for (const row of defaults) insertItem.run(...row);
      })();
    }

    // Reward tables are populated only for explicit local/test seeding. Production starts closed
    // until an operator configures pools through the authenticated admin API.
    for (const [poolName, rows] of [
      ["gachapon", [[2001, 1, 30, "經典水球造型"], [2002, 1, 25, "海盜帽"], [2003, 1, 10, "黃金水球特效"], [1001, 10, 20, "針 (Needle)"], [1002, 10, 15, "護盾 (Shield)"]]],
      ["basket", [[2003, 1, 30, "黃金水球特效"], [2002, 1, 25, "海盜帽"], [2001, 1, 20, "經典水球造型"], [1001, 10, 15, "針 (Needle)"], [1002, 10, 10, "護盾 (Shield)"]]],
    ] as const) {
      const poolCount = this.db
        .query<{ c: number }, [string]>("SELECT COUNT(*) AS c FROM reward_pool_items WHERE pool_name = ?")
        .get(poolName);
      if (!poolCount || poolCount.c === 0) {
        const insertPool = this.db.prepare(
          "INSERT INTO reward_pool_items (pool_name, slot, item_id, qty, weight, label) VALUES (?, ?, ?, ?, ?, ?)",
        );
        this.db.transaction(() => {
          rows.forEach(([itemId, qty, weight, label], slot) => {
            insertPool.run(poolName, slot, itemId, qty, weight, label);
          });
        })();
      }
    }

    // Seed starter coupons if empty
    const couponCount = this.db.query<{ c: number }, []>("SELECT COUNT(*) AS c FROM coupons").get();
    if (!couponCount || couponCount.c === 0) {
      const exp = Date.now() + this.economy.starterCouponExpiryDays * MS_PER_DAY;
      const insC = this.db.prepare(
        "INSERT INTO coupons (code, reward_item_id, reward_lucci, reward_cash, max_uses, uses, expires_at_ms) VALUES (?, ?, ?, ?, ?, 0, ?)",
      );
      insC.run("BNBTW2026", 2002, 5000, 100, 1000, exp);
      insC.run("VIPCAP", 2001, 2000, 0, 100, exp);
    }

    // Seed two ready-to-play accounts if empty
    const accCount = this.db.query<{ c: number }, []>("SELECT COUNT(*) AS c FROM accounts").get();
    if (!accCount || accCount.c === 0) {
      this.createAccountWithCharacter("player1", "pass1", "玩家一號", 1, 1);
      this.createAccountWithCharacter("player2", "pass2", "玩家二號", 2, 2);
    }
  }

  createAccountWithCharacter(
    username: string,
    password: string,
    nick = username,
    charType = 1,
    charColor = 1,
    gender = 0,
    recovery?: { ssn?: string; email?: string },
  ): { account: AccountRow; characters: CharacterRow[] } {
    const now = Date.now();
    const ssn = (recovery?.ssn ?? "").trim();
    const email = (recovery?.email ?? "").trim();
    const tx = this.db.transaction(() => {
      const hash = hashPassword(password, this.passwordHashCost);
      this.db
        .prepare(
          "INSERT INTO accounts (username, password_hash, cash, auth_flag, ssn, email, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .run(username, hash, this.economy.starterCash, 1, sealField(ssn, this.fieldKey), sealField(email, this.fieldKey), now);
      const account = this.openAccountRow(
        this.db.query<AccountRow, [string]>("SELECT * FROM accounts WHERE username = ?").get(username)!,
      );
      this.db
        .prepare(
          "INSERT INTO characters (account_id, slot, char_id, nick, gender, char_type, char_color, lucci, exp, level, equip_1) VALUES (?, 0, ?, ?, ?, ?, ?, ?, 0, 1, 1001)",
        )
        .run(account.id, username, nick, gender & 0xff, charType, charColor, this.economy.starterLucci);
      const chars = this.getCharactersByAccount(account.id);
      const ch = chars[0]!;
      // Starter needle item
      this.db
        .prepare(
          "INSERT INTO inventory (char_sn, item_id, slot_type, meta, expires_at_ms, qty, equipped, part_slot) VALUES (?, 1001, 1, 'Starter', ?, 10, 1, 1)",
        )
        .run(ch.sn, now + this.economy.starterItemPeriodDays * MS_PER_DAY);
      return { account, characters: chars };
    });
    return tx();
  }

  authenticateOrRegister(
    username: string,
    password: string,
    autoRegister: boolean,
  ):
    | { ok: true; account: AccountRow; characters: CharacterRow[] }
    | { ok: false; code: typeof LOGIN_RESULT.NOT_REGISTERED | typeof LOGIN_RESULT.BANNED_UNTIL; bannedUntil?: number } {
    const cleanUser = username.trim();
    const existing = this.openAccountRow(
      this.db.query<AccountRow, [string]>("SELECT * FROM accounts WHERE username = ?").get(username) ??
        (cleanUser !== username
          ? this.db.query<AccountRow, [string]>("SELECT * FROM accounts WHERE username = ?").get(cleanUser)
          : undefined),
    );
    if (!existing) {
      if (
        !autoRegister ||
        !cleanUser ||
        cleanUser.length > MAX_ACCOUNT_NAME_CHARS ||
        password.length === 0 ||
        password.length > MAX_PASSWORD_CHARS ||
        this.getCharacterByCharId(cleanUser) !== null
      ) {
        return { ok: false, code: LOGIN_RESULT.NOT_REGISTERED };
      }
      const created = this.createAccountWithCharacter(cleanUser, password);
      return { ok: true, account: created.account, characters: created.characters };
    }

    if (existing.banned_until > Date.now()) {
      return { ok: false, code: LOGIN_RESULT.BANNED_UNTIL, bannedUntil: existing.banned_until };
    }

    if (!verifyPassword(password, existing.password_hash)) {
      return { ok: false, code: LOGIN_RESULT.NOT_REGISTERED };
    }
    const currentHashCost = bcryptCost(existing.password_hash);
    if (currentHashCost === null || currentHashCost < this.passwordHashCost) {
      this.db
        .prepare("UPDATE accounts SET password_hash = ? WHERE id = ? AND password_hash = ?")
        .run(hashPassword(password, this.passwordHashCost), existing.id, existing.password_hash);
    }

    const chars = this.getCharactersByAccount(existing.id);
    return { ok: true, account: existing, characters: chars };
  }

  /** Decrypts the sensitive columns of a raw accounts row; every read path goes through here. */
  private openAccountRow<T extends AccountRow | null | undefined>(row: T): T {
    if (!row) return row;
    return { ...row, ssn: openField(row.ssn, this.fieldKey), email: openField(row.email, this.fieldKey) } as T;
  }

  /**
   * Startup migration: with a key configured, seals legacy plaintext SSN/email values in one transaction.
   * Values that already open under this key are skipped; plaintext that happens to start with `v1:` is sealed.
   */
  private sealLegacyAccountFields(): void {
    if (this.fieldKey === null) return;
    const key = this.fieldKey;
    const rows = this.db
      .query<{ id: number; ssn: string; email: string }, []>("SELECT id, ssn, email FROM accounts")
      .all();
    const update = this.db.prepare("UPDATE accounts SET ssn = ?, email = ? WHERE id = ?");
    this.db.transaction(() => {
      for (const row of rows) {
        const ssn = isSealedWith(row.ssn, key) ? row.ssn : sealField(row.ssn, key);
        const email = isSealedWith(row.email, key) ? row.email : sealField(row.email, key);
        if (ssn !== row.ssn || email !== row.email) update.run(ssn, email, row.id);
      }
    })();
  }

  /** Number of account rows whose SSN or email is still legacy plaintext (for operator warnings). */
  countPlaintextAccountFields(): number {
    if (this.fieldKey === null) return 0;
    const key = this.fieldKey;
    const rows = this.db.query<{ ssn: string; email: string }, []>("SELECT ssn, email FROM accounts").all();
    return rows.filter(
      (r) => (r.ssn !== "" && !isSealedWith(r.ssn, key)) || (r.email !== "" && !isSealedWith(r.email, key)),
    ).length;
  }

  getAccountById(id: number): AccountRow | null {
    return this.openAccountRow(
      this.db.query<AccountRow, [number]>("SELECT * FROM accounts WHERE id = ?").get(id) ?? null,
    );
  }

  getAccountByUsername(username: string): AccountRow | null {
    return this.openAccountRow(
      this.db.query<AccountRow, [string]>("SELECT * FROM accounts WHERE username = ?").get(username) ?? null,
    );
  }

  getAccountSsn(accountId: number): string | null {
    const row = this.db.query<{ ssn: string }, [number]>("SELECT ssn FROM accounts WHERE id = ?").get(accountId);
    return row ? openField(row.ssn, this.fieldKey) : null;
  }

  getCharactersByAccount(accountId: number): CharacterRow[] {
    return this.db
      .query<CharacterRow, [number]>("SELECT * FROM characters WHERE account_id = ? ORDER BY slot ASC")
      .all(accountId);
  }

  getCharacterBySn(sn: number): CharacterRow | null {
    return this.db.query<CharacterRow, [number]>("SELECT * FROM characters WHERE sn = ?").get(sn) ?? null;
  }

  getCharacterByCharId(charId: string): CharacterRow | null {
    return this.db.query<CharacterRow, [string]>("SELECT * FROM characters WHERE char_id = ?").get(charId) ?? null;
  }

  getCharacterByNick(nick: string): CharacterRow | null {
    return this.db.query<CharacterRow, [string]>("SELECT * FROM characters WHERE nick = ?").get(nick) ?? null;
  }

  /**
   * Characters whose bag already exceeds the cap (rows created before the cap existed). They keep their items,
   * but no new row is accepted until they fall below the cap; startup logs them so operators can act.
   */
  listCharactersOverInventoryCap(): Array<{ sn: number; char_id: string; items: number }> {
    return this.db
      .query<{ sn: number; char_id: string; items: number }, [number]>(
        `SELECT c.sn AS sn, c.char_id AS char_id, COUNT(i.sn) AS items
           FROM characters c JOIN inventory i ON i.char_sn = c.sn
          GROUP BY c.sn HAVING COUNT(i.sn) > ?`,
      )
      .all(this.economy.maxInventoryItemsPerCharacter);
  }

  getInventory(charSn: number): InventoryRow[] {
    return this.db.query<InventoryRow, [number]>("SELECT * FROM inventory WHERE char_sn = ? ORDER BY sn ASC").all(charSn);
  }

  getInventoryItem(charSn: number, itemSn: number): InventoryRow | null {
    return (
      this.db
        .query<InventoryRow, [number, number]>("SELECT * FROM inventory WHERE sn = ? AND char_sn = ?")
        .get(itemSn, charSn) ?? null
    );
  }

  /** Resolve owned item by DB `sn` first, falling back to `item_id` (real CA.exe sends itemId in C2S 271/273/274/283/286) */
  resolveInventoryItem(charSn: number, idOrSn: number, preferEquipped = false): InventoryRow | null {
    const bySn = this.getInventoryItem(charSn, idOrSn);
    if (bySn) return bySn;
    const sql = preferEquipped
      ? "SELECT * FROM inventory WHERE char_sn = ? AND item_id = ? ORDER BY equipped DESC, sn ASC LIMIT 1"
      : "SELECT * FROM inventory WHERE char_sn = ? AND item_id = ? ORDER BY equipped ASC, sn ASC LIMIT 1";
    return this.db.query<InventoryRow, [number, number]>(sql).get(charSn, idOrSn) ?? null;
  }

  updateCharacterIntro(charSn: number, intro: string): CharacterRow | null {
    this.db.prepare("UPDATE characters SET intro = ? WHERE sn = ?").run(intro, charSn);
    return this.getCharacterBySn(charSn);
  }

  updateCharacterProfile(
    charSn: number,
    fields: {
      realName?: string;
      gender?: number;
      intro?: string;
      comment?: string;
      publicFlag?: number;
    },
  ): CharacterRow | null {
    const cur = this.getCharacterBySn(charSn);
    if (!cur) return null;
    const realName = fields.realName !== undefined ? fields.realName : (cur.real_name ?? "");
    const gender = fields.gender === 0 || fields.gender === 1 ? fields.gender : cur.gender;
    const intro = fields.intro !== undefined ? fields.intro : (cur.intro ?? "");
    const comment = fields.comment !== undefined ? fields.comment : (cur.profile_comment ?? "");
    const publicFlag = fields.publicFlag !== undefined ? (fields.publicFlag ? 1 : 0) : (cur.profile_public ?? 1);
    this.db
      .prepare(
        "UPDATE characters SET real_name = ?, gender = ?, intro = ?, profile_comment = ?, profile_public = ? WHERE sn = ?",
      )
      .run(realName, gender, intro, comment, publicFlag, charSn);
    return this.getCharacterBySn(charSn);
  }

  getGuild(id: number): GuildRow | null {
    return this.db.query<GuildRow, [number]>("SELECT * FROM guilds WHERE id = ?").get(id) ?? null;
  }

  getGuildByName(name: string): GuildRow | null {
    const clean = name.trim();
    if (!clean) return null;
    return this.db.query<GuildRow, [string]>("SELECT * FROM guilds WHERE name = ?").get(clean) ?? null;
  }

  getGuildMembers(guildId: number): CharacterRow[] {
    return this.db
      .query<CharacterRow, [number]>("SELECT * FROM characters WHERE guild_id = ? ORDER BY sn ASC")
      .all(guildId);
  }

  listGuilds(): GuildRow[] {
    return this.db.query<GuildRow, []>("SELECT * FROM guilds ORDER BY id ASC").all();
  }

  createGuild(name: string): GuildRow {
    const clean = name.trim();
    const existing = this.db.query<GuildRow, [string]>("SELECT * FROM guilds WHERE name = ?").get(clean);
    if (existing) return existing;
    const res = this.db
      .prepare("INSERT INTO guilds (name, icon_ver, created_at) VALUES (?, 1, ?)")
      .run(clean, Date.now());
    return this.getGuild(Number(res.lastInsertRowid))!;
  }

  setCharacterGuild(charSn: number, guildId: number | null): CharacterRow | null {
    this.db.prepare("UPDATE characters SET guild_id = ? WHERE sn = ?").run(guildId, charSn);
    return this.getCharacterBySn(charSn);
  }

  getFriends(charSn: number): CharacterRow[] {
    return this.db
      .query<CharacterRow, [number]>(
        "SELECT c.* FROM friends f JOIN characters c ON c.sn = f.friend_sn WHERE f.char_sn = ?",
      )
      .all(charSn);
  }

  addFriend(charSn: number, targetCharId: string): boolean {
    const target = this.getCharacterByCharId(targetCharId);
    if (!target || target.sn === charSn) return false;
    this.db
      .prepare("INSERT OR IGNORE INTO friends (char_sn, friend_sn, memo) VALUES (?, ?, '')")
      .run(charSn, target.sn);
    return true;
  }

  removeFriend(charSn: number, friendSn: number): boolean {
    const res = this.db
      .prepare("DELETE FROM friends WHERE char_sn = ? AND friend_sn = ?")
      .run(charSn, friendSn);
    return res.changes > 0;
  }

  updateCharacterType(charSn: number, charType: number): CharacterRow | null {
    this.db.prepare("UPDATE characters SET char_type = ? WHERE sn = ?").run(charType, charSn);
    return this.getCharacterBySn(charSn);
  }

  getMemos(charId: string): MemoRow[] {
    return this.db
      .query<MemoRow, [string, number]>("SELECT * FROM memos WHERE to_id = ? ORDER BY id DESC LIMIT ?")
      .all(charId, this.economy.maxMemosPerCharacter);
  }

  getMemoCount(charId: string): number {
    const row = this.db.query<{ cnt: number }, [string]>("SELECT COUNT(*) AS cnt FROM memos WHERE to_id = ?").get(charId);
    return row?.cnt ?? 0;
  }

  sendMemo(fromId: string, toId: string, body: string): MemoRow | null {
    const result = this.trySendMemo(fromId, toId, body);
    return result.ok ? result.memo : null;
  }

  trySendMemo(
    fromId: string,
    toId: string,
    body: string,
  ):
    | { ok: true; memo: MemoRow }
    | { ok: false; reason: "not_found" | "body_too_long" | "receiver_box_full" } {
    const tx = this.db.transaction(() => {
      const target = this.getCharacterByCharId(toId);
      if (!target) return { ok: false as const, reason: "not_found" as const };
      if (encodeCP950(body).length > MAX_MEMO_BODY_CP950_BYTES) {
        return { ok: false as const, reason: "body_too_long" as const };
      }
      if (this.getMemoCount(target.char_id) >= this.economy.maxMemosPerCharacter) {
        return { ok: false as const, reason: "receiver_box_full" as const };
      }

      const now = Date.now();
      const res = this.db
        .prepare("INSERT INTO memos (from_id, to_id, body, sent_at, is_read) VALUES (?, ?, ?, ?, 0)")
        .run(fromId, toId, body, now);
      const memo = this.db
        .query<MemoRow, [number]>("SELECT * FROM memos WHERE id = ?")
        .get(Number(res.lastInsertRowid))!;
      return { ok: true as const, memo };
    });
    return tx();
  }

  markMemoRead(charId: string, memoId?: number): void {
    if (memoId !== undefined && memoId > 0) {
      this.db.prepare("UPDATE memos SET is_read = 1 WHERE to_id = ? AND id = ?").run(charId, memoId);
    } else {
      this.db.prepare("UPDATE memos SET is_read = 1 WHERE to_id = ?").run(charId);
    }
  }

  deleteMemo(charId: string, memoId: number): boolean {
    const res = this.db.prepare("DELETE FROM memos WHERE to_id = ? AND id = ?").run(charId, memoId);
    return res.changes > 0;
  }

  deleteMemos(charId: string): void {
    this.db.prepare("DELETE FROM memos WHERE to_id = ?").run(charId);
  }

  getShopItem(itemId: number): ShopCatalogRow | null {
    return this.db.query<ShopCatalogRow, [number]>("SELECT * FROM shop_catalog WHERE item_id = ?").get(itemId) ?? null;
  }

  listShopItems(): ShopCatalogRow[] {
    return this.db.query<ShopCatalogRow, []>("SELECT * FROM shop_catalog ORDER BY item_id ASC").all();
  }

  /** Bind inventory writes to the character owner; an authorized 2P shop can charge a distinct primary payer. */
  /**
   * True when `addCount` more inventory rows fit under the local per-character cap.
   * Callers must invoke this before any currency, token, or inventory mutation in the same transaction.
   */
  hasInventoryCapacity(charSn: number, addCount = 1): boolean {
    const row = this.db
      .query<{ n: number }, [number]>("SELECT COUNT(*) AS n FROM inventory WHERE char_sn = ?")
      .get(charSn);
    return (row?.n ?? 0) + addCount <= this.economy.maxInventoryItemsPerCharacter;
  }

  buyShopItem(
    characterAccountId: number,
    charSn: number,
    itemId: number,
    qtyOverride?: number,
    payerAccountId = characterAccountId,
  ):
    | { ok: true; item: InventoryRow; newLucci: number; newCash: number }
    | { ok: false; reason: "not_found" | "insufficient_funds" | "bag_full" } {
    if (qtyOverride !== undefined && (!Number.isFinite(qtyOverride) || qtyOverride < 0 || qtyOverride > 99)) {
      return { ok: false, reason: "not_found" };
    }
    const packs = qtyOverride && qtyOverride > 0 ? Math.trunc(qtyOverride) : 1;
    const tx = this.db.transaction(() => {
      const catalog = this.getShopItem(itemId);
      const ch = this.getCharacterBySn(charSn);
      const payer = this.getAccountById(payerAccountId);
      if (!catalog || !ch || ch.account_id !== characterAccountId || !payer) {
        return { ok: false as const, reason: "not_found" as const };
      }

      const totalLucci = catalog.price_lucci * packs;
      const totalCash = catalog.price_cash * packs;
      if (totalLucci > ch.lucci || totalCash > payer.cash) {
        return { ok: false as const, reason: "insufficient_funds" as const };
      }
      if (!this.hasInventoryCapacity(charSn, 1)) return { ok: false as const, reason: "bag_full" as const };

      const newLucci = ch.lucci - totalLucci;
      const newCash = payer.cash - totalCash;
      this.db.prepare("UPDATE characters SET lucci = ? WHERE sn = ?").run(newLucci, charSn);
      this.db.prepare("UPDATE accounts SET cash = ? WHERE id = ?").run(newCash, payerAccountId);

      const now = Date.now();
      const expiresAt = calcExpiresAtMs(now, catalog.period_days);
      const qty = Math.max(1, catalog.qty) * packs;
      const ins = this.db
        .prepare(
          "INSERT INTO inventory (char_sn, item_id, slot_type, meta, expires_at_ms, qty, equipped, part_slot) VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
        )
        .run(charSn, itemId, catalog.slot_type, clampInventoryMeta(catalog.name), expiresAt, qty, catalog.part_slot);
      const item = this.db
        .query<InventoryRow, [number]>("SELECT * FROM inventory WHERE sn = ?")
        .get(Number(ins.lastInsertRowid))!;

      return { ok: true as const, item, newLucci, newCash };
    });
    return tx();
  }

  /** Cart variant of `buyShopItem`; `payerAccountId` may differ only for a server-authorized local 2P character. */
  buyShopCart(
    characterAccountId: number,
    charSn: number,
    entries: Array<{ itemId: number; qty?: number }>,
    payerAccountId = characterAccountId,
  ):
    | { ok: true; items: InventoryRow[]; newLucci: number; newCash: number }
    | { ok: false; reason: "not_found" | "insufficient_funds" | "bag_full" } {
    if (entries.length === 0) return { ok: false, reason: "not_found" };
    const tx = this.db.transaction(() => {
      const ch = this.getCharacterBySn(charSn);
      const payer = this.getAccountById(payerAccountId);
      if (!ch || ch.account_id !== characterAccountId || !payer) {
        return { ok: false as const, reason: "not_found" as const };
      }

      let totalLucci = 0;
      let totalCash = 0;
      const catalogs: Array<{ cat: ShopCatalogRow; qty: number }> = [];
      for (const e of entries) {
        const count = e.qty !== undefined ? Math.trunc(e.qty) : 1;
        if (!Number.isFinite(count) || count < 1 || count > 99) {
          return { ok: false as const, reason: "not_found" as const };
        }
        const cat = this.getShopItem(e.itemId);
        if (!cat) return { ok: false as const, reason: "not_found" as const };
        totalLucci += cat.price_lucci * count;
        totalCash += cat.price_cash * count;
        catalogs.push({ cat, qty: Math.max(1, cat.qty) * count });
      }
      if (totalLucci > ch.lucci || totalCash > payer.cash) {
        return { ok: false as const, reason: "insufficient_funds" as const };
      }
      // Each cart line inserts one row, regardless of its quantity.
      if (!this.hasInventoryCapacity(charSn, catalogs.length)) {
        return { ok: false as const, reason: "bag_full" as const };
      }

      const newLucci = ch.lucci - totalLucci;
      const newCash = payer.cash - totalCash;
      this.db.prepare("UPDATE characters SET lucci = ? WHERE sn = ?").run(newLucci, charSn);
      this.db.prepare("UPDATE accounts SET cash = ? WHERE id = ?").run(newCash, payerAccountId);

      const now = Date.now();
      const inserted: InventoryRow[] = [];
      for (const { cat, qty } of catalogs) {
        const expiresAt = calcExpiresAtMs(now, cat.period_days);
        const ins = this.db
          .prepare(
            "INSERT INTO inventory (char_sn, item_id, slot_type, meta, expires_at_ms, qty, equipped, part_slot) VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
          )
          .run(charSn, cat.item_id, cat.slot_type, clampInventoryMeta(cat.name), expiresAt, qty, cat.part_slot);
        inserted.push(
          this.db.query<InventoryRow, [number]>("SELECT * FROM inventory WHERE sn = ?").get(Number(ins.lastInsertRowid))!,
        );
      }
      return { ok: true as const, items: inserted, newLucci, newCash };
    });
    return tx();
  }

  /** Gift inventory is bound to the sender character; an authorized 2P shop may bill its primary payer. */
  giftShopItem(
    senderCharacterAccountId: number,
    senderCharSn: number,
    payerAccountId: number,
    itemId: number,
    targetCharId: string,
    message: string,
  ):
    | { ok: true; item: InventoryRow; recipientCharSn: number; newLucci: number; newCash: number }
    | {
        ok: false;
        reason: "not_found" | "target_not_found" | "insufficient_funds" | "receiver_box_full" | "bag_full";
      } {
    const tx = this.db.transaction(() => {
      const cat = this.getShopItem(itemId);
      const sender = this.getCharacterBySn(senderCharSn);
      const payer = this.getAccountById(payerAccountId);
      if (!cat || !sender || sender.account_id !== senderCharacterAccountId || !payer) {
        return { ok: false as const, reason: "not_found" as const };
      }

      const target = this.getCharacterByCharId(targetCharId) ?? this.getCharacterByNick(targetCharId);
      if (!target) return { ok: false as const, reason: "target_not_found" as const };
      // Capacity is checked inside the same SQLite transaction, before any currency or inventory
      // mutation, so regular memos and shop-gift notifications share one hard inbox limit.
      if (this.getMemoCount(target.char_id) >= this.economy.maxMemosPerCharacter) {
        return { ok: false as const, reason: "receiver_box_full" as const };
      }
      // The gift lands in the recipient's bag, so the recipient's cap applies (not the sender's).
      if (!this.hasInventoryCapacity(target.sn, 1)) return { ok: false as const, reason: "bag_full" as const };

      if (cat.price_lucci > sender.lucci || cat.price_cash > payer.cash) {
        return { ok: false as const, reason: "insufficient_funds" as const };
      }

      const newLucci = sender.lucci - cat.price_lucci;
      const newCash = payer.cash - cat.price_cash;
      this.db.prepare("UPDATE characters SET lucci = ? WHERE sn = ?").run(newLucci, senderCharSn);
      this.db.prepare("UPDATE accounts SET cash = ? WHERE id = ?").run(newCash, payerAccountId);

      const now = Date.now();
      const expiresAt = calcExpiresAtMs(now, cat.period_days);
      const ins = this.db
        .prepare(
          "INSERT INTO inventory (char_sn, item_id, slot_type, meta, expires_at_ms, qty, equipped, part_slot) VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
        )
        .run(target.sn, cat.item_id, cat.slot_type, clampInventoryMeta(cat.name), expiresAt, cat.qty, cat.part_slot);
      const item = this.db
        .query<InventoryRow, [number]>("SELECT * FROM inventory WHERE sn = ?")
        .get(Number(ins.lastInsertRowid))!;

      const safeItemName = truncateCp950Bytes(cat.name, 96);
      const safeMessage = truncateCp950Bytes(message, MAX_MEMO_BODY_CP950_BYTES);
      const note = truncateCp950Bytes(
        message ? `[禮物: ${safeItemName}] ${safeMessage}` : `[禮物] 送給你 ${safeItemName}`,
        MAX_MEMO_BODY_CP950_BYTES,
      );
      this.db
        .prepare("INSERT INTO memos (from_id, to_id, body, sent_at, is_read) VALUES (?, ?, ?, ?, 0)")
        .run(sender.char_id, target.char_id, note, now);

      return { ok: true as const, item, recipientCharSn: target.sn, newLucci, newCash };
    });
    return tx();
  }

  equipItem(charSn: number, equipSlot: number, itemIdOrSn: number): { ok: boolean; item?: InventoryRow } {
    const tx = this.db.transaction(() => {
      let equipItemId = 0;
      let targetInv: InventoryRow | undefined;
      if (itemIdOrSn !== 0) {
        const inv = this.resolveInventoryItem(charSn, itemIdOrSn, false);
        if (!inv) return { ok: false };
        targetInv = inv;
        equipItemId = inv.item_id;
      }

      if (targetInv) {
        // Only unequip existing items in the same CA.exe equip bag group + part_slot
        const targetGroup = equipBagGroup(targetInv.slot_type);
        const sameSlotRows = this.db
          .query<{ sn: number; slot_type: number }, [number, number]>(
            "SELECT sn, slot_type FROM inventory WHERE char_sn = ? AND part_slot = ? AND equipped != 0",
          )
          .all(charSn, equipSlot);
        for (const row of sameSlotRows) {
          if (row.sn !== targetInv.sn && equipBagGroup(row.slot_type) === targetGroup) {
            this.db.prepare("UPDATE inventory SET equipped = 0 WHERE sn = ?").run(row.sn);
          }
        }
        this.db.prepare("UPDATE inventory SET equipped = 1, part_slot = ? WHERE sn = ?").run(equipSlot, targetInv.sn);
      } else {
        this.db.prepare("UPDATE inventory SET equipped = 0 WHERE char_sn = ? AND part_slot = ?").run(charSn, equipSlot);
      }

      const updated = targetInv
        ? this.db.query<InventoryRow, [number]>("SELECT * FROM inventory WHERE sn = ?").get(targetInv.sn)!
        : undefined;

      if (equipSlot === 1) {
        this.db.prepare("UPDATE characters SET equip_1 = ? WHERE sn = ?").run(equipItemId, charSn);
      } else if (equipSlot === 2) {
        this.db.prepare("UPDATE characters SET equip_2 = ? WHERE sn = ?").run(equipItemId, charSn);
      } else if (equipSlot === 3) {
        this.db.prepare("UPDATE characters SET equip_3 = ? WHERE sn = ?").run(equipItemId, charSn);
      }

      return { ok: true, item: updated };
    });
    return tx();
  }

  private clearCharEquipRef(charSn: number, itemId: number): void {
    this.db.prepare("UPDATE characters SET equip_1 = 0 WHERE sn = ? AND equip_1 = ?").run(charSn, itemId);
    this.db.prepare("UPDATE characters SET equip_2 = 0 WHERE sn = ? AND equip_2 = ?").run(charSn, itemId);
    this.db.prepare("UPDATE characters SET equip_3 = 0 WHERE sn = ? AND equip_3 = ?").run(charSn, itemId);
  }

  unequipItem(charSn: number, itemIdOrSn: number): boolean {
    const tx = this.db.transaction(() => {
      const inv = this.resolveInventoryItem(charSn, itemIdOrSn, true);
      if (!inv) return false;
      this.db.prepare("UPDATE inventory SET equipped = 0 WHERE sn = ?").run(inv.sn);
      this.clearCharEquipRef(charSn, inv.item_id);
      return true;
    });
    return tx();
  }

  syncEquips(charSn: number, pairs: Array<{ partSlot: number; itemSn: number }>): boolean {
    const tx = this.db.transaction(() => {
      for (const { partSlot, itemSn } of pairs) {
        if (partSlot === ITEM_PART_SLOT.UNEQUIPPED) {
          this.unequipItem(charSn, itemSn);
        } else {
          this.equipItem(charSn, partSlot, itemSn);
        }
      }
      return true;
    });
    return tx();
  }

  ensureSecondaryChar(accountId: number): CharacterRow | null {
    const tx = this.db.transaction(() => {
      const existing = this.getCharactersByAccount(accountId);
      if (existing.length >= 2) return existing[1]!;
      if (existing.some((ch) => ch.slot === 1)) return null;
      const p1 = existing.find((ch) => ch.slot === 0) ?? existing[0];
      if (!p1) return null;

      let collision = 0;
      while (true) {
        const suffix = collision === 0 ? "" : `_${accountId}${collision === 1 ? "" : `_${collision}`}`;
        const p2CharId = `${p1.char_id}_2P${suffix}`;
        const p2Nick = `${p1.nick}_2P${suffix}`;
        if (this.getCharacterByCharId(p2CharId)) {
          collision++;
          continue;
        }
        const inserted = this.db
          .prepare(
            "INSERT OR IGNORE INTO characters (account_id, slot, char_id, nick, gender, char_type, char_color, lucci, exp, level) VALUES (?, 1, ?, ?, 0, 2, 2, ?, 0, 1)",
          )
          .run(accountId, p2CharId, p2Nick, this.economy.starterLucci);
        const after = this.getCharactersByAccount(accountId);
        if (inserted.changes > 0 || after.length >= 2) return after[1] ?? null;
        if (after.some((ch) => ch.slot === 1)) return null;
        // A concurrent insert can win after the preflight lookup. Retry with a distinct ID.
        collision++;
      }
    });
    return tx();
  }

  deleteInventoryItem(charSn: number, itemIdOrSn: number): boolean {
    const tx = this.db.transaction(() => {
      const ch = this.getCharacterBySn(charSn);
      const inv = this.resolveInventoryItem(charSn, itemIdOrSn, false);
      if (!ch || !inv) return false;
      const res = this.db.prepare("DELETE FROM inventory WHERE sn = ? AND char_sn = ?").run(inv.sn, charSn);
      if (res.changes > 0 && inv.equipped) {
        this.clearCharEquipRef(charSn, inv.item_id);
      }
      return res.changes > 0;
    });
    return tx();
  }

  updateInventoryMeta(charSn: number, itemIdOrSn: number, meta: string): boolean {
    const inv = this.resolveInventoryItem(charSn, itemIdOrSn, false);
    if (!inv) return false;
    const res = this.db
      .prepare("UPDATE inventory SET meta = ? WHERE sn = ? AND char_sn = ?")
      .run(clampInventoryMeta(meta), inv.sn, charSn);
    return res.changes > 0;
  }

  makeInventoryPermanent(charSn: number, itemIdOrSn: number): boolean {
    const inv = this.resolveInventoryItem(charSn, itemIdOrSn, false);
    if (!inv) return false;
    const res = this.db
      .prepare("UPDATE inventory SET expires_at_ms = 0 WHERE sn = ? AND char_sn = ?")
      .run(inv.sn, charSn);
    return res.changes > 0;
  }

  /**
   * Resolve a timed non-permanent target for `slot_type === 38` (`CItemPeriodChangerDlg` / `sub_594629`).
   * Real `CA.exe` sends `CInvenItem+0` (`item_id`), while synthetic tests may pass `inventory.sn`.
   * Restricting matches to `expires_at_ms > nowMs` avoids colliding with unrelated permanent items.
   */
  resolvePeriodChangerTarget(charSn: number, itemIdOrSn: number, nowMs = Date.now()): InventoryRow | null {
    const bySn = this.getInventoryItem(charSn, itemIdOrSn);
    if (bySn && bySn.expires_at_ms > nowMs) return bySn;
    return (
      this.db
        .query<InventoryRow, [number, number, number]>(
          "SELECT * FROM inventory WHERE char_sn = ? AND item_id = ? AND expires_at_ms > ? ORDER BY sn ASC LIMIT 1",
        )
        .get(charSn, itemIdOrSn, nowMs) ?? null
    );
  }

  hasActiveOwnedItem(charSn: number, itemId: number, nowMs = Date.now()): boolean {
    return (
      this.db
        .query<{ sn: number }, [number, number, number]>(
          "SELECT sn FROM inventory WHERE char_sn = ? AND item_id = ? AND (expires_at_ms = 0 OR expires_at_ms > ?) LIMIT 1",
        )
        .get(charSn, itemId, nowMs) !== null
    );
  }

  resellInventoryItem(
    charSn: number,
    itemIdOrSn: number,
  ):
    | { ok: true; itemName: string; itemSn: number; itemId: number; lucciGained: number; newLucci: number }
    | { ok: false } {
    const nowMs = Date.now();
    const tx = this.db.transaction(() => {
      const ch = this.getCharacterBySn(charSn);
      const inv = this.resolveInventoryItem(charSn, itemIdOrSn, false);
      if (!ch || !inv) return { ok: false as const };
      if (inv.expires_at_ms > 0 && inv.expires_at_ms <= nowMs) {
        return { ok: false as const };
      }
      const cat = this.getShopItem(inv.item_id);
      if (cat && cat.price_lucci <= 0) {
        return { ok: false as const };
      }
      const baseValue =
        cat && cat.price_lucci > 0 ? Math.floor(cat.price_lucci / 2) : this.economy.sellPriceFallback;
      const lucciGained = Math.max(this.economy.sellPriceFloor, baseValue);
      const newLucci = ch.lucci + lucciGained;
      if (newLucci > this.economy.maxLucci) {
        return { ok: false as const };
      }
      if (inv.equipped) {
        this.clearCharEquipRef(charSn, inv.item_id);
      }
      this.db.prepare("DELETE FROM inventory WHERE sn = ? AND char_sn = ?").run(inv.sn, charSn);
      this.db.prepare("UPDATE characters SET lucci = ? WHERE sn = ?").run(newLucci, charSn);
      return {
        ok: true as const,
        itemName: cat?.name || inv.meta || `Item #${inv.item_id}`,
        itemSn: inv.sn,
        itemId: inv.item_id,
        lucciGained,
        newLucci,
      };
    });
    return tx();
  }

  transferExchangeAssets(
    aCharSn: number,
    aOfferLucci: number,
    aItemSns: number[],
    bCharSn: number,
    bOfferLucci: number,
    bItemSns: number[],
  ): { ok: true; aLucci: number; bLucci: number } | { ok: false } {
    if (
      aCharSn === bCharSn ||
      !Number.isSafeInteger(aOfferLucci) ||
      !Number.isSafeInteger(bOfferLucci) ||
      aOfferLucci < 0 ||
      bOfferLucci < 0
    ) {
      return { ok: false };
    }
    const nowMs = Date.now();
    const tx = this.db.transaction(() => {
      const chA = this.getCharacterBySn(aCharSn);
      const chB = this.getCharacterBySn(bCharSn);
      if (!chA || !chB || chA.lucci < aOfferLucci || chB.lucci < bOfferLucci) {
        return { ok: false as const };
      }
      const uniqueA = Array.from(new Set(aItemSns));
      const uniqueB = Array.from(new Set(bItemSns));
      const tradedA: InventoryRow[] = [];
      for (const sn of uniqueA) {
        const inv = this.getInventoryItem(aCharSn, sn);
        if (!inv || (inv.expires_at_ms > 0 && inv.expires_at_ms <= nowMs)) return { ok: false as const };
        tradedA.push(inv);
      }
      const tradedB: InventoryRow[] = [];
      for (const sn of uniqueB) {
        const inv = this.getInventoryItem(bCharSn, sn);
        if (!inv || (inv.expires_at_ms > 0 && inv.expires_at_ms <= nowMs)) return { ok: false as const };
        tradedB.push(inv);
      }
      // Each side loses the rows it offers and gains the rows it receives; both must stay under the cap.
      if (
        !this.hasInventoryCapacity(aCharSn, tradedB.length - tradedA.length) ||
        !this.hasInventoryCapacity(bCharSn, tradedA.length - tradedB.length)
      ) {
        return { ok: false as const };
      }
      const aLucci = chA.lucci - aOfferLucci + bOfferLucci;
      const bLucci = chB.lucci - bOfferLucci + aOfferLucci;
      if (aLucci < 0 || bLucci < 0 || aLucci > this.economy.maxLucci || bLucci > this.economy.maxLucci) {
        return { ok: false as const };
      }
      this.db.prepare("UPDATE characters SET lucci = ? WHERE sn = ?").run(aLucci, aCharSn);
      this.db.prepare("UPDATE characters SET lucci = ? WHERE sn = ?").run(bLucci, bCharSn);
      for (const inv of tradedA) {
        if (inv.equipped) this.clearCharEquipRef(aCharSn, inv.item_id);
        this.db.prepare("UPDATE inventory SET char_sn = ?, equipped = 0 WHERE sn = ?").run(bCharSn, inv.sn);
      }
      for (const inv of tradedB) {
        if (inv.equipped) this.clearCharEquipRef(bCharSn, inv.item_id);
        this.db.prepare("UPDATE inventory SET char_sn = ?, equipped = 0 WHERE sn = ?").run(aCharSn, inv.sn);
      }
      return { ok: true as const, aLucci, bLucci };
    });
    return tx();
  }

  recordMatchResult(charSn: number, outcome: "win" | "draw" | "loss", deltaLucci: number, deltaExp: number): CharacterRow | null {
    const tx = this.db.transaction(() => {
      const ch = this.getCharacterBySn(charSn);
      if (!ch) return null;
      const wins = ch.wins + (outcome === "win" ? 1 : 0);
      const draws = ch.draws + (outcome === "draw" ? 1 : 0);
      const losses = ch.losses + (outcome === "loss" ? 1 : 0);
      const lucci = Math.max(0, Math.min(this.economy.maxLucci, ch.lucci + deltaLucci));
      const exp = Math.max(0, ch.exp + deltaExp);
      const level = Math.max(1, Math.min(MAX_CHARACTER_LEVEL, 1 + Math.floor(exp / this.economy.expPerLevel)));
      const rankFlag = Math.max(ch.rank_flag, Math.min(10, Math.floor(wins / 3)));
      this.db
        .prepare(
          "UPDATE characters SET wins = ?, draws = ?, losses = ?, lucci = ?, exp = ?, level = ?, rank_flag = ? WHERE sn = ?",
        )
        .run(wins, draws, losses, lucci, exp, level, rankFlag, charSn);
      return this.getCharacterBySn(charSn);
    });
    return tx();
  }

  setCharacterRank(charSn: number, rankFlag: number, level?: number): CharacterRow | null {
    const clampedGrade = Math.max(0, Math.min(10, Math.trunc(rankFlag)));
    if (level !== undefined) {
      const clampedLevel = Math.max(1, Math.min(MAX_CHARACTER_LEVEL, Math.trunc(level)));
      this.db.prepare("UPDATE characters SET rank_flag = ?, level = ? WHERE sn = ?").run(clampedGrade, clampedLevel, charSn);
    } else {
      this.db.prepare("UPDATE characters SET rank_flag = ? WHERE sn = ?").run(clampedGrade, charSn);
    }
    return this.getCharacterBySn(charSn) ?? null;
  }

  recordMatchHistory(
    mapId: number,
    mode: number,
    winTeam: number,
    durationMs: number,
    players: Array<{ slot: number; charId: string; outcome: string }>,
  ): void {
    this.db
      .prepare(
        "INSERT INTO match_history (map_id, mode, win_team, duration_ms, players_json, finished_at) VALUES (?, ?, ?, ?, ?, ?)",
      )
      .run(mapId, mode, winTeam, durationMs, JSON.stringify(players), Date.now());
  }

  /**
   * Operator-configured retention sweep. A `0` day window keeps that table forever (the default), so the
   * sweep changes nothing until an operator opts in. Cutoffs are computed from `nowMs` for testability.
   */
  purgeExpiredRecords(
    policy: { memoDays: number; reportDays: number; matchHistoryDays: number; adminAuditDays?: number },
    nowMs = Date.now(),
  ): { memos: number; reports: number; matches: number; audits: number } {
    const cutoff = (days: number): number => nowMs - days * MS_PER_DAY;
    const tx = this.db.transaction(() => {
      const memos =
        policy.memoDays > 0
          ? this.db.prepare("DELETE FROM memos WHERE sent_at < ?").run(cutoff(policy.memoDays)).changes
          : 0;
      const reports =
        policy.reportDays > 0
          ? this.db.prepare("DELETE FROM player_reports WHERE created_at < ?").run(cutoff(policy.reportDays)).changes
          : 0;
      const matches =
        policy.matchHistoryDays > 0
          ? this.db.prepare("DELETE FROM match_history WHERE finished_at < ?").run(cutoff(policy.matchHistoryDays)).changes
          : 0;
      const audits =
        (policy.adminAuditDays ?? 0) > 0
          ? this.db.prepare("DELETE FROM admin_audit WHERE at_ms < ?").run(cutoff(policy.adminAuditDays ?? 0)).changes
          : 0;
      return { memos, reports, matches, audits };
    });
    return tx();
  }

  /**
   * Hard-deletes an account and its characters (SQLite FK cascade), and scrubs the free-text / JSON
   * references that have no FK: memos addressed to or from its characters, player reports targeting them,
   * and their entries inside `match_history.players_json` (replaced by a marker so match totals stay intact).
   * Callers must disconnect live sessions first; this method does not touch sockets.
   */
  deleteAccount(accountId: number): { ok: true; characters: number } | { ok: false; reason: "not_found" } {
    const tx = this.db.transaction(() => {
      const account = this.getAccountById(accountId);
      if (!account) return { ok: false as const, reason: "not_found" as const };
      const charIds = this.db
        .query<{ char_id: string }, [number]>("SELECT char_id FROM characters WHERE account_id = ?")
        .all(accountId)
        .map((row) => row.char_id);
      // Admin audit rows store the operator-named identifier (username or char_id). Keep the row (route, status,
      // time, remote IP) for accountability, but replace an identifier that names the deleted account.
      const auditIdentifiers = [account.username, ...charIds];
      this.db
        .prepare(`UPDATE admin_audit SET target = ? WHERE target IN (${auditIdentifiers.map(() => "?").join(", ")})`)
        .run(DELETED_CHAR_ID_MARKER, ...auditIdentifiers);
      if (charIds.length > 0) {
        const placeholders = charIds.map(() => "?").join(", ");
        this.db
          .prepare(`DELETE FROM memos WHERE from_id IN (${placeholders}) OR to_id IN (${placeholders})`)
          .run(...charIds, ...charIds);
        this.db.prepare(`DELETE FROM player_reports WHERE target_id IN (${placeholders})`).run(...charIds);
        // A player-written guild notice names its author; clear the text with the author link.
        this.db
          .prepare(
            `UPDATE guilds SET notice = '', notice_author_char_id = '' WHERE notice_author_char_id IN (${placeholders})`,
          )
          .run(...charIds);
        const owned = new Set(charIds);
        const rows = this.db
          .query<{ id: number; players_json: string }, []>("SELECT id, players_json FROM match_history")
          .all();
        for (const row of rows) {
          let parsed: unknown;
          try {
            parsed = JSON.parse(row.players_json);
          } catch {
            continue;
          }
          if (!Array.isArray(parsed)) continue;
          let changed = false;
          const scrubbed = parsed.map((entry: unknown) => {
            const charId = (entry as { charId?: unknown } | null)?.charId;
            if (typeof charId === "string" && owned.has(charId)) {
              changed = true;
              return { ...(entry as object), charId: DELETED_CHAR_ID_MARKER };
            }
            return entry;
          });
          if (changed) {
            this.db.prepare("UPDATE match_history SET players_json = ? WHERE id = ?").run(JSON.stringify(scrubbed), row.id);
          }
        }
      }
      this.db.prepare("DELETE FROM accounts WHERE id = ?").run(accountId);
      return { ok: true as const, characters: charIds.length };
    });
    return tx();
  }

  listMatchHistory(limit = 30): MatchHistoryRow[] {
    return this.db
      .query<MatchHistoryRow, [number]>("SELECT * FROM match_history ORDER BY id DESC LIMIT ?")
      .all(limit);
  }

  redeemCoupon(
    accountId: number,
    charSn: number,
    rawCode: string,
  ):
    | { ok: true; item?: InventoryRow; newLucci: number; newCash: number }
    | { ok: false; code: typeof COUPON_RESULT.ERROR | typeof COUPON_RESULT.USED | typeof COUPON_RESULT.EXPIRED_TW } {
    const code = rawCode.trim().toUpperCase();
    const tx = this.db.transaction(() => {
      const coupon = this.db.query<CouponRow, [string]>("SELECT * FROM coupons WHERE code = ?").get(code);
      if (!coupon) return { ok: false as const, code: COUPON_RESULT.ERROR };
      const now = Date.now();
      if (coupon.expires_at_ms > 0 && now > coupon.expires_at_ms) {
        return { ok: false as const, code: COUPON_RESULT.EXPIRED_TW };
      }
      if (coupon.uses >= coupon.max_uses) {
        return { ok: false as const, code: COUPON_RESULT.USED };
      }
      const already = this.db
        .query<{ c: number }, [string, number]>("SELECT COUNT(*) AS c FROM coupon_claims WHERE code = ? AND account_id = ?")
        .get(code, accountId);
      if (already && already.c > 0) {
        return { ok: false as const, code: COUPON_RESULT.USED };
      }

      const ch = this.getCharacterBySn(charSn);
      const acc = this.getAccountById(accountId);
      if (!ch || ch.account_id !== accountId || !acc) {
        return { ok: false as const, code: COUPON_RESULT.ERROR };
      }
      // Reject a full bag before the coupon is marked used or any reward is credited.
      if (coupon.reward_item_id > 0 && !this.hasInventoryCapacity(charSn, 1)) {
        return { ok: false as const, code: COUPON_RESULT.ERROR };
      }

      this.db.prepare("UPDATE coupons SET uses = uses + 1 WHERE code = ?").run(code);
      this.db
        .prepare("INSERT INTO coupon_claims (code, account_id, claimed_at) VALUES (?, ?, ?)")
        .run(code, accountId, now);

      const newLucci = Math.max(0, Math.min(this.economy.maxLucci, ch.lucci + coupon.reward_lucci));
      const newCash = Math.max(0, Math.min(MAX_CASH, acc.cash + coupon.reward_cash));
      this.db.prepare("UPDATE characters SET lucci = ? WHERE sn = ?").run(newLucci, charSn);
      this.db.prepare("UPDATE accounts SET cash = ? WHERE id = ?").run(newCash, accountId);

      let item: InventoryRow | undefined;
      if (coupon.reward_item_id > 0) {
        const cat = this.getShopItem(coupon.reward_item_id);
        const ins = this.db
          .prepare(
            "INSERT INTO inventory (char_sn, item_id, slot_type, meta, expires_at_ms, qty, equipped, part_slot) VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
          )
          .run(
            charSn,
            coupon.reward_item_id,
            cat?.slot_type ?? 2,
            clampInventoryMeta(cat?.name ?? `Gift #${coupon.reward_item_id}`),
            calcExpiresAtMs(now, cat?.period_days ?? this.economy.defaultItemPeriodDays),
            cat?.qty ?? 1,
            cat?.part_slot ?? 0,
          );
        item = this.db.query<InventoryRow, [number]>("SELECT * FROM inventory WHERE sn = ?").get(Number(ins.lastInsertRowid)) ?? undefined;
      }

      return { ok: true as const, item, newLucci, newCash };
    });
    return tx();
  }

  exchangeCashForLucci(
    accountId: number,
    charSn: number,
    cashToSpend: number,
    rate = this.economy.cashToLucciRate,
  ): { ok: true; newLucci: number; newCash: number } | { ok: false } {
    if (!Number.isSafeInteger(cashToSpend) || cashToSpend <= 0 || !Number.isSafeInteger(rate) || rate <= 0) {
      return { ok: false };
    }
    const lucciGain = cashToSpend * rate;
    if (!Number.isSafeInteger(lucciGain) || lucciGain <= 0 || lucciGain > this.economy.maxLucci) {
      return { ok: false };
    }
    const tx = this.db.transaction(() => {
      const acc = this.getAccountById(accountId);
      const ch = this.getCharacterBySn(charSn);
      if (!acc || !ch || acc.cash < cashToSpend) return { ok: false as const };
      const newCash = acc.cash - cashToSpend;
      const newLucci = ch.lucci + lucciGain;
      if (newLucci > this.economy.maxLucci) return { ok: false as const };
      this.db.prepare("UPDATE accounts SET cash = ? WHERE id = ?").run(newCash, accountId);
      this.db.prepare("UPDATE characters SET lucci = ? WHERE sn = ?").run(newLucci, charSn);
      return { ok: true as const, newLucci, newCash };
    });
    return tx();
  }

  getCouple(charSn: number): (CoupleRow & { partner_char_id: string; partner_nick: string }) | null {
    return (
      this.db
        .query<CoupleRow & { partner_char_id: string; partner_nick: string }, [number]>(
          "SELECT c.*, p.char_id AS partner_char_id, p.nick AS partner_nick FROM couples c JOIN characters p ON p.sn = c.partner_sn WHERE c.char_sn = ?",
        )
        .get(charSn) ?? null
    );
  }

  setCouple(charSnA: number, charSnB: number, ringLevel = 1): boolean {
    if (charSnA === charSnB) return false;
    const now = Date.now();
    const tx = this.db.transaction(() => {
      this.db.prepare("DELETE FROM couples WHERE char_sn IN (?, ?) OR partner_sn IN (?, ?)").run(charSnA, charSnB, charSnA, charSnB);
      this.db.prepare("INSERT INTO couples (char_sn, partner_sn, ring_level, created_at) VALUES (?, ?, ?, ?)").run(charSnA, charSnB, ringLevel, now);
      this.db.prepare("INSERT INTO couples (char_sn, partner_sn, ring_level, created_at) VALUES (?, ?, ?, ?)").run(charSnB, charSnA, ringLevel, now);
      return true;
    });
    return tx();
  }

  divorceCouple(charSn: number): number | null {
    const cur = this.getCouple(charSn);
    if (!cur) return null;
    this.db.prepare("DELETE FROM couples WHERE char_sn IN (?, ?)").run(charSn, cur.partner_sn);
    return cur.partner_sn;
  }

  updateCoupleMessage(charSn: number, message: string): boolean {
    const res = this.db.prepare("UPDATE couples SET message = ? WHERE char_sn = ?").run(message, charSn);
    return res.changes > 0;
  }

  updateCoupleBio(charSn: number, bio: string): boolean {
    const cur = this.getCouple(charSn);
    if (!cur) return false;
    const res = this.db
      .prepare("UPDATE couples SET bio = ? WHERE char_sn IN (?, ?)")
      .run(bio, charSn, cur.partner_sn);
    return res.changes > 0;
  }

  grantCurrency(charSn: number, deltaLucci: number, deltaCash: number): { ch: CharacterRow; acc: AccountRow } | null {
    if (!Number.isSafeInteger(deltaLucci) || !Number.isSafeInteger(deltaCash)) return null;
    const tx = this.db.transaction(() => {
      const ch = this.getCharacterBySn(charSn);
      if (!ch) return null;
      const acc = this.getAccountById(ch.account_id);
      if (!acc) return null;
      this.db
        .prepare("UPDATE characters SET lucci = MIN(?, MAX(0, lucci + ?)) WHERE sn = ?")
        .run(this.economy.maxLucci, deltaLucci, charSn);
      this.db.prepare("UPDATE accounts SET cash = MIN(?, MAX(0, cash + ?)) WHERE id = ?").run(MAX_CASH, deltaCash, acc.id);
      return {
        ch: this.getCharacterBySn(charSn)!,
        acc: this.getAccountById(acc.id)!,
      };
    });
    return tx();
  }

  /**
   * Admin grant of currency plus an optional item in one transaction. A full bag (itemId > 0) rejects the whole
   * grant before any currency changes, so a refused grant leaves Lucci, Cash and the bag untouched.
   */
  grantCurrencyAndItem(args: {
    charSn: number;
    deltaLucci: number;
    deltaCash: number;
    itemId: number;
    qty: number;
    periodDays: number;
  }): { ok: true; ch: CharacterRow; acc: AccountRow } | { ok: false; reason: "not_found" | "bag_full" } {
    if (!Number.isSafeInteger(args.deltaLucci) || !Number.isSafeInteger(args.deltaCash)) {
      return { ok: false, reason: "not_found" };
    }
    const tx = this.db.transaction(() => {
      const ch = this.getCharacterBySn(args.charSn);
      if (!ch) return { ok: false as const, reason: "not_found" as const };
      const acc = this.getAccountById(ch.account_id);
      if (!acc) return { ok: false as const, reason: "not_found" as const };
      if (args.itemId > 0 && !this.hasInventoryCapacity(args.charSn, 1)) {
        return { ok: false as const, reason: "bag_full" as const };
      }
      this.db
        .prepare("UPDATE characters SET lucci = MIN(?, MAX(0, lucci + ?)) WHERE sn = ?")
        .run(this.economy.maxLucci, args.deltaLucci, args.charSn);
      this.db
        .prepare("UPDATE accounts SET cash = MIN(?, MAX(0, cash + ?)) WHERE id = ?")
        .run(MAX_CASH, args.deltaCash, acc.id);
      if (args.itemId > 0) {
        const granted = this.grantItemToChar(args.charSn, args.itemId, args.qty, args.periodDays);
        if (!granted) throw new Error("grantItemToChar failed after capacity check");
      }
      return {
        ok: true as const,
        ch: this.getCharacterBySn(args.charSn)!,
        acc: this.getAccountById(acc.id)!,
      };
    });
    return tx();
  }

  /** Returns null for a missing character or a full bag; the caller must check before side effects. */
  grantItemToChar(charSn: number, itemId: number, qty = 1, periodDays = this.economy.defaultItemPeriodDays): InventoryRow | null {
    const ch = this.getCharacterBySn(charSn);
    if (!ch) return null;
    if (!this.hasInventoryCapacity(charSn, 1)) return null;
    const cat = this.getShopItem(itemId);
    const now = Date.now();
    const ins = this.db
      .prepare(
        "INSERT INTO inventory (char_sn, item_id, slot_type, meta, expires_at_ms, qty, equipped, part_slot) VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
      )
      .run(
        charSn,
        itemId,
        cat?.slot_type ?? 2,
        clampInventoryMeta(cat?.name ?? `Item #${itemId}`),
        calcExpiresAtMs(now, periodDays),
        qty,
        cat?.part_slot ?? 0,
      );
    return this.db.query<InventoryRow, [number]>("SELECT * FROM inventory WHERE sn = ?").get(Number(ins.lastInsertRowid)) ?? null;
  }

  purgeExpiredInventory(charSn: number, nowMs = Date.now()): number {
    const tx = this.db.transaction(() => {
      const expired = this.db
        .query<Pick<InventoryRow, "sn" | "item_id" | "equipped" | "part_slot">, [number, number]>(
          "SELECT sn, item_id, equipped, part_slot FROM inventory WHERE char_sn = ? AND expires_at_ms > 0 AND expires_at_ms <= ?",
        )
        .all(charSn, nowMs);
      if (expired.length === 0) return 0;
      for (const row of expired) {
        if (row.equipped !== 0) {
          this.clearCharEquipRef(charSn, row.item_id);
        }
      }
      const res = this.db
        .prepare("DELETE FROM inventory WHERE char_sn = ? AND expires_at_ms > 0 AND expires_at_ms <= ?")
        .run(charSn, nowMs);
      return res.changes;
    });
    return tx();
  }

  upsertShopItem(item: ShopCatalogRow): ShopCatalogRow {
    if (
      !Number.isSafeInteger(item.item_id) ||
      item.item_id < 1 ||
      item.item_id > MAX_U32 ||
      !Number.isSafeInteger(item.slot_type) ||
      item.slot_type < 0 ||
      item.slot_type > MAX_U16 ||
      !Number.isSafeInteger(item.part_slot) ||
      item.part_slot < 0 ||
      item.part_slot > MAX_U8 ||
      !Number.isSafeInteger(item.price_lucci) ||
      item.price_lucci < 0 ||
      item.price_lucci > MAX_U32 ||
      !Number.isSafeInteger(item.price_cash) ||
      item.price_cash < 0 ||
      item.price_cash > MAX_CASH ||
      !Number.isSafeInteger(item.period_days) ||
      item.period_days < 0 ||
      item.period_days > MAX_SHOP_PERIOD_DAYS ||
      !Number.isSafeInteger(item.qty) ||
      item.qty < 1 ||
      item.qty > MAX_SHOP_ITEM_QTY
    ) {
      throw new RangeError("Shop item fields must fit u32 and supported integer ranges");
    }
    this.db
      .prepare(
        `INSERT INTO shop_catalog (item_id, name, slot_type, part_slot, price_lucci, price_cash, period_days, qty)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(item_id) DO UPDATE SET
           name=excluded.name, slot_type=excluded.slot_type, part_slot=excluded.part_slot,
           price_lucci=excluded.price_lucci, price_cash=excluded.price_cash,
           period_days=excluded.period_days, qty=excluded.qty`,
      )
      .run(item.item_id, item.name, item.slot_type, item.part_slot, item.price_lucci, item.price_cash, item.period_days, item.qty);
    return this.getShopItem(item.item_id)!;
  }

  createCoupon(input: Omit<CouponRow, "uses">): CouponRow {
    if (
      !Number.isSafeInteger(input.reward_item_id) ||
      input.reward_item_id < 0 ||
      input.reward_item_id > MAX_U32 ||
      !Number.isSafeInteger(input.reward_lucci) ||
      input.reward_lucci < 0 ||
      input.reward_lucci > this.economy.maxLucci ||
      !Number.isSafeInteger(input.reward_cash) ||
      input.reward_cash < 0 ||
      input.reward_cash > MAX_CASH ||
      !Number.isSafeInteger(input.max_uses) ||
      input.max_uses < 1 ||
      !Number.isSafeInteger(input.expires_at_ms)
    ) {
      throw new RangeError("Coupon fields exceed supported integer or currency ranges");
    }
    const code = input.code.trim().toUpperCase();
    this.db
      .prepare(
        `INSERT INTO coupons (code, reward_item_id, reward_lucci, reward_cash, max_uses, uses, expires_at_ms)
         VALUES (?, ?, ?, ?, ?, 0, ?)
         ON CONFLICT(code) DO UPDATE SET
           reward_item_id=excluded.reward_item_id, reward_lucci=excluded.reward_lucci,
           reward_cash=excluded.reward_cash, max_uses=excluded.max_uses, expires_at_ms=excluded.expires_at_ms`,
      )
      .run(code, input.reward_item_id, input.reward_lucci, input.reward_cash, input.max_uses, input.expires_at_ms);
    return this.db.query<CouponRow, [string]>("SELECT * FROM coupons WHERE code = ?").get(code)!;
  }

  listCoupons(): CouponRow[] {
    return this.db.query<CouponRow, []>("SELECT * FROM coupons ORDER BY code ASC").all();
  }

  setAccountBan(username: string, bannedUntilMs: number): boolean {
    if (
      !Number.isSafeInteger(bannedUntilMs) ||
      bannedUntilMs < 0 ||
      bannedUntilMs > PERMANENT_RESTRICTION_UNTIL_MS
    ) {
      return false;
    }
    const res = this.db.prepare("UPDATE accounts SET banned_until = ? WHERE username = ?").run(bannedUntilMs, username);
    return res.changes > 0;
  }

  setAccountMute(username: string, mutedUntilMs: number): boolean {
    if (
      !Number.isSafeInteger(mutedUntilMs) ||
      mutedUntilMs < 0 ||
      mutedUntilMs > PERMANENT_RESTRICTION_UNTIL_MS
    ) {
      return false;
    }
    const res = this.db.prepare("UPDATE accounts SET muted_until = ? WHERE username = ?").run(mutedUntilMs, username);
    return res.changes > 0;
  }

  setAccountAuthFlag(username: string, authFlag: number): boolean {
    const res = this.db.prepare("UPDATE accounts SET auth_flag = ? WHERE username = ?").run(authFlag, username);
    return res.changes > 0;
  }

  recordPlayerReport(
    reporterCharSn: number,
    targetId: string,
    actionCode: number,
    periodDays: number,
    reason: string,
  ): PlayerReportRow {
    const res = this.db
      .prepare(
        "INSERT INTO player_reports (reporter_char_sn, target_id, action_code, period_days, reason, created_at) VALUES (?, ?, ?, ?, ?, ?)",
      )
      .run(reporterCharSn, targetId, actionCode, periodDays, reason, Date.now());
    return this.db
      .query<PlayerReportRow, [number]>("SELECT * FROM player_reports WHERE id = ?")
      .get(Number(res.lastInsertRowid))!;
  }

  /**
   * Records one admin API request (method, route, outcome, target identifier). Request bodies, tokens and
   * passwords are never stored; `target` is only the account/character identifier the operator named.
   */
  recordAdminAudit(entry: {
    remoteIp: string;
    method: string;
    route: string;
    status: number;
    target: string;
    nowMs?: number;
  }): void {
    this.db
      .prepare(
        "INSERT INTO admin_audit (at_ms, remote_ip, method, route, status, target) VALUES (?, ?, ?, ?, ?, ?)",
      )
      .run(
        entry.nowMs ?? Date.now(),
        entry.remoteIp.slice(0, 64),
        entry.method.slice(0, 8),
        entry.route.slice(0, 64),
        entry.status,
        entry.target.slice(0, 64),
      );
  }

  listAdminAudit(limit = 100): AdminAuditRow[] {
    return this.db
      .query<AdminAuditRow, [number]>("SELECT * FROM admin_audit ORDER BY id DESC LIMIT ?")
      .all(Math.max(1, Math.min(500, limit)));
  }

  listPlayerReports(limit = 50): PlayerReportRow[] {
    return this.db
      .query<PlayerReportRow, [number]>("SELECT * FROM player_reports ORDER BY id DESC LIMIT ?")
      .all(limit);
  }

  listAccounts(): Array<Pick<AccountRow, "id" | "username" | "banned_until" | "muted_until" | "pcbang" | "cash" | "auth_flag" | "created_at">> {
    return this.db
      .query<Pick<AccountRow, "id" | "username" | "banned_until" | "muted_until" | "pcbang" | "cash" | "auth_flag" | "created_at">, []>(
        "SELECT id, username, banned_until, muted_until, pcbang, cash, auth_flag, created_at FROM accounts ORDER BY id ASC",
      )
      .all();
  }

  listCharacters(): CharacterRow[] {
    return this.db.query<CharacterRow, []>("SELECT * FROM characters ORDER BY sn ASC").all();
  }

  listRewardPool(poolName: RewardPoolName): RewardPoolItem[] {
    return this.db
      .query<RewardPoolItem, [RewardPoolName]>(
        "SELECT * FROM reward_pool_items WHERE pool_name = ? ORDER BY slot ASC",
      )
      .all(poolName);
  }

  replaceRewardPool(
    poolName: RewardPoolName,
    entries: Array<Omit<RewardPoolItem, "pool_name" | "rare"> & { rare?: boolean }>,
  ): RewardPoolItem[] {
    if (entries.length === 0 || entries.length > 100) throw new Error("Reward pool must contain 1..100 entries");
    const slots = new Set<number>();
    for (const entry of entries) {
      if (!Number.isInteger(entry.slot) || entry.slot < 0 || entry.slot > 255 || slots.has(entry.slot)) {
        throw new Error("Reward pool slots must be unique integers in 0..255");
      }
      if (!Number.isInteger(entry.item_id) || entry.item_id <= 0 || !this.getShopItem(entry.item_id)) {
        throw new Error(`Reward item ${entry.item_id} must exist in the shop catalog`);
      }
      if (!Number.isInteger(entry.qty) || entry.qty < 1 || entry.qty > 999) throw new Error("Reward qty must be in 1..999");
      if (!Number.isInteger(entry.weight) || entry.weight < 1 || entry.weight > 1_000_000) {
        throw new Error("Reward weight must be in 1..1000000");
      }
      if (typeof entry.label !== "string" || entry.label.trim().length > MAX_REWARD_LABEL_CHARS) throw new Error("Reward label is too long");
      if (entry.rare !== undefined && typeof entry.rare !== "boolean") throw new Error("Reward rare flag must be a boolean");
      slots.add(entry.slot);
    }
    const tx = this.db.transaction(() => {
      this.db.prepare("DELETE FROM reward_pool_items WHERE pool_name = ?").run(poolName);
      const insert = this.db.prepare(
        "INSERT INTO reward_pool_items (pool_name, slot, item_id, qty, weight, label, rare) VALUES (?, ?, ?, ?, ?, ?, ?)",
      );
      for (const entry of entries) {
        insert.run(poolName, entry.slot, entry.item_id, entry.qty, entry.weight, entry.label.trim(), entry.rare ? 1 : 0);
      }
      return this.listRewardPool(poolName);
    });
    return tx();
  }

  listItemCouponRules(): ItemCouponRule[] {
    return this.db
      .query<ItemCouponRule, []>("SELECT * FROM item_coupon_rules ORDER BY coupon_item_id ASC")
      .all();
  }

  getItemCouponRule(couponItemId: number): ItemCouponRule | null {
    return this.db
      .query<ItemCouponRule, [number]>("SELECT * FROM item_coupon_rules WHERE coupon_item_id = ?")
      .get(couponItemId) ?? null;
  }

  setItemCouponRule(rule: ItemCouponRule): ItemCouponRule {
    if (!Number.isInteger(rule.coupon_item_id) || rule.coupon_item_id <= 0) throw new Error("Invalid coupon item ID");
    if (!Number.isInteger(rule.reward_item_id) || rule.reward_item_id <= 0) throw new Error("Invalid reward item ID");
    if (!Number.isInteger(rule.reward_qty) || rule.reward_qty < 1 || rule.reward_qty > 999) throw new Error("Invalid reward quantity");
    if (!Number.isInteger(rule.period_days) || rule.period_days < 0 || rule.period_days > MAX_SHOP_PERIOD_DAYS) throw new Error("Invalid reward period");
    if (!this.getShopItem(rule.coupon_item_id)) throw new Error(`Coupon item ${rule.coupon_item_id} is not in the shop catalog`);
    if (!this.getShopItem(rule.reward_item_id)) throw new Error(`Reward item ${rule.reward_item_id} is not in the shop catalog`);
    this.db
      .prepare(
        `INSERT INTO item_coupon_rules (coupon_item_id, reward_item_id, reward_qty, period_days)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(coupon_item_id) DO UPDATE SET
           reward_item_id=excluded.reward_item_id, reward_qty=excluded.reward_qty, period_days=excluded.period_days`,
      )
      .run(rule.coupon_item_id, rule.reward_item_id, rule.reward_qty, rule.period_days);
    return this.db
      .query<ItemCouponRule, [number]>("SELECT * FROM item_coupon_rules WHERE coupon_item_id = ?")
      .get(rule.coupon_item_id)!;
  }

  removeItemCouponRule(couponItemId: number): boolean {
    return this.db.prepare("DELETE FROM item_coupon_rules WHERE coupon_item_id = ?").run(couponItemId).changes > 0;
  }

  redeemItemCoupon(
    charSn: number,
    idOrSn: number,
  ): { ok: true; consumed: InventoryRow; reward: InventoryRow; rule: ItemCouponRule } | { ok: false } {
    const tx = this.db.transaction(() => {
      const nowMs = Date.now();
      const ch = this.getCharacterBySn(charSn);
      const item = this.resolveInventoryItem(charSn, idOrSn, false);
      if (!ch || !item || item.qty <= 0 || (item.expires_at_ms !== 0 && item.expires_at_ms <= nowMs)) return { ok: false as const };
      const rule = this.db
        .query<ItemCouponRule, [number]>("SELECT * FROM item_coupon_rules WHERE coupon_item_id = ?")
        .get(item.item_id);
      if (!rule) return { ok: false as const };
      // A partial stack keeps its row (+1 reward row); a single-unit coupon row is consumed first (net 0).
      if (!this.hasInventoryCapacity(charSn, item.qty > 1 ? 1 : 0)) return { ok: false as const };
      if (item.qty > 1) {
        this.db.prepare("UPDATE inventory SET qty = qty - 1 WHERE sn = ? AND char_sn = ?").run(item.sn, charSn);
      } else {
        this.db.prepare("DELETE FROM inventory WHERE sn = ? AND char_sn = ?").run(item.sn, charSn);
        if (item.equipped !== 0) this.clearCharEquipRef(charSn, item.item_id);
      }
      const cat = this.getShopItem(rule.reward_item_id);
      const insert = this.db
        .prepare(
          "INSERT INTO inventory (char_sn, item_id, slot_type, meta, expires_at_ms, qty, equipped, part_slot) VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
        )
        .run(
          charSn,
          rule.reward_item_id,
          cat?.slot_type ?? 2,
          clampInventoryMeta(cat?.name ?? `Item #${rule.reward_item_id}`),
          calcExpiresAtMs(nowMs, rule.period_days),
          rule.reward_qty,
          cat?.part_slot ?? 0,
        );
      const reward = this.db
        .query<InventoryRow, [number]>("SELECT * FROM inventory WHERE sn = ?")
        .get(Number(insert.lastInsertRowid))!;
      return { ok: true as const, consumed: item, reward, rule };
    });
    return tx();
  }

  redeemQMark(charSn: number, tokenItemId: number, rewardLucci: number):
    | { ok: true; gained: number; ch: CharacterRow; acc: AccountRow }
    | { ok: false } {
    if (!Number.isInteger(rewardLucci) || rewardLucci <= 0) return { ok: false };
    const tx = this.db.transaction(() => {
      const ch = this.getCharacterBySn(charSn);
      if (!ch) return { ok: false as const };
      const acc = this.getAccountById(ch.account_id);
      const nowMs = Date.now();
      const token = this.db
        .query<InventoryRow, [number, number, number]>(
          "SELECT * FROM inventory WHERE char_sn = ? AND item_id = ? AND qty > 0 AND (expires_at_ms = 0 OR expires_at_ms > ?) ORDER BY sn ASC LIMIT 1",
        )
        .get(charSn, tokenItemId, nowMs);
      if (!acc || !token) return { ok: false as const };
      const newLucci = Math.min(this.economy.maxLucci, ch.lucci + rewardLucci);
      const gained = newLucci - ch.lucci;
      if (gained <= 0) return { ok: false as const };
      if (token.qty > 1) {
        this.db.prepare("UPDATE inventory SET qty = qty - 1 WHERE sn = ?").run(token.sn);
      } else {
        this.db.prepare("DELETE FROM inventory WHERE sn = ?").run(token.sn);
      }
      this.db.prepare("UPDATE characters SET lucci = ? WHERE sn = ?").run(newLucci, charSn);
      return { ok: true as const, gained, ch: this.getCharacterBySn(charSn)!, acc };
    });
    return tx();
  }

  consumeOneOfItemIds(charSn: number, itemIds: readonly number[]): number | null {
    const cleanIds = Array.from(new Set(itemIds.filter((id) => Number.isInteger(id) && id > 0)));
    if (cleanIds.length === 0) return null;
    const tx = this.db.transaction(() => {
      const nowMs = Date.now();
      const placeholders = cleanIds.map(() => "?").join(",");
      const row = this.db
        .query<InventoryRow, number[]>(
          `SELECT * FROM inventory WHERE char_sn = ? AND item_id IN (${placeholders}) AND qty > 0 AND (expires_at_ms = 0 OR expires_at_ms > ?) ORDER BY sn ASC LIMIT 1`,
        )
        .get(charSn, ...cleanIds, nowMs);
      if (!row) return null;
      if (row.qty > 1) this.db.prepare("UPDATE inventory SET qty = qty - 1 WHERE sn = ?").run(row.sn);
      else {
        this.db.prepare("DELETE FROM inventory WHERE sn = ?").run(row.sn);
        if (row.equipped !== 0) this.clearCharEquipRef(charSn, row.item_id);
      }
      return row.item_id;
    });
    return tx();
  }

  drawGachapon(
    charSn: number,
    poolEntries?: RewardPoolItem[] | number[],
    preferredCoinSn?: number,
    tokenItemId: number | null = null,
  ):
    | { ok: true; prize: InventoryRow; newLucci: number; isRare: boolean }
    | { ok: false; reason: "not_found" | "insufficient_funds" | "not_configured" | "bag_full" } {
    const entries: RewardPoolItem[] = (poolEntries ?? this.listRewardPool("gachapon")).map((entry, index) =>
      typeof entry === "number"
        ? { pool_name: "gachapon", slot: index, item_id: entry, qty: 1, weight: 1, label: "", rare: 0 }
        : entry,
    );
    const validEntries = entries.filter(
      (entry) =>
        Number.isInteger(entry.item_id) && entry.item_id > 0 &&
        Number.isInteger(entry.qty) && entry.qty > 0 &&
        Number.isInteger(entry.weight) && entry.weight > 0 &&
        this.getShopItem(entry.item_id) !== null,
    );
    const totalWeight = validEntries.reduce((sum, entry) => sum + entry.weight, 0);
    if (totalWeight <= 0) return { ok: false, reason: "not_configured" };

    const tx = this.db.transaction(() => {
      const ch = this.getCharacterBySn(charSn);
      if (!ch) return { ok: false as const, reason: "not_found" as const };

      const nowMs = Date.now();
      const preferredToken =
        tokenItemId !== null && preferredCoinSn !== undefined && preferredCoinSn > 0
          ? this.db
              .query<InventoryRow, [number, number, number, number]>(
                "SELECT * FROM inventory WHERE sn = ? AND char_sn = ? AND item_id = ? AND qty > 0 AND (expires_at_ms = 0 OR expires_at_ms > ?) LIMIT 1",
              )
              .get(preferredCoinSn, charSn, tokenItemId, nowMs)
          : null;
      const tokenRow =
        preferredToken ??
        (tokenItemId === null
          ? null
          : this.db
              .query<InventoryRow, [number, number, number]>(
                "SELECT * FROM inventory WHERE char_sn = ? AND item_id = ? AND qty > 0 AND (expires_at_ms = 0 OR expires_at_ms > ?) ORDER BY sn ASC LIMIT 1",
              )
              .get(charSn, tokenItemId, nowMs));

      // The prize grant inserts one row; consuming a single-unit token frees one. Check before any mutation
      // so a full bag cannot consume the token or currency and then fail to deliver the prize.
      const tokenFreesRow = tokenRow !== null && tokenRow.qty <= 1;
      if (!this.hasInventoryCapacity(charSn, tokenFreesRow ? 0 : 1)) {
        return { ok: false as const, reason: "bag_full" as const };
      }

      let newLucci = ch.lucci;
      if (tokenRow) {
        if (tokenRow.qty > 1) {
          this.db.prepare("UPDATE inventory SET qty = qty - 1 WHERE sn = ?").run(tokenRow.sn);
        } else {
          this.db.prepare("DELETE FROM inventory WHERE sn = ?").run(tokenRow.sn);
        }
      } else {
        const drawCost = this.economy.noTokenDrawLucci;
        if (ch.lucci < drawCost) return { ok: false as const, reason: "insufficient_funds" as const };
        newLucci = ch.lucci - drawCost;
        this.db.prepare("UPDATE characters SET lucci = ? WHERE sn = ?").run(newLucci, charSn);
      }

      // Gachapon prizes affect the persistent economy; use the OS-backed CSPRNG rather than
      // Math.random(), whose state can be predictable and whose output is not an audit boundary.
      let target = randomInt(totalWeight);
      let selected = validEntries[0]!;
      for (const entry of validEntries) {
        target -= entry.weight;
        if (target < 0) {
          selected = entry;
          break;
        }
      }
      const cat = this.getShopItem(selected.item_id)!;
      const prize = this.grantItemToChar(charSn, selected.item_id, selected.qty, cat.period_days)!;
      // Rarity is the operator's explicit per-entry flag (reward_pool_items.rare). It is never inferred from item IDs.
      return { ok: true as const, prize, newLucci, isRare: selected.rare === 1 };
    });
    return tx();
  }

  getQuests(charSn: number, tab = 0): QuestRow[] {
    // This opcode is a request/response, not proof that the client completed a quest step.
    // Only server-observed objective handlers may write character_quests rows.
    return this.db
      .query<QuestRow, [number, number]>(
        "SELECT * FROM character_quests WHERE char_sn = ? AND tab = ? ORDER BY quest_id ASC",
      )
      .all(charSn, tab);
  }

  /**
   * `authorCharId` is the character that wrote a player-written notice (guild creation). Operator-written notices
   * pass `""`. Account deletion clears every notice whose author belongs to the deleted account.
   */
  setGuildNotice(guildId: number, notice: string, authorCharId = ""): boolean {
    const res = this.db
      .prepare("UPDATE guilds SET notice = ?, notice_author_char_id = ? WHERE id = ?")
      .run(notice, authorCharId, guildId);
    return res.changes > 0;
  }

  verifyAccountPassword(accountId: number, password: string): boolean {
    if (!password) return false;
    const acc = this.getAccountById(accountId);
    if (!acc) return false;
    return verifyPassword(password, acc.password_hash);
  }

  changePassword(accountId: number, oldPw: string, newPw: string): boolean {
    if (!oldPw || oldPw.length > MAX_PASSWORD_CHARS || newPw.length === 0 || newPw.length > MAX_PASSWORD_CHARS) return false;
    const acc = this.getAccountById(accountId);
    if (!acc || !verifyPassword(oldPw, acc.password_hash)) return false;
    const update = this.db
      .prepare("UPDATE accounts SET password_hash = ? WHERE id = ? AND password_hash = ?")
      .run(hashPassword(newPw, this.passwordHashCost), accountId, acc.password_hash);
    return update.changes === 1;
  }

  recoverAccountPassword(
    loginId: string,
    ssn: string,
    email: string,
  ):
    | { status: typeof PASSWORD_RECOVERY_RESULT.OK; accountId: number; username: string; password: string }
    | {
        status:
          | typeof PASSWORD_RECOVERY_RESULT.NOT_EXIST_USER
          | typeof PASSWORD_RECOVERY_RESULT.PW_NOT_MATCH
          | typeof PASSWORD_RECOVERY_RESULT.FAILED;
      } {
    const cleanId = loginId.trim();
    if (!cleanId) return { status: PASSWORD_RECOVERY_RESULT.NOT_EXIST_USER };
    const acc = this.getAccountByUsername(cleanId);
    if (!acc) return { status: PASSWORD_RECOVERY_RESULT.NOT_EXIST_USER };

    const storedSsn = (acc.ssn ?? "").trim();
    const storedEmail = (acc.email ?? "").trim();
    const reqSsn = ssn.trim();
    const reqEmail = email.trim();
    if (!storedSsn && !storedEmail) {
      return { status: PASSWORD_RECOVERY_RESULT.PW_NOT_MATCH };
    }
    if ((storedSsn && reqSsn !== storedSsn) || (storedEmail && reqEmail.toLowerCase() !== storedEmail.toLowerCase())) {
      return { status: PASSWORD_RECOVERY_RESULT.PW_NOT_MATCH };
    }

    const tempPw = randomBytes(RECOVERY_TEMP_PASSWORD_RANDOM_BYTES).toString("hex");
    const update = this.db
      .prepare("UPDATE accounts SET password_hash = ? WHERE id = ? AND password_hash = ?")
      .run(hashPassword(tempPw, this.passwordHashCost), acc.id, acc.password_hash);
    if (update.changes !== 1) return { status: PASSWORD_RECOVERY_RESULT.FAILED };
    return { status: PASSWORD_RECOVERY_RESULT.OK, accountId: acc.id, username: acc.username, password: tempPw };
  }

  consumeItemByItemId(charSn: number, itemId: number, qty = 1): boolean {
    const need = Math.max(1, Math.trunc(qty));
    const nowMs = Date.now();
    const tx = this.db.transaction(() => {
      const rows = this.db
        .query<InventoryRow, [number, number, number]>(
          "SELECT * FROM inventory WHERE char_sn = ? AND item_id = ? AND qty > 0 AND (expires_at_ms = 0 OR expires_at_ms > ?) ORDER BY sn ASC",
        )
        .all(charSn, itemId, nowMs);
      const totalAvail = rows.reduce((sum, r) => sum + r.qty, 0);
      if (rows.length === 0 || totalAvail < need) return false;
      let rem = need;
      for (const row of rows) {
        if (rem <= 0) break;
        if (row.qty > rem) {
          this.db.prepare("UPDATE inventory SET qty = qty - ? WHERE sn = ?").run(rem, row.sn);
          rem = 0;
        } else {
          this.db.prepare("DELETE FROM inventory WHERE sn = ?").run(row.sn);
          rem -= row.qty;
        }
      }
      return rem === 0;
    });
    return tx();
  }

  consumeSpeakerItem(charSn: number, speakerType: number): boolean {
    // 此處的 speaker_type 範圍與客戶端一致：CA.exe `sub_4A3E36` 第 51 行為 `(unsigned)(speaker_type - 1) <= 4`，
    // 即 1..5 會在消耗指定大聲公之後，再消耗一個基礎大聲公（part_slot 0）。原先寫成 1..4，使類型 5 的道具數與客戶端不同步。
    const nowMs = Date.now();
    const tx = this.db.transaction(() => {
      const decRow = (row: InventoryRow) => {
        if (row.qty > 1) {
          this.db.prepare("UPDATE inventory SET qty = qty - 1 WHERE sn = ?").run(row.sn);
        } else {
          this.db.prepare("DELETE FROM inventory WHERE sn = ?").run(row.sn);
        }
      };
      const typed = this.db
        .query<InventoryRow, [number, number, number]>(
          `SELECT inv.* FROM inventory inv
           JOIN shop_catalog sc ON sc.item_id = inv.item_id
           WHERE inv.char_sn = ? AND inv.qty > 0 AND (inv.expires_at_ms = 0 OR inv.expires_at_ms > ?) AND sc.slot_type = 15 AND sc.part_slot = ?
           ORDER BY inv.sn ASC LIMIT 1`,
        )
        .get(charSn, nowMs, speakerType);
      if (typed) {
        decRow(typed);
        if (speakerType >= 1 && speakerType <= MAX_SPEAKER_TYPE_WITH_BASE_TOKEN) {
          const baseSpeaker = this.db
            .query<InventoryRow, [number, number]>(
              `SELECT inv.* FROM inventory inv
               JOIN shop_catalog sc ON sc.item_id = inv.item_id
               WHERE inv.char_sn = ? AND inv.qty > 0 AND (inv.expires_at_ms = 0 OR inv.expires_at_ms > ?) AND sc.slot_type = 15 AND sc.part_slot = 0
               ORDER BY inv.sn ASC LIMIT 1`,
            )
            .get(charSn, nowMs);
          if (baseSpeaker) decRow(baseSpeaker);
        }
        return true;
      }
      // Never guess that an unrelated shared item (historically hard-coded as 3001) is a
      // speaker token. Only a catalog entry explicitly classified as slot_type=15 can authorize it.
      return false;
    });
    return tx();
  }
}
