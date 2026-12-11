import type { Database } from "bun:sqlite";

interface SchemaMigration {
  table: string;
  column: string;
  declaration: string;
}

const SCHEMA_MIGRATIONS: readonly SchemaMigration[] = [
  { table: "accounts", column: "muted_until", declaration: "INTEGER NOT NULL DEFAULT 0" },
  { table: "guilds", column: "notice", declaration: "TEXT NOT NULL DEFAULT ''" },
  // char_id of the character that wrote the notice; '' for operator-written or pre-migration notices.
  { table: "guilds", column: "notice_author_char_id", declaration: "TEXT NOT NULL DEFAULT ''" },
  // Operator-marked rare prize: a win announces through S2C 58. Default 0 keeps existing pools silent.
  { table: "reward_pool_items", column: "rare", declaration: "INTEGER NOT NULL DEFAULT 0" },
  { table: "characters", column: "intro", declaration: "TEXT NOT NULL DEFAULT ''" },
  { table: "characters", column: "real_name", declaration: "TEXT NOT NULL DEFAULT ''" },
  { table: "characters", column: "profile_comment", declaration: "TEXT NOT NULL DEFAULT ''" },
  { table: "characters", column: "profile_public", declaration: "INTEGER NOT NULL DEFAULT 1" },
  { table: "couples", column: "message", declaration: "TEXT NOT NULL DEFAULT ''" },
  { table: "couples", column: "bio", declaration: "TEXT NOT NULL DEFAULT ''" },
  { table: "accounts", column: "ssn", declaration: "TEXT NOT NULL DEFAULT ''" },
  { table: "accounts", column: "email", declaration: "TEXT NOT NULL DEFAULT ''" },
];

function ensureColumn(db: Database, migration: SchemaMigration): void {
  const columns = db.query<{ name: string }, []>(`PRAGMA table_info("${migration.table}")`).all();
  if (columns.some((column) => column.name === migration.column)) return;

  // These identifiers/declarations are compile-time migration constants, never user input.
  db.exec(
    `ALTER TABLE "${migration.table}" ADD COLUMN "${migration.column}" ${migration.declaration}`,
  );
}

export function initSchema(db: Database): void {
  // These connection/database pragmas must be applied outside the DDL transaction.
  db.exec(`PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;`);

  // Keep table creation and column upgrades atomic: a failed migration must not leave a
  // partially created schema that appears initialized on the next startup.
  db.transaction(() => {
    db.exec(`
    CREATE TABLE IF NOT EXISTS accounts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      banned_until INTEGER NOT NULL DEFAULT 0,
      muted_until INTEGER NOT NULL DEFAULT 0,
      pcbang INTEGER NOT NULL DEFAULT 0,
      cash INTEGER NOT NULL DEFAULT 10000,
      auth_flag INTEGER NOT NULL DEFAULT 1,
      ssn TEXT NOT NULL DEFAULT '',
      email TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS guilds (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE,
      icon_ver INTEGER NOT NULL DEFAULT 1,
      icon_blob BLOB,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS characters (
      sn INTEGER PRIMARY KEY AUTOINCREMENT,
      account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      slot INTEGER NOT NULL DEFAULT 0,
      char_id TEXT NOT NULL UNIQUE,
      nick TEXT NOT NULL,
      gender INTEGER NOT NULL DEFAULT 0,
      char_type INTEGER NOT NULL DEFAULT 1,
      char_color INTEGER NOT NULL DEFAULT 1,
      lucci INTEGER NOT NULL DEFAULT 100000,
      exp INTEGER NOT NULL DEFAULT 0,
      level INTEGER NOT NULL DEFAULT 1,
      rank_flag INTEGER NOT NULL DEFAULT 0,
      wins INTEGER NOT NULL DEFAULT 0,
      draws INTEGER NOT NULL DEFAULT 0,
      losses INTEGER NOT NULL DEFAULT 0,
      guild_id INTEGER REFERENCES guilds(id) ON DELETE SET NULL,
      equip_1 INTEGER NOT NULL DEFAULT 0,
      equip_2 INTEGER NOT NULL DEFAULT 0,
      equip_3 INTEGER NOT NULL DEFAULT 0,
      title TEXT NOT NULL DEFAULT '',
      intro TEXT NOT NULL DEFAULT '',
      real_name TEXT NOT NULL DEFAULT '',
      profile_comment TEXT NOT NULL DEFAULT '',
      profile_public INTEGER NOT NULL DEFAULT 1,
      UNIQUE(account_id, slot)
    );

    CREATE TABLE IF NOT EXISTS inventory (
      sn INTEGER PRIMARY KEY AUTOINCREMENT,
      char_sn INTEGER NOT NULL REFERENCES characters(sn) ON DELETE CASCADE,
      item_id INTEGER NOT NULL,
      slot_type INTEGER NOT NULL DEFAULT 0,
      meta TEXT NOT NULL DEFAULT '',
      expires_at_ms INTEGER NOT NULL,
      qty INTEGER NOT NULL DEFAULT 1,
      equipped INTEGER NOT NULL DEFAULT 0,
      part_slot INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS friends (
      char_sn INTEGER NOT NULL REFERENCES characters(sn) ON DELETE CASCADE,
      friend_sn INTEGER NOT NULL REFERENCES characters(sn) ON DELETE CASCADE,
      memo TEXT NOT NULL DEFAULT '',
      PRIMARY KEY (char_sn, friend_sn)
    );

    CREATE TABLE IF NOT EXISTS memos (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      from_id TEXT NOT NULL,
      to_id TEXT NOT NULL,
      body TEXT NOT NULL,
      sent_at INTEGER NOT NULL,
      is_read INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS shop_catalog (
      item_id INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      slot_type INTEGER NOT NULL DEFAULT 0,
      part_slot INTEGER NOT NULL DEFAULT 0,
      price_lucci INTEGER NOT NULL DEFAULT 0,
      price_cash INTEGER NOT NULL DEFAULT 0,
      period_days INTEGER NOT NULL DEFAULT 30,
      qty INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS reward_pool_items (
      pool_name TEXT NOT NULL CHECK (pool_name IN ('gachapon', 'basket')),
      slot INTEGER NOT NULL,
      item_id INTEGER NOT NULL,
      qty INTEGER NOT NULL DEFAULT 1,
      weight INTEGER NOT NULL DEFAULT 1,
      label TEXT NOT NULL DEFAULT '',
      PRIMARY KEY (pool_name, slot)
    );

    CREATE TABLE IF NOT EXISTS item_coupon_rules (
      coupon_item_id INTEGER PRIMARY KEY,
      reward_item_id INTEGER NOT NULL,
      reward_qty INTEGER NOT NULL DEFAULT 1,
      period_days INTEGER NOT NULL DEFAULT 30
    );

    CREATE TABLE IF NOT EXISTS coupons (
      code TEXT PRIMARY KEY,
      reward_item_id INTEGER NOT NULL DEFAULT 0,
      reward_lucci INTEGER NOT NULL DEFAULT 0,
      reward_cash INTEGER NOT NULL DEFAULT 0,
      max_uses INTEGER NOT NULL DEFAULT 1,
      uses INTEGER NOT NULL DEFAULT 0,
      expires_at_ms INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS coupon_claims (
      code TEXT NOT NULL REFERENCES coupons(code) ON DELETE CASCADE,
      account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      claimed_at INTEGER NOT NULL,
      PRIMARY KEY (code, account_id)
    );

    CREATE TABLE IF NOT EXISTS couples (
      char_sn INTEGER PRIMARY KEY REFERENCES characters(sn) ON DELETE CASCADE,
      partner_sn INTEGER NOT NULL REFERENCES characters(sn) ON DELETE CASCADE,
      ring_level INTEGER NOT NULL DEFAULT 1,
      message TEXT NOT NULL DEFAULT '',
      bio TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS match_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      map_id INTEGER NOT NULL,
      mode INTEGER NOT NULL,
      win_team INTEGER NOT NULL,
      duration_ms INTEGER NOT NULL,
      players_json TEXT NOT NULL,
      finished_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS character_quests (
      char_sn INTEGER NOT NULL REFERENCES characters(sn) ON DELETE CASCADE,
      tab INTEGER NOT NULL DEFAULT 0,
      quest_id INTEGER NOT NULL,
      log1 INTEGER NOT NULL DEFAULT 0,
      log2 INTEGER NOT NULL DEFAULT 0,
      log3 INTEGER NOT NULL DEFAULT 0,
      log4 INTEGER NOT NULL DEFAULT 0,
      log5 INTEGER NOT NULL DEFAULT 0,
      log6 INTEGER NOT NULL DEFAULT 0,
      updated_at INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (char_sn, tab, quest_id)
    );

    CREATE TABLE IF NOT EXISTS admin_audit (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      at_ms INTEGER NOT NULL,
      remote_ip TEXT NOT NULL DEFAULT '',
      method TEXT NOT NULL,
      route TEXT NOT NULL,
      status INTEGER NOT NULL,
      target TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS player_reports (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      reporter_char_sn INTEGER NOT NULL REFERENCES characters(sn) ON DELETE CASCADE,
      target_id TEXT NOT NULL,
      action_code INTEGER NOT NULL,
      period_days INTEGER NOT NULL DEFAULT 0,
      reason TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );
    `);
    for (const migration of SCHEMA_MIGRATIONS) ensureColumn(db, migration);
  })();
}
