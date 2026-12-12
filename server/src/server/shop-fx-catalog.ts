import type { FxGameData } from "../protocol/fxidx.ts";
import type { GameStore, ShopCatalogRow } from "../db/store.ts";

/**
 * Every game item from the client's own `Attr/ItemAttr` table (Fx.idd, 131 entries) is listed in the shop.
 *
 * Items whose asset is missing from Fx.idx (kind 34..44, `EventItem*`: neither name1 nor name2 exists) are not
 * listed, because the client cannot draw them.
 *
 * ID space: `item_id = FX_SHOP_ID_BASE + kind`, where `kind` is the ItemAttr item kind (0..130; CoinGold = 60,
 * ItemNeedle_Bazzi = 103, Basket00 = 130). The base sits above the hand-written seed ids (1001..3001) and the
 * e2e fixtures (9999) so the two sets never collide.
 *
 * Unverified / operator-owned values:
 * - `price_lucci` is a uniform value (`FX_SHOP_DEFAULT_PRICE_LUCCI`, chosen by the operator) because no price list
 *   exists in the client resources; change it per item through the admin shop API.
 * - `slot_type` (shop tab) is 1 for `category === 1` items (quick-slot consumables, client kind 2) and 2 for all
 *   other categories (client kind 15). The category-to-tab mapping is the server's choice, not a client-verified one.
 */
export const FX_SHOP_ID_BASE = 20000;
export const FX_SHOP_DEFAULT_PRICE_LUCCI = 100;
/** Price written by the earlier placeholder build. Rows still at this value are re-priced to the current default. */
export const FX_SHOP_LEGACY_PLACEHOLDER_PRICE_LUCCI = 1000;
export const FX_SHOP_DEFAULT_QTY = 1;

/** Fx asset name (`name2`, e.g. `Item/Bomb`) per shop item id. Filled by `ensureFxShopCatalog`. */
const fxShopAssetNames = new Map<number, string>();
/** ItemAttr kind per shop item id (the kind the client uses to place the item in its tabs). */
const fxShopKinds = new Map<number, number>();

export interface FxShopRow {
  kind: number;
  row: ShopCatalogRow;
  assetName: string;
}

/**
 * Display name = the Fx asset short name (e.g. `Item/Fire` -> `Fire`), the operator's choice (round 69).
 * No Chinese item-name table exists in the client resources (OPEN_ITEMS 21.2), so the English asset name is shown.
 */
export function fxShopDisplayName(assetName: string): string {
  return legacyAssetDisplayName(assetName);
}

/** Placeholder written by round 67 (`Item #<kind>`). Rows still carrying it are renamed to `fxShopDisplayName`. */
function placeholderKindName(kind: number): string {
  return `Item #${kind}`;
}

function legacyAssetDisplayName(assetName: string): string {
  return assetName.replace(/^(Item|Icon)\//, "");
}

/**
 * Builds one shop row per ItemAttr entry whose asset exists in Fx.idx. Entries without a resolvable asset are
 * skipped and returned in `skipped` so the caller can report them.
 */
export function buildFxShopRows(fx: FxGameData): { rows: FxShopRow[]; skipped: number[] } {
  const rows: FxShopRow[] = [];
  const skipped: number[] = [];
  for (const it of fx.items) {
    if (!fx.entries.has(it.name2)) {
      skipped.push(it.kind);
      continue;
    }
    rows.push({
      kind: it.kind,
      assetName: it.name2,
      row: {
        item_id: FX_SHOP_ID_BASE + it.kind,
        name: fxShopDisplayName(it.name2),
        slot_type: it.category === 1 ? 1 : 2,
        part_slot: 0,
        price_lucci: FX_SHOP_DEFAULT_PRICE_LUCCI,
        price_cash: 0,
        period_days: 30,
        qty: FX_SHOP_DEFAULT_QTY,
      },
    });
  }
  return { rows, skipped };
}

/**
 * Lists every ItemAttr item in the shop. Missing rows are inserted. Existing rows are kept so operator edits
 * (name, tab, price other than the legacy placeholder) survive restarts; a row still at the legacy placeholder
 * price is re-priced to `FX_SHOP_DEFAULT_PRICE_LUCCI`. Returns the inserted and re-priced counts.
 */
export function ensureFxShopCatalog(
  store: GameStore,
  fx: FxGameData,
): { inserted: number; repriced: number; skipped: number[] } {
  const { rows, skipped } = buildFxShopRows(fx);
  let inserted = 0;
  let repriced = 0;
  for (const { row, assetName, kind } of rows) {
    fxShopAssetNames.set(row.item_id, assetName);
    fxShopKinds.set(row.item_id, kind);
    const existing = store.getShopItem(row.item_id);
    if (!existing) {
      store.upsertShopItem(row);
      inserted++;
      continue;
    }
    const next = { ...existing };
    let changed = false;
    if (existing.price_lucci === FX_SHOP_LEGACY_PLACEHOLDER_PRICE_LUCCI && existing.price_lucci !== row.price_lucci) {
      next.price_lucci = row.price_lucci;
      changed = true;
      repriced++;
    }
    // Round-67 rows carry `Item #<kind>`; an operator rename is kept, only the auto name is replaced.
    if (
      (existing.name === placeholderKindName(kind) || existing.name === legacyAssetDisplayName(assetName)) &&
      existing.name !== row.name
    ) {
      next.name = row.name;
      changed = true;
    }
    if (changed) store.upsertShopItem(next);
  }
  return { inserted, repriced, skipped };
}

/** Fx asset name for a shop item generated from ItemAttr, or undefined for seed/fixture ids. */
export function fxShopAssetNameFor(itemId: number): string | undefined {
  return fxShopAssetNames.get(itemId);
}

/** ItemAttr kind for a shop item generated from ItemAttr, or undefined for seed/fixture ids. */
export function fxShopKindFor(itemId: number): number | undefined {
  return fxShopKinds.get(itemId);
}
