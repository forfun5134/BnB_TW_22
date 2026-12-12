/**
 * Native shop tab placement, ported from the client's own shop-item builders.
 *
 * The client does not read a tab from the S2C 193 record. It derives the tab itself from the record's item kind
 * (`+20`, the ItemAttr kind 0..130), the sale flags (`+296`) and the item template (`paramA` at template `+56`,
 * `paramB` at template `+68`):
 *
 *   - `CA.exe.c` `sub_588733` (L351306) sets the top tab (`+308`):
 *       flags bit0 -> 1; flags 0x4|0x8|0x20 -> 6 (hidden); kind -> 0..4 by the switch below; anything else -> unset.
 *   - `CA.exe.c` `sub_588833` (L351380) sets the sub tab (`+320`) and returns whether the item is displayed.
 *       sub 255 (unset) or a `0` return means the item is not drawn.
 *   - `CA.exe.c` `sub_593CA5` (L362258) skips top 6 and sub 255 when it builds the visible lists.
 *
 * Shop top tab labels as drawn (screenshots): 特殊 / 項目 / 販賣 / 角色 / 櫥窗佈置 for top 0..4 in that order.
 * Verified on screen: top 1 = 項目 (kind 2 under 超值優惠), top 3 = 角色 (kind 14 under 水球). Top 2 (販賣) and
 * top 0 (特殊) are not confirmed on screen. Sub tab names: top 1 -> `Item00..02` (超值優惠 / 功能 / 其它);
 * top 3 -> `Character00..06` (水球 / 頭部 / 服飾 / 整容 / 裝飾品 / 特殊效果 / 表情); top 4 -> `Set00..04`.
 * `SubMyItem00..04` in Fx.idd (超值優惠 / 道具欄 / 角色 / 情緒表情 / 櫥窗佈置) is NOT the shop tab bar; do not use it.
 *
 * `paramA` and `paramB` are the template values the server sends for the item (`toUserItemTemplate`). Every
 * placement below is a function of (kind, flags, paramA, paramB) and nothing else, so the server can predict what
 * the client will draw.
 */

export interface ShopPlacementTemplate {
  paramA: number;
  paramB: number;
}

export interface ShopPlacement {
  top: number;
  sub: number;
}

const UNSET = 255;
const SALE_FLAG_CATEGORY1 = 0x1; // `sub_588733` LABEL_2: forces top tab 1 (項目 / 道具欄)
const SALE_FLAG_HIDDEN = 0x4 | 0x8 | 0x20; // `sub_588733` LABEL_12: top tab 6 (hidden)

/** `sub_588733` kind switch -> top tab. */
function topTabForKind(kind: number): number | null {
  switch (kind) {
    case 1:
    case 2:
    case 9:
    case 15:
    case 16:
    case 17:
    case 27:
    case 31:
    case 32:
    case 33:
    case 35:
    case 36:
    case 37:
    case 38:
    case 100:
      return 1;
    case 3:
    case 12:
    case 14:
    case 19:
    case 20:
      return 3;
    case 4:
    case 5:
    case 6:
    case 10:
    case 18:
    case 28:
    case 29:
      return 4;
    case 11:
    case 21:
    case 22:
    case 23:
    case 24:
    case 25:
    case 26:
      return 2;
    case 13:
      return 6;
    case 34:
      return 0;
    default:
      return null;
  }
}

/** `sub_588733`: top tab from kind and sale flags. `null` = the client leaves the top tab unset. */
export function nativeTopTab(kind: number, saleFlags: number): number | null {
  if ((saleFlags & SALE_FLAG_CATEGORY1) !== 0) return 1;
  if ((saleFlags & SALE_FLAG_HIDDEN) !== 0) return 6;
  return topTabForKind(kind);
}

/**
 * `sub_588833`: sub tab for a given top tab, or `null` when the client does not draw the item (`return 0`) or
 * leaves the sub tab unset (255).
 */
export function nativeSubTab(
  top: number,
  kind: number,
  saleFlags: number,
  tpl: ShopPlacementTemplate,
): number | null {
  const sub = subTabRaw(top, kind, saleFlags, tpl);
  if (sub === null || sub === UNSET) return null;
  return sub;
}

function subTabRaw(
  top: number,
  kind: number,
  saleFlags: number,
  tpl: ShopPlacementTemplate,
): number | null {
  switch (top) {
    case 0: {
      // LABEL_8: template paramA decides; other paramA values are drawn with the sub tab left unset.
      if (tpl.paramA === 0) return 3; // LABEL_25
      if (tpl.paramA === 1) return 4; // LABEL_83
      return UNSET;
    }
    case 1: {
      // 道具欄 (項目): Item00 超值優惠 / Item01 功能 / Item02 其它, or the flag fallback.
      if (kind > 27) {
        if (kind > 36) {
          if (kind === 37 || kind === 38) return 2;
          if (kind === 100) return 2;
          return fallbackCategory1(saleFlags);
        }
        if (kind === 36) return 0;
        if (kind === 31) return 2;
        if (kind <= 31) return fallbackCategory1(saleFlags); // 28, 29, 30
        if (kind <= 33) return 0; // 32, 33
        if (kind === 35) return 2;
        return fallbackCategory1(saleFlags); // 34
      }
      if (kind === 27) return 2;
      if (kind === 1) return 1;
      if (kind === 2 || kind === 9 || kind === 16) return 0;
      if (kind === 13) return UNSET; // drawn, but the sub tab stays unset (hidden)
      if (kind === 15 || kind === 17) return 2;
      return fallbackCategory1(saleFlags);
    }
    case 2: {
      // 角色: Character00..06
      if (kind === 11 || kind === 23) return 1;
      if (kind === 21) return 2;
      if (kind === 22) return 3;
      if (kind === 24 || kind === 25) return 4;
      if (kind === 26) return 0;
      return null; // `return 0`
    }
    case 3: {
      // 情緒表情
      if (kind === 3) return 6; // `goto LABEL_28`
      if (kind === 12) {
        const n3 = tpl.paramB;
        if (n3 === 0 || n3 === 1) return 1;
        if (n3 === 3 || n3 === 4) return 4;
        return 5;
      }
      if (kind === 14) return 0;
      if (kind === 19) {
        switch (tpl.paramB) {
          case 1:
          case 5:
            return 3;
          case 2:
          case 10:
            return 2;
          case 3:
            return 4;
          case 4:
          case 6:
          case 11:
            return 1;
          default:
            return 5;
        }
      }
      return 5; // kind 20
    }
    case 4: {
      // 櫥窗佈置: Set00..04
      if (kind === 4) return 6;
      if (kind <= 4) return null;
      if (kind <= 6) return 4;
      if (kind === 10) {
        switch (tpl.paramB) {
          case 1:
            return 0;
          case 4:
            return 1;
          case 7:
            return 3;
          case 6:
            return 2;
          default:
            return UNSET; // drawn with the sub tab unset
        }
      }
      if (kind === 18) return 5;
      if (kind === 28 || kind === 29) return 4;
      return null;
    }
    default:
      return null; // top 5 and top 6 (`n28 != 28` -> return 0; top 6 leaves the sub tab unset)
  }
}

/** `sub_588833` LABEL_79: an unmatched category-1 kind is drawn only when flags bit0 is set. */
function fallbackCategory1(saleFlags: number): number | null {
  return (saleFlags & SALE_FLAG_CATEGORY1) !== 0 ? 0 : null;
}

/**
 * Full native placement, or `null` when the client never draws this record. Mirrors what the client does with the
 * record (`sub_588ED2` -> `sub_5891E4` -> `sub_588733` / `sub_588833` -> `sub_593CA5`).
 */
export function nativeShopPlacement(
  kind: number,
  saleFlags: number,
  tpl: ShopPlacementTemplate,
): ShopPlacement | null {
  const top = nativeTopTab(kind, saleFlags);
  if (top === null || top === 6) return null;
  const sub = nativeSubTab(top, kind, saleFlags, tpl);
  if (sub === null) return null;
  return { top, sub };
}
