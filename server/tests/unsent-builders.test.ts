import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

// Every exported `buildS2C*` packet builder that no production code calls is listed here with its disposition.
// The test fails when a builder becomes unused without a recorded disposition, or when a recorded entry is sent again.
// Dispositions are evidence-based: see server/docs/OPEN_ITEMS.md section 9. Do not add a builder to production code just to
// clear this list without client-side evidence of the trigger (an unexpected S2C can desync the real CA.exe).

type Category = "tw-disabled" | "not-owned-by-server" | "no-op-by-spec" | "unverified-trigger";

const DISPOSITIONS: Record<string, { category: Category; reason: string }> = {
  // TW build disables these paths (spec: ladder `feat 32=false`, UserMarket disabled, Nexon Club consumed without reply).
  buildS2C118LadderWait: { category: "tw-disabled", reason: "天梯排隊：TW 天梯停用（feat 32=false），伺服器無排隊狀態" },
  buildS2C119LadderCancel: { category: "tw-disabled", reason: "天梯排隊取消：同上" },
  buildS2C278UmExpiredNotice: { category: "tw-disabled", reason: "UserMarket：台版停用" },
  buildS2C279UmSoldNotice: { category: "tw-disabled", reason: "UserMarket：台版停用" },
  buildS2C213NxClubChange: { category: "tw-disabled", reason: "Nexon Club：C2S 284/322 消耗且不回應，無已驗證的發送條件" },
  buildS2C286NexonClubPrompt: { category: "tw-disabled", reason: "Nexon Club 提示：同上" },
  buildS2C287NexonClubDlg: { category: "tw-disabled", reason: "Nexon Club 對話框：同上" },
  buildS2C72InteractionInvite: { category: "tw-disabled", reason: "玩家互動邀請：規格標示台版未使用" },

  // World state the server does not own. PROJECT_AUDIT C.3: client-reported progress is not server-authoritative.
  buildS2C167BonusStage: { category: "not-owned-by-server", reason: "獎勵關卡觸發：關卡進度由客戶端回報，伺服器不擁有關卡狀態" },
  buildS2C168TimingSync: { category: "not-owned-by-server", reason: "延遲凍結通知：場內時序由客戶端推進" },
  buildS2C169BatchMove: { category: "not-owned-by-server", reason: "批次移動物件：場內物件位置由客戶端回報，非伺服器權威" },
  buildS2C173RleTileUpdate: { category: "not-owned-by-server", reason: "RLE 圖格更新：地圖格狀態由客戶端持有，非伺服器權威" },
  buildS2C174GameWordValue: { category: "not-owned-by-server", reason: "遊戲內數值（u16）：來源為客戶端遊戲狀態" },
  buildS2C181SpawnItem: { category: "not-owned-by-server", reason: "場內放置既有道具：道具生成由伺服器以 S2C 180 承載" },
  buildS2C205DynMapInfo: { category: "not-owned-by-server", reason: "動態地圖資料（fxdynmapinfo.ssd）：伺服器不提供此資產，無權威來源" },
  buildS2C206StageClearScriptSync: { category: "not-owned-by-server", reason: "關卡／怪物腳本：伺服器不執行關卡腳本，僅驗證範圍" },
  buildS2C190BadNetworkWarn: { category: "not-owned-by-server", reason: "網路不良警示：伺服器無法判定客戶端網路狀態" },

  // Spec explicitly says this opcode is ignored / NOP on the client.
  buildS2C249ChatNop: { category: "no-op-by-spec", reason: "規格：忽略 / NOP，不需送出" },

  // Client handler exists, but no server trigger is established by the spec or decompilation. Do not send blind:
  // an unexpected S2C can desync the real CA.exe.
  buildS2C14PingReply: { category: "unverified-trigger", reason: "心跳 Ping 回應（規格）；伺服器回應 C2S 14 使用 S2C 18，S2C 14 的主動發送條件未證實" },
  buildS2C15GuildUserOnly: { category: "unverified-trigger", reason: "GuildUserOnly 警告對話框（0 bytes）：觸發條件未證實" },
  buildS2C22ChannelNotice: { category: "unverified-trigger", reason: "密語／廣播結果（kind 0/1）：密語錯誤目前以 S2C 49 回應，本封包觸發未證實" },
  buildS2C27EventFlagNotice: { category: "unverified-trigger", reason: "活動旗標通知：無對應活動系統，觸發未證實" },
  buildS2C28ChatPopupNotice: { category: "unverified-trigger", reason: "聊天彈窗通知：觸發未證實" },
  buildS2C31ChatEventList: { category: "unverified-trigger", reason: "聊天活動列表：觸發未證實" },
  buildS2C52ServerParamSync: { category: "unverified-trigger", reason: "伺服器參數同步：觸發與欄位語意未證實" },
  buildS2C57EventSchedule: { category: "unverified-trigger", reason: "網咖／活動時程表（14 * u32）：無此設定來源，觸發未證實" },
  buildS2C59LoginAlert: { category: "unverified-trigger", reason: "登入提示（code, msg）：觸發未證實" },
  buildS2C60ConfigKvSync: { category: "unverified-trigger", reason: "設定 KV 同步：來源與觸發未證實" },
  buildS2C63DefaultItemTable: { category: "unverified-trigger", reason: "商城預設道具表：UI 頁面資料，觸發未證實" },
  buildS2C67RoomEnterCancel: { category: "unverified-trigger", reason: "取消或無法進入房間（0 bytes）：伺服器目前以其他錯誤路徑處理，本封包觸發未證實" },
  buildS2C75UserRefreshTrigger: { category: "unverified-trigger", reason: "觸發客戶端 CUser 刷新並回送 C2S 9/83：伺服器需要刷新的時機未證實" },
  buildS2C76ChannelVersionCheck: { category: "unverified-trigger", reason: "頻道版本檢查（channel2 ssd）：觸發未證實；版本相符路徑需帶 u8 flag（已由 matchedFlag 支援）" },
  buildS2C78PresetNameList: { category: "unverified-trigger", reason: "預設名稱列表：觸發未證實" },
  buildS2C87GuildTeamScores: { category: "unverified-trigger", reason: "公會戰隊伍積分（CPrepareStageGuild）：未確認積分來源，觸發未證實" },
  buildS2C89VipPassHours: { category: "unverified-trigger", reason: "單一 slot 的 VIP 時數更新：VIP 時數已由 S2C 19 欄位承載，本封包觸發未證實" },
  buildS2C123StageSlotFlags: { category: "unverified-trigger", reason: "場內 slot 旗標表：觸發未證實" },
  buildS2C124StartRestriction: { category: "unverified-trigger", reason: "開局資格錯誤（InvalidRoomMaster / InvalidGachapon / InvalidTMItem）：伺服器只檢查 S2C 117 與 S2C 112，gachapon／TM 資格規則未定義，見 OPEN_ITEMS 9" },
  buildS2C131Event2004Notice: { category: "unverified-trigger", reason: "Event2004 通知：觸發未證實" },
  buildS2C133SessionSlotPairs: { category: "unverified-trigger", reason: "8 組 session slot 配對：伺服器以既有封包同步，本封包觸發未證實" },
  buildS2C134SessionState: { category: "unverified-trigger", reason: "session 狀態（u8）：觸發未證實" },
  buildS2C186PermPair: { category: "unverified-trigger", reason: "權限 ID 同步（perm_a, perm_b）：GM 權限已由 S2C 4 / 19 / 50 送出，本封包觸發未證實" },
  buildS2C187SessionSlotActive: { category: "unverified-trigger", reason: "session slot 啟用（u8）：觸發未證實" },
  buildS2C188ItemStatTable: { category: "unverified-trigger", reason: "道具狀態表：伺服器以 S2C 194 同步背包，本表觸發未證實" },
  buildS2C196CharEquipLookup: { category: "unverified-trigger", reason: "角色／裝備同步表：觸發未證實" },
  buildS2C201ShopPopupNotice: { category: "unverified-trigger", reason: "商城彈窗提示（op, a, b）：商城結果目前以 S2C 198 status 表達，op 語意未證實" },
  buildS2C202ShopMyPageStatus: { category: "unverified-trigger", reason: "商城我的頁面狀態：UI 頁面資料，觸發未證實" },
  buildS2C215RemoveCartItem: { category: "unverified-trigger", reason: "待結帳購物車移除：伺服器採單次結帳（C2S 288），未見待結帳購物車狀態" },
  buildS2C226ZzangNotice: { category: "unverified-trigger", reason: "聊天公告（zzang）：觸發未證實" },
  buildS2C227ZzangError: { category: "unverified-trigger", reason: "聊天錯誤（zzang）：觸發未證實" },
  buildS2C228ChatNotice: { category: "unverified-trigger", reason: "聊天公告：觸發未證實。同一構造器亦服務 S2C 229、230（CHAT_NOTICE_229/230），三者皆無生產呼叫" },
  buildS2C232PermPair: { category: "unverified-trigger", reason: "權限 ID 同步（另一路徑）：觸發未證實" },
  buildS2C233SchoolZzangNotice: { category: "unverified-trigger", reason: "學校公告：觸發未證實" },
  buildS2C234ChatStatus234: { category: "unverified-trigger", reason: "聊天狀態（nick, status）：觸發未證實" },
  buildS2C239LobbyClearList: { category: "unverified-trigger", reason: "清空／離開大廳（0 bytes）：未見需要本封包的狀態變化，觸發未證實" },
  buildS2C253CoupleStatus: { category: "unverified-trigger", reason: "單一 slot 的情侶狀態：情侶系統以 S2C 250 同步，本封包觸發未證實" },
  buildS2C262ShopExtraList: { category: "unverified-trigger", reason: "商城額外列表：UI 頁面資料，觸發未證實" },
  buildS2C268StageTripleStatList: { category: "unverified-trigger", reason: "道具券清單更新（CCouponSlotList）：商城道具券回應以 S2C 204／194 表達，本清單觸發未證實" },
  buildS2C288ToggleItemUnlimited: { category: "unverified-trigger", reason: "CChatStage 處理器 ToggleItemUnlimited（規格 288 列）：伺服器發送條件未證實" },
};

const ALLOWED: ReadonlySet<Category> = new Set<Category>([
  "tw-disabled",
  "not-owned-by-server",
  "no-op-by-spec",
  "unverified-trigger",
]);

function walkTs(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...walkTs(full));
    else if (full.endsWith(".ts")) out.push(full);
  }
  return out;
}

describe("unsent S2C builders have a recorded disposition", () => {
  const srcRoot = join(import.meta.dir, "..", "src");
  const files = walkTs(srcRoot);
  const sources = new Map(files.map((f) => [f, readFileSync(f, "utf8")]));
  const definitions = new Set<string>();
  for (const text of sources.values()) {
    for (const m of text.matchAll(/export function (buildS2C\w+)\(/g)) definitions.add(m[1]!);
  }

  test("every exported buildS2C* builder is either called from production code or recorded here", () => {
    const unsent: string[] = [];
    for (const name of definitions) {
      let occurrences = 0;
      for (const text of sources.values()) {
        occurrences += [...text.matchAll(new RegExp(`\\b${name}\\b`, "g"))].length;
      }
      if (occurrences <= 1) unsent.push(name);
    }
    expect([...unsent].sort()).toEqual(Object.keys(DISPOSITIONS).sort());
  });

  test("every recorded disposition has an allowed category and a non-empty reason", () => {
    for (const [name, entry] of Object.entries(DISPOSITIONS)) {
      expect(ALLOWED.has(entry.category), name).toBe(true);
      expect(entry.reason.trim().length, name).toBeGreaterThan(0);
    }
  });

  test("a recorded builder is really absent from production code (not merely renamed)", () => {
    for (const name of Object.keys(DISPOSITIONS)) {
      expect(definitions.has(name), name).toBe(true);
    }
  });
});
