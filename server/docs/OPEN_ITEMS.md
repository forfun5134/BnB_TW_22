# 未知、疑慮、硬編碼與缺口總表（第十一輪整理）

本表是 `server/docs/PROJECT_AUDIT.md` 各段落的統一索引，只做分類與處置，不重複論證。每一列都標註**處置方式**與**解除條件**。
狀態定義：

- **已實作**：本輪或前幾輪已有程式與測試。
- **已解決（反編譯）**：以 `CA.exe.c` 或 PE 唯讀解析證實。
- **外部證據阻擋**：需要實機、官方伺服器或 Windows 環境才能解決，本地無法取得。
- **平台／協定限制**：現有 Bun 1.4.5 或 wire 格式無法在應用層解決。
- **刻意設計**：有理由不做，理由見列。
- **營運決策**：需要使用者或營運者決定，程式無法替代。

## 1. 本輪（第十一輪）實作與更正

| # | 項目 | 處置 | 證據／測試 |
|---|---|---|---|
| 1.1 | C2S 119 兔子追蹤 ID 上限 512 寫死 | 已實作：`BNB_MAX_UNVERIFIED_RABBIT_IDS_PER_ROOM`（16..4096，預設 512），`RoomManager` 公開欄位由 `app.ts` 注入 | `hardening` 4 pass（含運行中 RoomManager 讀到設定值） |
| 1.2 | 「未在目錄的道具」預設有效天數 30 寫死（禮物券、`/grant`、後台省略天數、商城回應） | 已實作：`BNB_DEFAULT_ITEM_PERIOD_DAYS`（1..3650，預設 30） | `economy-policy` 8 pass（含禮物券與 `grantItemToChar` 實際到期時間） |
| 1.3 | 新角色起始道具 1001 有效 365 天寫死 | 已實作：`BNB_STARTER_ITEM_PERIOD_DAYS`（1..3650，預設 365） | `economy-policy` |
| 1.4 | seed 起始券到期 365 天寫死 | 已實作：`BNB_STARTER_COUPON_EXPIRY_DAYS`（1..3650，預設 365），僅影響新建資料庫 | `economy-policy` |
| 1.5 | 帳號刪除後，`admin_audit.target` 仍保留 username 或 char_id（個資殘留） | 已實作：與帳號 username 或角色 ID 完全相符者改為 `(deleted)`，其餘稽核欄位保留；**後續修正**：稽核列寫於刪除之後，故 `/api/account/delete` 在帳號已不存在時（200、404）記 `(deleted)` | `hardening` `deleting an account replaces admin-audit targets…`：無關帳號的列保留、2 列改為 `(deleted)`；e2e `Admin account deletion…`：200 與 404 列皆為 `(deleted)`，整份稽核 JSON 不含 username（變異：停用新規則 → 1 fail，已還原） |
| 1.6 | 自由文字／JSON 欄位是否都有刪除策略，無人工覆核 | 已實作守門測試：列舉 schema 每個 TEXT／BLOB 欄位，未分類即失敗（新欄位必須審查） | `hardening`：發現 `guilds.notice` 未分類，已補分類 |
| 1.7 | UDP 送出失敗 `ECONNRESET`（Windows）分支沒有測試 | 已實作：抽出 `sendDatagramWithRetry`／`recordUdpError` 為模組函式，6 項假 socket 測試 | `udp` 6 pass。**僅驗證分支邏輯，Windows 實際行為仍未驗證（見 3.1）** |
| 1.8 | **更正**：先前文件寫 `word_923B94 = 0xFFFF`，實際為 `0x0000`（`0xFFFF` 在 `0x923B98`） | 已更正 `PROJECT_AUDIT.md` | 唯讀 PE 解析；反編譯全檔無直接寫入 |
| 1.9 | UDP 未知：`dword_923B90`／`word_923B94` 語意 | 已解決（反編譯）：未設定端點哨兵 `(0.0.0.0, 0)`；`sub_5ECCEF` 將其存入 `this+1884`，與「`+1884 != 0` 表示 relay IP 已知」一致 | `PROJECT_AUDIT.md` UDP B 節 |
| 1.10 | 已記錄的 UDP 數值交叉核對（抽查 5 項：50 ms、500 ms、6000 ms、`1000×relay_mode`、`this+1900` 寫入點） | 5 項與反編譯一致，無需更正。其餘 UDP 數值未逐一重核，列為待查 | `sub_5EC0B6`、`sub_5EC0A2`、`sub_4F2065` 讀取核對 |
| 1.11 | e2e Pass 40 偶發逾時（前幾輪） | **已定位並修正（第十一輪續二）**：測試寫死 item 索引 42，但該索引是否存在取決於房間的地圖與 roomSn（全部 319 張地圖 × 40 個 roomKey 中，只有 3584／12760 組合出現索引 42，約 28%；其中 180 張地圖從未出現）。以 `nextRoomSn=1003` 重現：原測試逾時於 `S2C GAME_ITEM_PICKUP`；修正後通過，對照組 1001 通過。Full Flow 的 `u8(7)` 同類寫死已一併修正。**殘餘**：全檔執行中，哪一個前置測試使 roomSn 變動未定位（房間計數來自共用伺服器） | `server/tests/e2e.test.ts` Full Flow 與 Pass 40；全檔 75/75 |
| 1.12 | Survival 初始命數 3 寫死（`SURVIVAL_DEFAULT_LIVES`，`opcodes.ts`） | 已實作：`BNB_SURVIVAL_DEFAULT_LIVES`（1..99，預設 3）。預設值為伺服器政策，**客戶端來源未驗證**（`CSurvivalComponent` 只讀兩個 u8，未見命數來源） | `hardening` 23 pass（含 admin HTTP 測試） |
| 1.13 | 管理 API `/api/grant` 的背包檢查、扣款、發道具分屬三個呼叫，不在同一 transaction（同步執行下實際無競態，但不符合「同一 transaction 內檢查」的要求） | 已實作：`GameStore.grantCurrencyAndItem`，檢查、扣款與發道具在單一 transaction；滿箱回 409 且不扣款 | `inventory-cap` 1 新測試（滿箱不扣款、有空間兩者皆成功）；`hardening` 1 新 HTTP 測試（409、Lucci 不變）；變異：移除 transaction 內檢查 → 1 fail，已還原 |
| 1.14 | `sub_5EC595` 是否為 `[04]` 發送者（第十一輪查證） | 已排除：3 個直接呼叫點分別位於 `sub_5EC4E0`（狀態 2→3 的遞迴）與 `sub_5EC943`（收包），`sub_5EC595` 本體沒有送出呼叫，只做 peer 狀態驗證與寫入端點 | 反編譯 L443940、L444270、L444290；PE E8/E9 掃描一致 |
| 1.15 | 清理 cutoff 的 `86_400_000`（`store.ts`） | 已修正為既有的 `MS_PER_DAY`（單位換算，不是政策，不外部化） | `hardening` 23 pass |
| 1.16 | 未被呼叫的 `buildS2C*`（58 個）是否遺漏 | 已逐一判定並記於第 9 節；`server/tests/unsent-builders.test.ts` 守門（新增 builder 未判定即失敗）。刪除 2 個從未使用的空 SmartStream 包裝（`buildEmptyShopCatalogSmartStream`、`buildEmptyMultiSvrSmartStream`；對應檔案由其他路徑產生） | `unsent-builders` 3 pass；變異（新增未使用 builder）exit 1，還原後 `cmp` 一致 |
| 1.17 | e2e 併行穩定性 | 第十一輪查證：三個 e2e 檔案併行各 75/75 通過，未觀察到併行造成的額外失敗；其偶發失敗的機制已併入 1.11 | 見 1.11 |
| 1.18 | `PROJECT_AUDIT.md` UDP 段落的 a／d／e／f 待修項（過期引用） | **第十三輪第三回合續：已解決（文件引用過期）**。現行 PROJECT_AUDIT 的 UDP 段落只有 A–D 節與編號 1–23，不存在 a／d／e／f 標記，因此沒有待修清單可對照。先前「已逐項核對」只是 grep 確認文字存在，已撤回（第十三輪）。UDP 的未解項目以 C 節的「未知」與 3.x 列為準。| 重新列舉 PROJECT_AUDIT 的 UDP 標記，確認無 a／d／e／f |
| 1.19 | 公會公告無作者，帳號刪除無法定位（6.10） | 已實作：`guilds.notice_author_char_id`（遷移欄位）；建立公會時記錄建立者角色；帳號刪除時清空由被刪角色撰寫的公告；管理 API 寫入與既有資料不設作者 | `hardening` 新增 2 測試（清除被刪角色公告、保留營運公告與他人公告）；變異（移除清除語句）→ 1 fail，還原 `cmp` 一致 |
| 1.20 | 稽核列的操作者 IP 為完整個資（5.5） | 已實作（選項）：`BNB_ADMIN_AUDIT_IP_MODE=full\|masked`，預設 `full`（與原行為一致）；`masked` 保留 IPv4 `/24`、IPv6 `/48`，無法解析的位址記為空字串 | `audit-ip` 6 pass；`hardening` HTTP 測試（masked 下稽核列為 `127.0.0.0`）；變異（停用遮罩）→ 1 fail，還原 `cmp` 一致 |
| 1.21 | 新 `BNB_*` 設定未文件化 | 已實作守門：src 中每個 `BNB_*` 字面值必須出現在 README 與 `.env.example`。掃描發現 `BNB_ADMIN_AUDIT_IP_MODE` 未文件化，已補 | `env-docs` 3 pass |
| 1.22 | `BNB_*` 整數解析規則不一致：埠號、非負整數、道具 ID、`BNB_KART_FINISH_LAP` 用 `Number()`，接受 `1e3`、`0x10` | 已修正：統一為 `parseDecimalInteger`（只接受十進位，允許前後空白與負號）；與 `resolveBoundedIntEnv` 一致 | `env-bounds` 39 pass；變異（還原舊版）→ 4 fail，還原 `cmp` 一致 |
| 1.23 | 未被測試名稱引用的 `BNB_*` 變數（原 36 個） | 已補參數化覆蓋（`server/tests/env-bounds.test.ts`），現在 125 個字面值全部被測試引用。`BNB_MATCH_INIT_DELAY_MS` 上界已改為匯出的 `MAX_TIMER_DELAY_MS` 並於 `env-bounds` 檢查 | `env-bounds` |
| 1.24 | `FX` 名稱回退（`Item/CoinGold`、`Item/ItemNeedle_Bazzi`）無資產證據（**已更正，第三十六回合**） | **更正**：先前以 CA.exe 子字串搜尋判定「無證據」，該方法不足。客戶端資源索引 `Fx.idx`（以 `parseFxIdxEntries` 解出 3948 個資源鍵）中兩者皆存在：`Item/CoinGold` 為道具 kind 60（LucciGold），`Item/ItemNeedle_Bazzi` 為 kind 103（category 46）。本專案在用的 7 個 Fx 名稱全部為 `Fx.idx` 條目。**殘餘**：箱子 3001／3002 對應哪個資產仍是伺服器的設定（非客戶端證實），`FX_FALLBACK_NAMES` 的 `gachaponBox` 亦同。 | `item-fx-names`（守門：所有使用中的 Fx 名稱必須是 `Fx.idx` 條目） |
| 1.25 | 稀有獎品廣播（S2C 58）為死碼：`drawGachapon` 寫死 `isRare: false` | 已實作：`reward_pool_items.rare`（預設 0，遷移）；`/api/reward-pools` 接受可選 `rare` 布林值；抽中標記項目時回報 `isRare` 並由既有路徑發 S2C 58。**不由道具 ID 推論稀有度**；官方稀有度規則未知，預設全部不播報。管理台載入獎池時保留 `rare`（否則載入後再儲存會把稀有標記清為 0；此回歸已由 `admin-limits` 的 HTTP 往返測試捕捉，變異 1 fail）。第十三輪補上確定性 e2e：單一 `rare=true` 項目、權重 1，以 3001 代幣轉蛋（C2S 307），斷言收到 S2C 255 與 S2C 58（box 3001、prize 2001），非稀有對照不播報，測試結束還原獎池（變異 `isRare: false` → 1 fail，已以 `cmp` 還原）。舊的條件式斷言（魔力籃路徑）仍保留，僅在隨機命中時執行 | `rare-prize`（4 pass，變異 2 fail）；`admin-limits`；e2e `a gachapon prize the operator marks rare…`（1 pass） |
| 1.26 | 管理 API 的寫死上限（grant delta、grant qty、coupon 預設與上限、禁言 percent、`86_400_000`） | 已外部化或具名：`BNB_ADMIN_MAX_GRANT_DELTA`（預設 100000000，1..4294967295）；`DEFAULT_COUPON_DAYS = 90`、`DEFAULT_COUPON_MAX_USES = 100`；數量改用 `MAX_SHOP_ITEM_QTY`；禁言 `percent` 改 `MAX_U8`；天數換算改 `MS_PER_DAY`。`parseFiniteInt` 字串僅接受十進位 | `admin-limits`（7 pass，變異 exit 1） |
| 1.27 | `BNB_*` 字串設定空白值行為不一致（`BIND_HOST`、`DB_PATH`、`GROUP_NAME` 得空字串；`PUBLIC_IP`、`CHANNEL_NAME` 拋錯） | 已統一為 `envText`：空白視同未設定，與 README 表格的內建預設一致 | `env-defaults`（3 pass，變異 1 fail）、`env-bounds` 39 pass |
| 1.28 | gachapon `boxItemId` 隱含預設 3001；`3001`／`3002` 以字面值散落於 `shop.ts`、`context.ts` | 已移除預設值，`boxItemId` 改為必填。`3001`（轉蛋箱）與 `3002`（魔力籃箱）為 `S2C 58` 的**客戶端協定識別碼**，已具名為 `GACHAPON_BOX_ITEM_ID`／`BASKET_BOX_ITEM_ID`（`opcodes.ts`），`shop.ts` 與 `context.ts` 皆引用。**更正前一版說法**：它們與 `BNB_GACHAPON_TOKEN_ITEM_ID`（消耗的代幣，由營運者設定）無關，兩者是不同概念。`3001` 同時是魔力籃的鑰匙幣（`S2C 257`）。殘餘：`3001`／`3002` 的客戶端定義仍只由規格與 CA.exe 位元組推得，未在實機上核對 | `item-fx-names`（4 pass，含常數值與 itemType 19 映射）；全套 `run check` 341 pass（第十二輪最終，`/tmp/r17/check_r18b.log`；第十三輪重跑為 342 pass，見 `/tmp/r18/check_r18c.log`，新增 1 個稀有獎品 e2e；含 e2e 的 C2S 307 轉蛋與 S2C 58 條件斷言） |
| 1.29 | 管理台數字輸入缺 min/max，且等級超過 255 會被伺服器靜默截斷（`setCharacterRank` 的 `Math.min(255, …)`，GM 聊天 `/rank` 亦同） | 已統一：`MAX_CHARACTER_LEVEL = 255`（具名，經驗曲線與 rank 寫入共用）；`/api/rank` 與 `/rank` 超出即拒絕；`rkLevel` 補 `1..255`；道具 ID、售價、Cash 欄位補 `MAX_U32`／`MAX_CASH`；`cDays` 欄位取代寫死的 `days: 90`；`cMax` 補 `1..4294967295`。**殘餘**：`gLucci`、`gCash`（`BNB_ADMIN_MAX_GRANT_DELTA`）與 `cLucci`（`economy.maxLucci`）的上限為執行期設定，頁面無法靜態標示，僅伺服器強制 | `admin-limits`（12 pass；變異 level 上限移除 → 1 fail，已還原 `cmp`） |
| 1.30 | 文件與程式的交叉引用缺乏機械守門（編號重複、引用路徑不存在、引用的 `BNB_*` 變數不在程式中、第 9 節 builder 不存在） | 已實作：`server/tests/docs-consistency.test.ts`（4 pass）。第 3 節 3.5、3.6 編號重複已修正（舊項目順延為 3.7 至 3.16），6.6 交叉引用同步。**限制**：此測試只驗證存在性，不驗證敘述為真 | `docs-consistency` 4 pass；首次執行 32 筆為誤報（`process.env.NAME` 形式），已改比對方式 |
| 1.31 | UDP ladder 回覆的消費端（第十三輪續） | 已解決（反編譯）：客戶端接受的 gamePort+1 回覆為 `00 02`（`sub_5B206F`），伺服器現行行為與之一致，不改。`05 00` 回聲無已找到的消費端，殘餘見 PROJECT_AUDIT C.21 | `PROJECT_AUDIT` UDP C.21 |
| 1.32 | 文件交叉引用缺乏守門（`C.n` 指向 UDP 盤點 C 節、OPEN_ITEMS 內的 `見 N.N`） | 已實作：`server/tests/docs-consistency.test.ts` 新增 2 項測試（共 6 pass）；`C.n` 解析範圍限定於 PROJECT_AUDIT「## UDP 盤點」段落的 C 節（同名 C 節在硬編碼分類中也存在，避免誤判）。首次執行無斷鏈 | `docs-consistency` 6 pass |

| 1.33 | 房間密碼截斷不一致（第十三輪第四回合）：建立與更新房間截為 32 字元，加入房間卻以未截斷的輸入比對，導致超過 32 字元的密碼建房後，正確輸入也無法進房（鎖死） | 已修正：`normalizeRoomPassword` 為建立、更新、加入三處唯一規則，**先截斷再比較**，故只有前 32 字元有效（維持歷史上限，既有 Pass 45 測試鎖定）。**殘餘**：客戶端的實際輸入上限仍未證實（7.19）；建房者若輸入超過 32 字元，之後的字元不具效力 | `server/tests/room-password.test.ts` 4 pass；變異（加入改回未正規化）→ 2 fail，已還原 |
| 1.34 | 管理 API `/api/notice_ids` 靜默截斷（第十三輪第四回合）：超過 1024 筆的 ID 被丟棄、每筆超過 32 字元被截斷，管理者無任何錯誤回應 | 已修正：超限即 400（`MAX_NOTICE_ID_LIST_ENTRIES = 1024`、`MAX_NOTICE_ID_CHARS = 32`，封包建構器與管理 API 共用）；README 已文件化 | `admin-limits` 13 pass（含超限與邊界） |
| 1.35 | 大聲公類型範圍與客戶端不一致（第十三輪第四回合）：伺服器 `consumeSpeakerItem` 僅對 speaker_type 1..4 再扣基礎大聲公，但 CA.exe `sub_4A3E36` 第 51 行為 `(unsigned)(speaker_type - 1) <= 4`，即 1..5 | 已修正：`MAX_SPEAKER_TYPE_WITH_BASE_TOKEN = 5`，附反編譯依據。**未解**：類型 5 的道具目錄是否存在（種子資料只含 slot_type 15 的範例），由營運端決定 | `server/tests/speaker-consume.test.ts` 2 pass；變異（改回 4）→ 2 fail，已還原 |

| 1.36 | 圖格 `row/col` 上限過寬（第十三輪第五回合）：`game.ts` 共 15 行以 64 作為圖格上限，但 TW v22 全部 319 張地圖的 `.bmd` 棋盤為 13 列 × 15 欄（`CBulaComponent` 亦以 13×15 索引），等於接受棋盤外座標並廣播給其他玩家 | 已修正：`TILE_BOARD_ROWS = 13`、`TILE_BOARD_COLS = 15`（由 `.bmd` 解析結果推導）取代所有圖格 `row/col` 檢查。**未改**：`gx/gy`（ELIMINATE 掉落、S2C 81 等）為另一座標系（UDP 中為 10 位元），仍以 64 上限，未證實；`row<32` 的 spawn 同步欄位保留原樣 | `server/tests/board-bounds.test.ts` 3 pass（含 319 張地圖資產核對與 game.ts 回歸守門）；變異（恢復 64）→ 1 fail，已還原。**殘餘**：handler 層級的行為（實際拒絕棋盤外封包）未以對局內封包測試，僅以守門與資產核對覆蓋 |
| 1.37 | 共用字元上限散落於多處（帳號 32、密碼 64、GI token 64、優惠碼 64、獎品標籤 64、頻道名稱／筆數 64、登入探測字串 64），同一概念各寫一份（第十四輪） | 已實作：集中於 `server/src/limits.ts`（具名、註解來源），`store`／`auth`／`admin`／`config` 全部改引用；數值不變 | `server/tests/limits.test.ts`（數值鎖定＋回歸守門：不得回到字面值） |
| 1.38 | 頻道列表「不限制」的等級／階級上限寫死為 250，會擋住 251..255 等級角色（第十四輪） | 已實作：`CHANNEL_NO_LIMIT_MAX = 255`（`server/src/protocol/smartstream.ts`），不小於 `MAX_CHARACTER_LEVEL`。**未證實**：客戶端對 `maxLevel` 的比較語意（`sub_56AB66`／`sub_56AB7C` 與 `sub_5ED2C6` 表格來源）未完全定位，255 為保守選擇 | `server/tests/limits.test.ts`；e2e 同步改為 255 |
| 1.39 | 階段清除圖格（C2S 114）邊界在 `rooms.ts` 為 64，與 `handlers/game.ts` 的 13×15 不一致（第十四輪） | 已實作：改為 `TILE_BOARD_ROWS`／`TILE_BOARD_COLS`；假設此為同一棋盤尺寸（與 319 張地圖一致，推論） | `server/tests/limits.test.ts` 回歸守門 |
| 1.40 | `roomKey = (roomSn * 2654435761) >>> 0` 在 roomSn 超過約 340 萬後超出 2^53，浮點失真（第十四輪，已實測 3500001 舊 2455579536／精確 2455579537） | 已實作：`deriveRoomKey` 以 `Math.imul` 做真 32 位元乘法；常數具名 `ROOM_KEY_HASH_MULTIPLIER`。roomKey 為伺服器本地產生、客戶端回傳，**不是秘密或認證 token** | `server/tests/room-key.test.ts`（BigInt 參考值＋變異：舊寫法 1 fail，已還原） |
| 1.41 | 管理台 HTML 的禁言／封鎖分鐘上限 `5256000` 寫死三處（第十四輪） | 已實作：HTML 由 `MAX_ACCOUNT_RESTRICTION_MINUTES` 產生（原始碼無字面值） | `server/tests/limits.test.ts`（檢查原始碼字面值，而非渲染結果） |
| 1.42 | **交易欄位上限 20 與客戶端容量 4 不一致，會造成封包錯位**（第十四輪，反編譯確認）：`CExchangeStage` 的交易側為 `CStockContainerView`，建構子以 4 建立 `CStockContainer`（`this[6] = 4`）。S2C 128 讀取端 `sub_55D805`：`count > 4` 時清空容器，**且不讀取後續條目**，後續封包錯位。伺服器原允許 20 筆並轉送給夥伴（`social.ts`）。 | 已實作：`EXCHANGE_SIDE_CAPACITY = 4`（`packets/social.ts`）；LOCK_OFFER 超過即 `RESET_ON_ERROR`；`buildS2C128ExchangeContainer` 超過即拋 `RangeError`；`PROTOCOL_SPEC` C2S 100 已更正 | `server/tests/exchange-capacity.test.ts`（容量、往返、拋錯、變異：容量改 20 → 2 fail，已還原） |
| 1.43 | **handler 靜默截斷 wire 數量**（第十四輪）：`ROOM_QUICK_ACCESSORY_SYNC`（C2S 99）原以 `Math.min(u16, 32)` 截斷並忽略尾端，違反「不套用截斷前綴」原則。反編譯 `sub_4B24F6` 以 `(bytes/12)` 寫 `u16`，客戶端無 32 上限（32 為本地上限，未證實）。`SET_LOCAL_CHAR_TYPE`（C2S 那一項）以 `Math.min(u8, 2)` 截斷，2 = 本地角色槽數，客戶端語意未證實。 | 已改（第十五輪續）：`ROOM_QUICK_ACCESSORY_SYNC` 改 `MAX_QUICK_ACCESSORY_ENTRIES = 32`，超界或 `remaining !== cnt*12` 整包拒絕（`lobby.ts`，32 仍為本地上限，客戶端無此上限）。`SET_LOCAL_CHAR_TYPE`（C2S 73）改為 `cnt` 1..`MAX_LOCAL_CHARS_PER_SESSION`（2）且長度精確相符，否則整包拒絕。2 的依據：登入 `cnt` 只接受 1..2（伺服器 `cnt<1\|\|cnt>2`），客戶端 `sub_4BABFF` 送出數量即本地角色數（雙開模型）。 | e2e（50 筆丟棄、32 筆轉送；C2S 73 畸形封包 3 種丟棄）；`check` 驗證 |
| 1.44 | **模組預設與設定層預設不一致**（第十五輪）：`udp.ts` 的 `legacyIpPortRelay !== false` 讓直接呼叫 `startUdpServers` 的預設為開啟，但設定層（`BNB_UDP_LEGACY_IP_PORT_RELAY`）預設為 false，註解也寫「default true」。 | 已改：模組預設改為 opt-in（`=== true`），註解改為 default false。依賴舊格式的測試（`udp.test.ts` 2 處、`protocol.test.ts` 1 處）改為明確傳入 `legacyIpPortRelay: true`。第 2 處的 `[dst_ip][dst_port]` 負向測試（預設應拒絕）維持不變 | `server/tests/udp.test.ts`、`server/tests/protocol.test.ts`（130 pass）；`check` 373 pass |
| 1.45 | **C2S 113 ELIMINATE 掉落區靜默截斷與界外略過**（第十六輪）：以 `Math.min(r.u8(), 64)` 把宣告的 65..255 筆截成前 64 筆並忽略尾端；界外掉落被略過；缺漏的 killer 或 count 位元組被預設為 0。違反第 7.14 節「拒絕，不截斷、不交付部分資料」。 | 已修正：`sub_4E1424` 每格至多寫一筆，掉落上限為 `TILE_BOARD_ROWS × TILE_BOARD_COLS`（195，`MAX_ELIMINATE_DROPS`）。超過上限、count 與剩餘長度不符、界外格、或缺 killer／count 時整包拒絕（死亡上報亦不套用）。線上順序依 `sub_4EE839`（tx, ty, killer=255, count, count×(row, col, kind)）；`sub_4E10A1` 以 `15*n0xC+n0xE` 定址，故 `n0xC` 為列，`sub_4E1424` 寫出的內層變數為列。 | e2e `C2S 113 ELIMINATE drops are all-or-nothing`：195 格原樣回送；5 種畸形封包無 S2C 144。變異（上限改回 64）→ 1 fail，已還原 |
| 1.46 | **GM `/grant` 靜默改寫操作者輸入**（第十六輪）：`qty` 以夾值（`Math.min`、`Math.max`）並以 `or 1` 回退（0 或亂碼變 1、5000 變 999）；`days` 以 `Math.min(3650, …)` 夾值，負值或非數字回退預設；`itemId` 以 `parseInt` 接受 `12abc`。與 `/api/grant` 的 400 不一致，操作者無從察覺。 | 已修正：`parseOperatorDecimal`（只接受十進位數字）；超出範圍或格式錯誤即回傳格式說明且不發放；`days=0` 仍為永久；上下限與 `/api/grant` 共用 `MAX_SHOP_ITEM_QTY`、`MAX_SHOP_PERIOD_DAYS`、`MAX_U32`；README 已補說明。 | e2e `Pass 23`：6 種錯誤輸入各得一次格式說明，數量不變。變異（還原 `shop.ts`）→ 1 fail，已還原 |
| 1.47 | **公會圖示請求對不存在的公會把客戶端版本改寫為 1**（第十六輪）：`reqVer || 1`。客戶端 `sub_59D0D4` 在收到的版本大於快取時會先送 C2S 28（`sub_59B5A2`）再寫入資料，所以原生客戶端會因此多一次往返與一次重複的徽章資料。 | 已修正：未知公會回傳原樣 `reqVer`（內建徽章由公會 ID 決定性產生，版本不需改寫）。C2S 27／28 的 `u32, u16` 與 S2C 33 的比較規則已由 `sub_695670`／`sub_695650` 與 `sub_59D0D4` 證實。 | e2e `GuildIcon fetch for an unknown guild echoes the client's icon version`：ver 0 與 7 各回傳同值；變異（還原 `or 1`）→ 1 fail，已還原 |
| 1.48 | **C2S 105 REPORT_PLAYER 缺欄位時靜默補預設值**：`actionCode` 缺時補 `CHAT_MUTE`（1021）、`periodDays` 缺時補 0、`reason` 缺時補空字串。GM 送出的殘缺封包會直接對目標執行禁言（`isGm && CHAT_MUTE` 分支）。另外 action 任意值（包括 1025 與 1020）都會被寫入檢舉紀錄。 | 已修正：CA.exe `sub_476AD6`（L110886）只寫出 `str target, u16 action, u8 days, str reason` 四欄，action 只會是 1021（CHAT_MUTE）或 1022..1024（ACCOUNT_BAN）。缺欄、多餘位元組或超界 action 皆整包忽略，不補預設，也不中斷 session。 | e2e `REPORT_PLAYER with a missing, extra, or out-of-range field is ignored`：5 種殘缺封包後禁言與紀錄數不變，完整封包後禁言生效且紀錄 +1。變異（還原 `social.ts`）→ 1 fail，已還原 |
| 1.49 | **固定長度 C2S 封包改為整包拒絕（第二十六回合，依使用者決定）**：原本 `remaining >= N ? read : default` 讓缺尾端的封包靜默補預設值。改為只接受原生送出端寫入序列（`sub_57B757` 前的寫入順序）證實的長度，不符即忽略整包，並移除非原生的相容分支（C2S 141 的 reason 形式、143 的舊順序與 `u8, str` 形式、148 的單 byte、135 的 3／12 bytes、130 的第二個 u8、153 的 2 bytes、337 的單字串形式）。涵蓋 C2S 71、89、91、98、109、127、128、130、135、141、143、145、148、153、280、295、298、317、337（共 19 個 opcode，25 處寬鬆讀取）。**第三十回合撤回 C2S 289、299、300、310**：這四個僅有單一送出點的寫入序列證據（`wire_report.txt`），但送出函式歸屬未獨立驗證，先前提交訊息稱「已確認」不成立，故改回寬鬆讀取，列於 10.3(c)。注意：先前文件把炸彈 `delayMs` 歸為 C2S 113，實際為 **C2S 109**（`sub_57B757` 前為 `u16,u8,u8,u16`）。測試同步：GM 337 單字串形式改寫為 `str(cmd).str("")`（伺服器解析不變）；C2S 127 空包補 `u8(0)`（非 kart 房間不讀取，kart 結算以 slot 0 驗證通過）；其餘非原生長度改為原生長度並保留測試意圖。`run check` 376/0。 | **已處理**。未涵蓋者見 10.3。 |
| 1.50 | **寬鬆讀取收緊（第十七回合）**：以下 9 個 opcode 的送出端布局已核對為**單一、無條件**（所有送出點寫入相同、無 `[cond]`），服務器改為「長度不符即整包忽略」：`CLIENT_CHECKSUM_REPORT`（9，`u32`，4 個送出點）、`KEEPALIVE_PING`（14，`u32 u32`；不符時不回 PONG，也不更新 keepalive 時間）、`STAGE_TRANSITION_REQUEST`（37，`u8 u32`，`sub_529AFB` 分支 B 常數 11 與 0）、`CHECK_SSN`（47，`str str`，`sub_493A3F`）、`REQUEST_ONLINE_USER_LIST`（64，`u16`）、`REQUEST_FRIEND_OR_GUILD_LIST`（80，`u16`）、`COUPLE_PAGE_SYNC_ACK`（302，0 bytes）、`SINGLE_SERVER_ENTER_SHOP`（316，`u8`，`sub_529AFB` 分支 A）、`SERVER_PING_ECHO_REPLY`（320，`u32 str u32`）。變長字串以新增的 `PacketReader.tryStr()` 讀取：長度前缀超出時回傳 `null` 且不消耗位元組，handler 整包忽略，**不**依路由政策關閉會話。配對邏輯（`pendingPing`）不變。測試：`server/tests/native-strict-reads.test.ts`（4 pass）；e2e keepalive 段新增「單一 u32 不回 PONG」斷言；`protocol.test.ts` 的 C2S 37 空載荷改為原生 `u8(11).u32(0)`（舊測試依賴寬鬆行為）。 | **已實作**。未收緊者見第 11 節。 |
| 1.51 | **C2S 289／299／300／310 重新收緊（第十七回合，使用者決定）**：`sendsites` 確認四者各只有 1 個以字面 opcode 呼叫 `CSendPacket` 的送出點，布局分別為 `str`（289，`00549904`，寫入無條件，已由反編譯核對）、`str u32`（299，`0047FDCB`）、`str`（300，`0047F5F7`）、`u8`（310，`0058EBFE`）。服務器改為長度不符即整包忽略；`QUERY_USER_PAGE_PROFILE` 的帳號檢查移到解析之後，不符長度的封包不回 S2C 224／220。測試：現有 e2e 的 289、299、300、310 載荷本來即為原生格式，無需改動。 | **已實作**。撤回前的理由（第三十回合「函式歸屬未獨立驗證」）已由字面 opcode 建構子核對取代。 |

## 2. 已實作、前幾輪完成（摘要）

背包上限（wire 400、可調 1..400）、meta 128 bytes clamp、TCP 連線與佇列上限、每 IP 連線上限、管理 API HTTPS 與明文警告、管理稽核、記錄保留、帳號刪除、SQLite 備份與還原（測試層級）、欄位加密（AES-256-GCM，未設 key 維持明文，`BNB_FIELD_ENCRYPTION_REQUIRED` 可強制）、經濟與房間計時器、全部限流數量與 6 個時間窗、admin 401 每 IP 限流（超限回 429）、legacy 中繼預設關閉、密碼找回開關、UDP endpoint sweep 上下界、UDP 各項防護與統計。詳見 `server/docs/PROJECT_AUDIT.md`。

## 3. 外部證據阻擋（本地無法解決）

| # | 未知 | 需要的證據 |
|---|---|---|
| 3.1 | Windows 下 UDP `ECONNRESET` 與整體 socket 行為 | Windows 實機執行 UDP relay 與 flood 測試 |
| 3.2 | CA.exe 與台版伺服器互通（全部封包、UDP 流程） | 真實 CA.exe 連線與伺服器端封包／日誌比對 |
| 3.3 | `[04]` keepalive 的客戶端發送者 | 找到呼叫者（反編譯負向結果見 PROJECT_AUDIT C.17，不重試同一 pattern；第十一輪已排除 `sub_5EC595`，見 1.14） |
| 3.4 | `this+1900`（本地 slot）語意，`sub_43827E` 解碼整數的意義 | 執行期觀察或更多 `::j` 物件型別證據 |
| 3.5 | Ladder UDP 探測的 `05 00` 回聲（第十三輪）：探測線上為 `00 05`（已反編譯確定）；客戶端接受的回覆為 `00 02`（`sub_5B206F`，已確定，與伺服器現行行為一致）。未解：`CStage::sub_4B9743`（`u16 == 5`）未找到 UDP 可達呼叫點，故 `05 00` 回聲無已知消費端 | 實機抓包：客戶端 ladder 探測的實際位元組、發往的埠（`gamePort+1`？）、以及收到 `00 02` 或 `00 05` 時的行為。已確定：探測為 `00 05`、目的 `gamePort+1`、S2C 289 觸發；客戶端接受的回覆為 `00 02`（`sub_5B206F`），伺服器現行行為正確。**行為未改**。殘餘見 3.5，詳見 PROJECT_AUDIT C.21 |
| 3.6 | 登入 NAT 探測（`00 05`→`00 02`）的送出端（第十三輪）：`CLoginStage::sub_567B0F` 只設定狀態，不送出；`sub_693100` 的呼叫者僅有 ladder、`CUDPPeerServer::sub_5EC26A`、`CUDPPeer::sub_5EC374` | 找到送出端（可能為狀態機 vtable 呼叫），或實機確認 NAT 探測的目的埠與觸發時機。勿再沿 `sub_567B0F` 追查（見 PROJECT_AUDIT C.22） |
| 3.7 | `sub_5EC943` 的 hole-punch 索引與目標 slot 對應（byte2） | 實機封包或更深的候選表追蹤 |
| 3.8 | `relay_mode` 的**官方實際值**（客戶端用途已部分證實，第十五輪）：`CUDPPeerClient::sub_5EC0B6` 讀取 `this[66]` = `1000 × mode`（u16，ms），作為對端靜默門檻：距上次事件超過此值才進入後續分支；另以 `0x1F4`（500 ms）作探測節奏。`sub_5EC0A2` 於 `CUDPPeer` 建立時由 S2C 135 的原始 mode 設定。**仍未知**：官方送出的 mode 值（伺服器預設 0）與 mode 0 時的完整行為 | 官方 S2C 135 樣本或實機觀察；本地僅能保證 mode 0..65（`1000×mode` 不溢位 u16） |
| 3.9 | legacy `[dst_ip][dst_port]` 中繼格式是否存在 | 實機或其他客戶端版本證據（目前預設關閉） |
| 3.10 | C2S 31 憑證封包的 caller 與語意 | **第十三輪第三回合續（靜態證據）**：`sub_5D8494` 在 `CA.exe` 中**沒有 E8／E9 直接呼叫，也沒有任何資料或虛擬表指標指向它**（PE 掃描；對照組 `sub_693100` 找到 5 個呼叫點，與反編譯一致，驗證掃描器有效）。結論：該建構器在靜態二進位中不可達。語意（`u8 cnt` + 加密 id／pw）與 C2S 2 相同，伺服器僅在登入階段共用 parser。仍未知：動態產生的間接呼叫（未見證據）。實機封包 | 實機封包確認 C2S 31 從未送出；若已確認不可達，本項可降為「刻意不做」 |
| 3.11 | `SendMessageA` 通知的接收端 | 客戶端 UI 追蹤 |
| 3.12 | 官方伺服器經濟規則（發獎、轉蛋成本、Cash/Lucci 轉換、賣價、UserMarket 權限） | 官方規則文件；目前全部為本地營運政策 |
| 3.13 | C2S 11 Web／GI token 的 issuer | 官方 token 規格；目前 fail-closed |
| 3.14 | C2S 284／322 Nexon Club 的 discriminator | 原生憑證提交樣本 |
| 3.15 | C2S 47／65 法定姓名欄位的服務端語意 | 可信的已驗證法定姓名來源 |
| 3.16 | 遊戲內 StageClear、NPC、Kart 進度的服務端權威 | 伺服器擁有的地圖物件與事件證明（目前只驗範圍與所有權，見 PROJECT_AUDIT 信任模型） |

## 4. 平台或協定限制（應用層無法解決）

| # | 限制 | 說明 |
|---|---|---|
| 4.1 | TCP accept backlog 無應用層上限 | Bun 1.4.5 主機監聽之 backlog 於運行時源碼中**寫死為 512**（`bsd_bind_listen_fd`），`Bun.listen` 與 `SocketGroup::listen` 均無參數可設定；實際上限另受 OS `somaxconn` 截斷（第四十三回合已證實） |
| 4.2 | 每 peer 獨立已連接 UDP socket（死端點抑制，C.2） | 目前 Bun 的 socket error 不含目的位址。改為每 peer 獨立 socket 會改變對外來源埠，客戶端預期來源為中繼埠；需要「多個 socket 共用同一來源埠」的能力，本專案未驗證 Bun 1.4.5 可做到，因此不實作 |
| 4.3 | DB 靜態加密（encryption at rest） | `bun:sqlite` 沒有內建加密頁面層。本專案只做欄位加密；磁碟加密需由部署環境提供 |
| 4.4 | 遊戲 TCP 的 TLS | CA.exe 的 cipher（固定 S-Box、CRC）不是現代認證加密，客戶端無法改為 TLS；管理 API 可用 HTTPS |
| 4.5 | IPv6 peer | CA.exe 的 endpoint 欄位為 IPv4（wire 格式），刻意拒絕 |

## 5. 刻意設計（不做，附理由）

| # | 項目 | 理由 |
|---|---|---|
| 5.1 | 對局中重送 S2C 135 以更新端點 | S2C 135 是完整初始化流程，沒有證據可安全局部更新；PLAYING 後端點釘住 |
| 5.2 | 同 host 端點遷移的身份認證 | 需要客戶端協定支援 per-session token；目前為殘餘風險（見 C.12） |
| 5.3 | 釘住端點不因租約到期移除 | S2C 135 表為該局快照，移除會破壞對局中的對應 |
| 5.4 | `callbackErrors` 不記錄訊息或堆疊 | 避免把內部細節或個資寫進統計 |
| 5.5 | 稽核紀錄不整列刪除，只把 target 中與被刪帳號 username 或角色 ID 完全相符的值替換為 `(deleted)` | 保留路由、狀態、時間與操作者 IP，維持問責可追溯；每列 target 只記第一個識別欄位，故不會留下多個識別值。**殘餘風險**：操作者 IP 預設仍完整保留（個資）；可設 `BNB_ADMIN_AUDIT_IP_MODE=masked` 改為只留網段（見 6.12） |
| 5.6 | 客戶端 P2P 直連來源驗證缺口 | 客戶端行為，伺服器無法修正；中繼路徑仍由所有權與房間檢查保護 |

## 6. 營運決策（程式無法替代）

| # | 決策 | 目前預設 | 說明 |
|---|---|---|---|
| 6.1 | 背包 wire 上限 400 列、meta 128 bytes | 400／128 | **已由使用者確認接受（第十三輪第三回合續）**。400 是 S2C 194 單一 frame 的安全上限，128 是 meta 推導上限；營運者仍可經 `BNB_*` 設定調整 |
| 6.2 | 經濟參數（Lucci、Cash、賣價、獎勵、道具天數） | 與舊行為一致 | 本地營運政策，不是官方規則 |
| 6.3 | legacy `[dst_ip][dst_port]` 中繼 | 關閉 | 實機確認前維持關閉；依賴舊格式的客戶端需設 `BNB_UDP_LEGACY_IP_PORT_RELAY=true` |
| 6.4 | 密碼找回回傳臨時密碼 | 開啟（相容） | 已知風險；可設 `BNB_PASSWORD_RECOVERY_ENABLED=false` |
| 6.5 | 記錄保留期限 | 永久 | 營運者依法規設定 |
| 6.6 | `relay_mode` 預設 | 0 | 客戶端語意為 `1000×mode` ms 靜默門檻（第十五輪已證實），官方值未知（3.8） |
| 6.7 | `BNB_PUBLIC_IP` | 預設 `127.0.0.1` | 部署必須設定為公開 IP，否則客戶端收到錯誤端點 |
| 6.8 | 加密金鑰管理與保管 | 未設定（明文） | 遺失金鑰會 fail-closed，需營運端保管 |
| 6.9 | 備份保管與清除 | 不自動清除 | 已備份資料不受帳號刪除影響；需營運端制定保留與清除政策 |
| 6.10 | 公會公告的個資殘留 | 部分處理（第十一輪續二） | 玩家於建立公會時寫入的公告，現在記錄作者角色（`guilds.notice_author_char_id`），帳號刪除時清空。**殘餘**：管理 API 寫入的公告（無作者，屬營運端）與升級前已存在的公告無法歸屬，維持原樣 |
| 6.11 | 法律合規（個資、刪除要求） | — | 需營運端與法務決定 |
| 6.12 | 管理稽核的來源 IP 寫法 | `full` | **已由使用者確認維持 `full`（第十三輪第三回合續）**。完整位址利於問責；若法規要求最小化個資，設 `BNB_ADMIN_AUDIT_IP_MODE=masked`（代價：無法區分同網段的操作者） |

## 7. 刻意保留的硬編碼（協定、安全或結構）

| # | 常數 | 理由 |
|---|---|---|
| 7.1 | `MTUDP_MAX_SUBFRAME_BYTES = 256`、`ROOM_SLOT_COUNT = 8`、`MAX_CA_QUEST_SELECTOR = 19` 等 | 協定或 wire 格式固定 |
| 7.2 | `UDP_PROTECTION_VALUE_MAX = 1e9`、`MIN_PUBLIC_ADMIN_TOKEN_LENGTH = 32`、`RECOVERY_TEMP_PASSWORD_RANDOM_BYTES = 16` | 安全底線或防整數溢位，不應由營運者放寬 |
| 7.3 | `MAX_SHOP_ITEM_QTY = 999`、`MAX_SHOP_PERIOD_DAYS = 3650`、`MAX_RECORD_RETENTION_DAYS = 3650` | 資料結構或 wire 寬度上限。後台與 store 的道具天數上限已統一引用 `MAX_SHOP_PERIOD_DAYS`（第十一輪後續），`config.ts` 的 1..3650 範圍由 `hardening` 測試鎖定與 store 一致 |
| 7.4 | ~~`MAX_EXCHANGE_OFFER_ITEMS = 20`~~（第十四輪已更正為 `EXCHANGE_SIDE_CAPACITY = 4`，見 1.42）、各種 batch 上限（64） | 協定或客戶端介面相容上限；**來源未證實**：交易欄位的格數常數在反編譯中未找到（`CExchangeStage` 以 `this + 7*side + 3719` 索引，stride 7，格數未定位），列為待查 **第十三輪第三回合續（反編譯）**：交易側以 `this + 7*side + 3719` 索引的每格結構（`sub_55D805`）其容量欄 `+6` 來自 wire 讀入，並非寫死常數；交易格數上限 20 的來源仍未定位。|
| 7.5 | `RATE_LIMIT_BUCKET_SWEEP_INTERVAL_MS = 1000`、清掃門檻 4096 | 內部清理節奏，不改變限流結果 |
| 7.6 | DDL 的 `DEFAULT 30`（`shop_catalog`、`item_coupon_rules`） | 只在 INSERT 省略欄位時生效；所有應用程式寫入路徑都明確傳值（已查證） |
| 7.7 | 首次建立資料庫的 seed 目錄、獎池、起始券 | 第一次建庫的示範資料，之後以後台管理 |
| 7.8 | 後台 HTML 表單預填 30 天 | 只是 UI 預設值，送出時為明確值 |
| 7.9 | `PERMANENT_RESTRICTION_UNTIL_MS`、`DELETED_CHAR_ID_MARKER`、`RESERVED_PRIVILEGE_META_RE`、`KNOWN_GM_CHAT_VERBS` | 政策字串或語意標記，調整需同步文件與測試 |
| 7.10 | `fxidx.ts` 的 `MAX_FX_IDX_FILE_BYTES`、`MAX_FX_IDD_ENTRY_BYTES`、`MAX_FX_IDX_ENTRIES`、`MAX_FX_BMD_*`（尺寸、規則數、快取） | 本地資源檔解析器的防護上限（防止損毀或惡意資源耗盡記憶體）；正常 TW v22 資源遠低於上限，不外部化 |
| 7.11 | `FALLBACK_FX_ITEM_KIND_COUNT = 131`（`handlers/game.ts`） | 只在 Fx.idd 未載入時使用；載入後以檔案實際項目數為準。**已核對（第十一輪續二）**：倉庫內的 TW v22 `Fx.idd` 解出 131 個道具，kinds 為連續 0..130（`server/tests/fx-assets.test.ts`） |
| 7.12 | `rooms.ts` 七個 `setTimeout` 的延遲（warn、grace、vote kick、init、round、fuse、return） | 盤點結果：皆由 `roomTimers`、`matchInitDelayMs`、`matchReturnDelayMs`、`voteKickTimeoutMs`、`roundTimeSec` 等設定控制；`max(10, …)`、`max(50, …)` 為內部最小值保護，防止 0 毫秒忙迴圈 |
| 7.13 | `crc.ts` 的 Adler-32 `MOD = 65521`；`packet.ts` 的 `OLE_EPOCH_OFFSET_DAYS = 25569` 與 `MS_PER_DAY` | 演算法與日期格式常數（RFC 1950、Windows OLE 日期），不應由營運者調整 |
| 7.14 | 解析防護上限：`shop.ts` 的 `MAX_SHOP_AUTH_CHARS = 8`、`MAX_SHOP_CART_ENTRIES = 64`、`MAX_EQUIP_SYNC_PAIRS = 64`、`MAX_CUSTOM_META_UPDATES = 64`；`auth.ts` 的 `MAX_CLIENT_INTEGRITY_PROBE_ENTRIES = 100` | 客戶端宣告的 count 超過上限即**拒絕**（不截斷、不交付部分資料），用來防止超大 count 耗盡記憶體。客戶端實際最大值未證實（同 7.4） |
| 7.15 | `store.ts` 的 `MAX_MEMO_BODY_CP950_BYTES = 200` | memo 內文的 CP950 位元組上限，伺服器政策；客戶端 UI 上限未證實，超過即拒絕 |
| 7.16 | `store.ts` 的 `MAX_ACCOUNT_RESTRICTION_DAYS = 3650` | 禁言／封鎖天數上限（0 = 永久）。與 `MAX_RECORD_RETENTION_DAYS` 同為 10 年，管理 API 與 store 共用同一常數。**決定**：不外部化，超過 10 年的限制以永久（0）表示 |
| 7.17 | `fxidx.ts` 的 `DEFAULT_TW_MAP_ID = 302`；`opcodes.ts` 的 `GM_PERMISSION_PROFILE_ID = 1` | `DEFAULT_TW_MAP_ID` 同時是房間預設地圖，也是 `rooms.ts`（L674）與 `lobby.ts`（L334）判斷「預設房」的依據，改動會改變既有房間判斷。`GM_PERMISSION_PROFILE_ID` 為 S2C 50 權限表的 GM 配置（規格列明 `perm_id=1`） |
| 7.18 | `config.ts` 的 `MAX_TIMER_DELAY_MS = 2_147_483_647`、`MAX_TCP_SESSIONS = 65_535`；`session.ts` 的 `MAX_QUEUED_TCP_WRITE_BYTES_PER_SESSION` | 前兩者為平台限制與環境變數硬上限（`setTimeout` 2^31−1；對應的 `BNB_*` 預設值皆可設定）。第三者為預設值，實際值由 `BNB_*` 設定 |
| 7.19 | 協定寬度與欄位上限群組：`game.ts` 的**遊戲座標（gx/gy）** `<64`（此為另一座標系，未證實）、批次 `cnt<=256`；`rooms.ts` 的圖格 `<=256`、`npcStates <256`；`shop.ts` 的 `rankFlag<=10`、`slot<=7`；`auth.ts` 的 `slen<=64`；`lobby.ts` 的標題 `<=120`、房間密碼有效前 `32` 字元（`normalizeRoomPassword` 統一，見 1.33；原文件寫 `<=64` 有誤）；`store.ts` 的帳號 `<=32`、密碼 `<=64` | 來自 wire 欄位寬度或客戶端欄位長度推定，超過即拒絕或忽略。**未證實**：逐項對照 CA.exe 的 UI 上限尚未完成（列為待查），因此不外部化，以免與客戶端不相容 **第十三輪負向查證**：客戶端 UI 輸入長度若由 `EM_SETLIMITTEXT`（`0x00C5`）設定，反編譯中無直接呼叫點（`SendMessageA` 共 44 處已列舉，皆為其他訊息），寬度來源仍未證實。|
| 7.20 | 管理輸入上限（另含 `/api/notice_ids` 的 1024 筆與每筆 32 字元，見 1.34）：獎池 `1..100` 筆、獎品 slot `0..255`、獎品數量 `1..999`、獎品標籤 `<=64` 字、道具購買數量 `1..99`（`store.ts`、`shop.ts`）；等級 `MAX_CHARACTER_LEVEL = 255`（`/api/rank` 與 GM `/rank` 超界拒絕，不截斷）；`/api/grant` 單次 `|deltaLucci|`、`|deltaCash|` 上限 `BNB_ADMIN_MAX_GRANT_DELTA`（預設 100000000，1..4294967295）；`/api/coupons` 天數預設 90、上限 3650，`max_uses` 預設 100、上限 `MAX_U32`；禁言 `percent` 上限 `MAX_U8` | 管理端輸入驗證，不是官方規則。已具名或外部化者：`BNB_ADMIN_MAX_GRANT_DELTA`（第十二輪）、`DEFAULT_COUPON_DAYS`／`DEFAULT_COUPON_MAX_USES`（具名）、`MAX_CHARACTER_LEVEL`（具名）。管理台 `min`／`max` 已與伺服器對齊（`#cDays` 1..3650、`#cMax`、等級、道具 ID、售價、Cash）；`gLucci`、`gCash`、`cLucci` 為執行期上限，僅伺服器強制，頁面不標示。未外部化：獎池、獎品數量與等級上限若放寬，可能超出客戶端顯示或 wire 計數欄位的寬度，需先證實客戶端範圍。測試：`admin-limits`（12 pass）、`env-bounds`（39 pass） |
| 7.21 | **已更正（第十四輪）**：交易側容量來源已定位為 4（`CStockContainerView` 建構子，見 1.42）。先前寫「容量來源未定位」不正確。序列化端無固定上限，接收端 `sub_55D805` 以 `this[6]` 判斷。 | 已解決，見 1.42 | — |
| 7.22 | `equipBagGroup`（`store.ts`）的 slot_type → 裝備群組對照表（1,2,3…）未有客戶端來源證據，只是本地分組政策；影響裝備互斥（同群組換裝時卸下其他道具） | 保留；列為未證實 | 客戶端裝備群組表（slot 分類）之反編譯證據 |
| 7.23 | S2C 185 `UserRestrict` 的天數欄位為 u8（wire 限制）：禁言超過 255 天時，通知只能送 255；實際禁言以伺服器記錄為準（`min(MAX_U8, ceil(minutes/1440))`） | 保留（協定限制，不是 bug） | 若客戶端有更長天數的顯示格式，需實機證據 |
| 7.24 | **部分已證實（第十五輪）**：C2S 142 撿取座標 `gy/gx` 為 13×15 圖格的列／欄（`sub_4E8A8A` 寫出，`sub_4E154E`／`sub_4E10A1` 索引證實），伺服器已加界限檢查（`game.ts`，超界丟棄）。**先前記錄的「S2C 142 寫出端」為標籤錯誤**，實為 C2S 142。**第十五輪續已處理**：C2S 113 ELIMINATE 掉落（`sub_4E1424`，線上 `row, col, kind`）與 C2S 141 ITEM_SYNC（`sub_58585E`，線上 `kind, row, col`）均已證實為 13×15 格座標，伺服器改為 row/col 命名與 13×15 界限（第十六輪：超界掉落、掉落數 >195、掉落區長度不符時整包拒絕，與 C2S 141、C2S 142 一致；原為略過界外格與 `Math.min(cnt,64)` 截斷，已移除）。原先 `gx/gy <64` 的 64 上限與欄位順序標示錯誤已修正。**仍未證實**：`sub_50EA21`（C2S 114）與 `sub_4F1525`（C2S 131）的座標來源已由既有規則覆蓋，但其客戶端來源未逐一重新核對。 | 13×15 界限已套用於 C2S 113 掉落、C2S 141、C2S 142、C2S 125、C2S 131 | 若取得客戶端實機座標樣本，可再核對 C2S 114／131 的來源 |
| 7.25 | 第十五輪盤點的未具名本地上限（行為不變，改為具名常數並集中說明）：`rooms.ts` `MAX_INTEGRITY_WARNINGS_PER_ROOM = 100`（記憶體）、`DEFAULT_INTEGRITY_WARNING_LIST_LIMIT = 50`；`game.ts` `MAX_SYNC_OBJECT_OWNERS_PER_ROOM = 512`（同步物件 owner 表）、`MAX_INTEGRITY_ITEM_NAME_BYTES = 64`（C2S 完整性警告道具名）；`lobby.ts` `MAX_ROOM_TITLE_PARSE_BYTES = 120`、`MAX_ROOM_PASSWORD_PARSE_BYTES = 64`（建房封包解析守門）；`packets/auth.ts` `MAX_GUILD_ICON_SERVERS = 10`（S2C 20 伺服器筆數；**客戶端證實**：`sub_4B9D2B` 讀取全部 N 筆（每筆 `u32 ip, u16 port`），但只儲存 `i < 10` 的條目，故 10 與客戶端儲存上限一致）。 | 完整性警告、同步物件、建房解析與道具名長度維持本地政策。S2C 20 的 10 筆已由客戶端證實（見上）。建房標題的客戶端輸入上限**未證實** | `CCreateRoom` 標題與密碼輸入框上限（與 1.x 房間密碼項一併追蹤） |

## 8. 驗證缺口（誠實揭露）

- 所有 UDP 與協定測試都在本機 loopback 與 Bun 內完成，**未與真實 CA.exe 互通**。
- Windows 未測（3.1）。
- e2e Pass 40 偶發逾時的機制已重現並修正（見 1.11）。第十三輪第三回合續：e2e 全檔連續 3 次 76/76 通過（45–92 秒），未再觀察到偶發失敗；但仍未定位使 roomSn 變動的前置測試，「未再觀察到」不等於「已證明無競態」。
- 備份還原為測試層級（臨時目錄與 CLI 子行程），**未在正式資料或正式主機演練**。
- 限流計數與時間窗在行程記憶體中，重啟清零，多行程不共享；NAT 共用 IP 可能耗盡 per-IP 額度。
- `references/`（反編譯輸出，約 20 MB）未納入版控，屬本地分析目錄。文件引用的 `references/…` 路徑在新 clone 中無法解析；`docs-consistency` 測試在該目錄不存在時略過這些路徑，存在時照常檢查。需要重現反編譯結論者，須自行取得 `CA.exe` 的反編譯輸出。
- 本表與文件只代表本地程式與測試的狀態，不代表官方或生產環境的證明。

## 9. 未被 production 程式呼叫的 `buildS2C*`（逐一判定）

`server/src/` 中共有 58 個匯出的 `buildS2C*` 未被呼叫。以下每一個都有分類與依據，並由 `server/tests/unsent-builders.test.ts` 守門：新增未使用的 builder 而未判定、或判定中的 builder 已被移除，測試都會失敗。

分類原則：只有在規格或反編譯能證明「客戶端會因此封包正常運作，且伺服器確有對應狀態」時才送出；否則不盲送，因為多送一個客戶端不預期的 S2C 可能讓真實 CA.exe 失去同步。

分類統計：台版停用（規格或 feat 旗標） 8 個；伺服器不擁有該狀態（客戶端回報或客戶端本地） 9 個；規格列為忽略／NOP 1 個；觸發條件未證實（不盲送） 40 個。

| builder | 分類 | 依據 |
|---|---|---|
| `buildS2C72InteractionInvite` | 台版停用（規格或 feat 旗標） | 玩家互動邀請：規格標示台版未使用 |
| `buildS2C118LadderWait` | 台版停用（規格或 feat 旗標） | 天梯排隊：TW 天梯停用（feat 32=false），伺服器無排隊狀態 |
| `buildS2C119LadderCancel` | 台版停用（規格或 feat 旗標） | 天梯排隊取消：同上 |
| `buildS2C213NxClubChange` | 台版停用（規格或 feat 旗標） | Nexon Club：C2S 284/322 消耗且不回應，無已驗證的發送條件 |
| `buildS2C278UmExpiredNotice` | 台版停用（規格或 feat 旗標） | UserMarket：台版停用 |
| `buildS2C279UmSoldNotice` | 台版停用（規格或 feat 旗標） | UserMarket：台版停用 |
| `buildS2C286NexonClubPrompt` | 台版停用（規格或 feat 旗標） | Nexon Club 提示：同上 |
| `buildS2C287NexonClubDlg` | 台版停用（規格或 feat 旗標） | Nexon Club 對話框：同上 |
| `buildS2C167BonusStage` | 伺服器不擁有該狀態（客戶端回報或客戶端本地） | 獎勵關卡觸發：關卡進度由客戶端回報，伺服器不擁有關卡狀態 |
| `buildS2C168TimingSync` | 伺服器不擁有該狀態（客戶端回報或客戶端本地） | 延遲凍結通知：場內時序由客戶端推進 |
| `buildS2C169BatchMove` | 伺服器不擁有該狀態（客戶端回報或客戶端本地） | 批次移動物件：場內物件位置由客戶端回報，非伺服器權威 |
| `buildS2C173RleTileUpdate` | 伺服器不擁有該狀態（客戶端回報或客戶端本地） | RLE 圖格更新：地圖格狀態由客戶端持有，非伺服器權威 |
| `buildS2C174GameWordValue` | 伺服器不擁有該狀態（客戶端回報或客戶端本地） | 遊戲內數值（u16）：來源為客戶端遊戲狀態 |
| `buildS2C181SpawnItem` | 伺服器不擁有該狀態（客戶端回報或客戶端本地） | 場內放置既有道具：道具生成由伺服器以 S2C 180 承載 |
| `buildS2C190BadNetworkWarn` | 伺服器不擁有該狀態（客戶端回報或客戶端本地） | 網路不良警示：伺服器無法判定客戶端網路狀態 |
| `buildS2C206StageClearScriptSync` | 伺服器不擁有該狀態（客戶端回報或客戶端本地） | 關卡／怪物腳本：伺服器不執行關卡腳本，僅驗證範圍 |
| `buildS2C249ChatNop` | 規格列為忽略／NOP | 規格：忽略 / NOP，不需送出 |
| `buildS2C14PingReply` | 觸發條件未證實（不盲送） | 心跳 Ping 回應（規格）；伺服器回應 C2S 14 使用 S2C 18，S2C 14 的主動發送條件未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 【第十四輪查證】處理端未定位：反編譯中 `case 14` 僅見於階段／狀態列舉（如 `sub_538B12` 的 S2C 204 結果碼），無 `sub_697510(...) == 14` 的 opcode 分派。【第十五輪補查】`CSessionStage::sub_4B7DF2` 與 `CChatStage::sub_4B0A63`（L159105，`n191 = sub_697510`）的分派中沒有 14 的分支；vtable `+200` 在多個物件上是通用虛擬呼叫（如 L85388、L86099），無法直接對應到 14 的處理端。builder 為 `u32 tick`，規格寫 `u32 timestamp 或 0 bytes`，兩者不一致；未解，不送。 |
| `buildS2C15GuildUserOnly` | 觸發條件未證實（不盲送） | GuildUserOnly 警告對話框（0 bytes）：觸發條件未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C22ChannelNotice` | 觸發條件未證實（不盲送） | 密語／廣播結果（kind 0/1）：密語錯誤目前以 S2C 49 回應，本封包觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 【逐行核對】反編譯 `CStage::sub_4BB98F`：`kind==0` 讀字串；`kind==1` 讀 `u32`（斷線警示）；builder 相符。規格原文寫「`str msg` 於兩種 kind 皆有」已更正。觸發仍未證實。 |
| `buildS2C27EventFlagNotice` | 觸發條件未證實（不盲送） | 活動旗標通知：無對應活動系統，觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C28ChatPopupNotice` | 觸發條件未證實（不盲送） | 聊天彈窗通知：觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C31ChatEventList` | 觸發條件未證實（不盲送） | 聊天活動列表：觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C52ServerParamSync` | 觸發條件未證實（不盲送） | 伺服器參數同步：觸發與欄位語意未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C57EventSchedule` | 觸發條件未證實（不盲送） | 網咖／活動時程表（14 * u32）：無此設定來源，觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C59LoginAlert` | 觸發條件未證實（不盲送） | 登入提示（code, msg）：觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C60ConfigKvSync` | 觸發條件未證實（不盲送） | 設定 KV 同步：來源與觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C63DefaultItemTable` | 觸發條件未證實（不盲送） | 商城預設道具表：UI 頁面資料，觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C67RoomEnterCancel` | 觸發條件未證實（不盲送） | 取消或無法進入房間（0 bytes）：伺服器目前以其他錯誤路徑處理，本封包觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C75UserRefreshTrigger` | 觸發條件未證實（不盲送） | 觸發客戶端 CUser 刷新並回送 C2S 9/83：伺服器需要刷新的時機未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C76ChannelVersionCheck` | 觸發條件未證實（不盲送） | 頻道版本檢查（channel2 ssd）：觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 【第十四輪查證／第十五輪定論】`sub_4B945F`：先讀 `u32 check_val`；僅相符時經 `sub_5D42CF`→`sub_5D3E91` 讀 `u8 flag`，flag≠0 才讀 SmartStream（`sub_697660`）。builder 現況：不傳 flag = 不相符路徑（僅 u32，✔）；`flag=0` = 相符路徑（✔）；`flag≠0` 因 SmartStream 未實作而拒絕（`RangeError`）。版型已對齊，**觸發條件仍未證實，不送**。 |
| `buildS2C78PresetNameList` | 觸發條件未證實（不盲送） | 預設名稱列表：觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C87GuildTeamScores` | 觸發條件未證實（不盲送） | 公會戰隊伍積分（CPrepareStageGuild）：未確認積分來源，觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C89VipPassHours` | 觸發條件未證實（不盲送） | 單一 slot 的 VIP 時數更新：VIP 時數已由 S2C 19 欄位承載，本封包觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C123StageSlotFlags` | 觸發條件未證實（不盲送） | 場內 slot 旗標表：觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C124StartRestriction` | 觸發條件未證實（不盲送） | 開局資格錯誤（InvalidRoomMaster / InvalidGachapon / InvalidTMItem）：伺服器只檢查 S2C 117 與 S2C 112，gachapon／TM 資格規則未定義，見 OPEN_ITEMS 9 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C131Event2004Notice` | 觸發條件未證實（不盲送） | Event2004 通知：觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 【第十四輪查證】讀取序列已確認：`CEvent2004Component::sub_4FF201` 以 `sub_697510 == 131` 過濾後呼叫 `sub_4FF169`，該函式以 `sub_698290` 讀一個字串（即 `str char_id`），與 builder 相符。接收後與 `j[153..160]`（8 個字串）比對，相符時設定 `this[26+k]=1`。這 8 個目標字串來源未追，觸發條件仍未證實。 |
| `buildS2C133SessionSlotPairs` | 觸發條件未證實（不盲送） | 8 組 session slot 配對：伺服器以既有封包同步，本封包觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C134SessionState` | 觸發條件未證實（不盲送） | session 狀態（u8）：觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 【第十五輪定論（接收端）】`CSessionStage::sub_4B7DF2`（L165404）為 S2C 分派器：`v3 = sub_697510`，`v3 - 133 == 0` → `sub_4B722D`（S2C 133）；`v3 - 134 == 0` → `j[2014] = (u8)sub_6974B0(i)`（即 S2C 134 讀 `u8`）；`v3 - 187 == 0` → `sub_4B72A9`（S2C 187）。`j[2014]` 為共享 u8 旗標，多處以 `!= nullptr` 判斷（L186487、L188695），非零時顯示字串 25／37 的提示。**未解**：伺服器何時送出此旗標、旗標值 `1` 與提示文字的對應。builder `u8 state` 與規格 `u8 val` 的命名不同但寬度一致。不送。 |
| `buildS2C186PermPair` | 觸發條件未證實（不盲送） | 權限 ID 同步（perm_a, perm_b）：GM 權限已由 S2C 4 / 19 / 50 送出，本封包觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C187SessionSlotActive` | 觸發條件未證實（不盲送） | session slot 啟用（u8）：觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C188ItemStatTable` | 觸發條件未證實（不盲送） | 道具狀態表：伺服器以 S2C 194 同步背包，本表觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 【第十四輪定論】版型一致：`sub_5953FE` 以 `sub_6974B0`（回傳 `char`，即 u8）讀外層人數 N，每人以 `sub_697580`（回傳 `unsigned int`，即 u32）讀項目數 M，再以 `sub_594ECF` 讀項目（`u32, u8, u32, STR, 8 raw FILETIME, u32, u8`）。builder `buildS2C188ItemStatTable` 的 `u8 players / u32 items / writeInventoryItem` 與之相符。分類仍為觸發未證實，不送。 |
| `buildS2C196CharEquipLookup` | 觸發條件未證實（不盲送） | 角色／裝備同步表：觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C201ShopPopupNotice` | 觸發條件未證實（不盲送） | 商城彈窗提示（op, a, b）：商城結果目前以 S2C 198 status 表達，op 語意未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 【第十四輪查證】版型一致（前一輪已核對）；`case 201` 在 `sub_5954D2` 是結果碼分支，非獨立 opcode 分派，觸發條件仍未證實。 |
| `buildS2C202ShopMyPageStatus` | 觸發條件未證實（不盲送） | 商城我的頁面狀態：UI 頁面資料，觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 【逐行核對】處理端為 `sub_547038`（非規格所寫的分派器 `sub_549E03`）：`kind==2` 讀兩個 `u32`，其餘無欄位；builder 相符。觸發仍未證實。 |
| `buildS2C215RemoveCartItem` | 觸發條件未證實（不盲送） | 待結帳購物車移除：伺服器採單次結帳（C2S 288），未見待結帳購物車狀態 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C226ZzangNotice` | 觸發條件未證實（不盲送） | 聊天公告（zzang）：觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C227ZzangError` | 觸發條件未證實（不盲送） | 聊天錯誤（zzang）：觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 【第十四輪查證】版型一致（前一輪已核對）；227 與 226、228 同屬分組列，獨立處理端未定位，觸發條件仍未證實。 |
| `buildS2C228ChatNotice` | 觸發條件未證實（不盲送） | 聊天公告：觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 【第十四輪查證】版型一致（前一輪已核對）；228 與 226、227 同屬分組列，獨立處理端未定位，觸發條件仍未證實。 |
| `buildS2C232PermPair` | 觸發條件未證實（不盲送） | 權限 ID 同步（另一路徑）：觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C233SchoolZzangNotice` | 觸發條件未證實（不盲送） | 學校公告：觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C234ChatStatus234` | 觸發條件未證實（不盲送） | 聊天狀態（nick, status）：觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C239LobbyClearList` | 觸發條件未證實（不盲送） | 清空／離開大廳（0 bytes）：未見需要本封包的狀態變化，觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C253CoupleStatus` | 觸發條件未證實（不盲送） | 單一 slot 的情侶狀態：情侶系統以 S2C 250 同步，本封包觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 【逐行核對】處理端為 `sub_5BBAA7`（規格原先未列）：`u8 slot, u8 code, str`，`code==2` 時設定狀態；builder 相符。觸發仍未證實。 |
| `buildS2C262ShopExtraList` | 觸發條件未證實（不盲送） | 商城額外列表：UI 頁面資料，觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 【逐行核對】處理端為 `sub_54466F` → `sub_5935DC`，與 op 78 相同格式 `u32 cnt, cnt*[u8, u32, str]`；builder 相符。觸發仍未證實。 |
| `buildS2C268StageTripleStatList` | 觸發條件未證實（不盲送） | 道具券清單更新（CCouponSlotList）：商城道具券回應以 S2C 204／194 表達，本清單觸發未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 |
| `buildS2C288ToggleItemUnlimited` | 觸發條件未證實（不盲送） | CChatStage 處理器 ToggleItemUnlimited（規格 288 列）：伺服器發送條件未證實 處理端位址已由 CA.exe 函式橫幅核對存在（第十三輪第三回合續）；觸發條件仍需實機證據。 【逐行核對】CChatStage 分派鏈確認 op 288；0 bytes，處理端 `sub_4A6D37` 只翻轉客戶端本地「無限道具」旗標，除錯模式才顯示訊息。builder 相符。這是 GM 類功能，台版是否使用未知，維持不送出。 |

**第十三輪第三回合續（使用者指示：仔細弄清楚）**：
- 已核對：上表 40 個 `unverified-trigger` 的 builder，其規格所列的客戶端處理端位址（`sub_…`）皆存在於 `CA.exe.c` 的函式橫幅中（機械核對，無缺漏）。`131`、`202`、`226`、`227`、`228`、`253`、`262` 的處理端分別記於規格的範圍列（如 `226..230`、`250..254`、`198,199,201,202,212,224,262`）。
- 結論：處理端存在只證明「客戶端能解讀此封包」，**不證明官方伺服器在何種條件下會送出**。觸發條件（伺服器狀態、時機、頻率）無法僅由客戶端二進位推定，盲送可能使真實 CA.exe 失去同步，因此全部維持不送出。
- **第十三輪第四回合（逐行核對 40 項，唯讀核對 + 必要修正）**：方法為以反編譯 opcode 分派（`case N` 或 `op - base` 的分支鏈）定位處理端，再逐行核對讀取順序（`sub_6974B0`=u8、`sub_697510`=u16、`sub_697580`=u32、`sub_698270`/`sub_698290`=str、`sub_697640`=通用 raw 讀取（`sub_697640(this, buf, n)` → `sub_696770`，n 由呼叫者指定；8 bytes 日期為呼叫者傳入 8 的特例，第三十六回合更正））。結果：
  - **格式與 builder 一致（38 項）**：`15`、`22`、`27`、`28`、`31`、`52`、`57`、`59`、`60`、`63`、`67`、`75`、`78`、`87`、`89`、`123`、`124`、`131`、`133`、`134`、`186`、`187`、`188`、`196`、`201`、`202`、`215`、`226`、`227`、`228`、`232`、`233`、`234`、`239`、`253`、`262`、`268`、`288`。其中 `188` 經 `writeInventoryItem` 與 `sub_594ECF` 逐欄比對一致（先前誤判為不符，已更正）；`201` 分派為 `op-198==3`→`sub_58C8EA`（u8,u32,u32）；`131` 的 S2C 處理端為 `sub_4FF169`（str），`sub_4F1525` 是 C2S 131 掉落的送出端，兩者方向不同；`134`、`187`、`133` 由 `CSessionStage::sub_4B7DF2` 分派確認；`227` 讀 u8 旗標，非 0 時顯示固定字串。
  - **格式不符，已修正（1 項）**：`76`。版本相符路徑在 `u32` 之後另讀 `u8` 旗標（`sub_5D3E91`）。`buildS2C76ChannelVersionCheck` 新增可選 `matchedFlag`，未提供時維持原位元組；測試 `protocol.test.ts` 已鎖定兩種形式。
  - **處理端未定位（1 項）**：`14`。`case 14` 出現於 `sub_538B12`，但該處為 S2C 204 結果碼分支，不是 opcode 分派；vtable[+200] 尚未對應到實際函式，故不視為已核對。
  - **更正（2 項）**：規格 `131` 的 Event2004 位址由 `sub_4FF169` 核對；`201` 的分派函式應寫 `sub_549E03`（分支鏈）→`sub_58C8EA`。
  - **注意**：格式一致只證明「客戶端能正確解讀」，**不證明觸發條件**。上列 40 項仍全部不送，`server/tests/unsent-builders.test.ts` 續守門。
- 要解除此項，需要實機證據：在真實 CA.exe 的對應操作中，觀察官方或本專案伺服器需要此封包的條件，並以 `server/tests/` 的確定性測試鎖定。
- **逐行核對進度（第十三輪第三回合續，誠實揭露）**：本輪以反編譯的分派鏈與處理端讀取順序，逐一核對了 5 個 builder（`22`、`202`、`253`、`262`、`288`），全部與 builder 相符；並更正規格中 4 處處理端位址或欄位敘述。**其餘 35 個 builder 只完成到「builder 與規格描述一致」，尚未逐一核對反編譯處理端的讀取順序**，因此不能宣稱 40 個全部已逐行核對。
- 本輪共更新 40 列依據欄。

**未解**：上列 `unverified-trigger` 皆需要實機或客戶端觸發證據才能改為送出。`buildS2C124StartRestriction` 的 gachapon／TM 資格規則，伺服器端定義仍未知。

## 10. 第十六輪盤點：寬鬆讀取、字串截斷與靜默改寫（機械掃描）

掃描方式：`grep` 全部 `server/src/server/handlers`、`server/src/protocol` 中的 `remaining >= N ? read : default`、`.slice(0, N)`、`Math.min`／`Math.max` 夾值與 `|| 1` 回退，逐類分類。

| # | 類別 | 數量與位置 | 處置 |
|---|---|---|---|
| 10.1 | ELIMINATE 掉落的 `Math.min(cnt, 64)` 截斷 | `game.ts` 1 處 | **已修正**（1.45） |
| 10.2 | GM `/grant` 的夾值與回退 | `shop.ts` 1 組 | **已修正**（1.46） |
| 10.3 | 寬鬆尾端讀取：`r.remaining >= N ? r.xxx() : default`（缺尾端時靜默使用預設） | 第三十五回合：C2S 3、4 已改為嚴格（見 11.1g），不再計入。第十七回合後剩 **51 處**（第三十回合 69 處；第十七回合收緊 18 處，見 1.50 與 1.51；原 94 處，25 處已由 1.49 改為整包拒絕）。分布（第十七回合後，以 `remaining >= N ? … : …` 與 `remaining *(>|>=) *N *?` 模式的文字掃描重算，掃描腳本未納入版控）：`auth.ts` 19、`game.ts` 3、`lobby.ts` 9、`shop.ts` 11、`social.ts` 8、`smartstream.ts` 1。重算方式：`remaining *(>|>=|<|<=|!==|===) *N *?`（舊記載 98 為不同 pattern，已作廢）。 | **部分處理**。剩餘分三類：(a) 變長字串或文字欄位（聊天、自介、建角、註冊、房間密碼等）；(b) 已知或疑似可選尾端：`C2S 113` COUPLE_NEEDLE 的 9b／6b／1b／raw 版本分支（注意：此處 opcode 編號與 ELIMINATE 同為 113，需再核對）、`C2S 119` 兔子 STEER 尾端；(c) **尚未以送出端寫入序列核對**的固定長度或多送出變體 opcode：`QUERY_USER_PAGE_PROFILE`（289）、`MEMO_DELETE_ONE`（299）、`MEMO_DELETE`（300）、`SHOP_SLOT_CONFIRM`（310）（第三十回合自 1.49 撤回）、`CHECK_CHAR_ID_AVAILABILITY`、`KEEPALIVE_PING`、`REQUEST_ONLINE_USER_LIST`、`REQUEST_FRIEND_OR_GUILD_LIST`、`CLIENT_DIAGNOSTIC_LOG`、`CHANGE_ROOM_MAP`（87，兩種送出變體）、`UPDATE_ROOM_SETTINGS`（84，兩種變體）、`SINGLE_SERVER_ENTER_SHOP`（316，第二送出點未確認）、`CHECK_SSN`、`RECOVER_PASSWORD_QUERY`、`CREATE_ACCOUNT_REQUEST` 等。(c) 類須逐一反編譯確認後才能改嚴格，本回合未完成，不以猜測改動。 |
| 10.4 | 文字 `.slice(0, N)`（聊天、自介、備註、回報理由、房名、公會名等） | 共 64 處（`scan_unknowns.py --list` 重核；舊記載 54 為不可重現數字） | **政策已由使用者決定：依客戶端 UI 上限**（第十七回合）。**證據未取得**：第十七回合以反編譯搜尋 `SetLimitText`、`EM_SETLIMITTEXT`、`GetWindowText` 與長度比較，未找到對應輸入框的上限（`CA.exe.c` L479821 的 `0x100` 為區域設定解析，與 UI 無關）。在取得每個欄位的客戶端上限前，**不改行為**，仍維持截斷。 |
| 10.5 | 買物 `r.u16() or 1`（`shop.ts` `handleShopBuy` 的 4-byte 分支）：客戶端送 0 即靜默變 1 | **已證實：此分支對原生客戶端不可達**。`sub_58B130`（C2S 270 寫出端，經 `sub_58EAEF`）寫出兩個 `u32`（`item_id`、`opt`）：虛擬表 `+40` → `sub_695670`（u32），其原語 `+72` → `sub_669030`（寫 4 bytes）；`+32`/`+36` 分別為 u8／u16 包裝（第十六輪以 PE 虛擬表解析證實；第二十四回合再逐一確認 `+64`=1、`+68`=2、`+72`=4、`+76`=8、`+80`=變長，見 PROTOCOL_SPEC 270 列）。原生沒有 u16 數量欄。`sub_58EAEF` 依道具類型附尾端：類型 38 附 `u32 *(this+52)`，類型 36 先開 `CShopUserTitleDlg` 對話框，僅對話框回傳 3 時寫入 `str title`，送出條件因 `v9` 未定義未證實。**第三十六回合更正（依第三十回合既定決定「非原生長度的相容路徑全部拒絕」）**：原服務器另有兩個非原生長度分支（9-byte `[u32, u8, u32]` 與 4-byte `u16, u16`，後者即本列的 `u16() || 1`），現已**整包拒絕**，不扣款、不回覆。`handleShopBuy` 改為先驗證整包（固定 8 bytes；尾段依目錄 `slot_type`：38 須正好 4 bytes，36 為 0 或一個完整 `str`，其他為 0），再扣款。`opt≥2` 當數量（8-byte 內）仍保留，因為它是原生長度；其語意未證實（10.8）。既有 e2e 已改為原生 8-byte 形式（79/0）。 |
| 10.6 | 圖示版本 `reqVer or 1`（`auth.ts`） | **已修正**，見 1.47。 |
| 10.7 | 炸彈 ID `(nextBombId and 0xffff) or 1`（`game.ts` 3 處） | **保留，無客戶端證據**：ID 由伺服器配發（1..65535 循環，`nextBombId` 初值 1），`or 1` 只避免配發 0。客戶端是否把 0 當作空值未證實，因此不改。未來若證實 0 合法，可刪除這個保護。 |
| 10.8 | C2S 270 的 `opt` 來源（`opt≥2` 當數量的前提） | **部分證實，推論未證實（第二十四回合更正歸屬）**：`sub_58EAEF` 以 `a2=*(this+2568)` 呼叫 `sub_58AF54`，後者以 `dword_929D78[17494*a2+2]`（`CItemInventoryNew`，每個 slot 一份）的 12-byte 向量（begin `+17487`、end `+17488`）做查找：以 `sub_5B8C57(obj+8 的值)` 得鍵（`obj+8` 是否為物品 id 未證實），比對記錄 `+4`、取 `+8` 最小者，回傳該記錄的**首欄位**（`sub_580E67`）。因此 slot（0..1）是本地角色索引的推論有依據，但**回傳的 `opt` 是記錄內容，不是 slot**，「首欄位即本地角色索引」並未證實。寫入這些 12-byte 記錄的程式碼未找到：`sub_580F51` 為刪除、`sub_581C73` 為建構、`sub_58225F` 以 `+0` 修改既有記錄，皆非寫入者；`sub_581A94`、`sub_581AF0` 作用於 212-byte 另一容器。若首欄位實際是物品序號或數值，伺服器 `opt≥2` 分支會把購買誤判為數量。需要寫入 `CItemInventoryNew` 向量的程式碼或實機封包佐證。未處理。 |
| 10.9 | `server/src/server/handlers/shop.ts` 中的 CA.exe 來源註解 | **第二十五回合已逐一反編譯核對，註解已更正**：(1) L141 原本把 `sub_58013E` 與 `sub_58BFE0` 合併為同一格式，實際上 `sub_58013E`（C2S 271 刪除）送 `{u32, [str secPass 若 sub_5CEA88(26)≠0], u32 bagIndex}`，`sub_58BFE0`（C2S 283 賣出）送 `{u32, u32}` 無 secPass 分支。(2) L530 `sub_53809C`（C2S 288）送 `u32 *(this+28166)`、`u32 count`、`count×[u32,u32,u32]`，格式已證實；但第一欄位是否為「本地角色 slot」、以及 `sub_536A91` 的用途，**未證實**，註解已改為未證實。(3) L705 secPass 前置條件本身已證實，但見 10.10。 | 格式部分已證實；第一欄位語意未證實。未處理。 |
| 10.10 | C2S 271（刪除道具）在出現 `str secPass` 時，伺服器讀取後**直接丟棄**，沒有任何驗證（`shop.ts` `handleDeleteItem`）。伺服器也沒有儲存任何二次密碼。 | `sub_58013E` 證實原生客戶端在 `sub_5CEA88(26)≠0` 時以 `CShopNexonPassCheckDlg`（Nexon Pass 驗證對話框）向使用者取得字串並隨封包送出。**未證實**：feature 26 在台版的實際值。文件 PROTOCOL_SPEC 1.2 記載台版為 `false`，但本回合未能在反編譯中重新定位該旗標表（`case 8` 出現多處，均非此表）。若台版實際為 `false`，此分支不可達，丟棄字串即為正確行為。 | **已決定（使用者，第二十六回合）：維持丟棄，不改程式。** 更正：先前文件稱「本專案沒有對應的帳號資料、無法在伺服器端驗證」不準確。C2S 309 購買路徑已以帳號密碼經 `verifyAccountPassword` 驗證，因此技術上可以比照辦理；本次依使用者決定維持丟棄。仍未證實：台版 feature 26 旗標值。若台版為 `true`，此分支即為無驗證的破壞性操作，需另行確認。 |
| 10.11 | C2S 7（`CLIENT_DIAGNOSTIC_LOG`）：原生送出端只寫一個 `str`（兩個送出點 `005A885A`、`005D090B`，即 `CA.exe.c` L381947、L419571；布局見 `server/docs/NATIVE_C2S_LAYOUTS.md`，由 `server/scripts/native-layouts/gen_table.py` 自動產生）。伺服器（`auth.ts` L936 起）先讀 `u8 severity` 再讀 `str`，與原生不符。以 `PacketWriter` 產生原生載荷餵入伺服器解析：`severity` 讀到 255，其後 `str()` 拋出 `PacketTruncatedError`，`handlers.ts` 的處理是**關閉該會話**。`server/tests/e2e.test.ts` L14794 也依同樣錯誤格式寫入，因此測試未能發現此錯位。 | **已修正（使用者決定：只讀一個 `str`）**。`auth.ts` 改為 `str` 一次讀取，尾端有剩餘位元組即整包拒絕；severity 固定 0（原生無此欄位）；e2e 測試改為原生格式並新增尾端拒絕斷言（`server/tests/e2e.test.ts` Diagnostic 段）。舊格式 `u8 severity, str` 的封包解析會失敗，依路由既有政策（截斷封包關閉會話）處理。 |

**第二十六回合決定**：依使用者指示，固定長度 C2S 封包改為嚴格（1.49）；只改有原生送出端寫入序列證據者。變長、可選尾端與未核對者維持寬鬆（10.3），不以猜測改動。

## 11. 第十七輪交叉盤點：剩餘未知、疑慮與決策（總表）

本節是第十七輪的總盤點。每一列都已對照程式、反編譯或既有文件重新核對；計數口徑在各列內註明。**本節不是完成宣告**：標示「需外部證據」或「需使用者決定」的項目，本地無法單獨解除。

### 11.1 本輪已解決（與先前記錄的更正）

| # | 項目 | 結論 |
|---|---|---|
| 11.1a | C2S 7 `CLIENT_DIAGNOSTIC_LOG` 錯位（10.11） | 已修正：服務器改讀單一 `str`（使用者於第十七回合前決定）。 |
| 11.1b | 先前記錄「C2S 145、135、153 寫入寬度與服務器不一致」 | **不成立，已更正**。當時把 C2S 145 誤配為 `GAME_THROW_DART`（實為 120）；`GAME_MATCH_START_READY_ACK`（145，`u8`）、`GAME_LATENCY_TIMING_SYNC`（135，5×`u32`）、`STAGE_CLEAR_FINISH`（153，3×`u8`）的服務器讀取（嚴格）與原生布局一致。 |
| 11.1c | C2S 47 送出點 | 原為「未找到送出點」，以變數間接解析補入：`CHECK_SSN` 送出點 `00493A3F`，布局 `str str`。C2S 9、70 亦由變數間接補入送出點，皆與既有布局一致。 |
| 11.1d | C2S 4 `CREATE_ACCOUNT_REQUEST` 台版布局（更正） | `00496D15`（CA.exe.c L136092）：`if (sub_5CDBF2(4) != 0)` 為真時走 A 分支；TW 遮罩不含 4，故走 **else** 分支，寫入 `u8 str u8 [str u8]`（`this+5148 != 0` 時為 `u8 str u8 str u8`，否則 `u8 str u8`）。此為台版可達的 **u8-first** 布局，先前「台版不送出」之結論為**倒置**，已作廢。原服務器 `auth.ts` 以 `r.str()` 開頭，首字節錯位，真實台版建立帳號會解析錯誤。**已修正**：`parseCreateAccountRequest` 依序試兩種布局（B 先，A 次），各須精確消耗整包，否則整包拒絕（第三十五回合，使用者同意）。`004985CD`（L137249）為 `str str str str str u8`，服務器布局相符。 |
| 11.1f | 使用者決定（第十七回合） | 289／299／300／310 重新收緊（已實作，1.51）；C2S 35 尾端兩字串維持寬鬆；10.4 依客戶端 UI 上限（證據待取得）；提交並推送本輪變更。 |
| 11.1g | C2S 3 與 C2S 4 的嚴格化（第三十五回合，使用者決定「修正 C2S 4 與 C2S 3」） | C2S 3 `CHECK_CHAR_ID_AVAILABILITY`：`str` 後僅允許 0 或 1 個 `u8`（00496AA6 `str u8`、00498367 `str`），其他長度整包拒絕。C2S 4 `CREATE_ACCOUNT_REQUEST`：兩種原生布局各須精確消耗，見 11.1d。`PacketReader.mark()/reset()` 供多布局試讀。測試：`server/tests/native-strict-reads.test.ts`、e2e 尾隨字節探針。 |
| 11.1h | 使用者決定（第三十八回合）：SmartStream `rem==0` | `unpackSmartStream`：`rem==0` 為合法空流（`CISmartStream::SetBuffer` sub_6991E0 不讀 compFlag），回傳空陣列；`rem>=1` 仍需 compFlag，未知 compFlag 拒絕。測試 `server/tests/protocol.test.ts` 已更新。**RESCUE_COIN 7 字節**：先前判定為非原生並決定拒絕，已更正。重新核對後此分支對應原生 C2S 113 布局 `u8 action, u16 x, u16 y, u8, u8, u8, u32`（讀完 action 與座標後剩餘 7 字節），使用者重新決定**保留**（第三十八回合）。原註解「Legacy synthetic shape」已更正為原生布局。 |
| 11.1e | `server/docs/NATIVE_C2S_LAYOUTS.md` | 新增，181 列，由 `server/scripts/native-layouts/gen_table.py` 自反編譯產生。服務器讀取欄為文字啟發式，不取代逐項判斷。 |

### 11.2 未知／疑慮的分類計數（第十七回合）

| 類別 | 數量 | 解除條件 | 本地可否解決 |
|---|---|---|---|
| §3 外部證據阻擋 | 16 | Windows 實機、真實 CA.exe 互通、官方規則、實機抓包 | 否 |
| §4 平台或協定限制 | 5 | Bun 能力、TLS／加密協定、IPv4 wire 格式 | 否 |
| §5 刻意設計 | 6 | 不做，附理由 | 不適用 |
| §6 營運決策 | 12 | 營運者或法務決定 | 否（程式無法替代） |
| §7 刻意保留的硬編碼 | 25 | 協定、安全或結構常數 | 不適用；其中 7.4、7.14、7.19、7.22、7.24 仍含未證實來源 |
| §8 驗證缺口 | 6 | 實機、正式資料演練、多行程限流 | 否 |
| §9 未呼叫 builder | 58 | 觸發條件的實機證據 | 否（40 項觸發未證實；14 項處理端未定位，見 §9） |
| §10.3 寬鬆尾端讀取 | 51 | 逐項核對送出端分支（見 11.3） | 部分 |
| §10.4 文字 `.slice(0, N)` | 64 | 政策已決定（依客戶端 UI 上限），**客戶端上限證據未取得** | 未解（需進一步反編譯追蹤輸入控制項） |
| §10.10 C2S 271 secPass | 1 | 已決定（a）維持丟棄；台版 feature 26 關閉 | 已決定 |

### 11.3 尚未收緊的寬鬆讀取（55 處中的主要群組）

- **C2S 4 `CREATE_ACCOUNT_REQUEST`**：台版可達的兩個布局已逐行核對：`00496D15` else 分支 `u8 str u8 [str u8]`（首字節為 u8，服務器錯位，見 11.1d）；`004985CD` `str str str str str u8`（服務器相符）。**已依使用者決定修正（見 11.1d、11.1g）。台版 A 布局的 `[str u8]` 尾段是否存在由 `this+5148` 決定，線上不可見，兩者皆接受。**歧義**：若同一封包同時精確符合 A 與 B，以 B 解讀。**
- **C2S 35 `REGISTER_ACCOUNT_AND_PT_ID`**：原生布局 `str×5, u8, str, str`（單一送出點）。服務器讀前 6 欄，尾端兩個 `str` 被忽略且**語意未知**。**使用者決定（第十七回合）：維持寬鬆**，不改。
- **C2S 36 `REGISTER_PT_ID`**：原生 `str str u8`，服務器讀取順序為 `password, ptId`。兩個字串的語意順序**未證實**，不改順序，只能在解析後檢查尾端長度；列為待查。
- **C2S 46 `RECOVER_PASSWORD_QUERY`**：送出點含 `[cond]`，保留寬鬆。
- **C2S 84 `UPDATE_ROOM_SETTINGS`**（2 個送出點，布局不同）、**87 `CHANGE_ROOM_MAP`**（2 點，布局不同）、**113 `GAME_PLAYER_EVENT_ACTION`**（14 點，多變體）、**3 `CHECK_CHAR_ID_AVAILABILITY`**（2 點，`str u8` 與 `str`）：多變體布局，保留寬鬆（變體判定需逐分支核對）。
- **C2S 289／299／300／310**：第十七回合已重新收緊（1.51）。
- **C2S 309 `SHOP_BUY_ITEM_WITH_PASSWORD`**（第三十六回合已解決為「台版不可達」）：送出點 `0058EAEF` 以 `sub_57B69C(309)` 寫入，門控 `sub_5CDBD9(1)`（韓國遮罩位元）；TW 遮罩為 8，故台版不送出。服務器 `shop.ts` 的寬鬆讀取（`remaining >= 2 ? str : ""`）保留，對台版無影響；布局未逐欄核對。

### 11.4 文件與程式的剩餘疑慮（已知，未在本輪處理）

- ~~`server/docs/PROTOCOL_SPEC.md` 缺 C2S 302 條目~~（第三十六回合已補：送出點 `004BC236`，0 bytes）。
- `README.md` 與 `.env.example`：`BNB_BIND_HOST` 預設 `0.0.0.0` 與示例 `127.0.0.1` 不一致（已知，註解標示為本地開發設定，未改）。
- `CA.exe.c` 已依用戶指示放回根目錄並由 Git 追蹤；第四十七回合以 `cmp` 核實與 `references/decompilation/CA.exe.c` **逐位元組相同**（先前「僅兩處行尾空白不同」之敘述已過時）。
- 反編譯核對工具（`server/scripts/native-layouts/gen_table.py`）改讀根目錄 `CA.exe.c`，新 clone 可重現。


## 12. 第四十回合交叉盤點（指向整合文件）

完整盤點、機械掃描基線與決定清單見 `server/docs/UNKNOWNS_CROSSCHECK.md`；可重現計數見 `server/scripts/audit/scan_unknowns.py`。本節只記錄對上文狀態的變更：

| # | 變更 | 依據 |
|---|---|---|
| 12.1 | **S2C 76 flag≠0 已實作（builder）**：提供 `smartBlob` 時編碼 `u8 flag` + SmartStream；生產端仍不送出（觸發未證實）。原「builder 未實作」之敘述已更正 | `sub_5D3E91`、`sub_6974B0`、`sub_697660`（`CA.exe.c` L422278、L596384、L596527）；`server/tests/s2c-76.test.ts` 3/3 |
| 12.2 | §4.1 Bun TCP backlog：安裝的 `bun-types` 1.4.5 中無 `backlog`（0 次），**型別層已證實**；運行時未實測 | `node_modules/bun-types` 搜尋 |
| 12.3 | §10.4 文字上限：反編譯中無 `SetLimitText`／`LimitText`／`EM_SETLIMITTEXT`；`0xC5` 為 UI 模板 ID，非上限值。**來源仍未找到** | `CA.exe.c` 搜尋 |
| 12.4 | §9 未呼叫的 `buildS2C*` 為 58 個構造器，對應 **60 個 opcode**（228／229／230 共用 `buildS2C228ChatNotice`） | `server/tests/unsent-builders.test.ts`；`server/docs/PACKET_CATALOG.md` |
| 12.5 | `PROTOCOL_SPEC.md` §5 行 468 的 S2C 55「NOP」引用 `L171347`，該行不屬於分派，**引用失效，未證實** | `CA.exe.c` L171347 所在函式 |
| 12.6 | `OPEN_ITEMS` §11.2 的寬鬆讀取與文字截斷計數不可重現；以 `server/scripts/audit/scan_unknowns.py --list` 為準。第四十回合：先前記錄的 LENIENT_TAIL 42 無法重現，本回合首次掃描為 39，收緊 10 個 opcode 後為 **27**；TEXT_SLICE 64 | 固定正規式重算 |
| 12.8 | **原生布局生成器修正（`server/scripts/native-layouts/gen_table.py`）**：(a) `layout()` 遇到無關物件的 ctor/dtor 即停，致 C2S 29、46、279 截斷，已修正；(b) 新增 `CSendPacket::sub_57B69C(obj, op)` 重開點（= `sub_695DF0(obj, op, 2)`，以新 opcode 重開同一封包物件），送出點由 281 增至 **301**，有送出點的 opcode 由 161 增至 **176**；(c) 虛表寫入以 `vt+N` 標示，**槽號與寬度的對應未證實，不推論寬度**；(d) 重開點找不到寫入者標為「未解析」，不視為空載荷；(e) 分支合併以逐分支覆寫（29、46、279、4、5、38、77、271、274），每條附行號 | `CA.exe.c` L338448（`sub_57B69C`）、L595219（`sub_695DF0`）、L296056（送出範例）；`sub_695650` 經虛表 CSendPacket 0x7BF714 槽 +68 = `0x696070`（寫 2 位元組）、`sub_695670` 經槽 +72 = `0x696100`（寫 4 位元組） |
| 12.9 | **依原生布局收緊（第四十回合，依使用者決定執行）**：C2S 84（`str str` 或 `str str u8 u8`）、87（`u16` 或 `u16 u32`）、279（`u32 str str u8` 或 `u32 str str str u8`；缺省不再補 `confirmFlag=1`）、46（`str str str`）、271（`u32 u32` 或 `u32 str u32`）、283（`u32 u32`）、5（`u8 u32` 或 `u8 u32 u16`）、82（`u16 u32`）、21（`u16 u32 str` 或 `u16 u32 str u8`）、77（`u8 cnt, cnt×u8, u8`；空載荷的大廳同步路徑已移除）。非原生長度整包拒絕。e2e 載荷依原生補齊（279 補 `u8`、77 補 `filter`）。新增 `PacketReader.hasExactly(n)` | `server/docs/NATIVE_C2S_LAYOUTS.md`；`server/tests/e2e.test.ts` |
| 12.10 | **未收緊、保留（未證實或影響面未核）**：(a) C2S 65 `SAVE_MY_PAGE_PROFILE`：原生僅一個送出點，為 10 欄位 `u8 str str u8 str u8 str u16 str u8`；伺服器另有「公會建立」分支（`u8 str str`，`u8 str`），**原生對應封包未證實**，多個 e2e 依賴此分支，本回合未移除；(b) C2S 279 第三個 str 的門控（`sub_5CDBD9(1)` 與 `(64)`）與 `0058EBFE` 變體的實際差異未逐欄核對，服務器以長度判定；(c) 其餘 LENIENT_TAIL 18 處（見掃描清單）未逐一反編譯核對，**維持原樣**，不視為已證實；(d) `handleRoomInvite` 之 INVITE 房間索引與 sn 未使用（以會話房間為準），屬設計選擇 | 掃描清單；`NATIVE_C2S_LAYOUTS.md` |
| 12.11 | 驗證：`bun run check` 386 pass／0 fail（exit 0，先 typecheck 後全測）；`tsc --noEmit` exit 0（不經管道）；`server/tests/e2e.test.ts` 79／0。**`check` 之後才修改之 PROTOCOL_SPEC 與本節，須以 `docs-consistency` 再驗**（見本回合最終驗證） | `/tmp/r40/check_r40b.log`、`/tmp/r40/e2e_r40d.log` |
| 12.12 | **第四十一回合：收緊與未證實項**：(a) C2S 35 `REGISTER_ACCOUNT_AND_PT_ID` 原生為 `str×5, u8, str×2`（`0049AB07`，線性無分支；`sub_695FE0` 寫 1 位元組），伺服器改為精確消費。**語義未證實**：原生 u8 為 `LOBYTE(v17) = (this+1780 == 4)` 的旗標，伺服器仍讀為 `gender`；`this+1780` 的來源與值 4 的意義未查證，改寫語義須使用者決定。(b) C2S 101、304、307 原生皆為單一送出點（`0055B5B0`、`005BA82D`、`005C3330`），伺服器改為精確消費；測試中 C2S 35 的非原生三字串載荷已改為原生形態（ptId 仍在 str3，語義不變）。(c) C2S 143 既有實作為整長校驗（`2+strLen+2 == remaining`），本回合僅將窺視改寫為顯式守衛，行為不變。(d) 分類器（`server/scripts/native-layouts/server_reads.ts`）原僅看路由 case 區塊，委派給 handler 函數的 opcode 被誤標為 `none`；本回合改為跟隨委派函數體，並讓宽松尾段優先於精確檢查（混合者保守標為 lenient）。修正後：strict 54、lenient 7（C2S 6、11、38、65、75、274、309，保留）、min-guard 55、none 65。(e) `none` 的 65 個 opcode 於文本上無長度守衛，其中部分為固定寬度讀取（越界時 `PacketTruncatedError` 關閉連線，非整包拒絕）；本回合未逐一核對，列為待辦。(f) 掃描器（`scan_unknowns --list`）本輪：LENIENT_TAIL 18，機械命中合計 140。 | `server/docs/NATIVE_C2S_LAYOUTS.md`；`server/scripts/native-layouts/server_reads.json` |
| 12.13 | **S2C 270–275、277、280 在 `S2C_OP` 中無定義**，伺服器不送、不列為封包；但客戶端 `CUserMarketStage::sub_574380`（L331698）之 switch 對 270、271、272、273、274、277、280 有讀取器（`sub_5725C0`、`sub_5725A4`、`sub_57226C`、`sub_5734F0`、`sub_5736F5`、`sub_573991`、`sub_572277`），275 僅呼叫階段鉤子 `sub_57175A`（不讀封包）；原 `PROTOCOL_SPEC` §5.6 之 `261,270..280` 已拆分更正：`261` 歸 §5.4（`sub_4B9E08`），`sub_57224C` 僅為 `CUserMarketStage` 包裝函式，`sub_57175A` 為 stage 鉤子不讀封包；「台版停用」說法未證實。§5.5 範圍 `104..130,267` 更正為 `CExchangeStage` 之 `126..129`（104–125 為 ROOM_／GAME_／LADDER_／CHAT_，267 為 NOTICE_STRING_LIST_267）。S2C 55 自 §5 表移除（未證實） | `S2C_OP` 反向名稱（`/tmp/r41/s2c_names.ts`）；`CA.exe.c` `sub_57224C` L330012、`sub_57175A` L329554、`sub_574380` L331698（switch 分派）|
| 12.14 | **第四十二回合結論與收緊**：(a) **C2S 38 與 274 收緊為精確消費**（分類器 lenient 7→5；`scan_unknowns.py --list` 之 LENIENT_TAIL 18→15、機械合計 140→137）：38 原生為 `u8 mode, u8 count, count×(str, u32), u8 local_slot, u32 key`，尾段無條件寫出，缺尾或多餘位元組整包丟棄；274 僅接受 `u8 u8 u32` 或 `u8 u8 u32 str`（`00541682` 之 `str` 為條件寫入）。e2e 新增 274 一位元組尾段負面用例（變異檢驗：舊代碼使 `equip_1` 變為 2001 而失敗）。38 之尾段寬度依調用上下文推定，未由虛表直接證實。(b) **`Wave/GameReady`**：條目 17793 位元組；RIFF 本體（fmt＋data 17568，結束於 17612）與 RIFF 長度 17604 完全吻合；差 181 位元組為 data 之後附加的非 RIFF 區塊（起始 `ID3`，版本位元組非 ID3v2，內含 `UTF8_Title`… 字段名），用途未證實，不影響 RIFF 解析。(c) **CharTE／EmoTE `.idx`**：首 u32 為解密鍵，解密後計數 3046／3005 吻合；`.idd` 條目 3045／3004 為明文，CharTE 另有 `IDDX/*` 之 `PACK` 容器（`u32 csize, u32 usize, zlib`，內層含 `bvat`、`icr` 等子標籤），內層格式未完全解析；EmoTE 無 zlib 頭，格式未辨識；服務器不讀取，不影響功能。(d) **§4.1 Bun TCP backlog 運行時**：`bun.exe` 1.4.5 內嵌 `node:net` 兼容層呼叫 `Bun.listen` 時不傳 backlog，`server/src/server/app.ts:314` 亦不傳；應用層不可配置，預設值未證實（承接 12.2）。(e) **`Mp3dec.asi`**：客戶端音訊解碼插件（推定：`Mss32.dll` 含 `*.asi` 掃描字串，`CA.exe` 無直接引用）；`CxDefault.fft` 於 `CA.exe` 與 `Mss32` 均無引用，不屬服務器範圍 | `server/src/server/handlers/shop.ts` `handleShopAuth`、`handleEquipItem`；`server/tests/e2e.test.ts`；`Wave/GameReady` 與 `CharTE` 探針 `/tmp/r41/probe_*.ts`；`bun.exe` strings `/tmp/r41/bun_strings.txt`；`server/src/server/app.ts:314` |
| 12.15 | **第四十三回合：C2S 6、11、75 收緊為精確消費**（分類器 lenient 5→2；`scan_unknowns.py` LENIENT_TAIL 15→9、機械合計 137→129）。(a) C2S 6 `ENTER_CHANNEL_AUTH`：原生僅 `sub_5D893D`（A：`u8 cnt`，每條目 `str, u32, u32`，尾端 `u8, u32, u32`）與 `sub_5D8A3F`（B：每條目 `str, u32`，尾端 `u8`）；`sub_5D8879` 無尾端且無調用者，不接受。舊版 `r.skip(remaining)` 寬鬆尾端已移除。(b) C2S 11 `WEB_TOKEN_LOGIN`：原先判為「無送出點」；已找到原生送出函數 `sub_5D85A0`（`enc_str(id, 0x11223344)`、`enc_str(GI, 0xAABBCCDD)`、`raw16`、`u32`），服務器改為精確消費，行為仍為 `NOT_REGISTERED`（不把 GI 當密碼）。(c) C2S 75 `CREATE_ROOM`：反編譯確認普通版式（`sub_4CAC9F`）為 `u8 flag∈{0,1}, str, [str], u8 cnt, cnt×u8, [u8]`；交換版式為 `str, str, u8, u8, cnt×u8, u32`（`sub_4CB60D`；`sub_4DD5CF()` 恆為 1，無 mode）或 `…, u8 mode, u32`（`sub_4CC28E`、`sub_4CD379`）。原以剩餘長度啟發式判定 title-first 的 `handleCreateRoom` 已改為兩組精確解析，失敗即整包丟棄。測試中 13 處非原生 C2S 75 載荷已依原生形態補齊（`.u32(0)`、`.u8(0)`、`.u8(0).u8(0)`），用例意圖不變。(d) **已知限制**：`NATIVE_C2S_LAYOUTS.md` 對 C2S 6 只列 `u8 str u32` 一個站點，因生成器線性掃描未跟進子函數 `sub_5D893D`／`sub_5D8A3F` 的寫入，表格不完整；C2S 6 以 `PROTOCOL_SPEC` §6.1 與本列為準。(e) 分類器 `server_reads.ts` 新增一層委派（`try/parse/read*(r)` 輔助函數納入分析），否則 C2S 75 會被誤判為 `none`。(f) 尚未收緊：C2S 65（公會建立分支，待使用者決定）、309（台版不可達，處理方式待決定）。負面路徑：C2S 274 有一位元組尾段之負面用例；C2S 6、11、75 之負面路徑未另立用例。驗證：`bun test` 386 pass／0 fail（exit 0）；`tsc --noEmit` exit 0 | `CA.exe.c` `sub_5D893D` L426235、`sub_5D8A3F` L426276、`sub_5D8879` L426200、`sub_5D85A0` L426066、`sub_4CAC9F` L182130、`sub_4CB60D` L182613、`sub_4CC28E` L183256、`sub_4CD379` L184061；`server/src/server/handlers/auth.ts` `handleChannelEnter`、`handleWebTokenLogin`；`server/src/server/handlers/lobby.ts` `handleCreateRoom`、`tryExchangeCreateRoom`、`tryNormalCreateRoom` |
| 12.16 | **第四十三回合：C2S 65、309 收緊；分類器 lenient 歸零**（分類器 lenient 2→0；`scan_unknowns.py` LENIENT_TAIL 9→2、機械合計 129→122）。(a) **C2S 65 `SAVE_MY_PAGE_PROFILE`**：依使用者決定「嚴格＋保留公會建立」。原生 10 欄位（`sub_5495CD`）精確消費；公會建立為非原生形態 `u8 slot, str name, str notice`（之後無內容），精確接受。其餘長度整包丟棄。(b) **C2S 309 `SHOP_BUY_ITEM_WITH_PASSWORD`**：依使用者決定「依 CA.exe 布局精確化（即使不可達）」。`sub_58B871` 寫入 `str`、`u32`、`u32`（即 C2S 270 購買體接於密碼之後）；服務器改為 `tryStr` + 恰 8 位元組，驗證密碼與扣款前即整包丟棄。寫入宽度的依據：讀取 `CA.exe` 中 `CSendPacket::\`vftable'`（VA `0x7BF714`，以自寫 PE 解析）得 +40 → `sub_695670`（u32 包裝）、+48 → `sub_6956C0`（str 包裝）、+52 → `sub_6956E0`（encStr）、+56 → `sub_695710`（raw），與 `gen_table.py` 之寫入器對應一致。**未證實、未強制**：原生 309 路徑之類型門控 `sub_44525F(item+20)==35`，與目錄 `slot_type`（種子資料為 1、2 等項目內編碼）之對應未證實；故服務器未以類型限制 309。(c) **殘餘機械命中（2 處，判定為誤報）**：`game.ts` L422–423 之 `r.remaining >= 2 ? r.u16() : 0`，位於 L418–420 之 `r.remaining === 5 || === 6` 條件之後，長度已固定，預設值不可達。(d) 測試：e2e 中 C2S 65 公會建立用例補一個空公告字串（`str("")`），名稱已存在之判斷不變；其餘 C2S 65、309 載荷已為原生形態。`bun test` 386 pass／0 fail；`tsc --noEmit` exit 0 | `CA.exe.c` `sub_58B871` L355196、`sub_58EAEF` L358013、`sub_5495CD`（C2S 65）；`CA.exe` VA `0x7BF714`；`server/src/server/handlers/social.ts` `handleMyPageOrGuildSave`、`handleGuildCreate`；`server/src/server/handlers/shop.ts` `SHOP_BUY_ITEM_WITH_PASSWORD` 分支 |
| 12.17 | **§4.1 Bun TCP backlog 運行時已證實**：以 `gh api` 於標籤 `bun-v1.4.5`（commit `a7733435`）讀取源碼。呼叫鏈：`Bun.listen`（上游 server/src/runtime/socket/Listener.rs，主機分支）→ `SocketGroup::listen`（上游 server/src/uws_sys/SocketGroup.rs，無 backlog 參數）→ `us_socket_group_listen` → `bsd_bind_listen_fd`（上游 packages/bun-usockets/src/bsd.c L1197：`us_internal_bind_and_listen(..., 512, ...)`）。僅 `listen_fd` 路徑（上游 libusockets.h L413）帶 backlog 參數，但 `Bun.listen` 主機監聽不走此路徑。結論：應用層不可設定；有效值 = `min(512, somaxconn)`。 | 上游 bsd.c L1187–1197、Listener.rs L258 與 L532–545、SocketGroup.rs L143–166（皆為標籤 bun-v1.4.5）；`app.ts:314` 唯一 `Bun.listen` 呼叫（未傳 backlog） |
| 12.18 | **第四十三回合後續核對**：(a) 309 類型門控：`sub_44525F(item+20)` 為混淆位元組讀取器（XOR 解碼＋校驗，`CA.exe.c` L67538），與 `handleShopBuy` 中 36／38 尾段規則所用之讀取器相同，故「目錄 `slot_type` ↔ 原生類型碼」之映射已有共享讀取器之支持；但原生 309 僅接受類型 35，而種子目錄無 35（商品類型為 1、2 等），強制門控會使全部現行商品拒絕。**目前狀態：維持未強制（代碼現況；未經用戶決定，屬待決事項）**。強制會使全部現行商品拒絕，且類型 35 之語義未證實；是否強制須由用戶決定，不得視為已決。(b) S2C 178、179、266：已列於 PROTOCOL_SPEC §5 組件表（`CBulaComponent` L655、`CStageClearComponent` L660），12.x 原「未列」之項已完成 | `CA.exe.c` `sub_44525F` L67538；`server/src/server/handlers/shop.ts` `handleShopBuy`；`server/docs/PROTOCOL_SPEC.md` L655、L660 |
| 12.7 | ~~`CA.exe.c` 為已追蹤檔，工作樹中被刪除（` D`），待使用者決定還原或正式刪除~~ **已更正**：使用者決定以獨立 commit 刪除，已由 `a785c11` 完成（見 UNKNOWNS D1）；根目錄 `CA.exe.c` 不得還原 | `git show --stat a785c11` |

## 13. 第十八回合：最終交叉盤點（機械掃描＋逐項反編譯核對）

**本節不是完成宣告。** 第十八回合重新核對了 §3–§11 的主要條目，並以 `server/scripts/audit/scan_unknowns.py --list` 重跑機械掃描（合計 122 命中）。以下分三類：本回合已實作、已核對為誤報或設計、仍未解且本地無法單獨解除。

### 13.1 本回合已實作（每項皆有反編譯或程式依據）

| # | 項目 | 處置 | 依據 |
|---|---|---|---|
| 13.1a | C2S 306 `COUPLE_DIVORCE` 原生布局為恰好 `u8`（送出點 005BA899）。原實作以 `r.u8()` 讀取，短封包會丟出截斷錯誤、尾隨位元組被靜默接受 | 改為 `hasExactly(1)`，不符即整包丟棄（`server/src/server/handlers/social.ts`） | `CA.exe.c` 中 `sub_5BA899` 寫入 `sub_695630(v10, n2)`；`NATIVE_C2S_LAYOUTS` 第 163 列 |
| 13.1b | 離婚通知：伴侶角色若在本地角色列表中找不到，原實作以 `Math.max(0, -1)` 回退為槽位 0，會把離婚通知送給錯的角色 | 找不到時略過槽位通知，仍重新同步 couple 狀態 | `social.ts` 同一分支 |
| 13.1c | C2S 274 送出點注釋：005BA899 同一函式另送 C2S 306 | 注釋補註（已於 01bccee 提交） | `CA.exe.c` L74、L24 |

### 13.2 已核對：誤報或設計（不改）

| # | 掃描項 | 結論 |
|---|---|---|
| 13.2a | `OR_ONE_FALLBACK` 3 處：`game.ts` L141、L642、L673 的 `(rm.nextBombId & 0xffff) \|\| 1` | 伺服器內部炸彈序號，非客戶端輸入。0 映射為 1 是為避開「無」的語意，**原生是否允許 0 未證實**，但不由客戶端決定，維持原樣 |
| 13.2b | `CLAMP` 7 處 | `context.ts` L925、`social.ts` L129 為天數計算；`shop.ts` L1396 為 RTT；`social.ts` L1005 與 `shop.ts` L1025 為 S2C 185 的 u8 寫入限制（7.23，協定限制）；`lobby.ts` L332 見 13.3b |
| 13.2c | `NOT_IMPLEMENTED` 5 處 | `config.ts` L254 為 QMark 預設關閉的設計閘門（C2S 285 已由 `shop.ts` L1563 處理）；`cp950.ts` 兩處為 CP950 不可映射字元的 `?` 替代，屬設計；`smartstream.ts` L102 對未知 compFlag 拒絕（既定規則）；`packet.ts` L424 的 `isConnect` 僅限 degree 0，屬既定限制 |
| 13.2d | 測試 skip：`server/tests/board-bounds.test.ts` L16 `skipIf(!assetsPresent)` | 依 `Fx` 資源是否存在決定，**新 clone 會略過**；不是功能缺口，但本地驗證需要資源檔 |
| 13.2e | 硬編碼 `127.0.0.1` | `config.ts`（L503、L1059）、`index.ts` L21、`rooms.ts` L295、`session.ts` L53–55 中，部署必需的公開 IP 預設值已列於 §6.7；`config.ts` L1165–1182 有 loopback 啟動警告。其餘為本地／測試用途 |

### 13.3 仍未解（本地無法單獨解除）

| # | 項目 | 為何未解 | 解除條件 |
|---|---|---|---|
| 13.3a | ~~**C2S 81 `CREATE_PRACTICE_ROOM` 原生布局互相矛盾**~~ **已解決（第十八回合續，見 §14）**：原列 `u8 u8 u8 u32` 為生成器誤判：`NATIVE_C2S_LAYOUTS` 記為 `u8 u8 u8 u32`（004CCCE2），但反編譯 `CNormalLobbyStrategy::sub_4CCCE2` 顯示 `u8 count`（`sub_5D949D`）後接 `count × u8`（每槽 `sub_4879BC` 結果 `& 7`，或 12），無明顯 u32。服務器與 e2e 則接受 `u8 cnt, skip cnt, 可選 u32` | 生成器不處理迴圈，列表數字不可採信；需追蹤 `sub_5D949D` 的整數來源與 `sub_4DD9AC` 之後是否另寫入 | 完成 `sub_43827E` 來源與寫入寬度核對後，改為精確布局；在此之前**不改行為** |
| 13.3b | ~~`lobby.ts` 練習房寬鬆讀取~~ **已解決（§14）**：改為 `u8 count` 加恰好 `count` 位元組，其餘整包丟棄 | — | — |
| 13.3c | ~~`game.ts` L422–423 `remaining >= 2 ? u16 : 0`~~ **已解決（§15）**。原敘述：RESCUE_COIN 分支：第十八回合重新核對，該分支的外層條件對 `RESCUE_COIN` 不檢查長度，故任意長度都會進入；可選座標讀取仍屬寬鬆讀取。先前記錄的「已判誤報」更正為「未解」 | 需逐一核對 RESCUE_COIN 各變體（7 位元組、≥8 位元組、3–4 位元組）的送出點與尾段，見 §11.3 之 C2S 113 | 完成 C2S 113 RESCUE_COIN 各分支之原生布局核對 |
| 13.3d | `TEXT_SLICE` 64 處（`.slice(0, N)`） | 客戶端輸入框上限證據未取得（§10.4，R3）。已確認 CA.exe 中無 `SetLimitText`／`EM_SETLIMITTEXT` | 找到客戶端文字控制項的實際長度限制來源 |
| 13.3e | `UNVERIFIED_MARK` 41 處 | 多為 §3、§7 已列的未證實條目（relay_mode 語意、rabbit ID 上限、官方經濟值等） | §3 各項之外部證據 |
| 13.3f | §3 外部證據阻擋 16 項、§4 平台限制 5 項、§6 營運決策 12 項、§8 驗證缺口 6 項 | 需要實機 CA.exe 互通、Windows 實機、官方規則、營運或法務決定；本地無法解除 | 見各節之解除條件 |
| 13.3g | 309 類型 35 門控（§12.18） | 代碼現況為未強制；**尚無用戶決定**（待決） | 用戶決定，或官方資料證明目錄類型與 35 對應後再評估 |
| 13.3h | S2C 270–280 客戶端讀取器（§12.13） | 伺服器不送、枚舉未定義；「台版停用」未證實 | 台版封包樣本或客戶端行為證據 |

### 13.4 第十八回合的驗證

- 全套 `bun test`：386 通過、0 失敗（實作後重跑）。
- `tsc --noEmit`：exit 0。
- 已撤銷一項錯誤修改：曾嘗試以無條件讀取取代 `game.ts` L422–423，但 RESCUE_COIN 分支無長度守衛，已還原（見 13.3c）。
- **未新增**針對 13.1a、13.1b 的專屬單元測試；行為由既有 e2e（COUPLE_DIVORCE 的 `u8(0)` 用例）覆蓋，但不含短封包與尾隨位元組用例。

## 14. 第十八回合續：C2S 81 `CREATE_PRACTICE_ROOM` 布局與嚴格化

| # | 項目 | 結論與處置 | 依據 |
|---|---|---|---|
| 14a | 原生布局（**第四十七回合更正：此列「無 u32」為錯誤**） | **`u8 count`，`count` 個 `u8` 槽位代碼（每槽 `sub_4879BC` 結果 `& 7`，或 12），然後恰好一個 `u32`**。該 `u32` 為 `call 0x4df1d3`（`sub_43827E(this+15)`）之回傳值，經 `call 0x695670`（虛表 +0x48，4 位元組寫入器）寫出（`0x4CCD87..0x4CCD90`）。第十八回合續把它誤判為「無尾段」，導致伺服器 `hasExactly(count)` 丟棄所有真實客戶端的建立練習房封包（變異驗證：5 個 e2e 用例失敗）。已修正為 `r.remaining === count + 4`。原列 `u8 u8 u8 u32` 為生成器對迴圈的誤判（線性掃描無法展開 `do…while`） | `CA.exe.c` `CNormalLobbyStrategy::sub_4CCCE2`（L183790 起）：`sub_5D949D`（`sub_43827E(this+8)`，混淆整數）、`sub_695630`（thunk → 虛表 +0x40 → `0x695FE0`，1 位元組寫入，已核實）；`sub_695670`（thunk → 虛表 +0x48 → `0x696100`，4 位元組，已核實）、`sub_4879BC`、`sub_4DD9AC`／`sub_437FB8`（寫物件狀態，非封包寫入） |
| 14b | 服務器 | `lobby.ts` `handlePracticeRoom`：`remaining < 1` 或 `hasExactly(count + 4)` 不符即整包丟棄（不建立房間、不回應；第四十七回合起含 u32 尾段，見 14a）；槽位值域另由 17o／17t 檢查；原本的可選 u32 與 `min(cnt, remaining)` 寬鬆跳過已移除 | `server/src/server/handlers/lobby.ts` |
| 14c | 測試 | `server/tests/e2e.test.ts` 三處 C2S 81 載荷移除多餘的 `u32(0)`（`u8(1).u8(slot)`）；全套 386 通過；tsc exit 0 | `check20.log` |
| 14d | 文件與分類器 | `gen_table.py` 新增 81 覆寫；`NATIVE_C2S_LAYOUTS.md` 第 60 列更新；`server_reads.json` 81 與 306 由 none 更正為 strict（306 為 §13.1a 的同一輪更正） | `server/scripts/native-layouts/` |
| 14e | 已更正（見 17o、17t） | 槽位代碼的合法範圍（0..7 與 12）現由服務器檢查（`isNativeLobbySlotCode`）；原列「服務器忽略其值」已不成立。仍未決：`sub_43827E(this+8)` 的上限未證實，因此 `count` 不另設上限，僅依封包長度約束。 | — |
| 14f | 已更正（見 17t） | 短封包與尾隨位元組的整包丟棄已有 e2e 負向用例（`e2e.test.ts` 約 L1147–1158）。 | — |

## 15. 第十八回合續：C2S 113 RESCUE_COIN（subType 15）原生布局與嚴格化

| # | 項目 | 結論與處置 | 依據 |
|---|---|---|---|
| 15a | 原生送出點 | 唯一送出點為 `0044EB32`（`possible_ctor_or_dtor_3(…,113)` 後以 `v10 \| 0xF0` 寫動作位元組，低四位為槽位）。其他 16 個 C2S 113 送出點中，多數以常數高四位寫入（非 15）；`0044E498`、`00508BE0`、`0051D02B` 的高四位來自變數（`v14`、`v13`），**未逐一排除其為 15**（列為 15h） | `CA.exe.c` L74889（送出）、L74605／L74772（其他子類型） |
| 15b | 原生布局（動作與 x/y 之後） | `u8 freeUsed`（n7）、`u8 target`（a2，受害隊友槽位）、`u8 cashFlag`（= 1 − freeUsed）。免費 `(1,t,0)` 結束，**恰 3 位元組**。現金 `(0,t,1)` 接 `u32 itemId`、`u8 charIdx`，再接**單一 `0xFF`**（無字串，`sub_695630(255)`）或**非空 `str`**（`sub_6956C0`，u16 長度前綴） | `0044EB32` 的 `sub_695630`／`sub_695670`／`sub_6956C0` 寫入序列（L74880–L74925） |
| 15c | 服務器（舊） | 有 `remaining ≥ 8`、`=== 7`、`3..4`、`=== 5` 四條分支；`=== 7` 把第一位元組當目標（實為 freeUsed）、`3..4` 允許多餘的 charIdx、`=== 5` 無原生來源；全部為非原生形態 | 舊 `game.ts` L431–L477 |
| 15d | 服務器（新） | RESCUE_COIN 先要求 x/y 與三個固定位元組（`remaining < 7` 即丟棄）；目標位元組必須指向有人的槽位，否則整包丟棄；免費須恰 3 位元組；現金須 `u32 ≠ 0`、`charIdx` 後為 `0xFF` 或非空 `str` 恰好到尾端；其他形態整包丟棄，不產生任何副作用 | `server/src/server/handlers/game.ts` |
| 15e | 測試 | e2e 中 RESCUE_COIN 用例改為原生形態（`u8(0).u8(target).u8(1).u32(item).u8(0).u8(0xFF)`）；拒絕類用例原本即為非原生或矛盾形態，保留其預期；全套 386 通過 | `server/tests/e2e.test.ts`（約 L7680–L7710、L10090、L10420、L12410–L12470） |
| 15f | 未證實 | 目標位元組 `a2` 的語意（為受害隊友槽位）由 `sub_43827E(this+48732) == a2` 推定，未以執行期證明；`charIdx`（v20）的語意未證實，服務器只用於判斷字串尾段；`u8 255` 作為「無字串」標記的解讀依反編譯 else 分支 | — |
| 15g | 未加專屬負向測試 | 非原生長度（如 4、5、6 位元組）的整包丟棄目前僅由程式碼覆蓋 | — |
| 15h | 未排除的送出點 | 見 15a：三個變數型高四位送出點需追蹤其值域，才能證明 RESCUE_COIN 只有 `0044EB32` 一處 | `CA.exe.c` L74605、L236565、L256611 |

## 16. 目錄整理與 `CA.exe.c` 放回根目錄（本回合）

| # | 項目 | 結論與處置 | 依據 |
|---|---|---|---|
| 16a | 伺服器目錄 | 伺服器原始碼、測試、文件與腳本集中至 `server/`（`server/src`、`server/tests`、`server/docs`、`server/scripts`）；`git mv` 保留歷史。根目錄保留 `.github/`、`.gitignore`、`README.md` 與客戶端資產（`CA.exe`、`Fx.idx`、`csysstr.ssd` 等）；工具鏈與設定範本已移入 `server/`（見 16j） | 伺服器以工作目錄（倉庫根）讀取客戶端資產與 `.env`，故執行入口與資產位置不變；`server/package.json` scripts 與 `server/tsconfig.json` `include`（`src/**`、`tests/**`）以 `server/` 為根 | `README.md` 專案架構；`server/docs/README.md` |
| 16b | 路徑引用 | 程式、測試、腳本、文件與 README 內的倉庫路徑統一改為 `server/…`；`server/` 內部相對 import（`../src/…`、`../../config.ts`）不變；腳本 ROOT 改為倉庫根（三層上溯）；需讀客戶端資產的測試改為倉庫根 | 全套 `bun run check` 386 pass／0 fail；`tsc --noEmit` exit 0（TypeScript 7.0.2，frozen lockfile） |
| 16c | `CA.exe.c` | 依用戶指示自 `references/decompilation/CA.exe.c` 放回根目錄並由 Git 追蹤（714,339 行，約 20 MB）。與 `a785c11^` 版本相比，僅兩處長註解行尾空白不同，以用戶指定的 `references/` 版本為準 | `cmp` 逐位元組一致 |
| 16d | 反編譯引用 | 程式註解與文件中的 `references/decompilation/CA.exe.c` 改指根目錄 `CA.exe.c`；`references/` 仍不提交 | `docs-consistency` 路徑檢查；`gen_table.py` 改讀根目錄檔案 |
| 16e | 可重現性 | `gen_table.py` 由根目錄 `CA.exe.c` 重新產生 `NATIVE_C2S_LAYOUTS.md`，與搬移前位元組一致（181 列、sites 301）；`opcode_coverage.ts --rows` 產生的表格補入 `OPCODE_COVERAGE.md` 原缺的 31 列（僅新增列，無刪改）；`build_packet_catalog.py` 重新產生 `PACKET_CATALOG.md`，差異為路徑前綴與 `server_reads.json` 目前的分類（`none`／`lenient` → `strict`／`min-guard`），原檔已落後於腳本 | 三支腳本皆 exit 0 |
| 16f | 啟動驗證 | 於 `server/` 執行 `bun run start`（loopback）啟動，資產全部找到，無 fallback 警告；`gen_multisvr.ts` 輸出正常 | 啟動日誌 |
| 16g | 未變更 | 協定行為、驗證結論與外部阻擋項（§3、§4、§6）皆未因本次整理改變；`scan_unknowns.py` 總計 118（`LENIENT_TAIL` 0） | `scan_unknowns.py --list` |
| 16j | 工具鏈移入 `server/` | `package.json`、`tsconfig.json`、`bun.lock`、`.bun-version`、`.env.example` 以 `git mv` 移至 `server/`。伺服器執行時工作目錄必須是倉庫根（客戶端資產以相對路徑讀取、Bun 自動載入 cwd 的 `.env`），故 `server/package.json` 的 `start`、`dev`、`gen:multisvr`、`backup*` 以 `cd .. && bun run server/src/…` 執行；`typecheck` 於 `server/` 執行；`test` 為 `cd .. && bun test server/tests`（測試依賴倉庫根的資產路徑）。`.env` 仍在根目錄（由 `setup` 從 `server/.env.example` 建立）。`setup.ts` 以檔案位置推算路徑，不依賴 cwd。CI 以 `working-directory: server` 執行 | 於 `server/` 執行 `bun install --frozen-lockfile`（lock 未變）、`bun run check`（390 pass／0 fail）；`bun run setup` 與 `bun run start` 實機驗證；`dev`、`backup:verify`、`backup:restore` 用法提示正確 |
| 16h | `TEXT_SLICE` 證據（§10.4） | 客戶端字串表 `csysstr.ssd`（`readSysStringsSmartStream` 解出 5,335 筆）含兩條輸入上限提示：暱稱「14 字元以內，一個中文字為 2 個字元」（`UserTitleDlgExplain`）與個人封號「1～7 個中文字或 2～14 個字元」（同一鍵 `UserTitleDlgExplain` 的第三段）。單位為客戶端定義之「字元／位元組權重」，與伺服器 `.slice(0, N)`（UTF-16 碼元）不同。這兩條提示所屬的輸入欄位與送出封包尚未定位（伺服器亦無對應更名 handler），故**不據此變更截斷行為**；§10.4 維持待證。`stringtable.ini`（114 筆）與 `csysstr.ssd` 其餘 5,324 筆未見其他上限提示 | 以 `server/src/protocol/smartstream.ts` 的 `parseSsi1File`＋`readSysStringsSmartStream` 解碼 `csysstr.ssd`、`readStringTableSmartStream` 解碼 `stringtable.ini`；未定位之送出點 |
| 16i | `CNMChangeNicknameFunc`（`CA.exe.c` L7461 起）| 屬 `CNMFunc` 家族，即 Nexon Messenger（NMCO）本地 IPC 訊息，不是遊戲 TCP opcode；`PROTOCOL_SPEC.md` §76 已將 `nmco3.dll`／`NMCOSrv.exe` 列為核心遊戲伺服器不需依賴的社群介面。因此暱稱更名的 14 字元上限屬社群端，不列為遊戲伺服器缺口，不新增 C2S 處理 | `CA.exe.c` `CNMFunc::sub_407C74`；`server/docs/PROTOCOL_SPEC.md` L76 |

## 17. 第十九回合：交叉核對、可選尾段收緊與文件修正（本回合）

| # | 項目 | 結論與處置 | 依據 |
|---|---|---|---|
| 17a | C2S 2 `LOGIN_REQUEST` 尾段 | 原生 `sub_5D8BD8`（`CA.exe.c` L426351）以 `possible_ctor_or_dtor_2(v17, 2, 2u)` 建立 opcode 2（L426384）；`u8 cnt∈{1,2}`（呼叫端 `5AA4C3` 門控）、每筆 `enc_str(id)`、`enc_str(pw)`，之後**無條件**寫入 16 位元組 HWID 與 u32 pcbang（L426443 起）。伺服器原本以 `if (remaining >= 16) skip(16)`、`if (remaining >= 4) u32()` 靜默放寬，已改為恰 20 位元組，不符則整包丟棄並回 `S2C 4 NOT_REGISTERED`，無副作用。 | `CA.exe.c` L426351–426480；`auth.ts` `handleLoginAuth(…, withHwidTail)` |
| 17b | C2S 31 `CHANNEL_REAUTH_CREDENTIALS` | 建構器 `sub_5D8494`（無 caller，見 3.10）只寫 `u8 cnt` 與憑證，無尾段；伺服器改為要求尾段為空（`withHwidTail=false`）。 | `auth.ts` 分派點；e2e「C2S 2 requires the exact HWID+pcbang tail…」 |
| 17c | C2S 76 `JOIN_ROOM` 尾段 | 原生只有兩種形態：hasPw=0（`004C7D37`，L180093）`u8 0, u8 cnt, cnt×u8`；hasPw=1（`004C4D93`，L177598）`u8 1, str pw, u8 cnt, cnt×u8`（前綴 `u8 1` 僅在 `sub_59DBD9()==128` 時送出，該分支的完整門控未另行證實）。伺服器原有「無來源的猜測分支」（`rem≥2 && u16≤rem−2 → str pw`）與未檢查結尾的尾段已刪除；空載荷與其他形態整包拒絕、不加入房間。`cnt∈{1,2}` 的上限沿用既有假設，原生 76 路徑之 `cnt` 上限未另行核對（列為未決）。 | `lobby.ts` `parseJoinRoomPassword`；e2e「C2S 76 JOIN_ROOM drops non-native tails…」 |
| 17d | C2S 76 測試呼叫點遷移 | 32 處 `.str("")`（非原生，舊寬鬆分支才接受）改為 `u8 0, u8 1, u8 1`；1 處 `str("pass")` 改為 hasPw=1 形態；1 處 `str("")+u8 1+u8 0+u32 0` 改為原生形態。伺服器只使用密碼，槽位位元組不被讀取，故行為中立。 | `e2e.test.ts`（JOIN_ROOM 呼叫）；全數通過 |
| 17e | C2S 8 `CRASH_DUMP_CHUNK_UPLOAD`（**語意錯誤已修正**） | 原實作把整段 payload 當成原始 chunk，`u8`、`u32` 表頭也計入位移，每塊多 5 位元組。反編譯兩個送出點：送出點 A `sub_5D06FA`（L419482）為 `u8 1, u32 n, raw[n]`，`n` 為 `ReadFile` 實際讀取量，上限 `0x3E80`；送出點 B `sub_5D137C`（L420066）為 `u8 0, u32 total`，無資料。客戶端以 S2C 9 的 `u32 offset` 決定下一塊讀取位置（`sub_4B8D42` → `sub_5D06FA(offset)`），故位移必須只計 `n`。現行：模式 1 要求 `remaining == n ≤ 0x3E80`，模式 0 要求恰 5 位元組；其餘整包丟棄且不 ACK、不改位移。`PROTOCOL_SPEC.md` §716 原寫「`raw[chunk]`」，已更正。 | `CA.exe.c` L419454–419495、L420043–420075；`auth.ts` `MAX_CRASH_DUMP_CHUNK_BYTES`；e2e「Pass-18: CrashDump」（變異：舊實作 0 pass／1 fail，已還原） |
| 17f | C2S 8 尚未驗證之處 | 客戶端收到新 ACK 後的實際續傳行為未以真實 `CA.exe` 互通驗證；伺服器仍不保存 chunk。列入 §3 外部證據（實機抓包）。 | §3 |
| 17g | C2S 75 尾段 | 已是精確長度（交換形態恰 4／5 位元組；普通形態恰 0／1 位元組），非靜默跳過，`lobby.ts:203`、`241` 的長度判定不需再改。槽位位元組的值域另由 17o 檢查。`optMax` 超出 2..8 時回退為 8 的行為仍為未決，見 17n。 |
| 17h | `C2S 1` 標籤更正 | 先前記錄的「C2S 1 `handleLoginAuth`／`sub_5D8BD8`」為錯誤標籤：`sub_5D8BD8` 是 opcode 2（見 17a）。`C2S_OP` 中無 opcode 1 的處理器。 | `opcodes.ts` `C2S_OP` 與 `auth.ts` 分派 |
| 17i | 生成器修正：送出點偵測 | `gen_table.py` 的 `CTOR` 正則已擴充為同時匹配 `CSendPacket::possible_ctor_or_dtor_[23](v, op)` 與 `CSendPacketBase::possible_ctor_or_dtor_[23](v, op, type)`（提交 `d4ba8d3` 的 diff 已核實）。送出點 301→307、有送出點 opcode 176→179；變動列為 2、6、8、11、31（列 6 新增 `005D8879` 一個送出點，該點後經 17p 判定為死碼）；76 與 8 的讀取欄更新為 strict。`server_reads.json` 同步覆寫（C2S 76、8 由 none 改 strict）。 | `NATIVE_C2S_LAYOUTS.md` 第 2、6、8、11、31、76 列；`PACKET_CATALOG.md` 同步 |
| 17j | 生成表的布局欄限制與寫入寬度 | 線性走訪會合併同一函式內的多個分支，因此布局欄仍為**近似**，不可直接作為協定依據；權威布局以 `PROTOCOL_SPEC.md` §6 與本文件為準。**寫入寬度已解決（本回合）**：以反組譯核實 `CSendPacketBase` 與 `CSendPacket` 兩張虛表（`0x7CE214`、`0x7BF714`）的 slot +0x40…+0x58：`sub_695630`=u8（`695FE0`，容量檢查 `n+1`）、`sub_695650`=u16（`696070`，`n+2`）、`sub_695670`=u32（`696100`，`n+4`）、`sub_695690`=u64（`696190`，`n+8`）、`sub_6956C0`=str（`6979B0`，u16 長度前綴後接位元組）、`sub_6956E0`=enc_str（`697AD0`，同 str 但經欄位變換 `sub_695B00`，XOR 與遞增金鑰）、`sub_695710`=raw[n]（`696210`，`n` 位元組經 `memcpy` `6692F0`）。`gen_table.py` 的 W 表已對應，生成表不再含 `?`。C2S 2、31 的讀取欄仍顯示 `none`，因分類器只檢查 `case` 區塊、未追蹤 `handleLoginAuth`；實際已由 17a、17b 精確化。 |
| 17k | 工具鏈位置與路徑 | 確認 `server/package.json`、`server/tsconfig.json`、`server/bun.lock`、`server/.bun-version`、`server/.env.example` 已在 `server/`（commit `23daf5d`）。`server/package.json` 之 `start`、`dev`、`gen:multisvr`、`backup*`、`test` 皆 `cd ..` 至倉庫根執行，因客戶端資產以根目錄相對路徑讀取、`.env` 位於根目錄。`setup.ts` 以 `serverDir` 判定工具鏈、`.env` 寫入根目錄，與此一致。`protocol.test.ts` 之 cwd 相對讀取依賴 `bun run test` 的 `cd ..`，已記錄於此。README L71 改寫為執行時行為（`bun run start`、`bun run test` 皆以根目錄為工作目錄）。 | `server/package.json`；`server/src/tools/setup.ts`；`README.md` |
| 17l | 掃描計數（當前） | `scan_unknowns.py --list`：LENIENT_TAIL 0、TEXT_SLICE 64、OR_ONE_FALLBACK 3、CLAMP 5、MARKER 0、NOT_IMPLEMENTED 5、UNVERIFIED_MARK 41；機械合計 118。§11.2 的舊計數（如 §10.4 54、§10.3 51）為不可重現之歷史數字，以本列為準。 | `scan_unknowns.py --list` |
| 17m | 未變更 | §3 外部阻擋、§4、§6 不因本回合改變；C2S 1 無原生布局條目之問題已由 17h 澄清；§10.4 文字上限的客戶端證據（暱稱 14 字元、封號 2–14 字元）仍無對應伺服器功能，行為不變。 | — |
| 17n | **未決：C2S 75 `optMax` 非法值** | C2S 75 普通形態 `flag≠0` 時的 `optMax` 若為 2..8 以外，現行回退為 8；原生是否有 clamp 或拒絕規則未證實。`optMax` 來源為送出函式 `sub_4CAC9F`（L182130）內 `*(u8*)(this+12)`，其呼叫端為 `CExchangeLobbyStrategy::sub_4CAF72`（L182316）。`this+12` 的寫入點在 `CExchangeLobbyStrategy` 本體內未找到；`CSlotViewerStrategyMaster` 的 `+12=8/9/5/10/11`（L305955 等）屬不同類別，不可採信。需要基底類別的建構或設定函式的證據，才能判定非法值行為。不以推測關閉。 | `CA.exe.c` L182130–182316；`lobby.ts` `tryNormalCreateRoom` |
| 17o | C2S 75 槽位碼值域（**已實作**） | 原生每個槽位位元組為 `sub_4879BC(…) & 7`（0..7）或常數 `12`（未開放槽位；`sub_4CAC9F` L182166、交換形態 X1 `sub_4CB60D` L182613、X2 `sub_4CC28E` 同規則）。伺服器 `tryNormalCreateRoom`／`tryExchangeCreateRoom` 原本以 `skip(cnt)` 不檢查值域；現改為任一值不在 {0..7, 12} 即整包拒絕（不回 S2C 79、無副作用）。新用例「C2S 75 CREATE_ROOM rejects slot codes…」：合法 `0,12` 建房；普通形態 `8`、`13` 與交換形態 `9` 無回應。變異：舊 `lobby.ts` 0 pass／1 fail（已還原並 `cmp`）。 | `lobby.ts` `isNativeLobbySlotCode`；`e2e.test.ts` |
| 17p | `005D8879`（C2S 6 布局 `u8 str u32` 的第二個送出點）**已關閉：死碼** | PE 掃描 `CA.exe`：`.text` 內全部 `E8`／`E9` 相對呼叫目標，以及檔案內任何 4 位元組值等於 `0x5D8879` 的絕對指標，皆無命中；同一掃描對已知目標 `sub_693100`（5 個呼叫點）可正確命中，證明掃描器有效。限制：不能排除執行期計算的間接呼叫；但靜態上無任何引用。布局 `u8 str u32` 仍由另一送出點 `004C55BA` 產生，伺服器既有接受行為不變。 | 二進位掃描（本回合） |

| 17q | C2S 79 `FOLLOW_USER_INTO_ROOM` 尾段（**已實作**） | 唯一送出點 `sub_4C070B`（`CA.exe.c` L173640–L173670，`possible_ctor_or_dtor_3(v9, 79)`）：`str 目標`、`u8 a3`、`u8 cnt`、`cnt`×`u8` 槽位碼（`sub_4879BC & 7` 或 12）、`u8 a4`、無條件 `u32 v7`（`sub_4DF1D3` 結果，條件 `sub_4DD5CF()!=0`，否則 0）。伺服器 `handleFollowUserIntoRoom`（`lobby.ts`）原本只讀 `str`、其餘靜默忽略，現改為精確解析：長度不符或槽位碼越界即整包丟棄，不查找目標、不回 S2C 80。`a3`／`a4`／`v7` 的語意未證實，伺服器不使用其值。測試：4 個既有 C2S 79 載荷補齊尾段；新增用例「C2S 79 FOLLOW_USER_INTO_ROOM requires the native …」（缺尾段、多餘位元組、槽位 9 皆無回應；原生形態對未知目標回 S2C 80 `CANT_JOIN_ROOM`）。變異：改前 `lobby.ts` 0 pass／1 fail（已還原並 `cmp`）。 | `CA.exe.c` L173640–173670；`lobby.ts`；`e2e.test.ts` |
| 17r | C2S 288 尾端精確（**已實作**）；C2S 81 `hasExactly` 統一 | C2S 288 `sub_53809C` 布局恰為 `u32, u32 count, count×(u32,u32,u32)`，總長 `8 + 12·count`。原伺服器只檢查 `remaining ≥ count·12`，尾端多餘位元組被靜默接受；現改為 `hasExactly(count·12)`，不符即走既有失敗分支（S2C 204 + 198，不發放道具、不扣款）。新增負向斷言（購物車正向用例之後，尾端一個位元組不發放道具）；探測的失敗回覆以 `drainQueue` 清除，避免污染後續 `waitForOpcode`。變異：改前 `shop.ts` 2 fail（已還原並 `cmp`）。C2S 81 與 288 的檢查統一為 `hasExactly`，語意不變，使生成器分類器（`server_reads.ts`）正確辨識為 strict（原 `!==` 形式被判為 min-guard／none）。 | `shop.ts` `handleShopCartBuy`；`lobby.ts` `handlePracticeRoom`；`e2e.test.ts` |
| 17s | 生成器與分類器（第四十七回合終） | `gen_table.py` 新增 79、288 覆寫（線性掃描對 79 誤記為 `str u8*6`、對 288 誤記為 `u32*5`，皆已改為迴圈感知的布局）。`server_reads.json` 覆寫（79、81、288 皆 strict；此前倉庫版 81 為 strict、重生版為 min-guard，已由 `hasExactly` 統一解決，不再分歧）。`NATIVE_C2S_LAYOUTS.md` 181 列、307 送出點；`PACKET_CATALOG.md` 重生。 | `server/scripts/native-layouts/`；`server/scripts/assets/build_packet_catalog.py` |
| 17t | 14 節殘留項更正（§14 列已同步） | §14e「槽位代碼未由伺服器檢查」已不成立：C2S 75（普通與交換形態）與 C2S 81 皆以 `isNativeLobbySlotCode`（值域 {0..7, 12}，見 17o）逐一檢查，越界即整包丟棄。§14f「無專屬負向測試」已不成立：C2S 81 短封包、多餘位元組與非原生槽位的負向用例位於 `e2e.test.ts` 約 L1147–1158。§14a 的布局（`u8 count`、槽位、`u32`）為現行正確描述。 | §14；`lobby.ts` `handlePracticeRoom`；`e2e.test.ts` |
| 17u | **地圖列表無法選擇（已實作）** | 根因：客戶端在 S2C 207 後讀取 `fxdynmapinfo.ssd`；快取缺失或版本不符時送 C2S 282（空封包，`sub_4DD5D3`）。伺服器原本把 282 靜默吞掉（`shop.ts` `QUICK_ACTION_ACK: return true`），且 S2C 207 版本欄位恆為 0，故客戶端表格永遠為空。修正：(1) `buildDynMapInfoSmartStream(maps)` 依 `sub_4DFE20` 反組譯布局產生 319 筆記錄（id＝Fx.idx 索引，類別 0，狀態 1，無權限閘），欄位順序與偏移見 PROTOCOL_SPEC 205 列；(2) C2S 282 回覆 S2C 205（每 IP 60 秒 30 次）；(3) S2C 207 u32 改為該表 SmartStream 版本（`smartStreamVersion`）。類別與篩選：`sub_4DFD98` 以 `this+18`（由頻道類型 `sub_59DBD9` 推得，一般 18／階梯 10／公會 77／交換 128 皆為 0）保留類別相符記錄，故全部設 0。**未證實**：名稱顯示欄位（+8、+80）與縮圖路徑 `Theme/<+156>`（以家族名稱為值）是否在客戶端畫面與資源中正確呈現，客戶端資源內未找到 `Theme/` 條目；需實機確認。地圖名稱為 Fx.idx 內部檔名（如 `Bula00`），非本地化名稱，`csysstr.ssd` 無對應鍵。 | 協定與 e2e 驗證；實機待確認 |

**本回合驗證**

- `bun test` e2e＋protocol：173 pass／0 fail（新增 C2S 76、C2S 8、C2S 2／31 負向用例）。
- 變異驗證：C2S 2 精確尾段（新用例 0 pass／1 fail）、C2S 76 舊寬鬆解析（新用例 0 pass／1 fail）、C2S 8 舊位移計算（Pass-18 0 pass／1 fail）；每次還原後以 `cmp` 核對。
- 生成器：`gen_table.py`、`server_reads.ts`、`build_packet_catalog.py` 皆由工作樹重新產生。
- `bun run check`（`server/`）：exit 0，393 pass／0 fail（含本回合新增的 C2S 75 槽位碼用例）。**第四十七回合終（本節之後的最終版）**：`bun run check` exit 0，394 pass／0 fail（含 17q 的 C2S 79 用例）；`bun test server/tests/e2e.test.ts` 84 pass／0 fail。
- 本回合另：寫入寬度以反組譯核實（17j）；`005D8879` 以二進位掃描判定為死碼（17p）；`scan_unknowns.py --list` 重核為 118（17l）。
- 第四十九回合：`bun run check`（`server/`）397 pass／0 fail；e2e（根目錄 `bun test server/tests/e2e.test.ts`）85 pass／0 fail。新增協定層用例（205 逐欄解析＋207 版本）與 e2e 用例（登入後 207 版本、C2S 282 → S2C 205 位元組相同）。`buildS2C205DynMapInfo` 已自 `unsent-builders` 移除（現由產線呼叫）。Windows `bun start` 修法（用戶選定 (a)）為本機 `.env` 設定，見 README，不改程式。

## 18. 第四十九回合：全面盤點（未知、疑慮、硬編碼、未實作）

本節為統一總表。狀態只使用下列五種：**已解決**（有反編譯或程式證據並已測試）、**內部行為**（非客戶端輸入，已文件化）、**外部阻擋**（本地無法取得證據）、**營運決策**（需營運者或用戶決定）、**未證實**（可再追查，本回合未完成）。不以推測關閉任何項目。

### 18.1 本回合已解決

| # | 項目 | 證據與結果 |
|---|---|---|
| 18.1a | 遊戲內「選擇地圖」列表空白（17u） | 第一層根因（已修正前狀態）：C2S 282 被靜默吞掉，S2C 207 版本恆為 0。已由 `buildDynMapInfoSmartStream` 回 S2C 205，207 版本與 205 一致（`660fccd`）。e2e 85/0、check 396/0。**實機未驗證**，見 18.4a。 |
| 18.1b | `buildS2C205DynMapInfo` 原登記為「伺服器不提供」 | 錯誤判斷，已移出 `unsent-builders` 並更新文件。 |
| 18.1d | 列表仍為空（第二層根因：205 記錄的 +205／+213 為 0） | 客戶端 `sub_4DDD7B` 讀 u8 +205、`sub_4DDF5F` 讀 u8 +213；`sub_4DE664`／`sub_4DE6DB` 要求其非零，因此 205 即使送達也會濾掉全部地圖（與截圖一致：左側面板有 `Bonus01` 與縮圖路徑，列表為空）。修正：+205 = BMD 表頭 `maxPlayers`，+213 = BMD `teamMode`（`parseBmdMap` 現解析這兩欄；`getMapLobbyProfile`、`buildDynMapEntries`）。Fx.idx 319 張經 `readFxEntry` 解碼後皆為 `ver=1000`，`maxPlayers`∈{1,2,3,4,8}、`teamMode`∈{1,2,3,4}，全部在 1..255。BMD 無法讀取時退回 8／1 並記錄於 `warnAssetFallback`。測試：協定層新增「319 張皆非零」與 S2C 205/207 版本一致；變異（+205 寫 0）會 1 fail，已還原。e2e 85/0。**實機未驗證**，需用戶於 Windows 實機確認列表出現地圖。 |
| 18.1e | 資產路徑相對 cwd | `loadFxIdxMaps`／`loadFxGameData` 預設 `"Fx.idx"`、`"Fx.idd"`，相對於程序工作目錄。`bun start` 會 `cd ..` 至根目錄，正常；若直接在 `server/` 內以其他方式啟動，會找不到資產並退回空表（會記錄 `[assets]` 警告）。未改為以原始碼位置解析，以免與其他 14 個資產的既有慣例不一致。 |
| 18.1c | `CHANNEL_NO_LIMIT_MAX = 255` 的比較語意 | 反編譯 `CA.exe.c` L324351：`value > maxLevel` 才拒絕，上限含端點，因此 255 不擋任何合法值、250 會誤擋 251–255。註解已更正。被比較值是否為角色等級仍見 18.4e。 |
| 18.1d | `bombId = (n & 0xffff) \|\| 1` 的 `\|\| 1` 回退（3 處） | 計數器純伺服器內部，循環 1..0xFFFF，不會再產生 0；回退只涵蓋初始零值。已加註解。 |
| 18.1e | `shop.ts` `restrictDays`、`social.ts` `daysClamped` 的 `Math.min(255, …)` | 來源為 GM 指令或玩家檢舉的 u8 欄位，clamp 與 S2C 185 的 u8 寬度一致，屬協定限制（見 7.23），不是客戶端輸入的靜默改寫。 |
| 18.1f | Windows `bun start` 失敗（`assertAdminAccessConfig`） | 用戶選 (a)：`.env` 設 `BNB_BIND_HOST=127.0.0.1`。沙箱實測：該設定下即使 token 過短也能啟動；`0.0.0.0` 加短 token 則重現原錯誤。另實測 `0.0.0.0` 且 `BNB_ADMIN_TOKEN` 為空時也能啟動（管理台自動僅綁 127.0.0.1）。 |

### 18.2 機械掃描（`scan_unknowns.py --list`，本回合重跑）

| 類別 | 數量 | 處置 |
|---|---:|---|
| LENIENT_TAIL | 0 | 已清零（§11、§17）。 |
| TEXT_SLICE | 64 | 客戶端輸入框上限未取得證據（§10.4、13.3d），見 18.4d。 |
| OR_ONE_FALLBACK | 3 | 內部 bomb ID，見 18.1d。 |
| CLAMP | 5 | 見 18.1e（3 處）與 `context.ts:925`、`shop.ts:1402`（時間差，內部）。 |
| NOT_IMPLEMENTED | 5 | `config.ts:254` qmark 旗標（已實作閘控，需明確設定）；`cp950.ts` 73、89 補代字元政策（`?`）；`packet.ts:424` degree 1..3 Connect 布局（見 18.4h）；`smartstream.ts:102` 非法 compFlag 拋錯（檔案解析防護）。 |
| UNVERIFIED_MARK | 42 | 多為 §3、§7 已列項目與註解用語，逐項見 18.3 與 18.4。 |

### 18.3 外部證據阻擋（本地不可解除；所需證據如下）

| # | 項目 | 所需證據 |
|---|---|---|
| 18.3a | §3.1–3.16 共 16 項（UDP 行為、keepalive 發送者、relay_mode 官方值、legacy 中繼格式、NAT 探測送出端、hole-punch 對應、Web/GI token issuer、Nexon Club discriminator、法定姓名、StageClear 權威等） | 真實 CA.exe 與台版伺服器互通封包、Windows 實機、官方規格。各項的解除條件見 §3 表。 |
| 18.3b | §4.1–4.5（TCP backlog 寫死 512、每 peer 獨立 UDP socket、DB 靜態加密、客戶端 TLS、IPv6） | 平台或協定限制，應用層無法解除。 |
| 18.3c | §8 驗證缺口（未與 CA.exe 互通、Windows 未測、備份未於正式主機演練） | 實機與正式環境演練。 |
| 18.3d | 客戶端 relay_mode 語意（`rooms.ts:1502`、`config.ts:32,205`） | 官方 relay_mode 實際值與 S2C 135 語意證據。 |

### 18.4 本地仍未證實（已追查至此，尚未完成）

| # | 項目 | 目前已知 | 尚缺 |
|---|---|---|---|
| 18.4a | 205 名稱與縮圖（實機） | 名稱欄位 +8／+80 使用 Fx.idx 內部檔名；縮圖路徑為 `"Theme/"+(+156)`（反組譯 VA `0x4E0078` 的 `push` 參數證實）；`Fx.idx`、`CharTE.idx`、`EmoTE.idx` 內無 `Theme/` 條目，圖片是否存在未證實。 | 實機截圖確認列表顯示與縮圖。 |
| 18.4b | C2S 75 flag≠0 版型末位元組 | **已解決（§19.2）**：為交換選取對話框的列表索引，不是人數。 | — |
| 18.4c | C2S 75 Ladder／Normal 的 u32 尾段 | **已解決（§19.3）**：為地圖列表所選位置（`sub_4DF1D3(this+15)`），伺服器以此選圖，超界退回 302。C2S 79 尾段之 u32 仍未在 79 送出函式內直接證實（伺服器不使用）。 | 79 送出函式的直接證據（僅影響 79 的 u32，不影響本回合決定）。 |
| 18.4d | TEXT_SLICE 64 處的客戶端輸入上限 | 已確認暱稱 14 字元（中文 2）、封號規則來自 `csysstr.ssd`；CA.exe 中無 `SetLimitText`。對應封包與多數截斷點未定位。 | 客戶端文字控制項長度來源。 |
| 18.4e | 等級上限 `sub_5ED43B` 的被比較值 | 比較方向已證實（18.1c），被比較的 12 位元組記錄 +20 欄位語意未證實。 | 該記錄的來源與欄位定義。 |
| 18.4f | `mannerFlag`（`lobby.ts` 房間設定的 u8） | 伺服器只存放與回送；客戶端用途未證實（與 §7 之房間 flag 相關）。 | 客戶端房間設定 UI 或旗標語意。 |
| 18.4g | RESCUE_COIN `a2`、`charIdx` 與 `sub_43827E(this+8)` 上限、C2S 76 `cnt` 上限、C2S 38 短尾 | 見 §15、§17 既有記錄。 | 逐項反編譯核對。 |
| 18.4h | `packet.ts:424` degree 1..3 Connect 布局 | 目前僅支援 degree 0 初始問候；未見客戶端送出 degree 1..3 的證據。 | 客戶端送出 degree 1..3 之樣本或反編譯證據。 |
| 18.4i | S2C 55 送出點、S2C 270–280 客戶端讀取器 | 未找到送出點；枚舉未定義。 | 台版封包樣本或客戶端行為證據。 |
| 18.4j | C2S 309 `sub_44525F(item+20)==35` 門控（§13.3g） | **外部證據阻擋（§19.4）**：送出端 `sub_58EAEF` 條件為 `sub_44525F(record+20)==35 && sub_5CDBD9(1)`。`record+20` 由客戶端商品記錄以加密結構解碼（`sub_44525F` 讀取 `record+8` 指向的結構並以 XOR 校驗），伺服器的 `shop_catalog` 無此欄位，也無法由本地資產重建。`sub_5CDBD9(1)` 讀取混淆全域 `this_1` 的位元遮罩，TW 值未知。 | 商品表中每個 309 商品的解碼後 `+20` 值與 TW 客戶端 `this_1` 遮罩值，或官方商品資料。 |

### 18.5 營運決策（程式無法替代）

§6.1–6.12 不變。本回合新增待決：`068ab18`、`16240e6`、`808684d` 已推送但未經用戶同意，是否追認或撤回尚未決定；`d554b67` 撤回與否尚未決定。

**用戶決定（第五十回合，已依決定執行，見 §19）**：C2S 71 改為交換選取索引；C2S 75 歸屬與尾段依反編譯更正；d554b67 及已推送之 068ab18、16240e6、808684d 經用戶追認全部保留；C2S 309 門控要求強制，但因外部證據阻擋（18.4j）未能實作，行為維持原樣。

### 18.6 文件與程式的殘留（已知）

- §11.4 的 `README` 與 `.env.example` 的 `BNB_BIND_HOST` 預設不一致（`.env.example` 為本機開發範本，屬有意設定，未改）。
- 反編譯參考目錄 `references/` 未納入版控（§8）。

### 18.7 本回合驗證

- `bun run check`（`server/`）：397 pass／0 fail（typecheck 通過）。（第五十一回合重跑為 398 pass／0 fail，見 §21。）
- e2e（根目錄 `bun test server/tests/e2e.test.ts`）：85 pass／0 fail。
- `cmp CA.exe.c references/decompilation/CA.exe.c`：一致。
- Windows `bun start` 方案：沙箱實測三組設定（見 18.1f）。

## 19. 第五十回合：用戶決定之執行與結果

用戶於本回合就三項反編譯相關結論作出決定，以下依決定執行並以反編譯證據與測試驗證。

### 19.1 C2S 71（`CHANNEL_CHAT_TOGGLE`）：交換選取索引，非密語開關

- 證據：位元組樣式 `6a 47`（push 0x47）於 `.text` 共 23 處，唯一後接 CSendPacket 建構子的是 0x4A63DD（`sub_4A63C9`）。呼叫者 `CA.exe.c` L158476、L179914、L182061；送出點 L150364。原生沒有任何路徑以 71 關閉密語。
- 伺服器（`social.ts`）：僅接受恰好一個 u8，丟棄其值，**不改變 `whisperEnabled`**。`whisperEnabled` 目前無原生封包將其設為 false，欄位與 S2C 24 分支保留（`lobby.ts`）。
- 文件：`PROTOCOL_SPEC.md`、`PACKET_CATALOG.md`、`NATIVE_C2S_LAYOUTS.md` 的 71 列已更正；`opcodes.ts` 保留常數名 `CHANNEL_CHAT_TOGGLE` 並註明歷史名稱。
- 測試：`e2e.test.ts` 密語段改為「71 的 0 與 1 皆不阻擋密語，兩個位元組的 71 被丟棄」；變異（71 恢復為密語開關）造成 Pass-18 1 fail，已還原。

### 19.2 C2S 75 交換 flag 形態末位元組：選取索引，非人數

- 證據：`sub_4CAC9F` 尾端寫入 `*(this+12)`（L182174）；`this+12` 由 `sub_4CABB1`、`sub_4CABBE` 寫入，值為 `sub_4CAB0D()`（選取對話框結果；取消為 −1）。
- 伺服器：`tryExchangeLobbyCreateRoom` 讀取並丟棄該 u8，房間人數固定 8。
- 測試：新增 `C2S 75 exchange flag form`（`selIdx=3` 不改變人數）；變異（以 selIdx 作為人數）造成 1 fail，已還原。

### 19.3 C2S 75 歸屬與 u32 尾段

- 歸屬（PyClassInformer）：`sub_4CAC9F`→Exchange、`sub_4CB60D`→Ladder、`sub_4CC28E`→Mission、`sub_4CD379`→Normal。`lobby.ts` 原註解與函式名（將 `sub_4CB60D` 等稱為交換）已更正為 `tryStandardLobbyCreateRoom`（Ladder／Mission／Normal 的 `str str` 形態）與 `tryExchangeLobbyCreateRoom`（flag 形態）。
- u32 尾段：Ladder 為 `sub_4DF1D3(this+15)`，該函式回傳 `sub_43827E(this+15)`，即地圖列表所選位置；`this+15` 由 `sub_4DE545` 從登錄檔 `LastSelectedDynamicMapIdx` 還原，寫入端 `sub_4DE5E4` 寫入 `sub_4DDAF2(位置)`（id，與 205 表 `id = 位置` 一致）。Normal 為 `sub_4CCDBC` 的所選地圖；Mission 為常數 0。
- 伺服器：`selectedMapFromTail`（0＝未選，預設 302）；其餘交由 `rooms.createRoom` 驗證，超界退回 302。`ruleFlags` 不再由此欄位填入（固定 0）。
- 測試更正：`怪物大作戰`（0x11223344，超界）→ mapId 302；空標題（0x44，有效）→ mapId 68；Ladder 測試（0x12345678，超界）→ mapId 302。
- 殘留：Mission 與 Normal 的 5 位元組尾段無法以位元組區分（兩者皆為 `u8 mode + u32`）；`n2` 的持久化語意仍未證實（見 18.4f）。

### 19.4 C2S 309 門控（用戶決定：強制）→ 外部證據阻擋，未實作

- 送出端：`sub_58EAEF` 僅在 `sub_44525F(record+20)==35 && sub_5CDBD9(1)` 時送出 309（寫入 `sub_58B871`：Nexon Pass 密碼對話框、item id、數量）。
- 無法在伺服器實作的原因：(1) `record+20` 由客戶端商品記錄解碼（`sub_44525F` 讀取 `record+8` 指向的結構，以 XOR 與校驗欄位得出），伺服器的 `shop_catalog`（`store.ts` L205–214）只有 `slot_type`、`part_slot`、價格、天數與數量，沒有對應欄位；(2) 無法由本地資產重建商品到該位元組的對應；(3) `sub_5CDBD9(1)` 讀取混淆全域 `this_1` 的位元遮罩，TW 版值未知。現行 309 處理（`shop.ts`）仍為：驗證 Nexon Pass 密碼，失敗回 `NEXON_PASS_MISMATCH`，成功才交給 `handleShopBuy`。
- 所需證據：每個 309 商品的解碼後 `+20` 值與 TW 客戶端 `this_1` 遮罩，或官方商品資料。在取得前，強制檢查將是捏造的規則，故未實作；行為維持原樣。

### 19.5 d554b67 與已推送提交

用戶決定全部保留（追認）：`d554b67`、`068ab18`、`16240e6`、`808684d`。

### 19.6 本回合驗證

- `bun run check`（`server/`）：398 pass／0 fail，exit 0（含 docs-consistency）。
- `tsc --noEmit`（`server/`）：exit 0。
- `bun test server/tests/e2e.test.ts`（根目錄）：86 pass／0 fail。
- `bun test server/tests/protocol.test.ts`（根目錄）：93 pass／0 fail。
- 變異（皆已還原並以 cmp 確認）：71 恢復為密語開關 → Pass-18 1 fail；交換 selIdx 作為人數 → 1 fail。


## 20. 第五十一回合：商城無法進入（診斷，待用戶確認，未修改行為）

**症狀**：用戶回報「商城無法進入」。未提供錯誤訊息、停止步驟、單機／多機、`BNB_PUBLIC_IP` 與 `BNB_SINGLE_SHOP` 設定、啟動 log。**尚未實機重現，未找到已證實的根因。**

**已證實（反編譯 `CA.exe.c`，唯讀）**：
- S2C 263 的 u8 旗標寫入 `dword_929D6C+228`（L180362，分派點 `sub_4C86A2` 所在函式，L180340 起）。
- `sub_529AFB`（L269441）：`+228 != 0` → 送 C2S 316（頻道內原地進入商城）；`+228 == 0` → 送 C2S 37（arg 11）→ 等 S2C 48 → 連 Shop TCP。
- S2C 48 讀取（`sub_529E8D`）：u8 ok, u8 flag, u32 srvKey（讀後丟棄）, u32 ip, u16 port。
- `sub_529AFB` 在 `+228==0` 分支開頭有守衛（L269441 起）：若 `sub_5A9F9E(dword_929D6C)`（即 `dword_929D6C+104` 指向的物件）非零且其 `+28` 非零，則呼叫 `sub_589DB9` 送 **C2S 269 `u8 0`**（`SHOP_OPEN_OR_TAB_READY`）並 return 0，**不送 C2S 37**。
- 伺服器對 C2S 269 只回 **S2C 198**（現金餘額，`shop.ts` L1487–1490），不回 S2C 261 或 48。因此若守衛被觸發，客戶端不會進入任何商城流程，畫面上表現為「點了沒反應」。這與用戶回報的症狀相符（單機、預設設定、點擊後完全無反應）。
- **未證實**：`+104` 物件的 `+28` 何時為非零（未辨識寫入者）。守衛是否被觸發，尚無證據。

**未證實（推論，需實機或更多反編譯證據）**：
- C2S 38 的 token 取自 `dword_92AAF4+8`（`sub_5B988A` 附近）。`dword_92AAF4` 為 guessed-type 全域變數，與 QMARK 串流的關聯未證實；其值與 S2C 48 ticket 的關係亦未證實。
- `L169200–169232` 區段（`CCreditStage` 處理函式內）與 C2S 38 token 來源未定案。
- 由上述推論：在 `BNB_SINGLE_SHOP=false`（預設）時，原生客戶端可能無法提交 Shop TCP ticket。這**尚未證實**。

**候選方案（未套用，須用戶確認）**：將 `BNB_SINGLE_SHOP` 預設改為 `true`（原生客戶端走 C2S 316 / S2C 261 路徑，伺服器 e2e 已覆蓋此流程）。此為行為變更，且會影響 `protocol.test.ts` 預設斷言與 `e2e.test.ts` Pass 45、`protocol.test.ts` TOKEN_TTL 測試（需顯式 `singleServerShopMode: false`）。未經實機重現，不套用。

**需要用戶提供的證據**：
1. 實際錯誤訊息或停在哪一步（例如進入商城按鈕無反應、出現哪個對話框、是否出現 S2C 261／48）。
2. 單機或多機；`BNB_PUBLIC_IP`、`BNB_SINGLE_SHOP`、`BNB_SHOP_PORT` 的實際設定。
3. 伺服器啟動 log 與商城操作時的伺服器 log（尤其 `[session:*/shop]` 與 token 相關拒絕訊息）。

**觀察（與商城無直接關係，未證實）**：診斷 log 中 game TCP 埠收到 `GET ` 前綴並觸發 rolling key mismatch（疑為 HTTP 探測）。

**診斷 log（已加入，非行為變更）**：`server/src/server/shop-trace.ts`。伺服器每次收到 C2S 37／38／269／316／317 都會印出 `[shop:<session>/<role>] recv …`；各分支（C2S 37 的拒絕／單服／多服、C2S 38 的靜默丟棄與拒絕、C2S 316 的接受與拒絕）亦會印出結果。log 不含 ticket、token、密碼。

判讀方式（請用戶在伺服器運行時重現一次，並貼出 `[shop:` 開頭的行）：
- **沒有任何 `[shop:` 行**：客戶端未送出商城封包，問題在客戶端前段（按鈕、狀態或 `sub_529AFB` 守衛），例如只出現 C2S 269 的守衛路徑時，log 只會顯示 `recv SHOP_OPEN_OR_TAB_READY(269)`。
- **只有 `recv SHOP_OPEN_OR_TAB_READY(269)`**：守衛分支被觸發（見上文），下一步追 `+104` 物件 `+28` 的寫入點。
- **`recv STAGE_TRANSITION_REQUEST(37)` 後出現 `denied`**：列出 account／activeChar／canEnterShop／stage，可直接判斷拒絕條件。
- **出現 `separate-shop mode -> S2C 48 ok=1`**：伺服器已回應；若客戶端仍無反應，問題在 S2C 48 之後的 Shop TCP 連線或 ticket 提交，需對照 `shop:<session>/shop` 的 `C2S 38` 行。
- **`C2S 38 dropped silently`**：伺服器未回覆的情況，最可能是尾段長度與原生布局不符，需比對 remaining 數值。

## 21. 第五十一回合：再盤點、驗證與整理（誠實結論）

**結論**：本回合**未能使全部未知項目完整解決**。已完成的是：重新核對既有待辦、把商城問題定位到客戶端守衛、加入可由用戶實機產生證據的診斷 log。其餘仍為「未證實」或「外部阻擋」，見下表。

### 21.1 本回合已完成並驗證

| 項目 | 結果 |
|---|---|
| 待辦：`protocol.test.ts` 重跑 | 93 pass／0 fail（改動前後皆然）。 |
| 待辦：`unsent-builders.test.ts` L30 誤標 205 | 已不存在於現行檔案（搜尋 `205`／`DynMap` 無命中），check 通過，視為已關閉。 |
| 待辦：`cmp CA.exe.c references/decompilation/CA.exe.c` | 一致（CMP_OK）。 |
| 待辦：`docs-consistency` | 6 pass／0 fail。 |
| 待辦：§18.7 數字 | 已加註 398 pass／0 fail（本回合 check）。 |
| 原始碼 `TODO`／`FIXME`／`XXX`／`HACK` 標記 | `server/src` 中 0 處。 |
| 商城「無反應」守衛定位 | `CA.exe.c` `sub_529AFB` 守衛（§20），以診斷 log 待用戶實機驗證（commit `b8c71fe`）。 |
| `bun run check` | 398 pass／0 fail（commit `b8c71fe` 狀態）。 |

### 21.2 仍未解（逐項狀態）

| 項目 | 狀態 | 所需證據或工作 |
|---|---|---|
| 商城無反應的根因（§20，守衛 `dword_929D6C+104` 物件 `+28`） | **未證實** | 用戶實機重現並提供 `[shop:` log；`+28` 寫入者需大量反編譯（本回合追查 `+104` 為跨類別通用欄位，未能定位）。 |
| 遊戲內地圖列表的縮圖與實機顯示（§18.4a） | **部分解除，實機待驗** | `Theme/` 條目存在於 `Fx.idx`（41 筆）。319 張地圖中 305 張的主題鍵完全相符；其餘 14 張（如 `forest21`、`kfg01`、`xmas15`）大小寫不同，已改由 `themeKeyFor` 送出 Fx.idx 的正規寫法。客戶端是否大小寫不敏感仍未證實；實機顯示需截圖確認。 |
| C2S 38 token 來源（§20） | **未證實** | 需實機 log 與反編譯 `L169200–169232` 區段定案。 |
| §18.4d 文字輸入框上限（64 處 TEXT_SLICE） | **未證實** | 客戶端 `SetLimitText` 或控制項長度來源未定位。 |
| §18.4e 等級上限被比較值（`sub_5ED43B`） | **未證實** | 12 位元組記錄 +20 欄位定義未定位。 |
| §18.4f `mannerFlag` 語意 | **未證實** | 客戶端房間設定 UI 或旗標語意未定位。 |
| §18.4g RESCUE_COIN `a2`、`charIdx`、`sub_43827E(this+8)` 上限、C2S 76 `cnt` 上限 | **未證實** | 逐項反編譯核對，本回合未進行。 |
| §18.4h `packet.ts` degree 1..3 Connect 布局 | **未證實** | 需客戶端送出 degree 1..3 的樣本或反編譯證據。 |
| §18.4i S2C 55 送出點、S2C 270–280 客戶端讀取器 | **未證實** | 未找到送出點；需台版樣本或行為證據。 |
| §18.4j C2S 309 `sub_44525F(item+20)==35` 門控 | **外部阻擋**（§19.4） | 商品記錄加密結構解碼的證據。 |
| §3 外部證據阻擋 16 項、§4 平台限制 5 項、§6 營運決策 12 項 | **外部阻擋／營運決策** | 見各節；本地無法解除。 |

### 21.3 尚未處理的誠實揭露

- 本回合沒有對 `sub_529AFB` 守衛做任何行為改動；商城問題在用戶提供實機 log 前不視為已修正。
- `docs/OPEN_ITEMS.md` §18.4 的「未證實」項目多數需要獨立的反編譯工作（每項數小時），不應在單一回合宣稱完成。
- 以上「已完成」只指本回合實際執行並有輸出證據的項目。

### 20.1 已觀測證據與修正（第五十二回合）

用戶於伺服器運行時重現，提供以下 log：

```
[shop:3/channel] recv STAGE_TRANSITION_REQUEST(37) len=7 stage=11 account=1 activeChar=1
[shop:3/channel] C2S 37 arg=11 separate-shop mode -> S2C 48 ok=1 publicIp=127.0.0.1 shopPort=27025 (ticket issued, value not logged)
[shop:4/shop] recv SHOP_SERVER_AUTH(38) len=22 stage=14 account=0 activeChar=0
[shop:4/shop] C2S 38 rejected: role=shop token=0 canEnterShop=n/a -> S2C 19 u8=1
```

**解讀（已觀測，非推測）**：
- 客戶端確實走 separate-shop 路徑：收到 S2C 48 ok=1 後連上 Shop TCP 27025。
- 客戶端隨後送出的 C2S 38 **token=0**，因此伺服器在 shop 連線上拒絕（S2C 19 u8=1）。
- 伺服器把 ticket 放在 S2C 48 的 u32 欄位，客戶端把該欄位讀為 srvKey 並丟棄（`sub_529E8D`），因此 C2S 38 不帶 ticket。這與 §20 的反編譯證據一致。
- 結論：在預設 `BNB_SINGLE_SHOP=false` 下，原生客戶端的商城入口**確定無法通過認證**。此為已觀測根因，不再是推論。

**修正**：預設改為 `BNB_SINGLE_SHOP=true`（`config.ts`）。客戶端收到 S2C 263 旗標 1 時走 C2S 316 → S2C 261(1) → C2S 38 token=0 的頻道內流程，與 `e2e.test.ts` 既有覆蓋一致。separate 路徑保留為顯式 `false`，並以 `false` 明確測試。

**未改動的原則**：不放寬 shop 連線的 token=0 拒絕。token 是認證依據，放寬會削弱安全性。

**待用戶驗證**：重新啟動伺服器（不設 `BNB_SINGLE_SHOP`）後，於大廳點商城，預期 log 為 `C2S 316 slot=0 accepted -> S2C 261(1)` 並進入商城；若仍失敗，請再貼 `[shop:` 行。

## 22. 「玩家人數已超過地圖限制，所以無法開始遊戲」（第五十七至五十八回合）

**用戶回報**：Village10 上仍出現公告（截圖兩次），且人數上限修正前後皆然。

**已由反編譯確認的機制**：
- 字串 key `SmallMapPlayer`（`Fx.idd`）；顯示函式 `sub_4D47D5`（`CA.exe.c` L190367 起）。
- 開始遊戲檢查 `sub_4D453A`（L190240）：`n2_2`＝已入座人數；若 `sub_4DD5CF()` 成立且所選地圖未被 `sub_4DDDAC` 排除，則 `n2_2 > sub_4DE7FC(地圖)` 時回傳 4。
- `sub_4DE7FC` → `sub_4DDB1E` 取得房間地圖列表記錄的 `+216`，再以它為索引呼叫 `sub_4E7D30`，讀 `CGameMapInfoList` 記錄的 **`+36`**。
- **`+36` = BMD spawn-point count（BMD +20）**：`sub_4E8597` 的堆疊區域配置為 `v40`＝`ebp-0x5C`，記錄 `+24..+48` 依序為 `n1000、n1000_2、v43(rows)、v44(spawnCount)、n8(maxPlayers)、v46、v47`。`sub_4E7EE5` 寫 `this+36 = a2[9]`，即 `v44`。
- `+40` 為 BMD maxPlayers（`sub_4E7D4A`，用於 `sub_4D3B85` 的隊伍容量）。
- 驗證數值：Village10（mapId 302）spawnCount **6**、maxPlayers 8；319 張中 spawnCount < 8 者 137 張。

**更正（第五十八回合）**：第五十七回合先前把上限改用 BMD maxPlayers（`+40`），並將 `+36` 誤記為 maxPlayers。這導致 Village10 仍允許 8 人，公告因此未消失。已改為 spawnCount。

**伺服器行為（本回合）**：
- `RoomManager.mapPlayerCap(mapId)` = BMD spawnCount 夾在 2..8（0xffff 與未知地圖為 8）。
- 建房：`maxPlayers = min(請求值, 地圖上限)`；`requestedMaxPlayers` 保留請求值。
- `setMap`：更新上限（換回大地圖時恢復請求值）；若目前入座人數超過新地圖上限則拒絕換圖。
- 房間因此在 Village10 上最多 6 人（既有測試原為 8，已改為 6 並註明理由）。
- S2C 205 `+216` 寫入 mapId（原為 0）；客戶端以它作為 CGameMapInfoList 的位置索引。

**未驗證（需實機）**：
- 客戶端 CGameMapInfoList 的位置順序是否與 Fx.idx 地圖序號一致（`+216 = mapId` 的前提）。
- 房間人數 `n2_2` 是否還計入其他項目（`sub_4D453A` 另加 `this+376` 的虛擬函式結果）。
- 換圖被拒時客戶端是否有回饋。
- 房間是否應保留 8 格而只在開始時檢查（原生行為的推測）；目前採「入房即限制」。

### 22.1 決定紀錄（代理選擇，已記錄理由）

- **已推送提交保留**：`068ab18`、`16240e6`、`808684d` 依 §19.5 已由用戶追認，維持不變。撤回已推送歷史的風險高於保留，且三者均有測試覆蓋（e2e 87/0、protocol 94/0）。§13 前段「待決」敘述為舊紀錄，以 §19.5 為準。
- **商城預設 `BNB_SINGLE_SHOP=true`（`19c7e13`）保留**：此為分支擁有者提交，附用戶實機 log 作依據。本回合不再還原。實機驗證仍為待辦（見 §20.1）。
- **商城 trace（`b8c71fe`）保留**：`traceShop` 只記錄 opcode、stage、分支與 token 是否為零，不記錄 token、票據、密碼或 payload。
- **C2S 79 建房封包尾端 u32 採地圖索引語意**：依既有 C2S 75/79 Normal 布局（`lobby.ts` `selectedMapFromTail`）解讀；0 為預設地圖。此為代理決定，以既有解析器與反編譯布局為依據；若用戶另有證據，請告知。

## 23. 商城無商品（第五十八回合）

**用戶回報**：商城可進入，但完全沒有商品。

**根因（已由程式碼與反編譯確認）**：
- `shop_catalog` 只種入 7 筆占位商品（`item_id` 1001–3001，名稱如「針 (Needle)」），且不是遊戲的真實物品。
- 客戶端 `sub_5891E4`／`sub_588733`／`sub_588833` 依 kind、sale flags 與物品模板決定每筆是否可見；占位商品的 `item_id` 與遊戲物品無關。
- 遊戲的權威物品清單為 `Fx.idd` 的 `Attr/ItemAttr`（131 筆，kind 0–130）。

**本回合變更**：
- `server/src/server/shop-fx-catalog.ts`（新檔）：為每個 ItemAttr 物品建立商品，`item_id = 20000 + kind`，資產名取 `name2`（與既有 `FX_ITEM_NAME_BY_ID` 的慣例一致），`slot_type` 為 category 1 → 1，其他 → 2。
- 啟動時 `ensureFxShopCatalog` 補上缺少的商品，既有列（含營運者修改的價格）不覆寫。
- 物品模板（S2C 197）對這些 id 回傳 Fx 資產名。
- **11 件未上架**：kind 34–44（`EventItem00–10`）在本地 `Fx.idx` 中 name1、name2 皆不存在，客戶端無法繪製，因此不列入。
- 占位商品保留（既有測試依賴其 id）。

**未驗證／需營運決定**：
- **價格（用戶決定：統一 100 lucci、0 cash）**：`FX_SHOP_DEFAULT_PRICE_LUCCI = 100`。資源中沒有定價表，此值為營運選擇，需由營運者於管理介面逐項調整。既有列若仍為舊占位 1000，啟動時改為 100；營運者已改過的價格不覆寫。
- 上架範圍包含貨幣類（kind 58–72、Alphabet 73–83）；是否應在商城販售，需營運決定。
- `slot_type`（分頁）對應為伺服器選擇，未經客戶端驗證。
- 實機顯示未驗證：需 Windows 客戶端進入商城確認 120 件皆可見。
- 顯示名稱取自資產名（英文），未使用 `stringtable.ini` 的本地化名稱。

**驗證**：protocol 97/0（含 Pass 50：補上、重跑不覆寫、資產可解析、fxstock 往返；商城目錄測試：120 列、略過 11 項、營運者價格保留、舊占位重新定價）；e2e 87/0；`bun run check` 403/0；tsc exit 0。

**已知重複顯示名**（資料本身即如此，非上架錯誤）：Kart 55／56，CoinBronze 58／68，CoinSilver 59／69，CoinGold 60／70，CoinPocketSilver 62／71，CoinPocketGold 63／72，CoinPocket 64／65。


## 24. 第五十一回合：全面盤點（機械掃描修正、文件更正、尾端讀取收緊）

**起點**：`c93b68a`。本節以 `scripts/audit/scan_unknowns.py --list` 重跑為基線，所有計數以腳本為準。

### 24.1 掃描器修正（先前的計數失真）

- `LENIENT_TAIL` 的正規式只匹配三元式 `remaining >= N ? …`，漏掉實際程式中的 `if (r.remaining >= N) …`。結果基線顯示 0，實為 **47**。已修正為同時匹配兩種寫法。
- 因此 §11.2 與 `UNKNOWNS_CROSSCHECK.md` §1 的「43」與掃描器的「0」都不可作為依據；以修正後的腳本為準。

### 24.2 文件更正（已核對）

- `UNKNOWNS_CROSSCHECK.md` C2（S2C 55「0 bytes NOP」）與 C3（§5.5 `104..130,267`、§5.6 `261,270..280`）：**目前 `PROTOCOL_SPEC.md` 已修正**（§5.5 明列 S2C 55 為未證實；§5.6 註明 270–280 等在 `S2C_OP` 無定義，僅為 C2S 側或客戶端讀取器）。舊文件的 C2、C3 為過時記錄。
- 以 `S2C_OP` 與 `PROTOCOL_SPEC.md` §5 比對：文件有、枚舉無者僅 S2C 55（已標未證實）；枚舉有、§5 表格未以獨立列列出者為 131、178、179、266（實際分別見 §5.2–5.5 的 `CEvent2004Component`、`CBulaComponent`、`STAGE_CLEAR_COMPLETE_PROMPT` 等列，屬格式差異，非缺漏）。

### 24.3 本回合收緊（尾端讀取改為原生精確長度）

每個 opcode 的布局依據為 `CA.exe.c` 中**唯一**的送出函式（以 `//----- (地址)` 定位，逐一讀取 `CSendPacket` 寫入序列）：

| C2S | 名稱 | 送出函式 | 原生布局（已讀取） | handler 改為 |
|---:|---|---|---|---|
| 315 | MAGIC_BASKET_QUERY_ITEM | `sub_5BF4F8` | `u32 u8` | 精確 5 |
| 321 | USER_MARKET_ENTER | `sub_5723F6` | `u8 u8` | 精確 2 |
| 323 | CHECK_USER_MARKET_AVAILABLE | `sub_4BAC7B` | `u8 u8` | 精確 2 |
| 324 | USER_MARKET_LEAVE | `sub_5722B3` | `u8` | 精確 1 |
| 325 | USER_MARKET_CATEGORY_FILTER | `sub_570B4D` | `u8 u8 u16 u8` | 精確 5 |
| 328 | USER_MARKET_SEARCH | `sub_56EF5B` | `str u16 u8` | 尾段精確 3 |
| 330 | USER_MARKET_CLAIM_ITEM | `sub_577C7E` | `u32` | 精確 4 |
| 332 | TELEMETRY_REPLY_332 | `sub_4B8F3F` | `u32` | 精確 4 |
| 333 | TELEMETRY_REPLY_333 | `sub_4BAE58` | `u32` | 精確 4 |
| 149 | REQUEST_UDP_SERVER_RELAY | `sub_57BEF6`（else 分支） | `u8` | 精確 1 |

- 非原生長度一律以既有慣例靜默丟棄（`return true`，與 `social.ts` 檢舉路徑相同）。
- 測試：`e2e.test.ts` 「USER_MARKET 共用」迴圈中 CATEGORY_FILTER 改送原生 5 位元組（原先送 `u32`，屬非原生）。其餘既有測試的 payload 已符合原生布局。
- **未收緊（布局未證實，保留寬鬆）**：C2S 326 BUY_OR_BID、C2S 327 CANCEL_LISTING（送出端未讀取）、C2S 314 MAGIC_BASKET_QUERY_CONTENTS。
- **未收緊（有風險，需單獨證據）**：C2S 93 START_MATCH_REQUEST 的 13 位元組地圖選擇變體（`u32 u32 u8 u32`）。原生表只見 `u32` 送出點，但地圖選擇功能依賴此變體，無法排除其他送出點，故保留。

### 24.4 剩餘尾端讀取（34 處，需逐一查證）

| 位置 | opcode | 原生布局（表格，單變體者已讀取） | 狀態 |
|---|---|---|---|
| `auth.ts` 1075–1076 | 32 CLIENT_SETTINGS_SYNC | `u8 str str u8 u32`（0055FB0B，單一送出點） | 送出函式（對話框路徑）未完整讀取；候選收緊 |
| `game.ts` 133 | （`flags & 0x20`，op 待確認） | — | 未對應 opcode |
| `game.ts` 382–395 | 113 GAME_PLAYER_EVENT_ACTION | 14 送出點、多變體 | 需逐 subOp |
| `game.ts` 602–615 | 117 NPC_SCRIPT_EMOTE | 11 送出點、多變體 | 需逐變體 |
| `game.ts` 631–659 | 118 NPC_AI_EVENT | 4 送出點、多變體 | 需逐變體 |
| `game.ts` 730–742 | 119 NPC_BOSS_OR_GHOST_ACTION | 表格「未解析」 | 阻擋（sub_57B69C 寫入點未找到） |
| `game.ts` 877 | 147 P2P_DIRECT_CONNECT_ACK | `u8 u32 u8`（0057BEF6，單一送出點） | 候選收緊（待讀 handler 全段） |
| `game.ts` 1209–1213 | 146 TIMEBOMB_ACTION | 7 送出點、多變體 | 需逐變體 |
| `lobby.ts` 711–… | 93 START_MATCH_REQUEST | `u32`（004D5DB1） | 保留（見 24.3） |
| `lobby.ts` 815 | 104 PREVIEW_ROOM_INFO | `u16 u32 u8`（004BE3C5，單一送出點） | 候選收緊（需同步改 e2e 7291 的 6 位元組測試） |
| `shop.ts` 621、730–731、848–860 | 待確認（EQUIP_SYNC／其他） | — | 需對應 opcode |
| `shop.ts` 1453 | 327 USER_MARKET_CANCEL_LISTING | 未證實 | 保留 |
| `shop.ts` 1647 | 314 MAGIC_BASKET_QUERY_CONTENTS | 未證實 | 保留 |
| `social.ts` 803 | 66 QUERY_USER_INFO | `str u8`／`str u8 u8`（兩變體） | 候選：限定 1 或 2 位元組 |

### 24.5 其他機械命中的判定

- **OR_ONE_FALLBACK（4）**：`game.ts` 143、637、668 的 `(rm.nextBombId & 0xffff) || 1` 為伺服器內部炸彈 ID，非客戶端輸入；`(n % 0xffff) + 1` 不再產生 0，`|| 1` 只處理初值 0。**設計，不改。** 第 4 處為掃描命中的註解。
- **CLAMP（5）**：`context.ts` 927、`social.ts` 129 為伺服器時間計算；`shop.ts` 1417 為 RTT（伺服器計時）。`social.ts` 1007 的 `Math.min(255, Math.max(0, periodDays))` 因 `periodDays` 為 `u8`，**為恆等運算**（無作用，保留以免改動 S2C 185 相關讀者）。`shop.ts` 1046 `Math.min(255, …)` 為 S2C 185 的 u8 欄位寬度限制：超過 255 天時客戶端只會顯示 255，伺服器仍以完整天數執行禁言。**不是缺陷，但屬已知顯示上限。**
- **NOT_IMPLEMENTED（5）**：`config.ts` 254（QMark 需明確設定）、`cp950.ts` 73/89（不可映射碼位回退 `?`）、`packet.ts` 424（degree 1..3 初始問候，無證據）、`smartstream.ts` 102（只接受 compFlag 0/1）。**皆為刻意設計或協定限制。**
- **UNVERIFIED_MARK（47）**：多為 §3、§18.4、§21.2 已登記的項目（如 relay_mode 語意、`+212/+220/+224`、`+216` 索引比對、`rabbit` 追蹤上限、legacy 中繼格式）。**不新增判定。**
- **TEXT_SLICE（64）**：客戶端輸入上限來源未找到（§18.4d、R3 負向結果）；管理 API 的截斷為營運政策。**外部證據阻擋。**

### 24.6 未解的外部阻擋與營運決策（不變）

- §3（16 項）、§4（5 項）、§6（12 項）、§19.4（C2S 309 門控）、§20（商城無反應根因，需用戶實機 `[shop:` log）、§21.2 其餘項目。
- 本回合未改動的營運決策：商城價格（100 Lucci，用戶已決定）、11 項無資產物品略過（用戶已決定）。

### 24.7 本回合驗證

- 掃描器：LENIENT_TAIL 47 → 34（10 個 opcode 收緊）。
- tsc exit 0；e2e 87/0（收緊後）。

## 25. 第六十八回合：商城分頁與人數上限的再核對

### 25.1 商城分頁（已逐行核對，實機未驗）

- `server/src/protocol/shop-placement.ts` 與 `CA.exe.c` `sub_588733`（L351305）、`sub_588833`（L351379）逐分支對照：
  - 頂層分頁（`sub_588733`）：flags bit0 → 1；flags 0x4／0x8／0x20 → 6（隱藏）；kind 分派表完全一致。
  - 子分頁（`sub_588833`）：標籤 LABEL_21=0、23=1、27=2、25=3、83=4、33=5、28=6，且 255 為不畫。kind 與 paramA／paramB 分派完全一致。
- 未證實的一個邊界：`sub_588833` 有 `return 1` 而未寫入子分頁的分支（頂層 0 的 paramA 非 0／1；頂層 4 的 kind 10 且 paramB 非 1／4／6／7）。其 `+80` 初始值在 `sub_438210` 中未追到，目前以 255（不畫）處理。
- 客戶端自行由 kind 推導分頁，S2C 193 的 tab／subtab 欄位不被讀取（`sub_588733` 寫 `+308`、`sub_588833` 寫 `+320`）。
- 截圖（image-7）的「項目」頁預設選「超值優惠」，全部商品都在該子分頁。與舊伺服器寫入的 subtab=1（功能）不符，與「依 kind 推導」吻合（kind 2 → 超值優惠）。此為由截圖的推論，未實機證實。
- 角色與櫥窗分頁為空的原因：舊伺服器只送 kind 2／15／19／38，從不送 11–26、4–6、10、18、28、29 等會落入這兩個分頁的 kind。第六十八回合起 FX 商品送真實 kind。
- 未解：卡片的中文名（客戶端字串表中找不到 ItemAttr 名稱鍵）、「FREE」判定條件、「商品預備中」顯示條件。以上皆為外部證據不足，不以推測修補。

### 25.2 「玩家人數已超過地圖限制」（未結案）

- 提示碼 4 對應 `SmallMapPlayer`（`CA.exe.c` `sub_4D47D5` L190367；字串「玩家人數已超過地圖限制，所以無法開始遊戲」）。
- 觸發條件：`sub_4D453A` 的 `n2_2 > sub_4DE7FC(地圖)`；`sub_4DE7FC` 回傳的是 BMD spawnCount（`sub_4E7D30`，`+36`）。
- `n2_2` 由座位迴圈累加：座位指標非零且 `sub_4A428A(座位,4)==0`。伺服器 `createSlots` 把 8 個座位全部標為 open；`open` 與計數條件的關係未證實。
- 已知：`mapPlayerCap` 改用 spawnCount（`f37fd4f`）；`setMap` 拒絕座位超過上限的換圖。
- 未證實：`n2_2` 是否把空座位計入（即是否由 open 座位造成多計）。需實機重測 Village10，並記錄提示時 `n2_2` 與 spawnCount 的值，才能定案。
- 此項不以「已修」結案。

### 25.3 本回合驗證

- `npx -p typescript@5.6.3 tsc --noEmit -p .`（server）exit 0。
- `npx --yes bun@1.4.5 test server/tests/protocol.test.ts`（根目錄）98 pass、0 fail、8495 expect。

### 25.4 第六十九回合：新截圖的核對（分頁標籤、非 Fx 商品、價格與 FREE）

- 分頁標籤：商城頂層由左至右為 特殊 / 項目 / 販賣 / 角色 / 櫥窗佈置。`Fx.idd` 的 `SubMyItem00..04`（超值優惠、道具欄、角色、情緒表情、櫥窗佈置）不是商城分頁列，先前的註解已更正。
- 截圖證實：kind 2 落在「項目 → 超值優惠」，kind 14 落在「角色 → 水球」，與 `sub_588733`／`sub_588833` 的分派一致。
- 未證實：頂層 0（特殊）與頂層 2（販賣）的子分頁名稱與內容。
- 角色 → 表情 顯示「商品預備中」：屬客戶端的空清單顯示，表示該子分頁沒有商品（目前無 kind 3 商品），不是錯誤。
- 非 Fx 商品（種子列 1001、1002、1003、2001、2002、2003、3001）：沒有 ItemAttr，仍走舊路徑。依 `toUserItemType` 分別送 kind 2、15、19，圖示借用 FX 資產（`FX_ITEM_NAME_BY_ID`），分頁依 kind 推導而非依其真實用途。這是需要營運決定的範圍問題（見 §25.5）。
- 價格列「Lucci 0 → 100」：右側 100 為 priceLucci（`sub_48B1F2` 的 `+152` 分支）。左側 0 的來源尚未確定（可能是折扣前價格或 `sub_591691` 的結果），未以推測修改。
- 「FREE」徽章：只出現在部分商品（截圖中 kind 0、7、10、30），與 saleFlags、kind、價格都無一致對應。判定欄位未找到，未以推測修改。

### 25.6 第六十九回合：CharTE／EmoTE 道具（商城範圍的關鍵發現）

- 先前記錄「CharTE／EmoTE 以 FX_IDX_KEY 解密無效」有誤。客戶端 `CA.exe.c` L376954–376955 以 `0x05B201FC` 掛載 `CharTE` 與 `EmoTE`（`Fx` 為 `0x719CAB30`）。以該金鑰解密，`CharTE.idx`（3046 筆）與 `EmoTE.idx`（3005 筆）的條目數與位元組完全吻合，名稱可讀。
- 資源家族（基底名，去除 `LayerAdjust`／`LayerStatic`）：
  - CharTE：AvatarDeco 623、CharDeco 597、CharDecoAdj 169（調整資料）、GradeDeco 84、BombDeco 36、LadderDeco 10、IDDX 12、Item 2、Icon 762（圖示）。
  - EmoTE：Character 555（表情）、IDDeco 187、Fanfare 12、Wave 11、Slot 767（槽位）、Icon 917（圖示）。
  - CharTE／EmoTE 內沒有屬性表（無價格、無分頁、無 kind）。屬性只能經由範本推得。
- 範本分派（`sub_5971F6`，L365219）：以範本 kind（+20）決定資源鍵的組法。kind 2、15、38 直接使用範本名稱（+32）；kind 3、4、10、12、14、16、18、19、28、29 用數值參數（paramA +56、paramB +68、paramC +80）經格式字串組出圖示或資源名：
  - `Icon/CharDeco_%c%04dIcon`（kind 12，paramB 轉字母）；`Icon/Emotion_%c%03dIcon`（kind 3，paramB 轉字母）；`Icon/Bomb%03dicon`（kind 14）；`Icon/GradeDeco_S%03dicon`（kind 28）；`Icon/LadderDeco_%c%03dicon`（kind 29）；`Icon/ItemIDdeco_C%03d`（kind 18）；`Item/Bomber%d`（kind 16）。
  - 各分支先以驗證函式（如 `sub_57CCF2`、`sub_57CBDC`）確認資源是否存在，失敗則退回 `Icon/Slot000` 或 `Shop/EmotSmile`。
- 目前伺服器的範本只送 kind 2／15／19／38，且 paramA、paramB 只對 kind 19 有值，因此 CharTE／EmoTE 道具目前沒有正確的範本 kind 與參數。這是「不只 Fx 有道具」的根本原因。
- 未證實：各家族的 kind 與參數對應（例如 CharDeco 的 paramC 如何對應數字部分）、每個家族要上架的範圍、以及每筆的分頁（kind → 分頁由 `sub_588733`／`sub_588833` 決定）。
- 結論：不以推測上架。需由營運方決定納入的家族與定價（見 §25.7）。

### 25.7 待決定事項

1. 納入哪些家族上架（AvatarDeco、CharDeco、GradeDeco、BombDeco、LadderDeco、IDDX、Character 表情、IDDeco、Fanfare、Wave；或僅部分）。
2. 每個家族的定價（統一 100 lucci，或另訂）。
3. 卡片名稱：依已選擇「英文資產名」，CharTE／EmoTE 道具以其資源基底名顯示。

### 25.8 第七十回合：地圖列表「??」與分類的根因（已證實部分）

- 地圖列表「最大人數」欄與預覽「人數」欄顯示 `??`：`CA.exe.c` L123020、L123899 的 `"??"` 分支，取值為 `sub_4DE7FC(地圖, 索引)`。該函式在 `sub_4DDDAC(地圖, 索引)` 為真時直接回傳 0。
- `sub_4DDDAC` 在條目狀態（S2C 205 `+152`）為 1、5、6、7 時為真。伺服器目前對全部 319 張地圖送 `+152 = 1`，因此每一列都是 `??`，與截圖一致。
- 同一條件也讓 `sub_4D453A` 略過容量檢查（L190352），與「玩家人數已超過地圖限制」的觸發路徑互相矛盾，未解。
- `+152` 的各值語意（由判定函式推得，未實機證實）：
  - 1 且 `+153` 為 0：`sub_4DDE17`（可選條目）。
  - 2、5：`L197966` 判定；3、7：`L197982` 判定；4：`sub_4DDF90`；6：`sub_4DDC1C` 的特殊條件。
  - 1、5、6、7：`sub_4DDDAC`（容量不適用）。
- 因此「全部送 1」會讓客戶端把所有地圖都當成同一類條目處理（不顯示容量、列表分組異常）。這與使用者所說「地圖被分類」相符。正確的 `+152` 值與分組方式尚未證實，不以推測修改。
- 未寫入欄位：`+228`（u32，`sub_4DDBEC` 讀取）、`+220`（u8，`sub_4DDD4A`）。伺服器的 S2C 205 記錄寫到 `+224` 為止，`+228` 之後為 0。
- 「查看所有地圖」與「這些地圖可選擇」兩個按鈕的判定：可選條目需要 `+152 = 1 且 +153 = 0`（`sub_4DDE17`），或 `+153` 為特殊值（`sub_4DDC1C`）；另需 `+205 != 0` 且 `+212 != 2`（`sub_4DE000`）。

### 25.9 第七十回合：本回合的實際變更

- 非 Fx 種子占位列（1001、1002、1003、2001、2002、2003、3001）：依營運者決定「不上架」。實作方式為**從 S2C 193 商城目錄隱藏**（`buildShopCatalogBytes` 過濾 `UNLISTED_SHOP_ITEM_IDS`），列保留在 `shop_catalog`。
- 未採用「刪除列」：這些 ID 被寶箱（gachapon）與籃子（basket）獎池、優惠券獎勵引用（`store.ts` seedDefaults L431–432 與優惠券規則）；刪除後 `replaceRewardPool`／`setItemCouponRule` 的存在性檢查失敗，e2e 因此 44 處失敗。
- 未採用「拒絕購買與送禮」：e2e 有十餘處以種子 ID 作為協定測試的固定資料（C2S 270、279、288、報價與 lucci／cash 扣款斷言）。逐一改為 FX ID 會連帶改掉價格斷言，本回合未做。
- **殘留風險（須營運者決定）**：隱藏後，協定層仍可透過 C2S 270／279／288 購買或送禮這七個 ID（非玩家可見的商城路徑，但不是嚴格禁止）。獎池仍可能發放這些道具。若要嚴格禁止，需改寫 e2e 固定資料並移除獎池引用。
- CharTE／EmoTE 道具（AvatarDeco、CharDeco、GradeDeco、BombDeco、LadderDeco、IDDX、EmoTE Character、IDDeco、Fanfare、Wave）：營運者決定「全都要」且定價 100 lucci。範本 kind 與各家族參數的對應、分頁歸屬仍未證實（見 §25.6），本回合未上架。
- 驗證：typecheck 0；protocol 98/0；e2e 與 `bun run check` 見 commit 訊息。

## 26. 第七十一回合：全面交叉盤點（方法、結果與狀態）

**方法**：（1）機械掃描 `scripts/audit/scan_unknowns.py --list`：184 行，LENIENT_TAIL 34、TEXT_SLICE 64、OR_ONE_FALLBACK 4、CLAMP 5、NOT_IMPLEMENTED 5、UNVERIFIED_MARK 47；（2）`grep TODO|FIXME|HACK|XXX` 於 `server/src`：0 筆；（3）逐項核對 §3、§4、§6、§18.4、§21.2、§24.4、§25 的「未解」清單；（4）對每項未閉合者記錄「所需證據」。掃描命中只計數，不代表錯誤，逐項判定如下。

### 26.1 本回合已解決或更正（有證據）

| # | 項目 | 結論與證據 |
|---|---|---|
| 26.1a | UNKNOWNS_CROSSCHECK C3（§5.5 含 130、§5.6 含 270–280） | **關閉**。§5.5 已無 S2C 130 列。§5.6 的 270–275、277、280 是 `CUserMarketStage::sub_574380`（`CA.exe.c` L331700）的**接收分派**：`sub_697510(a3)` 讀取 u16 後以 switch 分派至 `sub_5725C0`、`sub_5725A4`、`sub_57226C`、`sub_5734F0` 等（L331715–331760）。因此 §5.6 條目有反編譯依據，**不是文件錯置**。伺服器不送這些封包，是「不實作市集」的範圍缺口（見 26.2）。 |
| 26.1b | UNKNOWNS_CROSSCHECK C2（S2C 55） | **部分更正，仍未解**。先前「`sub_72D240` 分派中未找到 55」的搜尋位置錯誤：`sub_72D240`（L693003）是**出站**序列化狀態機（寫入 `p_n12`，呼叫 `sub_730B30`）。已排除的候選：`CGOBomber::sub_4503B5`（L75882，`case 55` 屬炸彈狀態機）、CRT 數學函式（L702488、L703013）。**真正的 S2C 接收分派仍未找到**，C2 維持未解（見 26.2）。 |
| 26.1c | 測試臨時目錄洩漏 | **已修正**。`protocol.test.ts` 的 "shop placement" 與 "shop catalog" 兩測試以 `mkdtempSync` 建目錄但未刪除，`/tmp` 累積約 25 個 `bnb-placement-*`、`bnb-shopcat-*`。已於 `finally` 加入 `rmSync(dir, { recursive: true, force: true })`；重跑後 0 殘留，protocol 98/0。其餘 `mkdtempSync` 呼叫點均已有清除。 |
| 26.1d | CharTE／EmoTE `ObjectTable`（§25.6 的待查項） | **已解讀：不是道具範本表**。`CharTE.idd`（偏移 50958157、長 186756、mask 631087499）與 `EmoTE.idd`（偏移 44308635、長 404648、mask 458281104）以 `decryptFxIdd` 同一演算法解密後，為 `[u32 len][name][u32 offset]` 的索引（CharTE 634 筆、EmoTE 1397 筆，`_ForITE` 為類別標記），之後的 blob 是**動畫幀序列**（例：`_ForITE/C00-WalkLeft` 後接 6 個 u32 幀號）。**不含 kind、價格、參數、分頁**。因此「CharTE 範本 kind 可由 ObjectTable 取得」的假設**否定**。證據：`server/scripts/assets/decrypt_fx_idd.py`（與 `decryptFxIdd` 同演算法）；重現指令見該檔頭註解。 |
| 26.1e | §25.6 家族計數 | **複核吻合**。以基底名（去除 `LayerAdjust`／`LayerStatic`）計數與 `r69_te.json` 一致：AvatarDeco 623、CharDeco 597、CharDecoAdj 169、GradeDeco 84、BombDeco 36、LadderDeco 10、IDDX 12、Item 2、Icon 762；Character 555、IDDeco 187、Fanfare 12、Wave 11、Slot 767、Icon 917。 |
| 26.1f | `social.ts` L1007 `Math.min(255, Math.max(0, periodDays))` | **no-op，無風險**。`periodDays` 來自 `r.u8()`（0..255），夾值不改變任何值。先前列為「收緊未做」的 L971／L1007 不需要改碼。GM 送 0 的語意見 26.4。 |
| 26.1g | `OR_ONE_FALLBACK` 4 處 | **正確**。`game.ts` L143、L637、L668 的 `(rm.nextBombId & 0xffff) \|\| 1`：伺服器內部計數器循環 1..0xFFFF，0 不得作為炸彈 ID，`\|\| 1` 只把 0 映成 1，非客戶端輸入。 |
| 26.1h | `CLAMP` 5 處 | **逐處判定**：`shop.ts` L1046 `Math.min(255, …)` 為 S2C 185 的 u8 寫入（§7.23，協定限制）；`shop.ts` L1417、`social.ts` L129、`context.ts` L948 為時間差計算；`social.ts` L1007 見 26.1f。無未記錄的靜默截斷。 |
| 26.1i | `NOT_IMPLEMENTED` 5 處 | **逐處判定**：`config.ts` L254 `qmarkTokenItemId` 為「須明確設定才可啟用」的功能閘（非缺口）；`cp950.ts` L73、L89 為不可表示碼點的 `?` 回退（設計）；`packet.ts` L424 degree 1..3 未支援（§18.4h，未見客戶端送出證據）；`smartstream.ts` L102 對未知 `compFlag` 拋例外。 |
| 26.1j | SmartStream 例外的行為 | **已確認 fail-closed**。`session.ts` L385–395 的 `onFrame` 在 `try` 內執行，任何 handler 例外（含 SmartStream 解碼）都會記錄並 `close()` 該連線，不會中斷整個伺服器。 |

### 26.2 仍未解（本地可再做，但需要更多反編譯或實機）

| # | 項目 | 目前狀態 | 下一步（具體） |
|---|---|---|---|
| 26.2a | **CharTE／EmoTE 道具上架**（用戶決定：全部上架、100 lucci） | **阻擋，未上架**。已驗證的部分：圖示資源存在且名稱可由範本推得（`Icon/CharDeco_A0012icon` 227 筆、`Icon/Emotion_A000icon` 75 筆、`Icon/Bomb001icon` 35 筆、`Icon/GradeDeco_S001icon` 4 筆、`Icon/LadderDeco_A001icon` 8 筆、`Icon/ItemIDdeco_C001` 60 筆）。格式字串（`CharDeco_%c%04dIcon` 等）與實際名稱的差異只在結尾大小寫（`Icon` 對 `icon`）。**未證實**：(1) 客戶端資源查找是否忽略大小寫；(2) 伺服器範本應送的 kind 與 paramA／B／C（格式字串需要的字母與數字來源未定）；(3) kind 2／15／38 直接以範本名稱（+32）組裝時，裝備資源是否同時可解析。ObjectTable 已否定作為來源（26.1d）。 | (a) 在 `sub_5971F6` 的使用端確認資源查找是否大小寫不敏感（可比照 §4.x 的 theme 大小寫處理）；(b) 追蹤客戶端如何用範本 kind 與參數組出裝備資源（而非只組圖示）；(c) 在未證實前不上架，以免商城出現無法顯示或無法裝備的道具。 |
| 26.2b | 「玩家人數已超過地圖限制」（Village10） | **未結案**（同 §25.2、§25.8）。`sub_4D453A` 的 `n8`、`n8_1`、`i_4` 來源未定，`+152` 各值語意未閉合。 | 反編譯 `sub_4D453A` 的上游呼叫點（L191576、L193185），定 `i_4` 來源，以測試證明。 |
| 26.2c | 地圖分類（「把實際地圖弄成分類」） | **未證實**。截圖分組與字串表類別（`VillageRandom` 等）一致，但伺服器送的分類欄位與客戶端分組依據未對應。`+152` 送 1 使所有地圖落入同一分支（§25.8）。 | 確認 `+152` 各值的客戶端分組語意後，才能決定是否改值。 |
| 26.2d | 地圖列表「??」狀態值 | **來源已定位，語意未定**（`sub_4DE7FC` 回 0 → 顯示 `??`）。 | 同 26.2b。 |
| 26.2e | 商城 placement 未核項 | `+80` 初始值、flags 0x40／0x100／0x200 的 UI 可見性、頂層 1 子分頁編號。 | 逐一反編譯 `sub_593CA5` 讀取的 +36、+48、+84 欄位與 UI 使用端。 |
| 26.2f | UNKNOWNS C2（S2C 55 送出點） | 未解（26.1b）。 | 找出 S2C 接收分派（需追蹤主 TCP 接收函式，非 `sub_72D240`）。 |
| 26.2g | LENIENT_TAIL 34 處 | 未完成。已收緊 10 個 opcode（§24.3），餘 34 處需逐一對照送出函式（§24.4 表）。 | 每項找出所有送出點與變體後收緊；有多變體者保留寬鬆並註明。 |
| 26.2h | TEXT_SLICE 64 處 | **阻擋**：客戶端輸入框上限來源未證實（§18.4d、§13.3d）。 | 找到 `EM_SETLIMITTEXT` 或控制項長度來源。反編譯中無直接呼叫點（§7.19）。 |
| 26.2i | UNVERIFIED_MARK 47 處 | 多數為 §3、§7 已列條目的註解，不是新缺口。 | 逐條對應到 §3／§7，確保註解與表格一致。 |
| 26.2j | e2e Pass 41 偶發失敗 | **本回合未重現**：`bun run check` 404/0。先前「併行負載下偶發」的根因未定位（§1.11 殘餘）。 | 若再出現，記錄失敗時的併行測試名稱與 roomSn，比對 §1.11 的 roomSn 機制。 |
| 26.2k | 地圖「不可列」的 `PremiumOnly` 等通行證欄位 | 字串表含 `PremiumOnly`、`CanSelectWithoutPremiumGoToBuy`，伺服器是否送對應旗標未核對。 | 反編譯地圖可選判定 `sub_4DDE17`、`sub_4DDC1C` 的通行證分支。 |

### 26.3 外部證據阻擋（本回合未變，見 §3、§4、§8）

§3.1–3.16 共 16 項（UDP 行為、relay_mode 官方值、Web／GI token issuer、Nexon Club discriminator、法定姓名、StageClear 權威等）、§4.1–4.5 共 5 項（Bun TCP backlog 寫死 512、每 peer 獨立 UDP socket、DB 靜態加密、客戶端 TLS、IPv6）、§8 驗證缺口（未與 CA.exe 互通、Windows 未測、備份未於正式主機演練）。這些需要實機、官方資料或營運環境，本地無法閉合。

### 26.4 營運決策（需用戶決定）

1. **七筆非 Fx 占位列的購買與送禮**：目前僅從 S2C 193 目錄隱藏（`d93e836`）；協定層仍可購買或送禮這七個 ID，寶箱與籃子獎池仍可能發放它們。若要嚴格禁止，需改寫十幾處 e2e 固定資料並移除獎池引用。**待決定**。
2. **GM 舉報的禁言天數 0**：`accountRestrictionUntilMs(0)` 回傳永久（`PERMANENT_RESTRICTION_UNTIL_MS`）。客戶端 UI 是否會送 0、以及 0 是否代表永久，未證實。目前行為為「0 = 永久」（§7.16）。**待決定**是否改為拒絕 0 或要求明確天數。
3. **CharTE／EmoTE 上架範圍與定價**：用戶已決定「全部上架、100 lucci」（§25.7），但實作受 26.2a 阻擋。**待決定**：若客戶端無法正確顯示或裝備，是否改為只上架已驗證的家族。
4. 其餘 §6.1–6.12 不變（經濟參數、legacy 中繼、密碼找回、記錄保留、`BNB_PUBLIC_IP` 等）。

### 26.5 硬編碼清單（主要，已分類）

- 協定與 wire 固定值（§7.1、§7.3、§7.14）：`MTUDP_MAX_SUBFRAME_BYTES = 256`、`ROOM_SLOT_COUNT = 8`、`MAX_CA_QUEST_SELECTOR = 19`、`MAX_SHOP_ITEM_QTY = 999`、`MAX_SHOP_PERIOD_DAYS = 3650`、解析防護上限（`MAX_SHOP_CART_ENTRIES = 64` 等）。
- 客戶端範圍來源未證實（§7.4、§7.19、§7.25）：交易格數、座標上限、房間標題與密碼輸入框上限。
- 可配置（`BNB_*`，§1.x）：道具天數、起始道具與券天數、Survival 命數、兔子追蹤 ID 上限、管理上限、大聲公類型上限（5）、圖格界限（13×15，§1.36）。
- 政策字串或標記（§7.9、§7.16）：`PERMANENT_RESTRICTION_UNTIL_MS`、`DELETED_CHAR_ID_MARKER`、`MAX_ACCOUNT_RESTRICTION_DAYS = 3650`。
- 資源或地圖相關：`DEFAULT_TW_MAP_ID = 302`（§7.17）、`FALLBACK_FX_ITEM_KIND_COUNT = 131`（§7.11，已核對）、`GACHAPON_BOX_ITEM_ID = 3001`、`BASKET_BOX_ITEM_ID = 3002`（§1.28，客戶端協定識別碼）。
- 種子資料（§7.7）：首次建庫的目錄、獎池、起始券（含七筆非 Fx 占位列）。

### 26.6 本回合驗證

- `bun run typecheck`（server）：exit 0。
- `bun test server/tests/protocol.test.ts`（根目錄）：98 pass、0 fail；`/tmp` 無 `bnb-placement-*`、`bnb-shopcat-*` 殘留。
- `bun run check`（server）：見 commit 訊息與本回合最終輸出。
- 掃描：`scan_unknowns.py --list` 輸出與 §24、§25 的計數一致（LENIENT_TAIL 34、TEXT_SLICE 64、UNVERIFIED 47）。
