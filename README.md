# 爆爆王 BnB TW v22 私人伺服器模擬器

本專案以 **TypeScript + Bun + SQLite** 實作 **Crazy Arcade / 爆爆王（台版 v22）** 伺服器，依 `CA.exe` 反組譯資料重建客戶端通訊格式與遊戲流程；協定細節見 [技術規格書](server/docs/PROTOCOL_SPEC.md)。

> **驗證範圍：**自動化測試使用專案內的 `SimClient`，固定 wire vectors 依反組譯公式推導；目前沒有真實 `CA.exe` 封包擷取或實機互通驗證。測試通過代表伺服器、協定模擬器與已推導規格彼此一致，不代表已認證可與官方客戶端互通。

---

## 快速導覽

- [系統功能一覽](#系統功能一覽)
- [專案架構與模組說明](#專案架構與模組說明)
- [快速啟動與測試](#快速啟動與測試)
- [連接埠與環境變數](#連接埠與環境變數)
- [內嵌管理台與 HTTP API](#內嵌管理台與-http-api)
- [相關技術文件](#相關技術文件)

---

## 系統功能一覽

### 1. 依反組譯重建的 `CA.exe` TW v22 網路協定
- **握手與動態金鑰**：涵蓋 Primary `Connect deg0`、GuildIcon／Shop `Base deg0` 問候封包、方向性 byte0、`byte_923D10` / `byte_924D10` 16×256 互逆 S-Box、rolling key（初值 `40`、步進 `3`）、`0x63CAACE3` 串流加密、明文 CRC，以及 C2S `deg 2` / S2C `deg 3` 訊框。
- **編碼與壓縮資料格式**：支援 Big5 / CP950 中文編碼、OLE `VariantTime`（`f64 LE`）時間戳記、`CCRC8` / `CCRC32` / `Adler32`，以及 `ssi1` + `0x18` `COSmartStream` zlib 壓縮封包。
- **遊戲資源同步**：即時同步 `stringtable.ini`、解密 `Fx.idx` / `Fx.idd`（`sub_673110` / `sub_6731A0`，涵蓋 319 張地圖，如 `mapId=302` → `"Village10"`，並支援 `CItemMan` LCG 掉寶索引模擬）、以及動態重建 19 欄位的 `fxstock.ini` 商城目錄。
- **UDP 連線與中繼轉發**：支援登入階段 NAT 探測（`00 05 -> 00 02`）、階級檢測探測（客戶端線上為 `00 05`，伺服器回 `00 02`，與客戶端接受的回覆一致；`05 00` 回聲無已知消費端，見 `server/docs/PROJECT_AUDIT.md` UDP C.21）、進場同步（`sub_4ED400` 自動回應 `[0x04]` 並觸發 `S2C 135/136/137`），以及 P2P 與伺服器中繼（`[0x00/0x01]` 支援 2P 副角格位綁定／轉發且防自回音，及 `[senderSn, destSn, ...]`）。

### 2. 帳號認證、頻道、單機雙人（2P）與特殊對戰模式
- **完整登入流程**：支援帳號登入（`C2S 2` 含單帳號 2P 與雙獨立帳號 2P 認證；`C2S 11` 的 `GI=` 封包格式已辨識，但本專案沒有已驗證的可信簽發者／驗票流程，預設 fail-closed，不把 token 當密碼或用於自動註冊）、自動註冊與客戶端內註冊（`C2S 3/34 -> S2C 5`、`C2S 4/35/36 -> S2C 6`）、重複登入踢除（`S2C 4(3) -> C2S 10`，涵蓋 2P 副帳號）、已登記 SSN 核對（`C2S 47 -> S2C 62`；姓名欄僅要求非空，資料模型無可信已驗證法定姓名，故不宣稱完整姓名驗證）、變更密碼（`C2S 29 -> S2C 34`）、頻道人數刷新（`C2S 15 -> S2C 12`）與頻道切換（`C2S 5 -> S2C 7`）。C2S opcode registry 列出 181 個值；其中 `181/181` 路由測試只送 opcode-only payload，確認每個已知 opcode 都進入一條分派辨識路徑；這些測試的封包 body 是刻意不完整，Router 會關閉該連線而不把它視為有效功能。此測試不代表全部封包格式、回應、狀態轉移或功能均已實作，也不是 `CA.exe` 實機互通證據。缺少 2-byte opcode 或讀取超出完整 TCP frame 的 payload 會記錄截斷警告並關閉該 session；未知但完整的 opcode 仍回報未辨識，不會因本項檢查而關閉連線。
- **單機雙人（2P）同機遊玩**：支援 `C2S 6`／`C2S 38` 雙角色與雙帳號進場（同時相容 `sub_5D893D` 與 `sub_5D8A3F`）、獨立道具/裝備欄同步、`C2S 271`/`C2S 283` 2P 背包索引消歧（含選用安全碼 `secPass` 與精準 DB `sn` 歸屬，避免 1P 刪除／販賣第 2 格道具誤觸 2P）、獨立商城跨帳號代付扣點與轉蛋（`C2S 307`）即時同步 1P Cash 與 2P 背包回主頻道、`C2S 288`/`C2S 274` 跨連線同步、2P 傳紙條（依目標帳號精準 `char_id` 推播 `S2C 246`）、2P 搜尋/密語/同隊頻道（`C2S 97`）/情侶求婚與離婚（`C2S 68`/`S2C 251`/`254` 精準格位）、外掛處置精準格位通知（`S2C 191`）、`C2S 91`/`92` 超級房長／投票踢人雙格位 `BanReflex` 反彈防禦、1P/2P 獨立 `S2C 241` 階級升降通知佇列（離房或離開商城返回大廳依序補送）、過關隊友救援與情侶針／急救幣原生格式同步及消耗歸屬（`C2S 113 -> S2C 144/160/161`）、抓兔子模式 2P 格位歸屬與脫逃重置（`C2S 119`；客戶端 catch/goal 無伺服器生成證據時只作外觀同步、不加分）、房主離線時連帶轉移並同步雙格位就緒狀態（`S2C 104`）、多連線（頻道＋獨立商城）管理處置/階級/禁言/點券即時同步、房間開局與對戰結束重置（保留房主 2P 副角 `readyOrStateBit=1` 就緒旗標）。
- **大廳與特殊模式支援及安全限制**：支援房間建立/加入/快速加入（`C2S 67/75/76/77/79/81/84/92/104`，含 `C2S 75` 禮貌旗標持久化至 `S2C 153` 與入房同步已關閉格位 `S2C 107` / 地圖規則 `S2C 109`）、待機室設定（`C2S 86..96/98/99/150`）、`S2C 112` `START_STATUS`（`0=STARTING`、`2=ALL_MUST_READY` 等）與 `C2S 93` 隨機地圖解析（`sub_4DF2EC`）、練習模式與 AI 機器人難度調整（`C2S 81 -> S2C 88`，`mode=15`、`stage=19`、`C2S 96 -> S2C 108`）、Bula 圈地模式（`mode=2`，`CBulaComponent` `C2S 139/140 -> S2C 179/178`；這兩個 opcode 僅在 Bula 對局生效，`C2S 139` 僅接受發送者自己的已佔格位、13x15 棋盤內座標與最多 64 筆有效 Fx 掉落）、抓兔子模式（`mode=4`，`CGORabbit` `C2S 119` 支援原生 `u16 sub_op` / `0xffffffff` 脫逃與合成 `u8` 格式 `-> S2C 149/155`；未驗證 catch/goal 僅外觀同步、不增加分數，客戶端聲稱的物件 ID 每房暫存上限 512 筆（伺服器安全上限），伺服器逾時依伺服器分數結算）、生存模式多命與幽靈化（`mode=10`，預設 3 命、`S2C 152/158/159` 與 `S2C 148` 延伸欄位）、隊長模式（`mode=12`）、限時炸彈（`mode=13`，`CTimebombComponent` `C2S 146 -> S2C 183`）、怪物過關（`mode=14`，保留 `C2S 114/128..130/145/153` 原生封包處理；未經伺服器目標驗證的 C2S 128 wave、C2S 130/153 通關 claim 會被拒絕，不推進 `S2C 166` 或結算獎勵；救援/復活與急救幣或現金消耗依格位驗證，`C2S 113 -> S2C 144/160/161`；所有模式 `C2S 113 subType=4` 僅驗證回報者擁有且存活的 victim slot，不驗證伺服器端 HP／碰撞／位置；保留死亡視覺與狀態同步，但只要對局接受過此 claim，`S2C 148` 保留畫面結果而 Lucci／EXP delta 為 `0`，並略過 wins/draws/losses、rank 與對戰歷史寫入）、NPC 狀態、腳本與 AI 同步（`C2S 115..118`；`C2S 117` 支援 `subCode=0/1/2/8/9/10`，`C2S 118` NPC AI sub-op `1..4` -> `S2C 138/149/165`；僅限對局房主且 StageClear 拒絕；`C2S 118` 可轉發 `S2C 138` 炸彈並影響客戶端模擬，屬遊戲影響事件而非純外觀，未驗證的 NPC 目標／位置不作 StageClear 推進或獎勵依據）、同步物件（`CNetSyncMan` `C2S 136/137 -> S2C 175/177`）、場內道具批次與限時錢幣（`C2S 131..133 -> S2C 180/151/170`）、對戰載入防卡死（`matchInitDelayMs` + 斷線防呆）、`S2C 148` 結算與定時 `S2C 153` 返回待機室；僅未受未驗證 `C2S 113 subType=4` 影響的對局會更新對戰紀錄；另支援 GM 斜線指令於大廳、待機室與對戰場內聊天（`C2S 16/22/122/337`）直接執行、Ping/遙測探測（`S2C 265/281/284 <-> C2S 320/332/333`）與客戶端回報的 `ReceivePremium` slot 狀態回送（`C2S 74 -> S2C 235`；不作 premium entitlement 授權）。
- **商店連線雙模式**：同時支援獨立 Shop TCP 伺服器（退回大廳或 `C2S 82` 直接退回待機室皆自動將背包與 Cash 餘額同步回主頻道）與單一伺服器內嵌商店模式（`BNB_SINGLE_SHOP=true`）。

### 3. 社群、公會、一對一交易與現金商城
- **社交互動**：好友／公會成員清單與線上搜尋（`C2S 64/68/69/80`）、玩家資訊查詢（`C2S 66 -> S2C 70`；非本人私密檔案隱藏真實姓名、性別、自介與留言）、紙條系統（`C2S 297..300`：收件匣/未讀輪詢、單封與全部刪除；一般紙條與商城禮物通知共用每角色 20 封上限，DB 寫入時原子檢查）、任務資料唯讀查詢（`C2S 44 -> S2C 248`；忽略客戶端提供的進度，只回傳伺服器既有紀錄且不建立/更新任務列）、我的頁面（`C2S 65/289 -> S2C 224`；C2S 65 的 password dialog 欄位語義尚未確認，不當作帳號密碼驗證）、大聲公（`C2S 72 -> S2C 77`；需消耗持有的大聲公道具）與情侶系統（`C2S 304..306 -> S2C 250..254`；C2S 305 回覆只能使用 S2C 251 原提案指定的本地角色格位；C2S 65/292/306 的無效本地 slot 不會回退到主角色，C2S 293 對非本人私密 profile 隱藏 couple message）。`C2S 66/68` 是跨設定頻道的唯讀使用者／位置查詢；回傳已解析的目標頻道，但不授予跨頻道聊天、邀請或房間存取權，這些操作仍各自驗證頻道索引。
- **原生 Nexon Club 保守處置**：靜態分析顯示 `C2S 284/322` 可能攜帶 Web ID／密碼或 club code，與舊相容聊天 shim 的字串布局無法區分；本伺服器不解析、不記錄、不回應或轉送這兩種封包，故不提供未驗證的 `C2S 284` 密語或 `C2S 322` 大聲公 shim。請使用原生 `C2S 20` 密語及 `C2S 72` 大聲公。此為避免憑證外洩的本專案 fail-closed 政策，並非官方服務器行為結論。
- **公會與徽章**：透過獨立 GuildIcon `.i16` TCP 伺服器傳輸 24-bit RLE 公會徽章（`S2C 20 -> C2S 27/28 -> S2C 33`、`C2S 65/69 -> S2C 65/256`）。
- **一對一玩家交易**：支援交易邀請（`C2S 70 -> S2C 73`）與 `Stage 18` 交易確認/鎖定/完成（`C2S 94/95/100/101 -> S2C 126/127/128`）。
- **商城與轉蛋**：單件購買/購物車結帳/送禮（`C2S 270/279/288/309`，跨連線送禮同步雙方頻道＋商店背包 `S2C 194` 並於頻道推播新紙條燈 `S2C 246`）、道具販賣/刪除/穿戴/自訂文字（`C2S 271/273/274/275/283`）、問號箱抽獎（`C2S 285 -> S2C 214`；台版功能預設停用，未明確配置已確認的 token ID 與正數獎勵前 fail-closed）、轉蛋與魔力籃（`C2S 307/312..315 -> S2C 255/257/258/259`）、序號兌換（`C2S 280/286/328`，含跨帳號/商店連線即時同步）與現金點數轉換。每角色背包上限為 400 列（本地政策，確保 S2C 194 不超過單一 TCP frame）；滿箱時購買、送禮、序號、交易與轉蛋會以通用錯誤拒絕且不扣款。
- **每角色背包上限（本地政策）**：每角色最多 `400` 列道具（`MAX_INVENTORY_ITEMS_PER_CHARACTER`），超過時購買、送禮、轉蛋、交易、序號與管理發放皆以通用錯誤拒絕（不扣款、不改背包）。這是為了讓 S2C 194 背包同步不超過封包上限而設的本地政策，並非官方數值；既有超量角色不會被刪除，啟動時會寫入警告。
- **C2S 329 現金轉 Lucci 的證據界線**：客戶端封包僅含本地角色格位與輸入金額；目前本專案以 primary session 帳號扣 Cash、依格位給角色 Lucci，採 100:1。雙獨立帳號 2P 測試覆蓋這個現行伺服器行為，但付款者／比率尚非已證實的官方規則，詳見[協定規格](server/docs/PROTOCOL_SPEC.md)；未取得可信服務端依據前不任意變更。

---

## 專案架構與模組說明

`server/` 內含 `package.json`、`bun.lock`、`tsconfig.json`、`.bun-version` 與 `.env.example`（Bun 工具鏈與設定範本）；以下樹狀圖的 `src/`、`tests/` 皆位於 `server/` 之下。

```text
server/src/
├── index.ts                      啟動 GameServer 與優雅關閉訊號處理
├── config.ts                     環境變數、連接埠與 IPv4 工具
├── db/                           SQLite schema 與交易安全的 GameStore
├── protocol/                     Opcode、封包、加密、CRC、SmartStream、Fx 與共用結構
├── server/
│   ├── app.ts                    Login / Channel / Shop / GuildIcon TCP、UDP、HTTP 協調器
│   ├── rooms.ts                  RoomManager 與對局狀態機
│   ├── session.ts                TCP session、greeting 與 rolling-key 狀態
│   ├── packets/                  依領域拆分的 S2C 封包建構器
│   └── handlers/                 依領域拆分的 C2S 處理器
└── tools/
    ├── setup.ts                  從範本建立 .env；保留既有設定
    └── gen_multisvr.ts            產生 multisvr.ssd

server/tests/
├── client_harness.ts             專案內的 SimClient 協定測試工具
├── protocol.test.ts              協定、編碼器與資料格式測試
└── e2e.test.ts                   SimClient 驅動的多用戶端端對端測試
```

完整檔案分布與文件索引見 [`server/docs/README.md`](server/docs/README.md)。根目錄保留既有 CA TW v22 客戶端與資源檔；伺服器與測試於執行時（`bun run start`、`bun run test` 皆先切換到專案根目錄）以根目錄為相對路徑基準；搬移這些資源前需先統一改為可設定的資產路徑。反編譯參考已整理至 Git 追蹤的 `CA.exe.c`；協定 call-site 核對使用此版本，詳見[文件索引與來源說明](server/docs/README.md)。

---

## 快速啟動與測試

本專案以 Bun 作為唯一的 JavaScript 執行環境、套件管理器與測試執行器；不需要另外安裝 Node.js 或其他工具。請先安裝 Bun **1.4.5 或更新版本**（[Bun 官方安裝指南](https://bun.sh/docs/installation)）。

在 `server/` 目錄執行以下指令；`bun run start` 會自動切換到專案根目錄（伺服器需從此讀取客戶端素材與 `.env`）。Windows PowerShell、macOS 與 Linux 都使用相同命令：

```bash
cd server

# 安裝鎖定版本的依賴
bun install --frozen-lockfile

# 啟動伺服器（零設定：不需要 .env，也不需要任何密鑰）
bun run start
```

**零設定即可啟動。** 沒有 `.env` 時，伺服器使用內建預設值：遊戲埠監聽於 `0.0.0.0`，管理台自動只綁 `127.0.0.1`（僅本機），並於根目錄輸出 `multisvr.ssd`，讓本機 `CA.exe` 連到 `127.0.0.1`。瀏覽器可前往 `http://127.0.0.1:8080` 開啟管理台。

可選：`bun run setup` 會從 `server/.env.example` 建立根目錄的 `.env`（既有 `.env` 不會被覆寫）。該範本把伺服器限定在 `127.0.0.1`，適合只在本機測試。若自行嘗試啟動根目錄附帶的 `CA.exe`，請在隔離環境操作，並將其視為尚未驗證的人工互通測試。

常用開發指令（於 `server/` 執行）：

```bash
bun run check          # 型別檢查 + 全部單元測試與端對端測試
bun run typecheck      # 只做型別檢查
bun run test           # 只跑測試
bun run dev            # 開發模式，變更時自動重啟
bun run gen:multisvr   # 依目前環境設定重新產生 multisvr.ssd
bun run backup <dest.sqlite>  # 線上 SQLite 快照（VACUUM INTO + integrity_check，目標檔不可存在，權限 0600）
```

備份工具讀取 `BNB_DB_PATH`；自動化還原演練測試會把快照複製回新路徑後重新開啟並驗證帳號與密碼；`bun run backup:verify <file>` 可離線驗證快照；`bun run backup:restore <backup> <new-path>` 以驗證後的快照建立新資料庫檔（不覆寫既有檔案、拒絕殘留 `-wal`／`-shm`，寫入後再驗證）。實際還原仍須由營運者停機後執行。尚未在正式資料與正式主機上演練，正式使用前請先以副本還原測試。備份檔含未加密的既有資料與（若未設定 `BNB_FIELD_ENCRYPTION_KEY` 時的）明文 SSN／email，請以相同等級保護。

> `bun run setup` 不會覆寫現有 `.env`；需要重設時請手動編輯或刪除 `.env` 後再執行。範本設定僅適用於本機測試，不適合直接公開到網際網路。正式部署請設定實際的 `BNB_PUBLIC_IP`、監聽位址及隨機產生的強 Bearer Token。公開管理服務會強制要求至少 32 個合法 Bearer-token ASCII 字元（例如 `openssl rand -hex 32` 產生 64 個十六進位字元）；長度檢查本身不能保證 Token 具有足夠熵。內嵌管理服務使用純 HTTP，請勿直接把管理埠暴露在不可信網路；應以 HTTPS 反向代理或加密私有網路保護，並用防火牆限制直接存取。

啟動後：
1. `bun run start` 會顯示 TCP／UDP 埠與管理台位址；使用 `server/.env.example` 時，本機登入端點為 `127.0.0.1:3838`。
2. 測試帳號 `player1 / pass1`、`player2 / pass2` 與測試序號 `BNBTW2026`、`VIPCAP` **只有在明確設定 `BNB_SEED_DEV_DATA=true`，且對應資料表為空時才會建立**；程式預設為 `false`，setup 產生的 `.env` 也不會自動開啟。

這些是公開於文件中的本機測試資料，不可用於正式部署；只應在隔離的開發資料庫啟用。對外開放前請移除／變更測試帳號並確認註冊政策；若不接受新帳號，將 `BNB_REGISTRATION_ENABLED=false` 同時關閉登入自動建帳與客戶端註冊，既有帳號仍可登入。

### 防暴力破解與資源保護政策

登入密碼失敗採每個來源 IP／帳號組合 15 分鐘 10 次、每來源 IP 15 分鐘 100 次的記憶體內節流；明確註冊與登入自動註冊共用每 IP 15 分鐘 20 個新帳號上限。密碼復原限未登入的 login-stage socket，成功後使用 128-bit CSPRNG 產生 32 位 hex 臨時密碼，撤銷該帳號及其 2P 授權角色的未用 channel／shop tickets，並中斷既有在線 session；舊式 S2C 61 仍會把密碼送回 client，這不是加密傳輸。專用 Shop 的錯誤／過期 token 每來源 IP 15 分鐘最多 20 次；C2S 105 檢舉／GM 處置另限制每帳號每分鐘 10 次、每來源 IP 每分鐘 100 次，降低持久化檢舉資料遭短時間大量寫入的風險。

聊天、即時私訊、紙條、大聲公與遊戲內 GM 指令另共用每帳號每分鐘 60 次、每來源 IP 每分鐘 600 次的伺服器端資源限流；雙帳號 2P 的兩個本地帳號都計入，拒絕提示每來源 IP 每分鐘最多一次。遊戲同步／relay 的 `C2S 107..123, 125..127, 131..134, 136..144, 146, 148..149, 153` 共用每 session 每 1000 ms 120 次上限，另有更嚴格的事件專用配額；清單與額度是本專案政策，不是 CA.exe 節奏限制。限流 bucket 全程序最多 8192 個；滿載且仍有活躍 bucket 時，未知 key 的新操作 fail-closed，直到有視窗過期可清理。這些計數器在伺服器重啟時重置，同一 NAT 使用者共用來源 IP 配額。正式部署仍應搭配網路層防暴力破解／流量控管，並確保伺服器直接取得可信連線來源 IP。

Bun TCP 部分寫入由 session queue 保持 frame 順序並在 drain 後續送；單一連線未送資料最多 1 MiB，整個程序的應用層 queue 預設合計最多 64 MiB，超過任一上限會關閉觸發的慢速 peer。四個 TCP listener 共用 `BNB_MAX_TCP_SESSIONS` 預設 2,048 條活動連線上限，達上限時新 socket 會立即關閉；`BNB_IDLE_TIMEOUT_MS` 另負責清除閒置連線。這些都是可調整的本地資源政策，不是協定或官方服務限制。仍沒有每來源 IP 上限；作業系統 accept backlog、核心 socket buffer 也不包含在應用層 queue 預算內，須配合防火牆／反向代理／主機資源限制，並以目標部署做負載與慢速讀取測試。檢舉記錄目前沒有自動保留期限，需由營運者規劃資料庫備份與清理。一般玩家私訊與商城贈禮通知共用 `memos` 表及每收件角色 20 筆本地容量政策；兩種寫入都在 SQLite transaction 內檢查，滿箱時拒絕，送禮不扣款、不發物、不寫通知，且禮物通知會裁切至 200 CP950 bytes。此 20 封是本專案資源／相容政策，雖與 CA.exe 的 `ReceiverMsgBoxFull` 回應分支相符，仍沒有官方伺服器閾值證據。Memo 沒有 TTL，亦無帳號／角色刪除工作流；使用者可刪除自己的收件匣，但跨角色資料保留與備份同步清理需由營運者另訂政策。上述 rate limit 是記憶體內，程序重啟時重置。

本專案也對本機資源檔設防護上限：SmartStream 解壓後最多 16 MiB、SSI1 整檔最多 17 MiB、`Fx.idx` 最多 64 MiB／100,000 entries，單一 `Fx.idd` entry 最多 32 MiB；Map BMD 維度最多 256x256、spawn point 最多 256、override/fixed-drop 各最多 512 筆，解析後地圖快取以 512 筆 LRU 限制。超限資源會拒絕或停用相關 metadata，而不會宣稱符合官方格式 maxima；缺少／無法解析 `Fx.idx` 時會記錄 warning，地圖路徑可能退回內嵌 TW map 名稱或 `Village10`；缺少／無法解析 `Fx.idd` 或必要 metadata 時會停用掉落／地圖 metadata 模擬，spawn count 退回 8、match item table 為空。正式部署應提供與客戶端一致的素材。實際 TW v22 本機素材與目前 guard 已交叉檢查，詳見 [協定規格](server/docs/PROTOCOL_SPEC.md) 與 [專案稽核](server/docs/PROJECT_AUDIT.md)。

---

## 連接埠與環境變數

Bun 會自動載入伺服器工作目錄（專案根目錄）的 `.env`。初次設定可在 `server/` 執行 `bun run setup`，它會從 `server/.env.example` 建立根目錄的 `.env`，但絕不覆寫既有設定；`.env` 已加入 Git 忽略清單，不會被提交。依賴版本由 `server/bun.lock` 固定，請在 `server/` 使用 `bun install --frozen-lockfile` 安裝。

下表列的是程式內建預設值（沒有相應環境變數時）。空白值（`BNB_X=`，例如從 env 範本複製後未填寫）與未設定相同，`server/tests/env-defaults.test.ts` 對全部變數驗證此點，並驗證表中的字面預設值與未設定時的行為完全一致；`bun run setup` 建立的本機 `.env` 會另外覆寫 `BNB_BIND_HOST`、`BNB_PUBLIC_IP` 與 `BNB_EMIT_MULTISVR`。若略過 setup，內建 `BNB_BIND_HOST=0.0.0.0` 搭配少於 32 個合法 Bearer-token 字元的管理 Token 會觸發安全檢查並拒絕啟動；請改用 loopback bind，或設定隨機產生的強 `BNB_ADMIN_TOKEN`。

| 環境變數 | 程式內建預設值 | 說明 |
| :--- | :--- | :--- |
| `BNB_BIND_HOST` | `0.0.0.0` | 伺服器綁定監聽位址 |
| `BNB_PUBLIC_IP` | `127.0.0.1` | 透過 `S2C 7 / 20 / 48 / 135` 及 `multisvr.ssd` 回傳給 `CA.exe` 的對外 IPv4 位址。若為 `127.x` 或 `0.0.0.0`，啟動時會輸出 `[net]` 警告，因為客戶端會被導向自己 |
| `BNB_LOGIN_PORT` | `3838` | 登入伺服器 TCP 連接埠（與 `CA.exe` 內建登入預設相同） |
| `BNB_GAME_PORT` | `27020` | 頻道 / 遊戲伺服器 TCP 連接埠 |
| `BNB_SHOP_PORT` | `27025` | 獨立商城 TCP 連接埠（僅在 `BNB_SINGLE_SHOP=false` 時使用；原生客戶端在此路徑送出 token=0，無法通過認證） |
| `BNB_GUILD_ICON_PORT` | `27026` | 公會徽章 `.i16` 專用 TCP 連接埠（`S2C 20`） |
| `BNB_UDP_PROBE_PORT` | `BNB_LOGIN_PORT + 1` | UDP NAT 探測埠（預設 `3839`；TCP 設為 `0` 時，啟動後使用實際登入 TCP 埠 `+1`） |
| `BNB_UDP_RELAY_PORT` | `BNB_GAME_PORT + 1` | 對戰與進場同步 MTUDP 埠（預設 `27021`；TCP 設為 `0` 時，啟動後使用實際遊戲 TCP 埠 `+1`） |
| `BNB_UDP_MAX_FRAMES_PER_DATAGRAM` | `64` | 單一 MTUDP datagram 可處理的子訊框上限（有效範圍 `1..255`） |
| `BNB_UDP_RELAY_FRAMES_PER_SECOND` | `256` | 每個發送 Session 的 relay frame token 補充速率；必須與 burst 同時設為 `0` 或正數 |
| `BNB_UDP_RELAY_BURST_FRAMES` | `512` | 每個發送 Session 的 relay frame 突發額度；與速率同時設為 `0` 會完全停用 relay |
| `BNB_UDP_SOURCE_PACKETS_PER_SECOND` | `2000` | 每個來源 IPv4 的 datagram 速率上限；`0` 停用此單項限制 |
| `BNB_UDP_SOURCE_BYTES_PER_SECOND` | `4194304` | 每個來源 IPv4 的接收位元組速率上限；`0` 停用此單項限制 |
| `BNB_UDP_SOURCE_FRAMES_PER_SECOND` | `8192` | 每個來源 IPv4 的 MTUDP 子訊框速率上限；`0` 停用此單項限制 |
| `BNB_UDP_GLOBAL_PACKETS_PER_SECOND` | `10000` | 所有來源共用的 datagram 速率上限；`0` 停用此單項限制 |
| `BNB_UDP_GLOBAL_BYTES_PER_SECOND` | `33554432` | 所有來源共用的接收位元組速率上限；`0` 停用此單項限制 |
| `BNB_UDP_GLOBAL_FRAMES_PER_SECOND` | `100000` | 所有來源共用的 MTUDP 子訊框速率上限；`0` 停用此單項限制 |
| `BNB_UDP_ENDPOINT_IDLE_TIMEOUT_MS` | `300000` | UDP endpoint 閒置租約（毫秒）；`0` 停用租約。已發布的進行中對局 endpoint 會固定至對局結束／離房，避免過期後仍留在 CA.exe 的 S2C 135 快照中 |
| `BNB_UDP_MAX_TRACKED_SOURCES` | `4096` | 來源 IPv4 速率桶的 LRU 保留上限（`1..1000000`）；超出時淘汰最久未見的來源，攻擊者輪替來源位址會使其他來源的計數重置 |
| `BNB_UDP_BUCKET_BURST_SECONDS` | `2` | 令牌桶突發容量，單位為速率的秒數（`1..60`）。桶的初始值與上限為 `速率 × 秒數`，只影響突發容許量，不改變長期速率 |
| `BNB_UDP_ENDPOINT_SWEEP_MS` | `0` | endpoint 租約清掃間隔（毫秒）。`0` 為自動：閒置租約的四分之一，限制於 `BNB_UDP_ENDPOINT_SWEEP_MIN_MS`..`BNB_UDP_ENDPOINT_SWEEP_MAX_MS`；非零值須為 `100..3600000` |
| `BNB_UDP_ENDPOINT_SWEEP_MIN_MS` | `250` | 自動清掃間隔的下限（毫秒，`100..3600000`）；須不大於 `BNB_UDP_ENDPOINT_SWEEP_MAX_MS` |
| `BNB_UDP_ENDPOINT_SWEEP_MAX_MS` | `30000` | 自動清掃間隔的上限（毫秒，`100..3600000`） |
| `BNB_UDP_RELAY_MODE` | `0` | S2C 135 的原始 `relay_mode` 位元組（`0..65`；CA.exe 以 `1000 × mode` 存入 16-bit 欄位，`66` 以上會繞回）。CA.exe 會以 `1000 × mode` 毫秒存入每個 peer，並在 C2S 147 原樣回傳；反編譯（`CUDPPeerClient::sub_5EC0B6` 讀取 `+132`；虛擬呼叫 `+36` 為 `sub_5EC1FF`）顯示：它只決定客戶端觸發 `SendMessageA` 通知的視窗長度（`1000 × mode` ms，最多兩次通知）；打洞節奏恆為每 500 ms 一次，與此值無關。預設維持歷來的 `0`，官方實際值未知，調整前需實機比對 |
| `BNB_UDP_ENDPOINT_REBIND_IDLE_MS` | `10000` | 已綁定的 UDP endpoint 靜默達此毫秒數後，同一 IPv4 主機的新 port 可在通過 match-entry 或 relay 驗證後遷移該 Session（NAT port 變更；hole-punch 不遷移）；`0` 停用遷移（`0..3600000`）。不同主機、未閒置或同房間有其他同主機候選時一律拒絕 |
| `BNB_UDP_LEGACY_IP_PORT_RELAY` | `false` | 是否接受未經 CA.exe 證實的 `[u32 dst_ip][u32 dst_port]` 中繼標頭；預設關閉（CA.exe 從不送出此格式）。設為 `true` 時中繼目標限於同房 PLAYING 且已綁定的成員端點（非開放反射器），並於啟動時警告；`false` 只保留已驗證的 8-byte charSn 標頭與 `[0x01, slot]` 中繼（`true`／`false`） |
| `BNB_MATCH_INIT_DELAY_MS` | `250` | 若載入同步尚未抵達，自動送出 S2C 135/136/137 的延遲（毫秒）；`0` 立即執行 |
| `BNB_ADMIN_PORT` | `8080` | 內嵌 HTTP 管理台連接埠（設為 `-1` 可關閉） |
| `BNB_ADMIN_TOKEN` | `""` | 留空時管理台只綁 `127.0.0.1`（僅本機，零設定即可啟動）。設定時須為至少 32 個合法 Bearer-token 字元（建議 `openssl rand -hex 32`），管理台才會跟隨 `BNB_BIND_HOST` 對外綁定；所有 `/api/*` 請求都須帶 Bearer Token |
| `BNB_ADMIN_TLS_CERT_FILE` | `""` | 可選 PEM 憑證路徑；必須與 `BNB_ADMIN_TLS_KEY_FILE` 成對設定。設定後管理台與 `/api/*` 改以 HTTPS 提供（啟動時讀檔，缺檔即啟動失敗）。 |
| `BNB_FIELD_ENCRYPTION_KEY` | `""` | 可選 64 個 hex 字元（32 bytes）的 AES-256-GCM 金鑰，用於加密 `accounts.ssn`／`accounts.email`。設定後啟動時會把既有明文封裝；遺失金鑰即無法讀取已加密資料，請與資料庫備份分開保存。空字串維持明文（既有行為） |
| `BNB_MAX_LUCCI` | `3000000` | 所有 Lucci 入帳的上限（`1..2147483647`） |
| `BNB_STARTER_CASH` | `10000` | 新註冊帳號的 Cash（`0..4294967295`） |
| `BNB_STARTER_LUCCI` | `100000` | 每個新建角色的 Lucci（`0..BNB_MAX_LUCCI`） |
| `BNB_CASH_TO_LUCCI_RATE` | `100` | C2S 329 現金兌 Lucci 時，每 1 Cash 換得的 Lucci（`1..10000`） |
| `BNB_NO_TOKEN_DRAW_LUCCI` | `1000` | 轉蛋／魔力籃在未設定 token 道具時，每抽扣除的 Lucci（`0..BNB_MAX_LUCCI`） |
| `BNB_SELL_PRICE_FLOOR` | `100` | 道具轉 Lucci 的最低收購額（`0..BNB_MAX_LUCCI`） |
| `BNB_SELL_PRICE_FALLBACK` | `500` | 目錄沒有正價格時的收購基準額（`0..BNB_MAX_LUCCI`） |
| `BNB_EXP_PER_LEVEL` | `1000` | 每級所需 EXP；等級與經驗條都以此計算（`1..1000000`） |
| `BNB_MATCH_REWARDS` | `300,150,75,200,100,50` | 對局獎勵，依序為 `winLucci,drawLucci,lossLucci,winExp,drawExp,lossExp`，各 `0..BNB_MAX_LUCCI` |
| `BNB_MATCH_RETURN_DELAY_MS` | `3500` | 對局結束後回到房間的延遲（`0..2147483647`） |
| `BNB_VOTE_KICK_TIMEOUT_MS` | `15000` | 投票踢人的逾時時間 |
| `BNB_ROUND_TIME_SEC` | `180` | 每回合時間（秒），`0` 停用回合計時 |
| `BNB_SUDDEN_DEATH_SEC` | `150` | 延長賽（sudden death）時間（秒） |
| `BNB_TIMEBOMB_FUSE_MS` | `5000` | 炸彈模式引信時間 |
| `BNB_HOST_IDLE_WARN_MS` | `45000` | 房主閒置多久後發出警告 |
| `BNB_HOST_IDLE_GRACE_MS` | `15000` | 房主閒置警告後的寬限時間 |
| `BNB_MEMO_RETENTION_DAYS` | `0` | 每小時清理超過 N 天的紙條（一般與禮物）；`0` 永久保留（預設，不替營運者假設保留期）。有效範圍 `0..3650` |
| `BNB_REPORT_RETENTION_DAYS` | `0` | 每小時清理超過 N 天的玩家檢舉紀錄；`0` 永久保留。有效範圍 `0..3650` |
| `BNB_MATCH_HISTORY_RETENTION_DAYS` | `0` | 每小時清理超過 N 天的對局歷史；`0` 永久保留。有效範圍 `0..3650` |
| `BNB_ADMIN_AUDIT_RETENTION_DAYS` | `0` | 每小時清理超過 N 天的管理 API 稽核紀錄；`0` 永久保留。有效範圍 `0..3650` |
| `BNB_ADMIN_MAX_GRANT_DELTA` | `100000000` | 管理 API `/api/grant` 單次發放的 Lucci 或 Cash 絕對值上限（`1..4294967295`）。超過即回 400，不做部分發放。 |
| `BNB_ADMIN_AUDIT_IP_MODE` | `full` | 管理 API 稽核列的來源 IP 寫法：`full` 保留完整位址；`masked` 只保留網段（IPv4 `/24`、IPv6 `/48`），無法解析的位址記為空字串 |
| `BNB_ADMIN_TLS_KEY_FILE` | `""` | 可選 PEM 私鑰路徑；必須與 `BNB_ADMIN_TLS_CERT_FILE` 成對設定。未設定時維持純 HTTP，公開部署請搭配 TLS 或受控私有網路。 |
| `BNB_DB_PATH` | `data/bnb_tw22.sqlite` | SQLite 資料庫檔案路徑；POSIX 新建資料目錄以 `0700` 建立、DB/WAL/SHM/journal 檔案收緊為 owner-only `0600`，不提供加密-at-rest；既有父目錄與 Windows ACL 仍由部署者管理 |
| `BNB_PASSWORD_RECOVERY_ENABLED` | `true` | 舊式密碼找回（C2S 46 → S2C 61）開關；協定要求以明文回傳臨時密碼，設為 `false` 時一律回傳通用失敗、不查詢或重設帳號。未設定或純空白採預設，其餘只接受小寫 `true` / `false` |
| `BNB_RATE_LOGIN_FAILURE_PER_ACCOUNT_IP` | `10` | 每帳號＋IP 在 15 分鐘內的登入失敗上限。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_LOGIN_FAILURE_PER_IP` | `100` | 每 IP 在 15 分鐘內的登入失敗上限（同 NAT 玩家共用）。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_PASSWORD_CHANGE_PER_ACCOUNT_IP` | `10` | 每帳號＋IP 在 15 分鐘內的改密碼次數上限。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_PASSWORD_CHANGE_PER_IP` | `100` | 每 IP 在 15 分鐘內的改密碼次數上限。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_REGISTRATION_PER_IP` | `20` | 每 IP 在 15 分鐘內的註冊次數上限。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_PASSWORD_RECOVERY_PER_IP` | `10` | 每 IP 在 15 分鐘內的密碼找回查詢上限（`BNB_PASSWORD_RECOVERY_ENABLED=false` 時不生效）。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_PASSWORD_RECOVERY_PER_USER` | `3` | 每登入 ID 在 15 分鐘內的密碼找回查詢上限。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_SSN_CHECK_PER_IP` | `20` | 每 IP 在 15 分鐘內的身分證字號檢查上限。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_SSN_CHECK_PER_ACCOUNT` | `10` | 每帳號在 15 分鐘內的身分證字號檢查上限。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_SHOP_TOKEN_FAILURE_PER_IP` | `20` | 每 IP 在 15 分鐘內的商城 token 失敗上限。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_CHAT_PER_ACCOUNT` | `60` | 每帳號每分鐘的聊天／私訊／紙條／大聲公上限（共用）。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_CHAT_PER_IP` | `600` | 每 IP 每分鐘的上述訊息上限（共用）。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_REPORT_PLAYER_PER_ACCOUNT` | `10` | 每帳號每分鐘的玩家檢舉上限。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_REPORT_PLAYER_PER_IP` | `100` | 每 IP 每分鐘的玩家檢舉上限。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_GAME_RELAY_PER_SESSION` | `120` | 每 session 每秒的遊戲中繼動作上限。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_GAME_SYNC_OBJECT_PER_SESSION` | `60` | 每 session 每秒的同步物件建立／銷毀上限。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_GAME_DYNAMIC_ITEM_EVENT_PER_SESSION` | `20` | 每 session 每秒的動態道具生成事件上限。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_GAME_TILE_DESTROY_PER_SESSION` | `20` | 每 session 每秒的地格破壞批次上限。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_GAME_ITEM_WARNING_PER_SESSION` | `10` | 每 session 每秒的道具警告上限。範圍 `1..1000000`；窗口長度由 `BNB_RATE_WINDOW_*_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_QUEST_QUERY_PER_SESSION` | `20` | 每 session 每分鐘的任務查詢（C2S 44）上限。範圍 `1..1000000`；窗口由 `BNB_RATE_WINDOW_QUEST_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_STAGE_CLEAR_MAP_PER_SESSION` | `5` | 每 session 每秒的過關地圖批次（C2S 關卡地圖同步）上限。範圍 `1..1000000`；窗口由 `BNB_RATE_WINDOW_GAME_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_NPC_STATE_PER_SESSION` | `60` | 每 session 每秒的 NPC 狀態同步上限。範圍 `1..1000000`；窗口由 `BNB_RATE_WINDOW_GAME_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_NPC_SCRIPT_PER_SESSION` | `30` | 每 session 每秒的 NPC 動作旗標與腳本表情封包上限（兩者共用）。範圍 `1..1000000`；窗口由 `BNB_RATE_WINDOW_GAME_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_NPC_AI_PER_SESSION` | `60` | 每 session 每秒的 NPC AI 事件上限。範圍 `1..1000000`；窗口由 `BNB_RATE_WINDOW_GAME_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_NPC_BOSS_PER_SESSION` | `60` | 每 session 每秒的 NPC Boss／幽靈動作上限。範圍 `1..1000000`；窗口由 `BNB_RATE_WINDOW_GAME_MS` 決定。預設值與先前硬編碼相同。 |
| `BNB_RATE_ADMIN_AUTH_FAILURE_PER_IP` | `20` | 管理 API 每來源 IP 在 `BNB_RATE_WINDOW_AUTH_MS` 內的 401 次數上限；超過後該 IP 的 `/api` 請求回 429（連正確 token 也一併拒絕），直到視窗滑過。範圍 `1..1000000`。預設值為新增的防護，非官方規則。 |
| `BNB_RATE_WINDOW_AUTH_MS` | `900000` | 登入、改密碼、註冊、密碼找回、身分證字號檢查與管理 API 401 計數的視窗長度（毫秒，`1000..86400000`）。預設 15 分鐘，與先前硬編碼相同。 |
| `BNB_RATE_WINDOW_SHOP_TOKEN_MS` | `900000` | 商城 token 失敗計數的視窗長度（毫秒，`1000..86400000`）。預設 15 分鐘。 |
| `BNB_RATE_WINDOW_CHAT_MS` | `60000` | 聊天／私訊／紙條／大聲公計數與拒絕通知去重的視窗長度（毫秒，`1000..86400000`）。預設 1 分鐘。 |
| `BNB_RATE_WINDOW_REPORT_MS` | `60000` | 玩家檢舉計數的視窗長度（毫秒，`1000..86400000`）。預設 1 分鐘。 |
| `BNB_RATE_WINDOW_QUEST_MS` | `60000` | 任務查詢計數的視窗長度（毫秒，`1000..86400000`）。預設 1 分鐘。 |
| `BNB_RATE_WINDOW_GAME_MS` | `1000` | 遊戲中繼、同步物件、道具事件、地格破壞、道具警告、過關地圖與 NPC 動作計數的視窗長度（毫秒，`1000..86400000`）。預設 1 秒。 |
| `BNB_MAX_TCP_QUEUED_BYTES_PER_SESSION` | `1048576` | 單一 TCP session 尚未送出資料的上限（bytes，`65536..67108864`）；超限關閉該慢速 peer。須小於或等於程序總量 `BNB_MAX_TCP_QUEUED_BYTES` 才有實際意義（總量仍會強制）。 |
| `BNB_RETENTION_SWEEP_INTERVAL_MS` | `3600000` | 記錄保留清理（備忘錄、檢舉、比賽紀錄、管理稽核）的執行間隔（毫秒，`60000..86400000`）。預設每小時，與先前硬編碼相同。 |
| `BNB_MAX_UNVERIFIED_RABBIT_IDS_PER_ROOM` | `512` | 每房間 C2S 119 兔子捕獲的「未驗證」追蹤 ID 數上限（只影響外觀同步，不計分；`16..4096`）。達上限後新 ID 被拒並記錄 `BLOCKED_RABBIT_TRACKING_CAP`。與先前硬編碼相同。 |
| `BNB_MAX_INVENTORY_ITEMS_PER_CHARACTER` | `400` | 每角色背包列數上限（`1..400`）。400 是 S2C 194 單一 TCP frame 的安全上限，不可更高；調低會更保守。屬本地政策，非官方上限。 |
| `BNB_DEFAULT_ITEM_PERIOD_DAYS` | `30` | 目錄中找不到的道具（禮物券獎勵、`/grant` 未指定天數、後台未指定天數時）的有效天數（`1..3650`）。與先前硬編碼相同。 |
| `BNB_STARTER_ITEM_PERIOD_DAYS` | `365` | 每個新角色獲得的起始道具（1001）有效天數（`1..3650`）。與先前硬編碼相同。 |
| `BNB_STARTER_COUPON_EXPIRY_DAYS` | `365` | 資料庫首次建立時 seed 的起始券到期天數（`1..3650`）；僅影響新建資料庫，既有券請用後台調整。 |
| `BNB_FIELD_ENCRYPTION_REQUIRED` | `false` | 設為 `true` 時，若未設定 `BNB_FIELD_ENCRYPTION_KEY` 則啟動失敗（而非以明文儲存 SSN／email 並僅警告）。嚴格布林解析。 |
| `BNB_ADMIN_MAX_BODY_BYTES` | `262144` | 管理 API 請求 body 上限（bytes，`4096..16777216`）；超過時 Bun 直接回 413，不進入處理函式。預設值與先前硬編碼相同。 |
| `BNB_MAX_RATE_LIMIT_BUCKETS` | `8192` | 行程內同時存在的限流 key 上限（`1024..1000000`）；達上限時新 key 失敗關閉（fail-closed）。預設值與先前硬編碼相同。 |
| `BNB_TOKEN_TTL_MS` | `300000` | 頻道進入 token 的有效期（毫秒，`10000..3600000`）。預設值與先前硬編碼相同。 |
| `BNB_SOCIAL_REQUEST_TTL_MS` | `60000` | 交換邀請與情侶申請等待回應的期限（毫秒，`5000..3600000`）。預設值與先前硬編碼相同。 |
| `BNB_PENDING_FORCE_LOGIN_TTL_MS` | `30000` | 重複登入踢除授權的有效期（毫秒，`5000..300000`）；本地一次性授權，非官方逾時。預設值與先前硬編碼相同。 |
| `BNB_MAX_MEMOS_PER_CHARACTER` | `20` | 每角色紙條箱容量（`1..200`）；屬經濟／容量政策，非官方值。預設值與先前硬編碼相同。 |
| `BNB_REGISTRATION_ENABLED` | `true` | 帳號建立總開關；設為 `false` 時拒絕 C2S 2 首次登入自動建帳與 C2S 4/35/36 客戶端註冊，既有帳號仍可登入；未設定或純空白採預設，其餘只接受小寫 `true` / `false` |
| `BNB_AUTO_REGISTER` | `true` | 帳號建立總開關開啟時，首次登入找不到帳號是否自動建帳；設為 `false` 只關閉 C2S 2 自動建帳，客戶端明確註冊仍受 `BNB_REGISTRATION_ENABLED` 控制；未設定或純空白採預設，其餘只接受小寫 `true` / `false` |
| `BNB_PASSWORD_HASH_COST` | `10` | bcrypt 密碼雜湊 work factor；有效範圍 `10..15`。登入成功時會將低於目前設定的舊 bcrypt hash 單向升級，不會降級較高 cost；正式部署應在目標硬體上量測登入／註冊延遲後決定是否調高 |
| `BNB_SEED_DEV_DATA` | `false` | 明確設為 `true` 才會在各自為空的測試資料表加入範例商品、獎池、序號與 `player1` / `player2` 帳號；僅限隔離的本機開發資料庫 |
| `BNB_SINGLE_SHOP` | `true` | 單一伺服器商城模式（由頻道 TCP 直接處理商城封包，客戶端經 S2C 263 旗標走 C2S 316 → S2C 261 → C2S 38）。預設 `true`：原生客戶端在 `false` 時連上 Shop TCP 後送出 token=0，伺服器拒絕（S2C 19 u8=1），商城無法進入（見 OPEN_ITEMS §20）。設 `false` 僅供相容測試。只接受小寫 `true` / `false` |
| `BNB_GACHAPON_TOKEN_ITEM_ID` | 未設定（`null`） | C2S 307 轉蛋代幣目錄 `item_id`；只填入已由營運者確認且存在於本機目錄的 ID。未設定時目前伺服器以 1,000 Lucci／抽作為專案 fallback（需有足額餘額及有效獎池）；此價格不是已證實的官方經濟規則，不推測官方 ID |
| `BNB_BASKET_TOKEN_ITEM_ID` | 未設定（`null`） | C2S 312 魔力籃代幣目錄 `item_id`；只填入已由營運者確認且存在於本機目錄的 ID。未設定時目前伺服器以 1,000 Lucci／抽作為專案 fallback（需有足額餘額及有效獎池）；此價格不是已證實的官方經濟規則，不推測官方 ID |
| `BNB_QMARK_ENABLED` | `false` | C2S 285 QMark 開關；預設 fail-closed。啟用前須同時設定已確認的 token 目錄 ID 與正數獎勵 |
| `BNB_QMARK_TOKEN_ITEM_ID` | 未設定（`null`） | QMark 消耗的目錄 `item_id`；必須為已確認且存在於本機目錄的道具，不提供推測值 |
| `BNB_QMARK_REWARD_LUCCI` | `2500` | QMark Lucci 獎勵（`0..3000000`）；若啟用 QMark 必須大於 0 |
| `BNB_KART_FINISH_LAP` | 未設定（`null`） | 未設定時拒絕 Kart C2S 127 完成訊號；有效範圍 `1..50`。C2S 128 進度仍是客戶端回報，伺服器只做單調性、節流與時間檢查，並非位置權威驗證；未確認賽道規則／信任模型前請保持未設定 |
| `BNB_KART_MIN_PROGRESS_INTERVAL_MS` | `1000` | Kart 客戶端進度更新最小間隔（毫秒），必須為 `1..2147483647`；`0` 會停用節流且不接受 |
| `BNB_STAGE_CLEAR_RESPAWN_DELAY_MS` | `3000` | StageClear 復活冷卻時間（毫秒），有效範圍 `0..2147483647` |
| `BNB_SURVIVAL_RESPAWN_DELAY_MS` | `1000` | Survival 復活冷卻時間（毫秒），有效範圍 `0..2147483647` |
| `BNB_SURVIVAL_DEFAULT_LIVES` | `3` | Survival 每位玩家初始命數，有效範圍 `1..99`。預設 3 為伺服器端政策，客戶端來源未驗證（見 `server/docs/OPEN_ITEMS.md`） |
| `BNB_GROUP_NAME` | `TW-BnB-v22` | `multisvr.ssd` 伺服器群組名稱 |
| `BNB_CHANNEL_NAME` | `自由頻道 1` | 選服畫面顯示的頻道名稱（`S2C 10`）；必須可往返 CP950 編碼，且編碼後不超過 31 bytes |
| `BNB_CHANNEL_TYPE` | `10` | 未設定 `BNB_CHANNELS` 時使用的預設頻道類型（`CHANNEL_TYPE.LADDER_SOLO`）；有效範圍 `0..255`（u8） |
| `BNB_CHANNELS` | 未設定 | 覆寫為 1..64 筆 JSON 頻道物件（`name`、`chType`，可選 `maxUsers`、`channelKind`、`tabIndex`）；每個 `name` 必須可往返 CP950、編碼後不超過 31 bytes，且不能與其他名稱產生相同 wire bytes；`chType`／`channelKind` 為 `0..255`，`maxUsers` 為 `1..65535`（預設 `500`）、`channelKind` 預設 `2`；單頻道的 `tabIndex` 預設 `0`，多頻道時每筆都必須明確指定 `0..3`。`maxUsers` 同時序列化到頻道清單並作為本專案的本地入場上限：以成功進入該設定頻道的 channel TCP session 數計算，2P 雙角色 session 算一個；C2S 5 先拒絕已滿頻道，C2S 6 再檢查以封住併發票據超額。這不是官方容量規則；滿額競態時暫用已知 `ErrChannelAuth` 回覆，尚無官方 full-error 字串證據 |
| `BNB_IDLE_TIMEOUT_MS` | `180000` | 閒置 TCP session 清理時間（毫秒），有效範圍 `0..2147483647`；設為 `0` 停用 |
| `BNB_MAX_TCP_SESSIONS` | `2048` | 四個 TCP listener 共用的活動連線上限；有效範圍 `1..65535`。超限時新 socket 立即關閉；本地資源政策，不是官方限制 |
| `BNB_MAX_TCP_SESSIONS_PER_IP` | `256` | 同一來源 IP 跨四個 TCP listener 的活動連線上限；有效範圍 `0..65535`，`0` 停用。預設值為 NAT／網咖保留空間，本地資源政策，不是官方限制 |
| `BNB_MAX_TCP_QUEUED_BYTES` | `67108864` | 所有 session 的應用層未送出 TCP queue 合計上限（bytes），有效範圍 `0..1073741824`；超限會關閉觸發的慢速 peer。設 `0` 即不允許任何待送 queue，部分寫入 peer 會立即關閉。另有每 session 1 MiB 上限；不包含核心 socket buffer，屬本地資源政策 |
| `BNB_EMIT_MULTISVR` | `true` | 啟動時輸出 `multisvr.ssd`（本機 `CA.exe` 據此連到伺服器，零設定即可用）；設為小寫 `false` 關閉；未設定或純空白採預設，其餘只接受小寫 `true` / `false`（或傳入 `--emit-multisvr`） |

`BNB_CHANNELS` 範例（實際 `.env` 請維持單行 JSON）：

```dotenv
BNB_CHANNELS='[{"name":"自由頻道","chType":18,"maxUsers":500,"tabIndex":0},{"name":"公會頻道","chType":77,"maxUsers":200,"tabIndex":1}]'
```

未設定 `BNB_CHANNELS` 時使用 `BNB_CHANNEL_NAME`／`BNB_CHANNEL_TYPE` 的單一預設頻道；設定後，頻道清單以 `BNB_CHANNELS` 為準。多頻道以設定項索引作為本伺服器的邏輯隔離邊界：選頻票據會保存該索引，房間列表／建立與更新廣播、加入／快速加入／跟隨／邀請及大廳聊天／密語只作用於同一項目；即使兩項 `chType` 相同也不合併。`C2S 66/68` 的使用者資料／位置查詢則刻意跨設定項唯讀搜尋，並以目標頻道項目對應的 native `C2S 5` 型別序號填入 `S2C 70/71 channelIdx`；若舊 Session 缺少索引且重複 `chType` 令歸屬不唯一，頻道名稱留空而不猜第一項。查詢結果不授予跨頻道聊天、邀請或房間存取權。這是本專案單一程序承載多個邏輯頻道的實作政策，不代表 CA.exe 官方多頻道部署必然採相同伺服器拓樸或 `S2C 70/71 channelIdx` 對應規則；自動化測試只驗證本專案的模擬行為。

`3838` 是反編譯確認的 `CA.exe` 內建登入預設；`27020`、`27025`、`27026` 與 `8080` 是本伺服器的部署預設，並非協定固定埠。`CA.exe` 依登入 / 遊戲 TCP 埠加一使用 UDP 探測／中繼；若手動覆寫 UDP 埠，請確保客戶端送往的 `TCP + 1` 目的埠可經由網路轉送到該 listener。由於客戶端必須使用 `TCP + 1`，登入與遊戲 TCP 埠不可設為 `65535`，即使另有指定 UDP 埠也一樣。TCP 埠設為 `0` 時，伺服器先讓作業系統分配 TCP ephemeral port，再將對應 UDP listener 綁在該實際 TCP 埠 `+1`（若加一超出 `1..65535` 或 UDP 綁定失敗，啟動會回滾並關閉已建立 listener）。`BNB_UDP_*_PORT=0` 亦採用同一個 TCP+1 推導，不是另一個隨機 UDP 埠。正式部署應使用固定 TCP/UDP 埠；即使採 TCP ephemeral，仍須把實際埠對外公布並設定防火牆／NAT。指定非零 UDP override 時，仍須確保客戶端的 `TCP + 1` 封包會被轉送到該 listener。

UDP 的 ICMP 拒絕（目的埠已關閉）以 socket 錯誤回報，伺服器會把錯誤計入 `socketErrors`，並在 `send` 遇到 `ECONNREFUSED`／`ECONNRESET` 時立即重試一次；仍失敗者計入 `sendFailures`，不會中斷同房其他對端的中繼。最後一次錯誤的 scope 與代碼記錄於 `lastErrorScope`／`lastErrorCode`（不含位址或 payload），皆可由 `/api/udp`（另有 `legacyRelayFrames` 與 `relayRejectedFrames`，定義見 `server/docs/PROTOCOL_SPEC.md` §3.8） 檢視。UDP 的來源及全域 packet/byte/frame 限制涵蓋 NAT probe、keepalive、hole-punch、match-entry 與 relay 等 MTUDP 控制及遊戲 datagram；來源必須可正規化為 IPv4，且 datagram 不得超過 frame 上限對應的封包大小。符合這兩項前置條件的 datagram 仍會先消耗 packet/byte token；framing 與 CRC 依 CA.exe 的前綴語意處理：長度位元組為 `0` 的子訊框視為空操作並跳過該 byte（CA.exe 行為，不計入子訊框上限）；截斷或 CRC 錯誤的子訊框即停止，之前已驗證的子訊框照常處理，全部無效者才整包拒絕。無效來源與超大 datagram 會直接拒絕。各限制的 `0` 代表停用該單項限制，relay rate 與 burst 必須同為 `0` 才會停用 relay。`BNB_UDP_MAX_FRAMES_PER_DATAGRAM` 和速率數值是伺服器操作政策，不是 MTUDP 協定常數。UDP endpoint 閒置租約預設五分鐘；Session 進入已初始化對局後（包含初始化後才晚到綁定的 endpoint），綁定會固定到該對局結束、Session 離房或斷線，避免對局中清除 endpoint 或重送完整初始化封包。`S2C 135` 在 CA.exe 端進入完整對局初始化，不會因 late UDP bind 或 endpoint 閒置而重送；對局結束會清除所有參與 Session 的 UDP 綁定，下一局重新建立。

伺服器會在開始 bind 前拒絕本伺服器設定內同一傳輸層的重複非零埠；TCP 與 UDP 使用相同數字不構成此類衝突。這項檢查不會預先探測其他程序是否已占用埠，外部占用仍會在實際 bind 時由作業系統回報。

---

## 內嵌管理台與 HTTP API

當 `BNB_ADMIN_PORT >= 0` 時，伺服器會在 `/` 提供繁體中文即時管理台頁面（包含 `slot_percent`、`notice_ids`、`rank`、`hackban`、`slot120`、轉蛋/魔力籃獎池 JSON 編輯器、道具券規則管理與 `/api/{players,sessions,rooms,reports,udp}` 檢視），並開放以下 JSON API。若設定 `BNB_ADMIN_TOKEN`，所有 `/api/*` 請求都必須附上 `Authorization: Bearer <token>`；管理服務綁定非 loopback 位址（如預設 `0.0.0.0`）時，Token 必須至少 32 個合法 Bearer-token 字元，否則伺服器會拒絕啟動。無 Token 僅適用於 `127.0.0.1`、`::1` 或 `localhost` 的本機開發；管理 API 會拒絕跨來源瀏覽器請求。內嵌管理服務僅提供純 HTTP，強 Token 不會加密流量；請使用 HTTPS 反向代理或加密私有網路，並封鎖外界直接存取管理埠。

- **遊戲內 GM 斜線指令（`C2S 337` 雙字串／單字串與聊天封包 `C2S 16 / 22` 皆支援）**：
  - `/kickoff`、`/notice`（`/announce`、`/all`）、`/mute`、`/unmute`、`/ban`、`/unban`、`/lucci`、`/cash`、`/rank`、`/hackban`、`/grant`、`/slotpct`、`/who`（`/online`）、`/sc UpdateFxItem`
    - `/grant <charId> <itemId> [qty] [days]`：`qty` 為 `1..999`（預設 1），`days` 為 `0..3650`（`0` = 永久，預設 `BNB_DEFAULT_ITEM_PERIOD_DAYS`）。只接受十進位數字；超出範圍或格式錯誤即回傳格式說明且不發放，不做截斷（與 `/api/grant` 的 400 一致）。

- **`GET` 查詢端點**：
  - `/api/stats` — 全服統計、線上玩家、Session 狀態、房間、帳號、商品、序號、公會、對戰紀錄、檢舉與完整性警告總覽
  - `/api/players` — 線上玩家清單（含最近 Ping RTT）
  - `/api/sessions` — 全部連線 Session 狀態（Stage、RTT、`C2S 135` 對局時間同步、`C2S 147` P2P 直連節點、`C2S 332/333` 遙測、`C2S 98` Hold、最後 Desync 回報）
  - `/api/rooms` — 目前對戰/待機房間清單
  - `/api/shop` — 商城商品目錄
  - `/api/coupons` — 序號清單
  - `/api/reward-pools` — 讀取 Gachapon / Magic Basket 獎池
  - `/api/item-coupons` — 讀取已設定的道具券兌換規則
  - `/api/guilds` — 公會清單
  - `/api/reports` — 玩家檢舉（`C2S 105`）與遊戲完整性/異常警告紀錄（`C2S 141/143/148`）
- **`POST` 操作端點**：
  - `/api/ping` — 主動對指定或全部在線玩家傳送 Ping／遙測封包（`S2C 265 / 281 / 282 / 283 / 284`）；`282/283` 是客戶端 integrity-state 輸入，`284` 觸發 `C2S 333` 回送值。伺服器目前只記錄 `C2S 332/333`，不驗證回覆是否正確，因此此功能不是外掛判定，也未證明 CA.exe 實機互通。
  - `/api/broadcast` — 發送全頻道系統黃字、大聲公、橫幅、官方廣播或聊天區通知（`style: "system" | "speaker" | "banner" | "admin122" | "slot120"`）
  - `/api/event_notice` — 發送大廳活動彈窗通知與預覽道具清單（`S2C 29`: `title`, `body`, `itemIds`）
  - `/api/slot_percent` — 推播格位活動/網咖加成百分比與聊天框公告（`S2C 264`: `slot`, `percent`, `message`）；`slot` 與 `percent` 必填，明確 `0` 分別代表第一欄與 0%。
  - `/api/notice_ids` — 推播大廳得獎/通知角色 ID 清單彈窗（`S2C 267`: `title`, `ids`）；`ids` 最多 1024 筆、每筆最多 32 字元，超過即回 400（不截斷）
  - `/api/rank` — 設定角色階級/等級並推送天梯升降階通知（`S2C 241`: `charId`, `rankFlag`, `level`）；`rankFlag` 為 `0..10`，`level` 可省略、若提供須為 `1..255`（超出即 400，不再靜默截斷）。GM 聊天指令 `/rank <charId> <0..10> [level]` 採相同上限
  - `/api/grant` — 發放 Lucci、Cash 或道具給指定角色（會即時同步至線上 1P/2P 玩家；含道具時一併推送 `S2C 203` 增量通知）。單次 `|deltaLucci|`、`|deltaCash|` 上限為 `BNB_ADMIN_MAX_GRANT_DELTA`（預設 `100000000`，範圍 `1..4294967295`）；道具數量上限為 `MAX_SHOP_ITEM_QTY`；背包滿時回 `409` 且不扣款
  - `/api/kick` — 發送乾淨離線通知（`S2C 17`）並強制中斷指定玩家連線
  - `/api/hackban` — 發送 `S2C 191` 外掛偵測通知 + `S2C 17` 斷線，並可選同時封鎖帳號
  - `/api/ban` — 封鎖或解除封鎖帳號（線上封鎖先送 `S2C 17` 再斷線）
  - `/api/account/delete` — 永久刪除帳號與其角色（需 `confirm` 完全等於帳號名稱）；先中斷所有擁有該帳號角色的連線，再刪除並清除 memo、檢舉與對局歷史中的角色識別，並清空由該帳號角色撰寫的公會公告（`guilds.notice_author_char_id`）（對局改以 `(deleted)` 標記，保留勝負統計）；稽核紀錄中 target 與該帳號或其角色 ID 完全相符者改為 `(deleted)`，其餘稽核欄位保留；刪除請求本身的稽核列（200）與之後對已不存在帳號的請求（404）也記為 `(deleted)`，只有帳號仍存在時才記下 username。不可逆，無還原功能
  - `/api/mute` — 禁言或解除禁言帳號（禁言同步送出 `S2C 49` + 原生限制彈窗 `S2C 185`）
  - `/api/shop` — 新增/更新商品並熱更新 `fxstock.ini` 快取；`price_lucci`、`price_cash` 必填，明確 `0` 可設定免費價格。
  - `/api/coupons` — 建立兌換序號；`days` 省略時為 90（上限 `3650`），`max_uses` 省略時為 100（上限 `4294967295`）
  - `/api/reward-pools` — 以 `pool: "gachapon" | "basket"` 與 `items` 陣列取代對應獎池；每筆可選 `rare` 布林值（預設 `false`），為 `true` 的獎品被抽中時會對全伺服器發送稀有獎品廣播（S2C 58）。稀有度不由道具 ID 推論
  - `/api/item-coupons` — 設定/更新或移除道具券規則（`action: "set" | "remove"`）；管理台要求明確輸入期限，`period_days: 0` 代表永久。
  - `/api/guilds` — 建立公會、指派角色加入公會，或更新公會公告
  - `/api/friends` — 為角色新增或移除好友

管理 API 稽核：所有 `POST` 與所有 `401` 都會寫入 `admin_audit` 表（時間、來源 IP（依 `BNB_ADMIN_AUDIT_IP_MODE` 可遮罩為網段）、method、route、status，以及 username／charId／target／pool／code 其中第一個出現的識別欄位）。不記錄 request body、token 或密碼。`GET /api/audit` 回最近 100 筆；`BNB_ADMIN_AUDIT_RETENTION_DAYS` 可設定保留天數（預設 `0` 永久）。帳號刪除時，`admin_audit.target` 與被刪帳號的 username 或其角色 ID 完全相符者改為 `(deleted)`，其餘欄位（時間、IP、route、status）保留；刪除之後才寫入的 `/api/account/delete` 稽核列（200，以及帳號已不存在時的 404）同樣記為 `(deleted)`。每列 target 只取第一個識別欄位，因此不會同時保存多個識別值。稽核紀錄與管理台內的 `/api/reports` 警告不同，後者只在記憶體中保留 100 筆。

管理 HTTP 請求 body 上限為 **256 KiB**；`POST` 必須提供 JSON object，無效 JSON／非 object 會回傳 `400`，超過上限會回傳 `413`。整數欄位拒絕小數與非數值 JSON 型別；活動通知最多帶 8 個 u16 item ID，獎池替換必須含 1..100 個項目，超量資料會以 `400` 拒絕且不會部分更新。無效的 broadcast/ping 選項、好友或道具券動作會拒絕，而不是套用預設操作。

禁言與封鎖的期限單位依入口而異：遊戲內 GM `/mute [charId] [days]`（預設 1 天）及 `/ban [target] [days]`（預設 7 天）接受 `0..3650` 天，`0` 是永久；C2S 105 的 GM 處置日數欄位是 u8，`0` 也代表永久。資料庫用可由 `Date` 表示的 9999-12-31 UTC deadline 表示永久期限，`/unmute`、`/unban` 仍以 `0` 清除限制。Admin `/api/mute` 與 `/api/ban` 的 `minutes` 是必填整數，接受 `0..5256000`；缺少或傳入 `null` 會回 `400`，避免省略欄位時意外解除限制。`0` 維持既有「解除」語義、正值為暫時限制；`/api/hackban` 的 `minutes` 也必填且 `0` 僅踢除，遊戲內 `/hackban` 未指定 minutes 時預設為 0、同樣僅踢除、不新增帳號限制。這些期限上限是本地政策，不代表官方最大值。既有資料庫中舊版以 `now + 3650 days` 儲存的限制無法與明確設定 3650 天區分，因此不會自動改寫成永久；若部署者要保留這類舊處置，須先依營運紀錄核對，而不是批次推測。

`/api/reports` 的完整性警告為程序內記憶體資料，只保留最新 100 筆；新警告會取代較舊記錄，伺服器重啟後清空，因此不可當作持久稽核日誌。C2S 8 crash-dump chunk 內容會直接丟棄，伺服器只累計該 Session 的 byte offset 並以 S2C 9 u32 回覆；不會保存 dump 檔案。累計值若無法再由 u32 表示，連線會關閉以避免 offset 回捲。

---

## 相關技術文件

- [`server/docs/README.md`](server/docs/README.md) — 文件索引、驗證界線與目錄用途說明。
- [`server/docs/PROJECT_AUDIT.md`](server/docs/PROJECT_AUDIT.md) — 本地可確認的修正、硬編碼政策、刻意停用路徑及仍需外部證據的未知事項。
- [`server/docs/PROTOCOL_SPEC.md`](server/docs/PROTOCOL_SPEC.md) — `CA.exe`（台版 v22）反編譯網路協定技術參考，含多 Socket 拓撲、封包加解密演算法、S-Box、Stage 狀態機與 S2C/C2S 封包目錄。
