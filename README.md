# 爆爆王 BnB TW v22 私人伺服器模擬器

基於 `CA.exe` 二進位逆向工程所實作的 **Crazy Arcade / 爆爆王（台版 v22）** 完整遊戲伺服器模擬器，採用 **TypeScript + Bun + SQLite** 建構，完整對應官方客戶端協定（詳見 [`PROTOCOL_SPEC.md`](PROTOCOL_SPEC.md)）。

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

### 1. 原生 `CA.exe` TW v22 網路協定
- **握手與動態金鑰**：支援 `Connect deg0`（`0x00`）與 GuildIcon `Base deg0` 問候封包、`byte_923D10` / `byte_924D10` 16×256 互逆 S-Box、滾動金鑰步進（`INIT_KEY = 40`、`KEY_STEP = 3`、`0x63CAACE3` 串流加密）、`MASK_U16 = 0xA569` / `MASK_U32 = 0x96CA5395`，以及 C2S `deg 2` / S2C `deg 3` 加密訊框。
- **編碼與壓縮資料格式**：支援 Big5 / CP950 中文編碼、OLE `VariantTime`（`f64 LE`）時間戳記、`CCRC8` / `CCRC32` / `Adler32`，以及 `ssi1` + `0x18` `COSmartStream` zlib 壓縮封包。
- **遊戲資源同步**：即時同步 `stringtable.ini`、解密 `Fx.idx` / `Fx.idd`（`sub_673110` / `sub_6731A0`，涵蓋 319 張地圖，如 `mapId=302` → `"Village10"`，並支援 `CItemMan` LCG 掉寶索引模擬）、以及動態重建 19 欄位的 `fxstock.ini` 商城目錄。
- **UDP 連線與中繼轉發**：支援登入階段 NAT 探測（`00 05 -> 00 02`）、階級檢測探測（`05 00 -> 05 00`）、進場同步（`sub_4ED400` 自動回應 `[0x04]` 並觸發 `S2C 135/136/137`），以及 P2P 與伺服器中繼（`[0x00/0x01]` 支援 2P 副角格位綁定／轉發且防自回音，及 `[senderSn, destSn, ...]`）。

### 2. 帳號認證、頻道、單機雙人（2P）與特殊對戰模式
- **完整登入流程**：支援帳號登入（`C2S 2` 含單帳號 2P 與雙獨立帳號 2P 認證、`C2S 11` Web Token / `GI=` 登入）、自動註冊與客戶端內註冊（`C2S 3/34 -> S2C 5`、`C2S 4/35/36 -> S2C 6`）、重複登入踢除（`S2C 4(3) -> C2S 10`，涵蓋 2P 副帳號）、身份證檢查（`C2S 47 -> S2C 62`）、變更密碼（`C2S 29 -> S2C 34`）、頻道人數刷新（`C2S 15 -> S2C 12`）與頻道切換（`C2S 5 -> S2C 7`），涵蓋 `CA.exe` 全部 **181 / 181** 個 C2S Opcode。
- **單機雙人（2P）同機遊玩**：支援 `C2S 6`／`C2S 38` 雙角色與雙帳號進場（同時相容 `sub_5D893D` 與 `sub_5D8A3F`）、獨立道具/裝備欄同步、`C2S 271`/`C2S 283` 2P 背包索引消歧（含選用安全碼 `secPass` 與精準 DB `sn` 歸屬，避免 1P 刪除／販賣第 2 格道具誤觸 2P）、獨立商城跨帳號代付扣點與轉蛋（`C2S 307`）即時同步 1P Cash 與 2P 背包回主頻道、`C2S 288`/`C2S 274` 跨連線同步、2P 傳紙條（依目標帳號精準 `char_id` 推播 `S2C 246`）、2P 搜尋/密語/同隊頻道（`C2S 97`）/情侶求婚與離婚（`C2S 68`/`S2C 251`/`254` 精準格位）、外掛處置精準格位通知（`S2C 191`）、`C2S 91`/`92` 超級房長／投票踢人雙格位 `BanReflex` 反彈防禦、1P/2P 獨立 `S2C 241` 階級升降通知佇列（離房或離開商城返回大廳依序補送）、過關隊友救援與情侶針／急救幣原生格式同步及消耗歸屬（`C2S 113 -> S2C 144/160/161`）、抓兔子模式 2P 格位計分與脫逃重置（`C2S 119`）、房主離線時連帶轉移並同步雙格位就緒狀態（`S2C 104`）、多連線（頻道＋獨立商城）管理處置/階級/禁言/點券即時同步、房間開局與對戰結束重置（保留房主 2P 副角 `readyOrStateBit=1` 就緒旗標）。
- **大廳與特殊模式完整支援**：支援房間建立/加入/快速加入（`C2S 67/75/76/77/79/81/84/92/104`，含 `C2S 75` 禮貌旗標持久化至 `S2C 153` 與入房同步已關閉格位 `S2C 107` / 地圖規則 `S2C 109`）、待機室設定（`C2S 86..96/98/99/150`）、`S2C 112` `START_STATUS`（`0=STARTING`、`2=ALL_MUST_READY` 等）與 `C2S 93` 隨機地圖解析（`sub_4DF2EC`）、練習模式與 AI 機器人難度調整（`C2S 81 -> S2C 88`，`mode=15`、`stage=19`、`C2S 96 -> S2C 108`）、Bula 圈地模式（`mode=2`，`CBulaComponent` `C2S 139/140 -> S2C 179/178`）、抓兔子模式（`mode=4`，`CGORabbit` `C2S 119` 完整支援原生 `u16 sub_op` / `0xffffffff` 脫逃與合成 `u8` 格式 `-> S2C 149/155`）、生存模式多命與幽靈化（`mode=10`，預設 3 命、`S2C 152/158/159` 與 `S2C 148` 延伸欄位）、隊長模式（`mode=12`）、限時炸彈（`mode=13`，`CTimebombComponent` `C2S 146 -> S2C 183`）、怪物過關（`mode=14`，`C2S 114/128..130/145/153`、急救幣/現金消耗與救援復活/旗標標準化 `C2S 113 -> S2C 144/160/161`、`S2C 150/165/166/182`）、NPC AI 與腳本多形態同步（`C2S 115..118` 支援 `subCode=0/1/2/8/9/10 -> S2C 138/149/165`）、同步物件（`CNetSyncMan` `C2S 136/137 -> S2C 175/177`）、場內道具批次與限時錢幣（`C2S 131..133 -> S2C 180/151/170`）、對戰載入防卡死（`matchInitDelayMs` + 斷線防呆）、`S2C 148` 結算與定時 `S2C 153` 返回待機室，並寫入對戰紀錄；另支援 GM 斜線指令於大廳、待機室與對戰場內聊天（`C2S 15/18/122/337`）直接執行、Ping/遙測探測（`S2C 265/281/284 <-> C2S 320/332/333`）與網咖/加值狀態同步（`C2S 74 -> S2C 235`）。
- **商店連線雙模式**：同時支援獨立 Shop TCP 伺服器（退回大廳或 `C2S 82` 直接退回待機室皆自動將背包與 Cash 餘額同步回主頻道）與單一伺服器內嵌商店模式（`BNB_SINGLE_SHOP=true`）。

### 3. 社群、公會、一對一交易與現金商城
- **社交互動**：好友／公會成員清單與線上搜尋（`C2S 64/68/69/80`）、玩家資訊查詢（`C2S 66 -> S2C 70`）、紙條系統（`C2S 297..300`：收件匣/未讀輪詢、單封與全部刪除、20 封上限）、任務進度（`C2S 44 -> S2C 248`）、我的頁面（`C2S 65/289 -> S2C 224`）、大聲公（`C2S 72 -> S2C 77`、`C2S 322`）與情侶系統（`C2S 304..306 -> S2C 250..254`）。
- **公會與徽章**：透過獨立 GuildIcon `.i16` TCP 伺服器傳輸 24-bit RLE 公會徽章（`S2C 20 -> C2S 27/28 -> S2C 33`、`C2S 65/69 -> S2C 65/256`）。
- **一對一玩家交易**：支援交易邀請（`C2S 70 -> S2C 73`）與 `Stage 18` 交易確認/鎖定/完成（`C2S 94/95/100/101 -> S2C 126/127/128`）。
- **商城與轉蛋**：單件購買/購物車結帳/送禮（`C2S 270/279/288/309`，跨連線送禮同步雙方頻道＋商店背包 `S2C 194` 並於頻道推播新紙條燈 `S2C 246`）、道具販賣/刪除/穿戴/自訂文字（`C2S 271/273/274/275/283`）、問號箱抽獎（`C2S 285 -> S2C 214`）、轉蛋與魔力籃（`C2S 307/312..315 -> S2C 255/257/258/259`）、序號兌換（`C2S 280/286/328`，含跨帳號/商店連線即時同步）與現金點數轉換。

---

## 專案架構與模組說明

```text
src/
├── index.ts                      進入點（啟動 GameServer 與優雅關閉訊號處理）
├── config.ts                     環境變數設定載入與 IPv4 位元組序轉換工具
├── protocol/
│   ├── opcodes.ts                CA.exe 權威 Opcode / Stage / Mode / 子動作 / 錯誤碼唯一來源與雙向查表（181 C2S + 229 S2C）
│   ├── cipher.ts                 CA.exe 串流加解密（0x63CAACE3）、滾動金鑰步進與位元遮罩常數
│   ├── sboxes.ts                 byte_923D10 / byte_924D10 16×256 互逆查詢表
│   ├── crc.ts                    CCRC8 / CCRC32 / Adler32 校驗計算
│   ├── cp950.ts                  Big5 / CP950 編解碼器
│   ├── packet.ts                 Connect deg0 與 Base deg0..3 訊框器、PacketWriter / PacketReader
│   ├── mtudp.ts                  MTUDP 訊框編解碼、探測應答與伺服器中繼封裝
│   ├── smartstream.ts            0x18 CISmartStream 壓縮編解碼與 ssi1 資料檔建構器
│   ├── fxidx.ts                  Fx.idx / Fx.idd（sub_673110 / sub_6731A0）319 張地圖與 CItemMan LCG 掉寶模擬
│   ├── guildicon.ts              24-bit .i16 RLE 公會徽章生成器（CDataI16Dyn）
│   └── structs.ts                共用結構（PlayerPacket、CSetPlayerPacket、CSlotAccessoryPacket、RoomInfo/Delta）
├── db/
│   ├── schema.ts                 SQLite 資料表結構（帳號、角色、背包、商城、序號、公會、任務、對戰紀錄等）
│   └── store.ts                  交易安全的 GameStore 資料層與預設測試資料
└── server/
    ├── app.ts                    多監聽器核心協調器（Login / Channel / Shop / GuildIcon TCP、UDP、HTTP）
    ├── session.ts                ClientSession 握手處理（Connect 0 / GuildIcon Base 0）與金鑰狀態
    ├── types.ts                  伺服器、房間、交易與 SmartData 快取型別定義
    ├── rooms.ts                  RoomManager：大廳同步、1P/2P 格子、練習 AI、開局/防卡死/結算與 S2C 153
    ├── udp.ts                    MTUDP 探測、sub_4ED400 進場同步與 P2P/中繼封包轉發
    ├── admin.ts                  內嵌 HTTP 管理台伺服器與 Bearer 驗證 /api/* REST API
    ├── adminHtml.ts              內嵌繁體中文管理台 HTML/CSS/JS 前端模板
    ├── packets.ts                向下相容的 packets/* 統一匯出入口
    ├── packets/                  依領域拆分的 S2C 封包建構器（auth / lobby / game / social / shop）
    ├── handlers.ts               PacketRouter 主分派器
    ├── handlers/                 依領域拆分的 C2S 處理器（context / auth / lobby / social / shop / game）
    └── ../tools/gen_multisvr.ts  產生 CA.exe 本機連線用 multisvr.ssd 的獨立腳本

tests/
├── client_harness.ts             SimClient 協定級測試客戶端（Connect 0、Base deg2/3、MTUDP）
├── protocol.test.ts              加密演算法、S-Box、CRC、CP950、SmartStream、.i16、結構與 UDP 單元測試
└── e2e.test.ts                   多客戶端端對端整合測試（TCP、UDP、HTTP 管理台、SQLite 持久化）
```

---

## 快速啟動與測試

本專案以 Bun 作為唯一的 JavaScript 執行環境、套件管理器與測試執行器；不需要另外安裝 Node.js 或其他工具。請先安裝 Bun **1.4.5 或更新版本**（[Bun 官方安裝指南](https://bun.sh/docs/installation)）。

在專案根目錄執行以下指令；Windows PowerShell、macOS 與 Linux 都使用相同命令：

```bash
# 安裝鎖定版本的依賴
bun install --frozen-lockfile

# 建立本機 .env（若已有 .env，會保留而不覆寫）
bun run setup

# 啟動伺服器
bun run start
```

`.env.example` 是安全的本機開發範本：只綁定 `127.0.0.1`，並在伺服器啟動時自動產生 `multisvr.ssd`。若要讓工作區內的 `CA.exe` 連線，請在伺服器啟動後直接執行 `CA.exe`（無參數時讀取 `multisvr.ssd`；傳入 `/wl` 時亦同）。瀏覽器可前往 `http://127.0.0.1:8080` 開啟管理台。

常用開發指令：

```bash
bun run check          # 型別檢查 + 全部單元測試與端對端測試
bun run typecheck      # 只做型別檢查
bun test               # 只跑測試
bun run dev            # 開發模式，變更時自動重啟
bun run gen:multisvr   # 依目前環境設定重新產生 multisvr.ssd
```

> `bun run setup` 不會覆寫現有 `.env`；需要重設時請手動編輯或刪除 `.env` 後再執行。預設設定適用於本機測試，不適合直接公開到網際網路。正式部署請設定實際的 `BNB_PUBLIC_IP`、監聽位址及強 Bearer Token，詳見下方環境變數與管理台安全說明。

啟動後：
1. `bun run start` 會顯示所有 TCP／UDP 埠與管理台位址；本機預設登入端點為 `127.0.0.1:3838`。
2. **內建測試帳號**：`player1 / pass1`、`player2 / pass2`
3. **內建兌換序號**：`BNBTW2026`、`VIPCAP`

---

## 連接埠與環境變數

Bun 會自動載入專案根目錄的 `.env`。初次設定可執行 `bun run setup`，它會從 `.env.example` 建立 `.env`，但絕不覆寫既有設定；`.env` 已加入 Git 忽略清單，不會被提交。依賴版本由 `bun.lock` 固定，請使用 `bun install --frozen-lockfile` 安裝。

| 環境變數 | 預設值 | 說明 |
| :--- | :--- | :--- |
| `BNB_BIND_HOST` | `0.0.0.0` | 伺服器綁定監聽位址 |
| `BNB_PUBLIC_IP` | `127.0.0.1` | 透過 `S2C 7 / 20 / 48 / 135` 及 `multisvr.ssd` 回傳給 `CA.exe` 的對外 IPv4 位址 |
| `BNB_LOGIN_PORT` | `3838` | 登入伺服器 TCP 連接埠（與 `CA.exe` 內建登入預設相同） |
| `BNB_GAME_PORT` | `27020` | 頻道 / 遊戲伺服器 TCP 連接埠 |
| `BNB_SHOP_PORT` | `27025` | 獨立商城 TCP 連接埠（客戶端僅在 `BNB_SINGLE_SHOP=false` 時使用；目前伺服器仍會建立 listener） |
| `BNB_GUILD_ICON_PORT` | `27026` | 公會徽章 `.i16` 專用 TCP 連接埠（`S2C 20`） |
| `BNB_UDP_PROBE_PORT` | `BNB_LOGIN_PORT + 1` | UDP NAT 探測埠（預設 `3839`；`CA.exe` 探測登入 TCP 埠加一） |
| `BNB_UDP_RELAY_PORT` | `BNB_GAME_PORT + 1` | 對戰與進場同步 MTUDP 埠（預設 `27021`，預設對應 `CA.exe` `gamePort + 1`） |
| `BNB_ADMIN_PORT` | `8080` | 內嵌 HTTP 管理台連接埠（設為 `-1` 可關閉） |
| `BNB_ADMIN_TOKEN` | `""` | 管理台綁定非 loopback 位址時必須設定；所有 `/api/*` 路由皆須帶入 Bearer Token |
| `BNB_DB_PATH` | `data/bnb_tw22.sqlite` | SQLite 資料庫檔案路徑 |
| `BNB_AUTO_REGISTER` | `true` | 首次登入找不到帳號時是否自動註冊建立帳號 |
| `BNB_SINGLE_SHOP` | `false` | 是否改為單一伺服器模式（由頻道 TCP 直接處理商城封包） |
| `BNB_GROUP_NAME` | `TW-BnB-v22` | `multisvr.ssd` 伺服器群組名稱 |
| `BNB_CHANNEL_NAME` | `自由頻道 1` | 選服畫面顯示的頻道名稱（`S2C 10`） |
| `BNB_EMIT_MULTISVR` | `false` | 設為 `true`（或傳入 `--emit-multisvr`）時於啟動時自動輸出 `multisvr.ssd` |

`3838` 是反編譯確認的 `CA.exe` 內建登入預設；`27020`、`27025`、`27026` 與 `8080` 是本伺服器的部署預設，並非協定固定埠。`CA.exe` 依登入 / 遊戲 TCP 埠加一使用 UDP 探測／中繼；若手動覆寫 UDP 埠，請確保客戶端送往的 `TCP + 1` 目的埠可經由網路轉送到該 listener。由於客戶端必須使用 `TCP + 1`，登入與遊戲 TCP 埠不可設為 `65535`，即使另有指定 UDP 埠也一樣。TCP 埠設為 `0` 時，對應 UDP 埠預設也為 `0`；若明確指定 UDP override，則會使用該值。`0` 代表作業系統挑選 ephemeral port，適合測試 harness，不適用於需由 `CA.exe` 以 TCP 埠加一推導 UDP 埠的部署。

伺服器會在開始 bind 前拒絕本伺服器設定內同一傳輸層的重複非零埠；TCP 與 UDP 使用相同數字不構成此類衝突。這項檢查不會預先探測其他程序是否已占用埠，外部占用仍會在實際 bind 時由作業系統回報。

---

## 內嵌管理台與 HTTP API

當 `BNB_ADMIN_PORT >= 0` 時，伺服器會在 `/` 提供繁體中文即時管理台頁面（包含 `slot_percent`、`notice_ids`、`rank`、`hackban`、`slot120` 與 `/api/{players,sessions,rooms,reports}` 檢視），並開放以下 JSON API。若設定 `BNB_ADMIN_TOKEN`，所有 `/api/*` 請求都必須附上 `Authorization: Bearer <token>`；管理服務綁定非 loopback 位址（如預設 `0.0.0.0`）時必須設定此 Token，否則伺服器會拒絕啟動。無 Token 僅適用於 `127.0.0.1`、`::1` 或 `localhost` 的本機開發；管理 API 會拒絕跨來源瀏覽器請求。

- **遊戲內 GM 斜線指令（`C2S 337` 雙字串／單字串與 GM 的 `C2S 15 / 18` 聊天頻道皆支援）**：
  - `/kickoff`、`/notice`（`/announce`、`/all`）、`/mute`、`/unmute`、`/ban`、`/unban`、`/lucci`、`/cash`、`/rank`、`/hackban`、`/grant`、`/slotpct`、`/who`（`/online`）、`/sc UpdateFxItem`

- **`GET` 查詢端點**：
  - `/api/stats` — 全服統計、線上玩家、Session 狀態、房間、帳號、商品、序號、公會、對戰紀錄、檢舉與完整性警告總覽
  - `/api/players` — 線上玩家清單（含最近 Ping RTT）
  - `/api/sessions` — 全部連線 Session 狀態（Stage、RTT、`C2S 135` 對局時間同步、`C2S 147` P2P 直連節點、`C2S 332/333` 遙測、`C2S 98` Hold、最後 Desync 回報）
  - `/api/rooms` — 目前對戰/待機房間清單
  - `/api/shop` — 商城商品目錄
  - `/api/coupons` — 序號清單
  - `/api/guilds` — 公會清單
  - `/api/reports` — 玩家檢舉（`C2S 105`）與遊戲完整性/異常警告紀錄（`C2S 141/143/148`）
- **`POST` 操作端點**：
  - `/api/ping` — 主動對指定或全部在線玩家發送 Ping 回顯 / 遙測挑戰（`S2C 265 / 281 / 282 / 283 / 284`）
  - `/api/broadcast` — 發送全頻道系統黃字、大聲公、橫幅、官方廣播或聊天區通知（`style: "system" | "speaker" | "banner" | "admin122" | "slot120"`）
  - `/api/event_notice` — 發送大廳活動彈窗通知與預覽道具清單（`S2C 29`: `title`, `body`, `itemIds`）
  - `/api/slot_percent` — 推播格位活動/網咖加成百分比與聊天框公告（`S2C 264`: `slot`, `percent`, `message`）
  - `/api/notice_ids` — 推播大廳得獎/通知角色 ID 清單彈窗（`S2C 267`: `title`, `ids`）
  - `/api/rank` — 設定角色階級/等級並推送天梯升降階通知（`S2C 241`: `charId`, `rankFlag`, `level`）
  - `/api/grant` — 發放 Lucci、Cash 或道具給指定角色（會即時同步至線上 1P/2P 玩家；含道具時一併推送 `S2C 203` 增量通知）
  - `/api/kick` — 發送乾淨離線通知（`S2C 17`）並強制中斷指定玩家連線
  - `/api/hackban` — 發送 `S2C 191` 外掛偵測通知 + `S2C 17` 斷線，並可選同時封鎖帳號
  - `/api/ban` — 封鎖或解除封鎖帳號（線上封鎖先送 `S2C 17` 再斷線）
  - `/api/mute` — 禁言或解除禁言帳號（禁言同步送出 `S2C 49` + 原生限制彈窗 `S2C 185`）
  - `/api/shop` — 新增/更新商品並熱更新 `fxstock.ini` 快取
  - `/api/coupons` — 建立兌換序號
  - `/api/guilds` — 建立公會或指派角色加入公會

---

## 相關技術文件

- [`PROTOCOL_SPEC.md`](PROTOCOL_SPEC.md) — 完整 `CA.exe`（台版 v22）反編譯網路協定規格書（含多 Socket 拓撲、封包加解密演算法、S-Box 對照表、Stage 狀態機與完整 S2C/C2S 封包目錄）。
