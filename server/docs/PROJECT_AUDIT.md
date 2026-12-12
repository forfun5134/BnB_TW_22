# 專案未知事項、風險與硬編碼盤點

**盤點日期：2026-12-04（UTC）**<br>
**適用範圍：** `server/src/`、`server/tests/`、`README.md`、`server/docs/PROTOCOL_SPEC.md`、設定範本與 Git 已追蹤的 `CA.exe.c` 靜態反編譯參考。此參考由根目錄整理至 `references/decompilation/`；靜態反編譯仍只代表分析線索，不是官方規格或實機互通證據。

> 這份文件是可核對的工程盤點，不是「零缺陷」或官方相容性聲明。反編譯只能說明分析到的客戶端路徑；SimClient／本機測試只說明專案程式與測試向量的一致性。此輪沒有官方伺服器規格、官方服務器封包擷取或真實 `CA.exe` 互通環境，因此本地證據不足的值不會被改寫成「已確認官方規則」。

## 摘要與本輪修正

- `C2S_OP` 有 181 個註冊值，與五個 handler 模組內具名 `case C2S_OP.*` 的覆蓋數一致（181/181）。這只證明每個已知 opcode 有一條可分派路徑；opcode-only 探針的 body 不完整，**不等於 181 個功能都完整**。
- 建置依賴／CI 覆核：將不必要的 TypeScript 7.1 beta/dev compiler 改為 registry `latest` stable `7.0.2`；`tsc --noEmit` 通過，`bun.lock` 已更新且 `bun install --frozen-lockfile` 成功。GitHub Actions 的 checkout/setup-bun references 已固定完整 commit SHA，減少 major tag 可變動風險。更新後 `bun audit` 為 0 known vulnerabilities（25 packages）；README/docs 共檢查 17 個相對連結、0 broken。
- 本輪最新完整驗證：`npx --yes bun@1.4.5 run check` 通過 typecheck 與全部測試（197 pass、0 fail、10,923 expect calls，exit 0）。以下覆蓋率數字取自較早的 169-pass 執行，本輪未重新量測。新增／收尾覆蓋 CP950 supplementary code point fallback、`.i16` RLE run 與 pixel-plane 邊界、Fx 資源缺檔 fallback、遊戲事件自有 room-slot 驗證（C2S 107/108/110/111/112/113 非死亡子類/123/125/134/138）及 C2S 138 每包 64 座標上限；另保留註冊 master gate、memo/gift 原子容量、rate-limit 等既有回歸。`npx --yes bun@1.4.5 test --coverage` 同樣為 169 pass、0 fail、10,754 expects；函式覆蓋 97.59%、行覆蓋 96.08%（不是分支覆蓋率）。此結果只證明本地測試向量與實作一致，並非 CA.exe 實機或官方伺服器互通結論。
- 本輪追加 PacketWriter wire-field 邊界：`PacketWriter.base()`／`connect()` 拒絕超出 u16／u8 的 opcode；`str()`／`encStr()` 以實際 CP950 編碼 byte 數檢查 16-bit 長度前綴，`smartStream()` 檢查 u32 長度欄位，超界在輸出前拋出 `RangeError`。回歸覆蓋 65,535-byte 合法 ASCII／混合 CP950 字串、超長 ASCII／雙位元組 CP950 `str`／`encStr`、加密字串與 opcode 邊界。這不改變 `u8/u16` primitive 的既有遮罩語義，也不代表所有 builder 的陣列 count 都已由通用機制驗證；協定欄位及官方上限仍須逐路徑交叉核對。
- 已修正一項輸入處理問題：完整 TCP frame 若缺少 2-byte opcode，或 handler 的 `PacketReader` 讀取超出該 frame，Router 現在會關閉出錯的 session；不再把截斷封包僅記錄後繼續使用同一連線。已關閉的 session 不再接受 Router dispatch。其他應用程式 `RangeError` 仍向上傳遞，不會被誤認為封包 EOF。
- 對截斷輸入的關閉是連線隔離，不代表 handler 內所有欄位都已事先完整驗證，也不會自動回滾任何已發生的 DB／狀態副作用；應依操作前先完成解析的方式維持各 handler 原子性。
- 對 `server/src/` 與 `server/tests/` 做遞迴整詞掃描，未找到 `TODO`、`FIXME` 或 `XXX`；唯一 source `HACK` 命中是 S2C 191 `Banned By Hack Notice` 協定名稱。`eval(`、TypeScript suppression 與 `as any` 均未命中；`new Function` 唯一命中在 `server/tests/protocol.test.ts`，僅編譯專案常數 `ADMIN_HTML` 的 script 做語法回歸，沒有 production input 執行路徑。tests 的 `as unknown as` 用於 socket/session fixture 及故意超過 typed-array 型別長度的資源／封包測試 fixture。這些是字串掃描，不能證明沒有其他缺漏。
- 追加管理台輸出／輸入／SQL 檢查：`server/src/server/adminHtml.ts` 的 API 衍生值在寫入 `innerHTML` 前由 `esc()` 編碼，狀態輸出使用 `textContent`；查到的動態 SQL `IN (...)` 只插入程式產生的 `?` placeholder，值仍以參數綁定。修正 rank／hackban 空白值被轉成 `0` 後直接送出（可能意外重設階級或只踢除），並擴大檢查修正 slot-percent 空白 slot/percent、商城空白 Lucci/Cash 價格與道具券空白期限各自誤變成 `0` 的情況；管理台要求明確輸入，且 `/api/slot_percent` 現拒絕缺少 slot/percent、`/api/shop` 拒絕缺少 Lucci/Cash 價格。保留明確的 `rankFlag=0`、`hackban minutes=0`、第一欄/0% 加成、免費商品與永久券期限操作。這是本地 source review，新增欄位仍應優先用 `textContent`，不是獨立的瀏覽器滲透測試。
- 反編譯來源路徑覆核：整合遠端 active branch 後，Git 追蹤的 canonical `CA.exe.c` 已由根目錄移至 `CA.exe.c`；目前檔案 714,339 行，SHA-256 `6a2fbc800107d0efcd56fd1b5cd040382b50eb1e6fc4e423de16e5bbc727e462`，與 base root 檔案差異僅為兩處長註解行尾空白。已將 README／協定規格／文件索引改指此 tracked path，並移除將 canonical path 列為 ignored duplicate 的過期 `.gitignore` 規則。舊工作樹曾有同路徑、不同 bytes 的未追蹤副本；它不作為證據。這仍是客戶端靜態反編譯線索，不是官方伺服器規格或實機互通證據。
- 追加授權覆核：GM 指令 dispatch 與 chat slash-command 現在要求 `channel`／`shop` role；只完成帳密登入的 `login` socket 即使持有 GM 權限，也不能使用 C2S 337、C2S 16/22 執行公告／發獎等操作。這是本專案授權政策；CA.exe call sites 只能證明客戶端在 Chat/Game/Shop code 路徑建構相關封包，不證明官方服務端的 role/stage 規則。
- 追加個資覆核：C2S 293 先前可用任意 target ID 讀出 `couples.message`，繞過 C2S 66/70 對 `profile_public=0` 所套用的私密文字規則；現在僅角色本人或公開 profile 可讀，否則回空訊息。C2S 290 avatar/record 維持可查，與 C2S 289 的頁面 avatar 行為一致。此為本專案的隱私一致性政策，不宣稱是已確認的官方伺服器授權規則。
- 追加 local-slot 驗證：C2S 65 profile/guild save、C2S 292 couple message save、C2S 306 divorce 只接受有效 `session.localChars[localSlot]`；C2S 305 回覆綁定 S2C 251 當時指定的 recipient `char_sn`／local slot，只接受原生 action 0/1；錯誤槽位或未知 action 不會改指 2P 另一角色，也不會意外接受求婚，E2E 有回歸。C2S 44 quest query 也拒絕無效槽並以 client selector 選擇唯讀 quest rows；C2S 38 Shop auth 對超界選角或超過本地 8-entry 資源上限的 count 回 `S2C 19(1)`，不把超界選角 clamp 到 slot 0；C2S 122 場內聊天只用能解析到本 session 自有 room slot 的角色發話。Shop purchase/equip/custom-meta/cash exchange、C2S 312 Basket 與 C2S 72 megaphone 的明確角色 slot 也不再靜默 fallback 到主角色；同樣將 C2S 107/108/110/111/112/113（非死亡子類）/123/134/138 的遊戲事件 actor slot 改用嚴格 owner resolver，無有效本地 ordinal／自有 room slot 即忽略。`C2S 138` 另外限制每包最多 64 個座標，以防單個 u8-count packet 放大廣播成本（本地 fan-out 上限）。C2S 125 沒有角色 slot 欄位；S2C 156 的 owner 以發送 session local ordinal 0 嚴格解析，沒有自有房間角色就忽略，既有 2P E2E 驗證 room-slot 映射。C2S 288 第一個 `u32` 依 `sub_53809C`／`sub_536A91` 交叉判讀為本地角色索引，並已實作無效 slot fail-closed；本輪 E2E 覆蓋 C2S 138 的無效 slot／65-count 拒絕與 2P ordinal 解析，其他有效路徑仍由既有回歸測試覆蓋。
- 密碼雜湊 work factor 原本固定為 bcrypt cost 10，現改由 `BNB_PASSWORD_HASH_COST` 有界設定（10..15）；新 hash、密碼變更、復原與成功登入後的舊 hash 升級都使用目前設定，且不降級較高 cost hash。預設仍為 10 以維持既有延遲；正式值需依目標硬體量測。
- 本輪遊戲事件覆核：完成 C2S 114／131／132／133 的 client serializer 與 handler 逐欄位比對，並修正這幾種可變長度封包的截斷／超量 prefix commit；同步修正 runtime item index wrap 會覆寫 live ID 的缺口，並加強 C2S 136/137 owner／unknown-ID／rate-limit guard。這些修正只改善本地解析與資源管理，不會替代 authoritative game-world state；client-asserted item spawn 風險仍存在。C2S 138 的 CA.exe outbound serializer、Bula tile-state caller 與 wire layout 已確認；仍未知 tile-state／slot bucket 的完整語義及官方 server 授權，未宣稱官方互通。
- 追加傳輸／可用性覆核：Bun TCP `write()` 回傳值可能表示部分寫入；`ClientSession` 保存未送出的完整 frame 尾端，並透過 `drain` 按原順序續傳。單一 session queue 上限 1 MiB；另有 `BNB_MAX_TCP_SESSIONS`（預設 2,048，跨四個 listener）與 `BNB_MAX_TCP_QUEUED_BYTES`（預設 64 MiB，整程序應用層 queue）兩個可調本地資源政策；達上限時只拒絕新 TCP socket 或關閉超額慢速 peer。這不限制每 IP 連線、OS accept backlog 或核心 socket buffer；正式容量仍需負載及慢速讀取演練。
- SQLite 隱私與遷移覆核：建表 DDL 與欄位 migration 現在在同一 transaction，故任一升級失敗會回滾兩者；POSIX 新建資料目錄以 `0700` 建立，新 DB／WAL／SHM／journal 採 `0600`，舊 DB／sidecar 在 open 前收緊並在 schema 初始化後再檢查。Windows ACL 不由 POSIX mode-bit 控制；既有父目錄不任意 chmod，備份權限與 DB 加密仍是部署端責任。
- 資料刪除／保留覆核（已實作，皆為營運者可控）：新增 `GameStore.deleteAccount()` 與管理 API `POST /api/account/delete`（需 `confirm` 完全等於帳號名稱；先中斷擁有該帳號角色的所有連線，再於單一 SQLite transaction 內刪除帳號與角色，並清除 `memos.from_id/to_id`、`player_reports.target_id`，以及 `match_history.players_json` 中該角色的識別，改為 `(deleted)` 標記以保留對局統計）。新增可選保留期限 `BNB_MEMO_RETENTION_DAYS`、`BNB_REPORT_RETENTION_DAYS`、`BNB_MATCH_HISTORY_RETENTION_DAYS`（預設 `0` = 永久保留，不替營運者假設保留政策；有效範圍 `0..3650`；開啟後每小時於 transaction 內清理過期列）。一般私訊與 `GameStore.giftShopItem()` 的禮物 memo 共用每收件角色 20 封的本地上限，兩條寫入路徑都在 SQLite transaction 內檢查，送禮先檢查容量再扣款／發物，滿箱時以通用 S2C 238 error 拒絕；一般 memo body 及禮物通知都受 200 CP950-byte 上限。這 20 封是本專案本地政策，CA.exe `sub_4838E8` 可見 `S2C 242(14)` 的 `ReceiverMsgBoxFull` 分支，但反編譯未證明服務端精確閾值。剩餘風險：保留天數的實際值需由正式部署的資料保留政策決定；刪除為不可逆操作，無還原功能，正式部署前仍需備份與清除程序。這些結論來自 schema/store/handler 靜態檢查與 E2E 測試，不是生產資料刪除／還原演練。
- 本輪禁言／封鎖期限修正：遊戲內 GM `/mute`、`/ban` 與 C2S 105 GM 處置現在以 `0 = 永久`，透過 9999-12-31 UTC deadline 持久化；正值期限仍按日數計算，輸入只能是 `0..3650` 的整數。Admin `/api/mute`、`/api/ban` 保留既有 `minutes=0 = 解除`，`/api/hackban` 的 0 則維持僅踢除；三個 API 現要求明確提供 minutes，缺少或 null 均回 400，並共用有界 timestamp helper，不把 0 誤映射為永久。管理台的 mute/ban 空白欄位不再被前端當成 0 送出，以免誤解除限制。Store setter 拒絕負數、非整數、NaN 與超過 sentinel 的 deadline。E2E 驗證 GM/report 永久 mute、GM 永久 ban、負值拒絕及解禁；既有 Admin `0=解除` 路徑仍受測試覆蓋。舊版把日數 0 寫成 `now+3650 days` 的資料與明確 3650 天處置不可區分，沒有自動遷移，需外部營運紀錄判斷。
- SmartStream 封裝器、解碼器與 `SmartBodyWriter` 現共用 16 MiB 未壓縮 payload 本機上限；builder 在壓縮前、writer 在增長時都拒絕超限，避免先分配超大 buffer 再失敗。Shop catalog／channel list 的 u16 count 與 MultiSvr 的 u8/u16 counts 也拒絕欄位溢位；Admin `/api/shop` 先編碼預檢完整候選目錄再寫 DB，避免超限目錄留下資料已更新但快取無法重建的狀態。這些是本地防護，並非 CA.exe 格式最大值；邊界、超限、count overflow 都有 protocol regression。
- 頻道容量缺口修正：各 `BNB_CHANNELS[].maxUsers`（或單頻道 `maxPlayersPerChannel` 設定 fallback）現在也是本地 admission cap；只計已成功進入該設定頻道的 channel TCP session，2P 雙角色 socket 算一位。C2S 5 滿額時使用已知 S2C 7 fail status，不猜未確認的「滿額」本地化 error key；C2S 6 再檢查，處理已先發出的並行票據。若競態下滿額，回已知 `ErrChannelAuth` 且不設定 session/account state。這是本地政策，不證明官方容量語義或官方錯誤字串；在滿額錯誤翻譯未取得實機證據前，競態回覆刻意保守。
- SSI1／Fx 資源讀取覆核：`ssi1` 檔案限制 17 MiB，`Fx.idx` 整檔限制 64 MiB，單一 `Fx.idd` entry 限制 32 MiB；檔案載入器先查 size，parser／entry allocator 也有內部 guard。Map BMD 另限制維度 256x256、spawn point 256、override/fixed-drop 各 512 筆、rule name 1,024 bytes，parsed BMD LRU cache 最多 512 張。交叉解析目前 workspace 的素材：Fx.idx 3,948 entries／319 張地圖，最大 BMD entry 198,741 bytes、195 tiles、25 overrides、178 fixed drops、8 spawn points；新增上限高於目前實際素材，但仍是本地 resource policy，不代表格式官方 maxima。超限資源採既有空資源／metadata 停用 fallback。
- `.i16` 解碼邊界：本地測試 decoder 將 frame count 限於 1..64、寬高各不超過 512，並在本輪補上 RLE run 超出像素平面或資料未填滿像素平面時 fail-closed，避免回傳部分／越界圖像。實際伺服器只生成 1-frame 16x16 徽章；decoder 目前只支援 24-bit RLE，並非對任意原生 `.i16` 動畫／RGB565 變體的完整 parser。這不處理 production input，因 server 沒有把不可信 `.i16` 傳入此 decoder。
- CP950 fallback：本地 encoder 對不可表示 Unicode code point 固定替換一個 `?` byte；補測包含 emoji supplementary scalar 與 lone surrogate，避免 UTF-16 surrogate pair 產生兩個替代 byte。設定頻道名稱則仍要求 round-trip 無損。替代規則是本專案政策，沒有證據宣稱符合所有 CA.exe／Windows 輸入欄位的原生 fallback。
- Fx 缺檔降級行為：`loadFxIdxMaps()` 對不存在／無法讀取／無有效 Map entry 的索引回傳空表並只記錄一次 warning；`resolveTwMapPath()` 對已知 TW map ID 用內嵌名稱，未知 ID 用 `maps[302]` 或 `Village10` fallback。`loadFxGameData()` 若 Fx.idx/Fx.idd／必要 entry 缺失或解析失敗回傳 `null`，item-drop/map metadata simulation 停用；BMD 缺失／壞檔回傳 null、spawn-count fallback 為 8、match item table 為空。伺服器仍可啟動與發送 fallback map path，這可能與客戶端資源／配置不一致；完整部署需提供匹配的 TW v22 assets。以上是 source path 靜態追蹤，本輪未在缺檔的正式 server 環境做部署演練。
- SmartStream 空 payload 邊界修正：直接驗證發現 Node zlib 的 `maxOutputLength` 不接受 `0`，使合法的 compressed empty SmartStream 在 `unpackSmartStream()` 失敗；現在對宣告長度 0 的 payload 最多允許解出 1 byte，再用原有精確長度檢查拒絕非空結果，且拒絕缺少 `compFlag` 的 `rem=0` 標頭。壓縮／未壓縮空 payload、長度不符與缺 flag 都有回歸測試。
- 環境設定檔稽核修正：`.env.example` 現包含全部 runtime `BNB_*` 設定名稱（僅保留安全開發設定為啟用值，其餘以註解展示預設），protocol test 會將 `server/src/config.ts`／`server/src/index.ts` 的 runtime 名稱同時與 README 表格及範例雙向比對。另將 `BNB_EMIT_MULTISVR` 納入共用嚴格 `true`/`false` parser，入口改讀經驗證的 `server.config.emitMultiSvr`；避免 `True` 等拼寫靜默不輸出。布林設定測試涵蓋預設、有效值及無效大小寫／空白／數字值。
- 註冊政策與送禮紙條缺口修正：新增預設啟用的 `BNB_REGISTRATION_ENABLED` master gate，關閉時阻止 C2S 2 新帳戶建置及 C2S 4/35/36 建帳、C2S 3/34 不洩漏 ID 可用性；既有帳號仍可登入。`BNB_AUTO_REGISTER` 繼續只控制首次登入建帳，兩者嚴格解析且建帳速率限制共用；E2E 逐路徑驗證拒絕與無 DB 副作用。一般紙條與商店禮物現在在同一 SQLite transaction 核對收件匣 20 筆限制；一般 C2S 297 寫入亦共用每帳號 60／每 IP 600 次每分鐘的現有社交限流。滿箱禮物回通用購買錯誤、且扣款／Cash／背包／memo 皆不變，長禮物通知也裁切至 200 CP950 bytes。20 筆仍是本地相容政策，CA.exe 的具體伺服端閾值未知；memos TTL／帳號刪除仍待營運個資政策。
- **每角色背包上限（本地政策）：** `MAX_INVENTORY_ITEMS_PER_CHARACTER = 400` 列／角色為 wire 上限（不可突破）；實際上限為 `BNB_MAX_INVENTORY_ITEMS_PER_CHARACTER`（預設 400，第十輪起可調低）。原因：S2C 194 與 S2C 188 會把所有本地角色的全部背包列放進單一 TCP frame（上限 131,070 bytes）；未設上限時約 2,700 件永久道具即會使 `encodeTcpFrame` 拋錯，導致該連線被關閉且之後無法同步背包。上限在 store 的同一 SQLite transaction 中、任何扣款／道具券／token／禮物紙條寫入之前檢查，涵蓋單件購買、購物車、送禮（檢查收件人背包）、序號、道具券、轉蛋（單張 token 會釋放一格，可照常抽）、角色間交易（雙方淨增減皆須在上限內）、管理員 HTTP 發放（回 409 且不發點數）及 `/grant`。被拒時回通用購買／兌換錯誤，不扣款、不改背包。400 是依 2 角色 × 128-byte 自訂文字 meta 推算的保守值，並非 CA.exe 或官方上限；`server/tests/inventory-cap.test.ts` 驗證此最壞情況仍可編碼。`inventory.meta` 在所有 INSERT／UPDATE 路徑都經 `clampInventoryMeta()` 夾制為 128 CP950 bytes（商品名稱來自管理 API 與 fxstock.ini，原本沒有 byte 上限），使最壞情況的 800 件 S2C 194 body 約 121.6 KB，低於 131,070 bytes。計入上限的是所有未被清除的列，包含已過期但尚未清理的列；過期列在玩家進入商店或確認槽位時由 `purgeExpiredInventory` 清除，之前會佔用名額（這是保守設計，確保 S2C 194 的上限成立）。
- **本輪營運面補強（2026-12-04）：** 以下皆為本地可設定的安全／營運功能，預設值保持既有行為或最保守的已知安全選項，不是官方規則證據：
  - 每 IP 連線上限：`BNB_MAX_TCP_SESSIONS_PER_IP`（預設 `256`，`0` 停用），登入與 GuildIcon listener 共用同一計數；超限 socket 立即關閉。
  - 封包計數：所有 S2C 陣列 count 欄位經 `wireCount()` 檢查，超過其 wire 寬度（u8／u16）時拋 `RangeError`，不再靜默截斷。
  - 管理 API HTTPS：`BNB_ADMIN_TLS_CERT_FILE` 與 `BNB_ADMIN_TLS_KEY_FILE` 必須成對設定，啟動時以 `Bun.serve({ tls })` 提供 HTTPS；未設定時維持 HTTP，公開部署仍須由 TLS 反向代理或 VPN 保護。
  - 記錄保留：`BNB_MEMO_RETENTION_DAYS`、`BNB_REPORT_RETENTION_DAYS`、`BNB_MATCH_HISTORY_RETENTION_DAYS`、`BNB_ADMIN_AUDIT_RETENTION_DAYS`，預設 `0`（永久保留）；非 0 時每小時清理。
  - 帳號刪除：管理 API `POST /api/account/delete`（需 `confirm` 等於帳號名稱）。同一 transaction 刪除帳號、角色相關 memo 與檢舉，並把 `match_history` 的角色 ID 改為 `(deleted)` 保留勝負統計；`admin_audit.target` 與該帳號 username 或角色 ID 完全相符者改為 `(deleted)`（第十一輪新增，保留路由、狀態、時間與 IP）；刪除請求本身的稽核列因寫入於刪除之後，另由 `admin.ts` 在帳號已不存在時記為 `(deleted)`（第十一輪後續補上，e2e `Admin account deletion…` 驗證 200 與 404 列）；相關 session 先中斷。不可逆。
  - SQLite 備份：`bun run backup <dest.sqlite>` 以 `VACUUM INTO` 做線上快照，完成後執行 `PRAGMA integrity_check`，拒絕覆寫既有檔案，POSIX 下權限為 `0600`。已做單次 CLI 實測，**已有自動化還原演練測試與 `bun run backup:verify`，但尚未在正式資料與正式主機上演練**。 第十輪新增還原工具 `bun run backup:restore <backup> <new-path>`：先驗證快照，拒絕覆寫既有檔案與殘留 `-wal`／`-shm`／`-journal`，以暫存檔寫入、再驗證、最後 rename；失敗不留下目的檔。已有 CLI 子行程端對端測試，但仍未在正式資料與正式主機上演練。
  - 管理 API 稽核：`admin_audit` 表記錄所有 POST 與所有 401 的時間、來源 IP、method、route、status 及第一個識別欄位（username／charId／target／pool／code 其中之一）。不記錄 request body、token 或密碼。`GET /api/audit` 回最近 100 筆。
  - 欄位加密：`BNB_FIELD_ENCRYPTION_KEY`（64 hex，AES-256-GCM，`v1:` 前綴）加密 `accounts.ssn` 與 `accounts.email`。未設定時維持明文並於啟動時警告；設定後既有明文會在啟動時封裝。遺失金鑰時已加密資料無法讀取，系統 fail-closed，不會退回明文。
  - 經濟與進度參數設定化：見第 C 節。預設值與先前硬編碼值逐項相同（由測試鎖定）。

剩餘風險：既有超過 400 列的角色不會被移除，只會阻擋之後的新增，且其 S2C 194 同步仍可能超出 frame；啟動時 `listCharactersOverInventoryCap()` 會列出這些角色並寫入 warning，正式部署前需以資料遷移或政策處理。`encodeTcpFrame` 失敗時 `sendPacket` 不攔截，例外會冒到 `onFrame` 的 catch，記錄後關閉該 session（fail-closed）。

## 硬編碼分類

### A. 必須固定的協定／客戶端相容常數

`server/src/protocol/opcodes.ts` 的 opcode、狀態碼、旗標與子操作碼；`packet.ts`、`cipher.ts`、`crc.ts`、`sboxes.ts` 的欄位寬度、byte order、封包 framing、S-Box、rolling key 與 CRC；`fxidx.ts` 的 Fx 資料解密 key；以及 CA.exe 固定房間格位／MTUDP 結構。這些不是一般營運設定，任意「去硬編碼」會破壞 wire compatibility。更改時必須有反編譯 call site、可信封包向量或實機證據，並更新對應測試。

### B. 防止資源失控的本機上限

以下為本專案安全／資源保護政策，不應被描述成官方限制：管理 API body 256 KiB、CISmartStream 未壓縮 payload 16 MiB、SSI1 磁碟檔最多 17 MiB、Fx.idx 檔最多 64 MiB／entries 最多 100,000 筆／單一資源名稱最多 1,024 bytes、單一 Fx.idd resource 最多 32 MiB、Map BMD 維度最多 256x256／spawn point 最多 256 個／override 與 fixed-drop 各最多 512 筆／rule name 最多 1,024 bytes／解析後 BMD LRU cache 最多 512 張、UDP 來源桶 LRU 4096 個、滑動視窗 limiter bucket 全域最多 8192 個（滿載時新 key fail-closed）、客戶端完整性探測最多 100 筆、管理台 integrity warning 記憶體保留最新 100 筆、兔子追蹤 ID 每房 512 個、同步物件每房最多 512 個、`.i16` 最多 64 frames 且圖示尺寸最多 512x512、商城商品數量最多 999／期限最多 3650 天、每收件角色最多 20 封 memo（本地政策，CA.exe `ReceiverMsgBoxFull` 分支未證明服務端閾值）／單封 memo 最多 200 CP950 bytes、GM 帳號限制最多 3650 天／Admin minutes API 最多 5,256,000 分鐘、C2S 38 auth 最多 8 個角色 entries、購物車／批次裝備／自訂道具文字每包最多 64 entries、C2S 100 交易出價每包最多 20 entries；遊戲同步另有 C2S 114 最多 256 grid pairs、C2S 131/133 最多 64 entries、C2S 139 最多 64 drops、dynamic item index pool 最多 125 個同時 live indices、道具 spawn 共用 20/s/session、已列出的 game relay/action opcode 共用 120/s/session、C2S 136/137 各自 60/s/session，以及 C2S 138 tile destroy 每包最多 64 個座標且 20/s/session（64 是本地 fan-out 上限）。TCP session 的未送出資料每條最多 1 MiB，整程序另由 `BNB_MAX_TCP_QUEUED_BYTES`（預設 64 MiB）限制應用層 queue；活動 socket 數由 `BNB_MAX_TCP_SESSIONS`（預設 2,048）限制，均為本地部署政策，超限拒絕新連線或關閉觸發的慢速 peer。這些 batch parser 先檢查 count、完整 payload 與可用索引，不在 malformed／資源不足請求上套用或 relay 已解析 prefix。登入／密碼變更／註冊／復原／SSN／商城錯誤 token／聊天／檢舉 rate limit、C2S 10 待處理 force-login 授權 30 秒 TTL、5 分鐘票據 TTL、60 秒社交請求 TTL 也是本機政策；除了 UDP 主要速率、relay burst、endpoint lease、部分 timer 及 bcrypt work factor 外，許多上限仍是程式常數。調整前須以部署流量及 CPU／記憶體預算驗證，不代表協定允許無上限輸入。

**密碼雜湊設定：** `BNB_PASSWORD_HASH_COST` 有效範圍 `10..15`，預設 `10`；登入驗證成功時會把未知格式或較低 cost 的 bcrypt hash 升級到當前值，但不會將高 cost hash 降級。提高 cost 會增加驗證／註冊 CPU 延遲，需在實際硬體與流量上量測；可配置不代表任何值都適合所有部署。

### C. 會影響遊戲經濟、進度或客服規則的伺服器政策

下列值在本專案可見，但沒有足夠官方服務端證據證明它們是台版官方經濟／規則；目前保留現行伺服器行為，不據空白自行改數字：

| 項目 | 現行程式值／位置 | 證據與注意事項 |
|---|---|---|
| 新角色起始資產 | Cash `BNB_STARTER_CASH`（預設 `10000`）、Lucci `BNB_STARTER_LUCCI`（預設 `100000`）；裝備／庫存 item `1001`（數量 `10`）仍固定，`server/src/db/store.ts:createAccountWithCharacter` | 不只開發種子帳號；一般註冊流程也會呼叫。不是已驗證官方新手贈品。 |
| Lucci 上限 | `BNB_MAX_LUCCI`，預設 `3_000_000`，`server/src/db/store.ts`、`server/src/server/admin.ts` | 多處持久化與發獎共用；客戶端上限 helper 可作相容線索，不能單獨證明官方伺服端政策。Cash 的 `u32` 上限則屬 wire 表示範圍。 |
| 商城目錄輸入上限 | 商品數量 `999`、期限 `3650` 天，`MAX_SHOP_ITEM_QTY`／`MAX_SHOP_PERIOD_DAYS`，`server/src/db/store.ts` | 防止極端數量／日期造成資料與運算問題的本地驗證上限；不是官方目錄最大值證據。 |
| 對局獎勵／等級換算 | `BNB_MATCH_REWARDS`（預設 win/draw/loss `300/150/75` Lucci、`200/100/50` EXP）與 `BNB_EXP_PER_LEVEL`（預設 `1000`），`server/src/server/rooms.ts`、`server/src/db/store.ts` | S2C 可攜帶獎勵欄位不代表已知官方獎勵公式；遇未驗證死亡 claim 時，本專案會保留畫面結算但不寫入持久獎勵／勝敗／歷史。 |
| Cash 兌 Lucci | `BNB_CASH_TO_LUCCI_RATE`，預設 `100`（每 1 Cash 換 100 Lucci），C2S 329 於 `server/src/server/handlers/shop.ts` 使用 | 客戶端 request 沒有付款帳戶或比率欄位；本地 2P 測試只核對本專案現行付款／收款路徑，不證明官方規則。 |
| 轉蛋／魔力籃無 token ID 時 | 每抽扣 `BNB_NO_TOKEN_DRAW_LUCCI`（預設 `1000`）Lucci，`server/src/db/store.ts` | 是明確的本專案 fallback，不是已確認官方價格。只有在有效獎池已配置時才可能抽獎。生產部署需先決定是否設定 token ID／是否接受此 fallback。 |
| 賣出道具 | 目錄價格一半，最低 `BNB_SELL_PRICE_FLOOR`（預設 `100`）；缺少可用目錄價格時 fallback `BNB_SELL_PRICE_FALLBACK`（預設 `500`），`server/src/db/store.ts` | 客戶端可顯示價格預覽，但不足以證明此伺服端最低額或 fallback。超 Lucci 上限會拒絕而保留道具。 |
| 房間／對局 timer | `BNB_MATCH_RETURN_DELAY_MS`（3500）、`BNB_VOTE_KICK_TIMEOUT_MS`（15000）、`BNB_ROUND_TIME_SEC`（180，`0` 停用）、`BNB_SUDDEN_DEATH_SEC`（150）、`BNB_TIMEBOMB_FUSE_MS`（5000）、`BNB_HOST_IDLE_WARN_MS`（45000）、`BNB_HOST_IDLE_GRACE_MS`（15000），`server/src/server/rooms.ts` | 括號內為預設值，皆可由環境變數覆寫。預設值是 `RoomManager` 既有常數，不代表官方服務端時間；`BNB_STAGE_CLEAR_RESPAWN_DELAY_MS`、`BNB_SURVIVAL_RESPAWN_DELAY_MS` 等另有獨立設定。 |
| 登入與客服 rate limits | 第七輪起全部可由 `BNB_RATE_*` 環境變數調整（第七輪起 19 項；第十輪新增 7 項計數，共 26 項，見 README；窗口長度第十輪起可由 `BNB_RATE_WINDOW_*_MS` 調整）。預設值與先前硬編碼相同。例如登入失敗 `10/account+IP`、`100/IP` 每 15 分鐘；註冊 `20/IP`、復原 `10/IP`/`3/user`、SSN `20/IP`/`10/account`、專用 Shop 錯誤 token `20/IP`/15 分鐘；聊天／即時私訊／紙條／大聲公 `60/account`/`600/IP` 每分鐘，memo 寫入共用此 quota，`server/src/server/handlers/auth.ts`、`shop.ts`、`context.ts`、`social.ts` | 另有全域 limiter map 8192-key hard cap，滿載時未知 key fail-closed；所有額度仍為本機防濫用設定，非 CA.exe wire 常數，目前未提供逐項環境調整介面。 |
| 帳號註冊與首次登入自動建立 | `BNB_REGISTRATION_ENABLED`（預設 `true`）為所有建帳入口總開關；`BNB_AUTO_REGISTER`（預設 `true`）只控制 C2S 2 首次登入建帳，設定均經嚴格布林解析。總開關關閉時 C2S 2 不會建帳、C2S 3/34 不回報可用 ID、C2S 4/35/36 回註冊錯誤；既有帳號仍可登入。註冊／自動註冊每來源 IP 共用 20 次／15 分鐘上限。 | 這是帳號 provisioning 與開放註冊政策，不是 wire 常數或官方服務證據。總開關預設保留舊行為；公開部署若不接受新帳號應明確設為 `BNB_REGISTRATION_ENABLED=false`。`BNB_AUTO_REGISTER=false` 仍只關閉登入自動建帳，未關閉明確註冊。 |
| 開發目錄及樣本 | item `1001..3002`、測試商品／獎池／coupon、`player1`／`player2`，`server/src/db/store.ts:seedDefaults` | 樣本 catalog／帳號／coupon 僅在 `BNB_SEED_DEV_DATA=true` 時建立；生產預設關閉。不要把 sample item ID 當成正式產品目錄或授權依據。 |

**處理決定：** 上述經濟與進度數值已改為可由 operator 以 `BNB_*` 環境變數設定（見 README 與 `.env.example`），預設值與先前硬編碼值逐項相同，並由 `server/tests/economy-policy.test.ts` 與 `server/tests/protocol.test.ts` 鎖定。這代表「可調整」，不代表「已確認為官方值」；營運者若調整，應自行承擔政策責任，並在部署文件中記錄所選值。登入與客服 rate limits 仍為固定設定。

## 本輪授權與個資覆核（2026-12-04）

- **頻道名稱 wire 驗證：** `BNB_CHANNEL_NAME`、`BNB_CHANNELS` 及 fallback 名稱現在都必須可無損往返 CP950、編碼後不超過 31 bytes，並以 wire bytes 檢查唯一性。此處避免啟動成功但 SmartStream 名稱被截斷或轉碼後碰撞；不是新增官方名稱政策。`server/tests/protocol.test.ts` 覆蓋 ASCII／雙位元組邊界、不可表示字元及編碼後重名。
- **session account 投影：** `ClientSession.account` 只保留 `id`、`username`、封鎖／靜音狀態、pcbang、Cash、權限旗標及建立時間；`password_hash`、SSN、email 不進入 session account。登入、token、帳戶刷新與管理同步使用明確投影；密碼復原另以 `getAccountSsn()` 按需查詢。`/api/stats` 與 session E2E 使用唯一 SSN／email 標記驗證不外洩。這不代表 `accounts` 資料庫欄位已加密；SSN/email 仍以 SQLite 明文儲存，其他個資／日誌路徑仍須個別稽核。
- **密碼復原：** 臨時密碼改由 `randomBytes(16)` 產生 32 個 hex 字元（128-bit CSPRNG），仍以舊版 S2C 61 的字串欄位回傳；只接受尚未登入的 login-stage session。重設成功後，撤銷該帳號及其任何 2P 授權角色所關聯的 channel／shop tickets，並對仍在線的帳號 session 發送斷線通知、關閉連線。E2E 覆蓋舊密碼失效、臨時密碼可登入、已登入 socket 不可重設、跨帳號 2P 授權 ticket 撤銷及無關 ticket 保留。反編譯未確認 CA.exe 復原密碼欄位／UI 的最大長度，因此不能保證原生 UI 接受 32 字元，仍需真實客戶端互通測試。舊協定仍會在相容傳輸上明文回傳臨時密碼；不代表資料庫個資已加密或不需要 TLS/VPN。
- **DB 權限與 schema 原子性：** schema 建表與 additive migrations 同一交易；回歸測試注入 view migration failure，確認新增欄與新建表都回滾。POSIX DB／sidecar mode tests 驗證 owner-only，Windows ACL、既有父目錄、外部備份／複寫與生產升級還原演練仍未證實。
- **Duplicate-login force-kick 授權：** `pendingForceLogin` 不再保留明文帳密或資料庫 password hash，只存 account ID、用於既有 username fallback 的主登入名稱、process-keyed HMAC credential tag、登入槽數與 30 秒 expiry；C2S 10 消耗授權後才重新確認 verifier 未變、帳戶未停權，再踢除匹配 session。verifier 變更（密碼變更／復原或 hash 升級）、停權、過期或新 credential attempt 會拒絕／撤銷舊授權，不會先踢再驗證。30 秒是本機一次性 grant 政策，不是官方 timeout。新增 E2E 覆蓋過期與密碼變更時不踢舊 session；既有 Pass-20 保留有效 force-kick 成功路徑。
- **Couple message profile 隱私：** C2S 293 (`QUERY_COUPLE_MESSAGE`) 可直接用任意角色 ID 查 couple message；若目標是 private profile，這會繞過 C2S 66／S2C 70 與 C2S 289 已採用的 profile-public 文字遮蔽。現在使用同一 `canViewPrivateCharacterProfile()` 判定，非本人且 `profile_public=0` 時回空 S2C 222；公開目標和本人仍可讀。C2S 290／S2C 221 avatar 與勝敗資料刻意仍可查，因為 C2S 289／S2C 220 對 private profile 也保留 avatar 回應。Pass 37 E2E 覆蓋 private viewer、owner 與公開 avatar 三條路徑。這是本專案隱私一致性政策；CA.exe client call site 不能確立官方伺服器是否採相同授權。
- **Social local-slot 寫入：** C2S 65 (`SAVE_MY_PAGE_PROFILE`)、292 (`SAVE_COUPLE_MESSAGE`)、306 (`COUPLE_DIVORCE`) 都以明確 `localChars[slot]` 選擇實際寫入角色；無效槽不再落回 primary `activeChar`。Pass 37 E2E 以 `0xff` 驗證 profile、couple message 與 couple relation 均不變。
- **Shop／大聲公 local-slot 邊界：** C2S 38 Shop auth 的選角 byte 與 C2S 316 都要求有效本地槽，不再把超界值 clamp 到 slot 0；C2S 38 auth declared count 另受本地 8-entry 安全上限約束，超限回 `S2C 19(1)`，不解析部分 entries。依明確角色 slot 欄位，C2S 270、273、274、275、288、295、310、312、329 與 C2S 72 也拒絕／忽略無效槽，不默認導向 primary character。特別是交易／消耗路徑不會因此扣資產或改背包。Pass 48 E2E 以 `0xff` 覆蓋 Shop auth、單件／購物車購買、單件／批次裝備、自訂道具文字、角色外觀、過期格位清理、大聲公與 Basket token，並涵蓋超限 auth count。
- **C2S 288 購物車角色索引：** 交叉讀取 `sub_53809C` 可見首欄序列化 `CShopStageNew::this+28166`，該 member 同時作為 per-character item lookup `sub_536A91` 的第一維；因此採用「本地角色索引」解讀，現要求索引必須命中 `session.localChars`。無效 slot 的購物車交易回錯誤且不扣 Cash／Lucci、不寫入道具；SaveFxItem 無效索引不會同步其他角色。Pass 48 E2E 以有價目錄 fixture 驗證無扣款／背包副作用。這一點仍不是 CA.exe 實機互通證據，但不再把已可由反編譯交叉印證的欄位保留為 total 假設。
- **C2S 44 任務查詢欄位：** `CQuestWnd::sub_551AE2` 在點擊 1003..1022 的 20 個選擇按鈕時送出 `this+76`、所選 quest ID 與按鈕 index；`sub_4B9DB6` 將回應首 byte 按角色數界限用作角色 quest-log index。據此本專案把 request 解讀為 `localSlot, questId, selector(0..19)`；handler 只讀 `character_quests(char_sn, selector)`，無效角色槽不 fallback 到 active character，也不寫入客戶端提供的值。E2E 驗證 selector 1 讀回對應 row、selector 0 不被串改、`0xff` 不回傳主角 quest log、selector 20 不回應。此為 client code 路徑與本地儲存映射的推導，不代表官方服務端任務規則。
- **C2S 122 場內聊天歸屬：** wire byte 可是直接 room slot，也可按本 session 擁有角色的 ordinal 對應 room slot；現在只接受已佔用且屬於該 session 的槽，其他索引不再降級為 `session.roomSlot`／active character 發話。Pass 24 驗證 `0xff` 不廣播，Ninth-Pass 保留 2P room slot 3 的合法解析。
- **商城入口與交易 dispatch：** `C2S 38` 的專用 Shop role 必須持有效 Shop token；已認證 channel role 的 token=0 in-place 路徑要求 active character 並處於 lobby／prepare／practice-prepare 可進場階段。`C2S 316` 僅在 `singleServerShopMode` 開啟時接受。`C2S 270/279/288`、角色型態同步、Shop 格位過期道具清理及刪除／裝備／兌券／轉售／抽獎／兌換等持久化操作在 `handleShopPacket` 共用 `canPerformShopMutation()`：必須有已驗證帳戶與 active character；Shop socket 必須為 Shop stage 且 `inShop`，channel socket 只接受既有 ShopOrPri 相容階段（Lobby／Prepare／Prepare Practice），Game stage 與 login role 拒絕。注意：此相容政策刻意保留 channel 在 lobby／prepare 階段的 ShopOrPri mutation，不可將它描述成「每筆交易都要求先完成 C2S 38」。E2E 驗證 login socket 及 Game-stage channel 的購買／贈禮／購物車、角色型態同步與過期格位清理不改資產，並覆蓋合法單服及專用 Shop 購買流程。
- **UDP relay peer 選擇：** `C2S 149` 由 `handleGamePacket` 呼叫 `RoomManager.requestRelayPeer()`；現在只對 playing room 中由 requester 自己持有的 room slot，回應另一個已佔用 session slot 的 `S2C 125`。自己的 slot、空 slot、越界 slot 與非 channel socket 不回應；UDP relay datagram 仍有獨立的 session／room／endpoint ownership checks。E2E 覆蓋有效 peer 與 self／越界拒絕。
- **Survival ghost helper：** 全 repo 搜尋只有 `RoomManager.handleSurvivalGhostRebirth()` 定義，沒有 handler／呼叫端；`C2S` registry 也沒有 opcode 158（158 是 S2C）。實際 `S2C 158` 由 server-side `applyPlayerDeath()` 在 survival lives 歸零時廣播。此未接線 helper 已加上 channel role、Survival mode、slot owner、已死亡及零 lives 檢查；不要把它當成目前可由客戶端觸發的入口。
- **GM command role boundary：** `C2S 337` 與大廳 `C2S 16/22` 的 slash-command dispatcher 現在在 role gate 後才解析／執行。CA.exe 反編譯呼叫點位於 Chat、Game、Shop stage 相關 client code；這僅為 client behavior 證據，官方 server stage 規則仍未知。E2E 以已登入且設為 GM 的 `login` role socket 嘗試 `/lucci`、`/notice`、建立房間與發起交易，確認沒有 Lucci 變動、公開廣播或 room/exchange side effect；一般 channel/Shop command paths 仍由既有測試覆蓋。
- **Client-asserted dynamic item spawns（殘餘風險）：** 本輪在能由 CA.exe serializer 和本地 parser 交叉支持的範圍，為 C2S 114、131、132、133、138、139 加上完整長度／全批次處理檢查；131 的 64 entries、133 的 64 coordinate pairs、114 的 256 pairs、139 的 64 drops 都明確是本地限制，不是官方 maxima。131/132/133/139 及 C2S 125/141 共用每 session 20/s 本地 rate bucket；動態 item pool 修正為 index 125..249 共 125 個，live index 不會因 wrap 被覆寫，僅未使用或 accepted client pickup claim 已標記為 picked 的 index 可重用（並非位置／碰撞證明），批次配額不足時整批不配置。C2S 136/137 另要求 exact body、tracked owner/room-host destroy authorization、每局最多 512 live objects、每 opcode 60/s/session；未知或已銷毀 object ID 不再 relay，ID allocator 跳過仍 live 的 u16 ID。E2E 驗證 C2S 131/132/133 截斷與超量無副作用、C2S 114 截斷 map list 不提交、owner/unknown SyncObj destroy 與 136 rate limit；protocol test 驗證 125..249 完整 index 範圍、超池 allocation 原子失敗、picked index 才可重用與 live SyncObj ID 不碰撞。CA.exe 反編譯顯示 125 由固定／可移動箱子流程呼叫，141 由 Soul/NPC removal 等流程呼叫；131/132/133 也由客戶端 map/object code 建構。這些 call sites 只證明被分析的 CA.exe 會送封包，不證明官方服務端授權規則。有效 forged payload 仍可在本專案 room 廣播動態 item；pickup 只做對局同步，不直接持久化增加背包或 Lucci。未用 host-only 或推測前置事件封鎖，因 server 尚無 authoritative world simulation、而 CA client 會從多種事件送出；需設計可對應實際 client flow 的 server object/event model 並補合法流程測試。C2S 138 的 CA.exe outbound serializer、`CBulaComponent` tile-state caller 與 `u8 slot,count + row/col pairs` wire layout 已由 `sub_4E9C99`／`sub_4F9819` 呼叫鏈交叉確認；12-byte stride 是內部 pending node，不是 wire record。tile-state 與 slot bucket 在其他模式的語義、官方 server 授權仍未知。以上修正不消除來源真實性風險，不證明官方規則、CA.exe 實機可利用性或互通性。

## 已知未實作、停用或刻意唯讀的路徑

| 路徑 | 現況 | 為何不宣稱完整 |
|---|---|---|
| C2S 11 Web/GI token login | 格式已辨識；沒有可信 issuer／token validator，fail-closed。 | 不把 bearer token 當密碼、不自動註冊。 |
| C2S 31 re-auth | 共用 C2S 2 credential parser。 | 反編譯中呼叫者／實際使用語義仍未確認。第八輪：憑證建構器 `sub_5D8494`（L426022）在整個反編譯檔沒有直接呼叫端（可能經 vtable 或未匯出路徑），語義仍未解。 |
| C2S 284／322 Nexon Club | 消耗且不解析、不記錄、不回應、不轉送。 | 原生憑證提交與舊聊天相容 shim 無已驗證 discriminator；因此沒有 shim 聊天功能。 |
| C2S 66／68、C2S 44 | 使用者／位置目錄唯讀查詢；quest 只回伺服器既有資料。 | 不授予跨頻道寫入權；不將客戶端進度聲稱當成任務完成。 |
| C2S 47、C2S 65 欄位 | SSN 必須精確符合已登記值；姓名只檢查非空。MyPage 的 password-dialog 欄位被忽略。 | 無可信已驗證法定姓名欄位，亦未確認 C2S 65 該欄位的服務端語義。 |
| QMark、UserMarket | QMark 預設關閉，須明確設定 token ID 與正數獎勵；UserMarket 回覆停用狀態。 | TW 功能／資源／服務端政策不足，不能推測 token、價格或交易授權。 |
| Kart 終點與 StageClear／NPC 目標 | Kart 需設定圈數才接受終點；未驗證的 StageClear/NPC wave／完成 claim 不作獎勵依據。 | client-reported progress、物件或位置不是伺服器權威物理證明。 |
| opcode 路由覆蓋 | 181 個 C2S opcode 具名分派路徑。 | 不是 181 個完整 layout／功能測試；必須以有效 payload、預期回應、狀態及 side-effect 測試逐功能核對。 |
| TCP 連線容量與總 backlog | 閒置連線由 `BNB_IDLE_TIMEOUT_MS` 清理；`BNB_MAX_TCP_SESSIONS` 預設 2,048 並跨四個 listener 套用；`BNB_MAX_TCP_SESSIONS_PER_IP` 預設 256 限制單一來源 IP；單一 session queue 1 MiB、`BNB_MAX_TCP_QUEUED_BYTES` 預設總量 64 MiB；rate-limit map 有 8192-key cap。 | OS accept backlog 與 kernel socket buffer 沒有應用層上限（Bun 1.4.5 的 `Bun.listen` 型別未提供 backlog 參數，只能由 OS 參數如 `somaxconn` 處理）（per-IP active TCP session 已由 `BNB_MAX_TCP_SESSIONS_PER_IP` 限制；先前文件誤列為未限制，第七輪已更正）；活動／queue 預設值是本地資源政策，須依 RAM、NAT 玩家數與預期併發調整並做負載／慢速讀取測試。這些 application cap 不等於生產容量證明，也不能防止網路／核心層連線耗盡。 |

## UDP 盤點（2026-12-04，第三輪）：已實作、已核對、未知

狀態標示：**已實作**（有程式與測試）、**已核對**（對照 CA.exe 反編譯或 `server/src/` 原始碼確認）、**未知**（需實機證據）、**刻意不做**（附理由）。行號指 `CA.exe.c`（唯讀），取該函式的 `//----- (地址)` 橫幅行（與簽章行相差 0–2 行；第十輪已逐一核對 UDP 段落與 PROTOCOL_SPEC 的 `sub_*` 行號，皆與橫幅行一致，無需更正）。

### A. 已實作（`server/tests/udp.test.ts` 39 pass、0 fail，第十一輪續二實測）

1. **死端點不中斷整段中繼**：`sendDatagram` 遇 `ECONNREFUSED`／`ECONNRESET` 立即重試一次；仍失敗計入 `sendFailures`，繼續同房其他對端。
2. **socket 錯誤記錄**：`error` callback 取參數中第一個 `Error` 實例記錄 scope 與 code（`lastErrorScope`、`lastErrorCode`）；`callbackErrors` 計數。
3. **令牌桶突發（可設定）**：容量為 `max(速率 × 突發秒數, 單次成本)`。`BNB_UDP_BUCKET_BURST_SECONDS` 預設 `2`，範圍 `1..60`。測試「the configured token-bucket burst bounds…」：2 pkt/s、突發 1 秒時 5 次送出 admit 2、limited 3；預設時 admit 4、limited 1。
4. **來源追蹤上限（LRU）**：`BNB_UDP_MAX_TRACKED_SOURCES`，預設 `4096`。
5. **Legacy `[u32 dst_ip][u32 dst_port]` 中繼**：由 `BNB_UDP_LEGACY_IP_PORT_RELAY` 控制，預設 `false`（見 C.6）。目標必須是同房、PLAYING、已綁定且擁有 slot 的成員端點；寄件者必須是已綁定 Session，或同 IPv4 主機上唯一可綁定的未綁定 Session。其餘丟棄並計入 `relayRejectedFrames`。
6. **MTUDP 子訊框解碼（反編譯一致）**：
   - 長度位元組 `0`：**不是停止條件**。已核對：`byte_9BB438[0] == 0`（`sub_668EF0` 表生成（函式起點 L555862，表寫入於 L555908 附近），i=0 時為 0）；接收迴圈（L443648）以 `sub_668F90(0, [0x00], 1) == 0` 判定通過，之後以 `-1`（即 `0xFFFF`）呼叫 `sub_6943C0`，`sub_694530` 只在 `0 < n <= 0xFF` 時交付，因此為 no-op；迴圈前進 1 byte。解碼器跳過（`zeroLengthBytes`），不計 frame 上限。
   - 截斷或 CRC8 失敗：停止；已驗證的子訊框照常處理，計入 `malformedSubFrames`。
   - 超過 `maxFramesPerDatagram` 的尾端不處理，計入 `frameLimitDatagrams`。
   - 已知差異（不影響交付）：CA.exe 迴圈在剩餘不足 2 byte 時直接停止（`n2 < 2`）；本解碼器對尾端單一 `0x00` 略過，對尾端單一非零 byte 視為 malformed。兩者都不交付資料。
   - 測試：端到端「a zero length byte is a no-op skip…」與解碼器單元測試「MTUDP prefix walker skips zero bytes…」。**實測變異**：將跳過改為停止 → 2 fail；還原後 `cmp` 確認。嚴格形式 `decodeMtudpFrames` 仍拒絕零位元組。
7. **同主機 NAT port 遷移**（本專案設計；「同 IPv4 主機即可視為同一 NAT 後的客戶端」是推論，CA.exe 是否如此判斷未證實）：已綁定 Session 閒置達 `BNB_UDP_ENDPOINT_REBIND_IDLE_MS`（預設 `10000`，`0` 停用），且新封包與舊端點為**同一 IPv4 主機**，才可遷移。候選必須唯一，relay 發送者須為同房成員、match-entry 須 tuple 正確。活躍端點不遷移，hole-punch 不遷移也不綁定。
8. **`relay_mode`**：`BNB_UDP_RELAY_MODE`，範圍 `0..65`，預設 `0`。上限 65 的理由：客戶端以 `1000 × mode` 存入 16-bit 欄位，66 以上會溢位。
9. **整數環境變數**：`resolveBoundedIntEnv` 只接受十進位整數（`/^\d+$/`），`1e6` 等科學記號會被拒絕。
10. **統計**（`/api/udp`）：`relayedFrames`、`controlReplies` 只在實際送出後遞增；另有 `socketErrors`、`sendErrors`、`sendRejected`、`sendFailures`、`malformedSubFrames`、`zeroLengthSubFrameBytes`、`frameLimitDatagrams`、`endpointMigrations`、`legacyRelayFrames`、`relayRejectedFrames`、`unhandledFrames`、`callbackErrors`、`lastErrorScope`、`lastErrorCode`。
11. **Session 索引**：`findSessionByCharSn` 使用以世代計數重建的索引。`session.ts` 中 `roomSn`、`localChars`、`activeChar`、`closed` 的 setter 與 accept／onClose 皆遞增世代（`bumpSessionIndexGeneration`）。
12. **單調時鐘**：endpoint 租約、閒置遷移與速率判定使用 `performance.now()`；`Date.now()` 只用於顯示與稽核。
13. **未綁定成員的 fallback 端點**：以 `BNB_PUBLIC_IP` 與 UDP relay port 組成（`fallbackSlotEndpoint`），不再使用成員自身位址。
14. **AUTOINCREMENT charSn 歧義防線**：charSn 超過 65535 後，中繼寄件者的前 16 bit 可能為 `0x0001`，與 match-entry 前綴相同。`claimsBoundRelaySender` 規定：寄件者為同 endpoint 已綁定且擁有該角色時，該 frame 視為中繼。
15. **Hole-punch 語意（已核對）**：`[00, 00|01, slot]` 的第三 byte 是**目標** peer slot（`sub_5ECD63` 設定），不是寄件者。`sub_5EC195`（L443774）與 `sub_5EC1FF`（L443788）送出的長度都是 3。伺服器的 `acknowledgeHolePunch` 只回 ack，不綁定、不遷移。
16. **啟動警告**：`unverifiedUdpSettingWarnings`（`config.ts`），`app.ts` 於 UDP 啟動後 `console.warn`。三類：legacy 中繼啟用（第六輪起預設關閉，僅明確設為 `true` 時出現）、`BNB_UDP_RELAY_MODE` 非預設、`BNB_UDP_ENDPOINT_REBIND_IDLE_MS > 0`。
17. **endpoint 清掃間隔（可設定）**：`BNB_UDP_ENDPOINT_SWEEP_MS`，預設 `0` 代表自動（閒置租約的四分之一，限制於 `250..30000` ms）；非零須為 `100..3600000`。
18. **M4 覆蓋缺口（已補）**：變異「移除 `closed` setter 的世代遞增」原本全套仍通過，因為使用點會再檢查 `closed`。新增測試「closing a Session bumps the UDP lookup-index generation…」直接斷言此不變量。**實測**：移除 bump → 1 fail；還原後 `cmp` 確認。遞增保留。
19. **程式整理**：`MTUDP_MAX_SUBFRAME_BYTES = 256`；`ROOM_SLOT_COUNT = 8`；`endpointKeyBySession` 反向對應；移除未使用的常數。
20. **測試改寫**：UDP 前置綁定改用 match-entry（`protocol.test.ts` 的 `matchEntryDatagram`；`e2e.test.ts` 的 `seatMatchEntry(server, roomSn, slot)`）。
21. **公開 IP 警告（本輪新增）**：`publicIpSettingWarnings`（`config.ts`），由 `server/src/index.ts` 於啟動時輸出。`BNB_PUBLIC_IP` 為 127.x 或 `0.0.0.0` 時警告，因為它會出現在 S2C 7／20／48／135，客戶端會連回自己。預設值仍為 `127.0.0.1`，本機測試會看到此警告，屬預期。
22. **未處理 frame 計數（本輪新增）**：`unhandledFrames`。分派迴圈末端沒有任何處理者的 frame 計入此項，以便現場診斷靜默丟棄（例如 legacy 關閉後落空的 8+ byte frame）。測試「frames no UDP handler claims are counted as unhandled…」。
23. **被中繼標頭包裝的 hole-punch（本輪新增測試）**：CA.exe `sub_5EC374` 在中繼啟用時會把所有 peer 發送（包括 hole-punch）加上 8-byte charSn 標頭。伺服器以中繼路徑原樣轉送 `[00, 01, slot]`，不回 ack、不綁定。測試「a hole-punch wrapped in the server relay header…」。

### B. 已對照 CA.exe 核對

- **子訊框框架**：`[len+1][payload][crc8]`，payload 上限 254。接收迴圈 L443648 以 `sub_668F90(0, …)` 驗證整段（含 len 與 crc）。
- **CRC8**：`sub_668EF0` 的表生成以 `i·x^8 mod 0x107` 計算（多項式 0x07，MSB-first），查表 `result = table[result ^ byte]`，與 `server/src/protocol/crc.ts` 一致（測試以 256 筆比對）。
- **8-byte 中繼標頭** `[u32 BE sender charSn][u32 BE dst charSn]`：`sub_5EC374` 組裝順序一致。
- **未設定端點哨兵（第十一輪更正）**：`dword_923B90` 與 `word_923B94` 在 `.data` 的初值皆為 `0x00000000`／`0x0000`，即未設定端點為 `(0.0.0.0, 0)`。先前版本誤寫為 `word_923B94 = 0xFFFF`；`0xFFFF` 實際位於 `0x923B98`（唯讀 PE 解析核對）。反編譯全檔只有讀取或複製（`sub_5A5BE2` 比較、`this+1884`／`+16`／`+20` 賦值），沒有直接寫入。`sub_5ECCEF` 把此值存入 `this+1884`，與「`this+1884 != 0` 表示 relay IP 已知」一致。
- **S2C 135 relay 欄位**：`relay_ip` 為網路序，非零才登記（`sub_5EC921`）；`relay_port` u16；`relay_mode` u8 存入 `this+1896`（`sub_5ECC6C`）。
- **C2S 147**：`sub_57BEF6` 送出 `[u8 n][u32 時間差][u8 *(this+1896)]`，時間來源 `timeGetTime()`；伺服器 `handlers/game.ts`（`P2P_DIRECT_CONNECT_ACK`）解析為 `u8 slot, u32 elapsedMs, u8 relay_mode echo`，寬度一致。
- **relay_mode 與狀態機（`sub_5EC0B6`，L443709；狀態轉移見 `sub_5EC045`、`sub_5EC067`、`sub_5EC4E0`、`sub_5EC595`；以反編譯讀寫核對）**：peer 物件以 `_DWORD*` 索引：`+12` 狀態（1 未設定、2 連線中、3 已連線）；`+92` 最後一次**驗證成功**的來源封包時間（`sub_5EC4E0` 與 `sub_5EC595` 更新）；`+96` 計時器 tick 時間（50 ms 節流）；`+100` 最後發送時間（`sub_5EC045` 與 `sub_5EC374` 寫入，500 ms 打洞節流）；`+104`、`+108` 通知旗標；`+132`（WORD）= `1000 × relay_mode`，由 `sub_5EC0A2` 寫入。狀態 2：靜默超過 6000 ms（`0x1770`）發出第一次 `SendMessageA` 通知（設 `+104`、重置 `+92`）；再靜默 6000 ms 發第二次（設 `+108`）；之後不再通知，且此函式不打洞。狀態 3：距 `+92` 未超過 `1000 × relay_mode` ms，或視窗外但通知已發完時，**每 500 ms 經 vtable `+36`（`sub_5EC1FF`）重送 `[00, 01, slot]`**；視窗外且尚未通知時發第一次通知並重開視窗，再一次視窗外發第二次（`+108`）。**結論：`relay_mode` 只決定通知時機（視窗長度），不決定打洞節奏；打洞節奏固定為 500 ms。** `SendMessageA` 的接收端未追蹤；`+132` 的其他用途未追蹤。
- **vtable 核對（本輪，PE 唯讀解析 `CA.exe`）**：CUDPPeerClient（`0x7C4E9C`）`+24` = `sub_5EC374`、`+36` = `sub_5EC1FF`；CUDPPeer（`0x7C4E70`）`+24` = `sub_5EC374`；CUDPPeerMan（`0x7BFA14`）`+36` = `sub_5ECA51`（即 `sub_5EC943` 的 byte0=4 分派目標，見上 C.17）、`+40` = `sub_5ECA6D`（送往伺服器 peer）、`+44` = `sub_5ECA87`（廣播）、`+48` = `sub_5ECB1E`（單一 peer 發送）。CUDPPeerMan 的 peer 陣列為 12 項（`this+128+136·i`，i=0..11），廣播 `sub_5ECA87` 只送給 `+12`（狀態）非零的 peer，因此第 13 項（索引 12）不參與廣播。
- **廣播與逐 peer 發送（反編譯）**：`sub_5ECA87` 組出 `[01, this+1900, payload]`（`this+1900` 即 `::Time_1` 偏移 1900 的本地 slot，見上）；`sub_5ECB1E` 只送給指定 peer。`sub_5EC374` 在中繼與直連兩種路徑都會送出；hole-punch 的 `sub_5EC195`／`sub_5EC1FF` 也經同一 vtable `+24` 進入。
- **中繼啟用**：`sub_5ECBF0`（L444401）在 `this+1884 != 0`（relay IP 已知）時把 `+76` 設為 1，其他寫入皆為 0。伺服器只在 PLAYING 且雙方 slot 有效時回 S2C 125，與此一致。
- **發送選擇（`sub_5EC374`）**：`+76 != 0` 時以 8-byte 標頭經 relay 端點送出；否則若 `+88 != 0` 或直連為哨兵，送往 3 個候選；其餘送往直連端點。
- **Slot 寫入點**：`sub_4F2065`（函式起點 L216570）中 L216770 寫入 `::Time_1 + 1900`（`*((_DWORD*)::Time_1 + 475) = sub_43827E(j_2 + 80)`）。此寫入是先前「全檔無寫入點」的漏查（當時只搜 `this+1900`），已更正。**來源已定位（第六輪）**：`sub_43827E` 是加密整數讀取器（以 42 為基底的位元組 XOR 解碼 4-byte 值並檢查完整性），因此 `this+1900` 為 `::j+80` 處解碼後的 secure int。`::j` 是 intrusive 鏈結串列的全域節點（`for (m = *j_1; m != j_1; m = *m)`），其物件型別仍未完整解出，因此「此值即伺服器 slot」仍為推論。
- **NAT probe `[00 05]→[00 02]`、ladder、keepalive `[04]`（第十三輪核對）**：ladder 客戶端線上位元組為 `00 05`（`sub_55F708` 經 `sub_669020` 大端序寫入），伺服器目前回 `05 00`，且 relay socket 對 `00 05` 回 `00 02`，與 ladder 預期不符，見 C.21。NAT probe 的送出端未定位，見 C.22。keepalive `[04]` 的收包端已核對，送出端仍未定位（C.17）。
- **`p2pDirectPeers`**：只由 C2S 147 寫入，開局與結束清空，僅管理 API 讀取，不參與路由。
- **C2S 149**：伺服器已處理（見 A 與 PROTOCOL_SPEC §3.8）。

### C. 未知、刻意不做、或需營運端決策

1. **Windows**：重試條件涵蓋 `ECONNRESET`，但只在 Linux 測試。需於 Windows 實測。
2. **依目的端點的死端點抑制（無法實作）**：Bun 1.4.5 的 socket error 不含目的位址，ICMP 拒絕會歸屬到共用 socket。根本解需每 peer 一個已連接 socket，超出本輪範圍。現行「重試一次＋計數」可讓有效封包送達。
3. **對局中重送 S2C 135 以更新端點（刻意不做）**：S2C 135 的處理函式是完整的遊戲初始化流程，沒有證據可安全地局部更新。NAT 遷移只改伺服器端的 relay 映射。
4. **NAT port 變更後的 P2P 直連**：直連端點鎖定後，客戶端不採用新 port，因此 P2P 直連會失效，需依賴伺服器中繼。實機未測。
5. **`relay_mode` 預設值（營運端決策）**：語意已修正（見 B）：它只影響客戶端通知時機，打洞負載固定為每 peer 每 500 ms，調高或調低都不會改變打洞風暴風險。官方實際值未知，預設維持 `0`；調整前需實機比對通知後的行為（接收端未追蹤）。
6. **Legacy `[dst_ip][dst_port]` 中繼（已改為預設關閉，第六輪）**：CA.exe 的中繼發送路徑只產生 8-byte charSn 標頭，未找到 legacy 格式的來源。預設 `false`；設為 `true` 才啟用（僅限同房 PLAYING 已綁定成員端點，並於啟動時警告）。仍需實機確認此格式是否存在，確認前維持關閉。
7. **客戶端 P2P 來源驗證缺口（客戶端行為，伺服器無法修正）**：直連端點已鎖定後，`sub_5EC595` 不做來源比對即接受 peer 封包，任何知道目標 `ip:port` 的主機都可注入 P2P 封包。伺服器中繼路徑不受影響，因為所有權與房間檢查仍然有效。
8. **兩 byte hole-punch `[00, slot]`**：CA.exe 的兩個序列化器都送長度 3，未見此形式。伺服器拒絕。
9. **共用 NAT 來源 IP 的速率預算**：同一 IPv4 的多名玩家共享預算。可由 `BNB_UDP_SOURCE_*` 調整，但未實測是否足夠。
10. **`this+1900` 的值來源（部分解決，第六輪）**：寫入點為 `sub_4F2065` 的 `*((_DWORD*)::Time_1 + 475) = sub_43827E(j_2 + 80)`；`sub_43827E` 解碼 `::j+80` 的 secure int。剩餘未知：`::j` 物件型別與該整數的語意（是否即伺服器 slot）。
11. **`findSessionByCharSn` 效能**：查找走索引，索引只在世代改變時重建（accept／close 等事件，O(S)）。未在文件中給定量數字；量測噪音大，不作為定量結論。
12. **同主機遷移的信任邊界（殘餘風險）**：同一 NAT 後的其他裝置若知道 slot 與 roomKey，可能在目標閒置後取得其 slot。緩解：閒置門檻、slot 所有權、同主機、唯一候選。這**不是**身份認證；若需要，須由伺服器簽發 per-session token，需要客戶端協定支援。
13. **釘住的端點**：PLAYING 且已初始化的對局端點不因租約到期清除，直到對局結束或離房。對局中死端點不會自動移除，受限於 C.2 與 C.3。
14. **`callbackErrors` 的細節**：只記錄 scope 與 name／code，不記錄訊息或堆疊。
15. **IPv6**：刻意拒絕（CA.exe 的 endpoint 欄位為 IPv4）。
16. **實機互通（未驗證）**：所有 UDP 測試都在本機 loopback 與 Bun 內完成，未與真實 `CA.exe` 客戶端互通。
17. **`[04]` keepalive 的客戶端發送者（部分解決）**：接收端已核對（manager vtable `+36` = `sub_5ECA51`，只把 `timeGetTime()` 寫入 `this+476`，即刷新保活時間，不回覆）。發送者仍未定位：候選為 manager vtable `+40`（`sub_5ECA6D`，把任意 buffer 送往 `this+440` 的伺服器 peer），但呼叫者未找到。伺服器對 `[04]` 回 `[04]`，客戶端不回覆，因此不會形成迴圈。 第六輪補充（負向結果，勿重複）：全檔以 `+ 40))(` 掃描 vtable 呼叫，並搜尋 `sub_5ECA6D` 的直接引用，皆無以 CUDPPeerMan 物件（`sub_5ECA6D` 的接收者）呼叫的位置；`sub_5EF911`（`CNiceKillLucciEvent`）的 `+40` 呼叫與 UDP 無關。
17a. **第十一輪負向結果（`sub_5EC595`）**：反編譯中 `sub_5EC595` 的直接呼叫點為 L443940（`sub_5EC4E0`，狀態 2→3 的遞迴）、L444270 與 L444290（`sub_5EC943`，收包）；PE E8/E9 掃描一致。`sub_5EC595` 本體只做 peer 狀態驗證、寫入端點與 `+92` 時間戳，**沒有送出呼叫**，因此不是 `[04]` 發送者。[04] 發送者仍未定位，勿再以此函式或 vtable `+40` 候選為起點。
18. **`sub_5EC943` 的 hole-punch 識別（未解，已修正前次誤讀）**：`byte0 = 0` 與 `byte0 = 1` 同為 `[旗標, 索引]` 形狀（`sub_6974B0` 逐 byte 讀取）。`byte0 = 0` 讀 byte1 作為 peer 表索引（`<= 12`），呼叫 `sub_5EC595` 後**不交付 payload**，byte2 從未被讀取。發送端 `sub_5EC195`／`sub_5EC1FF` 卻把目標 peer（`this+124`）放在 byte2、byte1 為常數 0 或 1。因此接收端的索引取自常數 byte1，而非目標；CA.exe 內部如何使此對應成立，未解。（以下為推論：目標 slot 可能由 `sub_5EC595` 的候選表比對取得，而非 byte2。）伺服器不依賴此對應（只驗證 byte2 範圍並回 ack）。
19. **`sub_5EC595` 的來源驗證細節**：直連未設定時，來源 IP 與候選 IP 相符即採用來源 `ip:port`；已設定後不做比對。此為客戶端行為，伺服器無法修正（見 C.7）。

21. **Ladder 探測位元組與回覆（已由反編譯解決，第十三輪；行為不改）**：客戶端 ladder 探測線上為 `00 05`（`sub_55F708` 經大端序 `sub_669020` 寫入），與 NAT 探測位元組相同。客戶端在 gamePort+1 接受的回覆是 `00 02`（UDP 佇列分派 `sub_5B206F`，來源須為伺服器 IP 與 gamePort+1，否則丟棄；10 秒內未達驗證則進入錯誤路徑）。伺服器 relay socket 對 `00 05` 回 `00 02`，與此一致。未解的殘餘：`CStage::sub_4B9743`（檢查 `u16 BE == 5`）未找到直接可達的呼叫點（第十三輪續：CStage vtable 槽位 `+252` 的約 20 處可見呼叫皆非以封包 reader 傳入），故 `05 00` 回聲沒有已找到的客戶端消費端。反編譯僅證明「無直接可達呼叫」，未排除經函式指標表的間接呼叫，因此列為殘餘而非結論。第三回合續的讀取（未定案）：`CUDPPeer::sub_5EC374`（peer 資料發送，`+76` 時 8-byte 中繼標頭、否則 `+88`／哨兵時送 3 候選、其餘送直連端點）、`sub_5EC0A2`（寫 `+132 = 1000*秒`）、`CUDPPeerClient::sub_5EC0B6`（50 ms 週期計時檢查，不送出 `[04]`）已讀完。（**第十三輪第三回合續更正**：前句曾誤把 `sub_5EC943` 的 `[04]` 分派對象寫成 `sub_5EC0B6`。重新以 PE 核對：`sub_5EC0B6` 位於表 `0x7C4E8C` 的 `+36`，該表屬另一個子物件，不是 `sub_5EC943` 所操作的 CUDPPeerMan。CUDPPeerMan 的 `+36` 為 `sub_5ECA51`（見 C.17）。`CUDPPeerClient` 表 `0x7C4E9C` 中，`+20 = sub_5EC0B6`、`+24 = sub_5EC374`、`+36 = sub_5EC1FF`，與 B 節一致。）`sub_693100` 只有 5 個呼叫點（ladder `sub_55F708`、`sub_5EC374` 內三處、`sub_5EC26A`），皆非 `[04]` 或 NAT probe 的發送端。`sub_5EC26A`（`CUDPPeerServer`）與 `sub_5EC1FF` hole-punch 的呼叫者仍未定位；所引 vtable `0x7C4E8C` 的 `+24` 指向 `CPacketCipherDegreeSelector` 區段，表不乾淨，不作為證據。保留該回聲以維持既有行為與測試。詳見上方「第十三輪反編譯追蹤」。
22. **NAT 探測送出端未定位（第十三輪更正）**：先前寫「`CLoginStage::sub_567B0F` 送出 `00 05`」不實。`sub_567B0F` 是 S2C 11 處理器，只讀取封包並呼叫 `sub_477531`（vtable +152，設定狀態），不呼叫 `sub_693100`。`sub_693100` 的全部呼叫者為 `sub_55F708`（ladder）、`CUDPPeerServer::sub_5EC26A`、`CUDPPeer::sub_5EC374`，其中後兩者接收呼叫端的原始 buffer。NAT 送出端仍未找到，勿再沿 `sub_567B0F` 追查。

23a. **C2S 31 建構器不可達（第十三輪第三回合續，靜態）**：PE 掃描 `CA.exe` 的 `.text` 找 E8／E9 相對呼叫、`.rdata`／`.data` 找絕對指標，對 `sub_5D8494` 皆零命中。對照組 `sub_693100` 命中 5 處（與反編譯相符），`sub_5A2042` 命中 1 處，證明掃描器有效。結論：C2S 31 在靜態二進位中沒有呼叫路徑。伺服器仍接受 C2S 31 並共用登入 parser（`handlers/auth.ts`），僅在登入階段生效，不影響現行協定；已認證的 socket 不可藉此換帳號。
23b. **第三回合續更正（vtable 表混淆）**：先前把 `sub_5EC0B6` 當成 `[04]` 的接收分派目標是錯的，已於 B 節更正。`CUDPPeerClient` 表 `0x7C4E9C` 與 CUDPPeer 子物件表 `0x7C4E8C` 重疊，槽位不可互換引用；`[04]` 分派對象是 CUDPPeerMan（見 C.17）。

### D. UDP 硬編碼常數分類

- **已外部化（`BNB_*`）**：`maxFramesPerDatagram`、relay 與 source／global 三組速率、`endpointIdleTimeoutMs`、`endpointRebindIdleMs`、`relayMode`、`maxTrackedSources`、`legacyIpPortRelay`、`bucketBurstSeconds`、`endpointSweepMs`、`endpointSweepMinMs`、`endpointSweepMaxMs`（第六輪）。
- **協定推導，不可改**：`MTUDP_MAX_SUBFRAME_BYTES = 256`（1 + 254 + 1）；match-entry 固定 12 bytes；legacy 目標 port `1..65535`；relay 每轉送一個子訊框消耗預算 1。
- **安全上界（不外部化）**：`UDP_PROTECTION_VALUE_MAX = 1_000_000_000`，超過即拒絕啟動，避免 JS 整數溢位。
- **伺服器接受上限（刻意）**：`ROOM_SLOT_COUNT = 8`。CA.exe 的 peer 表為 13 項（索引 0..12），伺服器只接受 `< 8`。
- **仍寫死、未外部化**：無（自動清掃上下界已於第六輪外部化；`MTUDP_MAX_SUBFRAME_BYTES`、`UDP_PROTECTION_VALUE_MAX` 與 `ROOM_SLOT_COUNT` 為協定或安全上界，見上）。

## 第七輪：硬編碼完整分類（實作後剩餘）

本節依 `server/src/` 的 `const` 與字面量逐項歸類。原則：**已外部化者列於 `BNB_*`**；其餘列出理由，不以「已完成」概括。

### 1. 協定或 wire 固定（不可調，改動會破壞相容）
`MTUDP_MAX_SUBFRAME_BYTES = 256`、`MAX_U8／MAX_U16／MAX_U32`、`FIELD_CIPHER_PREFIX`（`v1:`）、`MAX_CA_QUEST_SELECTOR = 19`（C2S 44 的 20 個選擇按鈕）、`FALLBACK_FX_ITEM_KIND_COUNT = 131`（第十一輪續二以 Fx.idd 核對）（Fx.idd 的 kinds 0..130）、`MAX_CRASH_DUMP_ACK_OFFSET`（S2C 9 的 u32）、`MAX_INVENTORY_META_BYTES = 128`（S2C 194 封包上限推導）、`MAX_MEMO_BODY_CP950_BYTES = 200`、`MAX_CASH`（u32 wire 範圍）、`ROOM_SLOT_COUNT = 8`、各種 `Set<number>` 的 opcode 清單（`SHOP_MUTATION_OPS`、`LOBBY_ACTIVITY_OPS`、`GAME_RELAY_RATE_LIMITED_OPS`、`REVOKED_CHANNEL_ALLOWED_OPS`）。`RESERVED_PRIVILEGE_META_RE` 與 `KNOWN_GM_CHAT_VERBS` 為政策字串，見第 3 類。

### 2. 安全上界（防記憶體或整數溢位，不應由營運者放寬到不安全）
`UDP_PROTECTION_VALUE_MAX = 1_000_000_000`、`MIN_PUBLIC_ADMIN_TOKEN_LENGTH = 32`（公開管理 API 的 token 下限，屬安全底線）、`MAX_UNVERIFIED_RABBIT_TRACKING_IDS_PER_ROOM = 512`、`MAX_CLIENT_INTEGRITY_PROBE_ENTRIES = 100`、`MAX_EXCHANGE_OFFER_ITEMS = 20`、`MAX_SHOP_AUTH_CHARS = 8`、`MAX_SHOP_CART_ENTRIES`／`MAX_EQUIP_SYNC_PAIRS`／`MAX_CUSTOM_META_UPDATES`（各 64）、`MAX_DYNAMIC_ITEM_SPAWN_BATCH_CELLS`／`MAX_GAME_TILE_DESTROY_BATCH_COUNT`（各 64）、`MAX_RECORD_RETENTION_DAYS = 3650`、`MAX_ACCOUNT_RESTRICTION_DAYS = 3650`、`MAX_SHOP_PERIOD_DAYS = 3650`、`MAX_SHOP_ITEM_QTY = 999`、`MAX_INVENTORY_ITEMS_PER_CHARACTER = 400`（待使用者確認；紙條箱上限已改由 `BNB_MAX_MEMOS_PER_CHARACTER` 設定，見下方「第七輪：硬編碼完整分類」與第八輪段落）（已於前幾輪以測試鎖定；400 待使用者確認）。

**未外部化的理由：** 這些數字是協定、資料結構或安全底線；放寬到錯誤值會造成封包大小、資料結構或安全問題。若營運需要調整，應先確認對應的 wire 格式或資料庫影響，再修改程式碼與測試。`MAX_QUEUED_TCP_WRITE_BYTES_PER_SESSION` 已於第十輪外部化為 `BNB_MAX_TCP_QUEUED_BYTES_PER_SESSION`（見第 4 項）。

### 3. 政策字串與刻意固定的時間窗
`PERMANENT_RESTRICTION_UNTIL_MS`、`DELETED_CHAR_ID_MARKER = "(deleted)"`、`RECOVERY_TEMP_PASSWORD_RANDOM_BYTES = 16`。第十輪起所有限流**時間窗**已外部化（`BNB_RATE_WINDOW_*_MS`，見第 4 項）。仍固定者：`chat-notice` 每視窗 1 次的拒絕通知去重（沿用聊天視窗）、`RATE_LIMIT_BUCKET_SWEEP_INTERVAL_MS`（1 秒）與 bucket 清掃門檻 4096（內部清理節奏，不改變限流結果）、`RESERVED_PRIVILEGE_META_RE` 與 `KNOWN_GM_CHAT_VERBS`（客服政策字串，調整需同步 README 與測試）。

### 4. 已外部化（第七輪新增）
- 限流數量：`BNB_RATE_LOGIN_FAILURE_PER_ACCOUNT_IP`、`..._LOGIN_FAILURE_PER_IP`、`..._PASSWORD_CHANGE_PER_ACCOUNT_IP`、`..._PASSWORD_CHANGE_PER_IP`、`..._REGISTRATION_PER_IP`、`..._PASSWORD_RECOVERY_PER_IP`、`..._PASSWORD_RECOVERY_PER_USER`、`..._SSN_CHECK_PER_IP`、`..._SSN_CHECK_PER_ACCOUNT`、`..._SHOP_TOKEN_FAILURE_PER_IP`、`..._CHAT_PER_ACCOUNT`、`..._CHAT_PER_IP`、`..._REPORT_PLAYER_PER_ACCOUNT`、`..._REPORT_PLAYER_PER_IP`、`..._GAME_RELAY_PER_SESSION`、`..._GAME_SYNC_OBJECT_PER_SESSION`、`..._GAME_DYNAMIC_ITEM_EVENT_PER_SESSION`、`..._GAME_TILE_DESTROY_PER_SESSION`、`..._GAME_ITEM_WARNING_PER_SESSION`（共 19 項）。
- 第十輪新增：`BNB_RATE_QUEST_QUERY_PER_SESSION`、`BNB_RATE_STAGE_CLEAR_MAP_PER_SESSION`、`BNB_RATE_NPC_STATE_PER_SESSION`、`BNB_RATE_NPC_SCRIPT_PER_SESSION`、`BNB_RATE_NPC_AI_PER_SESSION`、`BNB_RATE_NPC_BOSS_PER_SESSION`、`BNB_RATE_ADMIN_AUTH_FAILURE_PER_IP`（7 項計數）；`BNB_RATE_WINDOW_AUTH_MS`、`BNB_RATE_WINDOW_SHOP_TOKEN_MS`、`BNB_RATE_WINDOW_CHAT_MS`、`BNB_RATE_WINDOW_REPORT_MS`、`BNB_RATE_WINDOW_QUEST_MS`、`BNB_RATE_WINDOW_GAME_MS`（6 項視窗）；`BNB_MAX_TCP_QUEUED_BYTES_PER_SESSION`；`BNB_MAX_INVENTORY_ITEMS_PER_CHARACTER`（1..400）；`BNB_RETENTION_SWEEP_INTERVAL_MS`；`BNB_FIELD_ENCRYPTION_REQUIRED`。
- 第十一輪新增：`BNB_SURVIVAL_DEFAULT_LIVES`（1..99，預設 3；伺服器政策，客戶端命數來源未驗證）、`BNB_MAX_UNVERIFIED_RABBIT_IDS_PER_ROOM`（16..4096，預設 512）、`BNB_DEFAULT_ITEM_PERIOD_DAYS`（1..3650，預設 30；目錄外道具、禮物券、`/grant` 與後台省略天數）、`BNB_STARTER_ITEM_PERIOD_DAYS`（1..3650，預設 365）、`BNB_STARTER_COUPON_EXPIRY_DAYS`（1..3650，預設 365；僅新建資料庫）。
- 第八輪新增：`BNB_ADMIN_MAX_BODY_BYTES`（4096..16777216）、`BNB_MAX_RATE_LIMIT_BUCKETS`（1024..1000000）、`BNB_TOKEN_TTL_MS`（10000..3600000）、`BNB_SOCIAL_REQUEST_TTL_MS`（5000..3600000）、`BNB_PENDING_FORCE_LOGIN_TTL_MS`（5000..300000）、`BNB_MAX_MEMOS_PER_CHARACTER`（1..200，屬經濟政策）。
- 其他（前幾輪）：UDP 清掃上下界、legacy 中繼開關、密碼找回開關、TCP 連線與 queue、密碼雜湊 cost、經濟與房間計時器。

### 5. 尚未解決的「硬編碼」風險
- 整體仍是單一 SQLite 與單一行程；限流 key 上限（`BNB_MAX_RATE_LIMIT_BUCKETS`）對大量 IP 的攻擊只是上界，達上限後新 key 失敗關閉，不是防護保證。
- 限流計數以行程記憶體保存，重啟會清零；多行程部署不共享限流狀態。

## 尚待外部證據解決的重大未知



1. **官方伺服器規則：** 發獎、轉蛋成本／token item、Cash/Lucci 轉換付款帳戶、賣出價格、部分 timer／狀態轉移與 UserMarket 權限；反編譯客戶端不能補出伺服器政策。
2. **原生互通：** opcode 命名、已推導封包 layout、channel index 兼容變體、跨 socket 流程及資源 hash 的最終確認；需要真實台版 CA.exe 連線和可觀察伺服器端／封包證據。
3. **信任模型：** 多種遊戲同步由客戶端回報。現有檢查可防止部分錯誤 claim，但不構成伺服器權威的碰撞、位置、HP、NPC 或完整反作弊模擬。尤其 C2S 125/131/132/133/141 在本專案有 bounds/kind/room checks，仍缺少 server-owned map object／事件證明；它們可在有效範圍內要求 relay 新道具。CA.exe 的箱子、Lucci tile、Soul/NPC 呼叫脈絡不能替代服務端授權規則，因此這是明確保留的未解決 gameplay-integrity 風險，而不是已證實的官方玩法規則或實機利用結論。
4. **個資政策與刪除：** `accounts.ssn`／`email` 可選擇以 `BNB_FIELD_ENCRYPTION_KEY` 做 AES-256-GCM 欄位加密（未設定時為明文）；已提供管理 API 帳號刪除（不可逆，角色 ID 在 `match_history` 以 `(deleted)` 取代）與各類記錄的 retention 設定（預設永久保留）。仍未解決：舊式密碼找回協定會將臨時密碼回傳客戶端（第六輪起可以 `BNB_PASSWORD_RECOVERY_ENABLED=false` 停用）；無 FK 的 free text／JSON 欄位可能含個資，刪除不保證完全抹除；備份檔不會同步清除，已備份的資料不受帳號刪除影響；金鑰管理與保管責任屬於營運端；部署法律要求需要營運端決策。
5. **傳輸安全：** CA.exe 相容 cipher、固定 S-Box 與 CRC 不是現代認證加密，遊戲 TCP 協定無法由本專案改為 TLS。管理 API 可選擇 HTTPS（`BNB_ADMIN_TLS_CERT_FILE`／`BNB_ADMIN_TLS_KEY_FILE`），預設仍為 HTTP（非 loopback 且未設 TLS 時啟動會警告明文傳輸）；公開部署須啟用 HTTPS 或使用 TLS 反向代理／VPN／私有網路、強 token 與防火牆，並承擔客戶端不支援現代安全傳輸的部署取捨。
6. **DB 與真實資料：** 本地 SQLite 的 schema 建表 + additive migration 為單一 transaction，並有失敗回滾、舊 schema 保留資料及 POSIX 檔案權限測試。新增 `bun run backup <dest>` 線上快照工具（含 integrity check、0600 權限），但已有自動化還原演練測試與 `bun run backup:verify`，但尚未在正式資料與正式主機上演練；沒有 DB encryption-at-rest（僅欄位加密）；尚無生產資料庫／升級歷史證據。

## 本輪實際驗證（2026-12-04）

- **第十三輪（本輪，最新）**：(1) 稀有獎品確定性 e2e：`a gachapon prize the operator marks rare…`，單一 `rare=true` 項目、權重 1，斷言 S2C 255 與 S2C 58（box 3001、prize 2001），非稀有對照不播報，結束還原獎池。變異 `isRare: false` → 1 fail，已以 `cmp` 還原。(2) UDP 反編譯核對（NAT／ladder／keepalive 位元組）：ladder 探測 `sub_55F708` 經大端序 `sub_669020` 寫入，線上為 `00 05`，與程式與文件的 `05 00`（稱為 u16 LE）不符；`PROTOCOL_SPEC` 同檔也記載 `sub_669020` 為大端序，前後矛盾。經續查，客戶端接受的回覆為 `00 02`（`sub_5B206F`），與伺服器現行行為一致，**行為不改**；`05 00` 回聲無已知消費端，殘餘見 UDP C.21 與 OPEN_ITEMS 3.5。(3) NAT 探測的送出端：先前寫「`sub_567B0F` 送出 `00 05`」不實，`sub_567B0F` 為 S2C 11 處理器，只設定狀態。送出端仍未定位（C.22、OPEN_ITEMS 3.6）。(4) 8-byte 中繼標頭分支：`+76` 由 `sub_5ECBF0` 在 relay IP 非零時設為 1，分支可達；`legacy [dst_ip][dst_port]` 仍無證據，維持預設關閉。(5) 撤回第十二輪 (8) 的不實聲稱（見該條）；OPEN_ITEMS 1.18 同步更正。(6) 盤點：`blank_all.ts` 126 個 `BNB_*` 名稱空白值 0 差異；`defaults_check.ts` 的 2 處 MISMATCH（`BNB_ADMIN_TLS_*`、`BNB_FIELD_ENCRYPTION_KEY`）為誤報：工具把 README 的 `""` 當成兩個引號字元的字面值。(7) 全套 `run check`：typecheck exit 0；342 pass、0 fail、exit 0（`/tmp/r18/check_r18c.log`）。
- **第十三輪（續，第三回合）**：(1) `server/docs/OPEN_ITEMS.md` 第 3 節編號衝突修正：新的 ladder、NAT 送出端項目占用 3.5、3.6，舊的 3.5 至 3.14 順延為 3.7 至 3.16；6.6 的交叉引用同步改為 3.8。(2) 新增 `server/tests/docs-consistency.test.ts`（4 pass）：文件內的編號唯一、反引號中的倉庫路徑存在、`BNB_*` 變數出現在 `server/src/`、第 9 節 `buildS2C*` 已匯出。此測試只驗證存在性，不驗證敘述為真；首次執行的 32 筆誤報來自 `process.env.NAME` 寫法，已改比對方式。(3) 反編譯：`CStage` 槽位 `+252` 的可見呼叫約 20 處皆非以封包 reader 傳入，`sub_4B9743` 無直接可達呼叫點，列為 C.21 殘餘（不排除函式指標表間接呼叫）。`EM_SETLIMITTEXT`（`0x00C5`）無直接呼叫點，7.19 寬度來源仍未證實，已記錄為負向查證。(4) `defaults_check.ts` 本輪 6 行 MISMATCH 皆為誤報：`BNB_UDP_PROBE_PORT`、`BNB_UDP_RELAY_PORT` 預設為 `loginPort+1`、`gamePort+1` 運算式，`BNB_ADMIN_TOKEN`、`BNB_ADMIN_TLS_CERT_FILE`、`BNB_ADMIN_TLS_KEY_FILE`、`BNB_FIELD_ENCRYPTION_KEY` 預設為空字串；腳本以字面值比對。`blank_all.ts` 126 名稱 0 差異。(5) 未變更：第 9 節 40 個 `unverified-trigger` builder 仍不盲送（觸發條件未證實，送出可能使 CA.exe 失去同步）。
- **第十三輪（續，第四回合）**：(1) 文件交叉引用守門：`server/tests/docs-consistency.test.ts` 新增 2 項，確認 `C.n` 皆指向 UDP 盤點 C 節既有項目（1–23，含 17a、23a），OPEN_ITEMS 的 `見 N.N`／`（N.N）` 皆指向既有列；首次執行無斷鏈。(2) e2e 穩定性：`server/tests/e2e.test.ts` 連續 3 次全檔 76/76 通過（45–92 秒）。這只是有限次數的觀察，不證明無競態；使 roomSn 變動的前置測試仍未定位。(3) 7.4 交易格數：`CExchangeStage` 每側結構 stride 7（`sub_55D805`），容量欄 `+6` 來自 wire 讀入，非寫死常數；格數上限 20 的來源仍未定位。(7) 第 9 節 builder 逐行核對（5/40）：`22`、`202`、`253`、`262`、`288` 的 builder 欄位與反編譯處理端一致；規格中 4 處處理端位址或欄位敘述有誤，已更正（`22` 的 str 僅 kind=0；`202` 處理端為 `sub_547038`；`253` 處理端為 `sub_5BBAA7`；`262` 處理端為 `sub_54466F`→`sub_5935DC`）。其餘 35 個僅完成 builder 與規格一致，**未逐一核對處理端讀取順序**。
(4) 過程中發現並修正：我先前寫的「`sub_5EC943` 的 `[04]` 分派為 `sub_5EC0B6`」錯誤（見第三回合續更正）。以 PE 掃描驗證：`sub_693100` 對照組 5 處呼叫點正確。
(5) 使用者決定（第十三輪第三回合續）：背包上限 400、角色 meta 128 bytes 接受目前預設（6.1）；管理稽核 IP 維持 `full`（6.12）。(6) 使用者指示「仔細弄清楚」第 9 節 40 個未證實封包：機械核對規格所列客戶端處理端位址，全部存在於 `CA.exe.c` 函式橫幅。結論：處理端存在不等於伺服器觸發條件可由客戶端推定，全部維持不送出（盲送風險見第 9 節）。要解除需實機觸發證據。
- **第十二輪**：(1) 管理 API 上限外部化或具名：`BNB_ADMIN_MAX_GRANT_DELTA`（預設 100000000，`1..4294967295`）取代 `/api/grant` 寫死值；`DEFAULT_COUPON_DAYS`、`DEFAULT_COUPON_MAX_USES` 具名；禁言 `percent` 改 `MAX_U8`；天數換算改 `MS_PER_DAY`；`parseFiniteInt` 字串僅接受十進位。(2) 等級上限：`MAX_CHARACTER_LEVEL = 255` 具名；`/api/rank` 與 GM `/rank` 超出即拒絕，取代先前的靜默截斷。(3) 管理台補 min/max（`rkLevel`、道具 ID、售價、Cash、`cMax`），並新增 `cDays` 欄位取代寫死的 `days: 90`；`gLucci`、`gCash`、`cLucci` 為執行期上限，頁面不標示。(4) `FX` 回退名稱具名為 `FX_FALLBACK_NAMES`，`Item/CoinGold`、`Item/ItemNeedle_Bazzi` 於 `CA.exe` 與資源中無證據，以 `server/tests/item-fx-names.test.ts` 鎖定「無證據清單」與二進位實際命中完全相等。(5) 稀有獎品廣播（S2C 58）原為死碼（`isRare` 寫死 `false`）：新增獎池 `rare` 旗標（預設 0、遷移），抽中標記項目才播報；不由道具 ID 推論。(6) gachapon `boxItemId` 去除預設值；`3001`、`3002` 具名為 `GACHAPON_BOX_ITEM_ID`、`BASKET_BOX_ITEM_ID`（協定識別碼，與 `BNB_*_TOKEN_ITEM_ID` 無關）。(7) `BNB_*` 字串設定空白值統一為視同未設定（`envText`）；`BNB_MATCH_INIT_DELAY_MS` 上界以 `MAX_TIMER_DELAY_MS` 測試。(8) 更正：前一版「UDP 段落 a/d/e/f 經 grep 與反編譯核對」與實際不符（只做過機械核對，未逐項驗證），已撤回。第十三輪改以反編譯實際核對 UDP 的 NAT／ladder 位元組，發現衝突（見 UDP C.21）並修正 NAT 送出端的錯誤來源（C.22）。全套 `run check`：typecheck exit 0；測試 341 pass、0 fail、exit 0。
- **第十一輪**：再次交叉盤點，統一整理於 `server/docs/OPEN_ITEMS.md`。實作：rabbit 追蹤上限外部化；3 項道具期限政策外部化（目錄外道具預設、起始道具、起始券）；帳號刪除時稽核 target 的識別值改為 `(deleted)`；新增 schema 個資欄位守門測試（未分類欄位即失敗，並據此補上 `guilds.notice` 的殘餘風險記錄）；UDP 送出重試抽出為可測函式並補 ECONNRESET／ECONNREFUSED 分支測試（僅驗證邏輯，Windows 未測）。更正：未設定端點哨兵為 `(0.0.0.0, 0)`，先前寫成 `word_923B94 = 0xFFFF` 有誤。驗證：`npx --yes bun@1.4.5 run check` **258 pass、0 fail、11477 expect calls**，exit 0（10 個測試檔，約 76 秒）。（後續補充：管理 API `/api/grant` 改由 `GameStore.grantCurrencyAndItem` 於單一 transaction 內完成檢查、扣款與發道具，滿箱回 409 且不扣款；帳號刪除的稽核列在帳號已不存在時記 `(deleted)`；Survival 初始命數外部化為 `BNB_SURVIVAL_DEFAULT_LIVES`；後台與 store 的道具天數上限統一引用 `MAX_SHOP_PERIOD_DAYS`；計時器盤點確認 `rooms.ts` 七個 `setTimeout` 皆可由設定控制，其中 `max(10, …)`、`max(50, …)` 為內部最小值保護；`MAX_EXCHANGE_OFFER_ITEMS = 20` 在反編譯中未找到格數常數，維持現狀並列為待查）。第十一輪中段驗證：`npx --yes bun@1.4.5 run check` 為 **263 pass、0 fail、11502 expect calls、exit 0**（`/tmp/r14/check_r14.log`）；變異測試（移除稽核 scrub 與 404 規則、移除交易內背包檢查）皆失敗後已還原（`cmp`）。最終數字見下方「第十一輪（續，最終）」。
- **第十一輪（續，最終）**：(1) 清理 cutoff `86_400_000` 改用既有 `MS_PER_DAY`（單位換算，非政策）。(2) 58 個未被呼叫的 `buildS2C*` 逐一判定（台版停用 8、伺服器不擁有狀態 9、規格 NOP 1、觸發條件未證實 40），記於 `server/docs/OPEN_ITEMS.md` 第 9 節，並以 `server/tests/unsent-builders.test.ts`（3 pass）守門；刪除 2 個從未使用的空 SmartStream 包裝。(3) `sub_5EC595` 的 3 個直接呼叫點位於 `sub_5EC4E0` 與 `sub_5EC943`（收包路徑），本體無送出呼叫，**不是 `[04]` 發送者**（見 C.17）。(4) UDP 段落 a／d／e／f 逐項 grep 核對：C.11 已無微基準數字；§3.8「步距」宣告已不在文件中（`PROTOCOL_SPEC` L332 的 136／128 bytes 與反編譯一致）；`sub_5EC943` 推算註記已移除；同 IPv4 遷移與 byte2 推論已標示。(5) e2e Pass 40 再查證：單獨執行 5/5 通過，三個 e2e 檔案併行各 75/75 通過，根因仍未定。(6) 常數分類補 7.13–7.18（CRC／OLE 常數、解析防護上限、memo 上限、禁言天數上限 3650、預設地圖與 GM 權限 ID、計時與連線硬上限）。(7) `README.md` 稽核段落補上 `(deleted)` 規則；`server/docs/OPEN_ITEMS.md` 1.5、5.5 改寫為目前行為。驗證：`npx --yes bun@1.4.5 run check` **266 pass、0 fail、11677 expect calls、exit 0**（11 個測試檔，約 74 秒，`/tmp/r15/check_r15.log`）。變異：新增未判定的 `buildS2C999Mutant` → unsent-builders 1 fail，還原 `cmp` 一致。
- **第十一輪（續二）**：(1) `FALLBACK_FX_ITEM_KIND_COUNT = 131` 以倉庫內 `Fx.idd` 核對（解出 131 項，kinds 0..130），並以 `server/tests/fx-assets.test.ts` 鎖定。(2) 公會公告記錄作者（`guilds.notice_author_char_id`）：建立公會時記錄建立者角色，帳號刪除時清空該角色撰寫的公告；管理 API 寫入與既有資料無作者（殘餘）。(3) 管理稽核 IP 可選遮罩：`BNB_ADMIN_AUDIT_IP_MODE=masked`（IPv4 `/24`、IPv6 `/48`），預設 `full`。(4) **e2e Pass 40 根因定位與修正**：測試寫死 item 索引 42，該索引是否存在取決於房間地圖與 roomSn；在 319 張地圖與 40 個 roomKey 的 12760 組合中，只有 3584 組出現此索引（約 28%），180 張地圖從未出現。以 `nextRoomSn=1003` 重現：原測試逾時於 `S2C GAME_ITEM_PICKUP`，修正後通過（對照組 1001 通過）。同類寫死已於 Full Flow（`u8(7)`）修正。全檔執行中使 roomSn 變動的前置測試未定位，列為殘餘。(5) 環境變數守門 `server/tests/env-docs.test.ts`：每個 `BNB_*` 字面值須在 README 與 `.env.example` 有說明；掃描發現並補上新變數。(6) `server/tests/env-bounds.test.ts`（39 pass）：為先前未被測試名稱引用的 `BNB_*` 補上參數化覆蓋，包括 UDP 整數與 sweep 上下界、比對 `rateLimits` 的 17 個 `BNB_RATE_*`、比賽初始化延遲、社交與強制登入 TTL、字串設定（`BNB_PUBLIC_IP`、`BNB_DB_PATH`、`BNB_GROUP_NAME`、`BNB_BIND_HOST`）、道具 ID、埠號與圈數。每列檢查範圍邊界、邊界值載入、越界與非十進位拒絕。現在 src 的 125 個 `BNB_*` 字面值全部被測試引用。**殘餘**：`BNB_MATCH_INIT_DELAY_MS` 的上界為內部常數 `MAX_TIMER_DELAY_MS`，測試未檢查該上界。(6a) **解析規則不一致（已修正）**：`resolveBoundedIntEnv` 只接受十進位，但 `parsePortEnv`、`parseNonNegativeIntEnv`、`parseNullablePositiveIntEnv`（道具 ID）與 `BNB_KART_FINISH_LAP` 仍用 `Number()`，因此 `1e3`、`0x10` 會被接受（埠號 `0x1F90` 變成 8080）。已統一改用 `parseDecimalInteger`；變異（還原舊版）→ 4 fail，還原 `cmp` 一致。(7) 新增 `OPEN_ITEMS` 7.19（協定寬度群組）與 7.20（管理輸入上限）以記錄未外部化的上限。驗證：全套 `npx --yes bun@1.4.5 run check` 318 pass、0 fail、11971 expects、exit 0（typecheck 亦通過）；較前一基線 263 增加 55 項，主要為本輪新增的測試檔（`unsent-builders`、`fx-assets`、`audit-ip`、`env-docs`、`env-bounds`）與 `hardening` 新增項。
- **第十輪**：將剩餘硬編碼外部化：8 項限流（quest、stage-clear-map、npc-state／script／ai／boss、admin 401 per IP）、6 個限流時間窗（`BNB_RATE_WINDOW_*_MS`）、session 寫入佇列上限（`BNB_MAX_TCP_QUEUED_BYTES_PER_SESSION`）、保留清掃間隔（`BNB_RETENTION_SWEEP_INTERVAL_MS`）、欄位加密必須模式（`BNB_FIELD_ENCRYPTION_REQUIRED`）、背包上限（`BNB_MAX_INVENTORY_ITEMS_PER_CHARACTER`，1..400）。admin 401 每來源 IP 超限回 429（新行為）。另新增 `bun run backup:restore` 與還原演練測試（`server/tests/backup.test.ts` 9 pass，含 CLI 子行程）。`server/tests/hardening.test.ts` 第十輪 describe 15 pass 中含 6 項新測試；`server/tests/inventory-cap.test.ts` 10 pass；`server/tests/protocol.test.ts` 90 pass（含 NPC 限流桶計數）。文件與 README、`.env.example` 的 `BNB_*` 清單與 `server/src/config.ts` 經 protocol 一致性測試核對。完整 `npx --yes bun@1.4.5 run check`：**244 pass、0 fail、11423 expect calls**，exit 0（10 個測試檔，約 73 秒）。e2e 全檔連續 3 次皆 75 pass、0 fail，未重現先前 Pass 40 偶發逾時；原因仍未確定。限制：限流計數與時間窗為行程記憶體，重啟清零、多行程不共享；NAT 共用 IP 可能耗盡 per-IP 額度；Bun 1.4.5 無 TCP listen backlog 參數。
- **第八輪**：再盤點後外部化 6 項資源與計時上限（管理 API body、限流 key 上限、頻道 token TTL、社交請求 TTL、重複登入授權 TTL、紙條箱容量），各有安全範圍與測試；管理 API body 上限以端對端測試驗證（超過回 413），變異（換回 256 KiB）→ 1 fail，還原後 `cmp` 一致。C2S 31：`sub_5D8494`（憑證建構器）在整個反編譯檔沒有直接呼叫端，已記錄為負向結果。
- **第七輪：**重新盤點 `server/src/` 的硬編碼，發現同 NAT 玩家共用 IP 時，固定的每 IP 限流可能鎖住整間網咖。已將 14 項登入、註冊、改密碼、找回、SSN、商城 token、聊天與檢舉限流，以及 5 項每 session 每秒遊戲動作限流，全部改由 `BNB_RATE_*` 設定（範圍 `1..1000000`，預設與先前相同）。更正 TCP 列的錯誤敘述（per-IP session 上限早已實作）。新增行為測試：`registrationPerIp=1` 時同 IP 第二次註冊回通用錯誤；變異（把 4 處讀取換回 `20`）→ 1 fail，還原後 `cmp` 一致。完整分類見下方「第七輪：硬編碼完整分類」。全套 `bun run check` 為 **229 pass、0 fail、11366 expects**（typecheck 通過）。修正過程：三個 protocol 測試以假 context 直接建立 `RouterRuntime`，缺少新的 `rateLimits` 欄位而失敗；已改為提供與正式預設相同的限流設定，未在執行時加預設值掩蓋缺漏。
- **第六輪：**盤點後實作並測試：（1）legacy `[dst_ip][dst_port]` 中繼預設改為 `false`（CA.exe 從不送出；`true` 仍可啟用，並警告）；（2）UDP 自動清掃上下限外部化為 `BNB_UDP_ENDPOINT_SWEEP_MIN_MS`／`MAX_MS`；（3）管理 API 綁定非 loopback 且未設 TLS 時啟動警告明文 Bearer token；（4）新增 `BNB_PASSWORD_RECOVERY_ENABLED`（預設 `true`），設 `false` 時 C2S 46 一律回通用失敗（端對端測試覆蓋啟用／停用）；（5）備份還原演練：自動化測試以快照複製回新路徑、重新開啟、驗證帳號與密碼，並新增 `bun run backup:verify`（含損毀與缺表負向測試）。全套 `bun run check` 為 227 pass、0 fail、11354 expects（typecheck 通過）。另做變異：移除密碼找回開關閘門 → hardening 端對端測試 1 fail，還原後 `cmp` 一致。
- **UDP 第五輪：**重建依賴（`bun install --frozen-lockfile`）後，`bun run check` 為 typecheck 通過、`bun test` **221 pass、0 fail、11323 expect calls**。以 PE 唯讀解析 `CA.exe`（vtable 與 `.data` 位址）核對 CUDPPeer／CUDPPeerClient／CUDPPeerMan 的槽位，並修正 `relay_mode` 狀態機與 `+92`／`+100` 語意的敘述（先前「打洞門檻」與「打洞風暴」說法錯誤，已改為通知時機）。
- **UDP 第四輪**：`npx --yes bun@1.4.5 run check` 為 typecheck 通過、`bun test` **221 pass、0 fail、11323 expect calls**（9 個測試檔，約 61 秒；變更前基準為 214）。`server/tests/udp.test.ts` 33 pass。新增變異：移除 `unhandledFrames` 計數 → 1 fail，還原後 `cmp` 確認。前三輪的實測變異（零長度跳過 → 2 fail；移除 `closed` 世代遞增 → 1 fail）同樣已還原並 `cmp` 確認。實測變異：零長度跳過改為停止 → 2 fail；移除 `closed` setter 的索引世代遞增 → 1 fail（M4 原為覆蓋缺口，現已補測）；兩者皆以 `cmp` 還原。未與真實 CA.exe 或台版伺服器互通。
- UDP 收尾（hole-punch ack-only、legacy 授權、relay_mode 0..65、啟動警告）：`tsc --noEmit` exit 0；`server/tests/udp.test.ts` 26 pass、0 fail；`server/tests/protocol.test.ts` 與 `server/tests/e2e.test.ts` 的 UDP 前置綁定改為 match-entry 後，全部通過（e2e 75 pass；`server/tests/protocol.test.ts -t "UDP|udp|hole|relay"` 13 pass、0 fail）；全套 `bun test` 214 pass、0 fail、11288 expect calls、exit 0。
- 注意（第十一輪續二已定位根因，見上方「續二」第 4 點）：全套測試中曾有一次 `Pass 40`（`GAME_ITEM_PICKUP` 逾時）失敗；單獨執行 3 次與 e2e 全檔重跑皆通過，且全套重跑亦通過。該失敗發生於其他 UDP 前置失敗尚未修正的同一輪，原因未能確定，可能與共享 `server` 的房間 key 與道具表狀態有關（`itemKindByIdx` 依 `roomKey` 與 Fx 資料產生），列為未解的測試穩定性風險。
- 索引化後的 `findSessionByCharSn` 端到端量測見 C 節第 10 項。

- `npx --yes bun@1.4.5 test server/tests/protocol.test.ts --test-name-pattern 'Channel names are unique, representable' --timeout=30000`：1 pass、0 fail、8 expect calls；涵蓋 CP950 往返、31-byte 邊界及 wire-byte 重名。
- `npx --yes bun@1.4.5 test server/tests/e2e.test.ts --test-name-pattern 'C2S 2/31 reject reauthentication on active sessions' --timeout=30000`：1 pass、0 fail、78 expect calls；涵蓋未授權 login／Game-stage channel 的 Shop mutation、角色型態與過期格位清理無副作用；並以 GM 權限的 login-role socket 測試 `/lucci`、`/notice`、C2S 16/22、發話人道具、建房及交易邀請都不產生副作用。
- `npx --yes bun@1.4.5 test server/tests/e2e.test.ts -t 'Pass 37: Full Audit Regression'`：1 pass、0 fail、153 expect calls；覆蓋 private couple message 對非本人遮蔽、本人仍可讀、private profile avatar 維持可讀，並確認 `0xff` localSlot 不會改 profile、couple message 或離婚狀態。
- `npx --yes bun@1.4.5 test server/tests/protocol.test.ts -t 'Pass 35: GuildIcon/Shop Base-0 greetings'`：1 pass、0 fail、28 expect calls。完整覆核首次暴露舊 fixture 未設定 `channelEntryIndex`，在目前 channel-entry 授權政策下不應更新角色型態；fixture 已補成有效 entry index `0`，不是放寬 server gate。
- `npx --yes bun@1.4.5 test server/tests/protocol.test.ts -t 'Password hash work factor|Password hashes honor configured bcrypt cost|README settings table covers every runtime BNB_'`：3 pass、0 fail、23 expect calls；驗證 `BNB_PASSWORD_HASH_COST` 邊界、README 環境變數表同步，以及較低 cost 的既有 hash 只會向上升級。
- `npx --yes bun@1.4.5 test server/tests/e2e.test.ts -t 'Full Flow A->E: Boot CRC sync|CA.exe Decompilation-Derived Protocol Regression|Third-Pass CA.exe Parity: C2S 75|Pass-12: S2C 4/19|Pass-15: Password Recovery|Pass 48: credential bounds'`：6 pass、0 fail、679 expect calls；涵蓋舊 C2S 270/C2S 309 測試向量改用其單角色有效 slot 0，以及 C2S 329/S2C 276 欄寬解析修正。
- `npx --yes bun@1.4.5 test server/tests/e2e.test.ts --test-name-pattern "C2S 10 duplicate-login authorization|C2S 10 revalidates both credentials|Pass-20: Duplicate Login"`：3 pass、0 fail、48 expect calls；驗證 C2S 10 grant 過期、新憑證嘗試撤銷舊 grant、primary／2P secondary 的密碼 verifier 變更都不會先踢舊 session，以及既有有效 force-kick 成功路徑。
- 本輪最新定向檢查：`npx --yes bun@1.4.5 run typecheck` 通過；`server/tests/protocol.test.ts --test-name-pattern "Game-relay opcodes|ClientSession preserves|Rate-limit bucket"` 為 4 pass、0 fail、21 expect；混送 C2S 107／108 至共同 120 上限，再以 C2S 109 驗證超額共用桶拒收，並檢查 bucket 清理、8192 key hard cap 與 TCP 部分寫入 queue。`server/tests/e2e.test.ts --test-name-pattern "Pass 37: Full Audit Regression|Pass-20: Duplicate Login|Password recovery is login-stage only"` 為 3 pass、0 fail、188 expect；包含 Shop 錯誤 token bucket、復原撤銷及 duplicate-login 回歸。
- 協定文件交叉檢查：以程式解析 `GAME_RELAY_RATE_LIMITED_OPS` 與 `C2S_OP` 數值，和 `server/docs/PROTOCOL_SPEC.md` opcode ranges 比對，37 個 opcode 值逐一完全吻合。
- SmartStream 空 payload 回歸：`npx --yes bun@1.4.5 test server/tests/protocol.test.ts -t 'Compressed SmartStream supports empty payloads'` 為 1 pass、0 fail、4 expect；驗證壓縮與未壓縮空 body、宣告長度不符拒絕，以及缺少 compFlag 的 `rem=0` 標頭拒絕。
- Fx BMD allocation/cache 回歸：`npx --yes bun@1.4.5 test server/tests/protocol.test.ts -t 'Fx BMD parsing caps variable-count allocations|Fx.idd sub_6731A0|Fx.idd entry bounds'` 為 3 pass、0 fail、209 expect；驗證本地真實資源解析、負數／超量／截斷 BMD counts fail-closed，及 512-entry LRU cache 上限。
- Admin UI guard／opcode registry 專項：`npx --yes bun@1.4.5 test server/tests/protocol.test.ts -t 'Canonical Opcode Registry Bijection, Known-Layout Behavior & Dispatch-Recognition Smoke Test'` 為 1 pass、0 fail、483 expect；包含管理台 REST route 清單，以及 rank/hackban 空白輸入不會默認為 0 的 UI 來源斷言。
- `npx --yes bun@1.4.5 run check`：TypeScript 7.0.2 `tsc --noEmit` 通過；最新完整本地測試 **169 pass、0 fail、10,754 expect calls**（3 個測試檔）。本次新增 CP950 supplementary code point／lone-surrogate fallback、`.i16` RLE 越界與截斷檢查、Fx 缺檔 fallback、嚴格遊戲事件 slot ownership 及 C2S 138 64-pair cap 回歸；舊有註冊 master gate、memo/gift 共用容量、滿箱送禮無資產副作用、rate limit、TCP queue/session cap、DB migration／權限、帳號限制、遊戲同步與 UDP 測試亦全部通過。`npx --yes bun@1.4.5 test --coverage` 同樣 169 pass、0 fail、10,754 expects，整體函式覆蓋 97.59%、行覆蓋 96.08%；不是 branch coverage。
- 較早一輪 PacketWriter／紙條限流完整驗證：`npx --yes bun@1.4.5 test server/tests/protocol.test.ts -t 'PacketWriter rejects values that cannot fit length-prefixed wire fields'` 為 1 pass、0 fail、14 expect calls，覆蓋 CP950 多位元組超過 u16 bytes case；當時 `bun run check` 與 `test --coverage` 為 168 pass、0 fail、10,742 expect calls。這是歷史 checkpoint，不是本輪最新測試結果；所有本地測試仍非 CA.exe 實機互通證據。
- README 最後修改後定向驗證：`npx --yes bun@1.4.5 test server/tests/protocol.test.ts -t 'README and .env.example cover every runtime BNB_' && npx --yes bun@1.4.5 run typecheck`：1 pass、0 fail、4 expect calls，`tsc --noEmit` 通過；確認最新 README／`.env.example` 仍涵蓋每個 runtime `BNB_*` 設定名。
- 專項回歸：`npx --yes bun@1.4.5 test server/tests/protocol.test.ts -t 'SmartStream writers and count prefixes fail closed before overflow'` 為 1 pass、0 fail、6 expect；`server/tests/e2e.test.ts -t 'Admin Bearer Token Enforcement'` 為 1 pass、0 fail、97 expect，確認目錄超出本地 SmartStream 預算時拒絕寫入、缺少任一商品價格回 400 且 DB 無候選商品；`server/tests/e2e.test.ts -t 'Pass 23: GM slash-command parity'` 為 1 pass、0 fail、23 expect，驗證 `/api/slot_percent` 缺 slot/percent 分別回 400。
- TCP／頻道容量專項：`npx --yes bun@1.4.5 run typecheck` 通過；`server/tests/e2e.test.ts -t 'Process-wide TCP session admission cap|Configured channel maxUsers'` 為 2 pass、0 fail、52 expect；`server/tests/protocol.test.ts -t 'Process-wide TCP resource policies|ClientSession reserves and releases bytes|README and .env.example cover every runtime'` 為 3 pass、0 fail、21 expect。覆蓋跨 listener admission、C2S 5 full response、先發票據的 C2S 6 race、session 不部分認證，以及 shared queue accounting 釋放。
- 上述只驗證本地程式與測試向量；沒有 CA.exe 實機互通或官方伺服器政策驗證。測試只涵蓋明確 fixture 與已列出的 handler，不等於完整個資、經濟或反作弊審計。

## 如何判讀完成度

- 未知、疑慮、硬編碼、缺口的統一總表（含每項的處置與解除條件）見 `server/docs/OPEN_ITEMS.md`。本檔各節為細節與證據，總表為索引。
- `bun run typecheck`：僅型別檢查。
- `bun run check`：型別檢查加本地測試；修改後應重新執行並記錄精確結果。
- `server/tests/e2e.test.ts`：SimClient 對本地伺服器；不能替代 CA.exe 實機測試。
- wire vectors：由本地反編譯推導，不是官方抓包。
- 已有證據不能解決的項目應留在本文件，不用「全部完成／無疑慮」覆蓋。

## 第十三輪第四回合：交叉盤點發現的缺陷（機械掃描＋反編譯核對）

本輪以 `server/src/` 的數字字面值掃描（排除常數宣告、協定位移與註解；932 筆，其中 `fxidx`、`guildicon`、`smartstream`、`packet` 為二進位格式位移，不屬政策硬編碼）對照政策性檔案，逐一核對，發現並修正下列缺陷：

1. **房間密碼截斷不一致**（`server/src/server/rooms.ts`）：建立與更新截為 32 字元，加入以未截斷輸入比對，超過 32 字元的密碼建房後無法進房。修正：`normalizeRoomPassword`（維持 32，既有測試鎖定；客戶端上限未證實）為三處唯一規則，先截斷再比較，只有前 32 字元有效。測試 `server/tests/room-password.test.ts`（4 pass；變異 2 fail）。原 OPEN_ITEMS 7.19 寫「密碼 ≤64」為誤記，已更正。
2. **管理 `/api/notice_ids` 靜默截斷**（`server/src/server/admin.ts`）：超過 1024 筆或單筆超過 32 字元時靜默丟棄。修正：超限即 400，上限與封包建構器共用 `MAX_NOTICE_ID_LIST_ENTRIES`／`MAX_NOTICE_ID_CHARS`（`server/src/server/packets/auth.ts`）。測試補在 `server/tests/admin-limits.test.ts`（13 pass）。
3. **大聲公類型範圍與客戶端不一致**（`server/src/db/store.ts`）：客戶端 `CStage` 的 `sub_4A3E36` 第 51 行為 `(unsigned)(speaker_type - 1) <= 4`，即 speaker_type 1..5 會額外扣基礎大聲公；伺服器原為 1..4，類型 5 的道具數與客戶端不同步。修正：`MAX_SPEAKER_TYPE_WITH_BASE_TOKEN = 5`。測試 `server/tests/speaker-consume.test.ts`（2 pass；變異 2 fail）。

經核對**無誤**的項目：7.19 所列之 `game.ts` 座標 `<64`、批次 `cnt<=256`、`auth.ts` 帳號 `slen<=64`、`shop.ts` `rankFlag<=10`、`slot<=7`、`store.ts` 帳號 `<=32`／密碼 `<=64`、`lobby.ts` 標題 `<=120`（均與程式一致）；`charType > 12` 與規格 S2C 19 的 `char_type(12=隨機)` 一致。

**仍未解**：本輪只覆蓋 `server/src/` 的數字字面值與 7 個政策檔案；`game.ts`、`handlers/*.ts` 中其餘的 wire 解析上限（大量 `r.remaining` 判斷）未逐一與反編譯讀取順序核對；第 9 節 35 個 builder 的處理端讀取順序仍未核對（見 OPEN_ITEMS 第 9 節）；第 3 節的外部證據阻擋項不因本輪而改變。

**第十三輪第五回合補充（階級欄位核對）：** `characters.rank_flag` 在 S2C 19 寫出兩個欄位：`grade`（`min(10, rank_flag)`，規格 `grade(0..10)`）與 `rank_sub`（`min(6, rank_flag)`，規格 `rank_sub(<7)`），與規格一致，無需更正。階級升級公式 `min(10, floor(wins/3))` 與「每 3 勝升一級」屬本地營運政策，仍列於 OPEN_ITEMS 3.12，未視為官方規則。

**第十三輪第五回合（圖格棋盤）：** 以 `.bmd` 解析結果機械量測 319 張 TW v22 地圖，全部為 13 列 × 15 欄；`game.ts` 原以 64 作為圖格 `row/col` 上限（15 行），已改為 `TILE_BOARD_ROWS/COLS`（見 OPEN_ITEMS 1.36）。`gx/gy` 為另一座標系，未改，列為未證實。

## 第十三輪第六回合：第 9 節 40 個 builder 逐行核對（收尾）

- 方法：以反編譯的 opcode 分派（`case N`，或 `op - base` 分支鏈）定位處理端，再逐行核對讀取順序（u8／u16／u32／str／8-byte 日期）並與 builder 的寫入順序比對。`sub_5D939C`、`sub_5D92C8` 等為本地物件存取器，不是封包讀取，不計入。
- 結果：38 項格式與 builder 一致；1 項格式不符並已修正（`76`，版本相符路徑缺 u8 旗標，新增可選 `matchedFlag`，預設位元組不變）；1 項處理端未定位（`14`：`case 14` 位於 S2C 204 的結果碼分支，非 opcode 分派）。`188` 先前誤判為不符，經 `writeInventoryItem` 逐欄比對後確認一致。
- 規格更正：`131` 的 S2C 處理端為 `sub_4FF169`（str）；`sub_4F1525` 為 C2S 131 掉落的送出端，兩個方向不可混淆。
- 結論：格式一致只證明客戶端能解讀，**不證明觸發條件**。40 項仍全部不送，`server/tests/unsent-builders.test.ts` 續守門；解除需實機觸發證據（OPEN_ITEMS 第 9 節）。
- 驗證：`run check` 358 pass、0 fail、exit 0（`/tmp/r18/check_r23.log`）。
- 未完成（外部證據缺口，照實標示）：`14` 的 vtable[+200] 實際函式；`124` 的 gachapon／TM 資格規則；第 3 節外部證據（Windows UDP、與真實 CA.exe 互通、官方經濟與伺服器行為、官方稀有獎品清單）。

## 第十四輪：全面再盤點（機械掃描＋反編譯交叉）

**盤點方法（可重現）：** (1) `grep` 找 TODO／FIXME／stub／未證實等標記（46 處，皆為已文件化的設定說明或 UI 文字）；(2) 對 `server/src/server`、`server/src/db`、`server/src/config.ts` 的非協定數字字面值分檔列出並逐一判定；(3) 比對 `C2S_OP` 181 個 opcode 與 handler 分派（0 個遺漏）；(4) 搜尋 `test.skip`／`todo`（0 個）；(5) 反編譯交叉：頻道上限、交易容量、stage-clear 圖格。

**本輪實作：**
1. **共用字元上限集中**：新增 `server/src/limits.ts`，帳號、密碼、GI token、優惠碼、獎品標籤、頻道名稱與筆數、登入探測字串各為具名常數（數值不變）。
2. **頻道「不限制」上限 250 → 255**（行為變更）：角色等級上限為 255（`MAX_CHARACTER_LEVEL`），舊值 250 會擋住 251..255 等級。客戶端比較語意仍未完全證實（OPEN_ITEMS 1.38）。
3. **階段清除圖格邊界 64 → 13×15**：與 `handlers/game.ts` 的 C2S 114 過濾一致（OPEN_ITEMS 1.39）。
4. **roomKey 精度修正**：`roomSn * 2654435761` 超過 2^53 後浮點失真，改 `Math.imul`；以 BigInt 參考值與變異測試鎖定（OPEN_ITEMS 1.40）。這是唯一會改變既有執行期數值的修正，且僅影響 roomSn 超過約 340 萬之後建立的房間。
5. **管理台分鐘上限由伺服器常數產生**（OPEN_ITEMS 1.41）。

**反編譯查證結果（未得出結論的部分照實標示）：**
- 交易欄位（C2S 100 動作 3）：序列化端無固定上限；接收端以容器容量 `this[6]` 判斷；`CStockContainerView` 的 4 為顯示用。交易側容量來源仍未定位，20 維持伺服器政策（OPEN_ITEMS 7.21）。
- 頻道 `maxGrade`／`maxLevel`：客戶端以 `sub_5ED2C6` 從 2 筆表格取值比較，語意未完全定位（OPEN_ITEMS 1.38）。
- S2C 14（心跳回應）：`case 14` 僅見於 S2C 204 結果碼分支，處理端仍未定位（既有 OPEN_ITEMS 第 9 節）。

**驗證：** `run check`（typecheck＋測試）367 pass、0 fail、exit 0（`/tmp/r18/check_r24.log`）。新增測試：`server/tests/limits.test.ts`（6）、`server/tests/room-key.test.ts`（3）。

**仍未完整（誠實揭露）：** 第 3 節外部證據（Windows、真實 CA.exe 互通、官方經濟與伺服器行為、官方稀有獎品）；第 9 節 40 項觸發條件；7.19 的 `gx/gy` 座標空間；7.21 交易側容量；7.22 裝備群組表來源；大聲公類型 5 道具。

**第十四輪（續）更正與新發現：**
- **更正**：本節上方「交易側容量來源仍未定位，20 維持伺服器政策」不正確。`CExchangeStage` 的交易側為 2 個 `CStockContainerView`（`this+3719`，元素建構子以 4 建立容器），容量為 **4**。
- **實際協定缺陷（已修正）**：伺服器允許每側 20 筆並轉送給夥伴；客戶端 `sub_55D805` 在數量超過 4 時清空容器且不讀取後續條目，造成封包錯位。修正：`EXCHANGE_SIDE_CAPACITY = 4`，超過即拒絕（OPEN_ITEMS 1.42，`server/tests/exchange-capacity.test.ts`）。
- **未解**：道具座標 `gx/gy` 的座標空間仍未定位（OPEN_ITEMS 7.24）。S2C 142 的來源結構寫入點未追蹤，不可據此改動 `<64`。

**第十五輪（交叉盤點與實作）**
- **C2S 73 `SET_LOCAL_CHAR_TYPE`**：原以 `min(u8, 2)` 靜默截斷。客戶端 `sub_4BABFF` 寫 `u8 count`（本地角色數）加 `count` 個 `u8`；登入 `cnt` 只接受 1..2。改為 `MAX_LOCAL_CHARS_PER_SESSION = 2`，數量超界或長度不符整包拒絕（OPEN_ITEMS 1.43）。
- **UDP `legacyIpPortRelay` 預設不一致**（OPEN_ITEMS 1.44）：模組預設為開啟，與設定層預設 false 矛盾。改為 opt-in，依賴舊格式的測試明確傳入 `true`。
- **S2C 76 builder**（第四十回合更正）：`flag≠0` 後接 SmartStream（`sub_697660`；flag 位元組由 `sub_6974B0` 讀取）。builder 現於提供 `smartBlob` 時編碼 `u8 flag` + SmartStream，未提供時拒絕（`RangeError`）；`flag=0` 與不相符路徑不變。生產端仍不送出（觸發未證實）。由 `server/tests/s2c-76.test.ts` 守門。
- **S2C 134 接收端定位**：`CSessionStage::sub_4B7DF2` 讀 u8 寫入共享旗標 `j[2014]`，觸發條件仍未證實，不送。
- **S2C 14**：分派未見 14，vtable +200 為通用槽，仍未定位。
- **未具名的本地上限具名化**（OPEN_ITEMS 7.25）：完整性警告上限、同步物件 owner 表、建房標題與密碼解析上限、S2C 20 筆數上限、完整性警告道具名長度。行為不變。
- **測試更正**：兩個 UDP 測試檔的舊格式中繼測試明確啟用旗標；e2e 的「超界整包丟棄」取代「截斷轉送」斷言。
- **驗證**：`run check` 373 pass、0 fail、exit 0（另有一次 Pass 44 因依賴預設值而失敗，已修正並重跑通過）。
- **仍未完成**（第四十回合：S2C 76 flag≠0 編碼已完成，見上）：S2C 14、S2C 142 `gx/gy` 座標來源、S2C 20 客戶端陣列長度、建房標題客戶端上限、relay_mode 官方值、以及第 3 節所列外部證據。

**第十五輪（續）**
- **S2C 20 客戶端證實**：`sub_4B9D2B` 讀取全部 N 筆，但只儲存前 10 筆（`i < 10`）。伺服器 `MAX_GUILD_ICON_SERVERS = 10` 與客戶端儲存上限一致，不再只是本地政策。
- **C2S 142 座標證實**：`sub_4E8A8A`（寫出端）送出 `gy`（列）與 `gx`（欄），來源為客戶端 13×15 圖格（`sub_4E154E`、`sub_4E10A1`）。先前「S2C 142 寫出端」的標籤有誤，實為 C2S 142。伺服器原本忽略座標，現加入界限檢查（超界丟棄，不消耗道具）。**未做**：比對道具實際位置，因為伺服器未保存道具位置，模擬位置語意也未證實。
- **relay_mode 語意部分證實**：`CUDPPeerClient::sub_5EC0B6` 以 `1000 × mode`（ms）作為靜默門檻，並以 500 ms 作探測節奏。官方送出值仍未知（OPEN_ITEMS 3.8）。
- **S2C 134 接收端**（已於前一續段記錄）：`sub_4B7DF2` 讀 u8 寫入共享旗標，觸發條件仍未證實。

**第十五輪（第四回合）**
- **座標系統收斂**：C2S 113 ELIMINATE 掉落的線上順序為 `row, col, kind`（`sub_4E1424` 寫出，列在前），C2S 141 ITEM_SYNC 為 `kind, row, col`（`sub_58585E`，`sub_4FC502` 取得 `x/40、y/40`）。伺服器原先把掉落命名為 `gx, gy` 且以 64 為界，已改為 `row, col` 與 13×15 界限。位元組順序未變（S2C 144 寫出端的順序與解析一致）。第十六輪：掉落區改為整包拒絕，數量上限為 `TILE_BOARD_ROWS × TILE_BOARD_COLS`（195，`sub_4E1424` 每格至多一筆），移除 `Math.min(cnt, 64)` 截斷與界外格略過。
- **剩餘未核對**：C2S 114（`sub_50EA21`）與 C2S 131（`sub_4F1525`）的客戶端座標來源未逐一重新核對，依既有 13×15 規則。

**第十六輪（交叉盤點與實作，2026-12-04）**

- **環境**：沙箱重置後本地 clone 停在基底 `27125d6`，遠端分支已有 `afd0367`。本地分支已快轉至遠端分支（工作樹與遠端內容逐檔比對一致，未覆寫任何內容）。
- **機械掃描**：寬鬆尾端讀取 98 處、文字截斷 54 處、夾值與 `or 1` 回退若干（完整分類見 OPEN_ITEMS 第 10 節）。
- **已修正（有反編譯或規格依據）**：
  1. C2S 113 ELIMINATE 掉落區：`Math.min(cnt, 64)` 截斷與界外略過，改為整包拒絕；數量上限 195（13×15 格，`sub_4E1424` 每格至多一筆）。線上順序 `row, col, kind` 再次核對（`sub_4E10A1` 以 `15*n0xC+n0xE` 定址）。（OPEN_ITEMS 1.45）
  2. GM `/grant` 指令：靜默夾值與回退改為拒絕並回傳格式說明，與 `/api/grant` 一致；`days=0` 仍為永久。（OPEN_ITEMS 1.46，README 已補）
  3. 公會圖示請求對未知公會不再把版本 0 改為 1（OPEN_ITEMS 1.47）：`sub_59D0D4` 的版本比較規則（大於快取才送 C2S 28）已反編譯證實。
  4. REPORT_PLAYER（C2S 105）缺欄位不再補 CHAT_MUTE 等預設、超界 action 整包忽略（OPEN_ITEMS 1.48）：`sub_476AD6` 的寫出格式與 action 值域已反編譯證實。
  5. 第二十四回合交叉查證（反編譯 + PE vtable，未改行為）：S2C 33 比較方向（`ver > 快取` 才送 C2S 28）與 PROTOCOL_SPEC L457 一致，先前 OPEN_ITEMS 中「ver 小於記錄值時重新請求」的說法已作廢；C2S 28 為 `u32 guild_id, u16 ver`；C2S 270 寫入器寬度 `+64`=1、`+68`=2、`+72`=4、`+76`=8、`+80`=變長，原生基本封包 8 bytes；OPEN_ITEMS 10.8 的 `opt` 歸屬已更正（回傳值為 `CItemInventoryNew` 記錄首欄位，寫入者未找到，仍為未證實）。
- **第十六輪續（反編譯與 PE 虛擬表證實，無行為變更）**：C2S 270 購買的原生寫出為 `u32 item_id, u32 opt`（虛擬表 `+40` → `sub_695670`，原語 `+72` 寫 4 bytes），類型 38 另附 `u32` 目標、類型 36 附字串；伺服器 9-byte、u16 與 `opt≥2`-as-quantity 分支為非原生相容路徑（OPEN_ITEMS 10.5）。`opt` 的來源表（`sub_58AF54`／`sub_580E67`）語意僅為推論（10.8）。炸彈 ID 的 `or 1` 無客戶端證據，保留（10.7）。
- **未處理（需外部證據，已列於 OPEN_ITEMS 第 10 節）**：寬鬆尾端讀取 98 處需逐 opcode 反編譯；文字截斷 54 處的政策需決定；`opt` 來源表的寫入端未追到；非原生分支的相容政策需決定。
- **驗證**：見 OPEN_ITEMS 1.45、1.46 與本輪最終 `run check` 結果。


**第二十六回合（固定長度 C2S 嚴格化，2026-12-04）**

- **決定（使用者）**：10.10 secPass 維持丟棄；固定長度 handler 改為嚴格。
- **行為變更**：25 處寬鬆讀取改為整包拒絕，涵蓋 C2S 71、89、91、98、109、127、128、130、135、141、143、145、148、153、280、295、298、317、337（OPEN_ITEMS 1.49）。每一項皆有原生送出端寫入序列證據。
- **第三十回合撤回**：C2S 289、299、300、310 改回寬鬆讀取。這四項只有單一送出點的寫入序列證據，送出函式歸屬未獨立驗證；先前提交訊息稱「已確認」屬過度宣稱。
- **更正**：炸彈 `delayMs` 的 opcode 為 C2S 109，非 113。
- **寬鬆讀取剩餘**：69 處（原 94），未核對者列於 OPEN_ITEMS 10.3。
- **驗證**：`run check` 376 pass／0 fail，exit 0。
