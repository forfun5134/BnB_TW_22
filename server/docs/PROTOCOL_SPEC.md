# Crazy Arcade / 爆爆王 TW v22 (`CA.exe`) — 網路協定技術規格書

- **伺服器實作技術棧**：**TypeScript + Bun 1.4.5 + SQLite**（統一常數/Opcode 權威註冊表：[`server/src/protocol/opcodes.ts`](../src/protocol/opcodes.ts)）
- **逆向工程分析來源**：根目錄的 `CA.exe` (x86 PE)、[`CA.exe.c`](../../CA.exe.c)（Git 追蹤的 Hex-Rays 靜態反編譯參考，714,339 行）、`DWK.dll`、`NDA.dll`、`NPA.dll`、`nmco3.dll`、`WFC.exe`、`NewPatcher.exe`、`stringtable.ini`、`esfn.ssd`、`filterstr.ssd`、`csysstr.ssd`、`Fx.idx`

---

## 證據層級與範圍

- **客戶端／協定證據**：`CA.exe` 反編譯可支持其實際序列化／解析路徑與封包欄位；它不會單獨證明官方伺服器如何授權、計價或更新帳戶資料。靜態分析也尚未經真實客戶端封包擷取互通驗證。
- **本專案伺服器政策**：`server/src/` 的 handler、資料層與設定描述這個 repository 目前採取的行為；相關測試只證明本專案與 `SimClient` 的行為一致，不將政策升格為官方規則。
- **待驗證假設**：若找不到 CA.exe 客戶端路徑或可信伺服器端規格支持的事項（例如跨帳號付款者、兌換率或經濟平衡），會明確標示未知；不得由 opcode 名稱、UI 或本專案現行常數推導官方規則。

## 快速目錄

- [1. 客戶端建置資訊、區域旗標與輔助執行檔](#1-客戶端建置資訊區域旗標與輔助執行檔)
- [2. 多 Socket 網路拓撲與封包路由規則](#2-多-socket-網路拓撲與封包路由規則)
- [3. 封包訊框格式、密碼學、CRC 校驗與基礎型別](#3-封包訊框格式密碼學crc-校驗與基礎型別)
- [4. Stage 狀態機與完整生命週期流程](#4-stage-狀態機與完整生命週期流程)
- [5. 完整 S2C（Server -> Client）封包目錄](#5-完整-s2cserver---client封包目錄)
  - [5.1 連線問候 / 型別化 / 握手封包](#51-連線問候--型別化--握手-s2c) · [5.2 登入與選服階段](#52-登入與選服階段cloginstage-cloginstagechina-cselectserverstage-ccreditstage) · [5.3 全域 CStage 處理器](#53-cstage-全域處理器與-5-大全域元件分派器) · [5.4 大廳 / 待機室 / 交易室](#54-cchatstage-csessionstage-cchattingstage-clobbystageguild-cpreparestageguildpractice) · [5.5 對戰階段 TCP 與 UDP](#55-cgamestage-tcpcnetsyncmanccomponent-觀察者與-cgamestage-udp) · [5.6 商城 / 市集 / 交易場](#56-cshopstagenew-cusermarketstage-與-cexchangestage)
- [6. 完整 C2S（Client -> Server）封包目錄](#6-完整-c2sclient---server封包目錄)
  - [6.1 認證與頻道切換 (0..47)](#61-認證重連角色與頻道切換-c2s-047) · [6.2 社交大廳與待機室 (64..106)](#62-社交大廳房間與對戰準備-c2s-64106-150-261) · [6.3 對戰中 TCP 與 UDP (107..153)](#63-對戰中-tcp-與-udp-c2s-107153-udp-05) · [6.4 商城、轉蛋與雜項 (269..338)](#64-商城轉蛋公會市集與雜項-c2s-269338)
- [7. 核心共用封包結構](#7-核心共用封包結構)
- [8. 伺服器架構與 `CA.exe` 一致性實作備忘](#8-伺服器架構與-caexe-一致性實作備忘)
- [附錄 A：`CA.exe` 原始 S-Box 對照表 (`byte_923D10` & `byte_924D10`)](#附錄-acaexe-原始-s-box-對照表-byte_923d10--byte_924d10)

---

## 1. 客戶端建置資訊、區域旗標與輔助執行檔

### 1.1 台版 v22 基本識別與常數
`CA.exe` 內所有網路分支、字串編碼與 UI 功能開關皆讀取自區域設定單例 `dword_974D78`：

| 屬性 | 數值 | 對應來源 / 符號 |
| :--- | :--- | :--- |
| 區域名稱 | `"taiwan"` | `sub_5CE83C` (`L417992`) |
| 區域位元遮罩 (`*dword_974D78`) | `8`（`1=韓國, 2=日本, 4=中國, 8=台灣, 16=英語, 32=泰國, 64=越南`） | `sub_5CDBD9(mask)` (`0x5CDBD9`) |
| 協定 / 客戶端版本 | `22` | `sub_5A9E45()` (`L383069`) |
| 字串編碼 | Windows Code Page `950`（繁體中文 Big5 / CP950） | `MultiByteToWideChar` / `.ssd` 資料檔 |
| 更新伺服器基底網址 | `http://tw.patch.bnb.gamania.com/bnb/` | `L385948` / `NPA.dll` |
| 單例互斥鎖（Mutex） | `CA/FxClientMutex` | `WinMain` (`L382996`) |
| 登錄檔路徑 | `HKLM\SOFTWARE\MPlay\Crazy Arcade` | `L373431` |
| 命令列啟動參數 | 選填 `/GID:<token>` | `WinMain` (`L383026`) |

> **重要區別（`sub_5CDBD9` vs `sub_5CEA88`）**：
> - `sub_5CDBD9(bitmask)` 檢查**區域位元遮罩**（台灣為 `8`；`1|8|64 = 73` 會執行 `WFC.exe`）。台灣版**永遠不會**觸發 `sub_5CDBD9(2)`（日本 Passport Token）、`sub_5CDBD9(4)`（中國 EKey/身分證）或 `sub_5CDBD9(64)`（越南 GI 登入）。
> - `sub_5CEA88(feature_id)` 檢查**各區功能開關表**（`sub_5CEE8E` 中的 `case 8`，位於 `L418364..418450`）。

### 1.2 台版啟用中的功能旗標 (`sub_5CEA88`)
台灣版（`case 8`）共啟用 **22 個功能 ID**：

```text
{ 0, 1, 2, 7, 9, 10, 11, 14, 15, 16, 17, 19, 20, 21, 22, 24, 29, 30, 31, 33, 34, 35 }
```

台版停用（`false`）的旗標：`3, 4, 5, 6, 8, 12, 13, 18, 23, 25, 26, 27, 28（跳蚤市場 UserMarket）, 32（CheckLadderRestrict）`。

影響台版封包格式的重要旗標：
- **`1`**：現金商城換裝 / 欄位同步（`C2S 303`）
- **`7, 9`**：在登入 `S2C 4`（`sub_5D9F00` -> `sub_5CC5C1`）、`PlayerPacket`（`sub_4A42E8`）、`PUserInfoResult`（`S2C 70`）與 `GameResult`（`S2C 148`）中附加擴充任務 / 等級獎勵欄位
- **`10`**：聊天氣球 / 大聲公權限檢查（`sub_4A9245`）
- **`11`**：登入 `S2C 4` 附加額外 `CUser` 欄位（`sub_5D9F0B`）
- **`15`**：`CPrepareStage` 進房（`S2C 113`）與 `CSetPlayerPacket` 附加情侶字串欄位
- **`17`**：`S2C 11` 與 `S2C 148` 附加額外伺服器清單 / 商店詮釋資料
- **`22`**：啟用全域子分派器 `sub_5C279C`（`S2C 199, 257, 258, 259`）與 `CStage+192`（`S2C 13` 旗標）

### 1.3 輔助 DLL 與執行檔
| 檔案 | 用途 | 與網路協定之關聯 |
| :--- | :--- | :--- |
| `CA.exe` | 主程式客戶端 | 負責**所有** TCP/UDP 訊框、S-Box、串流加密 `0x63CAACE3`、CRC8/CRC32 與各 Stage 封包處理。 |
| `DWK.dll` | 鍵盤鉤子 | 僅匯入 `KERNEL32`/`USER32`（`InstallDWK`/`UninstallDWK`），無任何網路邏輯。 |
| `WFC.exe` | Windows 防火牆設定 | 當 `sub_5CDBD9(73)` 為真時於啟動呼叫（放行 `CA.exe`、`Patcher.exe`、`fx\fx.exe`）。 |
| `NPA.dll` | Nexon Patch Agent | HTTP/FTP 更新下載器（`Patch\Info`、`Patch\Script`、zip 1.00）。 |
| `NDA.dll` | Nexon Direct/Data Agent | 區網鄰居探測輔助模組；未由 `CA.exe` 直接匯入。 |
| `nmco3.dll` / `NMCOSrv.exe` | Nexon Messenger 3 | `CA.exe` 匯入 25 個 `NMCO*`/`NMGS*`/`NMCS*` 函式；本地 IPC 社群介面（`@gamania.bnb`），核心遊戲伺服器不需依賴。 |
| `CA.exe` 內 `WinINet` | 舊式網頁輔助 | HTTP `HTTPDOWN` / `HttpSendRequestEx`（上傳 `avatar.gif`；CN 專用 `ProtectAdd.asp` 在台版未使用；`X-IGA-REQUEST`/`X-IGA-RESPONSE` 廣告標頭）。 |

---

## 2. 多 Socket 網路拓撲與封包路由規則

`CMainSystem`（`dword_929D6C`）在主迴圈 `sub_5AD7DE`（`L386384`）中同時驅動 **4 條網路通道**：

```text
CA.exe (CMainSystem)
 ├── [0x400] Primary TCP      ──> Login(:3838 default) / Game(:27020 default) [Connect deg0 問候 -> Base deg2/3]
 ├── [0x401] GuildIcon TCP    ──> GuildIcon(:27026 default)                    [Base deg0 問候 -> Base deg2/3]
 ├── [0x403] Dedicated Shop   ──> Shop(:27025 default; 或走 Primary TCP)       [Base deg0 問候(u8 11) -> Base deg2/3]
 └── [0x406] Game / NAT UDP   ──> Login+1(:3839 default) / Game+1(:27021 default) [MTUDP sub-frames + CRC8]
```

> 括號內是部署預設，不是 wire protocol 固定埠：`CA.exe` 的內建登入預設為 `3838`（`sub_5D4F2E`、`sub_5D782C`；台灣區域清單亦沿用 `3838`），本伺服器可透過 `BNB_LOGIN_PORT` 與 `multisvr.ssd` 改寫。`27020`（Game）、`27025`（Shop）及 `27026`（GuildIcon）是本專案設定預設，未在 `CA.exe` 反編譯中確認為固定值；客戶端透過設定檔或封包端點取得它們。`sub_5D6839` 的其他區域內建清單另有 `3848`、`4848`、`5858`、`6868`，屬區域伺服器端點，不應誤作本專案預設。UDP 探測 / 中繼遵循相應 TCP 埠 `+1`，所以本表預設為登入 `3839`、遊戲 `27021`。

| 通道 | 視窗訊息 | 管理器 / 全域指標 | 用途 | 訊框格式 |
| :--- | :---: | :--- | :--- | :--- |
| **1. 主連線 TCP** | `0x400` | `CNetworkFacade` (`dword_92E2E8`), `CClientSocket` (`+40`) | 登入、選服、大廳、房間、對戰 TCP、聊天、交易 | `Connect`（問候）-> `Base` |
| **2. 公會圖示 TCP** | `0x401` | `*(CMainSystem+96)`，端點存於 `dword_92A1BC` (`sub_5AD559`) | 抓取公會 `.i16` 圖示（`C2S 27`, `S2C 65`） | `Base`（`deg 0` 問候）-> `Base` |
| **3. 獨立商店 TCP** | `0x403` | `*(CMainSystem+104)` (`sub_5AA410`) | 當 `*(CMainSystem+228) == 0` 時處理商城/轉蛋/魔力籃 | `Base`（`deg 0` 問候 + `u8 11`）-> `Base` |
| **4. 對戰 / NAT UDP** | `0x406` | `dword_9731E8` (`MTUDPClient`) & `Time_1` (`CUDPPeerMan` / `MTUDPPeer`) | 登入 NAT 探測（`login+1`）、P2P 對戰（`0..4`）、`sub_4ED400` 進場同步與伺服器中繼（`game+1`） | `MTUDP` 子訊框（`len+1`, payload, `crc8`） |

### 2.1 傳輸路由規則（`sub_5AA68F`、GuildIcon、重連切換）
1. **商店連線模式（`sub_5AA68F`, `L383721`）**：
   - `CLobbyStage` / `CPrepareStage` / `CSessionStage` 收到 **`S2C 48`**（`sub_4B9CED` / `sub_4B71A3` -> `sub_529E8D`），包含 `{ u8 ok, u8 flag, u32 srv_key, u32 shop_ip, u16 shop_port }`。
   - 若 `shop_ip != 0 && shop_port != 0`，客戶端透過 `sub_5AA410` 連線至 Shop TCP（`0x403`），收到 **`Base 0` 問候**（`CReceivedPacketBase` -> `CStage::sub_4B9CE2` -> `sub_52A23C`，尾端檢核 `u8 == 11`）後，在 Shop TCP 發送 **`C2S 38`**，並在主 TCP 發送 **`C2S 318`**（`mode == 2` 時）。
   - 若為單伺服器模式（`*(CMainSystem + 228) != 0` / `S2C 263 flag=1`）或未連線 Shop TCP，`sub_5AA68F` 會自動改走主 TCP（`CNetworkFacade`）。
2. **公會圖示 TCP（`0x401`, `sub_5AD559`, `L386228`）**：
   - 連線至 `dword_92A1BC` 中的位址（先試 `htons(port)` 再試 `ntohs(port)`）。透過 `*(CMainSystem+96)` 發送 **`C2S 27`**（`{ u32 guild_id, u16 ver }`），而 **`C2S 28`** 則走主 TCP 備援。
3. **伺服器 / 頻道切換（`S2C 7`, `C2S 5`, `C2S 6`, `C2S 0`）**：
   - 選服（`C2S 5`）回傳 **`S2C 7`** `{ u8 status, u8 ch_flag, u32 srv_key, u32 ip, u16 port }`。
   - 換頻 / 重連切換（`S2C 7` `sub_4B7B3E`）回傳 `{ u8 ok, u8 ch_flag, u32 srv_key, u32 ip, u16 port }`。
   - 客戶端關閉原主連線 TCP（`sub_5D843E`），開啟新連線到 `(ip, port)`，收到 `Connect` 問候後送出 **`C2S 6`**（`sub_5D893D` / `sub_5D8A3F`）或 **`C2S 0`**（`sub_5A1E40`）。
4. **收包分派順序（`CMainWnd::sub_5AF822`, `L388458`）**：
   - 每個 TCP 封包（`Primary`、`GuildIcon`、`Shop`）重置讀取指標 `a2[7] = 0` 後依序經過：
     1. `dword_974D98`（`sub_5AF7F0` -> `sub_5AF34A`，查 `dword_975868` 型別表；`CA.exe` 內為 0 項）
     2. `dword_92E708`（`sub_5AF7BE` -> `sub_5AF30E`，查 `dword_92E710` 型別表：**`S2C 70` `PUserInfoResult`** 與 **`S2C 183` `PTimebombServer`**）
     3. `CurStage->vtable[+184](a2)` -> Stage 繼承鏈 -> `CStage::sub_4BDBF5` -> 5 大全域元件子分派器（`LABEL_14`）。

---

## 3. 封包訊框格式、密碼學、CRC 校驗與基礎型別

`CA.exe` 封包內所有整數預設為 **Big-Endian（大端序）**，明確標註 `LE` 者例外。以下協定描述以已追蹤的 `CA.exe.c` 反組譯逐項交叉核對，並以依反組譯公式推導的固定封包向量及專案測試覆蓋；這些測試不等於以真實 `CA.exe` 擷取封包完成互通驗證。

### 3.1 Socket 參數與滾動金鑰握手（`CClientSocket`, `0x7BF61C`）
`CClientSocket::possible_ctor_or_dtor`（`0x5789C0`）初始化 `CPacketSocket`：
- 傳送緩衝區：`0x1FFFE`（131,070 B）；接收緩衝區：`0xC000`（49,152 B）
- `sub_699A30(this, 102, 192, 231)` 的三個值並非同一公式可互換的「send base / xor bias / magic」：依 `sub_699AB0` 與 `sub_699B20`，CA.exe **接收 S2C** 使用 base `102`，**傳送 C2S** 使用 base `192`，而 seed 加數是 `231`。
- `sub_699A50(recv_key=40, send_key=40, recv_step=3, send_step=3)`：
  - `recv_key = 40`, `send_key = 40`, `recv_key_step = 3`, `send_key_step = 3`
  - 初始保護等級：**`recv_degree = 0`**、**`send_degree = 0`**

#### 握手金鑰排程（`sub_699AB0` / `sub_699B20`, `0x699AB0..0x699B46`）
設 `greeting_seed_byte`（`0..15`）為初始 degree-0 問候使用的 S-Box 列種子；設 `sockKey` 為問候 payload 中的 `u32` 連線欄位。兩者用途不同：

> **S-Box 範圍限制只適用問候種子**：`byte_923D10` 與 `byte_924D10` 各只有 **16 列 × 256 位元組**，所以 degree-0 greeting 的 `greeting_seed_byte` 必須在 `[0, 15]`。問候解析後，CA.exe 將 greeting 的 `sockKey` 傳給 socket vtable `+32`；`.rdata` 中 `CClientSocket` vtable 的 `+0x20` slot 對應 `CPacketSocket::sub_699A10`，而 `CClientSocket::possible_ctor_or_dtor`（`0x5789C0`）確認物件採用該 vtable。該 setter 將完整 u32 寫入 `this+36` 並設置 `this+120`。`sub_699AB0` / `sub_699B20` 在後續 header 公式中只取該欄位低位元組。因此後續 `sockKey` 不受 S-Box 的 `0..15` 限制，也不作為 degree-0 S-Box row 使用。這是跨 Primary/GuildIcon/Shop 收包路徑與 socket vtable/constructor 的靜態交叉核對結果；尚無 CA.exe 實機執行或封包擷取驗證。

1. **Server -> Client 初始問候（`Connect` 或 `Base` op `0`, `deg = 0`）**：
   - 伺服器挑選 `greeting_seed_byte`（例如 `5`）並按客戶端接收公式（`sub_699AB0`）計算首位元組：
     ```ts
     byte0 = ((greeting_seed_byte + 231) ^ (102 + 40)) & 0xFF; // greeting seed=5 -> 0x62
     ```
   - 客戶端用同一方向公式反推 `greeting_seed_byte = ((byte0 ^ (102 + 40)) - 231) & 0xFF`。此值供初始 degree-0 S-Box 解碼；opcode `0` 在所有 row 都映射為 `0`。
   - **關鍵細節**：問候封包仍消耗 S2C `recv_key`，`40 -> 43`；C2S `send_key` 是獨立計數器，仍從 `40` 開始。
2. **問候解析後的狀態**：Primary `sub_5D86DD`、GuildIcon `sub_5AC731`、Shop `sub_52A23C` 都讀取 greeting `sockKey` 並呼叫 socket vtable `+32`。在上述靜態 slot 對照成立的前提下，CA.exe 將此 u32 設為後續 TCP frame 的 active header seed。
3. **所有後續 S2C 封包**（伺服器送出、CA.exe 接收）：
   - `byte0 = ((sockKey + 231) ^ (102 + s2c_key)) & 0xFF`；實際只取 `sockKey` 低位元組。雙方各自每個有效封包後將該方向 key 加 `3`。
4. **所有後續 C2S 封包**（CA.exe 送出、伺服器接收）：
   - `byte0 = ((sockKey + 231) ^ (192 + c2s_key)) & 0xFF`（CA.exe 寫首位元組的 `sub_699B20`）；實際只取 `sockKey` 低位元組，雙方各自每個有效封包後將該方向 key 加 `3`。

### 3.2 收發加密等級不對稱與升級規則
- **客戶端傳送（`C2S`）**：
  - `CSendPacket` 建構子（`0x57B628`, `0x57B65B`, `0x57B68E`, `0x57B69C`）固定使用 TCP **`deg = 2`**！
  - `CSendPacketUDP`（`0x57B6FA`, `0x57B72D`）固定使用 UDP **`deg = 0`**！
- **伺服器傳送（`S2C`）**：
  - **初始問候**：Primary（`sub_5D8B10`）使用 **`Connect` op `0`, `deg = 0`**（總長 `P + 3`）；GuildIcon（`sub_5AC731`）與 Shop（`sub_52A23C`）使用 **`Base` op `0`, `deg = 0`**（總長 `P + 4`，Shop 另附 `u8 11`）。CA.exe 的 deg-0 parser 對 opcode 執行 S-Box lookup；由於 greeting opcode `0` 在所有 seed row 都映射為 `0`，線上 bytes 不變。
  - **問候結束後**：Primary 在 `sub_5D86DD`（`L426131` / `L426191`）、GuildIcon 在 `sub_5AD559`（`L386227`）、Shop 在 `sub_52A23C`（`L269864`），以及 channel 在 `sub_5A1E40`（`L375877`）呼叫 `vtable[+28](3)`，將 **`recv_degree` 升為 `3`**。
  - 因此問候之後**所有 S2C TCP 封包都必須使用 `deg = 3`**（`Base` 訊框，總長 `P + 7`，附帶 CRC-8 結尾），否則客戶端無法解包。

### 3.3 訊框格式（`Base` vs `Connect`）
設 `P` 為序列化後的 payload 長度（包含 opcode：`Base` 前 2 位元組為 `u16 BE`，`Connect` 前 1 位元組為 `u8`）。封包串流 cipher 與 CRC 的 `key` 是**目前方向的 rolling key**（初始 `40`，每個有效封包後加 `3`），與 header seed 無關。首位元組公式使用 active header seed：初始 degree-0 greeting 使用 `greeting_seed_byte`；問候解析後依靜態反編譯推論改用完整 u32 `sockKey`（公式實際取其低位元組）。只有初始 degree-0 opcode S-Box lookup 使用 `greeting_seed_byte` 作為 row；後續 degree 1..3 不查 S-Box。`deg 1..3` 的 CRC 輸入是**明文 payload**：這裡的「明文」指 StreamCipher 前的序列化 payload bytes（`deg 1..3` primitive XOR 欄位遮罩已包含，不是遮罩前的語意值）。傳送端從原始 payload buffer 計算，接收端先將 wire ciphertext 解密到 packet buffer，再從該明文 buffer 驗證（`sub_695E20` / `sub_6963B0`）；header、ciphertext 和 CRC 欄位本身不納入 CRC。

CA.exe `CPacketSocket` 以完整 frame 長度限制為 `0x1FFFE`（131,070 B；`sub_699C50` 比較解析後總長與 constructor `dwSize`）。`deg 0/1/2` 的 payload 長度欄位為 16-bit，因此 `P ≤ 0xFFFF`；Base `deg 3` 受總長限制，`P ≤ 0x1FFF7`，Connect `deg 3` 則 `P ≤ 0x1FFF8`。反組譯的 Connect parser/serializer 有 deg 0..3 分支，上述 Connect 上限是其格式算術界線；本專案的 stream API 將 `isConnect=true` 限定為初始 deg 0 greeting（encoder 會拒絕 nonzero Connect），收到後切回 Base。這與目前已確認的 CA.exe greeting 路徑一致；尚未在 CA.exe 呼叫路徑確認 nonzero Connect 實際網路使用，若未來需支援，須一併擴充 decoder 狀態，不可只生成 encoder-only frame。

#### `Base` 訊框（`CReceivedPacketBase` / `CSendPacketBase` — 所有一般 TCP 通訊）
| 等級 | 總封包長度 | 表頭（Header） | 內容區（Payload） | 檢查碼尾綴（Trailer） |
| :--- | :--- | :--- | :--- | :--- |
| **`deg = 0`** | `P + 4` | `[0]=byte0`, `[1]=reserved`（本專案送出 `0x00`；CA.exe Base 收包路徑不讀取）, `[2..3]=BE u16(P)` | `[4 .. 4+P-1]` 除 opcode 的 S-Box 轉換外為明文；解碼後還原原始 payload | 無 |
| **`deg = 1`** | `P + 8` | `[0]=byte0`, `[1]=reserved`（本專案送出 `0x00`；CA.exe Base 收包路徑不讀取）, `[2..3]=BE u16(P ^ 0xA569)` | `[4 .. 4+P-1]` **StreamCipher(plain, rolling_key)** | `[4+P .. 7+P] = BE u32(CCRC32(rolling_key, plain))` |
| **`deg = 2`** *(C2S)* | `P + 5` | `[0]=byte0`, `[1]=reserved`（本專案送出 `0x00`；CA.exe Base 收包路徑不讀取）, `[2..3]=BE u16(P ^ 0xA569)` | `[4 .. 4+P-1]` **StreamCipher(plain, rolling_key)** | `[4+P] = CCRC8(rolling_key & 0xFF, plain)` |
| **`deg = 3`** *(S2C)* | `P + 7` | `[0]=byte0`, `[1]=reserved`（本專案送出 `0x00`；CA.exe Base 收包路徑不讀取）, `[2..5]=BE u32(P ^ 0x96CA5395)` | `[6 .. 6+P-1]` **StreamCipher(plain, rolling_key)** | `[6+P] = CCRC8(rolling_key & 0xFF, plain)` |

#### `Connect` 訊框（`CReceivedPacketConnect` / `CSendPacketConnect` — 初始握手型別）
結構與 `Base` 相同，但**省略 `[1] = 0x00`**，所有位移減 1（deg 0..3 總長依序為 `P+3, P+7, P+4, P+6`）。反組譯類別有各 degree 的讀寫分支；本專案 stream API 目前只支援初始 `Connect deg 0` greeting，後續封包採 `Base`：
- **`Connect deg = 0`**（Server -> Client 問候）：`[0]=byte0`, `[1..2]=BE u16(P)`, `[3 .. 3+P-1]=payload`（首個位元組為 `u8 op = 0x00`），總長 `P + 3`。
- **`deg = 0` S-Box 與保留位元組**：CA.exe 的收包路徑 `sub_6963B0`（Base）與 `sub_696F60`（Connect）在目前 rolling key 非零時，分別對 opcode 的兩個／一個 byte 執行 decode S-Box；送包路徑 `sub_695E20`（Base）與 `sub_6969F0`（Connect）使用相同條件做 encode S-Box。Base opcode 是 `u16 BE`：C sender 將 `encode(low_byte)` 放在第一個 wire byte、`encode(high_byte)` 放第二個，因此接收時必須反向 decode 並復原 BE 順序；Connect opcode 是單一 `u8`，直接查表。rolling key 為 `0` 時兩側都不套 S-Box。CA.exe 的兩張表在每個 seed row 都有 `SBox(seed, 0) = 0`，所以 opcode `0` 的握手 bytes 不變。Base `[1]` 是保留位元組。再對照反編譯與 PE-i386 指令：`CPacketSocket::sub_699C50` 先由 `sub_695890` 設定 degree（不讀 frame bytes），byte0 檢查 `sub_699AB0` 只讀取 `*a2`；其後交由 `sub_6965C0` 解析總長。四個 degree 分支都從 offset `+2` 取長度（deg 0 使用 `sub_669120`，deg 1/2 使用 `sub_6693C0`，deg 3 使用 `sub_6693E0`），接著 `sub_6963B0` 的 payload 起點為 `+4`（deg 0/1/2）或 `+6`（deg 3），整條 Base 收包路徑都沒有讀取 `[1]`。Connect 則由 `sub_697150` 從 `+1` 讀長度，接收 payload 從 `+3`（deg 0/1/2）或 `+5`（deg 3）開始；Connect 沒有 reserved byte。Endian helper 也已直接核對：`sub_669020`/`sub_669030` 寫 BE u16/u32，`sub_669120`/`sub_669130` 讀 BE u16/u32；遮罩長度的 `sub_669230`/`sub_669250` 與 `sub_6693C0`/`sub_6693E0` 互相對應。本專案 encoder 仍輸出 `0x00`，decoder 不拒絕其他值。
- **非零 opcode 固定 S-Box 向量**（seed `5`、key `40`；反組譯／實際 PE 表推導，非封包擷取）：Base C2S payload `12 34 56` -> `04 00 00 03 CA 26 56`；Connect S2C payload `34 AA` -> `62 00 02 CA AA`。這個向量可檢查 Base opcode byte 順序，不能只用 opcode `0` 的握手確認 S-Box 實作。

### 3.4 串流加密演算法（`0x695B00` 加密 / `0x695BA0` 解密）
以 **32-bit unsigned Little-Endian** dword 為單位就地運算；此處 `key` 是該 TCP 方向目前的 rolling key（初值 `40`，封包間步進 `3`），不是 `seed_byte`。每個封包的 cipher 內部會以該 key 重置 state。
```ts
// 加密 (0x695B00)
let k = (key ^ 0x53351D9C) >>> 0;
let prevPlain = 0;
let off = 0;
while (off + 4 <= len) {
  const p = plain.readUInt32LE(off);
  let c: number;
  if (off === 0) {
    c = (p ^ k) >>> 0;
  } else {
    k = (k - 0x63CAACE3) >>> 0;
    c = (k ^ p ^ prevPlain) >>> 0;
  }
  out.writeUInt32LE(c, off);
  prevPlain = p;
  off += 4;
}
if (off < len) {
  const tail = off === 0 ? k : prevPlain;
  for (let j = 0; off + j < len; j++) {
    out[off + j] = plain[off + j] ^ ((tail >>> (j * 8)) & 0xFF);
  }
}
```
解密（`0x695BA0`）為其精確逆運算（`off=0` 取 `p = c ^ k`；`off>=4` 執行 `k = (k - 0x63CAACE3) >>> 0; p = c ^ k ^ prevPlain`；尾端不足 4 位元組改用 `prevPlain` 或 `k`）。

固定回歸向量（`server/tests/protocol.test.ts`，按反組譯公式獨立推導，並非真實客戶端擷取）：payload `12 34 56 78 9A`、key `40` 的密文是 `A6 29 63 2B 88`；對**明文 payload**計算得 `CCRC8(40)=E6`、`CCRC32(40)=4432FEF4`。C2S `deg 2`（seed `5`）完整 frame 為 `04 00 A5 6C A6 29 63 2B 88 E6`，C2S `deg 1` 為 `04 00 A5 6C A6 29 63 2B 88 44 32 FE F4`；S2C `deg 3`（seed `5`、key `43`）為 `7D 00 96 CA 53 90 A5 29 63 2B 88 40`。S2C 問候向量同樣是公式推導、不是擷取：Primary `Connect deg 0` 最小 payload `00` 為 `62 00 01 00`；GuildIcon 最小 `Base deg 0` payload `00 00` 為 `62 00 00 02 00 00`。完整 Shop `Base deg 0` greeting（`greeting_seed_byte=5`、key `40`、version/minVersion `22`、sockKey `0x424E0001`、IP `127.0.0.1`、尾端 tag `11`，`P=22`）為 `62 00 00 16 00 00 00 16 00 16 42 4E 00 01 00 09 31 32 37 2E 30 2E 30 2E 31 0B`。

專案 session id `1` 的條件式計算為 `greeting_seed_byte=10`、`sockKey=0x424E0001`：按靜態 vtable/setter 解讀，第一個 C2S `key=40` 的 header byte0 應使用 sockKey 低位元組 `1`，結果 `0x00`；下一個 S2C `key=43` 結果 `0x79`。若錯誤地沿用 greeting seed `10`，相同公式會得 C2S `0x19`、S2C `0x60`。這些是反編譯公式與本專案分配值的條件式推算，不是 CA.exe 實機擷取。

### 3.5 CRC 校驗（`CCRC32` `0x668DE0` 與 `CCRC8` `0x668EF0`）
> **常見陷阱提醒**：`CA.exe` 的 `CCRC32` 採用 **MSB-first（非反轉）**、**無結尾反相（no final ~crc）**、且 **`init = rolling_key`**（整數 key，不是 `seed_byte`）；TCP 的 `CCRC8` 則以 `rolling_key & 0xFF` 初始化。與標準 `zlib.crc32` 完全不同！

```ts
// CCRC32 (0x668DE0 / 0x668E80) — 多項式 0x04C11DB7 MSB-first，初始值 = rolling_key，無結尾 ~crc
const crc32Table = new Uint32Array(256);
for (let c = 0; c < 256; c++) {
  let a = (c << 24) >>> 0;
  for (let i = 0; i < 8; i++) a = (a & 0x80000000) ? (((a << 1) ^ 0x04C11DB7) >>> 0) : ((a << 1) >>> 0);
  crc32Table[c] = a;
}
export function ccrc32(init: number, data: Uint8Array): number {
  let crc = init >>> 0;
  for (let i = 0; i < data.length; i++) crc = ((crc << 8) ^ crc32Table[((crc >>> 24) ^ data[i]) & 0xFF]) >>> 0;
  return crc >>> 0;
}

// CCRC8 (0x668EF0 / 0x668F90) — 多項式 0x07 (0x107) MSB-first，TCP 初始值 = rolling_key & 0xFF（MTUDP 為 0）
const crc8Table = new Uint8Array(256);
for (let c = 0; c < 256; c++) {
  let a = c;
  for (let i = 0; i < 8; i++) a = (a & 0x80) ? (((a << 1) ^ 0x107) & 0xFF) : ((a << 1) & 0xFF);
  crc8Table[c] = a;
}
export function ccrc8(init: number, data: Uint8Array): number {
  let crc = init & 0xFF;
  for (let i = 0; i < data.length; i++) crc = crc8Table[crc ^ data[i]];
  return crc;
}
```

### 3.6 協定相容性與安全性界線
以上 cipher、S-Box 與 CRC 是為重現舊版 `CA.exe` 線上格式，不代表現代安全加密：TCP frame key 是可預測的每方向計數器（`40 + 3n`），S-Box 固定，CRC8/CRC32 不是密碼學 MAC，也沒有 TLS 式金鑰協商或封包認證。因此本協定相容層可協助偵測部分傳輸錯誤，**不可作為對抗竄改、重放或竊聽的安全邊界**；不可信網路應在外層使用 TLS/VPN 等安全傳輸。

### 3.7 基礎資料型別編解碼（`deg 0` vs `deg 1..3`）
在解密後的 payload 中，若封包等級屬於 `deg in {1, 2, 3}`，每個基礎欄位的讀寫還會再套用一層**靜態 XOR 遮罩**（`deg == 0` 如 UDP 0..4 或問候封包則無遮罩）：

| 型別 | `deg == 0` 格式 | `deg in {1, 2, 3}` 格式 | 備註 |
| :--- | :--- | :--- | :--- |
| `u8` | `v` | `v ^ 0x5A` | `sub_669220` / `sub_6693B0` |
| `u16` | `BE(v)` | `BE(v ^ 0xA569)` | `sub_669230` / `sub_6693C0` |
| `u32` | `BE(v)` | `BE(v ^ 0x96CA5395)` | `sub_669250` / `sub_6693E0` |
| `u64` | `BE(hi32) \|\| BE(lo32)` | `BE(hi32) \|\| BE(lo32 ^ 0x71B18589)`（無實際呼叫者） | `sub_669270` / `sub_669410` |
| `raw[N]` / `ReadBuffer` / `WriteBuffer` | logical `bytes[N]` | `sub_6692F0(bytes[N])` | `CSendPacket::sub_695710` → `CSendPacketConnect::sub_696DC0` / `sub_697640` → `sub_696770`；`deg 1..3` 按 4/2/1-byte chunks 遮罩，`deg 0` 原樣 |
| `wire[N]` | 已編碼的 wire bytes | 原樣複製 | TypeScript `.raw()` 僅供 opaque/pass-through bytes 使用，不等同 CA `WriteBuffer` |
| `f64LE` | 8-byte IEEE-754 LE bytes | 同 `raw[8]` 的 generic buffer 遮罩 | `sub_697640(..., 8)` 等 raw-buffer 呼叫；不是 `u64` 專用遮罩 |
| `str` | `u16_enc(len) \|\| bytes` | `u16_enc(len) \|\| sub_6692F0(bytes)`（`sub_669490` 解碼） | 繁中 Big5 / CP950 |
| `enc_str(k)` | `u16_enc(len) \|\| StreamCipher(bytes, k)` | `u16_enc(len) \|\| StreamCipher(bytes, k)` | 常用固定 key：`0x11223344`、`0x44332211`、`0xAABBCCDD` |
| `smart_stream` | `u32(len) \|\| raw(0x18...)` | `u32_enc(len) \|\| WriteBuffer(0x18...)` | `sub_6967D0` / `sub_697660` (`CISmartStream`) |

本地 `encodeCP950()` 對不可表示的 Unicode code point 以單一 `?` 位元組替代（含 supplementary character）；設定中的頻道名稱則要求 CP950 無損 round-trip，拒絕轉碼後內容改變。使用者可寫入欄位仍可能有損轉碼；此替代行為是本專案 fallback，不能據此推定 CA.exe／Windows 原生 UI 的完全相同替代規則。

#### 字串緩衝遮罩 `sub_6692F0` / `sub_669490`（`deg 1..3` 專用）
- **編碼（`sub_6692F0`）**：
  1. `rem >= 4`：以 `LE u32` 讀出 4 位元組 `val`，再以 **`BE(val ^ 0x96CA5395)`** 寫回。
  2. `rem >= 2`：以 `LE u16` 讀出 2 位元組 `val`，再以 **`BE(val ^ 0xA569)`** 寫回。
  3. `rem == 1`：寫入 `buf[off] ^ 0x5A`。
- **解碼（`sub_669490`）**：依相同分段長度反轉位元組序並 XOR 還原為 `LE` 原文。

#### `CISmartStream`（`0x18`）與 `ssi1` 檔案容器（`sub_6984C0`, `sub_6985C0`, `sub_6989C0`）
- **`0x18` Smart Stream**（`CISmartStream`）：
  - `+0`：`u8 = 0x18` (`24`)
  - `+1..+4`：`u32 LE rem`（後續資料總長度）
  - `+5`：`u8 comp_flag`（`0` = 原文 `rem-1` 位元組；`1` = `u32 LE uncomp_len` + `zlib 1.1.4` deflate 串流）
  - 本專案 build/unpack 共用 16 MiB 未壓縮 payload 資源上限；這是伺服器本地防護，不是已確認的 CA.exe 格式最大值。
  - 版本雜湊（`C2S 0, 276, 278, 281` / `S2C 16` 檢查用）：`adler32(smart_stream[5..5+rem], 0)`（`sub_6984B0` -> `sub_658610`）。
  - 內部字串格式（`sub_6997B0` `CISmartStream::DecodeStr`）：**`u32 LE` 位元組長度** + CP950 位元組（有別於 TCP `Base` 封包的 `u16 LE`）。
- **`ssi1` 磁碟檔案格式**（`stringtable.ini`, `esfn.ssd`, `filterstr.ssd`, `csysstr.ssd`, `fxstock.ini`, `packagemap.ini`, `fxdynimginfo.ssd`, `fxdynmapinfo.ssd`, `multisvr.ssd`, `qmarksfn.ssd`）：
  - `+0..+3`：`"ssi1"`
  - `+4..+7`：`u32 LE adler32(file[8:], 0)`
  - `+8..`：`0x18` Smart Stream（總長 `13 + rem`）。
  - 本專案另限制整個 `ssi1` 檔案最多 17 MiB，以避免讀取資源檔時無界配置；這是本機容器／資源政策，不是已確認的 CA.exe 格式最大值。

### 3.8 `MTUDP` 與 `CUDPPeerMan` UDP 訊框格式（`0x693100`, `0x5EBF73`, `0x5EC943`）
無論是登入/階級探測（`MTUDPClient`，`tcp_port + 1`）或對戰 P2P / 中繼（`MTUDPPeer`，`game_port + 1`），每個 UDP 封包皆由 1 個或多個連續的 **`MTUDP` 子訊框**組成：

```text
+---------------+-----------------------------+----------+
| u8 len_plus_1 | payload (len_plus_1 - 1 B)  | u8 crc8  |
+---------------+-----------------------------+----------+
   1 .. 255       最多 254 bytes                ccrc8(0, frame[0 .. len_plus_1 - 1])
```

接收端（`MTUDPPeer::sub_5EBF73`，`L443601`）檢查 `ccrc8(0, frame[0 .. len_plus_1]) === 0`，並依序處理：

- **長度 byte 為 0 時不停止**（見下）。
- **截斷或 CRC 錯誤的子訊框即停止，但之前已通過的子訊框仍然交付**（`decodeMtudpFramesPrefix`，計入 `malformedSubFrames`；整包都壞時才計入 `malformedDatagrams`）。
- 伺服器每個 datagram 預設最多處理 64 個子訊框（`BNB_UDP_MAX_FRAMES_PER_DATAGRAM`，範圍 `1..255`）；超過上限的尾端不處理並計入 `frameLimitDatagrams`。超過 `maxFrames × 256` bytes 的 datagram 整包丟棄。
- CA.exe 本身無子訊框數量上限，接收緩衝為 `0x1000`（4096 bytes）。

長度 byte 為 `0` 時，伺服器與 CA.exe 一致地略過該 1 byte 並繼續處理後續子訊框，不計入 frame 上限，計入 `zeroLengthSubFrameBytes`。依據（反編譯）：CRC8 表項 `byte_9BB438[0] = 0`（`sub_668EF0` 生成，i = 0 時為 0），使單一 `[0x00]` 的 CRC 檢查通過（接收迴圈 L443648）；隨後以長度 `-1`（即 `0xFFFF`）呼叫 `sub_6943C0`，`sub_694530` 只在 `0 < n ≤ 0xFF` 時交付，因此無輸出。

與 CA.exe 的差異（不影響交付）：CA.exe 在剩餘不足 2 bytes 時停止（`n2 < 2`），伺服器則對尾端單一 `0x00` 略過、對尾端單一非零 byte 視為 malformed。

發送端 `sub_693100` 只送單一子訊框，payload 上限 254（超過時 CA.exe 印出 `Request to send too long udp packet` 並放棄）。CRC8 表與 CA.exe `sub_668EF0` 的 GF(2^8) 推導逐項相同（`server/tests/udp.test.ts` 比對 256 筆）。

**伺服器資源政策（非 CA.exe 行為）：**

- 依來源 IPv4 與全域共用的 packet／byte／frame token bucket，涵蓋 NAT probe、keepalive、hole-punch、match-entry 與 relay 等控制及遊戲 datagram。來源必須先正規化為 IPv4，且封包未超出 byte cap。符合前兩項條件的 malformed framing 仍會先消耗 packet／byte token，再被 CRC／長度驗證拒絕；原生 IPv6、無效來源與超大 datagram 在 ingress bucket 前拒絕。
- 預設依序為來源 `2000 packets/s`、`4194304 bytes/s`、`8192 frames/s`，全域 `10000 packets/s`、`33554432 bytes/s`、`100000 frames/s`。每項 ingress 值設為 `0` 會停用該單項限制。來源 bucket 以有限 LRU 表管理，避免大量來源位址使記憶體無界增長。
- 所有已授權 relay 另按發送 Session 套用獨立 token bucket：預設每秒補充 `256` 個 relay frame、最多突發 `512` 個，超額 frame 丟棄；速率與 burst 必須同為 `0` 或正數，同為 `0` 代表完全停用 relay。
- 這些數值皆為伺服器資源政策、不是 MTUDP wire-format 常數，實際設定請交叉參照 README 的環境變數表。

UDP 來源位址必須能正規化為 IPv4（含 `::ffff:a.b.c.d` mapped form）；缺失、格式錯誤或原生 IPv6 source 一律不處理。這是因 CA.exe 的 S2C 135／MTUDP endpoint 欄位為 IPv4；**不代表**伺服器只允許單一同 IP Session，也不會把合法同 IP、跨房間的 Session 合併。對 `[u32 BE charSn]` 查找若命中多個存活 channel Session，會拒絕該身份而不選擇迭代順序中的任一個。

UDP endpoint 閒置租約預設 `300000ms`（`BNB_UDP_ENDPOINT_IDLE_TIMEOUT_MS=0` 停用租約）。租約、遷移與閒置判定皆以單調時鐘（`monotonicNowMs`）計算，系統時間跳變不會誤觸發到期或遷移。精確綁定的 `[0x04]` keepalive、有效 match-entry 與 relay 活動會更新租約；hole-punch 只對已綁定的來源更新租約，不綁定也不遷移；只向未綁定來源回覆 `[0x04]` 不會建立 endpoint。未初始化對局或待機房中的閒置 endpoint 可到期清除。**已進行初始化的對局會將 endpoint 綁定固定至對局結束、Session 離房或斷線**：反編譯顯示 S2C 135 會進入 `CGameStage::sub_4F2065`，建立回合、地圖與同儕 UDP 狀態，沒有證據表明它是安全的即時 endpoint patch；因此 late bind、離房或租約到期都不會在對局中重送 S2C 135。未綁定成員的 S2C 135 endpoint 以伺服器公告的 `BNB_PUBLIC_IP` 與 `udpRelayPort` 作為 fallback（`fallbackSlotEndpoint`），不使用該成員的 TCP 位址，使其封包經伺服器中繼；之後若 late bind，伺服器端 relay map 會更新但不會觸發第二次完整對局初始化。對局結束會清除該房間所有玩家的 UDP 綁定；下一局重新綁定。此單次發布策略是根據目前反編譯呼叫路徑採取的相容性保守措施，仍需實機 CA.exe 驗證長時間 idle／NAT 變更行為。

**伺服器傳送與 socket 錯誤（本專案實作，非協定）：** Bun 1.4.5 的 ICMP 拒絕（目的埠已關閉）以 `Error{code: "ECONNREFUSED", syscall: "recv"}` 經 `socket.error` 非同步回報，而且 **error 物件是 callback 的第一個參數**（不是 `(socket, error)`；以 `(socket, error)` 接收會得到 `undefined`，本專案已修正）。早期探測曾觀察到 `send` 同步丟出 `ECONNREFUSED`，本輪探測未重現，因此兩條路徑都處理。`sendDatagram` 對 `ECONNREFUSED`／`ECONNRESET` 立即重試一次；仍失敗計入 `sendFailures`，並繼續處理同房其他對端。socket error 計入 `socketErrors`，`lastErrorScope`（`send`／`socket`／`callback`）與 `lastErrorCode` 記錄最後一次錯誤的種類（不含位址或 payload）。`send` 回傳 `false` 計入 `sendRejected`。`relayedFrames` 與 `controlReplies` 只在實際送出後遞增。統計可由管理 API `/api/udp` 讀取。`unhandledFrames` 計入分派結束仍無處理者的 frame（非 relay、probe、ack、hole-punch 或 encapsulated relay）。啟動時若 `BNB_PUBLIC_IP` 為 loopback 或 `0.0.0.0`，會輸出 `[net]` 警告，因為 S2C 7／20／48／135 會把客戶端導向自身。`legacyRelayFrames` 只計入實際送出的 legacy `[dst_ip][dst_port]` 中繼；`relayRejectedFrames` 計入因寄件者未綁定到該 endpoint、不在同房或不擁有該角色／slot 而被拒的中繼 frame。`[u16 0x0001]` 開頭的 datagram 若寄件者即為同 endpoint 的已綁定、擁有該角色的成員，一律視為中繼而非 match-entry（`claimsBoundRelaySender`）；此防線只在寄件者端點已閒置逾時、可被清除的時間窗內改變結果（測試以移除防線驗證會失敗），未逾時時 match-entry 無法奪取他人端點。Bun 錯誤物件不含目的位址，因此無法依目的端點做死端點抑制（見 `server/docs/PROJECT_AUDIT.md`）。

**CA.exe 直接 peer 封包的接收語意（反編譯，`CUDPPeerManBase::sub_5EC943`，L444246）：** 首 byte 為 `0` 時，接收端讀取第二 byte 作為 peer 索引（`<= 12` 才處理，否則丟棄），**第三 byte 從未被讀取**；首 byte 為 `1` 時第二 byte 為 `sender_slot`（`<= 12`），其後的 payload 才交給上層。依反編譯，兩條路徑都是 `[旗標, 索引]` 的形狀（`sub_6974B0` 逐 byte 讀取）；`byte0 = 0` 只登記來源、不交付 payload，`byte0 = 1` 才剝除 2 bytes 後交付。兩個 outbound 序列化器 `sub_5EC195`／`sub_5EC1FF` 寫出 `[00, 00|01, slot]`，因此 CA.exe 自己的 hole-punch 並不依賴 `slot` 欄位識別對端；身份由來源位址經候選表比對取得（`sub_5EC595`）。**接收端以 byte1（0 或 1）選取 peer 表項，不讀 byte2 的目標 slot**；發送端把目標放在 byte2、byte1 為常數，兩者如何在 CA.exe 內部一致，未解（見 `server/docs/PROJECT_AUDIT.md` UDP C 節）。伺服器把第三 byte 當作目標 slot 做範圍驗證並回 keepalive ack，但不以它綁定來源（見上方 hole-punch 說明）；伺服器不發出 `[00, X]` 形式的封包。若某客戶端實際只送兩 byte，伺服器不會綁定，需實機驗證。

1. **NAT 與階級檢測探測（`MTUDPClient` -> `tcp_port + 1`）**：
   - **登入 NAT 探測**（目的 `loginPort + 1`）：線上位元組 `00 05`（wire `03 00 05 a6`），伺服器回傳 `00 02`（`sub_565CC6`，wire `03 00 02 b3`）。**送出端未定位**：`CLoginStage::sub_567B0F` 是 S2C 11 處理器，只設定狀態（vtable +152），不直接送出（2026-12-04 第十三輪核對）。
   - **階級/對戰 UDP 檢測**（`CCheckLadderRestrict::sub_55F708` `L314617` -> `gamePort + 1`）：探測線上位元組為 `00 05`（`sub_669020` 大端序寫入，第十三輪反編譯核對）。**客戶端接受的回覆為 `00 02`**：UDP 佇列分派 `sub_5B206F`（`L390641`，所屬類別未定）對來源 IP 等於伺服器 IP、來源埠等於 `gamePort + 1`、首 u16 為 2 的封包，將連線狀態由 1 改為 3；`sub_5B20BB` 於 10 秒（`0x2710` ms）內未達狀態 3 即進入錯誤路徑。伺服器 relay socket 對 `00 05` 回 `00 02`，與此一致。`05 00` 回聲目前無已找到的客戶端消費端（`sub_5B206F` 會丟棄非 `00 02` 的 UDP 封包；`CStage::sub_4B9743` 的 `u16 == 5` 檢查未找到可達的 UDP 呼叫路徑）。
2. **對戰進場同步與 P2P / 中繼（`CUDPPeerManBase` -> `gamePort + 1` / `0x406`）**：
   - **進場伺服同步（`CGameStage::sub_4ED400`, `L212739`）**：進入 `Stage 13` 後立即發出並每 `1000ms` 重送直到收到 `S2C 136`：
     `[u16 BE 1][u32 BE charSn][u16 BE roomIdx][u32 BE roomKey][...stats]`（`sub_669020`/`sub_669030` 大端序）-> 伺服器回傳 `[0x04]` 並推進 `S2C 135`/`136`/`137`，並精確核對 `roomIdx`、`roomKey`，以及 `charSn` 確實佔有該 Session 的房間 slot；只辨識 BE 標籤，避免 LE 標籤 `[0x01, 0x00]` 與 slot 0 的 P2P relay 混淆。
   - **直接 P2P / 同儕互傳（`sub_5EC943` / `sub_5ECA87`）**：
     - 僅接受 CA.exe 反編譯確認的三位元組格式 `[0x00, 0x00, slot]`（`sub_5EC195`）或 `[0x00, 0x01, slot]`（`sub_5EC1FF`），且最後一 byte 必須是有效房間 slot；兩個 client serializer 都明確傳送長度 `3`，最後一 byte 來自 `CUDPPeerClient+124`，該欄位由 `sub_5ECD63` 設為 peer index `n7`。伺服器不接受舊測試 shorthand `[0x00, slot]`。`sub_5EC943` 是 client 的反向接收路徑：它另行解析 `[0x01, slot, ...]` relay 並剝除兩 byte prefix；不能把該 reader 分支當成這兩個 outbound hole-punch serializer 的 wire layout。精確 `[0x00,0x05]` 保留給 NAT probe。**hole-punch 不綁定（本輪修正）**：三位元組 hole-punch 的第三 byte 是被打洞的目標 peer slot（`sub_5ECD63` 設定的 `n7`），不是寄件者。伺服器僅驗證格式與 slot 範圍後回 keepalive ack，並在來源已綁定 live Session 時更新其租約；未綁定來源不會因 hole-punch 建立 endpoint，已綁定的 Session 也不會因 hole-punch 遷移。舊版以 slot 認領 endpoint 的行為已移除，因為 slot 本身不足以證明身份。
     - `[u16 BE 1][charSn][roomIdx][roomKey]...` match-entry 的 tuple 不是秘密或認證 token，只能在 Session 尚未綁定時建立初始 endpoint；其後只接受完全相同的 `ip:port`；只有在綁定閒置達 `BNB_UDP_ENDPOINT_REBIND_IDLE_MS` 且來源為同一 IPv4 主機時，新 port 的正確 tuple 才會遷移（見下方 NAT port 遷移）。CA.exe 的公開 `roomKey`／CRC8 不作身份認證；正常跨局會在對局結束清除 endpoint，下一局可重新綁定。**NAT port 遷移（本專案實作，非協定）：** 已綁定的 Session 若其 UDP 活動閒置達 `BNB_UDP_ENDPOINT_REBIND_IDLE_MS`（預設 `10000`，`0` 停用），且新封包的來源與舊端點為**同一 IPv4 主機**，則可在 relay 發送者（同房間、唯一候選）或 match-entry（tuple 正確）的驗證後遷移到新 port；hole-punch 不遷移。遷移不會發生在活躍端點上，也不會因跨主機來源發生；候選有歧義時拒絕。CA.exe 客戶端是否會在沒有新 S2C 135 的情況下改用新位址未驗證，但伺服器的 relay 查找會改用新 port，因此經伺服器中繼的封包不再送往舊 port。
     - `[0x01, sender_slot, ...CSendPacketUDP]`：遊戲動作 UDP（`deg 0`，`CSendPacketUDP` 以 BE `u16` opcode `0..4` 開頭）。中繼端只在房間為 `PLAYING` 時轉送，並要求來源 endpoint map、Session 快取位址及 `sender_slot` 所有權一致；來源與目標的非空 slot `charSn` 都必須屬於該 Session 的本地角色清單（含合法 2P 角色）。每個目標 slot 也必須仍由同房間的有效 channel Session 佔有，且目標 Session 的 UDP endpoint map 精確匹配，避免 session 離房、角色 slot 失配或端點被回收後使用舊位址轉送。未綁定端點僅在來源 IP / slot 能唯一識別一個未綁定 Session 時才可首次綁定並轉送；若同 IP 有多個候選則拒絕，不以同 IP 單一 Session 限制合法多 Session。`sub_5EC943` 確認 `sender_slot <= 12` 後剝離前 2 位元組並交給（**索引上限 12 是客戶端 peer 表的邊界**：`CUDPPeerManBase::sub_5EC943(_DWORD *this, …)`（`CA.exe.c` L444244 起）的宣告為 `_DWORD *this`，其 peer 項位址寫為 `this + 34*n + 32`，且僅在 `n <= 12` 時呼叫 `sub_5EC595`；因 `this` 為 `_DWORD*`，實際步距為 136 bytes、偏移 128 bytes。因此可存取索引 0..12 共 13 項；房間實際最多 8 人，`S2C 113`／`createSlots` 皆為 8 格，S2C 135 的 endpoint 表為 10 格。伺服器因此只接受 `sender_slot < 8`（`ROOM_SLOT_COUNT`），8–12 不會被視為有效房間槽位，這是本專案的刻意限制，不是 CA.exe 規則。） `CGameStage::sub_4ECF93`。已發送 S2C 135 後如有 late bind，伺服器更新內部 relay endpoint，但不重送會完整初始化對局的 S2C 135；第一次 S2C 135 表格保留為該局快照，直到收到正常 slot leave 或對局結束。
     - `[0x04]`：伺服器 UDP 保活確認。CA.exe 中產生此封包的函式尚未定位（`sub_5ECA51` 只是把 `timeGetTime()` 寫入 `this+476`，與此無關）。
   - **Legacy `[u32 BE dst_ip][u32 BE dst_port][...inner]`（本專案相容功能，CA.exe 不產生）**：由 `BNB_UDP_LEGACY_IP_PORT_RELAY` 控制（預設 `false`；設為 `true` 才啟用，啟用時啟動警告）。目標端點必須是**同房 PLAYING 且已綁定的成員端點**（且該成員擁有 slot）；寄件者必須是已綁定的 Session，或同 IPv4 主機上唯一可綁定的未綁定 Session。其他目標一律丟棄並計入 `relayRejectedFrames`，不是開放反射器。
   - **伺服器中繼包裝（`CUDPPeer::sub_5EC374`, `L443861`，在 `C2S 149` / `S2C 125` 之後）**：
     - 在 `[0x00/0x01, ...]` 前面附加 8 位元組標頭：**`[u32 BE sender_char_sn][u32 BE dest_char_sn][...inner_payload]`**（`*(peer+80) = myCharSn`, `*(peer+84) = peerCharSn`）。中繼端要求來源 `ip:port` 與發送 Session 快取的 UDP 位址／埠都由 endpoint map 精確吻合、標頭的來源／目標 `charSn` 分別佔有其 Session 在同一房間的 slot、目標 Session 的 `udpIp:udpPort` 仍由 endpoint map 精確綁定，且房間仍為 `PLAYING`，才會轉發 relay；單靠可見的角色 SN 不會建立或接管端點綁定。舊式測試格式 `[u32 BE dst_ip][u32 BE dst_port]`（預設關閉，僅在 `BNB_UDP_LEGACY_IP_PORT_RELAY=true` 時接受；反編譯中的 `CUDPPeer::sub_5EC374` 只產生 8-byte charSn 標頭，因此此格式未經 CA.exe 證實，設為 `false` 即可停用）僅可由仍佔有同房間非空 slot 的來源 Session，轉送到仍佔有 slot、在 `PLAYING` 房間且 endpoint map 精確綁定的目標；已綁定來源須由 endpoint map 與 Session 快取位址精確吻合；未綁定來源只在同 IP 唯一真正未綁定候選（`udpIp`、`udpPort` 皆為 `null` 且 endpoint map 無對應）屬於該房間時接受，先將來源 `ip:port` 綁定該 Session，再依 endpoint map 與 Session 快取驗證後轉送；已綁定其他房間的 Session 不構成候選，多個未綁定候選仍拒絕猜測，避免任意來源埠持續借用其他 Session 的身分或限流額度。

---

## 4. Stage 狀態機與完整生命週期流程

### 4.1 Stage ID 對照表（`CMainWnd`, `L387881..388040`）
| Stage ID | 類別名稱 | 大小 | 用途 |
| :---: | :--- | :---: | :--- |
| `0` | `CTitleStage` | `0x114` | 開場標誌 / 啟動過場 |
| `1` | `CLoginStage` *(TW)* / `CLoginStageChina` *(CN)* | `0x1A34` / `0x9804` | 帳號密碼登入、自動登入與伺服器清單請求 |
| `3` | `CCreditStage` | `0xD14` | 製作團隊畫面（`S2C 7` 離開） |
| `10` | `CSelectServerStage` | `0x5674` | 伺服器 / 頻道選擇與重導向 |
| `11` | `CLobbyStage` / `CLobbyStageGuild` *(ch type 77)* | `0x69FC` / `0x6A6C` | 頻道大廳、房間清單、聊天、快速加入 |
| `12` | `CPrepareStage` / `CPrepareStageGuild` *(ch type 77)* | `0x8EE4` / `0x9018` | 一般待機室（準備、選圖、模式、配裝） |
| `13` | `CGameStage` | `0x12908` | 實際對戰中（TCP + P2P/中繼 UDP） |
| `14` | `CShopStageNew` | `0x1B9D8` | 現金商城、小屋衣櫃、轉蛋、魔力籃 |
| `17` | `CChattingStage` | `0x79C4` | 1:1 / 群組聊天室 |
| `18` | `CExchangeStage` | `0x41B8` | 玩家 1:1 道具 / Lucci 交易室 |
| `19` | `CPrepareStagePractice` | `0xB4E8` | 練習模式待機室（支援 AI 機器人） |
| `20` | `CUserMarketStage` *(台版停用；feat 28)* | `0x21858` | 跳蚤市場 / 拍賣場 |

### 4.1.1 房間 / 遊戲模式常數（`RoomMode` — `CGameStage::sub_4F8260`, `L221743..221828`）
| Mode ID | 名稱 (`ROOM_MODE`) | 元件 / 說明 |
| :---: | :--- | :--- |
| `0` | `NORMAL` | 一般對戰 / 經典爆爆王（含個人/隊伍賽） |
| `1` | `KART` | 跑跑競速模式 |
| `2` | `BULA` | `CBulaComponent` — 圈地佔領模式（`C2S 139/140 -> S2C 179/178`） |
| `3` | `EVENT_2004` | `CEvent2004Component` — 活動模式（`S2C 131`） |
| `4` | `RABBIT_CATCH` | `CRabbitCatchComponent` — 抓兔子模式（`S2C 155`） |
| `10` | `SURVIVAL` | `CSurvivalComponent` — 生存模式（`S2C 152/159`，`S2C 148` 格位 `+2B`） |
| `11` | `HEDGEHOG` | 刺蝟模式 |
| `12` | `CAPTAIN` | 隊長模式（同色首人為隊長，`S2C 148` 格位 `+u8, i32`） |
| `13` | `TIMEBOMB` | `CTimebombComponent` — 限時炸彈模式（`C2S 146 -> S2C 183`） |
| `14` | `STAGE_CLEAR` | `CStageClearComponent` — 怪物 / 合作過關（原生 `C2S 153` result layout；伺服器目前只在伺服器端 `finishReady` 驗證通過時才會 `S2C 148/153`，單靠客戶端結果 claim 不結算） |
| `15` | `PRACTICE` | `CPracticeComponent` — 練習模式（`Stage 19`, AI 難度 `1..31`） |

### 4.2 端對端連線流程說明

#### 流程 A：登入伺服器 -> 認證 -> 選擇伺服器 / 頻道（`sub_5D8B10` -> `CLoginStage` -> `CSelectServerStage`）
1. 客戶端連入登入伺服器主 TCP（`0x400`，讀取自 `multisvr.ssd` 或 `/addr`）。
2. **Server -> Client**：發送 `Connect` `deg 0` op `0`：`{ u8 op=0, u16 ver=22, u16 min_ver=22, u32 sock_key, deg0_str client_ip, u8 has_ext(=0) }`。驗證版本通過後客戶端將 **`recv_degree` 升為 `3`**。
3. **Client -> Server**：發送 **`C2S 2`**（`sub_5D8BD8`, `deg 2`）：`{ u8 count(1|2), count * [ enc_str(id, 0x11223344), enc_str(pw, 0x44332211) ], raw[16] hwid, u32 pcbang_tag }`。
4. **Server -> Client**：回傳 **`S2C 4`**（`sub_567400`, `deg 3`）：
   - `status = 0`（成功）-> `sub_566E08`（`u16 auth_flag!=0`, `u8 cnt`, `cnt * 16 角色欄位`, `6` 尾端位元組與 **`sub_5CC5C1` `u32 0`**）。
   - `status = 1`（密碼錯或未註冊）、`2`（`ErrLoginAlready` 重複登入 -> 客戶端送出 `C2S 10` 強制踢除前連線）、`4`（停權：`u8 type, u16 unbanMonth, u16 unbanDay`（UTC+8））。
   - **本專案的 C2S 10 server-side guard（本地政策，不是已證實官方規則）：** 只接受同一新登入 session 上、30 秒內的一次性待處理授權；執行前核對帳戶仍未停權且目前密碼 verifier 未變，先消耗授權再踢除對應帳戶的既有 sessions。授權只保存 account ID、主登入名稱、process-keyed HMAC 標記等必要狀態，不保存明文密碼或 password hash；過期、密碼變更／重設或新一輪憑證嘗試會使其失效。無效／過期授權回 `S2C 4` 登入失敗，不踢人。30 秒是本機安全期限，非已證實的 CA.exe／官方伺服器 timeout。
5. **Client -> Server**：於 `sub_566E08` 結尾立即發送 **`C2S 9`**（`{ u32 channel_crc }`），同時啟動 UDP NAT 探測。
6. **Server -> Client**：依序送出 **`S2C 10`**（`channel2_??.ssd` SmartStream，`chType = 10 | 18`）、**`S2C 12`**（`u16 cnt, cnt * u16 online`）、**`S2C 11`**（觸發轉換至 `Stage 10` `CSelectServerStage`）。
7. **Client -> Server**：選頻道送出 **`C2S 5`**（`{ u8 chType, u32 chIdx }`；CA.exe 將 `chType=18` 正規化為 `10`，`chIdx` 是相同正規化 type 內的 0-based ordinal）。
8. **Server -> Client**：回傳 **`S2C 7`**（`{ u8 status=3, u8 chType, u32 chIdx, u32 dest_ip, u16 dest_port }`）。

#### 流程 B：切換頻道與資源檢查（`sub_5A1E40` + `sub_5D893D`）
1. 客戶端關閉登入 TCP，改連至 `S2C 7`（或 `S2C 21`）指定的主頻道 TCP `(ip, port)`。
2. **Server -> Client**：發送 `Connect` `deg 0` op `0`，客戶端升級 `recv_degree = 3`。
3. **Client -> Server**：發送 **`C2S 6`**（`sub_5D893D` / `sub_5D8A3F`）或開機資源驗證 **`C2S 0`**（`sub_5A1E40`: `{ u32 dynimg_ver, u32 csysstr_ver, u32 multisvr_ver, u32 filterstr_ver }`）。
4. **Server -> Client**（回應 `C2S 0`）：依序送出 **`S2C 189`**（`fxdynimginfo.ssd`）、**`S2C 2`**（`csysstr.ssd`）、**`S2C 1`**（`multisvr.ssd`）、**`S2C 53`**（`filterstr.ssd`）— Hash 相符回傳 `0x00`，否則回傳 `0x01 || smart_stream`。
5. **Server -> Client**（回應 `C2S 6` 進入大廳）：送出 **`S2C 19`**（更新 `CUser`）、**`S2C 13`**（切換至 `Stage 11` `CLobbyStage`）、`S2C 207`, `S2C 194`, `S2C 263`, `S2C 261`, `S2C 250`, `S2C 256`, `S2C 20`, `S2C 248`, `S2C 82`。

#### 流程 C：開房 -> 開局 -> 對戰進行 -> 結算返回
1. 建立房間 **`C2S 75`** / 加入房間 **`C2S 76`** / 快速加入 **`C2S 81`** -> 伺服器送 **`S2C 82`/`79`/`80`/`81`** + **`S2C 102`**（`CSetPlayerPacket` + `CSlotAccessoryPacket`）-> 進入 `Stage 12`（或練習模式 `Stage 19`）。
2. 準備切換 **`C2S 86`**、更換地圖/模式 **`C2S 87`**、選色/開關格 **`C2S 88`/`90`**、道具同步 **`C2S 95`**、房主開始 **`C2S 93`**。
3. 伺服器廣播 **`S2C 112`** (`status=1`) + **`S2C 113`**（地圖路徑依 `Fx.idx` `0x719CAB30` 驗證；`room_key` 同時為 `Fx.idd` `sub_6731A0` + `CItemMan` LCG 道具表之種子）-> 進入 `Stage 13`（`CGameStage`）。
4. 客戶端載入地圖（`sub_4F5263`）並送出／重送 UDP `sub_4ED400`；精確的 BE match-entry 驗證成功後，伺服器更新該 Session 的初始 UDP endpoint 並標記載入。房間所有有效玩家載入完成時，伺服器一次廣播 **`S2C 135`**（秒數計時、`relayIp/Port`、10 格位 UDP 端點）、**`S2C 136`**（`u8 slot`，停止客戶端 `sub_4ED400` 輪詢並點亮格位）、**`S2C 137`** (`u8 0`)。若客戶端未及時送出同步，伺服器依 `BNB_MATCH_INIT_DELAY_MS`（預設 `250ms`）自動補發，避免卡在 `sub_4F5658`。CA.exe 的 S2C 135 handler `sub_4F2065` 會重設／建立對局與同儕狀態，因此它是完整初始化，不作為 endpoint 表即時 patch；S2C 135 發出後晚到的 UDP bind 不會觸發第二次 S2C 135。快照順序（`rooms.ts` `broadcastMatchReady`）：先建立快照（同時解析過期端點）→ 設 `matchInitialized = true` → 才釘住端點；全員 match-entry 綁定完成即觸發，不依計時器。
5. 雙方透過 **`UDP 0..4`** 與 TCP（`C2S 107..153`, `S2C 125..191`）進行即時對戰。`C2S 149` 的 server relay assignment 只對 playing room 內由發送 session 持有的格位，且 peer slot 是另一個已佔用 session 時回 `S2C 125`；own-slot、空／越界 peer 與非 channel session 忽略。UDP datagram 本身另由 relay endpoint ownership 與同房檢查授權，不能只靠 TCP assignment 封包取得轉送權。
6. 遊戲結束：伺服器廣播 **`S2C 148`**（畫面結算勝負與伺服器提供的獎勵欄位；可信對局才寫入勝敗／EXP／Lucci，受未驗證 `C2S 113 subType=4` 影響時保留畫面結果但獎勵 delta 為 `0` 且不寫勝敗或對戰歷史），再依 `matchReturnDelayMs` 發送 **`S2C 153`**（`type=3` 回 `Stage 19` 練習室，其餘回 `Stage 12` 待機室）。**本專案現行發獎政策**（`RoomManager.finalizeMatch`）：未受該未驗證 claim 影響時，win/draw/loss 分別固定給 `300/150/75` Lucci 與 `200/100/50` EXP；這些是伺服器實作常數，不是 wire 規則。CA.exe `sub_455957` 解析 S2C 148 的 delta 欄位，但客戶端解析路徑不能證明官方伺服器的發獎公式；目前沒有足以確認上述數值為官方規則的證據。

   **測試涵蓋範圍**：`server/tests/protocol.test.ts` 的 S2C 148 builder fixture 用指定的非零數值驗證序列化欄位；`server/tests/e2e.test.ts` 驗證受未驗證死亡 claim 影響時，畫面 outcome 保留、delta 歸零且資料不結算。這些測試未驗證真實 CA.exe，也未找到對可信一般對局正向勝／平／負發獎數值的端到端斷言；因此 builder fixture 不能作為獎勵政策或官方規則的證據。

#### 流程 D：現金商城（`CShopStageNew`）
1. 大廳或待機室點擊商城發送 **`C2S 13`** / **`C2S 37`**（或單服模式 `C2S 316`）-> 伺服器回傳 **`S2C 48`**（或 `S2C 261(1)`）-> 進入 `Stage 14`。
2. 獨立商城模式下，客戶端連線 `0x403` Shop TCP，收到 **`Base 0` 問候**（含尾端 `u8 11`）後送出 **`C2S 38`** 與 **`C2S 318`**。
3. 進入後驗證目錄（`C2S 276, 278, 281`）與購買（`C2S 270`, `S2C 199/204`）；離開時，獨立商城依 `sub_5363A0` 關閉 Shop TCP 並在主頻道送 **`C2S 273(op=1, exitFlag=1)` + `C2S 73` + `C2S 98(0)`**（單服模式則送 **`C2S 317`**），收到 **`S2C 99`** 後依目標發送 **`C2S 78`**（回大廳）或 **`C2S 82`**（回待機室）。

   **本專案 server-side 授權政策（不是已證實的官方規則）：** 專用 Shop role 的 `C2S 38` 需要有效、用途與來源 IP 綁定的 Shop token；channel role 的 token=0 in-place 路徑只允許已登入、具有 active character 且位於 Lobby／Prepare／Prepare Practice 的 session。`C2S 316` 僅在 `singleServerShopMode` 開啟時接受。持久商城／角色設定 mutation（含 `C2S 103` 角色型態同步、`C2S 270/279/288` 交易及 `C2S 310` 過期格位清理）共用 stage／role gate：專用 Shop 必須處於 Shop stage 且 `inShop`；channel 的 ShopOrPri 相容路徑仍接受 Lobby／Prepare／Prepare Practice，Game stage 與 login role 拒絕。因此這項相容政策不保證每個 channel 交易都先發生 `C2S 38`。

---

## 5. 完整 S2C（Server -> Client）封包目錄

除 **`Connect 0`**（前 1 位元組 `u8`）與 **UDP**（`u16 BE`, `deg 0`）外，TCP `Base` 封包開頭皆為 `u16 BE` opcode。

圖例：`u8/u16/u32/u64`（`deg 1..3` 帶遮罩之大端序整數）、`f64`（8B LE IEEE 754）、`str`（CP950 字串）、`raw[N]`（CA generic `ReadBuffer`/`WriteBuffer`：`deg 1..3` 按 4/2/1-byte chunks 遮罩、`deg 0` 原樣）、`wire[N]`（已編碼 bytes 原樣 passthrough；TypeScript `.raw()`）、`smart`（`CISmartStream`）、`feat(X)` = 受 `sub_5CEA88(X)` 控制。

### 5.1 連線問候 / 型別化 / 握手 S2C
| Op | 處理函式 | 條件 / 閘門 | 精確欄位順序（Wire Layout） |
| :---: | :--- | :--- | :--- |
| **`Connect 0` / `Base 0`** | `sub_5D8B10` / `sub_5AC731` / `sub_52A23C` | 所有 TCP 連線問候（`deg 0`） | Primary（`Connect 0`）：`u8 op=0`, `u16 ver(=22)`, `u16 min_ver(=22)`, `u32 sock_key`, `str client_ip`, `u8 has_ext` *(若為 `0` 結束；若 `1` 接 `u8, str notice, u32 dynimg_ver, [CN: 3*u8], u8 patch_req, [feat 5: u16]`)*. GuildIcon（`Base 0`）：`u16 op=0, u16 ver(=22), u16 min_ver(=22), u32 sock_key, str client_ip`. Dedicated Shop（`Base 0`, `sub_52A23C`）：`u16 op=0, u16 ver(=22), u16 min_ver(=22), u32 sock_key, str client_ip, u8 11` |
| **`1`** | `sub_5D7E8E` | 重連資源同步 (`sub_5A1E40`) | `u8 has_data`，若 `!=0`：`smart` -> 儲存 `multisvr.ssd` |
| **`2`** | `sub_5D00B9` | 重連資源同步 (`sub_5A1E40`) | `u8 has_data`，若 `!=0`：`smart` -> 載入 `csysstr.ssd`（`CStringMan` 系統UI字串） |
| **`53`** | `sub_5C8BE3` | 重連資源同步 (`sub_5A1E40`) | `u8 has_data`，若 `!=0`：`smart` -> 載入 `filterstr.ssd`（`CCurseFilter` 過濾詞庫） |
| **`70`** | `PUserInfoResult::sub_4368BF` | 全域型別分派（`dword_92E708`，**LE raw 整數** + `str`） | `u32LE ok`; 若 `ok!=0`: `u32LE isSelf`, `[if isSelf==1: u8 unk32]`, `str real_name(+68)`, `u8 gender(+140)`, `str intro(+428)`, `str comment(+404)`, `u8 profile_public(+400)`, `u32LE wins, draws, losses, exp, nextExp`, `u8 level`, `u32LE channelIdx(+344), str ch_name(+348), u16LE room_idx(+372), str room_name(+376)`, `u32LE ladder_win_points(+180), u8 ladder_grade(+184), u32LE[7]`, **`10 * [u32LE, u8, u32LE]`** *(feat 9=true)*, `u32LE wins, u32LE losses, str extra, u16LE extra`, `str char_id(+44), str nick(+92), str guild_name(+116)`, `u32LE[4], u8`, `5 * u32LE` (`has_record_stats` 等), `u32LE guild_id(+40)`, `u32LE has_couple`, 若 `!=0`: `u8 ring_level, str partner_char_id, u32LE couple_days, str couple_bio(+500), str couple_msg(+560)`。跨設定頻道的唯讀查詢由本專案回填目標的頻道名稱與 `C2S 5` 同型別序號；映射不唯一時名稱留空、索引用 `0` placeholder，不推測歸屬。這是本專案虛擬頻道映射，不是已驗證的官方服務端規則。 |
| **`183`** | `PTimebombServer::sub_4379BA` | 全域型別分派（`dword_92E708`，**LE raw**） | `u32LE sub_type`，若 `sub_type in {2, 3}`：`u32LE holder_slot`（必填） |
| **`189`** | `sub_49E093` | 重連 & `CStage` | `u8 has_data`，若 `!=0`：`smart` -> 儲存 `fxdynimginfo.ssd` |

### 5.2 登入與選服階段（`CLoginStage`, `CLoginStageChina`, `CSelectServerStage`, `CCreditStage`）
| Op | 階段 / 處理函式 | 精確欄位順序（Wire Layout） |
| :---: | :--- | :--- |
| **`4`** | `CLoginStage::sub_567400` *(TW)* | `u8 err`（`0`=OK, `1`=未註冊/密碼錯, `2`=`ErrLoginAlready` 原生觸發 `C2S 10`, `3`=相容舊測試重複登入碼, `4`=停權, `5`=CN註冊, `6`=Unknown）; 若 `err==0`: `sub_566E08` -> `u16 auth_flag`, `u8 cnt` (`1\|2`), `cnt * [ u32 perm0, u32 perm1, u32 perm2, u32 char_sn, str id, u8 g, u32 nonzero_slot_key, str nick, u32 vip_hours, u8 premium_flag, u16 level, u8 grade, u8 nexclub_notice_flag, u8 unk, u32 dyn400, u16 dyn_tail ]`, `u8 f1, u8 f2, u8 f3, u8 f4, u16 f5, u8 f6`, **`sub_5D9F00`** *(feat 9=true: `sub_5CC5C1` -> `u32 qcnt`, `qcnt * [u32 id, u16 grp, u8 st, str desc, u8 flg]`)*; 若 `err==4`: `u8 type, u16 unbanMonth, u16 unbanDay`（UTC+8 月/日）; 若 `err==5`: `u8 len, len * u8` |
| **`5`** | `CLoginStage::sub_566975` | `u8 code` (`0`=可用, `1`=AlreadyId, `2`=InCheckingId) |
| **`6`** | `CLoginStage::sub_5690F0` | *(僅日本 `region&2` 使用)* `u8 status` |
| **`7`** | `CSelectServerStage::sub_56C0C8` / `CCreditStage` | `CCreditStage`: 結束畫面。`CSelectServerStage`: `u8 status` (`0,2,4,5,11` 失敗返回), `u8 ch_flag`, `u32 srv_key`, `u32 dest_ip`, `u16 dest_port` |
| **`11`** | `CLoginStage::sub_567B0F` | `str group_name`, `u16 a, u16 b, u16 c`, `u8 ext_type` *(feat 17=true: `1`->`str, str`; `2`->`u16`)*, `u16 srv_cnt`, `srv_cnt * [ u8 idx, u8 status, str name ]`, `u16 tail` |
| **`12`** | `CLoginStage::sub_565E9A` / `CSelectServerStage::sub_56AB92` | `u16 srv_cnt`, `srv_cnt * [ u16 population ]` |
| **`15`** | `CSelectServerStage::sub_56C786` | `GuildUserOnly` 警告對話框 (`0` bytes) |
| **`40..46`** | `CLoginStageChina` / `CEKey` | *(僅中國區使用，台版不用)* `40`: `sub_5643A0`; `41..43`: `CEKey`; `44..46`: `sub_562D42/2F8E/3359` |
| **`52`** | `CSelectServerStage::sub_4B9D05` | `u32 v1, u32 v2` (`sub_5ED3F2`) |
| **`59`** | `CLoginStage::sub_565F02` | `u8 code, str msg` |
| **`61`** | `CLoginStage::sub_567CCD` | **找回密碼結果**：`u8 status`（`0`=OK -> `str username, str password`；`1`=`NCNotExistUser`, `2`=`NCPWNotMatch`, `7`=`NCFailed`）。本專案成功回傳 32 字元 hex 臨時密碼；欄位布局相同，長度是本地政策。反編譯尚未證明 CA.exe 的復原欄位/UI 長度上限，也沒有實機互通證據，因此不能確認原生 UI 一定接受 32 字元。 |
| **`62`** | `CCheckSSNDlg` (`sub_4944F3` -> `sub_494079`) | `u8 err` (`0` = 身分證驗證通過；非零顯示 `ErrorCheckSSN`) |

### 5.3 `CStage` 全域處理器與 5 大全域元件分派器
下列 Opcode 於登入後**所有階段**皆有效（`CStage::sub_4BDBF5`, `L170958..171349`）：

| Op | 處理函式 | 精確欄位順序（Wire Layout） |
| :---: | :--- | :--- |
| **`0`** | `vtable[+180]` | Stage 鉤子 (`CStage` / `CGameStage` 預設無動作) |
| **`9`** | `sub_4B8D42` | `u32 file_offset`（回應 `C2S 8` 當機紀錄分塊上傳累計位移） |
| **`10`** | `sub_5D42CF` | `sub_5D3E91`（`u8 has_data`, 若 `!=0`: `smart` -> 更新 `channel2_??.ssd`） |
| **`12`** | `sub_5D4139` | `u16 cnt`, `cnt * [ u16 pop ]` |
| **`13`** | `vtable[+192]` (`CStage::sub_4B96B1`) | 切換進入大廳 `CLobbyStage (11)`：`[feat 22: u8 flag]`（台版固定帶 `0`）-> `sub_5AAA5C(11)` |
| **`33`** | `vtable[+228]` (`CGuildIconSocket`) | 公會徽章 `.i16` 原始資料 (`sub_59D0D4`)：`u32 guild_id, u16 icon_ver, u32 size, raw[size]`。客戶端比較：`ver > 快取` 時先送 C2S 28（`sub_59B5A2`）再寫入資料；`ver < 快取` 標記為 0；相等直接寫入（第十六輪）。**讀寬已證實（第三十六回合）**：`CStage::sub_4B8D5F` 依序讀 `u32`（`sub_697580`）、`u16`（`sub_697510`）、`u32` size、`raw[size]`（`sub_697640`），與 `buildS2C33GuildIconData` 一致。 |
| **`14`** | `vtable[+200]` | 心跳 Ping 回應（`u32 timestamp` 或 `0` bytes）。**處理端未定位**：CA.exe 中 `case 14` 僅見於 `sub_538B12`（S2C 204 的結果碼 `WrongCouponNo` 分支，非 opcode 分派）；以 vtable 位址查證前不得視為已核對。第十五輪：`CSessionStage::sub_4B7DF2` 與 `CChatStage::sub_4B0A63` 的分派未見 14；vtable `+200` 為多物件共用的通用虛擬呼叫，仍未對應到具體處理端 |
| **`16`** | `sub_4BB82A` | 進入現金商城 (`sub_5AAA5C(14)`)：`u8 local_slot, u8 level, u32 wp, u32 lucci, u32 fxstock_crc, u32 stringtable_crc, u32 packagemap_crc, str shop_notice`, `s32 emblem_cnt, emblem_cnt * [ u8 slot_idx, u32 emblem_id, str text ]` *(台版 `feat 23=0` 不寫尾端 `u8 has_qmark`)* |
| **`17`** | `sub_4B96E5` | 強制返回登入 / 關閉連線 (`0` bytes) |
| **`18`** | `L171223` + `vtable[+196]` | 保活 Pong 回應（回應 `C2S 14`）：`u32 time_lo, u32 seq` |
| **`19`** | `vtable[+220]` (`sub_5ED779`) | 完整 `CUserDynamicInfo` 角色資料更新：`u8 cnt`, `cnt * [ u16 level, u8 grade, u32 wp, u8 rank_sub(<7), u8 valid, u32 lucci, u32 vip_hours, u8 premium_flag, u32 perm0, u8 char_type(12=隨機), u16 extra_slots, u8 extra_bags, u8 qmark_flag, str nick, u8 0, u8 0 ]` |
| **`20`** | `sub_4B9D2B` -> `sub_49F113` | 公會徽章伺服器位址清單（最多 10 筆）：`u8 cnt, cnt * [ u32 ip_net_order, u16 port ]` *(由 `sub_69B020` 直接寫入 `sin_addr`)* |
| **`22`** | `vtable[+212]` (`sub_4BB98F`) | 密語 / 廣播結果：`u8 kind`；`kind==0` 讀 `str msg`；`kind==1` 讀 `u32`（顯示 `AlertLosingChannelConnection_Ladder` 斷線警示），**不讀字串**；其他值不讀欄位（第十三輪第三回合續，依反編譯 `sub_4BB98F` 分支更正） |
| **`32`** | `vtable[+224]` (`sub_4BBAE1`) | `u8 code` (`0`->`str msg`) |
| **`34`** | `sub_46C2AD` -> `sub_46BBB1` | 帳號 / 密碼 / 註冊結果碼：`u8 code` (`0..7`) |
| **`50`** | `sub_4A27CB` | 權限位元表：重複 `[ u32 perm_id, 15 * u8 flags ]` 直到結尾（與 `S2C 4` / `S2C 19` 的 `perm_id` 對應，GM 預設配置 `perm_id=1`、全 `15` 個 `1` 位元組） |
| **`55`** | — | — | **未證實，不列為封包**：`S2C_OP` 無此編號；反編譯 `sub_72D240` 分派中未找到對應分支；原引用 `L171347` 不屬分派（見 OPEN_ITEMS 12.5）。 |
| **`60`** | `sub_5D9F0B` -> `sub_5C578E` | `u32 cnt`, `cnt * [ u32 id, str val ]` |
| **`63`** | `sub_5B2B2D` -> `sub_598BEC` | `u16 cnt`, `cnt * [ u32 id, u8 item_type, str name_or_fx, u32 param_a, u32 param_b, u32 param_c, str desc, u16 price_flag, u8 sub_val, (feat 28!=0: u8 feat28) ]` *(台版 `feat 28=0`)* |
| **`65`** | `sub_4B976C` -> `sub_4A03EB` -> `sub_49F066` | 公會徽章版本資訊：`u32 guild_id, str name, u16 ver` *(若版本與本地快取不符，自動觸發 `C2S 27` 或 `C2S 28`)* |
| **`66`** | `sub_4A51B5` | 好友 / 公會成員分頁名單 (`CLobbyStage` `LB_Bt_Guild`，每頁上限 11 筆)：`u16 page_offset, u8 cnt`, `cnt * UserSimpleInfo(sub_4A4FBD)` |
| **`69`** | `sub_4A5114` | 全部線上玩家分頁名單 (`CLobbyStage` `LB_Bt_All`，每頁上限 11 筆)：`u16 page_offset, u8 cnt`, `cnt * UserSimpleInfo(sub_4A4FBD)` |
| **`75`** | `sub_4B94A6` | 觸發 `CUser` 刷新（`u32 cnt, cnt*[u32, str]`，並送 `C2S 9` & `83`） |
| **`76`** | `sub_4B945F` | `u32 check_val`（驗證 `channel2_??.ssd` 版本同步）；**版本相符時**再讀 `u8 flag`（`sub_5D3E91`），flag≠0 才讀 SmartStream。`buildS2C76ChannelVersionCheck(v, matchedFlag?)`：不傳 flag = 不相符路徑（僅 u32）；`flag=0` = 相符路徑（u32 + u8 0）；`flag≠0` 後接 `smartStream(smartBlob)`（`u32 len` + bytes，與其他 S2C SmartStream 相同編碼）；builder 於未提供 `smartBlob` 時拒絕（`RangeError`）。生產端不送出（觸發未證實）。由 `server/tests/s2c-76.test.ts` 守門 |
| **`78`** | `sub_4B990D` -> `sub_5935DC` | `u32 cnt`, `cnt * [ u8 flag, u32 val, str name ]` |
| **`89`** | `sub_4B992F` | `u8 local_slot, u32 vip_hours` (`sub_5ED327`) |
| **`99`** | `sub_4B9D81` | `u16 code`（`11` -> 觸發 `C2S 78` 離開房間/程式） |
| **`122`** | `sub_4BB3AE` | 管理員 / 系統廣播：`u8 mode, u32 id, str text` |
| **`123`** | `sub_4B956B` | `u8 cnt`, `cnt * [ u8 slot, u8 val ]` |
| **`185`** | `vtable[+296]` (`sub_4BC508`) | 帳號/發言限制通知：`u16 restrict_type, u8 days`（`days=0` -> `UserRestrictEternal%d`，非 0 -> `UserRestrict%d`） |
| **`186`** | `sub_4B93FD` | 權限 ID 同步 (`sub_5ED36F`)：`u32 perm_a, u32 perm_b` |
| **`188`** | `sub_4B9DAB` -> `sub_5953FE` | 道具狀態更新表：`u8 player_cnt`, `player_cnt * [ u32 item_cnt, item_cnt * InventoryItem(sub_594ECF) ]` | 第十四輪已核對：`sub_6974B0`（u8）、`sub_697580`（u32）與 builder 一致，版型定論相符。
| **`189`** | `sub_49E093` | 動態圖片表：`u8 has_data`，若 `!=0`：`smart` -> 寫入 `fxdynimginfo.ssd` |
| **`193`** | `sub_4B95B0` -> `sub_593FF6` | 商城目錄同步：`smart` -> `fxstock.ini`（每筆依 `sub_588ED2` 為 `u32 sn, u8 kind, str name, u16 tab, u16 subtab, u32 item_id, u32 qty_or_days, str desc, u32 lucci, u32 cash, u16 +176, u8 pay_type, u16*3, u32 stock_flag, u8 +248, u8 +260, u32 +272, u16 +284, u32 sale_flags(+296)`） |
| **`194`** | `sub_4B963E` -> `sub_595272` | 道具欄同步：`u8 player_cnt`, `player_cnt * [ u32 item_cnt, item_cnt * InventoryItem(sub_594ECF) ]` |
| **`196`** | `sub_4B9649` -> `sub_597040` | 角色 / 裝備同步表：`u8 player_cnt`, `player_cnt * 8 * [ u32 item_id, str label ]` |
| **`197`** | `sub_4B9654` -> `sub_598BEC` | 同 `S2C 63`（預設道具範本表 `CUserItemMan` `dword_929C70`，須於 `194`/`193`/`263` **之前**下發，否則客戶端背包/商城圖示查表為空） |
| **`198,199,201,202,212,224,262`** | `sub_549E03` (全域商城/衣櫃/我的頁面 UI) | **`198`** (`sub_546BE3`): `u32 new_cash, u8 status`；伺服器將持久 Cash 限制在可傳輸的 `u32` 範圍（`0..4,294,967,295`），這是 wire-width 邊界，不宣稱為 CA.exe 的遊戲經濟上限；**`199`** (`sub_5493D8`): `sub_58EBFE` (`u8 err`: `0/2/22` 附帶 `raw[8] ole_date`、`4`=`str`、`11/16/19`=`u32`); **`201`** (`sub_58C8EA`): `u8 flag, u32 key1, u32 key2`; **`202`** (`sub_547038`): `u8 status`（`2`->`u32 id, u32 val`）; **`212`** (`sub_546D3F`): `u8 st` (`0`->`str item_name, u32 item_id, u32 unk, u32 lucci_gained` — 供 `sub_583E41` 比對 `CInvenItem+0`); **`224`** (`sub_546C6B`): `u8 flag` (`1`->`u32 fxstock_ver, u32 strtable_ver, u32 pkgmap_ver, str intro, s32 emblem_cnt, emblem_cnt*[u8 slot, u32 id, str text]`，台版 `feat 23=0` 不寫 `u8`); **`262`** (`sub_54466F`): `u32 cnt, cnt*[u8 slot, u32 val, str name]` 第十三輪第三回合續更正：`sub_549E03` 只是分派器（`u16 op` 經 `sub_697510`）。`202` 的處理端為 `sub_547038`：`u8 kind`，`kind==2` 讀 `u32, u32`，其餘不讀欄位。`262` 的處理端為 `sub_54466F` → `sub_5935DC`，格式與 `78` 相同：`u32 cnt, cnt*[u8, u32, str]`。 |
| **`200`** | `sub_4B95F7` -> `sub_594136` | 字串表覆蓋更新：`smart` -> `stringtable.ini` |
| **`203`** | `sub_4B965F` -> `sub_5954D2` | 道具/禮物增量通知：`u8 p_cnt`, `p_cnt * [ u8 item_cnt, item_cnt * (u8 kind(200..204), u32 item_id, u32 qty, u8 is_recv, u16 extra, str s1, str s2) ]` |
| **`205`** | `sub_4E0131`（解析 `sub_4DFE20`） | 動態地圖表：`smart[ u16 cnt, cnt * record ]`，record＝`u32 id, u8 cat(+4), str name(+8), str name(+80), u8 state(+152), u8 sub(+153), str theme(+156, 圖路徑 "Theme/"+theme), str(+180), u8(+204), u8(+205), u32 rgb(+208), u8 gate(+212), u8(+213), u8 key(+214), u32(+216), u8(+220), u32(+224)`。篩選 `cat == this+18`；可選狀態 1/5/6/7。伺服器回覆 C2S 282。（+228/+232 不由 wire 寫入） |
| **`206`** | `sub_5180A6` | StageClear / 怪物腳本：`smart[ u16 cnt, cnt * (u32 id, u32 a, u32 b, str script) ]` |
| **`207`** | `sub_4BCABF` | 頻道 / 模式資訊：`u8 ch_mode, u32 dynmap_version, u8 b, u16 c, u32 d, u8 cnt, cnt * u8`。`dynmap_version` 存入 `this+8`（`sub_4E0207`），立即觸發 `fxdynmapinfo.ssd` 載入；須等於 S2C 205 SmartStream 之 `smartStreamVersion`，否則客戶端拒用並送 C2S 282 |
| **`210`** | `sub_4B966A` -> `sub_59426D` | 禮包對照表更新：`smart` -> `packagemap.ini` |
| **`211`** | `sub_4B987B` -> `sub_55D805` | 全階段即時 Lucci 增量與倉庫同步：`2 * [ u32 lucci, u8 cnt, cnt * [ u32 sn2, raw[16] ] ]`（實機套用 `newLucci - oldLucci` 差值） |
| **`213`** | `vtable[+240]` (`sub_4BC337`) | Nexon Club ID 變更：`u8 ok, u8 local_slot, if ok!=0: str nxclub_id` (`NXClubHasChanged` / `ErrInChangeNXClub`) |
| **`220`** | `sub_544049 / 5447F0` | 個人資料/公會子頁面目標角色外觀：`sub_49D0A6` (`u8 equip_cnt, equip_cnt*[u8 part_slot, u16 item_id], u16 effect_id, u8 char_type, u16 cnt1, u16 cnt2`) |
| **`221`** | `sub_53E0E5` | **`CCoupleWnd` 情侶伴侶外觀與戰績**：`sub_49D0A6` + `u32 wins, u32 losses` |
| **`222`** | `sub_53EC90` | **`CCoupleWnd` 伴侶情侶留言**：`str couple_msg` |
| **`224`** | `sub_4B9918` | 轉交 `sub_549E03`（見上方 `198..262`） |
| **`232`** | `vtable[+248]` (`sub_4B9423`) | 權限 ID 同步 (`sub_5ED36F`)：`u32 perm_a, u32 perm_b` |
| **`235`** | `sub_4B9D05` | `ReceivePremium` 道具狀態回送 (`sub_5ED3F2`)：`u32 local_slot, u32 value`（回應 `C2S 74`）。欄位／解析可由 CA.exe 確認；本專案不把 client claim 當作帳號 premium entitlement。 |
| **`237`** | `sub_4BA3ED` | `u16 cnt`, `cnt * [ u16 a, u16 b, u16 c, u16 d ]` |
| **`240`** | `sub_4A522B` | 大廳 Top-3 線上玩家列：`u8 cnt(<=3)`, `cnt * UserSimpleInfo(sub_4A4FBD)` |
| **`242..245`** | `sub_5E3AC9` -> `sub_484668` (紙條 / 簡訊) | `242`: `sub_4838E8` (`u8 code` `10..17`); `243`: `sub_484465` (`u8=15, u8 cnt, cnt * [u32 id, str from, str msg, u16 mo, u16 d, u16 h, u16 m(TW UTC+8), u8 read]`); `244`: `u8 ok` (`sub_47F653` 單封刪除回應並觸發 `C2S 298`); `245`: `u8 ok` (`sub_47F66A` 全部刪除回應並觸發 `C2S 298`) |
| **`246`** | `sub_5E3AC9` -> `sub_5E369D` | `u8 flag` |
| **`248`** | `sub_4B9DB6` & `sub_552332` -> `sub_5C649C` | **任務日誌同步 (`CUserQuestLogMan`)**：`u8 local_slot, u32 active_quest_id, s32 cnt, cnt * raw[28]` (`u32LE quest_id, u32LE[6] log1..log6`, 須按 `quest_id` 遞增排序) |
| **`250..254`** | 情侶 / 愛侶系統 (`dword_929D88`) | `250` (`sub_5BBF91`): `u8 cnt, cnt * [ u8 status, (if!=0: u8 ring_level, str partner_char_id), [feat 30: u16 days, if!=0: str ext] ]`; `251` (`sub_5BAA90`): `u8 slot, str char_id, str msg, u8 flag`; `252` (`sub_5BBD3E`): `u8 slot, u8 code(4=無此ID,5=不可求婚自己,6/8=離線,7=對方已有情侶,9=需戒指,10=已婚,11=拒絕,12=成功,13=錯誤), str char_id, str nick, [if code==12: u8 ring_level]`; `253` (`sub_5BBAA7`，第十三輪第三回合續補上處理端): `u8 slot, u8 code, str`（`code==2` 時設定該 slot 狀態並呼叫 `sub_5BA1CC`）; `254` (`sub_5BC155`): `u8 slot` |
| **`256`** | `sub_4B96F3` -> `sub_4A527F` | 單機本地玩家 / 公會刷新：對每個本地玩家 `(0..player_cnt-1)` 寫出 `u8 present`，若 `!=0` 接 `UserSimpleInfo(sub_4A4FBD), u32 val, u8 flag`（迴圈外無尾端欄位） |
| **`257..259`** | `sub_5C279C` *(台版 feat 22=true!)* | `257` (`sub_5C23DB`): `u8 ok` (`!=0`: `u32 id, str s, smart, u32 c_p1, (c_p1-1)*[2*u32]`); `258` (`sub_5C261E`): `u32 cnt, cnt*[3*u32, str]`; `259` (`sub_5C0289`): `u32 cnt, cnt*[u32, u32]` (轉蛋 / 魔力籃) |
| **`260`** | `u8 arg` -> `vtable[+300](arg)` | Stage 狀態切換回應 (`arg`) |
| **`265`** | `sub_4BB408` | 回顯 `C2S 320`：`u32 a, str s, u32 b` |
| **`268`** | `sub_4B9E20` -> `sub_5832DB` | `CCouponSlotList` 道具券清單更新：`u8 cnt`, `cnt * [ u32 subcnt, subcnt * [u32 sn, u32 id, u32 val] ]` |
| **`269`** | `sub_4BC642` | `u8 flag`（若 `!= 0` 切換至 Stage `20`） |
| **`281`** | `sub_4B8F3F` | 觸發客戶端回送 `C2S 332` (`u32`；伺服器只記錄) |
| **`282`** | `sub_4BAD83` | Wire：`u16 cnt, cnt * u32 value, u32 echo_value`；客戶端將 count/value/echo 讀入 `char` 並寫入 integrity-state 表 |
| **`283`** | `sub_4BDA18` | Wire：`u16 cnt, cnt * u32 offset, cnt * u32 value, u32 echo_value`；客戶端將 count/offset/value/echo 讀入 `char`，以 offset/value 更新本機 integrity accumulator |
| **`284`** | `sub_4BAE58` | 從客戶端先前保存的 echo value 觸發回送 `C2S 333` (`u32`；伺服器只記錄) |
| **`289`** | `sub_55F830` *(台版 feat 32=false)* | `u8 mode` (`0, 1, 2`) |

`282/283` 的列寬是 wire layout；反編譯 handler 會把相關欄位縮窄為 `char`，`283` 的第一組值作為 accumulator byte offset、第二組值作為 byte value。伺服器管理台使用有界的低位元組樣本，不是已驗證的 CA.exe integrity challenge。`C2S 332/333` 在本伺服器目前只被記錄，沒有預期值比對或外掛判定；此解析仍未經 CA.exe 實機互通驗證。

### 5.4 `CChatStage`, `CSessionStage`, `CChattingStage`, `CLobbyStage`/`Guild`, `CPrepareStage`/`Guild`/`Practice`
| Op | 階段 | 處理函式 | 精確欄位順序（Wire Layout） |
| :---: | :--- | :--- | :--- |
| **`7`** | `Session`/`Lobby`/`Exchange`/`Chatting` | `sub_4B7B3E` / `sub_4C55BA` / `sub_4B3BF9` | 頻道 / 模式切換：`u8 ok`（`!=0` -> `u8 ch_flag, u32 srv_key, u32 ip, u16 port`；Lobby `7` 會重新連線並送 `C2S 6`） |
| **`15`** | `CLobbyStage` | `sub_4C5DE7` | 公會 / 大廳限制提示 (`0` bytes) |
| **`21`** | `CChatStage` / `Session` / `CGameStage` | `sub_4B070C` / `sub_4B719E` / `sub_4F4D49` | 聊天訊息：`str text`（格式需含 `"nick : msg"` 供 `sub_4B070C` / `sub_4F45E8` 解析發訊人與對話氣泡；若開頭為 `"//"` 且仍有資料：`str real_text`）、`u8 flag` |
| **`23`** | `CChatStage` | `sub_4A8727` | 密語訊息：`str text`（`sub_5D1E14` 會以 `, :\t\n` 剖析 20B 內發訊人） |
| **`24`** | `CChatStage` | `sub_4AE106` | 密語失敗：`u8 err_code`（`0` -> `str target_nick` `"NotInSameChannel"`） |
| **`25`** | `CLobbyStage` | `sub_4C7D37` | 收到房間邀請：`u16 room_idx, u32 room_sn, str from_nick` + *(僅交易所頻道 `sub_59DBD9()==128` 讀 `u8 invite_kind (0=交換, 1=一般)`)* + `str pw_or_msg` *(無條件寫入)* + *(僅 `sub_59DBD9()==128` 讀 `u8 ch_idx`)* -> 接受交換後送 `C2S 76` |
| **`26`** | `CChatStage` | `sub_4AC937` | 公告 / 橫幅文字：`str text_or_key, u8 flag` |
| **`27`** | `CChatStage` | `sub_4AC9BE` | `u8 code` (`21`=eventGoldFlag, 其他=eventCoupon), `str text` |
| **`28`** | `CChatStage` | `sub_4AA81D` | `str msg` |
| **`29`** | `CLobbyStage` | `sub_4C5EB3` | `CEventNoticeDlg`：`str title, str text, u16 unk, 8 * u16 item_ids` |
| **`31`** | `CChatStage` | `sub_4AE20E` | `u16 cnt`, `cnt * str` |
| **`48`** | `Session`/`Lobby`/`Prepare` | `sub_4B71A3` / `sub_4B9CED` -> `sub_529E8D` | 獨立商城重導向端點：`u8 ok`（`!=0` -> `u8 unk, u32 srv_key, u32 shop_ip_host, u16 shop_port_host`） |
| **`49`** | `CChatStage` | `sub_4ABB7B` | 聊天框系統黃字訊息：`str msg` |
| **`57`** | `CChatStage` | `sub_4A9D9E` | 網咖 / 活動時程表：`14 * u32` |
| **`58`** | `CChatStage` | `sub_4A8537` | 系統獎賞廣播：`u32 box_item_id` *(須於 `CUserItemMan` 定義 `itemType=19`；`paramA=0` 讀 `GachaponItemPrize%d`, `1` 讀 `BasketItemPrize%d`, `paramB=%d`)*, `u32 prize_item_id`, `str winner_nick, str extra_item_name`。**本專案發送條件**：抽中獎池項目且 `reward_pool_items.rare = 1`（管理 API `/api/reward-pools` 的 `rare` 布林值，預設 `false`）；稀有度不由道具 ID 推論，官方稀有判定規則未知 |
| **`67`** | `CLobbyStage` | `sub_4C192A` | 取消或無法進入房間 (`0` bytes) |
| **`71`** | `CChatStage` | `sub_4ACB63` | **尋找玩家結果 (`C2S 68`)**：`u8 found` (`0`=查無帳號; `1`->`str target_id, u8 srv_kind(0/1/10/11), u32 ch_idx, str ch_name, u16 room_num(0xffff=大廳,0xfffe=對戰中), str room_name`)。本專案跨設定頻道查詢後，`ch_idx` 使用目標設定項對應的 native `C2S 5` 同型別序號；若舊 Session 缺 index 且重複 `chType` 造成歸屬不唯一，名稱留空且 index `0` 僅作 wire placeholder。此多頻道映射是專案政策，不是已證實的官方服務端行為。 |
| **`72`** | `CChatStage` | *(台版未使用)* | 玩家互動邀請相容分派（`CA.exe` 實際將 `vtable[+320]` 綁定於 `S2C 73` `sub_4AF840`；相容格式 `u8 op, str char_id, u8 flag`） |
| **`73`** | `CChatStage` | `sub_4AF840` | 1:1 交易邀請與回覆：`u8 op`（`0`: `str from_id, u8 ch_idx`; `1=yes, 2=no, 5=noUser, 6=cantAsk, 8=busy, 9=2PUser`: `str char_id`; `3`: `u16 room_idx, u32 room_sn`） |
| **`77`** | `CChatStage` | `sub_4A9245` | 全頻大聲公橫幅：`u8 flag, str notice_text` |
| **`79`** | `CLobbyStage` | `sub_4C3F09` -> `sub_4CCE53` | 開房結果：`u8 code`（`0` -> `u16 room_idx, u32 room_sn, u8 item_mode, u8 special_room_type, u8 observer_flag`; `1..8` 錯誤） |
| **`80`** | `CLobbyStage` | `sub_4C77C2` -> `sub_4CCBF9` + `sub_4C455D` | 入房結果：`u8 err`（`0` -> `u8 observer_flag, u16 room_idx, u8 special_room_type`；`1` 密碼錯; `2` 無法加入） |
| **`81`** | `CLobbyStage` | `sub_4C4635` -> `sub_4CCBF9` + `sub_4C455D` | 快速加入結果 (`C2S 77`)：`u8 err`（`0` -> `u16 room_idx, u32 room_sn, u8 special_room_type, u8 observer_flag`; `2` 無空房, `3..6` 條件不符） |
| **`82`** | `CLobbyStage` | `sub_4C1E57` | 大廳新增房間：`u16 room_idx` + `RoomInfo(sub_4C1B1B)` |
| **`83`** | `CLobbyStage` | `sub_4C3DEB` -> `sub_47EB2F/47EEDB` | 房間詳細資訊彈窗 (`C2S 67`)：`u8 valid` (`0`=`NotValidRoomInfo`；`1` -> `slot_cnt (一般/任務/StageClear=8; 交換大廳 chType=128 為 12) * [ u8 occupied, (if!=0: u8 char_id, str nick, u16 level, u8 grade, u8 guild_flag) ], u32 elapsed_ms`) |
| **`84`** | `CLobbyStage` | `sub_4C1E90` | 大廳更新房間：`u16 room_idx` + `RoomInfoLite(sub_4C1C0A)` |
| **`85`** | `CLobbyStage` | `sub_4C3ED0` | 大廳房間局部變動：`u16 room_idx` + `RoomDelta(sub_4C32E4)` |
| **`86`** | `CLobbyStage` | `sub_4C2722` | 大廳移除房間：`u16 room_idx, u32 room_sn` (`sub_4C20E9`) |
| **`87`** | `CPrepareStageGuild` | `sub_4CF9D8` | 公會戰隊伍積分：`u32 cnt`, `cnt * [ u32 a, u32 b, u32 c ]` |
| **`88`** | `CLobbyStage` | `sub_4C4B28` -> `sub_4CCC2D` | 練習室建立結果 (`C2S 81`)：`u8 err`（`0` -> `u16 room_idx, u32 room_sn` -> 進入 `Stage 19`；`2,3,8` 錯誤） |
| **`93`** | `CPrepareStage` | `sub_4DA6E0` | 房間標題/密碼/模式變更（一般：`sub_4D6BC2`: `str title, str pw, u8 manner_flag, u8 mode`；PVE：`str title, str pw`） |
| **`102`** | `Session`/`Lobby`/`SlotStage` | `vtable[+328]` | 玩家入格：`CSetPlayerPacket(sub_4B71EE)` *(在 `Chatting`/`Prepare`/`Exchange` 後接 `CSlotAccessoryPacket`)* |
| **`103`** | `Session`/`Prepare`/`Shop` 等 | `vtable[+336]` (`sub_4B789B`) / `sub_53660B` | 玩家離格：`u8 slot, u32 sn, u8 is_ban` *(`Prepare` 清除該格與準備狀態；房主轉移透過 `S2C 104` `isHost` 位元 `0x02` 通知；商店僅讀 `u8 slot, u32 char_sn`)* |
| **`104`** | `Chatting`/`Prepare`/`Exchange`/`Practice` | `vtable[+352]` | 格位狀態 / `SlotAvatar3B`：`u8 slot, raw[3] avatar3b`（`0x01=關閉, 0x02=房主, 0x1C=準備或遊戲中`）；`Prepare/Chatting/Exchange` 後接 `u8 slotState`；**`Practice` 後接 `u8 isAi`（非 0 時多讀 `u16 aiLevel`，人類格位必須送 `0`！）** |
| **`105`** | `Chatting`/`Prepare`/`Exchange` | `sub_4B2138` / `4D4434` / `4B858E` | 選色與分隊：`u8 val` (`Prepare`: `u8 ((slot<<4)\|(color&0xF)), u8 team, u8 ((slot2<<4)\|(team2&0xF))`, 無副角送 `0xFF`) |
| **`106`** | `Chatting`/`Prepare`/`Practice` | `vtable[+340]` | 選角切換：`Prepare/Practice`: `u8 slot, u8 char_id, u8 color` |
| **`107`** | `Chatting`/`Prepare`/`Practice` | `vtable[+356]` | 格位開關：`u8 ((slot<<4)\|closed)` (`0=開, 1=關`；新加入成員與自商店返回時伺服器會補送已關閉空格位；`Practice` 若開啟 AI 格位後接 `u16 aiLevel`) |
| **`108`** | `CPrepareStagePractice` | `sub_4D05C1` | 練習模式 AI 難度變更 (`C2S 96`)：`u8 slot, u16 ai_level` (`1..31`) |
| **`109`** | `Chatting`/`Prepare` | `sub_4B20F6` / `sub_4D27E4` | 切換地圖 / 模式：`u16 map_id, u32 flags`（新加入非練習房且為非預設地圖/規則時同步補送；`Chatting`: `u16`） |
| **`110`** | `Chatting`/`Prepare` | `sub_4B3310` / `sub_4D54B1` | 投票踢人詢問 (`"BanAgree"`)：`u32 target_sn, str requester_nick` -> 觸發 `C2S 92` |
| **`111`** | `Chatting`/`Prepare` | `sub_4B5F62` / `sub_4DCA51` | 投票踢人狀態與結果：`u8 status`（`0`=`SendBanMsg`, `1`=`ProcessBanMsg`, `2`=`BanUser + str`, `3`=`CannotBan + str`, `5`=`BanReflect + str`） |
| **`112`** | `CPrepareStage` | `sub_4D9F26` -> `sub_4D47D5` | 開局狀態回應：`u8 status`（`0`=`STARTING` 鎖定介面準備進場；`1`=`CantDecideMap`, `2`=`AllMustReady`, `3..9/11..18`=各類開局條件失敗提示並解鎖準備狀態） |
| **`113`** | `CPrepareStage` | `sub_4D9F8A` | **正式開局 -> 進入 `Stage 13` (`CGameStage`)**：`[if sub_59DC29(): 8 * slotBlock]`, `u32 room_key, u16 map_id, str map_hash`, `u32 sub, u8 mode, u8 item_mode, u8 spawn_cnt, spawn_cnt * [ u8 slot, u8 spawn_spot (<mapSpawnCount), u8 char_id (0..10, 12 隨機解析為 0..7), u8 color_id, u8 0, i32 user_attr_or_neg1 ], u8 has_extra` *(每位實佔人類與練習 AI 皆須列於 `spawn_cnt` 內，地圖雜湊與點數由 `Fx.idx` / `.bmd` 驗證)* |
| **`114`** | `Chatting`/`Prepare` | `sub_4B3509` / `sub_4D56AA` | 房名變更：`str title` |
| **`115`** | `Chatting`/`Prepare`/`Exchange` | `sub_4B17D9` / `sub_4D2190` / `sub_557A68` | 格位裝備 / 開局道具同步：`Prepare` 讀 `7`B（`u8 slot, u8 slot_type, u8 flag, u8 part_slot, u16 item_id, u8 extra`）；`Exchange`（`sub_557A68`）讀 **`6`B**（無尾端 `u8`） |
| **`116`** | `Chatting`/`Prepare` | `sub_4B359C` / `sub_4D573D` | 房主開局/雙數格警告：`u8 code`（`0`: `u16 sec` `BanChiefWarning`, `1`: `u16 sec` `BanChiefOddSlotWarning`, `2`: `BanChiefNotStart`, `3`: `BanChiefOddSlot`, `4`: `BanChiefNoPlay`；房內全員準備後房主逾時未開局先送 `0` 倒數警告，寬限期滿未動作送 `2` 踢回大廳 `Stage 11`） |
| **`117`** | `Chatting`/`Prepare` | `sub_4B3B1F` / `sub_4D620D` | 房主未發起開局踢除警告（`BanCauseNoChief`, `0` bytes） |
| **`118`** | `CPrepareStage` | `sub_4D62E7` | 階級對戰配對等待通知（`LadderWait`, `0` bytes） |
| **`119`** | `CPrepareStage` | `sub_4D639F` | 階級對戰配對取消通知（`LadderCancel`, `0` bytes） |
| **`120`** | `CChatStage` | `sub_4AA868` | `u8 kind(0..9)` 聊天/對戰獎勵通知：`0`=`str msg`；`1/3`=`u16 pct`；`2/5/7`=`u16 bonus, u8 local_slot`；`4/6`=空；`8`=`u16 bonus, u8 local_slot, str boss_name`；`9`=`u16 bonus, u16 local_slot` |
| **`121`** | `CChattingStage` / `Prepare` | `sub_4B4780` -> `sub_4B4722` | 房內快速欄位裝備表：`u8 slot, u16 cnt, cnt * [ u32 a, u32 b, u32 c ]` |
| **`124`** | `CPrepareStage` | `sub_4D645F` | 開局資格檢核錯誤：`u8 code`（`0`=無, `1`=`InvalidRoomMaster`, `2`=`InvalidGachapon`, `3`=`InvalidTMItem`） |
| **`133`** | `CSessionStage` | `sub_4B722D` | `8 * [ u8 a, u8 b ]` |
| **`134`** | `CSessionStage` | `sub_4B7DF2`（L165404 分派，`v3-134==0`） | `u8 val`，寫入共享旗標 `j[2014]`（非零時顯示字串 25／37 提示，L186487／L188695）。**第十五輪已定位接收端**；伺服器送出時機未證實，builder 不送 |
| **`165`** | `CPrepareStage` | `sub_4D2C53` | 房內快速裝備同步：`u8 slot, u16 item_id, u16 qty` |
| **`184`** | `Chatting`/`Prepare` | `sub_4B2BF3` / `sub_4D6E1B` | 房間管理員控制訊息：`u8 code` (`AdminControlRoom%d`) |
| **`187`** | `CSessionStage` | `sub_4B72A9` | `u8 slot` |
| **`191`** | `CChatStage` | `sub_4AD3CA` | `u8 local_slot`（靜音 / 外掛封鎖確認，`0` 或 2P 副角 `1`） |
| **`226..230`** | `CChatStage` | `sub_4A83B3 / 4A7C9F / 4A7DA0 / 4A7F72 / 4A8144` | 頻道與聊天公告：`226`: `u8 f, str s, u32 v`; `227`: `u8 f`; `228..230`: `u8 f, str s` |
| **`231`** | `CPrepareStage` | `sub_4D3FD6` | `u8 flag` (`1`=`PwdChangedSuccess`) |
| **`233`** | `CChatStage` | `sub_4A8CBB` | `str a, u8 b, u8 c` |
| **`234`** | `CChatStage` | `sub_4A84B5` | `str nick, u32 status` |
| **`239`** | `CLobbyStage` | `sub_4C12AD` | 清空 / 離開大廳 (`0` bytes) |
| **`241`** | `CLobbyStage` | `sub_4C5FB4` | 階級升降 / 戰績提示：`str char_id, 7 * u32`（多角色/2P 獨立排入 Session 佇列，於離房 `C2S 78` 或離店返大廳 `S2C 99(11)` 時一併補送） |
| **`249`** | `CChatStage` | `L159328` | 忽略 / NOP |
| **`261`** | `Chatting`/`Lobby`/`Prepare` | `sub_4B9E08` / `sub_4C133B` / `sub_4D18EA` | 單一伺服器商店 (`C2S 316`) / 活動就緒通知（`u8 ok=1` 會讓客戶端送出 `C2S 38` 模式 `2`） |
| **`263`** | `CLobbyStage` | `L180360` | 商店模式與目錄 CRC：`u8 shop_single_mode, u32 fxstock_crc` |
| **`264`** | `CChatStage` | `L159332` | `u8 slot, u8 pct` (`sub_5ED411`), `str banner_msg, u8 is_sys_key` (`sub_4AC937`) |
| **`267`** | `CChatStage` | `L159342` | `u8 has, if!=0: u32 cnt` -> `sub_465521`: `str title, cnt * str game_id` (上限 1024) |
| **`278`** | `CLobbyStage` | `sub_4C5863` | 拍賣過期道具通知：`str um_id, u32 cnt, cnt * u32 item_sn` |
| **`279`** | `CLobbyStage` | `sub_4C5AF3` | 拍賣售出通知：`str um_id, u32 cnt, cnt * [ u32 item_sn, u32 price ]` |
| **`286..288`** | `CChatStage` | `L159421..159500` | `286`: `0` bytes (`sub_5D9F21`); `287`: `0` bytes (`CNexonClubDlg` -> `C2S 322`); `288`: `0` bytes (`ToggleItemUnlimited` -> `sub_4A6D37`；客戶端本地翻轉「無限道具」旗標 `this+1737`，僅除錯模式顯示訊息；GM 類功能，台版是否使用未知) |

### 5.5 `CGameStage` TCP、`CNetSyncMan`、`CComponent` 觀察者與 `CGameStage` UDP
#### 對戰中 TCP 封包（`CGameStage::sub_4F672F`, `L220020..220235`）
| Op | 處理函式 | 精確欄位順序（Wire Layout） |
| :---: | :--- | :--- |
| **`16/21/23`** | `sub_4F4F4B` / `sub_4F4D49` | 對戰內聊天：`str msg`（`sub_4F4D49` 尾端多 `u8 flag`） |
| **`104`** | `sub_4EAA5E` | `u8 slot, raw[3] avatar3b` |
| **`115`** | `sub_4EA184` | `u8 slot, u8 a, u8 unk, u8 b, u16 c, u8 d` |
| **`125`** | `L220180` | `u8 peer_slot` -> 開啟 UDP 伺服器中繼 (`sub_5ECBF0(Time_1, peer_slot)`) |
| **`135`** | `sub_4F2065` | **開局時間與 UDP 節點表**（relay IP 採網路序數值，因客戶端對 relay IP 做 `htonl`、對 peer IP 不做；`relay_mode` 客戶端以 `1000 × mode` 毫秒存入每個 peer 並於 C2S 147 回傳，語意為客戶端通知視窗長度（打洞節奏固定 500 ms，見 `server/docs/PROJECT_AUDIT.md` UDP B 節）；伺服器預設送 `0`，可由 `BNB_UDP_RELAY_MODE` 調整，範圍 `0..65`；客戶端以 16-bit 欄位存 `1000 × mode`，`66` 以上會繞回）：`u32 map_seed, u32 a, u32 round_sec (180), u32 sudden_sec (150), u32 game_sec, u8 unk, u32 relay_ip_net, u16 relay_port, u8 relay_mode, 10 * [ u8 present, if!=0: 3 * (u32 ip_host, u16 port) ]`（伺服器只填前 8 格（`rm.slots`，即 `ROOM_SLOT_COUNT`），第 9–10 格寫 `present=0`；有效格的 3 組候選皆為該成員的 UDP 端點，未綁定時為 `BNB_PUBLIC_IP` 與 relay port 的 fallback） *(伺服器同步啟動 `round_sec` 回合超時計時器；`sub_4F2065` 對 `relay_ip` 呼叫 `htonl`，對同儕 `ip` 則略過 `htonl` 因 `sub_693100` 發包時會轉)* |
| **`136`** | `sub_4EA206` | **格位 UDP / 載入完成確認**：`u8 slot`（設定 `*(this + slot + 16024) = 1`，停止每秒 UDP `sub_4ED400` 輪詢） |
| **`137`** | `sub_4EC8CB` | **載入完成放行 / 水球引爆**：`u8 cnt`, `cnt * [ u16 bomb_id, u8 flag, if flag==0: u32 delay_ms ]` |
| **`138`** | `sub_4EC331` | **放置水球**：`u8 slot, u32 tick, u32 px, u32 py, u8 row, u8 col, u8 style, u8 flags`, `[if flags&0x20: 3*u8]`, `u16 bomb_id, u16 extra, u8 mode` |
| **`139`** | `sub_4EC6AE` | **移動 / 推 / 丟水球**：`u8 ((action<<4)\|(slot&0xF)), u16 bomb_id, u8 row, u8 col` |
| **`140`** | `sub_4EC806` | **連鎖引爆 / 磚塊狀態**：`6 * u8` (`b0, b1, b2, b3, b4, slot`) |
| **`141`** | `sub_4ECAAA` | **道具撿取同步**：`3 * u8` (`slot, item_idx, item_kind`)；若為 Lucci/寶物金幣 (`Attr/ItemAttr` 類別 `97`/`99`，道具 `58..72`) 則多寫 `u8 mult, u8 pc_room_bonus` |
| **`142`** | `sub_4EB01C` | **破壞箱子 / 磚塊**：`3 * u8` (`slot, row, col`) |
| **`144`** | `sub_4F267E` | **場內動作與淘汰事件**：`u8 packed (slot=packed&0xF, action=packed>>4), u16 tx, u16 ty` + 依 `action` 附帶子欄位（`4`: `u8 slot, u8 cnt, cnt*[u8 row, u8 col, u8 item]`（第十五輪：`CA.exe sub_4E1424` 以 13×15 格掃描寫出 row、col、kind，順序已核對；第十六輪：`cnt` 上限 195（每格至多一筆）、`cnt` 與剩餘長度不符、界外格時整包拒絕，不套用截斷前綴，死亡上報亦不套用）；`5`: `u8 cnt, cnt*[u8 s, u16 x, u16 y]`；`12` `COUPLE_NEEDLE`: `u8 target_slot, u32 item_id`；`15` `RESCUE_COIN`: `u8 consume_flag[, u32 item_id]`） |
| **`145`** | `sub_4EA9CC` | **投擲飛鏢**：`u8 op`, 若 `0`：`u16 x, u16 y, u8 dir, u16 extra` |
| **`146`** | `sub_4EEB75` | **踢水球**：`3 * u8` (`dir_flags, row, col`) |
| **`148`** | `vtable[+344]` (`sub_4F2F8B`) | **對戰結算畫面 (`CGOGameResult`, TW `nation=8`)**：`u8 mission, u8 unk, u8 guild_mode` (`1` 公會戰; `0` -> `u8 win_team, u8 end_reason`, **8 格結果** `[ u8 type`: `0` 空; `2` AI `[3*u8, u16]` + (`mode=12`: `i32`); `1` 玩家 `[ u32 sn, u8 outcome(0=Win,1=Perf,2=Lose,3=Draw), 3*u8, i32 wp_delta(+9), u8 grade(<7)(+13), i32 exp_delta(+14, TW), u16 bar1(+18), u16 bar2(+20), u16 guild_pt(+22), u8, [feat 9: u8], u16 bonus_flags(+26), u16 exp_bonus_chk(+28), i32 lucci_delta(+30, TW)]` + (`mode=10`: `2*u8`; `mode=12`: `u8, i32`) `]`, `active_slot_cnt * u8 nice_banner`)；CA.exe `sub_455957` 讀取 `exp_delta`／`lucci_delta` 作結果欄位，證明這些是 server-supplied fields，不代表客戶端推導官方發獎公式。 |
| **`149`** | `sub_4EB0BB` | **NPC / 同步物件動作通知**：`u16 obj_id, u8 state, i16 x, i16 y`（`CSyncGameObject::sub_57B857`） |
| **`150`** | `CStageClearComponent::sub_50EA21` | **怪物過關圖塊盤面請求**：`0` bytes -> 觸發 `C2S 114` |
| **`151`** | `sub_4F24A6` | **場內批次道具/圖格註冊 (`C2S 132`)**：`u16 param4, u16 param5, u8 group_cnt`, `group_cnt * [ u8 cell_cnt, u16 item_kind, cell_cnt * (u8 item_idx (<250), u8 col, u8 row) ]` |
| **`152`** | `CSurvivalComponent::sub_507072` | **生存模式擊殺與剩餘命數警報**：`u8 victim_slot, u8 killer_slot, u8 victim_lives, u8 killer_kills, u8 killer_score` |
| **`153`** | `sub_4F2D1A` | **對戰結束返回待機室**：`u8 type` (`3` -> `Stage 19` 練習室, 其他 -> `Stage 12` 一般待機室), `u8 manner_flag` (`0\|1`，保留自 `C2S 75` / `C2S 84` 寫入 `j+93`) |
| **`154`** | `sub_4ECD11` | `3 * u8` (`a, b, c`) |
| **`155`** | `CRabbitCatchComponent::sub_523C6A` | **抓兔子模式計分**：`5 * u16` (`slot, team_score, action, team_id, total_score`) |
| **`156`** | `sub_4ECDDB` | 固定箱/幽靈重生點綁定：`u8 spawner_slot (0..7), i8 ((spawn_0x80) \| (owner_room_slot & 0xf))`（若 `<0` 即含 `0x80`: `u8 row, u8 col` -> `sub_456811`） |
| **`157`** | `sub_4ECEF0` | 怪物氣泡擊破 / 死神降臨階段：`u8 slot_or_idx` (`C2S 126` 通知各端死亡倒數 / 死神階段) |
| **`158`** | `sub_4F13F5` | **幽靈重生轉換 (`RebirthToGhost`)**：`u8 slot` |
| **`159`** | `CSurvivalComponent::sub_50676D` | **生存模式重生點與死亡時間同步**：`u8 slot, u8 spawn_spot (<mapSpawnCount), u32 dead_elapsed_ms`（`0`=停用重生計時器；`>0` 達重生延遲後觸發 `C2S 144`） |
| **`160`** | `CStageClearComponent::sub_50EFA6` | **過關/急救幣原地復活**：`u8 slot, u8 flag, u32 timer_ms` |
| **`161`** | `CStageClearComponent::sub_50EDF7` | **過關隊友水球救援**：`u8 rescuer_slot, u8 target_slot, u16 gx, u16 gy, u32 timer_ms` |
| **`164`** | `sub_4EE5E6` | **卡丁車名次 / 急死狀態同步**：`u8 global_state` + `8 * [u8 rank_or_state, u8 completed_laps]` *(名次 `1` 且剩餘圈數 `1` 播放 `MP3/Kartfast`)* |
| **`165`** | `sub_4EAC12` / `sub_4D2C53` | **NPC / 關卡腳本與快速道具事件**：`u8 slot, u16 p1, u16 p2` |
| **`166`** | `sub_4F59E4` | **子關卡/波次載入**：`u8 sub_mode, u32 time_ms`（`1`: `+ u16 stage_id, 8*u8 slot_flags`；`2..5`: `+ u16 stage_id, u8 extra` -> 觸發 `C2S 129/130`） |
| **`167`** | `sub_4EE4DF` | **獎勵關卡觸發**：`u32 duration_ms, u8 cnt, cnt * u8 slots` |
| **`168`** | `sub_4F4461` | 延遲凍結通知：`3 * u32, u8` |
| **`169`** | `sub_4F65C3` | `u8 a, u32 b, u8 cnt, cnt * [ 4 * u8 ]` |
| **`170`** | `sub_4EAA9C` | `u8 item_kind, u8 item_idx, u32 life_a, u32 life_b, u8 row, u8 col` |
| **`171`** | `sub_4EC561` | 丟棄 / 傳遞道具：`6 * u8` |
| **`173`** | `sub_4EE764` | `2 * u32, u8 c, u8 runs, runs * [ u8 val, u8 repeat ]` |
| **`174`** | `sub_4EA592` | `u16 val` |
| **`180`** | `sub_4EAC86` -> `sub_4E2338` | **場內新增道具並註冊索引 (`C2S 131`)**：`u8 item_idx (125..249), u8 item_kind, u8 row, u8 col` |
| **`181`** | `sub_4EEC85` | 場內放置既有道具：`u8 slot, u8 item_idx, u8 row, u8 col` |
| **`182`** | `sub_4EA141` | `0` bytes -> 觸發 `C2S 145` (`{ u8 1 }`) |
| **`183`** | `PTimebombServer` (`sub_4379BA` -> `sub_509870`) | **限時炸彈 (`Timebomb` `mode=13`)**：`u32 LE sub_type`（`1`=輪盤決定中，`2`=選定持有者 + `u32 LE holder_slot`，`3`=炸彈轉移 + `u32 LE holder_slot`；狀態 `2`/`3` 伺服器端皆重設 `5000ms` 熔絲備援計時器，逾期未爆由伺服器強制淘汰並切回 `1`） |
| **`184`** | `sub_4F1D1B` | `u8 state` |
| **`190`** | `sub_4F054D` | `0` bytes (`BadNetwork` 警示) |
| **`191`** | `sub_4F0621` | `u8 local_slot`（靜音 / 外掛封鎖提示，`0` 或 2P 副角 `1`） |
| **`175..177`** | `CNetSyncMan::sub_57B430` | `175` (`sub_57AF53`): `u16 obj_id, u8 owner_slot, u16 obj_kind, raw[20]`；`176`: `u16 obj_id, u8 owner`；`177` (`sub_57A653`): `u16 obj_id, u32 param`（同步 `CGO*` / `CGONpc*`） |

#### 特殊模式元件（`CComponent` 觀察者）
| 元件 | S2C Opcodes | 處理內容 |
| :--- | :--- | :--- |
| **`CBulaComponent`** | `178`, `179` | `178` (`sub_4F88AD`): 初始領域同步 `u8 cnt, cnt*[u8 row, u8 col, u8 room_slot]`；`179` (`sub_4F93D6`): 圈地佔領與掉落 `u8 room_slot, u8 cell_cnt, cell_cnt*[u8 row, u8 col], u8 pts, u8 drop_cnt, drop_cnt*[u8 item_kind, u8 item_idx, u8 row, u8 col]` |
| **`CTimebombComponent`** | `183` | `PTimebombServer` 限時炸彈輪盤與持有者同步 (`u32 LE` 格式，詳見上表 `S2C 183`) |
| **`CEvent2004Component`** | `131` | `sub_4FF169`: `str char_id` |
| **`CPracticeComponent`** | `144, 146, 171, 181` | 練習教學觸發器 |
| **`CSurvivalComponent`** | `152, 159` | 生存模式警報 (`152`) 與重生點/死亡經過時間同步 (`u8 slot, u8 spawn_spot, u32 dead_elapsed_ms`) |
| **`CStageClearComponent`** | `150, 160, 161, 266` | `150` 回送 `C2S 114`；`266` (`sub_50E705`) 回送 `C2S 153` |
| **`CRabbitCatchComponent`** | `155` | 抓兔子模式計分：`5 * u16` |

#### 對戰與探測 UDP S2C（`CGameStage::sub_4ECF93`, `CLoginStage::sub_565CC6`, `deg = 0`）
| UDP Op | 處理函式 | Payload 長度 | 精確欄位順序（Wire Layout） |
| :---: | :--- | :---: | :--- |
| **`2` (NAT 探測)** | `CLoginStage::sub_565CC6` | `2` | `u16 BE op=2`（由 `loginPort + 1` 回傳 `MTUDP` 訊框 `03 00 02 b3`） |
| **`0`** | `CGameStage::sub_4ECF93` | `8` | `u16 BE op=0, u8 verify_key, u32 bitfield(slot:4 \| gx:10 \| gy:10 \| dir:8), u8 seq` |
| **`1`** | `CGameStage::sub_4ECF93` | `13` | `u16 BE op=1, u8 game_key, u8 slot_nib, u8 action, u16 BE gx, u16 BE gy, u8 btype, u8 power, u8 ext` |
| **`2`** | `CGameStage::sub_4ECF93` | `9` | `u16 BE op=2, u8 game_key, u8 slot_nib, u8 action, u16 BE x, u16 BE y` |
| **`3`** | `CGameStage::sub_4ECF93` | `26` | `u16 BE op=3, u8 verify_key, u32 bitfield, f64 LE px, f64 LE py, u8 f1, u8 f2, u8 seq` |
| **`4`** | `CNetSyncMan::sub_57A288` | 變動 | `u16 BE op=4, u8 game_key, u16 BE obj_id, raw[N]` -> 同步 NPC 物件 |

### 5.6 `CShopStageNew`, `CUserMarketStage` 與 `CExchangeStage`
| Op | 階段 | 處理函式 | 精確欄位順序（Wire Layout） |
| :---: | :--- | :--- | :--- |
| **`99`** | `Shop`/`Market` | `sub_536E2E` / `sub_57271B` | `u16 stage_id`（離開商城/拍賣場導向目標 Stage，客戶端接著發 `C2S 82`） |
| **`103`** | `Shop` | `sub_53660B` | `u8 unk, u32 sn`（設定 `BanChiefWhileShop` 警告） |
| **`116`** | `Shop` | `sub_538951` | `u8 code` (`2..4`) |
| **`198`** | `Shop` | `sub_53885C` -> `sub_5ED358` | `u32 new_cash, u8 status`，並送 `C2S 269(1)` |
| **`199`** | `Shop` | `sub_5382EA` | 購買結果：`u8 err_code`（`0/2/22` 附帶 `raw[8] ole_date`；`4` 重複 `0` bytes 或確認贈禮 `[u32 stock_sn, str target_id, str msg[, str]]`；`6/11/16/19`->`u32`） |
| **`201`** | `Shop` | `sub_58C8EA` | 商城彈窗提示：`u8 op, u32 a, u32 b` |
| **`204`** | `Shop` | `sub_53A6F1` & `sub_538B12` | **序號 / 購物車發放結果**：`u8 status`（台版 `1`\|`15` 成功 -> `u32 cnt, raw[8] ole_date, cnt * [ u32 item_id, u32 qty, u32 period_days, u32 extra ]`；台版 `sub_538B12` 錯誤碼：`2`=UsedCoupon, `5`=ExpiredCoupon, `6/9`=InvalidCoupon, `7`=WrongID, `8`=CantUseCoupon, `10`=NoCoupon, `11`=TooManyRetry, `12`=WrongItem, `13`=NotCouponTime, `14`=NotEnoughSlot, `16`=OnlyTaiwan, `17`=NotPCBang, `99/0xff`=ErrorCoupon） |
| **`214`** | `Shop` | `sub_5396F0` | **問號箱 / 兌換抽獎結果**：`u32 status` (`0`=失敗; `1`->`u32 item_sn, u32 pool_id, u32 unk`; `2`->`u32 lucci_gained, u32 unk`) |
| **`215`** | `Shop` | `sub_53C550` -> `sub_58225F` | 從待結帳購物車移除：`u32 item_sn` |
| **`238`** | `Shop` | `sub_537B1C` | **送禮 / 自購結果**：`str msg, u32 stock_sn, raw[8] ole_date, u8 status` + `sub_58EBFE` |
| **`255`** | `Shop` | `sub_53BBD8` | **轉蛋結果**：`u8 ok` (`1`->`u32 coin_sn, str msg, smart(singleShopItem), 4 * [u32 bonus_id, u32 qty]`) |
| **`257`** | `Global` | `sub_5C23DB` | **魔力籃合成結果**：`u8 ok` (`1`->`u32 coin_sn, str msg, smart(singleShopItem), u32(cnt+1), cnt*[u32 item_id, u32 qty]`) |
| **`259`** | `Global` | `sub_5C0289` | **魔力籃內容查詢**：`u32 cnt, cnt * [u32 item_id, u32 qty]` |
| **`276`** | `Market` | `sub_57388F` | **點數兌換 Lucci 結果** *(可與 `198` 並送)*：`u16 status(0=OK), u32 new_lucci, u32 pending` |
| **`278/279`** | `Shop`/`Market`（另見 §5.4 `CLobbyStage`） | `sub_539A17 / 539C8B`（Shop：`CShopStageNew`，`0053C550`；Market：`CUserMarketStage::sub_574380`） | 拍賣結算通知（各階段處理器；讀取格式與 §5.4 之 `str um_id, u32 cnt, ...` 未逐一對照） |
| **`126..129`** | `CExchangeStage` | `sub_559DCC..55B6DB`（與原列同一函式範圍；僅 126–129 對應交易室） | `Stage 18` 1:1 交易室封包（`126`: 階段機狀態切換 `sub_558918(0..5/7)`，`2`=交易中, `3`=己方鎖定, `4`=雙方鎖定啟用確認框, `5`=待對方確定；`127`: 交易事件 `act 1..18`；`128`: 雙方提案道具流 `sub_5578FF`；`129`: `sub_55AA90` 雙格 `CSlotAccessoryPacket` 外觀裝備列表）。**更正（第四十一回合）**：原列之 `104..130,267` 範圍錯誤：104–125 為房間／對戰封包（名稱與 §5.2–5.5 各列一致），130 在 `S2C_OP` 無定義，267 見 §5.4（`CChatStage`）。 |
| **`270..275`、`277`、`280`** | `CUserMarketStage` | `sub_5725C0`（270）、`sub_5725A4`（271）、`sub_57226C`（272）、`sub_5734F0`（273）、`sub_5736F5`（274）、`sub_573991`（277）、`sub_572277`（280）；275 僅 `sub_57175A` 鉤子 | **在 `S2C_OP` 中無定義，伺服器不送、不列為封包**；但客戶端 `CUserMarketStage` 有上述讀取器（OPEN_ITEMS 12.13）。原列之 `261` 已歸於 §5.4（`sub_4B9E08`；`sub_57224C` 僅為 CUserMarketStage 的包裝函式）。`sub_57175A` 為 stage 鉤子，不讀取封包。原文「台版停用」之說法**未證實**。 |

---

## 6. 完整 C2S（Client -> Server）封包目錄

所有 C2S TCP 封包皆使用 **`Base deg = 2`**（UDP 為 `deg = 0`）。

通道說明：**Primary**（主連線）、**GuildIcon**（`0x401`）、**ShopOrPri**（若連著 `0x403` 走商城 TCP，否則走 Primary）、**UDP**（`gamePort + 1`）、**ProbeUDP**（`loginPort + 1` / `gamePort + 1`）。

伺服器另對 `C2S 16/20/22/72/97/122/297`（聊天、即時私訊、大聲公與紙條寄送）、`C2S 94` 的交易聊天分支，以及 `C2S 337` 遊戲內 GM 指令套用每帳號每滑動 60 秒 60 次、每來源 IP 每滑動 60 秒 600 次的反濫用限流。雙帳號 2P 會同時計入兩個本地帳號；超額訊息不執行，並且每來源 IP 每窗口最多收到一次 `S2C 49` 提示。`C2S 284/322` 因與原生 Nexon Club 表單欄位無法區分，伺服器不解析、不轉送且不納入聊天功能。這些是本專案的伺服器資源政策，不是 CA.exe 協定節奏推論；計數器為記憶體內狀態，程序重啟即清除。 第十輪：上述數量與視窗為**預設值**，可由 `BNB_RATE_*` 與 `BNB_RATE_WINDOW_*_MS` 調整（見 README）。

另有一個共用遊戲 relay/action 滑動視窗：`C2S 107..123, 125..127, 131..134, 136..144, 146, 148..149, 153` 共用每 session 每 1000 ms 最多 120 次；超額封包在 opcode-specific parsing 前由 handler 視為已處理並直接忽略，不回錯誤封包。清單是本專案 handler 的本地防濫用選擇，不是 CA.exe 或官方伺服器的節奏規則；不同 opcode 會互相共用額度。另保留更嚴格的本地 action buckets：C2S 114 為 5/s；C2S 115 為 60/s、C2S 116/117 共用 30/s、C2S 118/119 各為 60/s；道具／生成事件 C2S 125/131/132/133/139/141 共用 20/s；C2S 136 與 137 各 60/s；C2S 138 為 20/s。這些 per-action 配額均按 session 計，與共用 120/s 上限同時生效。滑動視窗 limiter map 的全程序 bucket 上限為 8192；滿載且無過期 bucket 可清時，新 key fail-closed。計數器為記憶體內狀態，程序重啟即清除。 第十輪：本段所列數量與 1 秒視窗皆為預設值，可由 `BNB_RATE_GAME_*`、`BNB_RATE_NPC_*`、`BNB_RATE_STAGE_CLEAR_MAP_PER_SESSION` 與 `BNB_RATE_WINDOW_GAME_MS` 調整。

### 6.1 認證、重連、角色與頻道切換 C2S (`0..47`)
| Op | 通道 | 呼叫來源函式 | 精確欄位順序（Wire Layout） |
| :---: | :--- | :--- | :--- |
| **`0`** | Primary | `sub_5A1E40` | `u32 dynimg_crc, u32 csysstr_crc, u32 multisvr_crc, u32 filterstr_crc` |
| **`2`** | Primary | `sub_5D8BD8` *(TW)* | `u8 cnt(1\|2)`, `cnt * [ enc_str(id, 0x11223344), enc_str(pw, 0x44332211) ]`, `raw[16] hwid`, `u32 pcbang_tag`。伺服器僅接受未認證的 login/channel socket 在初始 `LOGIN` 階段送入憑證；已認證或已離開初始階段的 socket 與 Shop/GuildIcon socket 拒絕重新認證，避免替換帳號時保留既有 session／房間／Shop 狀態。新 channel socket 仍須完成 `C2S 5` 才能以 `C2S 6` 進頻道。 |
| **`3`** | Primary | `00496AA6` / `00498367` | 帳號/暱稱檢查：`str char_id`，其後可選一個 `u8 slot`（`00496AA6` 寫 `str u8`，`00498367` 寫 `str`）。服務器嚴格讀取：`str` 後剩餘 0 或 1 byte，否則整包拒絕（`09a8c85`，OPEN_ITEMS 11.1g）。 |
| **`4`** | Primary | `004985CD` / `00496D15` | 建立帳號（-> `S2C 6`）。台版可達布局為 `00496D15` else 分支（`sub_5CDBF2(4)` 為假）：`this+5148 != 0` 時寫 `u8 2, str loginId, u8 flag, str password, u8 flag`；否則寫 `u8 flag, str loginId, u8 flag`。另有 `004985CD`：`str id, str pw, str f3, str f4, str f5, u8 gender`。三個 `u8` 旗標對應客戶端內部狀態（`this+1716==4`、`this+3572==4`、`this+5144!=0`），語意未證實，服務器丟棄其值。服務器依序嘗試 `004985CD` 布局與台版布局，只接受整包被精確消費的一種，其他長度整包拒絕（`09a8c85`，OPEN_ITEMS 11.1d）。 |
| **`5`** | Primary | `CSelectServerStage::sub_56AF39` | 選擇頻道：`u8 chType, u32 chIdx`（台版另有 `u16` 門控變體 `u8 u32 u16`，`sub_5CEA88(6)!=0`；伺服器僅接受 5 或 7 位元組，其他長度整包拒絕，尾端 `u16` 值未證實、不使用）。CA.exe `sub_5D4071` 將 channel type `18` 正規化為 `10`，`sub_5D40F5` 令 `chIdx` 為同正規化 type 群組內的 0-based ordinal；伺服器優先依已設定的正規化 channel type/ordinal 解析；僅在該 ordinal 無對應項時，相容指向同類型項目的舊式全域索引。拒絕未設定類型或不匹配索引，並只允許已認證且位於 `SELECT_SERVER` 的 login/channel session 簽發短效一次性 channel ticket；ticket 保存實際 `BNB_CHANNELS` 項目索引，供後續 session 維持頻道身分。相同帳號／角色 SN／來源 IP 的新 channel ticket 會取代舊待用票；重複 C2S 5 不累積五分鐘內的票據。Shop 或其他階段不簽票。 |
| **`6`** | Primary | `sub_56D2FB -> sub_56C0C8 -> sub_5D893D`; `sub_4B3BF9 / sub_4B7B3E -> sub_5D8A3F` | 進入頻道：`u8 cnt`, `cnt * [ str id, u32 sn` *(`sub_5D893D` 另含未知 `u32 field7`)* `]`；尾端變體為無欄位（`sub_5D8879`，目前未找到直接 caller）、`u8`（`sub_5D8A3F`）或 `u8 state, u32 file checksum, u32 memory checksum`（`sub_5D893D`）。第四十三回合：伺服器僅接受 `sub_5D893D`（每條目 `str, u32, u32`，尾端 9 位元組）與 `sub_5D8A3F`（每條目 `str, u32`，尾端 1 位元組）兩種精確形態；`sub_5D8879`（無尾端）無直接 caller，不接受；其餘長度整包丟棄。兩個 checksum 已確認不是認證 token。未知 `field7`：CA.exe `sub_563721` 解析登入 `S2C 4` 時，會為每個角色讀取一個 `u32` 並存入 `sub_5D9300`；`sub_5D893D` 將此值隨 C2S 6 送回，但欄位語義仍未知。伺服器將它當作不透明欄位解析、不用於授權，因此沒有依據將它稱為認證 token。伺服器目前要求 C2S 5 選頻簽發的短效一次性票據，按角色 SN 與來源 IP 綁定新連線，並保存設定頻道項目的索引；後續 session 依此索引隔離房間清單、建立／更新廣播、房間查詢與加入、快速加入、跟隨／邀請及大廳聊天／密語，即使兩項 `chType` 相同也不合併。這是本專案單程序多邏輯頻道的政策，尚非 CA.exe 對官方多頻道拓樸或跨頻道權限的實機互通證據。伺服器不再以裸 ID/SN 回退授權；僅允許已完成頻道進入、仍處於頻道 session 的同一連線，以自己已授權的角色有限重入，回到選服階段後不適用此例外。此為兼容既有線路的暫行綁定，無法區分同一 NAT 後知道角色 SN 的不同客戶端；需再追查 `field7` 與原生服務端語義。（同角色若已有殘留主頻道 Socket，會先清理交易/退房並下發 `S2C 17` 斷線，保留獨立商城連線） |
| **`7`** | Primary | `sub_5A885A` / `sub_5D090B` | 客戶端診斷紀錄：原生送出端僅 `str message`（伺服器只讀此一欄位，尾端多餘位元組整包拒絕；寫入 Integrity Warnings，severity 固定 0；見 OPEN_ITEMS 10.11） |
| **`8`** | Primary | `sub_5D06FA`（L419482）／`sub_5D137C`（L420066） | 當機紀錄分段上傳，兩種形態：**模式 1 分塊** `u8 1, u32 n, raw[n]`（`n ≤ 0x3E80`，即原生 `ReadFile` 緩衝上限；`n` 為實際讀取位元組數）；**模式 0 宣告** `u8 0, u32 total`（無資料）。客戶端以 `S2C 9` 的 `u32 offset` 作為下一塊的檔案位置（`sub_4B8D42` → `sub_5D06FA(offset)`）。伺服器只將 `n` 計入 Session 累計位移並回傳 `S2C 9`，不保存 chunk；長度不符、未知模式、超過 `0x3E80` 者整包丟棄且不 ACK。未確認原生總量／速率上限，因此不臆定累計 cap。 |
| **`9`** | Primary | `sub_566E08 / 5B21B5 / 4B94A6` | 登入後客戶端校驗回報：`u32 checksum` (`sub_5D3C81`) |
| **`10`** | Primary | `sub_567400 / 563721 / 5B2878` | 強制踢除重複在線帳號：`0` bytes（或 `str id`） |
| **`11`** | Primary | `sub_5D85A0` | Web/launcher `GI=` 登入 wire layout：`enc_str(id, 0x11223344), enc_str(gi_token, 0xAABBCCDD), raw[16] hwid, u32 pcbang_tag` (-> `S2C 4`)。CA.exe 的封包欄位可由反編譯確認；本專案未實作或驗證可信 GI 簽發者、簽章／有效期／重放檢查，故伺服器對精確形態 fail-closed 回 `LOGIN_RESULT.NOT_REGISTERED`；缺尾端或多餘位元組之非原生形態整包丟棄（第四十三回合），不把 token 當本機密碼，也不讓它觸發自動註冊。SimClient 測試僅驗證此拒絕政策，非官方 SSO 互通證據。 |
| **`12`** | Primary | `sub_4C667A` | 帳號資料確認：`u8 ok`（記錄 `accountAckReceived`） |
| **`13`** | Primary | `CLobbyStage::sub_4C1944` | 離開大廳返回選服畫面 (`Stage 10`)：`0` bytes |
| **`14`** | Primary/ShopOrPri | `sub_5AA9CC` | 保活心跳 Ping (-> `S2C 18`)：`u32 timeGetTime, u32 seq` |
| **`15`** | Primary | `CSelectServerStage` 定時器 | 請求更新選服畫面各頻道線上人數 (`0` bytes -> `S2C 12`) |
| **`16`** | Primary | `sub_4A3E36 / 4AD598` | 廣播 / 指令聊天：`str text` |
| **`20`** | Primary | `sub_4AD598` | 密語：`str target_nick, str msg` |
| **`21`** | Primary | `CPrepare/Exchange/E9F86` | 房內邀請玩家（`u16 room_idx, u32 my_sn, str target_id[, u8 type]`（僅接受 `u16 u32 str` 或 `u16 u32 str u8`，其他長度整包拒絕） -> `S2C 25`）或傳空字串離開房間 |
| **`22`** | Primary | `CChat/Prepare/Game` | 場景聊天：`u8 slot_or_scope, str msg` |
| **`27`** | **GuildIcon (`0x401`)** | `sub_59A700` | 請求公會圖示：`u32 guild_id, u16 ver`（第十六輪證實：`sub_695670`＝u32、`sub_695650`＝u16）。伺服器對不存在的公會回傳原樣 `ver`（第十六輪起不再把 0 改為 1） |
| **`28`** | Primary | `sub_59B5A2` | 主 TCP 請求/確認公會圖示：`u32 guild_id, u16 ver` |
| **`29`** | Primary | `sub_46BABD` | 變更密碼 / 驗證：`str old_pw, str new_pw`。本專案拒絕空值／超過 64 字元的密碼，並按帳號+來源 IP 每 15 分鐘最多 10 次、每 IP 最多 100 次（成功與失敗皆計入）；成功變更後會撤銷此帳號持有或其角色可用的待處理 channel/shop tickets。這些是伺服器防暴力嘗試／ticket 政策，不是 CA.exe wire 限制。 |
| **`31`** | Primary | `sub_5D8494` | 憑證封包建構器：`u8 cnt`, `cnt * [ enc_str(id, 0x11223344), enc_str(pw, 0x44332211) ]`；本版 `.text` 靜態掃描僅找到此一個 `(op=31, type=2)` 建構點，未找到其 direct caller、vtable 派送或可見函式指標引用。第十三輪第三回合續的 PE 掃描進一步確認：`.text` 中沒有 E8／E9 相對呼叫指向 `sub_5D8494`，`.rdata`／`.data` 中也沒有指向它的指標（對照組 `sub_693100` 的 5 個呼叫點已驗證掃描器有效），故該建構器在靜態二進位中不可達。實際觸發與是否用於頻道重認證尚未證實；目前伺服器僅在初始 `LOGIN` 階段的 login/channel socket 上共用 C2S 2 parser；已認證 socket 不可藉此換帳號。這不代表原生頻道重認證已獲證實，也不能據此視為 C2S 6 前置 |
| **`32/33`** | Primary | `sub_55FB0B / 561394` | `32` 同步帳號/客戶端設定遮罩（`u32 / u8 mask` 記入 Session `clientSettingsMask`）；`33` 僅 CN EKey |
| **`34`** | Primary | `sub_49A5CA` / `49A7F4` | `CNewUserWithPTDlg` 帳號/PT-ID 可用性檢查 (`u8 slot_idx(0\|1), str text` -> `S2C 5`: `u8 err(0\|1\|2), u8 slot_idx`) |
| **`35`** | Primary | `sub_49AB07` | `CNewUserWithPTDlg` 帳號/角色註冊提交：`5 * str(id, pw, pt_id, f4, f5), u8, 2 * str` (-> `S2C 6`)。原生線性無分支（`0049AB07`）；`u8` 為狀態派生旗標（`this+1780 == 4`），伺服器暫讀為 gender（語義未證實，OPEN_ITEMS 12.12）；伺服器精確消費，其他長度整包拒絕 |
| **`36`** | Primary | `sub_49B6E4` | `CNewUserWithPTDlg` PT-ID 註冊提交：`str password, str pt_id, u8 gender` (-> `S2C 6`: `0=OK, 1=已存在, 2=錯誤`) |
| **`37`** | Primary | `sub_529AFB` | 請求進入獨立商城（`target=11 -> S2C 48`）或場景切換（`-> S2C 99`）：`u8 target_stage, u32 0`。獨立商城重簽相同帳號／主角色 SN／來源 IP 的短效 Shop ticket 時，取代該 tuple 的舊待用票，避免重複 redirect 持續增加記憶體狀態；單伺服器 Shop 不簽票。 |
| **`38`** | **ShopOrPri** | `sub_529D8E` | 商城伺服器認證：`u8 mode, u8 cnt, cnt * [ str id, u32 sn ], u8 local_char_slot, u32 key`。本專案最多讀取 8 個 entries，超限先回 `S2C 19(1)`；CA.exe `sub_4BAACB`／`sub_529AFB` 保存選定角色格位，`sub_529D8E` 將該 byte 放入 C2S 38；本專案要求它落在本次有效授權的 local-character list，超界回 `S2C 19(1)`，不 fallback 到 slot 0。（第四十二回合）尾段 `u8 local_slot, u32 key` 原生無條件寫出，缺尾或多餘位元組整包丟棄（`tryStr` 與 `remaining === 5` 精確消費）；尾段寬度依 `sub_695630`(u8)／`sub_695670`(u32) 之調用上下文推定，虛表間接寫入未直接證實。專用 Shop socket 僅接受短效、隨機 u32、綁定用途與來源 IP 的 Shop token，拒絕空值、重放、錯誤用途或其他來源 IP；錯誤／過期票據另按來源 IP 每 15 分鐘最多 20 次記錄，達額後 fail-closed。已認證的 channel socket 保留原生 in-place `token=0` 路徑，但只使用該 session 已授權的角色。login/GuildIcon socket 不接受 C2S 38，避免未經 ticket 的字串／SN 將任意角色設為商城目標。20 次與 15 分鐘是本機政策，不是 CA.exe 封包限制；u32 token 欄寬亦限制此票據的隨機空間，不能宣稱等同高熵 bearer token。 |
| **`40`** | Primary | `sub_4A29A1` | 請求權限表（`0`B -> `S2C 50`） |
| **`44`** | Primary | `CQuestWnd::sub_551AE2` | 任務資料查詢：`u8 local_char_slot, u32 selected_quest_id, u32 quest_selector`；反編譯呼叫點由 1003..1022 的 20 個選擇按鈕送出 0..19 selector。本專案只接受有效授權角色及 0..19 selector，按角色與 selector 讀取既有 `character_quests` 後回 S2C 248；不把 request 當成任務進度寫入。此為 CA.exe client call-site 推導，非官方 server policy 證據 |
| **`46`** | Primary | `sub_495C32` | 查詢密碼：`str id, str ssn, str email` (-> `S2C 61`)（原生恆為三個字串；其他長度整包拒絕）；服務端要求帳號已設定至少一項復原欄位，且每個已設定的 SSN/email 都必須匹配；成功時以 `randomBytes(16)` 產生 32 個 hex 字元（128-bit CSPRNG）臨時密碼，重設密碼 hash 並由舊式 `S2C 61` 字串欄位回傳；同時撤銷該帳號及其所擁有角色的有效 channel/shop tickets，並斷開仍在線的該帳號 session。只允許未登入的 login-stage socket 呼叫。每個來源 IP 每 15 分鐘最多 10 次、每個正規化帳號名稱最多 3 次（伺服器政策）。協定仍須把臨時密碼送到客戶端，這不是加密傳輸。 |
| **`47`** | Primary | `sub_493A3F` | 身分證檢查 (`CCheckSSNDlg`)：`str name, str ssn` -> `S2C 62`；本伺服器要求已認證帳號有非空已登記 SSN，且輸入 SSN 完全匹配、name 非空；無可驗證的已登記 SSN 一律 fail closed。資料模型目前沒有已核實可對照此 `name` 的法定姓名欄位，因此只檢查其非空，不宣稱完成姓名比對。每個帳號每 15 分鐘最多 10 次、每來源 IP 最多 20 次（伺服器政策） |

### 6.2 社交、大廳、房間與對戰準備 C2S (`64..106, 150, 261`)
| Op | 通道 | 呼叫來源函式 | 精確欄位順序（Wire Layout） |
| :---: | :--- | :--- | :--- |
| **`64`** | Primary | `sub_4A48F2` | 請求全部線上玩家清單 (`-> S2C 69`，每頁 11 筆)：`u16 page_offset`；伺服器要求已登入且有 active character，未認證連線只收到空清單。 |
| **`65`** | Primary | `sub_5495CD` | `CMyPageDialog` 儲存自介：`u8 local_slot, str password_dialog_value, str real_name, u8 gender, str intro, u8 public_flag, str comment, u16 unk, str couple_bio, u8 unk2` (-> 儲存 `real_name`, `gender`, `intro`, `profile_public`, `profile_comment`, `couple_bio` 並回傳 `S2C 224`)。伺服器只寫入 `session.localChars[local_slot]`；無效 slot 不會回退至 primary character。第一個字串由 native `CUserPasswordDlg` (`MyInfo/Dlg_MI-PassChange`) 提供，反編譯可確認客戶端先檢查對話框的兩個輸入欄位，但未能確認原生服務端如何驗證／保存此值；本伺服器目前忽略它，且不可視為 `C2S 29` 帳號密碼驗證。第四十三回合：伺服器僅接受上列 10 欄位精確形態；公會建立為另一非原生形態（`u8 local_slot, str name, str notice`，之後無內容），仍依決定保留。其餘長度整包丟棄。 |
| **`66`** | Primary | `sub_465373 / 4BABA0 / 4BC193 / 4BC236 / 5BDD85` | 查詢玩家詳細資訊：`str target_id, u8 mode` -> `S2C 70`。本專案按全域角色 ID／暱稱唯讀查詢，包含其他設定頻道；`isSelf` 必須由伺服器依登入 session 計算，不能信任 request byte。CA.exe 顯示路徑依 `profile_public || isSelf` 顯示 gender、intro、comment，real name 則無此 client-side 遮蔽。伺服器對非本人且非公開檔案不傳 realName/gender/intro/comment，但保留 publicFlag 與可解析的所在頻道/房號；S2C 70 的 realName 雖由 CA.exe client 一律顯示，本伺服器仍採私密檔案遮蔽政策。跨頻道查詢不授予跨頻道聊天或房間操作權。 |
| **`67`** | Primary | `sub_4C266D` | 查詢房間詳細資訊 (-> `S2C 83`)：`u16 room_idx, u32 room_sn` |
| **`68`** | Primary | `sub_4AEBD7 / 53DF86 / 54ABB7` | 尋找玩家 (`-> S2C 71`)：`str target_id`。本專案在所有設定頻道做唯讀在線／離線搜尋並回報可解析的位置；這只提供目錄資訊，不代表可跨頻道密語、邀請或加入房間。 |
| **`69`** | Primary | `sub_4A0321` | 查詢公會圖示中繼資料 (`-> S2C 65`)：`u32 guild_id` |
| **`70`** | Primary | `sub_4ABBDE / 4AF840` | 1:1 交易邀請/接受/拒絕：`u8 action(0\|1\|2), str target_id` |
| **`71`** | Primary | `sub_4A63C9` | **交換選取索引**（第五十回合更正，非密語開關）：`u8 index`，唯一送出點 `sub_4A63C9`，寫入 `dword_929D6C+120`，即交換選取對話框 `sub_4CAB0D` 的結果。伺服器只驗證一個 u8，不改變密語狀態（OPEN_ITEMS §19）。 |
| **`72`** | Primary | `sub_4A3E36` | 發送大聲公 (`-> S2C 77`，客戶端隨後補送 `C2S 16` 回顯聊天室)：`u8 local_slot, u8 speaker_type, str text`。本伺服器要求 local slot 對應有效 `session.localChars`，且該角色持有可消耗的大聲公道具；無效 slot／消耗失敗均不廣播，這是本專案授權政策。 |
| **`73`** | Primary | `sub_4BABFF / 547280` | 切換本地角色類型：`u8 cnt, cnt * u8 char_type`（若角色位於 `WAITING` 待機室內，同步更新格位並廣播 `S2C 106`）。**本專案**：`cnt` 須為 1..`MAX_LOCAL_CHARS_PER_SESSION`（2，雙開）且 payload 長度精確等於 `cnt`，否則整包拒絕（不截斷）；`char_type>12` 單筆略過。客戶端 `sub_4BABFF` 送出數量即本地角色數，值經 `& 7` 遮罩 |
| **`74`** | Primary | `sub_5ED25A` | 同步 `"ReceivePremium"` 道具狀態：`u32 local_slot, u32 has_premium`（`sub_5ED25A` 寫兩個 dword；CA.exe `CStage::sub_4B9D05` 以兩次 `sub_697580` 讀取）。本伺服器只將 slot `0/1` 的 client claim 暫存於該連線並回送 `S2C 235`；不作伺服器 entitlement／購買授權，也不影響登入 premium 欄位。 |
| **`75`** | Primary | `sub_4CAC9F / 4CB60D / 4CC28E / 4CD379` | **建立房間**（第五十回合依 PyClassInformer 更正歸屬，OPEN_ITEMS §19）：\n- 交換 `sub_4CAC9F`：`u8 flag`；flag=0 為 `str title, u8 cnt, cnt*u8`；flag≠0 為 `str title, str pw, u8 cnt, cnt*u8, u8 selIdx`。`selIdx` 為交換選取對話框的列表索引，**不是房間人數**，伺服器固定 8 人。\n- 階級 `sub_4CB60D`：`str title, str pw, u8 n2, u8 cnt, cnt*u8, u32 selectedMap`。\n- 任務 `sub_4CC28E`：`str title, str pw, u8 n2, u8 cnt, cnt*u8, u8 mode(0), u32 0`。\n- 一般 `sub_4CD379`：`str title, str pw, u8 n2, u8 cnt, cnt*u8, u8 mode, u32 selectedMap`。\n- `u32` 尾段為地圖列表所選位置（`sub_4DF1D3(this+15)` 與 `sub_4CCDBC`）；0 視為未選，超界退回預設地圖 302。`ruleFlags` 不再由此欄位填入。\n- 伺服器僅接受上述精確形態（`lobby.ts` `tryStandardLobbyCreateRoom`／`tryExchangeLobbyCreateRoom`），其餘整包丟棄。槽位位元組值域為 `sub_4879BC(…) & 7` 或 `12`（OPEN_ITEMS 17o）。`n2` 的持久化語意未證實（OPEN_ITEMS §19）。 |
| **`76`** | Primary | `sub_4C4D93 / 4C7D37` | **加入房間**：`u16 room_id, u32 game_sn, (TW u8 has_pw: 1+str pw \| 0), u8 cnt, cnt * [ u8 flag ]` |
| **`77`** | Primary | `sub_4C83BA` | **快速加入 (`-> S2C 81`)**：`u8 cnt, cnt * u8 char_id, u8 filter_mode(0=一般, 14=怪物)`（長度須恰為 `cnt+2`；空載荷與其他長度整包拒絕） |
| **`78`** | Primary | `sub_5AA580` | 離開目前房間回大廳：`0` bytes |
| **`79`** | Primary | `sub_4C070B`（單一送出點，`CA.exe.c` L173640–L173670） | 依玩家名稱跟隨入房：`str name, u8 a3, u8 cnt, cnt * u8 slot_code（`sub_4879BC & 7` 或常數 12）, u8 a4, u32 v7`；`v7` 為 `sub_4DF1D3` 結果（條件 `sub_4DD5CF()!=0`，否則 0）。伺服器第四十七回合起精確解析：長度不符、槽位碼越界即整包丟棄，不查找目標玩家。 |
| **`80`** | Primary | `sub_4A496F` | 請求好友 / 公會成員清單 (`-> S2C 66`，每頁 11 筆)：`u16 page_offset`；未登入或沒有 active character 時只回空清單。 |
| **`81`** | Primary | `sub_4CCCE2`（單一送出點，`0x4CCD09..0x4CCD90`） | **建立 / 進入練習室 (`-> S2C 88` `Stage 19`)**：`u8 cnt, cnt * u8 slot_code（`sub_4879BC & 7` 或常數 12）, u32 state`；`u32` 為 `sub_4DF1D3` 回傳值（`sub_43827E(this+15)`，客戶端狀態整數，語意未證實，伺服器不使用）。第四十七回合更正：先前「無尾段」與「`u32 crc`」兩者皆錯。 |
| **`82`** | Primary | `sub_536E2E` / `sub_57271B` | 離開商店/拍賣返回待機室或大廳：`u16 room_idx, u32 room_sn`（僅接受恰為 6 位元組，其他長度整包拒絕；返房時對己推送 `S2C 102/114/194/198/19`，並僅對同房他端廣播 `S2C 106`＋`S2C 121`（含 `slotType=12` 服飾 `0` 卸除清除），不重播 `S2C 102` 入房提示） |
| **`83`** | Primary | `sub_4B94A6` | `S2C 75` 後就緒確認：`0` bytes（同步推進大廳 Stage 並回傳 `S2C 207`） |
| **`84`** | Primary | `sub_4D688D / 4D696C` | 變更房名/密碼/道德與模式：`str title, str pw[, u8 manner_flag, u8 mode]`（僅接受兩個字串後剩 0 或 2 位元組，其他長度整包拒絕） (-> `S2C 93` + `S2C 84`) |
| **`86`** | Primary | `sub_4B2350 / 4D5B2F` | 切換準備狀態：`u8 is_ready, u32 map_ver` |
| **`87`** | Primary | `sub_4B247D / 4D1E59` | 房主切換地圖與規則：`u16 map_id`（`sub_4B247D`）或 `u16 map_id, u32 flags`（`sub_4D1E59`）；其他長度整包拒絕 |
| **`88`** | Primary | `sub_4B8475 / 4D2A67` | 選擇顏色/隊伍 (-> `S2C 105`)：`u8 packed((local_slot << 4) \| (color & 0xF))` |
| **`89`** | Primary | `sub_4B8065 / 4D0813 / 4D2AFD` | 選擇角色 (-> `S2C 106`)：`u8 local_slot, u8 char_id` |
| **`90`** | Primary | `sub_4B84FF / 4D2BB8` | 開關房間格位 (-> `S2C 107`)：`u8 packed((target_slot << 4) \| (closed & 1))` (`0=開, 1=關`) |
| **`91`** | Primary | `sub_4B4A3E / 4D898A / 4DAE65` | 房主直接踢除 (`S2C 103`) 或非房主發起投票踢人 (`S2C 110 / 111`)：`u32 target_sn, u8 has_super_chief`（連帶依目標實際 `charSn` 判定 2P 副角防踢卡） |
| **`92`** | Primary | `sub_4B3310 / 4D54B1` | 投票踢人表決回覆 (`CAskBanPlayerDialog`)：`u32 target_sn, u8 agree(0\|1)` -> `S2C 111`（過半時亦檢查被投目標 `target_sn` 之 2P `BanReflex`） |
| **`93`** | Primary | `sub_4D5DB1` / `sub_4DF2EC` | **開始遊戲**：`[u32 resolved_map_id, u32 map_sub, u8 0, u32 orig_map_id, ...]`（Random Map 時伺服器採納 `resolved_map_id != orig_map_id` 寫入 `rm.mapId`；未全員準備回傳 `S2C 112(2)` `ALL_MUST_READY`；非房主回傳 `S2C 117` `BanCauseNoChief`；成功回傳 `S2C 112(0)` `STARTING` + `S2C 113`） |
| **`94`** | Primary | `sub_4B4F83 / 4DB16C / 55AAF0` | 更改房名或交易室對話：`str text` |
| **`95`** | Primary | `sub_4B1A3A / 4D2716 / 4EC003 / 557C57` | 房內/交易室裝備欄位同步：`u8 slot, u8 a, u8 b, u16 item_id` |
| **`96`** | Primary | `sub_4D0627` | 練習模式調整 AI 難度 (-> `S2C 108`)：`u8 slot_idx, u8 delta_dir` (`1`=`+1`, `0`=`-1`) |
| **`97`** | Primary | `sub_4AD598` | 同隊密聊 (`ChatToOurTeam`)：`str text`（隊伍模式同時涵蓋發訊人 1P/2P 所有佔用格位隊伍並僅傳同隊隊友；單人/混戰回退房內廣播） |
| **`98`** | Primary | `sub_4B8E1D` | 切換商店/頻道時的格位鎖定通知：`u8 flag`（`1`=保留房間格位；離店時伴隨 `C2S 273(op=1, exitFlag=1)` 送出 `0` 觸發主頻道回傳 `S2C 99` 返回大廳或待機室） |
| **`99`** | Primary | `sub_4B24F6` | 房內快速裝備表同步：`u8 slot, u16 cnt, cnt * [u32, u32, u32]` |
| **`100`** | Primary | `sub_558142` / `sub_558278` / `sub_55B374` | `CExchangeStage` 交易操作：`u8 state`（`1`=解鎖, **`2`=取消鎖定 / `CExchangeDlg` 選否** -> `S2C 127(1)+126(2)`, `3`=鎖定出價後帶 `u32 offer_lucci, u8 cnt, cnt * [u32 item_sn, SYSTEMTIME(16B)]`, **`5`=`CExchangeDlg` 選是確認**, `6/11`=離開, `7`=重置）。本專案每包最多 **4 項**（= 客戶端交易側容量，`CStockContainerView` 建構為 4；見 OPEN_ITEMS 1.42）。count 超限／payload 不足時回錯誤且不 relay 已解析 prefix。超過 4 會使客戶端 `sub_55D805` 清空容器且不讀後續條目，造成封包錯位 |
| **`101`** | Primary | `sub_55B5B0` | `CExchangeStage` 進入對象：`str target_id`；伺服器精確消費，其他長度整包拒絕 |
| **`103`** | Primary/Shop | `sub_54467A` | 切換角色外觀保存 (`u8 local_slot, u8 char_type`，只有有效 `session.localChars[local_slot]` 才更新角色與 `WAITING` 房間中的 `S2C 106`；無效 slot 忽略) 或公會頁請求 |
| **`104`** | Primary | `sub_4BE3C5` | GM 房間管理操作（`CAdminPopupDlg`：`u16 room_idx, u32 room_sn, u8 action(0..3)` -> `S2C 184` 並關閉踢出房間）或舊版 6B 大廳單點擊預覽（`u16 room_idx, u32 room_sn` -> `S2C 85`） |
| **`105`** | Primary | `sub_476AD6` | `CBadUserReportDlg` 檢舉/禁言/停權：`str target_id, u16 action_code(1021=禁言, 1022..1024=帳號封鎖), u8 period_days(0/1/3/7), str reason`（寫入 `player_reports`，GM 執行時立即套用禁言或停權；伺服器另加每帳號每分鐘 10 次、每來源 IP 每分鐘 100 次的資源限流，屬本專案政策而非 CA.exe 協定限制） |
| **`106`** | Primary | `sub_49DC34` | 刷新背包道具 (-> `S2C 194`)：`0` bytes |
| **`150`** | Primary | `sub_4D18B3` | 待機室選角後同步確認（於 `CPrepareStage::sub_4D2D9E` 在 `C2S 89` 後送出，非開始遊戲）：`0` bytes |
| **`261`** | Primary | `CLobbyStage::sub_4C99DC` | 大廳進入 / 活動狀態確認：`0` bytes |

### 6.3 對戰中 TCP 與 UDP C2S (`107..153`, `UDP 0..5`)

> 判讀原則：`CA.exe 觀察`只記錄反編譯中找到的客戶端封包建構／呼叫路徑；`本專案現況`記錄本伺服器實際解析與授權政策。兩者都不等於已取得官方服務端規格或真實 CA.exe 互通證據。對客戶端聲稱的遊戲事件，欄位有效、playing-room gate 或 SimClient 測試通過，均不單獨證明事件在真實對局中合法發生。

| Op | 通道 | 呼叫來源函式 | 精確欄位順序（Wire Layout） |
| :---: | :--- | :--- | :--- |
| **`107`** | Primary | `sub_4E8AEF` | 放水球 (-> `S2C 138`)：`u8 slot, u32 tick, u8 row, u8 col, u8 style, u8 flags` (+ `u8, u8, u8, u16` if `flags&0x20`)；slot 必須解析為此 session 自有 room slot 或 local-character ordinal，無效值忽略，不再回退主角。 |
| **`108`** | Primary | `sub_4E8DC1` | 推/丟/移動水球 (-> `S2C 139`)：`u8 packed, u16 bomb_id, u8 r1, u8 c1, u8 r2, u8 c2, u16 val`；`packed` low nibble slot 必須解析為發送 session 自有 room slot／local ordinal，否則忽略。 |
| **`109`** | Primary | `sub_443339 / 44846F / 44B172 / 4EE238` | **水球引爆 (-> `S2C 137`)**：`u16 bomb_id, u8 row, u8 col, u16 delay_ms` |
| **`110`** | Primary | `sub_4E8D41` | 連鎖引爆同步 (-> `S2C 140`)：`u8[5], u8 slot`；slot 必須解析為發送 session 自有 room slot／local ordinal，否則忽略。 |
| **`111`** | Primary | `sub_4E8BEA` | 泡泡/陷阱觸發 (-> `S2C 141`)：`u8 slot, u8 a, u8 b`；slot 必須解析為發送 session 自有 room slot／local ordinal，否則忽略。 |
| **`112`** | Primary | `sub_4E8C5B` | 磚塊破壞 (-> `S2C 142`)：`u8 slot, u8 a, u8 b`；slot 必須解析為發送 session 自有 room slot／local ordinal，否則忽略。 |
| **`113`** | Primary | `CGameStage / Bomb / Avatar` | **核心場內事件同步 (-> `S2C 144`)**：`u8 ((subType<<4)\|(localSlot&0xF)), u16 px, u16 py, ...tail`（除 `subType=4` 死亡 victim slot 由 RoomManager 獨立驗證（含 Practice AI exception）外，其餘需解析為發送 session 自有 room slot／local ordinal，無效值忽略；`subType=0` 道具觸發 `L74605` 帶 `u32 item_id` 時會同步扣減現金道具庫存；`subType=3` 原生 7B `{ u16 px, u16 py, u8 rescuer, u8 blink }` 會標準化 `S2C 144` 為 `[px, py, blink]` 以精準對應 `sub_44A18B`；`subType=4` `sub_4EE839` 原生玩家陣亡 `{ u16 tx, u16 ty, u8 killer_slot(255=無), u8 drop_cnt, drop_cnt*[u8 gx, u8 gy, u8 item_kind] }`：伺服器只驗證 victim slot 歸屬與存活狀態、忽略客戶端 killer 欄位，不驗證實際 HP／碰撞／位置；保留 `S2C 144` 與淘汰／生存狀態同步作遊戲呈現，但只要對局接受過此 claim，結算 fail-closed：`S2C 148` 保留畫面用 winTeam/outcome，EXP／Lucci delta 為 `0`，不更新 wins/draws/losses、rank 或 `match_history`（含一般、生存與 StageClear）；在 StageClear 仍只可能造成失敗、不代表 wave 完成；觸發淘汰、生存扣命 `S2C 152/159/158` 與結算；`StageClear` 模式下 `subType=15`（RESCUE_COIN，第十八回合續，見 OPEN_ITEMS §15）：原生 `0044EB32` 為 `u8 freeUsed, u8 target, u8 cashFlag`；免費 `(1,t,0)` 恰 3 位元組；現金 `(0,t,1)` 接 `u32 itemId, u8 charIdx`，再接單一 `0xFF` 或非空 `str`；其他長度整包丟棄。舊的 7 位元組與 3–4 位元組分支已移除。`subType=2/6` 僅於 `tail===5B` `{ u16 px, u16 py, u8 target_slot }` 救援觸發時才派發 `S2C 161` 隊友救援與消耗道具，原生 12B `0x20` `DIE` 與 4B `0x60` `ESCAPE_BUBBLE` 純粹轉發 `S2C 144`；`subType=12` `COUPLE_NEEDLE` 相容 9B 原生 `{ u16 px, u16 py, u8 target_slot, u32 item_id }` 與 6B 合成 `{ u8 target_slot, u8 consume_flag, u32 item_id }`；`subType=15` 依實佔格位消耗急救幣並標準化 `S2C 144` 為 `{ u16 px, u16 py, u8 consume_flag[, u32 item_id] }` 與觸發 `S2C 160` 復活） |
| **`114`** | Primary | `CStageClearComponent::sub_50EA21` (`L242512`) | Wire：`u16 s1, u16 s2, u16 cnt, cnt * [u8 grid_a, u8 grid_b]`；serializer 明確使用兩次 `sub_695650` 寫前兩欄與 count，再用 `sub_695630` 寫 pair bytes。該 client call 對 `sub_4E1AE4` 傳入候選上限 `195`（CA.exe call-site 觀察，非伺服器規格）。本專案僅在 StageClear 對局中的房主 session 接受；本地 cap 256、每 session 5/s，並要求 body 長度精確等於 `cnt*2`，截斷、尾隨 bytes 或超 cap 整包拒絕，`0..63` 以外座標不放入 tiles，再同步 `S2C 165`；不是 wave／目標驗證，不設定 `finishReady` 或授權結算 |
| **`115..117`** | Primary | `CGONpc*` (`L252165/252773`) | NPC 狀態與腳本表情同步：`115`: `u16 obj_id, u16 state`；`116`: `u8 obj_id, u16 flag`；`117`: `u16 obj_id, u16 sub_code`（`0`: `[str text]`, `1`: `u8 val`, `2`: `u32 p, u16 kind[, u16 x, u16 y]`, `8/9/10`: `u16 x, u16 y`）(-> `S2C 149 / 165`)；僅接受對局中、非 StageClear 且 slot/session 相符的房主封包；不驗證 NPC 目標，不能作伺服器目標完成或獎勵依據 |
| **`118`** | Primary | `sub_4EA34D..4EA4E1` | **NPC AI 事件**：`u8 npc_idx, u8 sub_op`（`1`=放球 `row,col,style,flags` -> `S2C 138+149`, `2/4`=受擊/狀態 `val,col,row` -> `S2C 149`, `3`=移動拋球 `style_flags,3*u8 throw,u16 extra,col,row` -> `S2C 138(含拋擲參數)+149`）；同樣只接受對局中非 StageClear 的房主 session，速率上限 `60/s` 且格位座標限 `0..63`；`S2C 138` 炸彈可能影響客戶端模擬，不能視為純外觀或伺服器驗證的 NPC 命中／目標證據 |
| **`119`** | Primary | `CGORabbit` (`L261485..261674`) | **抓兔子物件同步**：原生支援 `u16 sub_op`（`0` 16B: `[u16 0, u16 trap, u32 obj_id, u32 killer(-1/0xffffffff=脫逃), u16 gx, u16 gy]`; `1`/`4` 10B: `[u16 sub, u32 obj_id, u16 gx, u16 gy]`; `2` 4B: `[u16 2, u16 obj_id]`; `3` 12B: `[u16 3, u16 dir, u32 obj_id, u16 gx, u16 gy]`）並相容合成 `u8 sub_op` (-> `S2C 149 / 155`)；每房最多暫存 512 個客戶端聲稱的 rabbit ID 作外觀持有狀態（伺服器安全上限，非原生協定上限）；因 C2S 119 未提供伺服器可驗證的 rabbit spawn/goal 證據，catch/goal 僅作外觀同步，不能增加伺服器分數，逾時依伺服器持有分數判定 |
| **`120`** | Primary | `sub_4E8CCC` | 丟飛鏢 (-> `S2C 145`)：`u8 0, u16 x, u16 y, u8 dir, u16 extra` |
| **`121`** | Primary | `sub_44B89A` | 踢水球 (-> `S2C 146`)：`u8 dir_flags, u8 row, u8 col` |
| **`122`** | Primary | `sub_44E413` | 場內聊天氣球：`u8 slot, str text`；slot 可解析為本 session 擁有的 room slot，或其 local-character ordinal 對應的自有 room slot。無有效自有角色槽時忽略，不 fallback 至 active/primary character；GM 帳號的 `/` 斜線指令仍由 role gate 執行，且不外洩至房間頻道 |
| **`123`** | Primary | `sub_44B65D` | 針刺泡泡 (-> `S2C 154`)：`u8 row, u8 col, u8 ((slot<<4)\|(kind&0xF))`；slot 必須解析為發送 session 自有 room slot／local ordinal，否則忽略。 |
| **`125`** | Primary | `sub_4EE3C0` | Wire：`u8 row, u8 col, u8 spawner_slot, u8 item_kind(0xFF=無道具)`；本專案要求恰為 4 bytes、playing room、`row<13`、`col<15`（圖格棋盤尺寸；TW v22 全部 319 張地圖的 `.bmd` 皆為 13×15，見 `TILE_BOARD_ROWS/COLS`，第十三輪第五回合更正，原為 64）、`spawner_slot<8`。**CA.exe 觀察**：反編譯 call sites 包含 `CGOTileFixedBox::sub_45DA62`、`CGOTileMovableBox::sub_45DB25` 的箱子事件；只證明客戶端送出路徑，不證明官方服務端授權規則。有效 Fx kind 只在可分配 dynamic item index 時廣播 `S2C 180`；`0xFF`/無效 kind 或索引池耗盡不生成道具，但有效 ack 仍可能同步 `S2C 156`（座標僅在 row/col `<32` 時附帶）。C2S 125 沒有角色 slot 欄位；本專案以發送 session 的 local ordinal 0 對應 S2C 156 的 owner room slot，若無自有房間角色便忽略。C2S 125/131/132/133/139/141 的道具／物件同步事件共用本地每-session 20/s 上限（非 CA.exe 規則）；尚無伺服器側箱子／生成事件證明，仍是未消除的 client-asserted item-spawn 風險。 |
| **`126`** | Primary | `sub_4F3D22` | 死神降臨/急死階段進度確認：`u8 victim_slot (<8)` (-> `S2C 157`，忽略越界格位避免越界索引) |
| **`127`** | Primary | `sub_4EA2F2` | 卡丁車終點衝線 (`CKartComponent` `u8 slot`) 或開局載入完成確認（相容測試用）；伺服器僅在明確設定 `BNB_KART_FINISH_LAP` 且累積進度/時間檢查通過時結算，預設未設定並拒絕客戶端完成 claim；C2S 128 進度不是伺服器位置證明 |
| **`128`** | Primary | `sub_44F803 / 44FED9 / CKartComponent` | 過關檢核點 / 卡丁車圈數檢查點：`u8 slot_or_action, u8 lap_or_p1, u8 chk_or_p2`（`KART` 模式下只記錄單調且節流的客戶端圈數回報並廣播 `S2C 164`，不構成伺服器位置證明；`STAGE_CLEAR` 模式下目前拒絕未驗證 wave claim，不回送 `S2C 166`） |
| **`129/130`** | Primary | `sub_4F588D / 4F574C` | 子關卡／復活控制：`129`: `u8 code`（StageClear 復活 request，須符合伺服器冷卻/死亡狀態才回 `S2C 160`）；`130`: `u8 code[, u8 val]`，目前只接受 `code=1` 作載入就緒 ACK；`code=0` 不是客戶端授權的結算，未經伺服器驗證的子關卡 claim 不觸發 `S2C 166` |
| **`131/132`** | Primary | `sub_4F1525 / 4F165D` | Wire：`131` 道具掉落 (`u8 cnt, cnt*[u8 item_kind, u8 row, u8 col]` -> `S2C 180`)；`132` 批次圖格道具 (`u8 cnt, u16 p5, u16 p4, u8 item_kind, u16 p9, cnt*[u8 row, u8 col]` -> `S2C 151`)。serializer 的 `sub_695630`/`sub_695650` 寬度分別為 u8/u16。**CA.exe 觀察**：`sub_4F1525`、`sub_4F165D` 從客戶端 map/event-object 流程建立這些請求；不證明官方服務端會接受任意內容。**本專案現況**：playing-room gate、Fx kind 與 `<64` 格位檢查；131 的 64-entry cap 是本地限制，並要求精確 `cnt*3` 長度；132 使用 wire `u8` count（最多 255）並要求精確 `cnt*2` 長度。malformed/131 超 cap 整包拒絕；132 必須能原子取得整批所需的可用 dynamic index，否則不改 map、不 relay。兩 opcode 都受共享本地 20/s/session 限制。動態 index 池為 `[125,250)`：live index 不覆寫，只有未用或 accepted client pickup claim 已標記為 picked 的 index 可重用（不是位置／碰撞驗證）；目前最多 125 個同時 live 的 runtime item。這些仍是未驗證對應箱子、地圖事件或生成額度的 client-asserted spawn surface。 |
| **`133`** | Primary | `CGOTileStaticLucci::sub_50CC40` | Wire：`u8 item_kind, u32 life_a, u32 life_b, (u8 grid_a, u8 grid_b)+` (-> `S2C 170`)，無 count byte；CA.exe loop 每筆輸出兩個 `sub_695630` byte。**CA.exe 觀察**：該客戶端物件流程會送出此封包。**本專案現況**：playing-room gate、Fx kind 與 `<64` 座標檢查；本地要求 9-byte 固定欄位後有 0..64 個完整 pair（空 pair list 為 no-op），奇數尾端、超 cap 或動態 index 不足時整包不套用，並受 C2S dynamic-item 共享本地 20/s/session 限制。這些本地 limits 不是 CA.exe maxima；伺服器仍不驗證物件狀態、生成依據或次數，故有效欄位不等於已授權的 Lucci／道具事件。 |
| **`134`** | Primary | `sub_4E8E54` | 道具丟棄 / 傳遞同步：`u8 ((act<<4)\|(slot&0xF)), u8 kind, 4*u8 pos, u16 unk` (-> `S2C 171`)；slot 必須解析為發送 session 自有 room slot／local ordinal，否則忽略。 |
| **`135`** | Primary | `sub_4EA8FA` | 延遲與時間校驗：`5 * u32` (`double * 10000`) |
| **`136/137`** | Primary | `CNetSyncMan::sub_578D03 / 579EE3` | `136` 註冊同步物件 (`u16 obj_kind, raw[20]` -> `S2C 175`)；`137` 銷毀物件 (`u16 obj_id, u32 param` -> `S2C 177`)。本專案要求兩種 body 長度精確為 22/6 bytes；每局最多 512 個 live object，建立者必須佔有 `session.roomSlot`，server 對非零 u16 ID 避免碰撞；137 只轉送已追蹤物件的 owner 或現任房主請求，未知／已銷毀 ID 不轉送。兩操作分別本地限速 60/s/session；原擁有者離房時仍透過 `S2C 176` 將擁有權轉交現任房主。CA.exe call site 證明 client serializer 行為，不證明官方服務端採相同授權／quota。 |
| **`138/139`** | Primary | `sub_4E9C99 / 4FAF56` | `138` CA.exe `sub_4E9C99` 以 outbound `CSendPacket` 序列化 `u8 slot_bucket(0..7), u8 cnt, cnt*[u8 row,u8 col]`；每筆 pending cache node stride 為 12 bytes（內含 3 個 dword），serializer 只輸出 offsets `+4/+8` 的 row/col bytes，並非 12-byte wire records。已追到 `CBulaComponent::sub_4F9819 -> sub_4F90F3 -> sub_4FA9BD -> sub_4E9C46` 會依客戶端 tile-state 條件排入 slot bucket，再由 `sub_4E9D81 -> sub_4E9D39` flush；這支持 outbound 方向及上述 layout，至少確認一條 Bula client path。伺服器目前要求精確 `cnt*2` body、最多 64 筆／包（本地 fan-out cap）；越界 row/col pair 會略過，沒有有效座標時不 relay。slot 必須解析為發送 session 自有 room slot 或 local ordinal，並限速 20/s/session，成功座標映射為 `S2C 142`。tile-state 條件、slot bucket 在所有模式的完整語義及官方 server 對它的授權仍未知；靜態 client path 不證明官方 server 行為或 CA.exe 實機互通。`139` 僅限 Bula (`mode=2`) 圈地佔領 (`u8 room_slot, u8 cnt, cnt*[u8 row, u8 col], u8 drop_cnt, drop_cnt*[u8 item_kind, u8 row, u8 col]` -> `S2C 179`)；伺服器要求 `room_slot` 是發送 session 自己的已佔格位，領域座標限 row `0..12`、col `0..14`（`CBulaComponent::sub_4F93D6` 會先以 `15*row+col` 索引 13x15 暫存陣列）；drop 最多 64 筆（本地 cap）、完整 tuples 與 exact payload，且 `item_kind` 必須存在 Fx table（TW v22 fallback `0..130`，`0xFF` no-drop 不生成）；整批需原子取得 dynamic IDs並共享 20/s/session 限制。空／截斷／無有效領域格／超 cap 的 claim 不廣播或產生掉落 |
| **`140/141`** | Primary | `sub_4FB764 / 58585E` | `140` 僅限 Bula (`mode=2`) 的初始盤面請求 (`u8 0` -> S2C 178)。`141` item-drop wire 為恰 3 bytes `{ u8 item_kind, u8 gy(=row), u8 gx(=col) }`（第十五輪：`sub_58585E` 呼叫端以 `sub_4FC502` 的 `x/40、y/40` 取得欄與列，已核對）；伺服器現以 13×15 界限檢查（與 C2S 125／131 相同）；**CA.exe 觀察**：`sub_58585E` 的呼叫脈絡包含 `CGOInnerSoul::sub_4FCAFB`、`CGOOuterSoul::sub_4FD0F6`、`CGONpcBasicMon::sub_51A3D4` 等死亡／移除流程，但這不是官方伺服器授權規則的證據。**本專案現況**：有效 playing room、Fx kind、`<64` 座標及可分配 dynamic index 才廣播 `S2C 180`；spawn path 共用本地 20/s/session 限制。非 3-byte payload 走 integrity-warning 解析（該 warning path 本地限 10/s/session）。伺服器未驗證 soul/NPC 死亡或其他生成事件，故此為未消除的 client-asserted spawn 風險；後續撿取仍僅同步對局畫面，不直接增加持久化 Lucci 或背包道具。 |
| **`142`** | Primary | `sub_4E8A8A` | 撿取道具 (-> `S2C 141`)：`u8 local_slot, u8 item_idx, u8 gy, u8 gx`。**第十五輪座標證實**：`gy`＝列（0..12）、`gx`＝欄（0..14），取自客戶端 13×15 圖格（`sub_4E154E` 掃描 `this+19133` 列 × `this+19130` 欄，`sub_4E10A1` 以 `15*row+col` 索引）。伺服器現拒絕界外座標（`gy≥13` 或 `gx≥15`），不消耗道具；**不比對道具實際位置**（道具位置未保存，模擬位置語意未證實）；僅由存活且擁有該格位的參賽者撿取已由 Fx 地圖表或對局內生成登記的 `item_idx`，未知 index 不回播；每局重複撿取只同步一次。伺服器目前未驗證 client-reported 位置／碰撞／距離，接受後可標記動態 index 已被 picked，供後續生成安全重用；不直接增加持久化 Lucci 或背包道具 |
| **`143`** | Primary | `sub_587967` | 金旗道具撿取通知 `{ str item_name, u8 item_idx, u8 item_kind }` (`Item/ItemGoldFlag`) 或相容完整性警告 `{ u8 severity, str message }`（寫入 `/api/reports`） |
| **`144`** | Primary | `sub_506A9B / 50E5BE` | `SURVIVAL` / `STAGE_CLEAR` 玩家延遲重生通知 (`u8 slot`)；非重生模式相容為玩家淘汰觸發（`CA.exe` 原生陣亡由 `C2S 113 sub=4` `sub_4EE839` 送出）。本伺服器只接受角色所屬 session 回報自己的 slot；Practice 房主可回報自己的 AI，時間炸彈則走伺服器內部路徑。 |
| **`145`** | Primary | `sub_4EA141` | 回應 `S2C 182` 開局就緒：`u8 ready_flag`（推進房間格位載入就緒狀態） |
| **`146`** | Primary | `CTimebombComponent` | 僅 `TIMEBOMB` (`mode=13`) 中仍有存活格位的參賽 session 可提交狀態請求：`u8 sub_op` (`1`=idle 20s, `2`=roulette 3s, `3 + u8 slot` / `5 + u32 slot`=轉移, `4`=爆破重抽 -> `S2C 183`)；其他模式、觀戰者與已淘汰的 session 忽略 |
| **`147`** | Primary | `CUDPPeerMan::sub_57BEF6` | P2P 直連成功通知：`u8 peer_slot, u32 elapsed_ms, u8 my_slot`（僅記錄對等直連狀態與統計，不以 `elapsed_ms` 覆寫 `session.udpIp`） |
| **`148`** | Primary | `sub_4EAB99` | 客戶端狀態/完整性診斷回報：`u8 slot_or_reason[, u32 char_sn, u8 code]`（更新 Session `lastDesyncReport` 與 Integrity Warnings） |
| **`149`** | Primary | `CUDPPeerMan::sub_57BEF6` | 請求伺服器 UDP 中繼（6 秒打洞逾時後觸發）：`u8 peer_slot`；本專案只在發送者自己的 slot 屬於 playing room、且 peer slot 是另一個有效 session 的 occupied slot 時回 `S2C 125`，否則忽略。UDP 轉送仍需獨立 endpoint／room 驗證。 |
| **`153`** | Primary | `CStageClearComponent::sub_50E705` | StageClear 通關/失敗結算：**`u8 local_slot, u8 stage_idx, u8 win_flag`**；伺服器要求對應 room/slot、stage 與伺服器端 `finishReady` 狀態一致；目前沒有可驗證的 StageClear objective 會設定 `finishReady`，因此只靠客戶端 claim 會被拒絕，不發 `S2C 148` 或結算獎勵 |
| **`UDP 0..4`** | UDP (`deg 0`) | `sub_4E9554 / 4E8FDD / 57928D` | 移動、放水球、特技、精準座標（`f64 LE`）與 NPC 同步 |
| **`UDP 5`** | ProbeUDP (`deg 0`) | `CCheckLadderRestrict::sub_55F708` | 送往 `tcp_port + 1` 之 NAT / 階級 UDP 探測 |

### 6.4 商城、轉蛋、公會、市集與雜項 C2S (`269..338`)
| Op | 通道 | 呼叫來源函式 | 精確欄位順序（Wire Layout） |
| :---: | :--- | :--- | :--- |
| **`269`** | **ShopOrPri** | `CShopStageNew::sub_536555` | 商城開啟/換頁確認：`u8 mode(0\|1)` |
| **`270`** | **ShopOrPri** | `sub_58B130` | **購買道具** (-> `S2C 199` + `198` + `194`)：`u32 item_id, u32 opt_or_slot[, str title | u32 target_item_id_or_sn]`（第十六輪證實：`sub_58B130` 以虛擬表 `+40` 寫兩個 `u32`，`+40` 指向 `CSendPacket::sub_695670`，其原語 `+72`（`sub_696100`）寫 4 bytes；第二十四回合以 PE vtable 與各寫入器本體逐一確認寬度：`+64`=1、`+68`=2、`+72`=4、`+76`=8、`+80`=變長區塊；**原生基本封包為 8 bytes，沒有 u16 數量欄**。`sub_58EAEF` 另依道具類型附加尾端：類型 38（永久變更券）附 `u32 *(this+52)`（與伺服器 `slot_type===38` 的 `u32 target` 一致），類型 36 先開 `CShopUserTitleDlg` 對話框（`sub_58C84B`，第二十四回合反編譯），僅在對話框回傳 3 時寫入 `str title`；`sub_58EAEF` 的送出條件讀取的 `v9` 在反編譯中未定義，故取消或未確認時是否仍送出未證實。伺服器的 9-byte、4-byte（`u16,u16`）與 `opt≥2` 當數量的分支為非原生相容路徑，見 OPEN_ITEMS 10.5、10.8）；`opt_or_slot=0/1` 選擇商城 token 已授權的本地角色，必須有對應 `session.localChars`，無效 slot 回 `S2C 199(5)`／`S2C 198(error)` 且不扣款；角色 Lucci 與背包歸該角色帳號，Cash 仍由 token 的 primary 付款帳號扣除（支援已授權的跨帳號 2P）；`slot_type==38` 永久變更券於扣款**前**依限時持有道具解析目標 `item_id` 或 `sn`；無效或已永久道具回傳 `S2C 199(5)` 不扣款，有效則扣款後轉為永久並消耗該券 |
| **`271`** | **ShopOrPri** | `sub_58013E` | 刪除背包道具 *(支援台版 `feat 26=0` 與選用密碼 `str sec_pass`)* (-> `S2C 194`)：`u32 item_id_or_sn[, str sec_pass], u32 bag_index_or_slot`（僅接受剩餘 4 位元組，或一個字串後剩 4 位元組；其他長度整包拒絕）（優先比對精確 DB `sn`，次依 `activeChar` 未裝備背包索引 `bag_index` 與 `item_id`，避免 2P 刪除格位 `1` 誤刪副角道具） |
| **`273`** | Primary | `sub_5816F4` | 同步裝備清單 (-> `S2C 194`)：`u8 op(0\|1\|2\|4), u8 char_slot, u16 cnt, cnt * [ u8 part_slot(255=卸下), u32 item_id_or_sn ]` (`op=1\|4` 尾隨 `u8 local_player_count(1\|2), u8 shop_exit_flag`)；無效 `char_slot` 不回退到 active character；本專案最多解析 64 pairs，count 超限或 payload 不足時不套用任何 prefix pairs（安全上限，非協定 maxima） |
| **`274`** | Primary/Shop | `sub_541682 / 594F84 / CShopStageNew` | **單件穿戴 / 卸下** (-> `S2C 194`)：`u8 slot, u8 equip_slot(255=卸下), u32 item_id_or_sn[, str item_meta]`（第四十二回合：僅接受精確長度 `u8 u8 u32` 或 `u8 u8 u32 str`，其餘整包丟棄且不改狀態；只接受 `session.localChars[slot]`；無效 slot 回目前背包同步但不回退／不改裝備；依 `CA.exe` `sub_598C89` 分類同類背包群組互斥替換，不誤卸不同類如水球 `slot_type=2` 與快速道具 `slot_type=1`；非空 `item_meta` 同步寫入背包道具欄）；或商城換角 (`u8 local_slot, u8 char_type`，同步主頻道快取) |
| **`275`** | Primary | `sub_48ED44` | `CShopTextDlg` 自訂道具文字 (-> `S2C 194`)：`u8 local_slot, u8 cnt, cnt * [ u32 item_sn, str text ]`；只寫入有效 `session.localChars[local_slot]`，無效 slot 不回退至 primary character；本專案最多接受 64 updates，會先完整解析全批次才寫入，count 超限或欄位不足時不套用 prefix（安全上限，非協定 maxima） |
| **`276/278/281`** | **ShopOrPri** | `sub_594353 / 59449A / 5943FB` | 分別請求 `fxstock.ini` (`S2C 193`)、`stringtable.ini` (`S2C 200`)、`packagemap.ini` (`S2C 210`) |
| **`277`** | **ShopOrPri** | `sub_589D78` | 請求刷新點數餘額 (`S2C 198`)：`0` bytes |
| **`279`** | **ShopOrPri** | `sub_52C5A2 / 58EBFE` | **贈禮 / 購買** (-> `S2C 238`（`3=NotRegisteredUser`, `4=PresentFor1/2`, `16=CannotPresentFor`）+ `198` + `194`，跨帳號贈禮同步雙方頻道＋獨立商店 `S2C 194` 並對收禮方頻道推送 `S2C 246(1)` 新紙條旗標)：`u32 stock_sn, str target_id, str msg[, str sec_pass], u8 confirm_flag(0\|1)`（`u8` 原生恆存在，缺省不再補 1；長度不符整包拒絕）（`confirm_flag=0` 且收禮人已持有該非消耗品時先回傳 `S2C 238(4)` 提示確認，確認後送 `confirm_flag=1` 完成贈禮；若收件匣已滿，本專案先在 DB transaction 內拒絕並回通用 `S2C 238(1)`，不扣款、不發物、不新增 memo，這是本地政策，不代表已確認的原生伺服器錯誤碼映射） |
| **`280`** | **ShopOrPri** | `sub_492CD9 / 492E5C` | **兌換序號** (-> `S2C 204`，對己/他方線上頻道＋獨立商店同步 `S2C 194` / `S2C 198`)：`str code, str recipient_id_or_empty` |
| **`282`** | Primary | `sub_4DD5D3` | 地圖表快取缺失或版本不符時送出：`0` bytes。伺服器回 S2C 205（每 IP 60 秒 30 次） |
| **`283`** | **ShopOrPri** | `sub_58BFE0` | **道具販賣轉 Lucci** (-> `S2C 212` `item_id` + `198` + `194`)：`u32 stock_sn_or_item_sn, u32 bag_index_or_slot`（恰為 8 位元組，其他長度整包拒絕）。客戶端先用所選道具欄位的 `v3/2` 顯示確認金額，並以 `sub_536B57` 檢查目前 Lucci 加該值未超過上限；request 不帶 payout。**本專案現況／伺服器政策**：優先比對精確 DB `sn` 與 `activeChar` 未裝備背包索引 `bag_index`；依 `price_lucci` 計算 `floor(price/2)`、最低 100，缺 catalog 時回退 500，`price_lucci=0` 及逾期道具拒絕，並限制持久 Lucci 為 `MAX_LUCCI=3,000,000`；超限拒絕時保留道具與角色裝備參照（已補 store 與 C2S e2e 回歸斷言）。CA.exe 的價格預覽支持「半價」路徑，但未證實本專案的最低值／無 catalog fallback；低於 200 Lucci 的目錄價格或缺目錄道具可能使預覽與 server policy 不同，需以可信服務端規格或實機測試確認，不據此單方面調整經濟規則。 |
| **`284`** | Primary | `CNexonClubDlg` / legacy compat shape | 靜態分析顯示原生 `CNexonClubDlg` 可提交 `u8 local_slot, str web_id, str web_pw`；它與舊跨場景密語 shim (`u8, str target, str msg`) 沒有已驗證的 wire discriminator。為避免把 web 密碼轉送給玩家，本伺服器僅消耗封包、不解析／回應／記錄／轉送；使用明確的 `C2S 20` 發密語。
| **`285`** | **ShopOrPri** | `sub_536DB3 / 5B76C2` | **問號箱 / 轉轉樂抽獎** (-> `S2C 214` status `2` `LUCCI_WON`；台版 `feat 23=0` 且 `qmarksfn.ssd` 缺席，禁止下發會空指標解參考 `dword_92AAF4` 之 `status=1`)：`0` bytes |
| **`286`** | **ShopOrPri** | `sub_5B621F` | 使用 `CCouponSlotWnd` 道具券 (`-> S2C 204` status `15` TW)：`u32 item_id_or_sn` |
| **`288`** | **ShopOrPri** | `sub_53809C` | **`SaveFxItem` / 購物車結帳** (`-> S2C 194` 或 `204 + 198 + 194`，依 `session.activeChars` 優先檢查已有背包 `sn` 才核對 `shop_catalog` 並同步頻道快取)：`u32 local_slot, u32 cnt, cnt * [ u32 sn_or_id, u32 a, u32 b ]`；反編譯的 `CShopStageNew` 先寫目前 `*(this+28166)`，同欄位亦傳入 per-character item lookup `sub_536A91`，支持此值為本地角色索引而非總額。伺服器只接受有效 `session.localChars[local_slot]`：無效 slot 的 `SaveFxItem` 不同步其他角色；購物車結帳回失敗與 cash error、不扣款。原生布局恰為 `8 + 12·count` 位元組（第四十七回合起伺服器精確比對，尾端多餘位元組亦整包失敗）。最多解析 64 entries；超限、payload 不足或尾端多餘時整包失敗、不買入已解析 prefix（安全上限，非協定 maxima）。角色 Lucci/背包依角色帳號歸屬，Cash 由 primary 付款帳號扣除 |
| **`289`** | Primary | `sub_549904` | **`CUserPageDialog` / `CMyPageDialog` 查詢個人檔案** (`str target_char_id` -> `S2C 224` + `S2C 220`)。需要已登入且有 active character 的 session。反編譯顯示 `CUserPageDialog::sub_549904` 先依 `profile_public || isSelf` 隱藏部分欄位，再送 C2S 289；由於 S2C 224 含 intro，伺服器對非本人私密檔案回傳成功但清空 intro，仍提供 S2C 220 avatar。這是與 C2S 66 相同的隱私邊界之保守伺服器側保護；S2C 224 在正式客戶端的顯示影響仍宜用實機驗證。 |
| **`290/292/293`** | Primary | `sub_53DEEA / 5495CD` | **情侶頁面同步**：`290` (`str partner_char_id` -> `S2C 221`)、`292` (`u8 local_slot, str couple_msg` 儲存情侶留言)、`293` (`str partner_char_id` -> `S2C 222`)。寫入 `292` 只接受 `session.localChars[local_slot]`，無效 slot 不回退至 primary character。查詢需已登入且有 active character；本專案以 `profile_public` 控制 `293` 文字訊息：目標是私密 profile 且非本人時，回傳空訊息；本人與公開 profile 可讀。`290` avatar/record 仍可查，與 `C2S 289` 對私密 profile 保留 avatar 的現行政策一致。此為本專案隱私政策，官方服務端可見性規則仍待實機／可信規格確認。 |
| **`294/295`** | Primary/ShopOrPri | `sub_4C99DC / 5364C7` | 進大廳統計查詢 / 進商城同步確認（`session.inShop` 時 `295` 亦回送 `S2C 103`）；若 `295` 含 local slot，只接受對應的有效 `session.localChars`，無效 slot 不以 primary character 回覆 |
| **`296`** | Primary | `sub_4A49D8` | 大廳社交狀態刷新 (`-> S2C 66 + S2C 69 + S2C 240`)：`0` bytes；伺服器要求已登入且有 active character，未認證連線只收到空清單/空 Top-3。 |
| **`297..300`** | Primary | `sub_4810F3 / 47F58F / 47FDCB / 47F5F7` | **紙條系統**：發送 (`297`，限 200 CP950 bytes；本專案對一般 memo 與商城禮物通知共用每收件角色 20 封的本地上限，store transaction 內強制、滿箱回 `S2C 242(14)`；CA.exe `sub_4838E8` 有 `ReceiverMsgBoxFull` 分支，但官方伺服端閾值未知；依收件方精準 `char_id` (`sn`) 推播在線目標 `S2C 246(1)`)、收件匣/未讀查詢 (`298` `[str char_id, u8 req_type]`: `0` 回 `S2C 243` 並標記已讀清除 `S2C 246`、`1` 輪詢未讀旗標回 `S2C 246`)、單封刪除 (`299` `[str char_id, u32 memo_id]` -> `S2C 244` 觸發 `C2S 298` 刷新)、全部刪除 (`300` `[str char_id]` -> `S2C 245` 觸發 `C2S 298` 刷新) |
| **`301..303`** | Primary/ShopOrPri | `sub_4C99DC / 4BC236 / 55195E` | 進大廳確認、情侶同步與商城換裝刷新。**`302` `COUPLE_PAGE_SYNC_ACK`**：送出點 `004BC236`，**0 bytes**（第三十六回合補入；`social.ts` 嚴格要求空包，有尾端即整包拒絕） |
| **`304..306`** | Primary | `sub_5BA82D / 5B9FD6 / 5BA899` | **情侶系統**：求婚 `304`=`u8 proposer_slot, str target_id, str message`（伺服器精確消費，其他長度整包拒絕）；回覆 `305`=`u8 addressed_local_slot, u8 action(0=decline, 1=accept)`；伺服器忽略未定義 action；分手 `306`=`u8 local_slot`。`304`／`306` 寫入只接受 `session.localChars[local_slot]`，無效 slot 不回退至 primary character。原生 `sub_5BAA90` 會保存 S2C 251 的目標 slot，`sub_5BDD63` 以該 slot 回覆；伺服器因此把待處理提案綁定到送達時解析的目標 `char_sn`／slot，slot 不符的 C2S 305 會被忽略且保留待回覆提案，避免 2P 回覆改指其他角色。 |
| **`307`** | **ShopOrPri** | `CGachaponDlg::sub_5C3330` | **玩轉蛋機** (-> `S2C 255`)：`u32 coin_sn`（伺服器精確 4 位元組，其他長度整包拒絕）；代幣 ID 由部署目錄配置，未配置時本專案目前以 1,000 Lucci 扣款作 fallback，這是 server policy 而非 CA.exe wire 常數或已確認官方價格（參見 README 環境變數表）。 |
| **`308/310`** | **ShopOrPri** | `sub_5BF559 / 58EBFE` | 關閉轉蛋/魔力籃介面、小屋格位確認；`310` 僅清理有效 `session.localChars[local_slot]` 的過期道具，無效 slot 不會回退至 primary character |
| **`309`** | **ShopOrPri** | `sub_58B871` | 密碼驗證買物（驗證登入密碼，失敗回 `S2C 199(14)` + `S2C 198(cash, 1)`）：`str pw, u32 item_id, u32 opt`。第四十三回合：原生此路徑僅於韓國遮罩（`sub_5CDBF2`／`sub_5CDBD9`）開啟時送出（台版不送）；伺服器改為精確消費（`tryStr` + 恰 8 位元組），在驗證密碼或扣款前整包丟棄其他長度。原生 `sub_44525F(item+20)==35` 之類型門控與目錄 `slot_type` 之對應**未證實**，未強制。 |
| **`311`** | Primary | `sub_4A4A0F` | 請求本地角色與公會資訊刷新 (`-> S2C 256` + `S2C 65`)：`0` bytes |
| **`312..315`** | **ShopOrPri** | `sub_5C1CBD / 5C0C05 / 5BF4F8` | **魔力籃系統**：抽獎 (`312` -> `S2C 257`：`u8 local_slot, u32 entry_id, u32 key_item_id(3001), u32 field, u32 left`，只接受有效 `session.localChars[local_slot]`；無效 slot 回失敗且不扣代幣／Lucci、不授獎；支援 `sn` 或 `item_id=3001` 扣幣並回顯對應鍵值；稀有獎勵透過 `S2C 58 (3002, prize_item_id)` 播報 `BasketItemPrize1`)、獎池 (`313 -> S2C 258`)、查詢內容 (`314/315 -> S2C 259`)；未配置 Basket token 時目前同樣採本專案 1,000 Lucci fallback，不代表已確認官方價格。 |
| **`316`** | Primary | `sub_529AFB` | 單伺服器模式請求進商城 (`u8 local_char_slot` -> `S2C 261(1)` -> 客戶端發 `C2S 38`)；本專案僅在 `singleServerShopMode=true`、channel session 可進 Shop 且該 slot 對應有效本地角色時接受，否則回 `S2C 261(0)` |
| **`317`** | **ShopOrPri** | `sub_529A40` | 離開商城（`u8 local_char_slot` -> 重設 `session.inShop = false`，獨立商城 TCP 亦依配對主頻道 `roomSn` 判斷：在房內回 `S2C 99(12\|19)`，否則 `S2C 99(11)`） |
| **`318`** | Primary | `sub_529D8E` | 商城模式 2 通知主 TCP：`0` bytes |
| **`320`** | Primary | `sub_4BB408` | 回應 `S2C 265`：`u32 a, str s, u32 b` |
| **`322`** | Primary | `CNexonClubDlg` (`L159434`) / legacy compat shape | 靜態分析顯示原生表單可提交 `str char0_id, str club_code`；與舊 `{ str from_char, str msg }` 大聲公 shim 沒有已驗證的 wire discriminator。為避免將俱樂部代碼全服廣播，本伺服器僅消耗封包、不解析／回應／記錄／轉送；原生大聲公使用 `C2S 72 -> S2C 77`。
| **`323`** | Primary | `sub_4BAC7B` | 檢查跳蚤市場開關 *(台版 `feat 28=0` 回傳 `S2C 269(0)`)*：`u8 a, u8 b` |
| **`321,324..330`** | Primary | `CUserMarketStage` | *(台版跳蚤市場可用性、列表與交易功能停用；此限制不代表獨立 C2S 329 handler 未實作)* `321` 回傳 `S2C 269(0)`、`324` 離開跳蚤市場導回大廳或待機室 (`S2C 99`)；C2S 329 客戶端 serializer `sub_573F64` 僅送 `u8 local_slot, u32 dialog_amount`（也呼叫客戶端 Lucci 上限 helper），wire payload 沒有付款帳戶或兌換率欄位。**本專案現況／伺服器政策**：`session.account.id` 扣 Cash、只有 `session.localChars[local_slot]` 對應的有效 slot 才能加 Lucci；無效 slot 回 `S2C 198 + 276` 錯誤且不扣 Cash、不改任何角色資產。現行比率為 100 Lucci/Cash，並受本專案 `MAX_LUCCI=3,000,000` 檢查；成功時同步配對頻道 `S2C 211/19`。雙獨立帳號 2P 測試核對的是這條現行程式路徑；付款者與比率仍非已證實的官方伺服器規則，須由可信服務端規格或實機互通另行確認。 |
| **`332/333/337/338`** | Primary | `sub_4B8F3F / 4BAE58 / 4AEE8E / 4B94A6` | 遙測與檢查回應封包。`337` wire 為 `str cmd, str arg`；**CA.exe 觀察**：`L110896`、`L157801`、`L282014` 呼叫點位於 Chat/Game/Shop client code。**本專案現況**：只允許已認證的 `channel`/`shop` role 進入 GM dispatcher；受保護指令仍依 account GM flag 授權，credential-only `login` socket 被拒；`C2S 16/22` slash commands 亦先做 role gate。這是伺服器授權政策，不宣稱已證實官方服務端的階段規則。`/sc UpdateFxItem` 是庫存同步，不是資產授予；其他指令含 `/kickoff /notice /mute /unmute /ban /unban /lucci /cash /rank /hackban /grant /slotpct /who`，可同步目標 channel/Shop socket 與 2P 角色。`338` 回傳 `S2C 289(0)` 解除階級限制旗標。 |

---

## 7. 核心共用封包結構

### 7.1 `SlotAvatar3B`（3 位元組角色格位狀態，用於 `S2C 102, 104, 113, 153`）
`sub_4B1B8B` / `sub_4DA4C9` / `sub_5A645F` / `sub_5A6AC3`：
- `byte[0]`：
  - Bit `0` (`& 0x01`)：**格位開關**（`0 = 開啟`, `1 = 關閉`）
  - Bit `1` (`& 0x02`)：**房主旗標**（`1 = 房主`, `0 = 房客`）
  - Bits `2..4` (`& 0x1C`)：**準備狀態**（`0x00 = 未準備/房主`, `0x04 = 已準備`, `0x1C = 對戰中`）
- `byte[1] & 0x3F`：**角色 ID**
- `byte[2] & 0x1F`：**顏色 ID**

### 7.2 `CUser`（`sub_4A42E8`, `L148172`）與 `UserSimpleInfo`（`sub_4A4FBD`, `L148814`）
兩者同為 14 個連續欄位 `(str, u8, u8, u32, u16, u32, u32, u32, u32, u8, u16, u16, u16, u16)`，欄位配置完全共用（唯 `charType`/`guildUnk` 依用途區分）：
- **`CUser`（`S2C 102, 113`）**：
  1. `str char_id` · 2. `u8 char_type` · 3. `u8 grade(0..10)` · 4. `u32 ladder_pts` · 5. `u16 level` · 6. `u32 id_deco_item_id` (`CIDDecoEffector`) · 7. `u32 level_icon_item_id` (`CLevelIconEffector`) · 8. `u32 guild_id` (`sub_4D36DA`) · 9. `u32 role_flag(0\|4觀察\|120GM)` · 10. `u8 gender` · 11. `u16 guild_id_or_0` · 12..14. `u16 equip_1, equip_2(grade_deco), equip_3`
- **`UserSimpleInfo`（`S2C 66, 69, 240, 256`）**：
  1. `str char_id` · 2. `u8 is_online` · 3. `u8 grade(0..10)` · 4. `u32 ladder_pts` · 5. `u16 level` · 6. `u32 id_deco_item_id` (`CIDDecoEffector`) · 7. `u32 level_icon_item_id` (`CLevelIconEffector`) · 8. `u32 guild_id` · 9. `u32 role_flag` · 10. `u8 gender` · 11. `u16 guild_icon_ver` · 12..14. `u16 equip_1, equip_2(grade_deco), equip_3`

### 7.3 `CSetPlayerPacket` 與 `CSlotAccessoryPacket`（`S2C 102, 113, 153`）
- **`CSetPlayerPacket`**（`sub_437337`, `L53482`）：
  `u8 slot` -> `u32 user_sn` -> `u8 has_ext` -> `u8 local_idx` -> `u8 slot_state` -> `u8 unk` -> `[if has_ext != 0: u8 ext_val]` -> `raw[3] avatar3b` -> `PlayerPacket` -> `u32 guild_id` -> `u8 couple_flag` -> `[feat 15: str couple_nick, u32 couple_val]` *(台版啟用)*
- **`CSlotAccessoryPacket`**（`sub_437484`, `L53547`）：
  `u8 equip_cnt` (`!=0`: `u8 unk, equip_cnt*[u8 part_slot, u16 item_id]`) -> `u8 stock_cnt` (`!=0`: `u8 unk, stock_cnt*[3*u32]`) -> `u8 f1, f2, f3` -> `u32 val_33` -> `u8 extra_cnt, extra_cnt*[3*u32]`

### 7.4 `RoomInfo`、`RoomInfoLite` 與 `RoomDelta`（`S2C 82 / 84 / 85`）
- **完整 (`82`: `sub_4C1B1B`)**：`u32 room_sn, str title, u8 mode, u8 map_sub, u8 state_flag, u16 map_id, u8 cur_players, u8 max_players, u8 has_pw, u32 rule_flags, u8 item_mode`
- **精簡 (`84`: `sub_4C1C0A`)**：同上，但**省略 `state_flag` 與 `map_id`**
- **局部差異 (`85`: `sub_4C32E4`)**：`u32 room_sn, u8 mask` — **必須嚴格依照以下順序檢查位元**：
  - `0x01`: `u8 state_flag`
  - `0x02`: `u16 map_id, u32 rule_flags`
  - `0x04`: `u8 cur_players`
  - `0x08`: `u8 max_players`
  - **`0x20`**: `u8 mode` *(注意：`0x20` 在 `0x10` **之前**讀取！)*
  - **`0x10`**: `str title`
  - `0x40`: `u8 item_mode`
  - `0x80` (`(i8)mask < 0`): `str title, u8 mode, u8 has_pw, u8 map_sub`

### 7.5 `InventoryItem`（`sub_594ECF`, 用於 `S2C 194`）
本地實作的每角色背包上限預設為 `MAX_INVENTORY_ITEMS_PER_CHARACTER = 400` 列（wire 上限，可由 `BNB_MAX_INVENTORY_ITEMS_PER_CHARACTER` 調低，不可提高），`meta` 上限 128 CP950 bytes（`MAX_INVENTORY_META_BYTES`）。這兩個值是本地政策，並非 CA.exe 規格；2 角色 × 400 件 × 最壞 meta 的 S2C 194 body 約 121.6 KB，低於 `0x1FFFE` frame 上限。
`u32 item_id`, `u8 part_slot` *(`equipped ? slot : 255`)*, `u32 item_sn`, `str meta`, **`f64 LE ole_variant_date`** *(永久道具 `expires_at_ms <= 0` 固定寫出 `100000.0`；限期道具為自 1899-12-30 起算之天數)*, `u32 qty_or_uses`, `u8 equip_flag`。

**伺服器端資料政策（非協定常數）：** 角色背包列數超過上限時，任何新增（購買、購物車、送禮、序號、道具券、轉蛋、交易、管理發放、`/grant`）都會在同一 SQLite transaction 內以通用錯誤拒絕，不扣款、不改背包。既有超出上限的角色不會被刪除，啟動時 `[inventory]` 警告列出其數量。過期但未清除的列仍計入上限，玩家進入商店或確認槽位時才會清除。

### 7.6 內嵌 SmartStream 標頭（`sub_6991E0`, `L598132`）
`u8 magic (0x18)` -> `u32 payload_len` -> `raw[payload_len]`（`0` bytes 代表空串流）。

### 7.7 `HWID 16B`（`sub_65C2F0`）
`MAC[6] || VolumeSerial[4] || Checksum[2] || Padding/SupportId[4]`，原樣送於 `C2S 2` 與 `C2S 11`。

### 7.8 `.i16` 公會徽章格式（`CDataI16Dyn::sub_59A5AD`, `sub_66C8F0`, `sub_66FFD0`）
所有整數皆為 **Little-Endian**：
1. 檔頭 (`16B`)：`u32 frameCount (= 1), u32 reserved (= 0), u32 width (= 16), u32 height (= 16)`
2. 影格描述 (`frameCount * 28B`)：`s32 left, top, right, bottom, hotspotX, hotspotY, flags`
3. 結尾 (`4B`)：`u32 0`
4. RLE 像素資料 (`sub_66C8F0`)：
   - `u8 mode`：`(mode & 0xC0) === 0xC0` (`0xFF`) 表示 **24-bit `[B, G, R]` 真彩**；否則為 16-bit RGB565。
   - RLE 指令（`count = cmd & 0x3F`, `1..63` 像素）：`(0x80 | count)` 跳過透明色鍵；`(0x40 | count) + [B, G, R]` 重複同一色 `count` 次；`(0x00 | count) + count*[B, G, R]` 直接寫入像素。

本專案 guild-icon server builder 固定產生單影格 16x16 24-bit `.i16`。`decodeGuildIconI16()` 是本地測試／檢查 helper，不是 server 的不可信 input parser；它只支援 24-bit RLE，對任一 RLE run 超出像素平面或最終未填滿平面都拒絕，另以 frame count 64、每維 512 作本地 allocation guard。這些不是官方格式 maxima，也不代表完整支援多影格或 RGB565 變體。

### 7.9 關鍵子協定與狀態碼對照（`server/src/protocol/opcodes.ts`）
| 群組 | 數值與語意（對應 `CA.exe` 原生分支） |
| :--- | :--- |
| **`C2S 113 -> S2C 144`** (`GAME_EVENT_ACTION`) | `0`=BubbleTrap, `1`=Revive, `2`=Die, `3`=Unknown3, `4`=Eliminated（低 nibble 是 victim slot；伺服器只接受該 session 自有角色，Practice 房主可回報 AI；忽略偽造 killer slot，原生 `sub_4EE839` 傳 `255`）, `5`=TeamWipeoutRespawn, `6`=SpawnEffect, `7`=Status6, `8`=Shield, `9`=Status8, `10`=MountChange, `11`=DartHit, `12`=WaterBombHit, `13`=VehicleStatus, `14`=NpcHit, `15`=State15 |
| **`C2S 108 -> S2C 139`** (`BOMB_MOVE_ACTION`) | `0`=MoveStop, `1`=Throw, `2`=Push, `3`=Roll, `4`=Bounce |
| **`C2S 118`** (`NPC_AI_EVENT`) | `1`=BOMB_ATTACK, `2`=HIT, `3`=MOVE, `4`=STATE；僅接受對局中的房主且 StageClear 拒絕；`1/3` 會轉發 `S2C 138` 炸彈同步，並非伺服器驗證的 NPC 目標證據 |
| **`C2S 128`** (`STAGE_CLEAR_CHECKPOINT`) | `KART` 模式為客戶端進度 claim（非位置證明）；`STAGE_CLEAR` 模式下 wave/action claim 未驗證時被拒絕，不推進 `S2C 166` 或結算 |
| **`S2C 126`** (`EXCHANGE_STAGE_STATE`) | `0`=Idle, `1`=Entering, `2`=Active, `3`=LocalLocked, `4`=BothLockedConfirmEnable, `5`=ConfirmedWaitingPeer, `7`=Done |
| **`S2C 127` / `C2S 100`** | `S2C 127` (`1..18`): `1`=CancelLock, `2`=LockSelf, `3`=LockPeer, `4`=PeerConfirm, `5`=Completed, `6..18`=Cancel/Busy/Error; `C2S 100`: `1`=Unlock, `2`=CancelNo, `3`=LockWithItems, `5`=ConfirmYes, `6`=Leave, `7`=Reset, `11`=Abort |
| **`C2S 273`** (`BATCH_EQUIP_OP`) | `0`=EquipSnapshot, `1`=CommitAndClose, `2`=PreviewChange, `4`=CommitShopExit |
| **`S2C 79/80/81/88`** | `79` (`CREATE_ROOM_RESULT`): `0`=OK, `1..8`=Err; `80` (`JOIN_ROOM_RESULT`): `0`=OK, `1`=WrongPwd, `2`=CantJoin, `3..8`=Err; `81` (`QUICK_JOIN_RESULT`): `0`=OK, `2`=CantFindEmptyRoom, `3..6`=Err; `88` (`PRACTICE_CREATE_RESULT`): `0`=OK, `2,3,8`=Err |
| **`S2C 148`** (`GAME_RESULT`) | `SLOT_TYPE`: `0`=Empty, `1`=Human, `2`=AI; `OUTCOME`: `0`=Win, `1`=Perfect, `2`=Lose, `3`=Draw; `WIN_TEAM`: `0..7`=Team, `254`=Draw, `255`=None; `NICE_BANNER`: `0`=None, `1`=Win, `2`=Lose, `3`=Draw |
| **`S2C 153` / `S2C 212`** | `S2C 153`: `0`=Prepare(`12`), `3`=Practice(`19`); `S2C 212` (`RESELL_RESULT`): `0`=OK, `1`=InvalidItem, `2`=Err |
| **`S2C 242` / `S2C 252`** | `S2C 242` (`MEMO_NOTIFY_CODE`): `10..17`; `S2C 252` (`COUPLE_PROPOSE_RESULT`): `4..13` (`12`=Accepted, `11`=Rejected) |
| **`DYNAMIC_ITEM_INDEX`** | `MIN=125`, `MAX=249`, `UNSET_SENTINEL=250`（`S2C 151` / `180`） |

---

## 8. 伺服器架構與 `CA.exe` 一致性實作備忘

### 8.1 核心開發與實作常見陷阱與檢查項目
1. **CRC32 演算法／key／輸入錯誤**：不可使用 `zlib.crc32` 或 `Bun.hash.crc32`。必須實作 MSB-first `0x04C11DB7`、`init = rolling_key`（整數，不是 `seed_byte`）、無結尾 `~crc`，並對解密後／原始的明文 payload 計算（`ccrc32`）。
2. **方向性首位元組、問候步進與 Base/Connect 差異**：S2C 使用 `((active_header_seed+231) ^ (102+key)) & 0xFF`，C2S 使用 `((active_header_seed+231) ^ (192+key)) & 0xFF`；初始 greeting 的 active seed 是 `greeting_seed_byte`，問候解析後依靜態反編譯推論改為 greeting `sockKey` 的低位元組。兩方向 rolling key 各自從 `40` 起並每個有效封包加 `3`。即使問候封包為 `deg 0`，收完後 `recv_key` 仍由 `40` 加到 `43`。Primary 使用 **`Connect 0`（`P + 3`）**；GuildIcon 使用 **`Base 0`（`P + 4`）**，Shop 也使用 **`Base 0`** 並附 `u8 11`。deg-0 parser 會查 S-Box，但 opcode `0` 固定映射為 `0`，不改變問候線上 bytes。
3. **Greeting S-Box 種子範圍限制**：只有 degree-0 greeting 的 `greeting_seed_byte` 必須為 `0..15`（兩張 S-Box 僅有 16 列）；不要把這個限制套用到問候後的 u32 `sockKey` header seed。
4. **問候後 `deg` 不對稱**：問候後 `CA.exe` 強制設 `recv_degree = 3`（`Base`、`P + 7`、對明文 payload 計算 `CRC8(rolling_key & 0xFF)`），而傳送 C2S 時固定為 `deg = 2`（`P + 5`，同樣以明文 payload 計算 CRC8）。
5. **練習室 `S2C 104` 的 `isAi` 欄位**：`CPrepareStagePractice::sub_4D0980` 會將 `S2C 104` 尾端位元組解讀為 `isAi`（非 0 會多讀 `u16 aiLevel`），而一般待機室則當成 `slotState`。因此練習室中的人類格位尾端必須傳 `0`！
6. **OLE Automation 日期（`f64 LE`）**：`S2C 194, 204, 238` 的期限時間戳採用 8 位元組 Little-Endian IEEE 754 `VariantTime`：`oleDate = unixMs / 86400000 + 25569`。
7. **2P 共用開局與 UDP `gamePort + 1`**：`CA.exe` 的 `CGameStage::sub_4F61B4` 與 `sub_55F830` 將對戰 / 進場 UDP 封包送往 `gamePort + 1`；本專案預設 Game TCP `27020`，因此預設 UDP relay 為 `27021`（不是協定固定 port）。2P 同機副角共用房主操作，不需也無法單獨按準備。
8. **`Fx.idx` / `Fx.idd` 道具表同步**：`Fx.idd` 中 `maskId === 0` (`flags === 0`) 為明文儲存，非 0 則依 `sub_6731A0`（`0x9C6C95CE` + `i*i*(i+966)*(i+2020)`）解密；`.bmd` 格位以 0-based `ObjectTable` 索引對應 `TileInfo` 類別（`2` = 可破壞箱子），伺服器以 `S2C 113` `room_key` 模擬完全一致的 LCG 道具表（動態道具索引範圍為 `125..249`，`250` 為未設定哨兵），使 `C2S 142 -> S2C 141` (`item_kind`) 不再觸發 `C2S 148(3)` 異常移除。Fx 資源讀取另有本地上限：`Fx.idx` 最多 64 MiB、100,000 筆 entries、單一資源名稱最多 1,024 bytes；單一 `Fx.idd` entry 最多 32 MiB。Map BMD parser 另限制維度 256x256、spawn point 256、override/fixed-drop 各 512 筆、rule name 1,024 bytes；解析後 BMD cache 為最多 512 張的 LRU。檔案載入器在同一個已開啟的 fd 上檢查大小並有界讀取，entry allocator 會先驗證 range/size 再配置；超限或截斷的 BMD 會停用該 map metadata。以上均為伺服器資源政策，不是已確認的 CA.exe 格式 maxima。
9. **統一 Opcode / 常數註冊表（`server/src/protocol/opcodes.ts`）**：`C2S_OP` 註冊 181 個 opcode 值，`S2C_OP` 註冊 229 個值；另含 `UDP_OP`、`MTUDP_CONTROL`、`CONNECT_OP`、`STAGE_ID`、`ROOM_MODE`、`CHANNEL_TYPE`、子協定動作碼與錯誤碼，並提供 `1:1` 反向查表，伺服器與測試套件共用同一份常數。`181/181` C2S 測試只以 opcode-only（無本文）封包確認沒有落入 unhandled fallback；這些不完整封包會由 Router 辨識為截斷並關閉測試 session。缺少 2-byte opcode 的完整 frame 也會關閉 session；只有 `PacketTruncatedError` 被視為這類輸入錯誤，其他應用程式 `RangeError` 仍會向上傳遞。該測試僅證明 opcode 分派識別，不證明有效封包格式、回應、狀態轉移或功能已完整實作，更不構成 CA.exe 實機互通證據。

---

## 附錄 A：`CA.exe` 原始 S-Box 對照表 (`byte_923D10` & `byte_924D10`)

兩張各 4,096 位元組（`16 rows x 256 bytes`）之查表在所有 16 列皆精確互為反函數（`byte_924D10[r*256 + byte_923D10[r*256 + x]] === x`）。

- **`byte_923D10`（加密 S-Box，SHA-256 `6eee0700c7096c57a992b1cf787e06d2b661cfb0fd8871c481e089c3a55fabfe`）**：
```text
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
```

- **`byte_924D10`（解密 / 反 S-Box，SHA-256 `89a66b67ca44457bc782c85cffff41abb45930c723983fd03bd9f2bc20b331d7`）**：
```text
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
```
xSO80/cxR6QLYQ
CnDjZqm9GRFExqEwavpXDqe5/GtD2ZsiOTKJ/nfQKVYGE+3wntQkCeh2oo0u5RhJvCAAASVE9OYj
+5mKUxsUFanSbGV09S3D49DsZ6w/uEgGRcACvH5jMi/4zirx7yxRH9rttpLh6bpmKEEWWb8pM0KJ
S33P5eRAyVbRnvmujG3/R6Dzp8bfVcecYHNOgdaD8DRGgPaOzDrEvo3bIaX3t8u063pUaj3uZA38
vTB7ubUQK1gYJm5PeFvUa+fConxQDwc7EQVd1ZeYMRdfwc2dHf2xm0x3CoQZDKM1C+A8cugIi9lN
Wtf6rUogLpQk3aikYo844lzYiKGqUtN/sGlvGsqCsqZXXhNJkXDcInF56g4eEv4clTlhmpMnCYeQ
hd6faKsElq/yA3U2xYa7s0N2Nz7IAAFnLYSiM+rdDFVDRdZ1xwRb8vacFCIX86u21zzTTUF7cPGk
KNDaETYTNGrBT/h+pmzigtLKYNV6SR3LhdFKqUskTPWDtessOqhv2/fp7m3IJo3YwH0PZNmGEGij
K5Cni0Z0TokSoS8NvMSZOI/DeUgOKRgqd4c5FlgZO+h8rFpSGpeBA2LvNZMFCaX81KC7Xh+0UOUV
I0ea4wcCIVG/57MnxVMImzJckZbNt/9XZrLJY50/+8wLa4ytsT3seEQ3VrA+QLqvLhvhnh7CIGVf
gHKYqkLmHN6+3+Qwf5XGMdz6ilT+va6IkrifWZQlYV35aXbO9HEG/e254ArwjnNuzw==
```
