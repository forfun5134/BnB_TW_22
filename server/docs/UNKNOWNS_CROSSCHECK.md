# UNKNOWNS_CROSSCHECK — 第四十回合交叉盤點（未知、疑慮、硬編碼、未實作）

> 本文件是第四十回合的整合盤點，對照源碼、`server/docs/OPEN_ITEMS.md`、`server/docs/PROJECT_AUDIT.md`、`server/docs/PROTOCOL_SPEC.md` 與 `CA.exe.c`。
> 機械計數由 `server/scripts/audit/scan_unknowns.py` 產生（可重現）；分類與處置為人工判斷，標註證據位置。
> **本文件不是「已完整」宣告。** 需外部證據或使用者決定的項目，本地無法單獨解除，見第 4、5 節。

## 0. 方法與範圍

1. **機械掃描**（`python3 server/scripts/audit/scan_unknowns.py --list`）：固定正規式、固定目錄，重跑即得同樣結果。
2. **既有總表交叉**：`OPEN_ITEMS.md` §3–§11、`PROJECT_AUDIT.md` 的「已知未實作」表與 UDP 盤點。
3. **源碼標記**：`TODO／FIXME／HACK／XXX` 在 `server/src/` 中為 **0**；未實作拋錯僅 5 處（見 2.5）。
4. **反編譯驗證**：只對本回合實際查證的項目標註「已證實」；其餘沿用原文件並標明來源。

**發現的可重現性問題**：`OPEN_ITEMS.md` §11.2 的計數（例如寬鬆尾端讀取 51、文字截斷 54）以手工 grep 得出，掃描範圍與樣式未記錄。本回合以固定腳本重算，結果不同（見 1 節），**舊數字不再作為依據**，以腳本為準。

## 1. 機械掃描基線（本回合）

| id | 數量 | 說明 | 範圍 |
|---|---:|---|---|
| LENIENT_TAIL | 43 | 可選尾端讀取，缺尾端靜默用預設：`remaining >= N ? read : default` | `server/src/server/handlers` |
| TEXT_SLICE | 64 | 文字截斷 `.slice(0, N)`（客戶端 UI 上限未證實） | `server/src/server`、`server/src/db` |
| OR_ONE_FALLBACK | 3 | `\|\| 1` 回退，可能掩蓋客戶端送來的 0 | `server/src/server/handlers` |
| CLAMP | 10 | `Math.min/max` 夾值，作用於客戶端輸入 | `server/src/server/handlers` |
| MARKER | 0 | `TODO／FIXME／HACK／XXX` | `src` |
| NOT_IMPLEMENTED | 5 | 未實作或不支援的明示拋錯（見 2.5；S2C 76 已於 R1 解決，不再命中） | `src` |
| UNVERIFIED_MARK | 41 | 源碼註解標示「未證實／unverified」 | `src` |

合計機械命中 166（不是 166 個缺陷；多數為已記錄的設計或待證項）。

## 2. 本回合查證與處置

### 2.1 已解決（有證據、已實作並測試）

| # | 項目 | 證據 | 處置 |
|---|---|---|---|
| R1 | **S2C 76 flag≠0 SmartStream 未實作**（`buildS2C76ChannelVersionCheck` 原本一律拒絕） | `sub_4B945F`／`sub_5D3E91`（`CA.exe.c` L422278）：`sub_6974B0` 讀 u8 flag，非零才 `sub_697660` 讀 SmartStream；else 分支讀本地 `channel2_??.ssd`（`sub_699410`，`CreateFileA`） | **已實作**：提供 `smartBlob` 時編碼 `u8 flag` + `smartStream(blob)`（`u32 len`＋位元組，與其他 S2C SmartStream 相同）；未提供仍拒絕。`server/tests/s2c-76.test.ts` 3/3。生產端仍不送出（觸發未證實，登記於 `unsent-builders`）。 |
| R2 | §4.1 Bun TCP backlog「型別未提供」 | 安裝的 `bun-types` 版本 1.4.5（與 `bun` 1.4.5 一致）中，`backlog` 出現 **0** 次 | **已證實（型別層與運行時源碼）**。`bun-v1.4.5` 源碼 `bsd.c` L1197 寫死 backlog 512；應用層不可設定，有效值 `min(512, somaxconn)`。見 OPEN_ITEMS 12.17。 |
| R3 | §10.4 文字上限的客戶端來源 | `CA.exe.c` 中 `SetLimitText`／`LimitText`／`EM_SETLIMITTEXT` **0** 次；`0xC5` 出現 2 次，皆為 `sub_66C560(0x24,0x69,0xC5)` 的 UI 版面模板 ID（非上限值） | **未找到證據**（負向結果）。維持原狀，列於第 4 節。 |
| R4 | `OPEN_ITEMS` §9 未呼叫構造器「58」 | 構造器 58 個；但 `buildS2C228ChatNotice` 同時服務 228、229、230，對應 **60 個 opcode** | 已於 `OPCODE_COVERAGE.md`、`PACKET_CATALOG.md` 更正為 60；登記理由已註明（`f071d82`）。 |

### 2.2 更正（先前文件錯誤）

| # | 錯誤 | 更正 |
|---|---|---|
| C1 | `PROTOCOL_SPEC.md` 第 475 行、`PROJECT_AUDIT.md` 第 345／351 行寫 S2C 76 builder「未實作」 | 已依 R1 更正 |
| C2 | `PROTOCOL_SPEC.md` §5 行 468 寫 S2C 55 為「0 bytes（NOP）」，依據 `L171347` | **第七十一回合更正：仍未解**。`sub_72D240` 不是 S2C 分派，而是出站序列化狀態機（OPEN_ITEMS §26.1b）；已排除 `CGOBomber::sub_4503B5`（L75882）與 CRT 函式。**引用失效**：`L171347` 位於 `CGameServerPacketHandler::possible_ctor_or_dtor_11`（`004BE255`），與分派無關。**S2C 55 NOP 未證實**，列為待查。 |
| C3 | **第七十一回合：已關閉（不是文件錯置）**。§5.5 已無 S2C 130 列；§5.6 的 270–275、277、280 為 `CUserMarketStage::sub_574380`（L331700）的接收分派，有反編譯依據（OPEN_ITEMS §26.1a）。伺服器不送是範圍缺口，不是文件錯誤。原敘述：`PROTOCOL_SPEC.md` §5.5 範圍 `104..130,267` 含 130；§5.6 範圍 `261,270..280` | `S2C_OP` 無 S2C 130、270–280；枚舉中 130 為 C2S `SUBSTAGE_CHANGE_LOAD_READY`、270 為 C2S `SHOP_BUY_ITEM`。**疑為文件表格錯置**，待逐一對照送出端。 |
| C4 | `OPEN_ITEMS` §11.2 的計數不可重現 | 以 `scan_unknowns.py` 為準 |

### 2.3 既有項目重新核對（維持不變，附新證據）

- **C2S 36 `REGISTER_PT_ID`**：原生 `str str u8`；服務器仍寬鬆（`auth.ts`）。**已由使用者決定嚴格化（D3）**；`auth.ts` 已改為整包精確消費，長度不符整包拒絕。
- **RESCUE_COIN 非原生尾段 `hasCompatTargetByte`**：**已由使用者決定拒絕（D4）**；`game.ts` 已移除兼容尾段，坐標後 1 位元組的尾段整包拒絕；既有 e2e 已改為原生 6 位元組觸碰。
- **文字截斷（64 處）**：客戶端上限來源未找到（R3）。

### 2.4 發現的新問題（需處理或決定）

| # | 問題 | 證據 | 建議 |
|---|---|---|---|
| N1 | `CA.exe.c` 為**已追蹤**檔案，但工作樹中被刪除（` D`） | `git ls-files CA.exe.c` 有輸出；`git status` 顯示 ` D CA.exe.c` | 曾依使用者決定以獨立 commit `a785c11` 刪除；其後依用戶明確指示放回根目錄並重新追蹤（本輪）。 |
| N2 | `.env.example` 的 `BNB_BIND_HOST=127.0.0.1` 與程式預設 `0.0.0.0` 不一致 | README 第 105 行明載「範本僅適用本機測試」 | **已說明，非錯誤**；維持。 |
| N3 | `references/` 未追蹤；文件已改指根目錄 `CA.exe.c`（Git 追蹤），不再引用 `references/` | `OPEN_ITEMS` §8 已揭露 | 維持 `references/` 不追蹤。 |
| N4 | `game.ts` 注釋改動已隨 `0f8cb57` 進入 commit，但未列於授權清單 | `git show --stat 0f8cb57` | 已由使用者決定接受（見 D2）。 |

### 2.5 未實作拋錯（機械掃描 NOT_IMPLEMENTED 命中 5 行，對應 4 項）逐一判定

執行前（R1 之前）的掃描另有 S2C 76 一行，R1 後已不命中，故此處不再列入。

| 位置 | 內容 | 判定 |
|---|---|---|
| `server/src/config.ts:254` | `qmarkTokenItemId` 需明確設定才能啟用「unsupported feature」 | **設計**：QMark 預設關閉，須營運者設定 token ID（PROJECT_AUDIT 已列） |
| `server/src/protocol/cp950.ts:73, 89` | 不可映射的 Unicode 碼位輸出 `?`（2 行，同一項） | **設計**：CP950 無對應時的固定回退 |
| `server/src/protocol/packet.ts:416` | 度 1..3 不支援初始 Connect 問候 | **協定限制**：Connect 問候僅度 0 |
| `server/src/protocol/smartstream.ts:102` | 未知 `compFlag` 拋錯 | **刻意拒絕**：只接受 0（未壓縮）與 1（zlib）；其他值不猜測 |

## 3. 需外部證據（本地無法閉合）

沿用 `OPEN_ITEMS.md` §3 的 16 項，不重複。摘要：Windows UDP／ECONNRESET 實機（3.1）、真實 CA.exe 互通（3.2）、keepalive 發送者（3.3）、`this+1900` 語意（3.4）、Ladder `05 00` 消費端（3.5）、NAT 探測送出端（3.6）、hole-punch 索引（3.7）、relay_mode 官方值（3.8）、legacy 中繼格式（3.9）、C2S 31 呼叫者（3.10）、SendMessageA 接收端（3.11）、官方經濟規則（3.12）、C2S 11 token issuer（3.13）、C2S 284／322 discriminator（3.14）、C2S 47／65 法定姓名（3.15）、服務端權威（3.16）。

**本回合新增的待查（本地可再查，但需反編譯深入）**：
- S2C 55 分派位置（C2）。
- S2C 130、270–280 的文件歸屬（C3）。
- S2C 14 vtable +200 實際函式（既有）。
- S2C 142 `gx/gy` 座標來源（既有，7.24）。
- 文字截斷的客戶端上限（R3，既有 10.4）。

## 4. 平台或協定限制（應用層無法解決）

沿用 `OPEN_ITEMS.md` §4 的 5 項。本回合對 4.1 補上 R2 的型別層證據。

## 5. 需使用者或營運者決定

| # | 決定 | 選項 | 影響 |
|---|---|---|---|
| D1 | `CA.exe.c` 根目錄檔案的處置（N1） | 還原／以 commit 刪除 | **已決定：以 commit 刪除（`a785c11`）** |
| D2 | `game.ts` 注釋改動（N4） | 接受／以新 commit 還原 | **已決定：接受**；僅注釋，行為不變 |
| D3 | C2S 36 `REGISTER_PT_ID` 嚴格化 | 嚴格／維持寬鬆 | **已決定：嚴格**（拒絕非原生長度） |
| D4 | RESCUE_COIN 非原生尾段 `hasCompatTargetByte` | 拒絕／保留 | **已決定：拒絕**（非原生長度封包） |
| D5 | 寬鬆尾端讀取（LENIENT_TAIL）是否逐一收緊 | 逐一查證後收緊／維持 | **已決定：逐一查證後收緊。** 第四十回合與第四十一回合已執行 14 個 opcode（C2S 5、21、35、46、77、82、84、87、101、271、279、283、304、307），依原生布局整包拒絕非原生長度，並同步修正 e2e 載荷。其餘 LENIENT_TAIL 18 處（本輪計數）**未查證或仍為可選尾段，維持現狀**，見 `OPEN_ITEMS.md` §12.10、§12.12 |
| D6 | S2C 55、130、270–280 文件歸屬（C2、C3） | 逐一查證並修正文件／暫不處理 | 文件正確性 |

## 6. 驗證

- `server/scripts/audit/scan_unknowns.py`：可重現，exit 0。
- `server/tests/s2c-76.test.ts`：3/3。
- `bun run typecheck`：exit 0。
- 完整 `run check`：見提交紀錄。

## 7. 誠實聲明

- 本文件**沒有**宣告所有未知已解決。第 3、4 節的項目需要外部證據；第 5 節需要使用者決定。
- 機械掃描只計數，不判定對錯；每個命中都需要人工分類，本文件只分類了 §2.5 的 5 處與 R1–R4、C1–C4、N1–N4。
- LENIENT_TAIL（43）與 TEXT_SLICE（64）的逐項分類**尚未完成**（D5 與 R3）。

## 8. 第五十一回合更正（以腳本重跑為準）

- **掃描器修正**：`LENIENT_TAIL` 正規式漏掉 `if (r.remaining >= N)` 寫法，先前記錄的「0」與「43」皆不可靠。修正後基線為 47；收緊 10 個 opcode 後為 34。詳見 `OPEN_ITEMS.md` §24.1、§24.3、§24.4。
- **C2、C3 已過時**：`PROTOCOL_SPEC.md` §5.5、§5.6 已於先前回合更正（S2C 55 標為未證實；270–280 在 `S2C_OP` 無定義）。本文件 §2.2 的敘述不再成立。
- 其餘機械命中（TEXT_SLICE 64、UNVERIFIED_MARK 47、OR_ONE_FALLBACK 4、CLAMP 5、NOT_IMPLEMENTED 5）的逐項判定見 `OPEN_ITEMS.md` §24.5。
- **仍未完成**：LENIENT_TAIL 34 處、TEXT_SLICE 64 處、§3／§4／§6 外部與營運項目。這些不能以本地程式碼單獨閉合，理由與所需證據見 `OPEN_ITEMS.md` §24.4、§24.6。
