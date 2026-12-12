# ASSET_INVENTORY — 客戶端資產盤點（台版 BnB 根目錄）

> 本文件依 `server/scripts/assets/inspect_assets.py`（標準庫，唯讀）與 `CA.exe` 反編譯（根目錄 `CA.exe.c`，Git 追蹤）交叉核對。
> 標記：**[已證實]** 已由位元組與反編譯雙方獨立驗證；**[未證實]** 尚未查證，不得當作規格使用。
> 重新產生：`python3 server/scripts/assets/inspect_assets.py --json /tmp/assets/report.json`

## 1. 容器（.idx / .idd）

| 容器 | idx 密鑰（首 u32） | 客戶端 archive 呼叫（sub_6749C0） | 條目數 | idx 完整消費 | .idd 範圍錯誤 | mask≠0 |
| --- | --- | --- | ---: | --- | ---: | ---: |
| Fx | `0x719cab30` | `"Fx"` ↔ `0x719CAB30` | 3948 | 是 | 0 | 323 |
| CharTE | `0x05b201fc` | `"CharTE"` ↔ `0x05B201FC` | 3046 | 是 | 0 | 1 |
| EmoTE | `0x05b201fc` | `"EmoTE"` ↔ `0x05B201FC` | 3005 | 是 | 0 | 1 |

- **[已證實]** 三組密鑰皆與反編譯中 archive 開啟呼叫的常數一致（3/3）。`.idx` 首 u32 即密鑰，**不可**將 Fx 密鑰套用於 CharTE/EmoTE（第四十回合曾誤用而得 0 條）。
- **[已證實]** 條目格式：`u32 nameLen, name(CP950, NUL 截斷), u32 offset, u32 size, u32 maskId, u32 flags`。
- **[已證實]** `.idd` 解密（`maskId≠0`）採 `fxidx.ts` `decryptFxIdd` 之形式；`maskId==0` 為明文。
- **[已證實]** `.idd` 首 u32 為計數欄位：Fx=4、CharTE=0x2c（44）、EmoTE=2。
- **[已證實]** 檔案載入路徑：`sub_6749C0` 以 `%s.idx`／`%s.idd` 開啟 archive（`wsprintfA`）。

### 1.1 Fx 內容分類（3948 條）

| 類別（前綴） | 條數 | 服務器用途 |
| --- | ---: | --- |
| Character | 839 | 客戶端渲染 |
| Etc | 395 | 客戶端 |
| Map | 319 | **服務器用**：`Map/*` 下標即 mapId（回退表 12 條一致） |
| Item | 209 | 道具定義來源（`Item/CoinGold` kind 60；`Item/ItemNeedle_Bazzi` kind 103） |
| Shop | 184 | 客戶端 |
| Wave | 157 | 音效（RIFF/WAVE） |
| Monster / Tile* / Game / NM 等 | 其餘 | 客戶端渲染／音效 |
| Attr | 3 | **服務器用**：`Attr/ItemAttr`、`Attr/BomberAttr`、`Attr/MapGroup` |
| ObjectTable | 1 | **服務器用**：`ObjectTable/ObjectTable`（頭部計數 1187 與服務器 objectNames 一致） |
| TileInfo | 1 | **服務器用**：`TileInfo/TileInfoList` |
| Speaker | 5 | UI 圖像（`Speaker/Bt_HotKey`、`DlgSpeaker_*`、`Img_Speaker`）；**非**道具定義 |

- **[已證實]** 總數 3948 = 70 個前綴類別之和。
- **[已證實]** 服務器 `loadFxGameData` 於 bun 1.4.5 得 `entries` 3948、`items` 131、`bombers` 11、`objectNames` 1187、`tileCategories` 899、`mapGroups` 3。
- **[已證實]** 服務器硬編碼之 14 個資源鍵（`Attr/*`、`Item/*`、`Icon/*`、`ObjectTable/ObjectTable`、`TileInfo/TileInfoList`）皆存在於 `Fx.idx`。`Character/Cxx`、`Map/*` 僅為註解模式。
- **[未證實]** `BomberAttr`／`ItemAttr` 頭部欄位語義；服務器僅使用解析結果。

### 1.2 Fx `.idd` 容器條目（mask≠0）

- **[已證實]** 319 條解密後為 `u32 csize(=條目長−8)、u32 usize(=zlib 輸出長)、zlib 串流`，319/319 吻合（即 `Map/*`）。
- **[已證實]** 157 條 RIFF/WAVE：156 條 RIFF 長度正確；`Wave/GameReady` 1 條 RIFF 長度欄位（17604）≠ 條目長−8（17785）。**原因未證實**，不影響已知用途（客戶端音效）。

### 1.3 CharTE / EmoTE `.idd` 條目

- **[已證實]** 索引完整消費，範圍全部有效。
- **[已證實]** 條目內容不符 zlib、ssi1、WAV、Bink 之已知形式（`classify` 結果為 other）。
- **[未證實]** 條目頭部為重複 u32 結構（如 `2c 00 00 00 | 02 00 00 00 | 2c 00 00 00`，CharTE；`02 00 00 00 | 02 00 00 00 | 01 00 00 00`，EmoTE），**格式尚未辨識**。`0x18` 首位元組與 `xml-like` 判定皆為假陽性，不可用首位元組分類。
- **[未證實]** 兩者的 mask≠0 唯一一條之語義。
- 名稱分類：CharTE — AvatarDeco 1204、Icon 762、CharDeco 597、CharDecoAdj 338、GradeDeco 84、BombDeco 36、IDDX 12、LadderDeco 10、Item 2、ObjectTable 1；EmoTE — Character 1110、Icon 917、Slot 767、IDDeco 187、Fanfare 12、Wave 11、ObjectTable 1。
- 服務器**目前不讀取** CharTE/EmoTE 內容（僅顯示於客戶端）。**[已證實]** 服務器載入之 `.idx`/`.idd` 只有 Fx。

## 2. ssi1 檔案（`ssi1` 魔數 `73 73 69 31`）

| 檔案 | 大小 | compFlag | adler32 | 內層 13+rem = 檔長 | 服務器讀取 |
| --- | ---: | ---: | --- | --- | --- |
| csysstr.ssd | 82481 | 1 | 一致 | 是 | `app.ts`（`csysstr`） |
| filterstr.ssd | 173 | 1 | 一致 | 是 | `app.ts`（`filterstr`） |
| stringtable.ini | 3961 | 1 | 一致 | 是 | `app.ts`（`stringtable`） |
| esfn.ssd | 39 | 0 | 一致 | 是 | 未讀取 |

- **[已證實]** 上述四檔皆為 `ssi1`，adler32（初值 0，覆蓋 `file[8:]`）與內層長度皆吻合。
- **[已證實]** 服務器於缺檔或解析失敗時回退為空 SmartStream，並記錄 `warnAssetFallback`。

## 3. 字型快取（.fft）

| 檔案 | 大小 | 結構（32 + block1 + block2 = 檔長） |
| --- | ---: | --- |
| CxUni.fft | 2949107 | 吻合 |
| CxUniBold.fft | 2949107 | 吻合 |
| CxUniGulim.fft | 2949107 | 吻合 |
| CxUniGulimBold.fft | 2949107 | 吻合 |
| CxDefault.fft | 278144 | **未吻合** |

- **[已證實]** 32 位元組頭，`block1 = w2×(w7+1)`，`block2 = w2×((((w3+2)×(w4+2)+7)//8)+1)`，於四個 CxUni 檔吻合。
- **[已證實]** `sub_676700` 以 `fopen(a3,"rb")` 直接讀取，**不經 archive**（L568471）；`CxUni.fft`／`CxUniBold.fft` 於 L568619–L568620 被引用。
- **[已證實]** `CxUni.fft` 與 `CxUniGulim.fft` 內容相同；`CxUniBold.fft` 與 `CxUniGulimBold.fft` 內容相同（重複檔）。
- **[未證實]** `CxDefault.fft` 的頭部與結構（不符上述公式）。服務器不讀取任何 `.fft`。

## 4. 其他檔案

| 檔案 | 大小 | 內容 | 狀態 |
| --- | ---: | --- | --- |
| nm.bik | 316380 | Bink 視頻（魔數 `BIKi`，`size-8` 欄位吻合，幀數欄位 90） | **[已證實]** 格式；**[已證實]** 由 `BinkOpen("nm.bik")` 開啟（L144696）；內容語義未證實 |
| Mp3dec.asi | 125952 | PE（MP3 解碼器，`.asi`） | **[未證實]** 內部結構與用途未解析；CA.exe 字串含 `mss32.dll`，但 `Mp3dec.asi` 之載入呼叫未證實 |

## 5. CA.exe 字串中的外部 DLL（僅為名稱存在）

已存在：binkw32.dll、mss32.dll、d3dx9_30.dll、dbghelp.dll、ddraw.dll、dwk.dll、ijl15.dll、nmco3.dll、nmcogame.dll、WFC.exe、patcher.exe、newpatcher.exe。
不存在：nda.dll、npa.dll、nmcosrv.exe、mp3dec.asi。

- **[未證實]** 字串存在不證明運行時呼叫關係。

## 6. 服務器資產載入鏈（現況）

| 資料 | 來源 | 備註 |
| --- | --- | --- |
| 地圖列表 | `Fx.idx` `Map/*`（319） | `FALLBACK_TW_MAPS` 12 條與下標一致 |
| 道具／爆彈人屬性 | `Fx.idx` `Attr/*` | `loadFxGameData` |
| 物件表 | `Fx.idx` `ObjectTable/ObjectTable` | 1187 項 |
| csysstr / filterstr / stringtable | 磁碟 ssi1 | 缺檔→空串流 |
| fxstock（商城目錄） | 由資料庫產生；啟動時補上 Fx `ItemAttr` 物品（120 件，kind 34–44 無資產不列） | `buildShopCatalogBytes`、`ensureFxShopCatalog` |
| multisvr | 由設定產生 | `buildMultiSvrBytes` |
| fxdynimginfo（S2C 189） | 空 SmartStream | `buildEmptyDynImgSmartStream`（**[已證實]** 服務器不提供內容） |
| channel list | 由設定產生 | `buildChannelListBytes` |

## 7. 未完成項（須查證後方可寫入規格）

1. CharTE／EmoTE `.idd` 條目頭部格式（重複 u32 結構）。
2. CxDefault.fft 結構。
3. Fx `Wave/GameReady` 之 RIFF 長度差異原因。
4. `Mp3dec.asi` 內部結構與載入點。
5. `BomberAttr`／`ItemAttr` 頭部欄位語義。
6. 服務器是否需要讀取 CharTE／EmoTE／nm.bik（目前無此需求證據）。
