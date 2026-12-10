# 文件索引與專案目錄

## 文件入口

- [專案 README](../README.md)：安裝、設定、執行方式、環境變數與管理 API。
- [協定技術規格](PROTOCOL_SPEC.md)：依 `CA.exe` 反組譯整理的 TCP/UDP framing、加解密、封包目錄與流程參考。
- [專案盤點與剩餘疑點](PROJECT_AUDIT.md)：本地證據能確認的修正、政策型硬編碼、刻意停用路徑與需外部證據解決的未知事項。
- [反編譯來源](../CA.exe.c)：根目錄已追蹤的 `CA.exe.c` 靜態反編譯原檔（保留原始字元 bytes，供協定 call-site 核對）。

## 目錄概覽

```text
.
├── .github/workflows/       GitHub Actions CI
├── docs/                    專案文件與協定規格
├── CA.exe.c                 靜態反編譯原檔（不參與建置或執行）
├── src/
│   ├── db/                  SQLite schema 與資料存取
│   ├── protocol/            封包、加密、編碼、遊戲資源解析
│   ├── server/              TCP/UDP/HTTP 伺服器與封包處理
│   └── tools/               本機設定與 multisvr.ssd 工具
├── tests/                   協定測試與 SimClient 端對端測試
├── *.exe、*.dll、*.asi      隨附的舊版 Windows 客戶端程式與相依元件
├── *.fft、*.bik             字型、影音等客戶端資源
├── *.idd、*.idx、*.ssd      遊戲資料與 SmartStream 素材
├── stringtable.ini          字串表素材
├── .env.example、.gitignore、.bun-version、tsconfig.json
├── package.json、bun.lock   Bun scripts、依賴與鎖定檔
└── README.md                專案使用者入口
```

### 為何客戶端素材仍在根目錄

根目錄的 `.exe`、DLL、資源與資料檔是既有客戶端素材；目前 `src/server/app.ts`、`src/protocol/fxidx.ts` 和部分測試會以專案根目錄為相對路徑基準讀取 `csysstr.ssd`、`filterstr.ssd`、`stringtable.ini`、`Fx.idx`、`Fx.idd` 等檔案。為避免只搬檔案就破壞啟動或測試，這些素材暫留原位。若要再收納到 `assets/`，應先引入單一可設定的資產根目錄，並同步更新伺服器載入、工具、測試與文件。

根目錄已追蹤的 `CA.exe.c` 是靜態反編譯參考；工作樹中的 `references/decompilation/CA.exe.c` 是另一份**未追蹤、由 `.gitignore` 排除且位元組內容不同**的副本，部分非 ASCII 註解／字串含有替代字元，不能作為可重現的來源。協定程式註解應指向已追蹤原檔。它不會被 TypeScript 編譯或伺服器載入。`data/*.sqlite`、`.env` 與產生的 `multisvr.ssd` 是本機輸出，已由 `.gitignore` 排除；`.env.example` 才是可提交的設定範本。

## 驗證範圍與限制

- `bun run check` 執行 TypeScript 型別檢查及 Bun 測試套件。
- `tests/e2e.test.ts` 使用專案內的 `SimClient`，不是實際 `CA.exe` 網路客戶端。
- 固定 wire vectors 是依反組譯公式推導的回歸測試，不是真實封包擷取。
- 因此測試通過可證明本專案程式與目前整理出的規格相互一致；**不能據此宣稱已完成 CA.exe 實機互通驗證**。

更新協定文件時，請明確標示結論來自靜態反編譯、專案內測試，或真實封包／實機互通；不要把三種證據混為一談。舊版協定的 cipher 與 CRC 亦不構成現代網路安全邊界，安全部署注意事項見 [README](../README.md) 與[協定安全性章節](PROTOCOL_SPEC.md#36-協定相容性與安全性界線)。
