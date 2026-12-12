#!/usr/bin/env python3
"""Merge existing evidence into server/docs/PACKET_CATALOG.md (read-only, standard library only).

Sources (no new verification is performed here; this script only aggregates and reports gaps):
  - server/src/protocol/opcodes.ts                 opcode numbers and names (C2S_OP 181, S2C_OP 229)
  - server/docs/PROTOCOL_SPEC.md  §5 (S2C), §6 (C2S)  documented wire layout text and handler column
  - server/docs/NATIVE_C2S_LAYOUTS.md              native C2S sender layouts (generated from CA.exe.c)
  - server/src/**/*.ts                             production references and the enclosing builder/handler function
  - server/tests/unsent-builders.test.ts           recorded dispositions of uncalled builders
  - server/docs/OPEN_ITEMS.md                      open-item references ("C2S n" / "S2C n")

Run from anywhere:  python3 server/scripts/assets/build_packet_catalog.py
"""
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
OUT = os.path.join(ROOT, "server", "docs", "PACKET_CATALOG.md")


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def split_row(line):
    # Split markdown table cells, honouring escaped pipes (\|).
    parts = re.split(r"(?<!\\)\|", line.strip())
    return [p.strip() for p in parts[1:-1]]


def opcode_table(text, marker):
    start = text.index(marker)
    end = text.index("} as const", start)
    body = text[start:end]
    out = []
    pending_doc = ""
    for line in body.split("\n"):
        m = re.match(r"\s*/\*\*\s*(.*?)\s*\*/\s*$", line)
        if m:
            pending_doc = m.group(1)
            continue
        m = re.match(r"\s*([A-Z][A-Z0-9_]+):\s*(\d+),", line)
        if m:
            out.append((m.group(1), int(m.group(2)), pending_doc))
            pending_doc = ""
    return out


def op_numbers(cell_text):
    """Parse an opcode cell: comma/slash separated numbers and a..b ranges (e.g. `321,324..330`)."""
    text = re.sub(r"[*`]", "", cell_text)
    nums = []
    for tok in re.split(r"[,/]", text):
        tok = tok.strip()
        rng = re.match(r"^(\d+)\s*\.\.\s*(\d+)$", tok)
        if rng:
            nums.extend(range(int(rng.group(1)), int(rng.group(2)) + 1))
        elif re.match(r"^\d+$", tok):
            nums.append(int(tok))
    return nums


def spec_rows(text, start_marker, end_marker):
    """Return {opcode_number: [(handler_cell, layout_cell, line_no)]} for one PROTOCOL_SPEC section.

    Op cell = first column when it holds numbers; otherwise (component rows such as
    `CBulaComponent` | `178`, `179` | ...) the second column.
    """
    s = text.index(start_marker)
    e = text.index(end_marker, s + 1)
    result = {}
    line_no = text[:s].count("\n") + 1
    for i, line in enumerate(text[s:e].split("\n")):
        if not line.startswith("|"):
            continue
        cells = split_row(line)
        if len(cells) < 3:
            continue
        head = re.sub(r"[*`]", "", cells[0]).strip()
        if head.lower() in ("op", "") or set(head) <= set(":- "):
            continue
        layout = cells[-1]
        # UDP framing rows (`u16 BE op=N ...`) reuse TCP numbers for a separate channel; they are not TCP entries.
        if re.sub(r"[*`]", "", layout).lstrip().startswith("u16 BE op="):
            continue
        if op_numbers(cells[0]):
            op_cell, handler = cells[0], (cells[1] if len(cells) >= 4 else "")
        elif len(cells) >= 3 and op_numbers(cells[1]):
            # component rows: | **`CBulaComponent`** | `178`, `179` | layout |
            op_cell, handler = cells[1], cells[0]
        else:
            continue
        for n in op_numbers(op_cell):
            result.setdefault(n, []).append((handler, layout, line_no + i))
    return result


def spec_orphans(text, start_marker, end_marker, known):
    """Rows in a PROTOCOL_SPEC section whose opcode numbers are absent from the enum (documented but not in opcodes.ts)."""
    s = text.index(start_marker)
    e = text.index(end_marker, s + 1)
    out = []
    line_no = text[:s].count("\n") + 1
    for i, line in enumerate(text[s:e].split("\n")):
        if not line.startswith("|"):
            continue
        cells = split_row(line)
        if len(cells) < 3:
            continue
        if re.sub(r"[*`]", "", cells[-1]).lstrip().startswith("u16 BE op="):
            continue  # UDP framing rows, not TCP entries
        for idx in (0, 1):
            if idx == 1 and len(cells) < 3:
                break
            nums = op_numbers(cells[idx])
            if nums and not all(n in known for n in nums) and any(n not in known for n in nums):
                out.append((cells[idx], [n for n in nums if n not in known], line_no + i, cells[-1]))
                break
    return out


def native_rows(text):
    result = {}
    for line in text.split("\n"):
        if not line.startswith("| ") or not re.match(r"^\|\s*\d+\s*\|", line):
            continue
        cells = split_row(line)
        if len(cells) < 5:
            continue
        result[int(cells[0])] = {"sends": cells[2], "layout": cells[3], "server": cells[4]}
    return result


def src_files():
    out = []
    for dp, _, fns in os.walk(os.path.join(ROOT, "server", "src")):
        for fn in fns:
            if fn.endswith(".ts") and fn != "opcodes.ts":
                out.append(os.path.join(dp, fn))
    return out


def enclosing_fn(lines, idx):
    """Nearest preceding `function NAME` header (keyword-safe: `if (...) {` is never a function header)."""
    for j in range(idx, -1, -1):
        m = re.search(r"\bfunction\s+(\w+)\s*[(<]", lines[j])
        if m:
            return m.group(1)
    return "（未見 function 標頭）"


def references(prefix):
    refs = {}
    for f in src_files():
        rel = os.path.relpath(f, ROOT).replace(os.sep, "/")
        lines = read(rel).split("\n")
        for i, line in enumerate(lines):
            for name in re.findall(rf"\b{prefix}_OP\.([A-Z0-9_]+)\b", line):
                entry = (rel, i + 1, enclosing_fn(lines, i))
                seen = refs.setdefault(name, [])
                if (entry[0], entry[2]) not in {(r, f) for r, _, f in seen}:
                    seen.append(entry)
    return refs


def unsent_map():
    text = read("server/tests/unsent-builders.test.ts")
    out = {}
    for m in re.finditer(r"^\s*(build\w+):\s*\{\s*category:\s*\"([^\"]+)\"", text, re.M):
        out[m.group(1)] = m.group(2)
    return out


def open_item_refs(prefix, num):
    text = read("server/docs/OPEN_ITEMS.md").split("\n")
    hits = []
    section = "-"
    pat = re.compile(rf"\b{prefix}\s*`?{num}`?(?!\d)")
    for line in text:
        m = re.match(r"^#{2,4}\s+([0-9][0-9.]*[a-z]?)", line)
        if m:
            section = m.group(1)
        if pat.search(line) and section not in hits:
            hits.append(section)
    return hits


def cell(s):
    s = s.replace("\\|", "|").replace("\n", " ").replace("|", "\\|").strip()
    return s or "—"


def main():
    opcodes_text = read("server/src/protocol/opcodes.ts")
    c2s = opcode_table(opcodes_text, "export const C2S_OP")
    s2c = opcode_table(opcodes_text, "export const S2C_OP")
    spec = read("server/docs/PROTOCOL_SPEC.md")
    s2c_spec = spec_rows(spec, "## 5. 完整 S2C", "## 6. 完整 C2S")
    c2s_spec = spec_rows(spec, "## 6. 完整 C2S", "## 7. 核心共用封包結構")
    native = native_rows(read("server/docs/NATIVE_C2S_LAYOUTS.md"))
    c2s_refs = references("C2S")
    s2c_refs = references("S2C")
    unsent = unsent_map()

    builder_by_op = {}
    for name, num, _ in s2c:
        for rel, ln, fn in s2c_refs.get(name, []):
            if fn.startswith("build"):
                builder_by_op[num] = fn
                break

    lines = []
    w = lines.append
    w("# PACKET_CATALOG — C2S / S2C 封包目錄（合併既有證據）")
    w("")
    w("> 由 `server/scripts/assets/build_packet_catalog.py` 自動產生，**請勿手動編輯**；重新執行即更新。")
    w("> 本文件**不產生新的驗證結論**：布局文字取自 `PROTOCOL_SPEC.md` §5／§6 與 `NATIVE_C2S_LAYOUTS.md`（後者由 `CA.exe.c` 反編譯產生）。")
    w("> 「證據」欄只表示該項目在既有文件中的位置；**是否已證實，以 `OPEN_ITEMS.md` 的條目為準。**")
    w("")
    w("## 欄位說明")
    w("")
    w("- **編號／名稱**：`server/src/protocol/opcodes.ts`。")
    w("- **原生布局（C2S）**：`NATIVE_C2S_LAYOUTS.md` 的送出端變體（括號為送出函式）；`送出點` 為 0 時表示未在 CA.exe 送出端找到。")
    w("- **文件布局（S2C／C2S 補充）**：`PROTOCOL_SPEC.md` 表格末欄原文，未另行解讀。")
    w("- **服務器（生產）引用**：`server/src/` 中 `C2S_OP.NAME`／`S2C_OP.NAME` 出現的檔案與函式（不含 `opcodes.ts`）。S2C 經 `server/src/server/packets/` 之 `build*` 構造器發送。")
    w("- **函式歸屬為啟發式**：取引用行之上最近的 `function NAME` 標頭；箭頭函式、類別方法或模組層引用可能歸屬不準，僅供定位，不作為調用圖。")
    w("- **未調用構造器**：`server/tests/unsent-builders.test.ts` 登記之分類（`tw-disabled`／`not-owned-by-server`／`no-op-by-spec`／`unverified-trigger`）。")
    w("- **OPEN_ITEMS**：提及該 opcode 的條目編號（僅列出現位置，不代表結論）。")
    w("")

    # Summary
    s2c_doc = sum(1 for _, n, _ in s2c if n in s2c_spec)
    c2s_doc = sum(1 for _, n, _ in c2s if n in c2s_spec)
    c2s_native = sum(1 for _, n, _ in c2s if n in native and native[n]["sends"] != "0")
    s2c_unsent_ops = sum(1 for _, n, _ in s2c if n in builder_by_op and f"build{builder_by_op[n][len('build'):]}" in unsent)
    w("## 覆蓋摘要")
    w("")
    w("| 方向 | opcode | 文件有布局列 | 原生送出點（C2S） | 未調用構造器（S2C，經登記） |")
    w("|---|---:|---:|---:|---:|")
    w(f"| C2S | {len(c2s)} | {c2s_doc} | {c2s_native} | — |")
    w(f"| S2C | {len(s2c)} | {s2c_doc} | — | {s2c_unsent_ops} |")
    w("")
    w("未列出布局的 opcode 須逐一補查，見各表 `文件布局` 為 `—` 之列。")
    w("")

    # C2S
    w("## C2S（Client → Server）")
    w("")
    w("| op | 名稱 | 原生送出點 | 原生布局（送出函式） | 服務器讀取 | 服務器引用（檔案:函式） | 文件布局（PROTOCOL_SPEC §6） | OPEN_ITEMS |")
    w("|---:|---|---:|---|---|---|---|---|")
    for name, num, _ in c2s:
        nat = native.get(num)
        sends = nat["sends"] if nat else "—"
        layout = nat["layout"] if nat else "—"
        server = nat["server"] if nat else "—"
        refs = c2s_refs.get(name, [])
        ref_s = "<br>".join(f"{r}:{fn}" for r, _, fn in refs[:2]) if refs else "**無**"
        spec_l = c2s_spec.get(num)
        spec_s = cell(spec_l[0][1]) if spec_l else "—"
        oi = open_item_refs("C2S", num)
        w(f"| {num} | {name} | {sends} | {cell(layout)} | {server} | {cell(ref_s)} | {spec_s} | {', '.join(oi) if oi else '—'} |")
    w("")

    # S2C
    w("## S2C（Server → Client）")
    w("")
    w("| op | 名稱 | 構造器（server/src/server/packets） | 生產引用 | 未調用登記 | 文件布局（PROTOCOL_SPEC §5） | OPEN_ITEMS |")
    w("|---:|---|---|---|---|---|---|")
    for name, num, _ in s2c:
        refs = s2c_refs.get(name, [])
        b = builder_by_op.get(num)
        b_s = f"`{b}`" if b else "—"
        prod = [r for r in refs if not r[0].startswith("server/src/server/packets/") and not r[0].startswith("server/src/protocol/")]
        prod_s = "<br>".join(f"{r}:{fn}" for r, _, fn in prod[:2]) if prod else ("（經構造器）" if refs else "**無**")
        disp = unsent.get(b, "") if b else ""
        if b and not disp and b.startswith("build"):
            disp = ""
        spec_l = s2c_spec.get(num)
        spec_s = cell(spec_l[0][1]) if spec_l else "—"
        oi = open_item_refs("S2C", num)
        w(f"| {num} | {name} | {b_s} | {cell(prod_s)} | {disp or '—'} | {spec_s} | {', '.join(oi) if oi else '—'} |")
    w("")
    w("> 註：S2C 229、230 與 228 共用 `buildS2C228ChatNotice`，該構造器登記於 `unsent-builders.test.ts`（分類見該表）。")
    w("")

    w("## 文件有、枚舉無（待查；不列入上表）")
    w("")
    w("以下編號出現在 `PROTOCOL_SPEC.md` §5／§6 表格，但不在對應的 `opcodes.ts` 枚舉中。未經證實前不得視為封包。")
    w("")
    w("| 方向 | 文件位置（行） | 文件op欄 | 文件中不在枚舉的編號 | 文件布局 | 狀態 |")
    w("|---|---|---|---|---|---|")
    s2c_known = {n for _, n, _ in s2c}
    c2s_known = {n for _, n, _ in c2s}
    for cell_txt, missing, ln, layout in spec_orphans(spec, "## 5. 完整 S2C", "## 6. 完整 C2S", s2c_known):
        w(f"| S2C | L{ln} | {cell(cell_txt)} | {','.join(map(str, missing))} | {cell(layout)} | 待查 |")
    for cell_txt, missing, ln, layout in spec_orphans(spec, "## 6. 完整 C2S", "## 7. 核心共用封包結構", c2s_known):
        w(f"| C2S | L{ln} | {cell(cell_txt)} | {','.join(map(str, missing))} | {cell(layout)} | 待查 |")
    w("")
    w("說明：S2C 130、270–280 等出現在 §5 範圍內，但該範圍中的編號在枚舉裡分屬 C2S（例如 `SUBSTAGE_CHANGE_LOAD_READY`=C2S 130、`SHOP_BUY_ITEM`=C2S 270），疑為文件表格錯置，需逐一核對原生送出端。")
    w("S2C 55（NOP，文件引用 `L171347`）：該行實際位於 `CGameServerPacketHandler::possible_ctor_or_dtor_11`（`004BE255`），與分派無關，**引用失效，NOP 未證實**。")
    w("C2S 33 於文件 L732 標示「僅 CN EKey」，台版不存在，故不在枚舉。")
    w("")

    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    print(f"wrote {os.path.relpath(OUT, ROOT)}: C2S {len(c2s)} (spec {c2s_doc}, native sends {c2s_native}); S2C {len(s2c)} (spec {s2c_doc}, unsent-registered {s2c_unsent_ops})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
