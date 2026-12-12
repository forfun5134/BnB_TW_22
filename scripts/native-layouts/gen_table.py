"""Generate docs/NATIVE_C2S_LAYOUTS.md from the CA.exe decompilation (references/, untracked).

Method (see this docstring):
1. Every C2S send site is a `CSendPacket::possible_ctor_or_dtor_[23](var, opcode)` call. `_2` and `_3` are the
   same opcode constructor (both forward to CSendPacketBase::possible_ctor_or_dtor_2). Literal and
   variable-resolved opcodes (`nXX = N; ... (v, nXX)`) are both collected.
2. The payload layout is the ordered list of writer calls on the same variable, up to sub_57B757 (send).
   Writers are resolved from their vtable slots: sub_695630=u8 (+64), sub_695650=u16 (+68), sub_695670=u32 (+72),
   sub_695690=8 bytes (+76), sub_6956C0=str (+80).
3. Server reads come from scripts/native-layouts/server_reads.ts (heuristic textual classification).
Run: python3 scripts/native-layouts/gen_table.py  (needs references/decompilation/CA.exe.c and bun via npx)
"""
import bisect, collections, json, re, subprocess, sys, os

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SRC = os.path.join(ROOT, "references/decompilation/CA.exe.c")
L = open(SRC, encoding="utf-8", errors="replace").read().split("\n")
banners = [(i, re.match(r"//----- \(([0-9A-F]+)\)", l).group(1)) for i, l in enumerate(L) if l.startswith("//----- (")]
starts = [b[0] for b in banners]
def fn_addr(i):
    k = bisect.bisect_right(starts, i) - 1
    return banners[k][1] if k >= 0 else "?"

W = {"sub_695630": "u8", "sub_695650": "u16", "sub_695670": "u32", "sub_695690": "u64", "sub_6956C0": "str"}
CTOR = re.compile(r"CSendPacket::possible_ctor_or_dtor_[23]\(\s*(\w+)\s*,\s*(\w+)\s*\)")

sites = collections.defaultdict(list)  # opcode -> [(line_index, var)]
for i, l in enumerate(L):
    m = CTOR.search(l)
    if not m:
        continue
    var, token = m.group(1), m.group(2)
    if token.isdigit():
        op = int(token)
    else:
        op = None
        for j in range(i - 1, max(0, i - 40), -1):
            a = re.search(r"\b%s\s*=\s*(\d+)\s*;" % re.escape(token), L[j])
            if a:
                op = int(a.group(1)); break
        if op is None:
            continue  # non-opcode overload (e.g. flag arguments)
    sites[op].append((i, var))

def layout(i, var):
    seq = []
    j = i + 1
    while j < len(L) and j < i + 120:
        s = L[j]
        if "CSendPacket::sub_57B757(" in s or "possible_ctor_or_dtor_0(" in s or "possible_ctor_or_dtor_" in s:
            break
        for mm in re.finditer(r"(?:CSendPacket(?:Base)?::)?(sub_[0-9A-F]+)\(\s*%s\s*," % re.escape(var), s):
            seq.append(W.get(mm.group(1), mm.group(1) + "?"))
        j += 1
    return " ".join(seq) if seq else "(empty)"

opc = json.loads(subprocess.run(["npx", "--yes", "bun@1.4.5", os.path.join(ROOT, "scripts/native-layouts/names.ts")],
                                capture_output=True, text=True, check=True, cwd=ROOT).stdout)
reads = json.load(open(os.path.join(ROOT, "scripts/native-layouts/server_reads.json"))) if os.path.exists(
    os.path.join(ROOT, "scripts/native-layouts/server_reads.json")) else {}

rows = []
for op in sorted(opc, key=int):
    name = opc[op]
    ss = sites.get(int(op), [])
    lays = collections.OrderedDict()
    for i, var in ss:
        lays.setdefault(layout(i, var), []).append(f"{fn_addr(i)}")
    # Manual overrides, verified by reading the decompiled branches (the linear scan above merges
    # branches). C2S 4: 00496D15 TW path (sub_5CDBF2(4)==0) writes `u8 str u8` or `u8 str u8 str u8`
    # depending on this+5148; 004985CD writes `str*5 u8`. The branch condition is in the
    # `if (sub_5CDBF2(4) != 0)` test at CA.exe.c L136092.
    # C2S 309 is sent through `sub_57B69C(309)` in 0058EAEF, not a possible_ctor_or_dtor_[23] call, so the scan
    # finds no site. The send is gated by sub_5CDBD9(1) (Korea mask bit); the TW mask is 8, so TW never sends it.
    # The payload layout was not verified field by field (the sub_58B871 writer slot +48 is unresolved).
    if op == "309":
        lays = collections.OrderedDict([
            ("台版不可達（韓國遮罩 sub_5CDBD9(1) 門控）；布局未逐欄核對", ["0058EAEF"]),
        ])
    if op == "4":
        lays = collections.OrderedDict([
            ("u8 str u8 [str u8] (TW branch, 00496D15 L136092)", ["00496D15"]),
            ("str str str str str u8 (004985CD L137249)", ["004985CD"]),
        ])
    sr = reads.get(op, {})
    rows.append((int(op), name, len(ss), lays, sr.get("reads", "-"), sr.get("file", "")))

out = []
out.append("# 原生 C2S 送出端布局（自動產生）\n")
out.append("由 `scripts/native-layouts/gen_table.py` 自 `references/decompilation/CA.exe.c` 產生；請勿手動編輯。")
out.append("方法與限制見 `scripts/native-layouts/gen_table.py` 的 docstring。已證實的錯位見 `docs/OPEN_ITEMS.md` 10.11。`服務器讀取` 欄為文字啟發式（strict／lenient／none），"
           "不取代逐項判斷；`none` 表示 handler 不讀取負載，`-` 表示 handler 不存在。\n")
out.append(f"- 送出點總數：{sum(len(v) for v in sites.values())}；有送出點的 opcode：{len(sites)}／{len(opc)}\n")
out.append("| op | 名稱 | 送出點 | 原生布局（每個變體一行；括號為送出函式） | 服務器讀取 |")
out.append("|---:|---|---:|---|---|")
for op, name, n, lays, rd, f in rows:
    if not lays:
        lay = "（無 CSendPacket 送出點；可能由其他路徑或對話框送出，見 OPEN_ITEMS）"
    else:
        lay = "<br>".join(f"`{k}` ({', '.join(v)})" for k, v in lays.items())
    out.append(f"| {op} | {name} | {n} | {lay} | {rd} |")
path = os.path.join(ROOT, "docs/NATIVE_C2S_LAYOUTS.md")
open(path, "w", encoding="utf-8").write("\n".join(out) + "\n")
print("wrote", path, len(rows), "rows; sites", sum(len(v) for v in sites.values()))
