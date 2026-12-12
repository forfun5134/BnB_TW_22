"""Generate server/docs/NATIVE_C2S_LAYOUTS.md from the CA.exe decompilation (root CA.exe.c, tracked).

Method (see this docstring):
1. Every C2S send site is a `CSendPacket::possible_ctor_or_dtor_[23](var, opcode)` call. `_2` and `_3` are the
   same opcode constructor (both forward to CSendPacketBase::possible_ctor_or_dtor_2). Literal and
   variable-resolved opcodes (`nXX = N; ... (v, nXX)`) are both collected.
2. The payload layout is the ordered list of writer calls on the same variable, up to sub_57B757 (send).
   Writers are resolved from their vtable slots: sub_695630=u8 (+64), sub_695650=u16 (+68), sub_695670=u32 (+72),
   sub_695690=8 bytes (+76), sub_6956C0=str (+80).
3. Server reads come from server/scripts/native-layouts/server_reads.ts (heuristic textual classification).
4. (round 40) `CSendPacket::sub_57B69C(obj, opcode)` = `CSendPacketBase::sub_695DF0(obj, opcode, 2)`, which re-opens
   an existing packet object with a new opcode; the writes after it up to sub_57B757 are that opcode's payload. These
   sites are now included. Writes through vtable slots (`(*v5 + N)`) are listed as `vt+N`; the slot-to-width mapping is
   not established, so no width is inferred. A reopen site with no writer found is labelled UNRESOLVED.
5. KNOWN LIMITATION: the layout scan is linear. It merges the two arms of an if/else (e.g. 46 shows `str str str str`
   for branches that each write three strings in total). Rows with branches must be verified per branch before use.
   Stop rule (round 40 fix): the scan stops only at the end of THIS object (its send or its own ctor/dtor).
Run: python3 server/scripts/native-layouts/gen_table.py  (needs CA.exe.c and bun via npx)
"""
import bisect, collections, json, re, subprocess, sys, os

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
SRC = os.path.join(ROOT, "CA.exe.c")
L = open(SRC, encoding="utf-8", errors="replace").read().split("\n")
banners = [(i, re.match(r"//----- \(([0-9A-F]+)\)", l).group(1)) for i, l in enumerate(L) if l.startswith("//----- (")]
starts = [b[0] for b in banners]
def fn_addr(i):
    k = bisect.bisect_right(starts, i) - 1
    return banners[k][1] if k >= 0 else "?"

# Vtable slots verified by disassembly (CA.exe, CSendPacket/CSendPacketBase vftables 0x7BF714 / 0x7CE214):
#   +64 (0x40) 695FE0 writes 1 byte; +68 696070 2 bytes; +72 696100 4 bytes; +76 696190 8 bytes;
#   +80 6979B0 u16-length str; +84 697AD0 u16-length str passed through the field cipher (0x695B00); +88 696210 n raw bytes (memcpy).
W = {"sub_695630": "u8", "sub_695650": "u16", "sub_695670": "u32", "sub_695690": "u64", "sub_6956C0": "str",
     "sub_6956E0": "enc_str", "sub_695710": "raw[n]"}
CTOR = re.compile(r"CSendPacket(?:Base)?::possible_ctor_or_dtor_[23]\(\s*(\w+)\s*,\s*(\w+)\s*(?:,[^()]*)?\)")

# `CSendPacketBase::sub_695DF0(this, opcode, 2)` via `sub_57B69C(obj, opcode)` re-opens an existing packet object with a
# new opcode; the writes that follow up to sub_57B757 form that opcode's payload. Missing from the ctor scan before round 40.
REOPEN = re.compile(r"(?:CSendPacket(?:Base)?::)?sub_57B69C\(\s*(?:\(int \*\))?\s*(.+?)\s*,\s*(\d+)\s*\)")

sites = collections.defaultdict(list)  # opcode -> [(line_index, var)]
for i, l in enumerate(L):
    m = CTOR.search(l)
    if m:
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
        continue
    r = REOPEN.search(l)
    if r:
        sites[int(r.group(2))].append((i, r.group(1)))

def layout(i, var):
    seq = []
    j = i + 1
    while j < len(L) and j < i + 120:
        s = L[j]
        # Stop only at the end of THIS payload object: its send (sub_57B757) or its own ctor/dtor. A ctor/dtor
        # of an unrelated object in the same function (e.g. `CMD5::possible_ctor_or_dtor_0(&v9)`) must not stop the scan.
        # A reopen (`sub_57B69C`) starts the next payload; its own call is not a writer.
        if REOPEN.search(s):
            break
        if re.search(r"CSendPacket::sub_57B757\(\s*%s\s*\)" % re.escape(var), s) or re.search(
            r"possible_ctor_or_dtor_\d\(\s*(?:\([^()]*\*\)\s*)?%s\s*[,)]" % re.escape(var), s
        ):
            break
        for mm in re.finditer(r"(?:CSendPacket(?:Base)?::)?(sub_[0-9A-F]+)\(\s*%s\s*," % re.escape(var), s):
            seq.append(W.get(mm.group(1), mm.group(1) + "?"))
        # Virtual writes on the reopened object: `(*(void (__thiscall **)(...))(*v5 + 32))(v5, ...)`. The slot-to-width
        # mapping is NOT established (OPEN_ITEMS), so the slot is recorded as-is, never as a width.
        for mm in re.finditer(r"\(\*%s \+ (\d+)\)\)\(%s\s*[,)]" % (re.escape(var), re.escape(var)), s):
            seq.append(f"vt+{mm.group(1)}")
        j += 1
    return " ".join(seq) if seq else "(empty)"

opc = json.loads(subprocess.run(["npx", "--yes", "bun@1.4.5", os.path.join(ROOT, "server/scripts/native-layouts/names.ts")],
                                capture_output=True, text=True, check=True, cwd=ROOT).stdout)
reads = json.load(open(os.path.join(ROOT, "server/scripts/native-layouts/server_reads.json"))) if os.path.exists(
    os.path.join(ROOT, "server/scripts/native-layouts/server_reads.json")) else {}

rows = []
for op in sorted(opc, key=int):
    name = opc[op]
    ss = sites.get(int(op), [])
    lays = collections.OrderedDict()
    for i, var in ss:
        lay = layout(i, var)
        # A reopen site with no static or vtable writer found is UNRESOLVED, not verified empty.
        if lay == "(empty)" and REOPEN.search(L[i]):
            lay = "（未解析：sub_57B69C 重開點，未找到寫入；未證實為空）"
        lays.setdefault(lay, []).append(f"{fn_addr(i)}")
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
    # Round 40, verified per branch (the linear scan merges if/else arms):
    # C2S 29 (0046BABD L101522-L101547): `str`, then one of two `str` arms (sub_5CDBF2(64)), so `str str`.
    if op == "29":
        lays = collections.OrderedDict([("str str (0046BABD L101522-L101547, per branch)", ["0046BABD"])])
    # C2S 46 (00495C32 L135215-L135250): `str` loginId, one of two `str` arms (sub_5CDBF2(64)), `str` email: `str str str`.
    if op == "46":
        lays = collections.OrderedDict([("str str str (00495C32 L135215-L135250, per branch)", ["00495C32"])])
    # C2S 279 (0052C5A2 L272432-L272473): `u32 str str`, optional `str` if sub_5CDBD9(1) or sub_5CDBD9(64), then `u8` always.
    if op == "279":
        lays = collections.OrderedDict([
            ("u32 str str u8 (no KR gate)", ["0052C5A2"]),
            ("u32 str str str u8 (sub_5CDBD9(1) or (64) gate)", ["0052C5A2"]),
        ])
    # C2S 5 (0056AF39 L324963-L324982): `u8 u32`, then `u16` only if sub_5CEA88(6) != 0.
    if op == "5":
        lays = collections.OrderedDict([
            ("u8 u32 (sub_5CEA88(6)==0, L324969)", ["0056AF39"]),
            ("u8 u32 u16 (sub_5CEA88(6)!=0, L324969-L324980)", ["0056AF39"]),
        ])
    # C2S 81 (004CCCE2, CNormalLobbyStrategy::sub_4CCCE2, CA.exe.c L183790 onward; single sender, 0x4CCD09..0x4CCD90):
    # `u8 count` from sub_43827E(this+8), then `count` times one u8 slot code (sub_4879BC = sub_44525F(...) & 7, or 12),
    # then ONE u32: `call 0x4df1d3` (returns sub_43827E(this+15)) followed by `call 0x695670` (thunk to vtable +0x48 = u32 writer).
    # The loop is not linearized by the scan above, which produced a wrong `u8 u8 u8 u32`. sub_437FB8 / sub_4DD9AC write
    # client object state, not the packet. The u32 was missed in the first pass (OPEN_ITEMS 14a corrected in round 47).
    if op == "81":
        lays = collections.OrderedDict([("u8 count, count x u8, u32 (004CCCE2 loop + trailing u32, 4CCD87-4CCD90)", ["004CCCE2"])])
    # C2S 79 FOLLOW_USER_INTO_ROOM (single sender, CA.exe L173640-L173670, reached at 004C070B): `str`, `u8` (a3), `u8 cnt`,
    # `cnt` x u8 slot codes, `u8` (a4), then an unconditional `u32` (`sub_4DF1D3` state). Round 47: the linear scan read this as `str u8*6`.
    if op == "79":
        lays = collections.OrderedDict([("str u8 u8 u8*cnt u8 u32 (004C070B, L173640-173670, per branch)", ["004C070B"])])
    # C2S 288 SHOP_CART_CHECKOUT_SAVE_FXITEM (CA.exe 0053809C, `CShopStageNew::sub_53809C`, L281986-L282026): `u32`
    # (*(this+28166), slot not verified), `u32 count`, `count` x `[u32, u32, u32]`. Total is exactly 8 + 12*count (OPEN_ITEMS 10.9).
    if op == "288":
        lays = collections.OrderedDict([("u32 u32 (u32 u32 u32)×count (0053809C, L281986-282026)", ["0053809C"])])
    # C2S 38 (00529D8E L269623-L269645): `u8 mode, u8 count`, `count` times `str, u32`, then `u8` and `u32` unconditionally.
    if op == "38":
        lays = collections.OrderedDict([("u8 u8 (str u32)×count u8 u32 (count = second u8)", ["00529D8E"])])
    # C2S 77 (004C83BA L180198-L180208): `u8 count`, `count` × `u8`, then `u8` filter.
    if op == "77":
        lays = collections.OrderedDict([("u8 (count) (u8)×count u8 (004C83BA L180198-L180208)", ["004C83BA"])])
    # C2S 271 (0058013E L342800-L342807): `u32`, `str` only if sub_5CEA88(26) != 0 (secPass gate), then `u32`.
    if op == "271":
        lays = collections.OrderedDict([
            ("u32 u32 (sub_5CEA88(26)==0)", ["0058013E"]),
            ("u32 str u32 (sub_5CEA88(26)!=0, L342804-L342806)", ["0058013E"]),
        ])
    # C2S 274 (00541682 L289436-L289449): `u8 u8 u32`, `str` only if v22 != &v21 (L289442-L289446). Other three sites: unconditional.
    if op == "274":
        lays = collections.OrderedDict([
            ("u8 u8 u32 [str] (00541682; str iff v22 != &v21)", ["00541682"]),
            ("u8 u8 u32 str (00594F84, 005BA899, 005BBB54)", ["00594F84", "005BA899", "005BBB54"]),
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
out.append("由 `server/scripts/native-layouts/gen_table.py` 自 `CA.exe.c` 產生；請勿手動編輯。")
out.append("方法與限制見 `server/scripts/native-layouts/gen_table.py` 的 docstring。已證實的錯位見 `server/docs/OPEN_ITEMS.md` 10.11。`服務器讀取` 欄為文字啟發式（strict／lenient／none），"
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
path = os.path.join(ROOT, "server/docs/NATIVE_C2S_LAYOUTS.md")
open(path, "w", encoding="utf-8").write("\n".join(out) + "\n")
print("wrote", path, len(rows), "rows; sites", sum(len(v) for v in sites.values()))
