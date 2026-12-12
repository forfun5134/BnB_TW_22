#!/usr/bin/env python3
"""Reproducible client-asset inspector for the BnB TW v22 root directory.

Standard library only. Run from the repository root:
    python3 scripts/assets/inspect_assets.py [--json out.json]

What it checks (every claim printed here is re-derived from the bytes, not assumed):
  * .idx index files: key = first little-endian u32 (CBC-XOR decrypt), record layout, full consumption.
  * .idd data files: range check for every entry; decrypt when maskId != 0 (CA.exe sub_6731A0 form).
  * entry content classification with strict rules (no first-byte-only guesses):
      ssi1 container, 0x18 SmartStream (rem must fit and comp_flag must be 0/1), u32 csize + u32 usize + zlib,
      RIFF/WAVE, Bink (BIK), u32-leading-0x18 record, other.
  * ssi1 disk files: adler32 at +4 over file[8:], inner 0x18 SmartStream total length = 13 + rem.
  * .fft font files: 32-byte header; block1 = w2*(w7+1), block2 = w2*(((w3+2)*(w4+2)+7)//8 + 1).
  * Bink header: size-8 at +4, frame count at +8.
  * Root DLL/EXE names: case-insensitive presence in CA.exe (string evidence only, not a call graph).
"""
import hashlib
import json
import os
import re
import struct
import sys
import zlib
from collections import Counter

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
IDX_FILES = ["Fx", "CharTE", "EmoTE"]


def dec_idx(raw: bytes, key: int) -> bytes:
    out = bytearray(raw)
    aligned = len(out) & ~3
    state = key & 0xFFFFFFFF
    for off in range(0, aligned, 4):
        plain = (struct.unpack_from("<I", out, off)[0] ^ state) & 0xFFFFFFFF
        struct.pack_into("<I", out, off, plain)
        state = plain
    for j in range(len(out) & 3):
        out[aligned + j] ^= (state >> (8 * j)) & 0xFF
    return bytes(out)


def parse_idx(raw: bytes):
    key = struct.unpack_from("<I", raw, 0)[0]
    b = dec_idx(raw, key)
    header = [struct.unpack_from("<I", b, i)[0] for i in (0, 4, 8, 12)]
    count = header[2]
    pos = 12
    entries = []
    for _ in range(count):
        slen = struct.unpack_from("<I", b, pos)[0]
        pos += 4
        name = b[pos:pos + slen]
        nul = name.find(b"\0")
        name = name[:nul] if nul >= 0 else name
        off, size, mask, flags = struct.unpack_from("<IIII", b, pos + slen)
        pos += slen + 16
        entries.append({"name": name.decode("cp950", "replace"), "offset": off, "size": size, "mask": mask, "flags": flags})
    return {"key": key, "header": header, "count": count, "consumed": pos, "total": len(b), "entries": entries}


IDD_KEY = 0x9C6C95CE


def dec_idd(raw: bytes, mask: int) -> bytes:
    if mask == 0:
        return raw
    out = bytearray(raw)
    dwords = len(out) >> 2
    tail = len(out) & 3
    prev = mask
    if dwords:
        p0 = (mask ^ struct.unpack_from("<I", out, 0)[0] ^ IDD_KEY) & 0xFFFFFFFF
        struct.pack_into("<I", out, 0, p0)
        prev = p0
        for i in range(1, dwords):
            c = struct.unpack_from("<I", out, i * 4)[0]
            t1 = (i * i) & 0xFFFFFFFF
            t2 = (t1 * (i + 966)) & 0xFFFFFFFF
            k = (t2 * (i + 2020)) & 0xFFFFFFFF
            p = (prev ^ c ^ k ^ IDD_KEY) & 0xFFFFFFFF
            struct.pack_into("<I", out, i * 4, p)
            prev = p
    for j in range(tail):
        out[dwords * 4 + j] ^= (prev >> (8 * j)) & 0xFF
    return bytes(out)


def ss_total_ok(d: bytes) -> bool:
    if len(d) < 6 or d[0] != 0x18:
        return False
    rem = struct.unpack_from("<I", d, 1)[0]
    return rem >= 1 and 5 + rem == len(d) and d[5] in (0, 1)


def classify(d: bytes) -> str:
    if d[:4] == b"ssi1":
        return "ssi1"
    if d[:3] == b"BIK":
        return "bink"
    if d[:4] == b"RIFF" and d[8:12] == b"WAVE":
        return "wav"
    if len(d) >= 10 and d[8:10] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
        csize, usize = struct.unpack_from("<II", d, 0)
        if csize == len(d) - 8:
            try:
                if len(zlib.decompress(d[8:])) == usize:
                    return "csize+usize+zlib"
            except zlib.error:
                pass
    if ss_total_ok(d):
        return "smartstream-0x18"
    if d[:1] == b"\x18" and d[1:4] == b"\x00\x00\x00":
        return "u32-0x18-record"
    return "other"


def check_ssi1(path: str):
    d = open(path, "rb").read()
    stored = struct.unpack_from("<I", d, 4)[0]
    calc = zlib.adler32(d[8:], 0) & 0xFFFFFFFF
    inner = d[8:]
    rem = struct.unpack_from("<I", inner, 1)[0]
    return {
        "file": os.path.basename(path),
        "size": len(d),
        "magic": d[:4].decode("ascii", "replace"),
        "adler32_ok": stored == calc,
        "inner_total_13_plus_rem": 13 + rem == len(d),
        "comp_flag": inner[5],
    }


def check_fft(path: str):
    d = open(path, "rb").read()
    w = list(struct.unpack_from("<8I", d, 0))
    block1 = w[2] * (w[7] + 1)
    block2 = w[2] * ((((w[3] + 2) * (w[4] + 2) + 7) // 8) + 1)
    return {
        "file": os.path.basename(path),
        "size": len(d),
        "header_words": [hex(x) for x in w],
        "block1_expected": block1,
        "block2_expected": block2,
        "32_plus_blocks_equals_size": 32 + block1 + block2 == len(d),
        "32_plus_block1_equals_size": 32 + block1 == len(d),
    }


def check_bink(path: str):
    d = open(path, "rb").read()
    return {
        "file": os.path.basename(path),
        "size": len(d),
        "magic": d[:4].decode("ascii", "replace"),
        "size_minus_8_field_ok": struct.unpack_from("<I", d, 4)[0] == len(d) - 8,
        "frame_count_field_at_8": struct.unpack_from("<I", d, 8)[0],
    }


def main() -> int:
    os.chdir(ROOT)
    report = {"containers": {}, "ssi1": [], "fft": [], "bink": [], "dll_in_CA_exe": {}}

    for base in IDX_FILES:
        raw = open(base + ".idx", "rb").read()
        idx = parse_idx(raw)
        data = open(base + ".idd", "rb").read()
        out_of_range = 0
        classes = Counter()
        cats = Counter()
        mask_nonzero = 0
        for e in idx["entries"]:
            if e["offset"] + e["size"] > len(data):
                out_of_range += 1
                continue
            if e["mask"] != 0:
                mask_nonzero += 1
            d = dec_idd(data[e["offset"]:e["offset"] + e["size"]], e["mask"])
            classes[classify(d)] += 1
            cats[e["name"].split("/")[0] if "/" in e["name"] else "(none)"] += 1
        report["containers"][base] = {
            "idx_key": hex(idx["key"]),
            "header_words": idx["header"],
            "count": idx["count"],
            "idx_fully_consumed": idx["consumed"] == idx["total"],
            "idd_size": len(data),
            "out_of_range": out_of_range,
            "mask_nonzero": mask_nonzero,
            "content_classes": dict(classes.most_common()),
            "categories": dict(cats.most_common()),
        }

    for f in sorted(os.listdir(".")):
        if f.endswith(".ssd") or f.endswith(".ini"):
            if open(f, "rb").read(4) == b"ssi1":
                report["ssi1"].append(check_ssi1(f))
        if f.endswith(".fft"):
            report["fft"].append(check_fft(f))
        if f.endswith(".bik"):
            report["bink"].append(check_bink(f))

    exe = open("CA.exe", "rb").read().lower()
    names = [
        "binkw32.dll", "mss32.dll", "d3dx9_30.dll", "dbghelp.dll", "ddraw.dll", "dwk.dll", "ijl15.dll",
        "nmco3.dll", "nmcogame.dll", "wfc.exe", "patcher.exe", "newpatcher.exe", "nda.dll", "npa.dll",
        "nmcosrv.exe", "mp3dec.asi",
    ]
    for n in names:
        report["dll_in_CA_exe"][n] = n.encode() in exe

    # Client key evidence: archive opens in the IDA export (name, key constant) vs the container's own key.
    src = os.path.join("references", "decompilation", "CA.exe.c")
    report["archive_open_calls_CA_exe_c"] = []
    if os.path.exists(src):
        text = open(src, "rb").read().decode("latin-1")
        for m in re.finditer(r'sub_6749C0\(\(int\)[^,]+,\s*"([A-Za-z]+)",\s*0x([0-9A-Fa-f]+)u?\)', text):
            name, key = m.group(1), int(m.group(2), 16)
            container_key = None
            if os.path.exists(name + ".idx"):
                container_key = struct.unpack_from("<I", open(name + ".idx", "rb").read(4), 0)[0]
            report["archive_open_calls_CA_exe_c"].append({
                "name": name,
                "client_key": hex(key),
                "container_first_u32": hex(container_key) if container_key is not None else None,
                "match": container_key == key if container_key is not None else None,
            })

    if "--json" in sys.argv:
        out = sys.argv[sys.argv.index("--json") + 1]
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
