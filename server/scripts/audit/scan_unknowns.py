#!/usr/bin/env python3
"""Reproducible scan of source-level unknown / doubt / hard-code markers (standard library only).

Usage (repo root):  python3 server/scripts/audit/scan_unknowns.py [--list]

Each category is a fixed regex over fixed directories, so counts can be re-derived. Counts here are
*mechanical* hits; they are not classifications. Classification and status live in server/docs/UNKNOWNS_CROSSCHECK.md.
"""
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))

CATEGORIES = [
    # (id, description, regex, directories)
    ("LENIENT_TAIL", "optional tail read with silent default: `remaining >= N ? read : default` or `if (r.remaining >= N) read`",
     r"remaining\s*>=?\s*[0-9]+", ["server/src/server/handlers"]),
    ("TEXT_SLICE", "text truncation `.slice(0, N)` (client UI limit unverified)",
     r"\.slice\(0,\s*[^)]*\)", ["server/src/server", "server/src/db"]),
    ("OR_ONE_FALLBACK", "`|| 1` fallback that may hide a client-sent 0",
     r"\|\|\s*1\b", ["server/src/server/handlers"]),
    ("CLAMP", "Math.min/Math.max clamp on client input",
     r"Math\.(min|max)\(", ["server/src/server/handlers"]),
    ("MARKER", "TODO / FIXME / HACK / XXX",
     r"\b(TODO|FIXME|HACK|XXX)\b", ["server/src"]),
    ("NOT_IMPLEMENTED", "explicit not-implemented / unsupported error",
     r"not implemented|unsupported", ["server/src"]),
    ("UNVERIFIED_MARK", "source comment marked unverified / 未證實",
     r"unverified|未證實|未证实", ["server/src"]),
]


def scan(cat_id, regex, dirs, listing):
    pat = re.compile(regex, re.IGNORECASE if cat_id in ("NOT_IMPLEMENTED", "UNVERIFIED_MARK") else 0)
    hits = []
    for d in dirs:
        base = os.path.join(ROOT, d)
        for dp, _, fns in os.walk(base):
            for fn in fns:
                if not fn.endswith(".ts") or fn == "opcodes.ts":
                    continue
                path = os.path.join(dp, fn)
                rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
                with open(path, encoding="utf-8") as fh:
                    for i, line in enumerate(fh, 1):
                        if pat.search(line):
                            hits.append((rel, i, line.strip()[:160]))
    return hits


def main():
    listing = "--list" in sys.argv
    total = 0
    print("| id | count | description | scope |")
    print("|---|---:|---|---|")
    results = {}
    for cat_id, desc, regex, dirs in CATEGORIES:
        hits = scan(cat_id, regex, dirs, listing)
        results[cat_id] = hits
        total += len(hits)
        print(f"| {cat_id} | {len(hits)} | {desc} | {', '.join(dirs)} |")
    print(f"\nTotal mechanical hits: {total}")
    if listing:
        for cat_id, hits in results.items():
            print(f"\n## {cat_id}")
            for rel, ln, text in hits:
                print(f"{rel}:{ln}: {text}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
