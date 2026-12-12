#!/usr/bin/env python3
"""Decrypt one `Fx.idd`-family payload slice (CharTE.idd, EmoTE.idd, Fx.idd).

Mirrors `server/src/protocol/fxidx.ts` `decryptFxIdd` (CA.exe `sub_6731A0`): when mask != 0 the
payload is a dword CBC-style stream keyed by FX_IDD_KEY; mask == 0 means plaintext.

Usage:
  python3 decrypt_fx_idd.py <file.idd> <offset> <size> <mask> <out.bin>

The offset/size/mask come from the matching `.idx` entry (see `parseFxIdxEntries`).
Used for OPEN_ITEMS §26.1d (CharTE/EmoTE ObjectTable = animation index, not item templates).
"""
import struct
import sys

FX_IDD_KEY = 0x9C6C95CE


def decrypt_idd(raw: bytes, mask: int) -> bytes:
    if mask == 0:
        return bytes(raw)
    out = bytearray(raw)
    dwords = len(out) >> 2
    tail = len(out) & 3
    prev = mask & 0xFFFFFFFF
    if dwords > 0:
        w0 = struct.unpack_from("<I", out, 0)[0]
        p0 = (mask ^ w0 ^ FX_IDD_KEY) & 0xFFFFFFFF
        struct.pack_into("<I", out, 0, p0)
        prev = p0
        for i in range(1, dwords):
            c = struct.unpack_from("<I", out, i * 4)[0]
            t1 = (i * i) & 0xFFFFFFFF
            t2 = (t1 * (i + 966)) & 0xFFFFFFFF
            k = (t2 * (i + 2020)) & 0xFFFFFFFF
            plain = (prev ^ c ^ k ^ FX_IDD_KEY) & 0xFFFFFFFF
            struct.pack_into("<I", out, i * 4, plain)
            prev = plain
    for j in range(tail):
        out[dwords * 4 + j] ^= (prev >> (8 * j)) & 0xFF
    return bytes(out)


if __name__ == "__main__":
    if len(sys.argv) != 6:
        print(__doc__)
        sys.exit(2)
    path, off, size, mask, dst = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
    with open(path, "rb") as f:
        f.seek(off)
        raw = f.read(size)
    with open(dst, "wb") as f:
        f.write(decrypt_idd(raw, mask))
    print(f"ok {len(raw)} bytes -> {dst}")
