#!/usr/bin/env python3
"""Offline survey of A35 LUN-4 secure images (tzar/tzsw/ldfw/ssp).

Reports size, header words, entropy of the payload region, nonzero 4 KiB
regions, ASCII strings >= 8 chars in header regions, and known-compression
magic.  Read-only; no device access, no decryption attempts.
"""
import argparse
import math
import pathlib
import re
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import tzar_decode  # noqa: E402


def entropy(data):
    n = len(data)
    if not n:
        return 0.0
    h = [0] * 256
    for x in data:
        h[x] += 1
    return -sum((c / n) * math.log2(c / n) for c in h if c)


def regions(data):
    out = []
    start = None
    for off in range(0, len(data), 0x1000):
        nz = any(data[off:off + 0x1000])
        if nz and start is None:
            start = off
        elif not nz and start is not None:
            out.append((start, off))
            start = None
    if start is not None:
        out.append((start, len(data)))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", type=pathlib.Path,
                    default=pathlib.Path("firmware/bl_zj2"))
    args = ap.parse_args()
    for name in ("tzar.img", "tzsw.img", "ldfw.img", "ssp.img"):
        p = args.dir / name
        if not p.is_file():
            continue
        b = p.read_bytes()
        print(f"=== {name}  len={len(b):#x}  full_entropy={entropy(b):.4f}")
        print("  u32[0:8]:", [hex(x) for x in struct.unpack_from("<8I", b, 0)])
        print("  head:", b[:48].hex(" "))
        regs = regions(b)
        print("  nonzero 4K regions:",
              [(hex(a), hex(c)) for a, c in regs[:12]],
              f"(count={len(regs)})")
        if name == "tzar.img":
            data, usize, u4, csize = tzar_decode.decode(b)
            print(f"  LZ4 legacy frame -> {len(data):#x} bytes, "
                  f"{len(tzar_decode.elf_offsets(data))} AArch64 ET_DYN ELFs")
        else:
            body_end = regs[0][1] if regs else len(b)
            body = b[0x1000:body_end] if body_end > 0x1000 else b""
            print(f"  body[0x1000:{body_end:#x}] entropy={entropy(body):.4f}")
            runs = [m.group().decode("ascii", "replace")
                    for m in re.finditer(rb"[ -~]{8,}", b[:body_end])]
            print(f"  header strings: {runs[:8]}")
        print(f"  ELF magic={b.count(bytes.fromhex('7f454c46'))} "
              f"LZ4_legacy={b.count(bytes.fromhex('02214c18'))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
