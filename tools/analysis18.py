#!/usr/bin/env python3
"""A35 analysis 18: LK diff between the October (ZJ2) and November (ZK2) builds."""
import pathlib
import struct

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"
SLICE = 0xF1000


def ranges(data_a, data_b, start, gap=0x20):
    out = []
    cur = None
    for off in range(start, len(data_a)):
        if data_a[off] != data_b[off]:
            if cur is None:
                cur = [off, off + 1]
            elif off - cur[1] <= gap:
                cur[1] = off + 1
            else:
                out.append(tuple(cur))
                cur = [off, off + 1]
    if cur:
        out.append(tuple(cur))
    return out


def main():
    zj2 = lkm.LK(FW / "sboot.bin")
    zk2 = lkm.LK(FW / "zk2" / "sboot.bin")

    # sanity: both slices map at the same base
    for name, img in (("ZJ2", zj2), ("ZK2", zk2)):
        base, end, lo, hi = __import__("resolve").image_map(img.data)
        print(f"{name}: base={base:#x} end={end:#x} bss=[{lo:#x},{hi:#x})")

    diffs = ranges(zj2.data, zk2.data, SLICE)
    total = sum(b - a for a, b in diffs)
    print(f"\n{len(diffs)} differing ranges, {total:#x} bytes total")
    print(f"{'range':<26} {'size':>7}  function")
    for a, b in sorted(diffs, key=lambda r: r[0] - r[1]):
        start = zj2.func_start(a)
        where = f"{zj2.va(start):#x}" if start is not None else "-"
        print(f"0x{a:06x}..0x{b:06x}  {b - a:>7x}  {where}")


if __name__ == "__main__":
    main()
