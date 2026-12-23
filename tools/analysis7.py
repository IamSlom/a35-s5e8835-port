#!/usr/bin/env python3
"""A35 analysis 7: locate the PIT handlers (magic 0x12349876, 500-byte chunks)."""
import pathlib

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"


def find_mov_pair(lk, value):
    """movz wR,#lo ; movk wR,#hi,lsl#16 within a few instructions."""
    hits = []
    lo = value & 0xFFFF
    hi = value >> 16
    for off in range(0, len(lk.data) - 4, 4):
        first = lkm.mov_wide(lk.u32(off))
        if not first or first[3] != 0x52800000 or first[0] != lo:
            continue
        reg = first[1]
        for off2 in range(off + 4, min(off + 0x10, len(lk.data)), 4):
            second = lkm.mov_wide(lk.u32(off2))
            if (second and second[3] == 0x72800000
                    and second[1] == reg and second[0] == hi << 16):
                hits.append((lk.va(off), lk.va(off2)))
    return hits


def show(lk, va, count=20):
    for ins in lk.disasm(va, count):
        print(f"  {ins.address:#010x}: {ins.mnemonic:<8} {ins.op_str}")


def main():
    lk = lkm.LK(FW / "sboot.bin")
    print("=== PIT magic 0x12349876 ===")
    for a, b in find_mov_pair(lk, 0x12349876):
        print(f"\nmovz@{a:#x} movk@{b:#x}")
        show(lk, a - 0x20, 24)

    print("\n=== 500 (0x1f4) constant sites ===")
    for a, b in find_mov_pair(lk, 500):
        print(f"\nmovz@{a:#x} movk@{b:#x}")
        show(lk, a - 0x20, 20)


if __name__ == "__main__":
    main()
