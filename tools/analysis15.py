#!/usr/bin/env python3
"""A35 analysis 15: v3 decompressor output base literals and op102 staging."""
import pathlib

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"
TARGETS = (0x89A010000, 0x898010000, 0x890010000)


def find_wide_pairs(lk, target):
    hits = []
    for off in range(0, len(lk.data) - 4, 4):
        first = lkm.mov_imm(lk.u32(off))
        if not first or first[1] in (31,) or first[3] not in (0x52800000, 0xD2800000):
            continue
        reg = first[1]
        val = first[0]
        for off2 in range(off + 4, min(off + 0x18, len(lk.data)), 4):
            second = lkm.mov_imm(lk.u32(off2))
            if second and second[1] == reg and second[3] in (0x72800000, 0xF2800000):
                val |= second[0]
                if val == target:
                    hits.append((lk.va(off), lk.va(off2)))
    return sorted(set(hits))


def show(lk, va, count=16):
    for ins in lk.disasm(va, count):
        print(f"  {ins.address:#010x}: {ins.mnemonic:<8} {ins.op_str}")


def main():
    lk = lkm.LK(FW / "sboot.bin")
    for target in TARGETS:
        print(f"=== {target:#x} ===")
        for a, b in find_wide_pairs(lk, target):
            print(f"\nmovz@{a:#x} movk@{b:#x}")
            show(lk, a - 0x18, 16)


if __name__ == "__main__":
    main()
