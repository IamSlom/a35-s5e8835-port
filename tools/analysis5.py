#!/usr/bin/env python3
"""A35 analysis 5: map the download session object around 0xf4f03626."""
import collections
import pathlib

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"
LO, HI = 0xF4F00300, 0xF4F00400


def main():
    lk = lkm.LK(FW / "sboot.bin")
    refs = collections.Counter()
    sites = []
    for off in range(0, len(lk.data) - 0x40, 4):
        got = lkm.adrp(lk.u32(off), lk.va(off))
        if got is None:
            continue
        page, reg = got
        for second in range(off + 4, off + 0x40, 4):
            add = lkm.add_imm(lk.u32(second))
            if add is None or add[2] != reg:
                continue
            val, dst, src = add
            target = page + val
            if LO <= target <= HI:
                refs[target] += 1
                sites.append((lk.va(off), lk.va(second), target, dst))
    print("=== targets referenced (adrp+add) ===")
    for target in sorted(refs):
        print(f"{target:#x}  x{refs[target]}")
    print("\n=== sites ===")
    for s in sites:
        print(f"adrp@{s[0]:#x} add@{s[1]:#x} -> {s[2]:#x} x{s[3]}")


if __name__ == "__main__":
    main()
