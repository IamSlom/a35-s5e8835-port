#!/usr/bin/env python3
"""A35 analysis 23: v3 worker job-callback pointer (hijack candidate)."""
import pathlib

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"
REGIONS = ((0xF48C0000, 0xF48C1400), (0xF48C0E00, 0xF48C1300))


def show(lk, va, count):
    for ins in lk.disasm(va, count):
        print(f"  {ins.address:#010x}: {ins.mnemonic:<8} {ins.op_str}")


def main():
    lk = lkm.LK(FW / "sboot.bin")
    seen = set()
    for lo, hi in REGIONS[:1]:
        for off in range(lk.file(lo), lk.file(hi), 4):
            insn = lk.u32(off)
            # blr xN
            if insn & 0xFFFFFC1F != 0xD63F0000:
                continue
            treg = (insn >> 5) & 31
            found = None
            for back in range(off - 4, max(off - 0x40, lk.file(lo)), -4):
                load = lk.u32(back)
                if load & 0xFFC00000 != 0xF9400000 or load & 31 != treg:
                    continue
                breg = (load >> 5) & 31
                for back2 in range(back - 4, max(back - 0x10, lk.file(lo)), -4):
                    got = lkm.adrp(lk.u32(back2), lk.va(back2))
                    if got and got[1] == breg:
                        found = got[0] + ((load >> 10) & 0xFFF) * 8
                        break
                if found:
                    break
            if found is None or found in seen:
                continue
            seen.add(found)
            print(f"\nblr x{treg} at {lk.va(off):#x} -> global {found:#x}")
            show(lk, lk.va(off) - 0x20, 12)


if __name__ == "__main__":
    main()
