#!/usr/bin/env python3
"""A35 analysis 9: op-102 staging base sites and the PIT-send function chain."""
import pathlib

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"


def show(lk, va, count=24):
    for ins in lk.disasm(va, count):
        print(f"  {ins.address:#010x}: {ins.mnemonic:<8} {ins.op_str}")


def main():
    lk = lkm.LK(FW / "sboot.bin")
    for va in (0xF4898FF0, 0xF489EC30):
        print(f"=== around 0xc5000000 at {va:#x} ===")
        show(lk, va - 0x30, 28)

    print("\n=== PIT send function containing 0xf48befe0 ===")
    start = lk.func_start(lk.file(0xF48BEFE0))
    print(f"start: {lk.va(start):#x}")
    callers = lk.callers(lk.va(start))
    print(f"callers: {[hex(lk.va(c)) for c in callers]}")
    for c in callers[:6]:
        print(f"--- caller {lk.va(c):#x} ---")
        show(lk, lk.va(c) - 0x30, 18)


if __name__ == "__main__":
    main()
