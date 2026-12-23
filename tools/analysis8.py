#!/usr/bin/env python3
"""A35 analysis 8: PIT apply function -> callers -> session field loads."""
import pathlib

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"


def show(lk, va, count=30):
    for ins in lk.disasm(va, count):
        print(f"  {ins.address:#010x}: {ins.mnemonic:<8} {ins.op_str}")


def main():
    lk = lkm.LK(FW / "sboot.bin")
    pit_fn = lk.func_start(lk.file(0xF4884328))
    print(f"PIT apply function start: {lk.va(pit_fn):#x}")
    callers = lk.callers(lk.va(pit_fn))
    print(f"callers: {[hex(lk.va(c)) for c in callers]}")
    for c in callers:
        print(f"\n--- caller at {lk.va(c):#x} ---")
        show(lk, lk.va(c) - 0x40, 26)
        start = lk.func_start(c)
        print(f"    (caller function start {lk.va(start):#x})" if start is not None else "")

    print("\n=== movz #500 sites ===")
    for off in range(0, len(lk.data) - 4, 4):
        dec = lkm.mov_wide(lk.u32(off))
        if dec and dec[3] == 0x52800000 and dec[0] == 500:
            print(f"\n{lk.va(off):#x} (reg w{dec[1]})")
            show(lk, lk.va(off) - 0x18, 14)


if __name__ == "__main__":
    main()
