#!/usr/bin/env python3
"""A35 analysis 4: callers of the TX trampolines, reply function and session base."""
import pathlib

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"

SEND_A = 0xF480FE48
SEND_B = 0xF480FE5C


def show(lk, va, count=24, mark=None):
    for ins in lk.disasm(va, count):
        flag = ">>" if mark is not None and ins.address == mark else "  "
        print(f"{flag} {ins.address:#010x}: {ins.mnemonic:<8} {ins.op_str}")


def main():
    lk = lkm.LK(FW / "sboot.bin")
    for target in (SEND_A, SEND_B):
        callers = lk.callers(target)
        print(f"=== callers of {target:#x}: {len(callers)} ===")
        for c in callers:
            print(f"  {lk.va(c):#x}")

    print("\n=== first caller context (send A) ===")
    for c in lk.callers(SEND_A)[:4]:
        print(f"--- around {lk.va(c):#x} ---")
        show(lk, lk.va(c) - 0x30, 20, mark=lk.va(c))
        start = lk.func_start(c)
        if start is not None:
            print(f"    function start {lk.va(start):#x}")


if __name__ == "__main__":
    main()
