#!/usr/bin/env python3
"""A35 analysis 17: verify the mov x0,x8 gadget and locate param item writers."""
import pathlib

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"
PARAM_ITEMS = 0xF4C7D8B4  # 0xf4c7d6b4 + 0x200


def show(lk, va, count=14):
    for ins in lk.disasm(va, count):
        print(f"  {ins.address:#010x}: {ins.mnemonic:<8} {ins.op_str}")


def main():
    lk = lkm.LK(FW / "sboot.bin")
    print("=== instructions around LDP_BR_X2 0xf4827a18 ===")
    for va in range(0xF4827A10, 0xF4827A24, 4):
        insn = lk.u32(lk.file(va))
        print(f"  {va:#x}: {insn:#010x}")
    show(lk, 0xF4827A10, 6)

    print(f"\n=== refs to param items base {PARAM_ITEMS:#x} ===")
    refs = lk.adrp_add_refs(PARAM_ITEMS)
    print(f"{len(refs)} refs")
    funcs = {}
    for a, b, _ in refs:
        start = lk.func_start(a)
        funcs.setdefault(start, []).append(b)
    for start, sites in sorted(funcs.items()):
        print(f"\nfunction {lk.va(start):#x}  ({len(sites)} refs)")
        show(lk, lk.va(start), 40)


if __name__ == "__main__":
    main()
