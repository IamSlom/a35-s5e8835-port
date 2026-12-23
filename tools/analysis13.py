#!/usr/bin/env python3
"""A35 analysis 13: reset path registers, dcache clean vs invalidate."""
import pathlib

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"


def dump(lk, lo, count, label):
    print(f"\n===== {label} {lo:#x} =====")
    for ins in lk.disasm(lo, count):
        print(f"{ins.address:#010x}: {ins.mnemonic:<8} {ins.op_str}")


def find_reg_setup(lk, until, reg, back=0x600):
    """Print instructions writing `reg` (adrp/add or movz/movk) before `until`."""
    start = until - back
    prev = None
    for off in range(start, until, 4):
        insn = lk.u32(off)
        text = None
        if insn & 0x9F00001F == 0x90000000 | reg:  # adrp reg
            text = f"adrp x{reg}"
        elif insn & 0xFFC003FF == 0x91000000 | (reg << 5) | reg:  # add reg,reg,#
            text = f"add x{reg}, x{reg}"
        elif insn & 0xFFE0001F == 0xD2800000 | reg:  # movz xreg
            text = f"movz x{reg}"
        elif insn & 0xFFE0001F == 0xF2800000 | reg:  # movk xreg
            text = f"movk x{reg}"
        if text:
            print(f"  {lk.va(off):#x}: {text}  ({insn:#x})")
            prev = off
    return prev


def main():
    lk = lkm.LK(FW / "sboot.bin")
    print("=== x21 setup before 0xf4822428 ===")
    find_reg_setup(lk, lk.file(0xF4822428), 21)
    print("\n=== x22 setup before 0xf487c428 ===")
    find_reg_setup(lk, lk.file(0xF487C428), 22)

    marker = b"[Reboot Device - %s]\n\0"
    hits = lk.find_all(marker)
    print(f"\n=== '[Reboot Device - %s]' at {[hex(h) for h in hits]} ===")
    for h in hits:
        refs = lk.adrp_add_refs(lk.va(h))
        print(f"  refs: {[(hex(lk.va(a)), hex(lk.va(b))) for a, b, _ in refs]}")

    dump(lk, 0xF481D5D0, 16, "dcache inner A")
    dump(lk, 0xF481D624, 16, "dcache inner B")


if __name__ == "__main__":
    main()
