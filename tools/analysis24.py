#!/usr/bin/env python3
"""A35 analysis 24: who writes the worker callback globals and when they fire."""
import pathlib

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"
GLOBALS = (0xF4F00670, 0xF4F00790)


def show(lk, va, count):
    for ins in lk.disasm(va, count):
        print(f"  {ins.address:#010x}: {ins.mnemonic:<8} {ins.op_str}")


def refs_with_kind(lk, target):
    out = []
    for off in range(0, len(lk.data) - 0x40, 4):
        got = lkm.adrp(lk.u32(off), lk.va(off))
        if got is None:
            continue
        page, reg = got
        for second in range(off + 4, off + 0x40, 4):
            insn = lk.u32(second)
            kind = insn & 0xFFC00000
            if kind not in (0xF9400000, 0xF9000000):
                continue
            if (insn >> 5) & 31 != reg:
                continue
            if page + ((insn >> 10) & 0xFFF) * 8 == target:
                out.append((lk.va(off), lk.va(second),
                            "str" if kind == 0xF9000000 else "ldr"))
                break
    return out


def main():
    lk = lkm.LK(FW / "sboot.bin")
    for target in GLOBALS:
        print(f"\n=== global {target:#x} ===")
        for a, b, kind in refs_with_kind(lk, target):
            print(f"  {kind} at {b:#x} (adrp {a:#x})")
        for a, b, kind in refs_with_kind(lk, target):
            if kind == "str":
                print(f"\n  --- initialiser around {b:#x} ---")
                show(lk, lk.va(b) - 0x20, 16)
                break


if __name__ == "__main__":
    main()
