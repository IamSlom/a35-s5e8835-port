#!/usr/bin/env python3
"""A35 analysis 3: USB TX trampolines, their init, callers, and the reply session."""
import pathlib

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"

SLOTS = (0xF4C48FA8, 0xF4C48FB0)


def show(lk, va, count=24):
    for ins in lk.disasm(va, count):
        print(f"  {ins.address:#010x}: {ins.mnemonic:<8} {ins.op_str}")


def refs_any(lk, target, window=0x40):
    """adrp + (ldr|str) with immediate offset referencing target."""
    out = []
    for off in range(0, len(lk.data) - window, 4):
        got = lkm.adrp(lk.u32(off), lk.va(off))
        if got is None:
            continue
        page, reg = got
        for second in range(off + 4, off + window, 4):
            insn = lk.u32(second)
            kind = insn & 0xFFC00000
            if kind not in (0xF9400000, 0xF9000000, 0xB9400000, 0xB9000000):
                continue
            if (insn >> 5) & 31 != reg:
                continue
            scale = 8 if kind in (0xF9400000, 0xF9000000) else 4
            address = page + ((insn >> 10) & 0xFFF) * scale
            if address == target:
                out.append((off, second, kind))
                break
    return out


def main():
    lk = lkm.LK(FW / "sboot.bin")
    for slot in SLOTS:
        print(f"=== refs to {slot:#x} ===")
        for off, second, kind in refs_any(lk, slot):
            insn = lk.u32(second)
            reg = insn & 31
            src = (insn >> 5) & 31
            what = {0xF9400000: "ldr", 0xF9000000: "str",
                    0xB9400000: "ldr32", 0xB9000000: "str32"}[kind]
            print(f"  {lk.va(off):#x}: {what} x{reg} <- [x{src}] at {lk.va(second):#x}")

    print("\n=== send function around 0xf480fe38 ===")
    show(lk, 0xF480FE20, 32)

    start = lk.func_start(lk.file(0xF480FE38))
    print(f"\nfunction start: {lk.va(start):#x}" if start is not None else "\nno prologue found")
    if start is not None:
        callers = lk.callers(lk.va(start))
        print(f"callers: {[hex(lk.va(c)) for c in callers]}")
        for c in callers[:8]:
            print(f"\n--- caller {lk.va(c):#x} ---")
            show(lk, lk.va(c) - 0x40, 24)


if __name__ == "__main__":
    main()
