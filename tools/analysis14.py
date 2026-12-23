#!/usr/bin/env python3
"""A35 analysis 14: reset register addresses (INFORM3 / reboot_in_bl)."""
import pathlib

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"


def resolve_reg(lk, until, reg, back=0x800):
    """Resolve adrp/add or movz/movk chains writing x<reg> before `until`."""
    values = {}
    for off in range(until - back, until, 4):
        insn = lk.u32(off)
        got = lkm.adrp(insn, lk.va(off))
        if got and got[1] == reg:
            values["page"] = got[0]
        add = lkm.add_imm(insn)
        if add and add[1] == reg and add[2] == reg and "page" in values:
            values["addr"] = values["page"] + add[0]
        mw = lkm.mov_wide(insn)
        if mw and mw[1] == reg and mw[2] == 0:
            values["wide"] = values.get("wide", 0) | mw[0]
    return values


def main():
    lk = lkm.LK(FW / "sboot.bin")
    print("x21 at INFORM3 site 1:", {k: hex(v) for k, v in
                                     resolve_reg(lk, lk.file(0xF4822428), 21).items()})
    print("x22 at INFORM3 site 2:", {k: hex(v) for k, v in
                                     resolve_reg(lk, lk.file(0xF487C428), 22).items()})

    print("\n=== ldr/orr #2/str bit-set sequences (reboot_in_bl style) ===")
    for off in range(0, len(lk.data) - 0x10, 4):
        insn = lk.u32(off)
        # orr wD, wS, #2 -> 0x3200_0000 | ...
        if insn & 0xFFC0001F != 0x32000000 | 2:
            continue
        dst = insn & 31
        src = (insn >> 5) & 31
        store = lk.u32(off + 4)
        if store & 0xFFC0001F != 0xB9000000 | (src << 5):
            continue
        base = (store >> 5) & 31
        load = lk.u32(off - 4)
        if load & 0xFFC00000 != 0xB9400000 or (load >> 5) & 31 != base:
            continue
        regs = resolve_reg(lk, off - 4, base, back=0x300)
        print(f"  {lk.va(off):#x}: ldr+orr+str on [x{base}] = "
              f"{ {k: hex(v) for k, v in regs.items()} }")


if __name__ == "__main__":
    main()
