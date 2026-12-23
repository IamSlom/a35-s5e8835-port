#!/usr/bin/env python3
"""A35 analysis 16: param_set and the 'mov x0,x8; ldp; autibsp; br x2' gadget."""
import pathlib

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"

MOV_X0_X8 = 0xAA0803E0
LDP_X29_X30 = 0xA8C17BFD
AUTIBSP = 0xD50323BF
BR_X2 = 0xD61F0040


def show(lk, va, count=16):
    for ins in lk.disasm(va, count):
        print(f"  {ins.address:#010x}: {ins.mnemonic:<8} {ins.op_str}")


def find_mov_pair(lk, value):
    lo, hi = value & 0xFFFF, value >> 16
    hits = []
    for off in range(0, len(lk.data) - 4, 4):
        first = lkm.mov_imm(lk.u32(off))
        if not first or first[3] not in (0x52800000, 0xD2800000) or first[0] != lo:
            continue
        reg = first[1]
        for off2 in range(off + 4, min(off + 0x10, len(lk.data)), 4):
            second = lkm.mov_imm(lk.u32(off2))
            if (second and second[1] == reg
                    and second[3] in (0x72800000, 0xF2800000)
                    and second[0] == hi << 16):
                hits.append((lk.va(off), lk.va(off2)))
    return hits


def main():
    lk = lkm.LK(FW / "sboot.bin")

    print("=== param header magic 0xcafe0003 ===")
    for a, b in find_mov_pair(lk, 0xCAFE0003):
        print(f"\nmovz@{a:#x} movk@{b:#x}")
        show(lk, a - 0x30, 22)

    print("\n=== gadget: mov x0,x8 ; ... ldp x29,x30,[sp],#0x20 ; autibsp ; br x2 ===")
    for off in range(0, len(lk.data) - 0x20, 4):
        if lk.u32(off) != MOV_X0_X8:
            continue
        window = [lk.u32(off + k * 4) for k in range(1, 9)]
        if LDP_X29_X30 in window and AUTIBSP in window and BR_X2 in window:
            i_ldp = window.index(LDP_X29_X30)
            i_aut = window.index(AUTIBSP)
            i_br = window.index(BR_X2)
            if i_ldp < i_aut < i_br:
                print(f"\ngadget at {lk.va(off):#x}")
                show(lk, lk.va(off) - 8, 12)

    print("\n=== RESET_STUB check 0xf48023fc ===")
    show(lk, 0xF48023FC, 8)


if __name__ == "__main__":
    main()
