#!/usr/bin/env python3
"""A35 analysis 6b: session access map with a small register tracker.

For every ADRP: follow `add xD, xS, #imm` / `mov` within the next instructions,
then report memory operands whose resolved address lands in the session window.
"""
import collections
import pathlib

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, CS_OP_IMM, CS_OP_MEM, CS_OP_REG, Cs

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"
LO, HI = 0xF4F00300, 0xF4F00400
STOP = ("b", "bl", "ret", "br", "blr", "cbz", "cbnz", "tbz", "tbnz")


def main():
    lk = lkm.LK(FW / "sboot.bin")
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    accesses = collections.defaultdict(list)

    for off in range(0, len(lk.data) - 4, 4):
        page_reg = lkm.adrp(lk.u32(off), lk.va(off))
        if page_reg is None:
            continue
        page, _ = page_reg
        decoded = list(md.disasm(lk.data[off:off + 0x100], lk.va(off)))
        if not decoded:
            continue
        state = {decoded[0].operands[0].reg: page}
        for ins in decoded[1:]:
            if ins.mnemonic in STOP:
                break
            ops = ins.operands
            if ins.mnemonic == "add" and len(ops) == 3:
                dst, src, imm = ops
                if (dst.type == CS_OP_REG and src.type == CS_OP_REG
                        and imm.type == CS_OP_IMM and src.reg in state):
                    state[dst.reg] = state[src.reg] + imm.imm
            elif ins.mnemonic in ("mov", "orr") and len(ops) == 2:
                dst, src = ops
                if (dst.type == CS_OP_REG and src.type == CS_OP_REG
                        and src.reg in state):
                    state[dst.reg] = state[src.reg]
            for op in ops:
                if op.type != CS_OP_MEM or op.mem.base not in state:
                    continue
                addr = state[op.mem.base] + op.mem.disp
                if LO <= addr <= HI:
                    accesses[addr].append((ins.address, ins.mnemonic, ins.op_str))

    print("=== session field accesses ===")
    for addr in sorted(accesses):
        print(f"\n{addr:#x}  ({len(accesses[addr])} accesses)")
        for site, mnem, ops in accesses[addr][:16]:
            print(f"  {site:#010x}: {mnem:<6} {ops}")


if __name__ == "__main__":
    main()
