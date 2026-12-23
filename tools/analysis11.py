#!/usr/bin/env python3
"""A35 analysis 11: locate the Odin packet dispatcher (switch on op 100..106)."""
import pathlib

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"


def imm_of(insn):
    """Return immediate for cmp/subs/add/sub wN, wM, #imm forms (best effort)."""
    if insn & 0x7F000000 in (0x71000000, 0x51000000):  # SUBS/SUB imm
        return (insn >> 10) & 0xFFF
    return None


def main():
    lk = lkm.LK(FW / "sboot.bin")
    seen = []
    for off in range(0, len(lk.data) - 4, 4):
        val = imm_of(lk.u32(off))
        if val != 0x64:
            continue
        window = [imm_of(lk.u32(o)) for o in range(off, min(off + 0xA0, len(lk.data)), 4)]
        if 0x66 in window and 0x65 in window:
            if seen and off - seen[-1] < 0x100:
                continue
            seen.append(off)
            print(f"\n=== candidate dispatcher at {lk.va(off):#x} ===")
            for ins in lk.disasm(lk.va(off) - 0x20, 48):
                print(f"  {ins.address:#010x}: {ins.mnemonic:<8} {ins.op_str}")


if __name__ == "__main__":
    main()
