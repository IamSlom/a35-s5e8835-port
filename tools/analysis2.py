#!/usr/bin/env python3
"""A35 analysis 2: PIT names, relaxed TX trampoline search, constant sites."""
import pathlib
import struct

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"


def disasm_around(lk, va, before=0x20, after=0x40):
    start = va - before
    for ins in lk.disasm(start, (before + after) // 4):
        mark = ">>" if ins.address == va else "  "
        print(f"{mark} {ins.address:#010x}: {ins.mnemonic:<8} {ins.op_str}")


def main():
    lk = lkm.LK(FW / "sboot.bin")

    print("=== PIT partitions ===")
    raw = (FW / "csc" / "A35X_EUR_OPEN.pit").read_bytes()
    count = struct.unpack_from("<I", raw, 4)[0]
    for index in range(count):
        off = 0x1C + index * 0x84
        ent = raw[off:off + 0x84]
        words = struct.unpack_from("<9I", ent)
        name = ent[0x44:0x64].split(b"\0", 1)[0].decode("ascii", "replace")
        print(f"{name:<24} dev={words[1]} start={words[5]:<9} blocks={words[6]:<9} lun={words[7]}")

    print("\n=== relaxed TX trampoline search ===")
    for off in range(0, len(lk.data) - 0x40, 4):
        got = lkm.adrp(lk.u32(off), lk.va(off))
        if got is None:
            continue
        page, reg = got
        for off2 in range(off + 4, off + 0x30, 4):
            load = lk.u32(off2)
            if load & 0xFFC00000 != 0xF9400000 or (load >> 5) & 31 != reg:
                continue
            target = page + ((load >> 10) & 0xFFF) * 8
            treg = load & 31
            for off3 in range(off2 + 4, min(off2 + 0x18, len(lk.data)), 4):
                br = lk.u32(off3)
                if br & 0xFFFFFC1F == 0xD61F0000 and (br >> 5) & 31 == treg:
                    print(f"adrp@{lk.va(off):#x} ldr@{lk.va(off2):#x} "
                          f"slot={target:#x} br@{lk.va(off3):#x} x{treg}")
                if br & 0xFFFFFC1F == 0xD63F0000 and (br >> 5) & 31 == treg:
                    print(f"adrp@{lk.va(off):#x} ldr@{lk.va(off2):#x} "
                          f"slot={target:#x} blr@{lk.va(off3):#x} x{treg}")

    print("\n=== around 0xc5000000 constant sites ===")
    for va in (0xF4898FF0, 0xF489EC30):
        print(f"--- {va:#x} ---")
        disasm_around(lk, va)


if __name__ == "__main__":
    main()
