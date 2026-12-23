#!/usr/bin/env python3
"""A35 analysis 10: find dispatch/pointer tables referencing known handlers."""
import pathlib
import struct

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"

TARGETS = {
    "pit_apply": 0xF48842A4,
    "pit_send_fn": 0xF48BE508,
    "reply_fn": 0xF48BE14C,
    "send_tramp_a": 0xF480FE48,
    "send_tramp_b": 0xF480FE5C,
    "tx_init": 0xF480FE70,
}


def main():
    lk = lkm.LK(FW / "sboot.bin")
    for name, value in TARGETS.items():
        packed = struct.pack("<I", value)
        hits = lk.find_all(packed)
        print(f"\n=== {name} {value:#x}: {len(hits)} table hits ===")
        for off in hits:
            at = off & ~7
            neighbours = []
            for k in range(-4, 5):
                pos = at + k * 4
                if 0 <= pos <= len(lk.data) - 4:
                    val = lk.u32(pos)
                    if val and lk.base <= val < lk.base + len(lk.data):
                        neighbours.append(f"{lk.va(pos):#x}={val:#x}")
            print(f"  entry at file {off:#x} (va {lk.va(off):#x})")
            print(f"    neighbours: {' '.join(neighbours)}")


if __name__ == "__main__":
    main()
