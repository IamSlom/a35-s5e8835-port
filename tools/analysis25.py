#!/usr/bin/env python3
"""A35 analysis 25: locate static block-device ops tables and their read fn."""
import pathlib
import struct

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"


def ptr(lk, off):
    return struct.unpack_from("<Q", lk.data, off)[0]


def in_image(lk, value):
    return lk.base <= value < lk.base + len(lk.data)


def main():
    lk = lkm.LK(FW / "sboot.bin")
    # candidate ops tables: runs of >= 8 consecutive pointers into .text
    hits = []
    for off in range(0, len(lk.data) - 8 * 24, 8):
        count = 0
        while count < 32 and in_image(lk, ptr(lk, off + count * 8)):
            count += 1
        if count >= 8:
            hits.append((off, count))
    # keep only starts of runs
    runs = []
    last_end = -1
    for off, count in hits:
        if off <= last_end:
            continue
        runs.append((off, count))
        last_end = off + count * 8
    print(f"{len(runs)} pointer-table runs")
    for off, count in runs:
        print(f"\nrun at {lk.va(off):#x} ({count} pointers)")
        for index in range(min(count, 28)):
            target = ptr(lk, off + index * 8)
            label = ""
            if index in (0xA8 // 8, 0xB0 // 8):
                label = "  <-- block slot"
            print(f"  [{index * 8:#04x}] {target:#x}{label}")


if __name__ == "__main__":
    main()
