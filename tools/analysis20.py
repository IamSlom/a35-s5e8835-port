#!/usr/bin/env python3
"""A35 analysis 20: dump the LK mapping descriptors (name, range, flags)."""
import pathlib
import struct

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"


def main():
    lk = lkm.LK(FW / "sboot.bin")
    data = lk.data
    seen = set()
    for off in range(0, len(data) - 0x28, 8):
        name, start, end, phys, flags = struct.unpack_from("<5Q", data, off)
        if (start != phys or not start % 0x100000 or end <= start
                or end - start >= 0x40000000):
            continue
        no = name - start
        if not 0 <= no < len(data):
            continue
        ne = data.find(b"\0", no, min(len(data), no + 0x80))
        if ne <= no:
            continue
        label = data[no:ne]
        if not all(0x20 <= c < 0x7F for c in label):
            continue
        key = (start, end, flags)
        if key in seen:
            continue
        seen.add(key)
        print(f"{label.decode():<16} {start:#012x}..{end:#012x} "
              f"phys={phys:#012x} flags={flags:#x} "
              f"(AP={(flags >> 6) & 3}, PXN={(flags >> 53) & 1}, "
              f"UXN={(flags >> 54) & 1}, AF={(flags >> 10) & 1})")


if __name__ == "__main__":
    main()
