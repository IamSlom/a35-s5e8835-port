#!/usr/bin/env python3
"""A35 s5e8835 analysis: PIT block unit, TX trampolines, staging base constants."""
import pathlib
import struct

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"


def pit_table(path):
    raw = pathlib.Path(path).read_bytes()
    if raw[:4] != struct.pack("<I", 0x12349876):
        raise SystemExit("bad PIT magic")
    count = struct.unpack_from("<I", raw, 4)[0]
    out = []
    for index in range(count):
        off = 0x1C + index * 0x84
        ent = raw[off:off + 0x84]
        words = struct.unpack_from("<9I", ent)
        name = ent[0x44:0x64].split(b"\0", 1)[0].decode("ascii", "replace")
        out.append((name, words[1], words[5], words[6], words[7]))
    return out


def main():
    print("=== PIT block unit ===")
    sboot = (FW / "sboot.bin").stat().st_size
    lk_size = 0x500000
    for name, dtype, start, blocks, lun in pit_table(FW / "csc" / "A35X_EUR_OPEN.pit"):
        if name in ("BOOTLOADER", "BOOTLOADER_A", "BOOTLOADER_B", "LK", "SBOOT"):
            print(f"{name}: type={dtype} start={start} blocks={blocks} lun={lun}")
            print(f"  at 512B  = {blocks * 512:#x}   sboot 8MB fits: {blocks * 512 >= sboot}")
            print(f"  at 4096B = {blocks * 4096:#x}   sboot 8MB fits: {blocks * 4096 >= sboot}")

    lk = lkm.LK(FW / "sboot.bin")
    print("\n=== TX trampolines (adrp/ldr xT/br xT) ===")
    for off in range(0, len(lk.data) - 12, 4):
        got = lkm.adrp(lk.u32(off), lk.va(off))
        if got is None:
            continue
        page, reg = got
        load = lk.u32(off + 4)
        if load & 0xFFC00000 != 0xF9400000 or (load >> 5) & 31 != reg:
            continue
        target = page + ((load >> 10) & 0xFFF) * 8
        br = lk.u32(off + 8)
        if br & 0xFFFFFC1F == 0xD61F0000 and (br >> 5) & 31 == load & 31:
            print(f"site={lk.va(off):#x} slot={target:#x} br x{load & 31}")

    print("\n=== movz/movk constants of interest ===")
    wanted = (0xC5000000, 0xC8000000, 0xCE800000, 0x890010000, 0x89E010000, 0x89A010000)
    for target in wanted:
        hits = []
        for off in range(0, len(lk.data) - 4, 4):
            first = lkm.mov_imm(lk.u32(off))
            if not first or first[2] != 0 or first[3] != 0x52800000:
                continue
            reg = first[1]
            val = first[0]
            for off2 in range(off + 4, min(off + 0x20, len(lk.data)), 4):
                second = lkm.mov_imm(lk.u32(off2))
                if second and second[1] == reg and second[2] == 0:
                    val |= second[0]
                    if val == target:
                        hits.append(lk.va(off))
        uniq = sorted(set(hits))
        print(f"{target:#x}: {[hex(h) for h in uniq]}")

    print("\n=== s5e8835 marker offsets in LK ===")
    print([hex(i) for i in lk.find_all(b"s5e8835")])


if __name__ == "__main__":
    main()
