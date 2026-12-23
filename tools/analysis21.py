#!/usr/bin/env python3
"""A35 analysis 21: full block-I/O path - wrappers, vtable, implementations."""
import pathlib
import struct

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"


def show(lk, va, count):
    for ins in lk.disasm(va, count):
        print(f"  {ins.address:#010x}: {ins.mnemonic:<8} {ins.op_str}")


def wrapper_target(lk, entry):
    """Resolve the vtable slot a wrapper jumps through."""
    for off in range(lk.file(entry), lk.file(entry) + 0x40, 4):
        got = lkm.adrp(lk.u32(off), lk.va(off))
        if got is None:
            continue
        page, reg = got
        for off2 in range(off + 4, off + 0x14, 4):
            insn = lk.u32(off2)
            if insn & 0xFFC00000 == 0xF9400000 and (insn >> 5) & 31 == reg:
                slot = page + ((insn >> 10) & 0xFFF) * 8
                return slot, lk.va(off2)
    return None, None


def main():
    lk = lkm.LK(FW / "sboot.bin")
    for name, entry in (("blk_bread", 0xF4847B9C), ("blk_bwrite", 0xF4847D98)):
        print(f"=== {name} entry {entry:#x} ===")
        show(lk, entry, 14)
        slot, site = wrapper_target(lk, entry)
        print(f"  vtable slot address: {slot:#x}" if slot else "  no vtable slot")
        if slot:
            off = slot - lk.base
            if 0 <= off <= len(lk.data) - 8:
                value = struct.unpack_from("<Q", lk.data, off)[0]
                print(f"  static value at slot: {value:#x}")
                if lk.base <= value < lk.base + len(lk.data):
                    start = lk.func_start(lk.file(value))
                    print(f"  -> implementation, function start: "
                          f"{lk.va(start):#x}" if start is not None else "")
                    show(lk, value & ~3, 20)
            else:
                print("  slot outside image (runtime-initialised)")

    print("\n=== 'BLOCK Not got device' / block error strings ===")
    for needle in (b"Not got device", b"BLOCK"):
        hits = lk.find_all(needle)
        print(needle, [hex(h) for h in hits][:8])
        for h in hits[:3]:
            refs = lk.adrp_add_refs(lk.va(h))
            if refs:
                print("   refs:", [(hex(lk.va(a)), hex(lk.va(b))) for a, b, _ in refs])


if __name__ == "__main__":
    main()
