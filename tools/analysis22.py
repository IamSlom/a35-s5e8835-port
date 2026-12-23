#!/usr/bin/env python3
"""A35 analysis 22: block device model - get_device, sd0 open path, error path."""
import pathlib

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"


def show(lk, va, count):
    for ins in lk.disasm(va, count):
        print(f"  {ins.address:#010x}: {ins.mnemonic:<8} {ins.op_str}")


def main():
    lk = lkm.LK(FW / "sboot.bin")

    print("=== get_device 0xf4847a0c ===")
    show(lk, 0xF4847A0C, 26)

    print("\n=== 'Not got device' 0x15bcf0 refs ===")
    for a, b, _ in lk.adrp_add_refs(lk.va(0x15BCF0)):
        print(f"  ref {lk.va(a):#x} -> {lk.va(b):#x}")
        show(lk, lk.va(a) - 0x30, 20)

    print("\n=== 'sd0' string and refs ===")
    for off in lk.find_all(b"sd0\0"):
        print(f"  string at {off:#x} ({lk.va(off):#x})")
        for a, b, _ in lk.adrp_add_refs(lk.va(off)):
            print(f"    ref {lk.va(a):#x} -> {lk.va(b):#x}")


if __name__ == "__main__":
    main()
