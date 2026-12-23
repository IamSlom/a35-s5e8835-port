#!/usr/bin/env python3
"""A35 emulation: run the block-read entry 0xf4913224 with the dumped device node.

The node bytes were captured on hardware from 0xf4c7a990 (A35_EXEC dump).
"""
import pathlib
import struct
import sys

from unicorn import (UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED,
                     UC_MODE_ARM, Uc)
from unicorn.arm64_const import (UC_ARM64_REG_LR, UC_ARM64_REG_PC,
                                UC_ARM64_REG_SP, UC_ARM64_REG_W2,
                                UC_ARM64_REG_W3, UC_ARM64_REG_X0,
                                UC_ARM64_REG_X1, UC_ARM64_REG_X8)

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"

LK_BASE = 0xF4800000
LK_SIZE = 0x1800000          # image + BSS window
STACK = 0xE0000000
STACK_SIZE = 0x100000
BUF = 0xC5000000
BUF_SIZE = 0x10000

NODE_PAGE = 0xF4C7A990
NODE_DUMP = bytes.fromhex(
    "18 99 c7 f4 00 00 00 00 08 ab c7 f4 00 00 00 00 "
    "78 da 9e f4 00 00 00 00 01 00 00 00 00 00 00 00 "
    "60 b1 08 f5 00 00 00 00 00 10 00 00 00 00 00 00 "
    "00 10 00 00 00 00 00 00 0c 00 00 00 00 00 00 00 "
    "01 00 00 00 00 00 00 00 98 a9 c7 f4 00 00 00 00 "
    "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 "
    "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 "
    "40 21 91 f4 00 00 00 00 b0 23 91 f4 00 00 00 00 "
    "c0 23 91 f4 00 00 00 00 c0 26 91 f4 00 00 00 00 "
    "d0 26 91 f4 00 00 00 00 c8 27 91 f4 00 00 00 00 "
    "98 2b 91 f4 00 00 00 00 4c 2f 91 f4 00 00 00 00 "
    "24 32 91 f4 00 00 00 00 f0 35 91 f4 00 00 00 00 "
    "18 3a 91 f4 00 00 00 00 00 00 00 00 00 00 00 00 "
    "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 "
    "1c 3d 91 f4 00 00 00 00 00 00 00 00 00 00 00 00 "
    "10 49 83 f4 00 00 00 00 4c 3d 91 f4 00 00 00 00"
)


def main():
    raw = (FW / "sboot.bin").read_bytes()
    lk = raw[0xF1000:]
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)

    mu.mem_map(LK_BASE, LK_SIZE)
    mu.mem_write(LK_BASE, lk)

    mu.mem_map(STACK, STACK_SIZE)
    mu.mem_map(BUF, BUF_SIZE)

    mu.mem_write(NODE_PAGE, NODE_DUMP)

    node = NODE_PAGE + 8  # list head points at 0xf4c7a998
    stub = "--stub" in sys.argv
    if stub:
        # synthetic transfer callback: just returns 0
        stub_addr = 0xF4D00000
        mu.mem_write(node + 0xC0, struct.pack("<Q", stub_addr))
        mu.mem_write(stub_addr, struct.pack("<I", 0xD65F03C0))  # ret
        print(f"using synthetic callback at {stub_addr:#x}")
    mu.reg_write(UC_ARM64_REG_X0, node)
    mu.reg_write(UC_ARM64_REG_X1, BUF)
    mu.reg_write(UC_ARM64_REG_W2, 0x14000)
    mu.reg_write(UC_ARM64_REG_W3, 0x200)
    mu.reg_write(UC_ARM64_REG_SP, STACK + STACK_SIZE - 0x1000)
    mu.reg_write(UC_ARM64_REG_LR, 0)

    trail = []

    def on_code(mu, address, size, _):
        trail.append(address)
        if len(trail) > 60:
            trail.pop(0)

    def on_unmapped(mu, access, address, size, value, _):
        print(f"UNMAPPED access {access} at {address:#x} size {size}")
        print("last instructions:")
        for a in trail[-24:]:
            code = mu.mem_read(a, 4)
            print(f"  {a:#010x}: {bytes(code).hex(' ')}")
        sys.exit(0)

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)

    print(f"emulating 0xf4913224 with node={node:#x}")
    from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    try:
        mu.emu_start(0xF4913224, 0, count=20000)
        print(f"stopped at pc={mu.reg_read(UC_ARM64_REG_PC):#x}")
        print(f"x8={mu.reg_read(UC_ARM64_REG_X8):#x}")
        print("last instructions:")
        for a in trail[-10:]:
            code = bytes(mu.mem_read(a, 4))
            text = next(md.disasm(code, a), None)
            print(f"  {a:#010x}: {code.hex(' '):<12} "
                  f"{text.mnemonic + ' ' + text.op_str if text else ''}")
    except Exception as exc:
        print("exception:", exc)
        for a in trail[-16:]:
            print(f"  {a:#010x}: {bytes(mu.mem_read(a, 4)).hex(' ')}")


if __name__ == "__main__":
    main()
