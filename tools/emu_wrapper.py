#!/usr/bin/env python3
"""A35 emulation: unit-test the code-cave wrapper (wrap_marker).

Runs the wrapper with recognizable argument registers and a stub in place of
the original submit callback, then checks:
  * the stub received the exact original x0..x9,
  * the marker "A35B" was written to 0xf4f00400,
  * the wrapper returns 0x5a5a.
"""
import pathlib
import struct
import sys

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (UC_ARM64_REG_LR, UC_ARM64_REG_SP,
                                UC_ARM64_REG_W0, UC_ARM64_REG_X0,
                                UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                                UC_ARM64_REG_X3, UC_ARM64_REG_X4,
                                UC_ARM64_REG_X5, UC_ARM64_REG_X6,
                                UC_ARM64_REG_X7, UC_ARM64_REG_X8,
                                UC_ARM64_REG_X9)

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import payloads  # noqa: E402

CAVE = 0xF4CE2000
ORIGINAL = 0xF482C870
MARKER = 0xF4F00400
STACK = 0xE0000000
STACK_SIZE = 0x10000


def main():
    code = payloads.asm(payloads.wrap_marker(CAVE))
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)

    mu.mem_map(CAVE & ~0xFFFFF, 0x100000)
    mu.mem_write(CAVE, code)
    mu.mem_map(ORIGINAL & ~0xFFFFF, 0x100000)
    mu.mem_write(ORIGINAL, struct.pack("<I", 0xD65F03C0))  # ret
    mu.mem_map(MARKER & ~0xFFFFF, 0x100000)
    mu.mem_map(STACK, STACK_SIZE)

    args = [0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888,
            0x9999, 0xAAAA]
    regs = [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
            UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7,
            UC_ARM64_REG_X8, UC_ARM64_REG_X9]
    for reg, value in zip(regs, args):
        mu.reg_write(reg, value)
    mu.reg_write(UC_ARM64_REG_SP, STACK + STACK_SIZE - 0x100)
    mu.reg_write(UC_ARM64_REG_LR, 0)

    seen = {}

    def on_code(mu, address, size, _):
        if address == ORIGINAL:
            seen["args"] = [mu.reg_read(r) for r in regs]
            mu.reg_write(UC_ARM64_REG_W0, 0x1234)

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.emu_start(CAVE, 0, count=1000)  # stops when ret goes to LR = 0

    marker = bytes(mu.mem_read(MARKER, 8))
    result = mu.reg_read(UC_ARM64_REG_W0)
    print(f"original saw args: {seen.get('args') is not None}")
    print(f"args preserved:    {seen.get('args') == args}")
    print(f"marker at {MARKER:#x}: {marker.hex(' ')} "
          f"({'A35B' if marker[:4] == b'A35B' else 'MISSING'})")
    print(f"wrapper returned:  {result:#x} "
          f"({'PASS' if result == 0x5A5A else 'FAIL'})")


if __name__ == "__main__":
    main()
