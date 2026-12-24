#!/usr/bin/env python3
"""A35 emulation: unit-test the v3 SMP hook wrapper (smp_marker_wrapper).

Runs the 28-byte wrapper in Unicorn with a fake job struct at x0 and checks:
  * marker at 0xf4f00400 becomes 0x1337c0de
  * returned w0 equals the original getter value [x0 + 0x28] (0x1234)
"""
import pathlib
import sys

from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
from unicorn.arm64_const import (UC_ARM64_REG_LR, UC_ARM64_REG_SP,
                                 UC_ARM64_REG_W0, UC_ARM64_REG_X0)

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import payloads  # noqa: E402

MARKER = 0xF4F00400


def main():
    code = payloads.asm(payloads.smp_marker_wrapper(MARKER))
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0x1000, 0xF000)
    mu.mem_write(0x1000, code)
    job = bytearray(0x40)
    job[0x28:0x2C] = (0x1234).to_bytes(4, "little")
    mu.mem_write(0x2000, bytes(job))
    mu.mem_map(0xF4F00000, 0x10000)
    mu.reg_write(UC_ARM64_REG_X0, 0x2000)
    mu.reg_write(UC_ARM64_REG_SP, 0x8000)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    mu.emu_start(0x1000, 0xDEAD, count=100)
    got = mu.reg_read(UC_ARM64_REG_W0)
    marker = int.from_bytes(mu.mem_read(MARKER, 4), "little")
    sctlr = int.from_bytes(mu.mem_read(MARKER + 8, 8), "little")
    daif = int.from_bytes(mu.mem_read(MARKER + 0x10, 8), "little")
    currentel = int.from_bytes(mu.mem_read(MARKER + 0x18, 8), "little")
    print(f"code={len(code)}B marker={marker:#x} w0={got:#x} "
          f"sctlr={sctlr:#x} daif={daif:#x} currentel={currentel:#x}")
    ok = (marker == 0x1337C0DE and got == 0x1234
          and (currentel & 0xC) == 4)  # CurrentEL = EL1
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
