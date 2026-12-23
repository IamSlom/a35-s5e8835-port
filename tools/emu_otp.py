#!/usr/bin/env python3
"""A35 emulation: verify OTP_STATE builds a correct otp_data before the SMC.

Runs our payload with Unicorn until the `smc` instruction and checks:
  key copied, key_len == 0x20, crc32(key) == stored checksum, SMC registers.
"""
import pathlib
import struct
import sys
import zlib

from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
from unicorn.arm64_const import (UC_ARM64_REG_SP, UC_ARM64_REG_W1,
                                UC_ARM64_REG_X0, UC_ARM64_REG_X2,
                                UC_ARM64_REG_X3)

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import payloads  # noqa: E402

CODE = 0xC5000000
STACK = 0xE0100000
STACK_SIZE = 0x100000
KEYBUF = 0xC5400000


def main():
    code = payloads.asm(payloads.OTP_STATE)
    key = bytes(range(0x20))

    # find the smc instruction offset
    from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    smc = None
    for ins in md.disasm(code, CODE):
        if ins.mnemonic == "smc":
            smc = ins.address
            break
    if smc is None:
        raise SystemExit("no smc in payload")

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(CODE & ~0xFFFFF, 0x200000)
    mu.mem_write(CODE, code)
    mu.mem_map(KEYBUF & ~0xFFFFF, 0x100000)
    mu.mem_write(KEYBUF, key)
    mu.mem_map(STACK, STACK_SIZE)
    mu.reg_write(UC_ARM64_REG_SP, STACK + STACK_SIZE - 0x100)

    mu.emu_start(CODE, smc)
    sp = mu.reg_read(UC_ARM64_REG_SP)
    data = bytes(mu.mem_read(sp, 0xA0))
    x0 = mu.reg_read(UC_ARM64_REG_X0)
    x1 = mu.reg_read(UC_ARM64_REG_W1)
    x2 = mu.reg_read(UC_ARM64_REG_X2)
    x3 = mu.reg_read(UC_ARM64_REG_X3)
    stored = struct.unpack_from("<I", data, 0x84)[0]
    print(f"reached smc at {smc:#x}")
    print(f"x0={x0:#x} x1={x1:#x} x2={x2:#x} (sp={sp:#x}) x3={x3:#x}")
    print(f"otp key copied: {data[:0x20] == key}")
    print(f"key_len: {struct.unpack_from('<I', data, 0x80)[0]:#x}")
    print(f"crc stored={stored:#x} expected={zlib.crc32(key) & 0xFFFFFFFF:#x} "
          f"match={stored == zlib.crc32(key) & 0xFFFFFFFF}")


if __name__ == "__main__":
    main()
