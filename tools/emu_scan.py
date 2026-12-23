#!/usr/bin/env python3
"""A35 emulation: verify the multi-pattern BSS scanner.

Plants known patterns in a fake BSS region, runs scan_keys and checks the
tagged TX frames: ((index+1) << 32) | address for each hit, then 0xffff...
"""
import pathlib
import sys

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import UC_ARM64_REG_SP

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import payloads  # noqa: E402

CODE = 0xC5000000
STACK = 0xE0100000
STACK_SIZE = 0x10000
BSS = 0xF4C44000
BSS_SIZE = 0xF5087270 - BSS
TXD = 0xF480FE9C
TXD_PAGE = TXD & ~0xFFFFF


def main():
    patterns = [b"AAAAAAAA", b"BBBBBBBB", b"CCCCCCCC"]
    # plant: A at BSS+0x1000, C at BSS+0x800000, B never
    planted = {0: BSS + 0x1000, 2: BSS + 0x400000}
    code = payloads.asm(payloads.scan_keys(patterns))

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(CODE & ~0xFFFFF, 0x100000)
    mu.mem_write(CODE, code)
    mu.mem_map(BSS & ~0xFFFFF, 0x500000)
    print("bss mapped", hex(BSS & ~0xFFFFF))
    for index, addr in planted.items():
        mu.mem_write(addr, patterns[index])
    mu.mem_map(STACK, STACK_SIZE)
    mu.mem_map(TXD_PAGE, 0x100000)
    mu.mem_write(TXD, bytes.fromhex("c0035fd6"))  # ret
    mu.reg_write(UC_ARM64_REG_SP, STACK + STACK_SIZE - 0x100)

    frames = []

    def on_code(mu, address, size, _):
        if address == TXD:
            from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1
            ptr = mu.reg_read(UC_ARM64_REG_X0)
            length = mu.reg_read(UC_ARM64_REG_X1)
            frames.append(bytes(mu.mem_read(ptr, length)))

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.emu_start(CODE, 0, count=20_000_000)

    decoded = []
    for frame in frames:
        value = int.from_bytes(frame, "little")
        if value == 0xFFFFFFFFFFFFFFFF:
            decoded.append(("end", None))
        else:
            tag = value >> 32
            decoded.append((f"pattern {tag - 1}", value & 0xFFFFFFFF))
    print("frames:", [(name, hex(addr) if addr else "") for name, addr in decoded])
    seen = {name: addr for name, addr in decoded if addr}
    ok = (all(seen.get(f"pattern {i}") == planted.get(i) for i in planted)
          and all(f"pattern {i}" not in seen for i in (1,))
          and decoded and decoded[-1][0] == "end")
    print("PASS" if ok else "FAIL")


if __name__ == "__main__":
    main()
