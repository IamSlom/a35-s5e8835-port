#!/usr/bin/env python3
"""A35 Unicorn self-test: read-only live identity payload."""
import pathlib
import sys

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP,
    UC_ARM64_REG_W1, UC_ARM64_REG_X0, UC_ARM64_REG_X1,
)

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import payloads  # noqa: E402

TX_FN = 0xF480FE9C
VERSION = b"A356EXXUBEZJ2\x00\x00"


def main():
    code = payloads.live_identity_payload()
    # Unicorn raises an unhandled exception on SMC; patch `smc #0` (030000d4)
    # to `mov x0, #0` (000080d2) in the emulated image only.
    patched = bytearray(code)
    smc_offsets = []
    off = 0
    while True:
        idx = patched.find(bytes.fromhex("030000d4"), off)
        if idx < 0:
            break
        smc_offsets.append(idx)
        patched[idx:idx + 4] = bytes.fromhex("000080d2")
        off = idx + 4
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(0xC5000000, bytes(patched))
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_map(0xF4800000, 0x200000)
    mu.mem_write(payloads.LIVE_ID_VERSION_ADDR, VERSION)
    mu.mem_write(TX_FN, bytes.fromhex("c0035fd6"))

    frames = []
    smcs = []

    def hook(uc, address, size, user_data):
        if address in [0xC5000000 + i for i in smc_offsets]:
            smcs.append(uc.reg_read(UC_ARM64_REG_W1))
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif address == TX_FN:
            n = uc.reg_read(UC_ARM64_REG_X1)
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            frames.append(int.from_bytes(bytes(uc.mem_read(ptr, n)), "little"))
            if len(frames) == 6:
                uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    try:
        mu.emu_start(0xC5000000, 0xDEAD, count=200_000)
    except Exception as exc:  # noqa: BLE001
        print(f"emulation stopped: {type(exc).__name__}: {exc}")

    want = [payloads.LIVE_ID_MAGIC, 0, 0, 0] + [
        int.from_bytes(VERSION[i:i + 8], "little") for i in (0, 8)]
    ok = smcs == [0x101, 0x112, 0x113] and frames == want
    print(f"code={len(code)}B smcs={[hex(s) for s in smcs]} "
          f"frames={len(frames)}/6 version={VERSION[:13]!r}")
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
