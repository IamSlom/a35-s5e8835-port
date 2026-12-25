#!/usr/bin/env python3
"""Run A35 LK's REAL ROM_SECURE_BOOT_KEY / USE_ROM_SEC_BOOT_KEY functions in Unicorn.

Loads the full LK slice at 0xf4800000, stubs only logging/memset/memcpy/cache
clean helpers, patches the three `smc #0` sites to NOPs, and invokes:
  0xf4819478  ROM_SECURE_BOOT_KEY program  -> SMC(0xc2001014, 0x1, &0xa0 struct, 0)
  0xf481966c  ROM_SECURE_BOOT_KEY check    -> SMC(0xc2001014, 0x100, &0xa0 struct, 0), w8=0x30213
  0xf48198c8  USE_ROM_SEC_BOOT_KEY program -> SMC(0xc2001014, 0x2, 0, 0)

Verifies LK's own constructed 0xa0-byte struct matches our `a35_otp_data`
(key[32], key_len=0x20 @+0x80, CRC32 @+0x84, zero padding) byte-for-byte.
Independent confirmation of `docs/A35_KEY2_ABI.md` from LK machine code.
Mocked EL3 only; no hardware, no OTP writes, no fuse.
"""
import pathlib
import struct
import sys

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_W0, UC_ARM64_REG_W1,
    UC_ARM64_REG_W2, UC_ARM64_REG_W8, UC_ARM64_REG_X0, UC_ARM64_REG_X1,
    UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_PC,
)

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import emu_a35_key2_abi as ABI  # noqa: E402
import key2  # noqa: E402
import payloads  # noqa: E402

LK_BASE = 0xF4800000
KEY_ADDR = 0xC5400000
PRINTF = 0xF485B4D4
MEMSET = 0xF485C3D8
MEMCPY = 0xF485C0E8
CLEAN = 0xF481D7DC
SMC_PROG = 0xF48195C4
SMC_CHECK = 0xF48197C0
SMC_USE = 0xF48198FC
RET = bytes.fromhex("c0035fd6")
NOP = bytes.fromhex("000080d2")


def main():
    lk = (ROOT / "firmware" / "sboot.bin").read_bytes()[0xF1000:]  # LK slice at 0xf4800000
    key = key2.fuse_key(ROOT / "keys-test")
    want = ABI.a35_otp_data(key)
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(LK_BASE, 0x800000)
    mu.mem_write(LK_BASE, lk)
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_map(KEY_ADDR, 0x10000)
    mu.mem_write(KEY_ADDR, key)
    # Stub helpers in-place (only these four; all OTP logic stays real LK code)
    for a in (PRINTF, MEMSET, MEMCPY, CLEAN):
        mu.mem_write(a, RET)
    for a in (SMC_PROG, SMC_CHECK, SMC_USE):
        mu.mem_write(a, NOP)

    calls = []

    def hook(uc, address, size, user_data):
        if address == PRINTF:
            uc.reg_write(UC_ARM64_REG_W0, 0)
        elif address == MEMSET:
            dst = uc.reg_read(UC_ARM64_REG_X0)
            val = uc.reg_read(UC_ARM64_REG_W1) & 0xFF
            n = uc.reg_read(UC_ARM64_REG_W2)
            uc.mem_write(dst, bytes([val]) * n)
        elif address == MEMCPY:
            dst = uc.reg_read(UC_ARM64_REG_X0)
            src = uc.reg_read(UC_ARM64_REG_X1)
            n = uc.reg_read(UC_ARM64_REG_W2)
            uc.mem_write(dst, bytes(uc.mem_read(src, n)))
        elif address in (SMC_PROG, SMC_CHECK, SMC_USE):
            calls.append({
                "site": address,
                "x0": uc.reg_read(UC_ARM64_REG_X0),
                "w1": uc.reg_read(UC_ARM64_REG_W1),
                "x2": uc.reg_read(UC_ARM64_REG_X2),
                "x3": uc.reg_read(UC_ARM64_REG_X3),
                "w8": uc.reg_read(UC_ARM64_REG_W8),
                "struct": bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X2), 0xA0))
                if uc.reg_read(UC_ARM64_REG_X2) else b"",
            })
            uc.reg_write(UC_ARM64_REG_X0, 0)  # mocked EL3 success

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)

    for fn, arg1 in ((0xF4819478, 0x20), (0xF481966C, 0x20), (0xF48198C8, 0)):
        mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
        mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
        mu.reg_write(UC_ARM64_REG_X0, KEY_ADDR)
        mu.reg_write(UC_ARM64_REG_W1, arg1)
        mu.reg_write(UC_ARM64_REG_X2, 0)
        mu.reg_write(UC_ARM64_REG_X3, 0)
        try:
            mu.emu_start(fn, 0xDEAD, count=100000)
        except Exception as exc:  # noqa: BLE001
            print(f"fn {fn:#x} stopped: {type(exc).__name__}: {exc}")

    print(f"SMC calls captured from real LK code: {len(calls)}")
    for c in calls:
        print(f"  site={c['site']:#x} x0={c['x0']:#x} sel={c['w1']:#x} "
              f"x2={c['x2']:#x} x3={c['x3']:#x} w8={c['w8']:#x} "
              f"struct_len={len(c['struct'])}"
              f"{' MATCH' if c['struct'] == want else ''}")
    ok = (len(calls) == 3
          and all(c["x0"] == payloads.LIVE_ID_SMC and c["x3"] == 0
                  for c in calls)
          and calls[0]["w1"] == 0x1 and calls[0]["struct"] == want
          and calls[1]["w1"] == 0x100 and calls[1]["w8"] == 0x00030213
          and calls[1]["struct"] == want
          and calls[2]["w1"] == 0x2 and calls[2]["x2"] == 0)
    print("\nPASS - real A35 LK code confirms KEY2 ABI + 0xa0 struct"
          if ok else "\nFAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
