#!/usr/bin/env python3
"""Unicorn + host-gate tests for live identity preflight (item 2, fail-closed).

Emulates payloads.live_identity_payload with mocked read-only SMC returns and
configurable LK version string, then feeds the resulting 6 TX frames into the
exact host gate flash_images.parse_live_frames().  Checks acceptance on the
matching unfused baseline and fail-closed rejection on wrong version, non-zero
OTP selectors, truncated frames, and bad magic.  Also checks the --flash opt-in confirmation gate.
"""
import pathlib
import sys

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_W1,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_PC,
)

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import flash_images as FI  # noqa: E402
import payloads  # noqa: E402

TX_FN = 0xF480FE9C
MMU_ENABLE = 0xF481DB4C
SMC_ENC = bytes.fromhex("030000d4")
NOP_ENC = bytes.fromhex("000080d2")
EXPECTED = "A356EXXUBEZJ2"


def emulate(version=b"A356EXXUBEZJ2\x00\x00", otp_returns=(0, 0, 0)):
    code = payloads.live_identity_payload()
    patched = bytearray(code)
    smcs = []
    off = 0
    while True:
        i = patched.find(SMC_ENC, off)
        if i < 0:
            break
        smcs.append(0xC5000000 + i)
        patched[i:i + 4] = NOP_ENC
        off = i + 4

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(0xC5000000, bytes(patched))
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_map(0xF4800000, 0x200000)
    mu.mem_write(payloads.LIVE_ID_VERSION_ADDR, version)
    mu.mem_write(TX_FN, bytes.fromhex("c0035fd6"))
    frames = []

    def hook(uc, address, size, user_data):
        if address in smcs:
            sel = uc.reg_read(UC_ARM64_REG_W1)
            idx = {0x101: 0, 0x112: 1, 0x113: 2}[sel]
            uc.reg_write(UC_ARM64_REG_X0, otp_returns[idx])
            uc.reg_write(UC_ARM64_REG_PC, address + 4)
        elif address == TX_FN:
            n = uc.reg_read(UC_ARM64_REG_X1)
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            frames.append(int.from_bytes(bytes(uc.mem_read(ptr, n)), "little"))
            if len(frames) == 6:
                uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    mu.emu_start(0xC5000000, 0xDEAD, count=100000)
    return frames


def main():
    cases = [
        ("matching unfused baseline", emulate(), EXPECTED, True),
        ("wrong LK version", emulate(b"A356EXXSCEZK2\x00\x00"), EXPECTED, False),
        ("non-zero selector 0x112", emulate(otp_returns=(0, 1, 0)), EXPECTED, False),
        ("non-zero selector 0x101", emulate(otp_returns=(0xFFFFFFFF, 0, 0)),
         EXPECTED, False),
        ("truncated frames", emulate()[:3], EXPECTED, False),
        ("bad magic", [0] + emulate()[1:], EXPECTED, False),
    ]
    all_ok = True
    for name, frames, expected, want in cases:
        ok, ver, otp = FI.parse_live_frames(frames, expected)
        passed = ok == want
        all_ok &= passed
        print(f"{'PASS' if passed else 'FAIL'}  {name:<26} "
              f"ok={ok} ver={ver!r} otp={otp}")
    # host --flash requires explicit opt-in (exit code 2 without confirmation)
    old = sys.argv
    sys.argv = ["flash_images.py", "--flash"]
    try:
        gated = FI.main() == 2
    finally:
        sys.argv = old
    print(f"{'PASS' if gated else 'FAIL'}  --flash opt-in gate")
    all_ok &= gated
    print("PASS - live identity preflight fail-closed"
          if all_ok else "FAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
