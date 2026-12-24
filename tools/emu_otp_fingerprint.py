#!/usr/bin/env python3
"""Unicorn self-test: read-only A35 OTP selector fingerprint payload."""
import pathlib
import sys

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_W1,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
    UC_ARM64_REG_PC,
)

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import payloads  # noqa: E402

TX_FN = 0xF480FE9C
SMC_ENC = bytes.fromhex("030000d4")
NOP_ENC = bytes.fromhex("000080d2")
MAGIC = int.from_bytes(b"OTPFPRNT", "little")
SELECTORS = (0x15, 0x1F, 0x100, 0x101, 0x102, 0x105, 0x106, 0x108,
             0x109, 0x10D, 0x10E, 0x10F, 0x110, 0x112, 0x113, 0x114,
             0x11D, 0xF0000)


def main():
    code = payloads.otp_read_payload(SELECTORS)
    patched = bytearray(code)
    offs = []
    off = 0
    while True:
        i = patched.find(SMC_ENC, off)
        if i < 0:
            break
        offs.append(0xC5000000 + i)
        patched[i:i + 4] = NOP_ENC
        off = i + 4
    assert len(offs) == len(SELECTORS), (len(offs), len(SELECTORS))
    want = [MAGIC]
    for sel in SELECTORS:
        want.extend((0x1000 + sel, sel, sel * 7, sel * 13))

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(0xC5000000, bytes(patched))
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_map(0xF4800000, 0x200000)
    mu.mem_write(TX_FN, bytes.fromhex("c0035fd6"))
    frames = []
    smcs = []

    def hook(uc, address, size, user_data):
        if address in offs:
            sel = uc.reg_read(UC_ARM64_REG_W1)
            x0 = uc.reg_read(UC_ARM64_REG_X0)
            x2 = uc.reg_read(UC_ARM64_REG_X2)
            x3 = uc.reg_read(UC_ARM64_REG_X3)
            assert x0 == payloads.LIVE_ID_SMC and x2 == 0 and x3 == 0
            smcs.append(sel)
            uc.reg_write(UC_ARM64_REG_X0, 0x1000 + sel)
            uc.reg_write(UC_ARM64_REG_X2, sel * 7)
            uc.reg_write(UC_ARM64_REG_X3, sel * 13)
            uc.reg_write(UC_ARM64_REG_PC, address + 4)
        elif address == TX_FN:
            n = uc.reg_read(UC_ARM64_REG_X1)
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            frames.append(int.from_bytes(bytes(uc.mem_read(ptr, n)), "little"))
            if len(frames) == len(want):
                uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    try:
        mu.emu_start(0xC5000000, 0xDEAD, count=200000)
    except Exception as exc:  # noqa: BLE001
        print(f"emulation stopped: {type(exc).__name__}: {exc}")
    ok = smcs == list(SELECTORS) and frames == want
    print(f"code={len(code)}B selectors={len(smcs)} frames={len(frames)}/{len(want)}")
    print("PASS - read-only OTP fingerprint payload" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
