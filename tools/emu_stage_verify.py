#!/usr/bin/env python3
"""A35 Unicorn self-test: read-only FNV32 verification of staged RAM blobs."""
import pathlib
import sys

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1,
)

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import payloads  # noqa: E402

TX_FN = 0xF480FE9C
MMU_ENABLE = 0xF481DB4C
BUNDLE = 0xC5300000
OPS = 0xC8000000


def fnv32(data):
    v = 0x811C9DC5
    for b in data:
        v = ((v ^ b) * 0x01000193) & 0xFFFFFFFF
    return v


def main():
    blob = bytes((i * 37 + 11) & 0xFF for i in range(0x1000))
    ops = bytes((i * 53 + 7) & 0xFF for i in range(0x40))
    stage2 = payloads.stage2_stage_verify(BUNDLE, len(blob), OPS, len(ops))
    payload = payloads.text_stage_payload(stage2)
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(0xC5000000, payload)
    mu.mem_map(BUNDLE, 0x10000)
    mu.mem_write(BUNDLE, blob)
    mu.mem_map(OPS, 0x10000)
    mu.mem_write(OPS, ops)
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_map(0xF4800000, 0x200000)
    RET = bytes.fromhex("c0035fd6")
    mu.mem_write(MMU_ENABLE, RET)
    mu.mem_write(TX_FN, RET)
    mu.mem_write(payloads.TEXT_STAGE2_ADDR, stage2)

    frames = []

    def hook(uc, address, size, user_data):
        if address == TX_FN:
            n = uc.reg_read(UC_ARM64_REG_X1)
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            frames.append(int.from_bytes(bytes(uc.mem_read(ptr, n)), "little"))
            if len(frames) == 5:
                uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    try:
        mu.emu_start(0xC5000000, 0xDEAD, count=2_000_000)
    except Exception as exc:  # noqa: BLE001
        print(f"emulation stopped: {type(exc).__name__}: {exc}")

    want = [int.from_bytes(b"S2STGOK!", "little"), fnv32(blob), fnv32(ops),
            len(blob), len(ops)]
    ok = (bytes(mu.mem_read(payloads.TEXT_STAGE2_ADDR, len(stage2))) == stage2
          and frames == want)
    print(f"stage2={len(stage2)}B frames={len(frames)}/5 "
          f"got={[hex(v) for v in frames]} want={[hex(v) for v in want]}")
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
