#!/usr/bin/env python3
"""A35 Unicorn self-test: multi-dev read-only blk_bread stage-2."""
import pathlib
import sys

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_W0,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
)

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import payloads  # noqa: E402

TX_FN = 0xF480FE9C
BLK_BREAD = 0xF4847BA0
MMU_ENABLE = 0xF481DB4C
READS = ((0, 0x14000, b"A" * 32), (1, 0, b"B" * 32),
         (4, 0, b"C" * 32), (4, 0x4000, b"D" * 32))
MAGIC = int.from_bytes(b"S2DEVS!!", "little")


def main():
    stage2 = payloads.stage2_dev_probe([(d, s) for d, s, _ in READS])
    payload = payloads.text_stage_payload(stage2)
    want = [MAGIC]
    for _d, _s, data in READS:
        want.extend((0,) + tuple(
            int.from_bytes(data[i:i + 8], "little") for i in range(0, 32, 8)))
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(0xC5000000, payload)
    mu.mem_map(0xC5400000, 0x1000)
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_map(0xF4800000, 0x200000)
    RET = bytes.fromhex("c0035fd6")
    for stub in (MMU_ENABLE, TX_FN, BLK_BREAD):
        mu.mem_write(stub, RET)

    frames = []
    calls = []

    def hook(uc, address, size, user_data):
        if address == TX_FN:
            n = uc.reg_read(UC_ARM64_REG_X1)
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            frames.append(int.from_bytes(bytes(uc.mem_read(ptr, n)), "little"))
            if len(frames) == len(want):
                uc.emu_stop()
        elif address == BLK_BREAD:
            buf = uc.reg_read(UC_ARM64_REG_X0)
            dev = uc.reg_read(UC_ARM64_REG_X1)
            start = uc.reg_read(UC_ARM64_REG_X2)
            count = uc.reg_read(UC_ARM64_REG_X3)
            calls.append((dev, start, count))
            data = next(d for dd, ss, d in READS if (dd, ss) == (dev, start))
            uc.mem_write(buf, data + bytes(count - 32))
            uc.reg_write(UC_ARM64_REG_W0, 0)

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    try:
        mu.emu_start(0xC5000000, 0xDEAD, count=2_000_000)
    except Exception as exc:  # noqa: BLE001
        print(f"emulation stopped: {type(exc).__name__}: {exc}")
    ok = (bytes(mu.mem_read(payloads.TEXT_STAGE2_ADDR, len(stage2))) == stage2
          and calls == [(d, s, 0x200) for d, s, _ in READS]
          and frames == want)
    print(f"stage2={len(stage2)}B frames={len(frames)}/{len(want)} "
          f"calls={calls}")
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
