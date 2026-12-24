#!/usr/bin/env python3
"""A35 Unicorn self-test: text stage-2 writer + MMU-on block-read probe.

Emulates the MMU-off reply payload (payloads.text_stage_payload) which copies
stage-2 code into the LK text padding at 0xf493c980, cleans caches, and jumps
through the MMU_ENABLE gadget (stubbed here as a plain `ret`).  Stage-2 runs
from 0xf493c980, sends 4 diagnostic frames through a stubbed USB TX, calls a
stubbed blk_bread, and sends 5 result frames.

Checks:
  * the text padding contains the stage-2 blob byte for byte,
  * TX frames: "S2ALIVE!", sctlr, ttbr0, tcr, status=0, 4 pattern qwords,
  * blk_bread was called with (buf=0xc5400000, dev=0, start=0x14000, count=0x200),
  * the 4 buffer qwords are read back and transmitted.
"""
import pathlib
import sys

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_W0, UC_ARM64_REG_X0,
    UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
)

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import payloads  # noqa: E402

TX_FN = 0xF480FE9C
BLK_BREAD = 0xF4847BA0
MMU_ENABLE = 0xF481DB4C
BUF = 0xC5400000
PATTERN = [0x1122334455667788, 0x99AABBCCDDEEFF00,
           0x0F1E2D3C4B5A6978, 0x8796A5B4C3D2E1F0]


def main():
    stage2 = payloads.stage2_block_probe()
    payload = payloads.text_stage_payload(stage2)
    print(f"stage2={len(stage2)}B payload={len(payload)}B")

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(0xC5000000, payload)
    mu.mem_map(BUF, 0x10000)
    mu.mem_map(0xE0000000, 0x110000)       # stack area (sp 0xe0100020 / 0xe00ffe00)
    mu.mem_map(0xF4800000, 0x200000)       # includes TX, MMU map, blk, text pad
    RET = bytes.fromhex("c0035fd6")
    mu.mem_write(MMU_ENABLE, RET)
    mu.mem_write(TX_FN, RET)
    mu.mem_write(BLK_BREAD, RET)

    frames = []
    blk_calls = []

    def hook(uc, address, size, user_data):
        if address == TX_FN:
            n = uc.reg_read(UC_ARM64_REG_X1)
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            frames.append(bytes(uc.mem_read(ptr, n)))
            if len(frames) == 9:
                uc.emu_stop()
        elif address == BLK_BREAD:
            x0 = uc.reg_read(UC_ARM64_REG_X0)
            x1 = uc.reg_read(UC_ARM64_REG_X1)
            x2 = uc.reg_read(UC_ARM64_REG_X2)
            x3 = uc.reg_read(UC_ARM64_REG_X3)
            blk_calls.append((x0, x1, x2, x3))
            for i, value in enumerate(PATTERN):
                uc.mem_write(x0 + 8 * i, value.to_bytes(8, "little"))
            uc.reg_write(UC_ARM64_REG_W0, 0)

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    try:
        mu.emu_start(0xC5000000, 0xDEAD, count=2_000_000)
    except Exception as exc:  # noqa: BLE001
        print(f"emulation stopped: {type(exc).__name__}: {exc}")

    in_text = bytes(mu.mem_read(payloads.TEXT_STAGE2_ADDR, len(stage2)))
    text_ok = in_text == stage2
    print(f"text copy {'OK' if text_ok else 'MISMATCH'} "
          f"({len(in_text)}B at {payloads.TEXT_STAGE2_ADDR:#x})")

    for i, frame in enumerate(frames):
        print(f"  frame {i}: {frame.hex(' ')}  "
              f"u64={int.from_bytes(frame, 'little'):#018x}")

    ok = text_ok and len(frames) == 9 and len(blk_calls) == 1
    if ok:
        ok = (blk_calls[0] == (BUF, 0, 0x14000, 0x200)
              and frames[0] == b"S2ALIVE!"
              and int.from_bytes(frames[4], "little") == 0
              and [int.from_bytes(f, "little") for f in frames[5:9]] == PATTERN)
    print(f"blk_calls={[(hex(a), hex(b), hex(c), hex(d)) for a, b, c, d in blk_calls]}")
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
