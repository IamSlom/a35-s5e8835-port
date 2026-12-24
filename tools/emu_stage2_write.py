#!/usr/bin/env python3
"""A35 Unicorn self-test: text stage-2 blk_bwrite -> blk_bread -> restore.

Emulates payloads.text_stage_payload(payloads.stage2_write_probe()) with
stubbed MMU_ENABLE gadget, USB TX, blk_bread and blk_bwrite (backed by a
simulated 512-byte sector).  Checks the text copy, 16 TX frames, call
arguments, write pattern (including 0xA5 filler), readback match, and that
the original sector is fully restored.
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
BLK_BWRITE = 0xF4847D9C
MMU_ENABLE = 0xF481DB4C
SECTOR = 0x11D580
COUNT = 0x200                      # bytes (1 sector); start is in sectors
ORIGINAL = (bytes(range(64)) + bytes([0x5A]) * (512 - 64))
PATTERN = payloads.WRITE_PATTERN
FILL = b"\xa5" * 8


def main():
    stage2 = payloads.stage2_write_probe(start=SECTOR, count=COUNT)
    payload = payloads.text_stage_payload(stage2)
    print(f"stage2={len(stage2)}B payload={len(payload)}B "
          f"sector={SECTOR:#x} count={COUNT}")
    assert len(stage2) <= 0x400, "stage2 exceeds embedded blob offset"

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(0xC5000000, payload)
    for addr in (0xC5400000, 0xC5410000, 0xC5420000, 0xC5430000):
        mu.mem_map(addr, 0x1000)
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_map(0xF4800000, 0x200000)
    RET = bytes.fromhex("c0035fd6")
    for stub in (MMU_ENABLE, TX_FN, BLK_BREAD, BLK_BWRITE):
        mu.mem_write(stub, RET)

    frames = []
    calls = []
    sector = bytearray(ORIGINAL)
    writes = []

    def hook(uc, address, size, user_data):
        if address == TX_FN:
            n = uc.reg_read(UC_ARM64_REG_X1)
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            frames.append(bytes(uc.mem_read(ptr, n)))
            if len(frames) == 16:
                uc.emu_stop()
        elif address in (BLK_BREAD, BLK_BWRITE):
            buf = uc.reg_read(UC_ARM64_REG_X0)
            dev = uc.reg_read(UC_ARM64_REG_X1)
            start = uc.reg_read(UC_ARM64_REG_X2)
            count = uc.reg_read(UC_ARM64_REG_X3)
            calls.append((address == BLK_BWRITE, buf, dev, start, count))
            if address == BLK_BREAD:
                uc.mem_write(buf, bytes(sector))
                uc.reg_write(UC_ARM64_REG_W0, 0)
            else:
                data = bytes(uc.mem_read(buf, 512))
                writes.append(data)
                sector[:] = data
                uc.reg_write(UC_ARM64_REG_W0, 0)

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    try:
        mu.emu_start(0xC5000000, 0xDEAD, count=5_000_000)
    except Exception as exc:  # noqa: BLE001
        print(f"emulation stopped: {type(exc).__name__}: {exc}")

    in_text = bytes(mu.mem_read(payloads.TEXT_STAGE2_ADDR, len(stage2)))
    text_ok = in_text == stage2
    print(f"text copy {'OK' if text_ok else 'MISMATCH'} "
          f"({len(in_text)}B at {payloads.TEXT_STAGE2_ADDR:#x})")
    print(f"frames={len(frames)} block_calls={len(calls)} writes={len(writes)}")
    for idx, frame in enumerate(frames):
        print(f"  frame {idx:2}: {frame.hex(' ')}  "
              f"u64={int.from_bytes(frame, 'little'):#018x}")

    expected_calls = [
        (False, 0xC5400000, 0, SECTOR, COUNT),  # read original
        (True, 0xC5400000, 0, SECTOR, COUNT),   # write pattern
        (False, 0xC5410000, 0, SECTOR, COUNT),  # readback
        (True, 0xC5420000, 0, SECTOR, COUNT),   # restore original
        (False, 0xC5430000, 0, SECTOR, COUNT),  # verify restore
    ]
    ok = (text_ok and len(frames) == 16 and calls == expected_calls
          and len(writes) == 2)
    if ok:
        ok = (frames[0] == b"S2WRITE!"
              and all(int.from_bytes(frames[i], "little") == 0
                      for i in (1, 6, 7, 12, 13))
              and b"".join(frames[2:6]) == ORIGINAL[:32]
              and b"".join(frames[8:12]) == PATTERN
              and int.from_bytes(frames[15], "little") == 1
              and frames[14] == ORIGINAL[:8]
              and writes[0] == PATTERN + FILL * 60
              and sector == ORIGINAL)
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
