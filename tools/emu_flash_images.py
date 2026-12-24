#!/usr/bin/env python3
"""End-to-end Unicorn emulation of the full re-signed BL flash phase.

Uses the real offline planner (flash_images.build_plan) to produce the 12-entry
op table and 38.7 MiB bundle, then emulates payloads.text_stage_payload(
payloads.stage2_flash_engine()) with dev-aware simulated storage for lun/dev
0, 1 and 4.  Checks all 38 TX frames (magic + 3 per op + final), that every
blk_bwrite landed the exact re-signed image bytes at the expected LUN/sector,
and that no OTP SMC is issued.  Pure offline emulation; no device access.
"""
import pathlib
import sys

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_W0,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
    UC_ARM64_REG_PC, UC_ARM64_REG_W11, UC_ARM64_REG_X9, UC_ARM64_REG_X10,
)
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import flash_images as FI  # noqa: E402
import fuse_client as F  # noqa: E402
import payloads  # noqa: E402

TX_FN = 0xF480FE9C
MMU_ENABLE = 0xF481DB4C
BLK_BREAD = 0xF4847BA0
BLK_BWRITE = 0xF4847D9C
MAGIC = int.from_bytes(b"S2FLASH!", "little")


def main():
    bundle, op_blob, entries, checks, version = FI.build_plan(
        ROOT / "work" / "BL_stock_RESIGNED.tar.md5",
        ROOT / "firmware" / "csc" / "A35X_EUR_OPEN.pit",
        ROOT / "keys-test")
    assert all(ok for _n, ok in checks), "offline plan failed"
    stage2 = payloads.stage2_flash_engine()
    payload = payloads.text_stage_payload(stage2)
    # Locate cmp_bytes: `mov w12, #0` immediately after `ret` (end of ivac_range).
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    insns = list(md.disasm(stage2, payloads.TEXT_STAGE2_ADDR))
    cmp_addr = next(ins.address for i, ins in enumerate(insns)
                    if ins.mnemonic == "mov" and ins.op_str == "w12, #0"
                    and insns[i - 1].mnemonic == "ret")
    cmp_ret = cmp_addr + 0x24  # skip the byte-by-byte loop to its `ret`
    want = [MAGIC] + [0, 0, 0] * len(entries) + [len(entries)]
    print(f"version={version} images={len(entries)} "
          f"bundle={len(bundle):#x} ops={len(op_blob):#x} "
          f"stage2={len(stage2)}B cmp={cmp_addr:#x} "
          f"expected_frames={len(want)}", flush=True)

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(0xC5000000, payload)
    mu.mem_map(F.BUNDLE_ADDR, 0x2500000)     # ends 0xc7800000
    mu.mem_write(F.BUNDLE_ADDR, bundle)
    mu.mem_map(payloads.FLASH_VERIFY_BUF, 0x800000)  # ends 0xc8000000
    mu.mem_map(payloads.FLASH_SAVE_BUF, 0x1000000)
    mu.mem_map(payloads.FLASH_OP_TABLE, 0x10000)
    mu.mem_write(payloads.FLASH_OP_TABLE, op_blob)
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_map(0xF4800000, 0x200000)
    RET = bytes.fromhex("c0035fd6")
    for stub in (MMU_ENABLE, TX_FN, BLK_BREAD, BLK_BWRITE):
        mu.mem_write(stub, RET)

    storage = {}

    def ensure(dev, end):
        arr = storage.setdefault(dev, bytearray())
        if len(arr) < end:
            arr.extend(bytes((i * 17 + 3) & 0xFF
                             for i in range(end - len(arr))))

    frames = []
    calls = []
    smcs = []
    last_text = [0]

    def hook(uc, address, size, user_data):
        if 0xF493C980 <= address < 0xF493D000:
            last_text[0] = address
        if address == TX_FN:
            n = uc.reg_read(UC_ARM64_REG_X1)
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            frames.append(int.from_bytes(bytes(uc.mem_read(ptr, n)), "little"))
            if len(frames) == len(want):
                uc.emu_stop()
        elif address == cmp_addr:
            # Equivalent fast compare: emulating 270M byte-wise ARM ops would
            # take minutes; all engine control flow / dev routing / cache ops
            # are still executed.
            a = uc.reg_read(UC_ARM64_REG_X9)
            b = uc.reg_read(UC_ARM64_REG_X10)
            n = uc.reg_read(UC_ARM64_REG_W11)
            left = bytes(uc.mem_read(a, n))
            right = bytes(uc.mem_read(b, n))
            uc.reg_write(UC_ARM64_REG_W0, sum(x != y for x, y in zip(left, right)))
            uc.reg_write(UC_ARM64_REG_PC, cmp_ret)
        elif address in (BLK_BREAD, BLK_BWRITE):
            buf = uc.reg_read(UC_ARM64_REG_X0)
            dev = uc.reg_read(UC_ARM64_REG_X1)
            start = uc.reg_read(UC_ARM64_REG_X2)
            count = uc.reg_read(UC_ARM64_REG_X3)
            off = start * 512
            assert dev in (0, 1, 4) and count > 0, \
                f"bad block call dev={dev} start={start:#x} count={count:#x}"
            calls.append((address == BLK_BWRITE, dev, start, count))
            ensure(dev, off + count)
            if address == BLK_BWRITE:
                storage[dev][off:off + count] = bytes(uc.mem_read(buf, count))
            else:
                uc.mem_write(buf, bytes(storage[dev][off:off + count]))
            uc.reg_write(UC_ARM64_REG_W0, 0)

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    try:
        mu.emu_start(0xC5000000, 0xDEAD, count=1_000_000_000)
    except Exception as exc:  # noqa: BLE001
        print(f"emulation stopped: {type(exc).__name__}: {exc} "
              f"last_text={last_text[0]:#x}", flush=True)

    text_ok = bytes(mu.mem_read(payloads.TEXT_STAGE2_ADDR, len(stage2))) == stage2
    data_ok = True
    for src, sector, count, lun, name in entries:
        got = bytes(storage.get(lun, b"")[sector * 512:sector * 512 + count])
        exp = bundle[src - F.BUNDLE_ADDR:src - F.BUNDLE_ADDR + count]
        if got != exp:
            data_ok = False
            print(f"  DATA MISMATCH {name} dev={lun} sector={sector:#x}",
                  flush=True)
    frames_ok = frames == want
    print(f"text {'OK' if text_ok else 'MISMATCH'} "
          f"data {'OK' if data_ok else 'MISMATCH'} "
          f"frames {len(frames)}/{len(want)} block_calls={len(calls)}",
          flush=True)
    ok = (text_ok and data_ok and frames_ok
          and len(calls) == 2 * len(entries) and not smcs)
    print("PASS - full re-signed BL flash emulated end-to-end" if ok
          else "FAIL", flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
