#!/usr/bin/env python3
"""A35 Unicorn self-test: MMU-on text stage-2 flash engine (scratch ops).

Emulates payloads.text_stage_payload(payloads.stage2_flash_engine()) with
stubbed MMU_ENABLE gadget, USB TX, blk_bread and blk_bwrite backed by a
simulated 0x1000-byte (8-sector) scratch partition at 0x11d580.

Op list: save original -> four verified 0x200-byte writes -> restore ->
read-only compare -> terminator.  Checks all frames, statuses, mismatches,
write contents, and that the simulated partition ends as it started.
"""
import pathlib
import struct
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
BLK_BWRITE = 0xF4847D9C
MMU_ENABLE = 0xF481DB4C
SECTOR = 0x11D580
SECTORS = 8
SIZE = SECTORS * 512
ORIGINAL = bytes((i * 73 + 19) & 0xFF for i in range(SIZE))
PATTERN = bytes((i * 37 + 11) & 0xFF for i in range(SIZE))
FLAG_VERIFY, FLAG_CMP, FLAG_SAVE = 1, 2, 4

MAGIC = int.from_bytes(b"S2FLASH!", "little")


def make_ops():
    ops = [(SECTOR, SIZE, FLAG_SAVE, payloads.FLASH_SAVE_BUF)]
    for i in range(4):
        ops.append((SECTOR + i * 2, 0x200, FLAG_VERIFY,
                    payloads.FLASH_DATA_BASE + i * 0x200))
    ops.append((SECTOR, SIZE, FLAG_VERIFY, payloads.FLASH_SAVE_BUF))
    ops.append((SECTOR, SIZE, FLAG_CMP, payloads.FLASH_SAVE_BUF))
    ops.append((0, 0, 0, 0))
    return ops


def expected_frames(ops):
    frames = [MAGIC]
    for start, count, flags, _data in ops[:-1]:
        if flags & FLAG_SAVE:
            frames.append(0)
        elif flags & FLAG_CMP:
            frames.extend((0, 0))
        else:
            frames.extend((0, 0, 0))
    frames.append(len(ops) - 1)  # ops_done | (total_mismatch << 32)
    return frames


def main():
    stage2 = payloads.stage2_flash_engine()
    payload = payloads.text_stage_payload(stage2)
    ops = make_ops()
    want = expected_frames(ops)
    print(f"stage2={len(stage2)}B payload={len(payload)}B ops={len(ops)-1} "
          f"expected_frames={len(want)} sector={SECTOR:#x} size={SIZE:#x}")

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(0xC5000000, payload)
    for addr in (payloads.FLASH_DATA_BASE, payloads.FLASH_VERIFY_BUF,
                 payloads.FLASH_OP_TABLE, payloads.FLASH_SAVE_BUF):
        mu.mem_map(addr, 0x2000)
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_map(0xF4800000, 0x200000)
    RET = bytes.fromhex("c0035fd6")
    for stub in (MMU_ENABLE, TX_FN, BLK_BREAD, BLK_BWRITE):
        mu.mem_write(stub, RET)

    mu.mem_write(payloads.FLASH_DATA_BASE, PATTERN)
    mu.mem_write(payloads.FLASH_OP_TABLE,
                 b"".join(struct.pack("<QIIQII", *o, 0, 0) for o in ops))

    sector = bytearray(ORIGINAL)
    frames = []
    calls = []
    write_snapshots = []

    def hook(uc, address, size, user_data):
        if address == TX_FN:
            n = uc.reg_read(UC_ARM64_REG_X1)
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            frames.append(int.from_bytes(bytes(uc.mem_read(ptr, n)), "little"))
            if len(frames) == len(want):
                uc.emu_stop()
        elif address in (BLK_BREAD, BLK_BWRITE):
            buf = uc.reg_read(UC_ARM64_REG_X0)
            dev = uc.reg_read(UC_ARM64_REG_X1)
            start = uc.reg_read(UC_ARM64_REG_X2)
            count = uc.reg_read(UC_ARM64_REG_X3)
            offset = (start - SECTOR) * 512
            assert dev == 0 and 0 <= offset and offset + count <= SIZE, \
                f"out of range call {start:#x} {count:#x}"
            calls.append((address == BLK_BWRITE, buf, dev, start, count))
            if address == BLK_BREAD:
                uc.mem_write(buf, bytes(sector[offset:offset + count]))
            else:
                data = bytes(uc.mem_read(buf, count))
                sector[offset:offset + count] = data
                write_snapshots.append(bytes(sector))
            uc.reg_write(UC_ARM64_REG_W0, 0)

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    try:
        mu.emu_start(0xC5000000, 0xDEAD, count=10_000_000)
    except Exception as exc:  # noqa: BLE001
        print(f"emulation stopped: {type(exc).__name__}: {exc}")

    in_text = bytes(mu.mem_read(payloads.TEXT_STAGE2_ADDR, len(stage2)))
    text_ok = in_text == stage2
    save_ok = bytes(mu.mem_read(payloads.FLASH_SAVE_BUF, SIZE)) == ORIGINAL
    exp = bytearray(ORIGINAL)
    exp[0x000:0x200] = PATTERN[0x000:0x200]
    snap0 = bytes(exp)
    exp[0x400:0x600] = PATTERN[0x400:0x600]
    snap1 = bytes(exp)
    exp[0x800:0xA00] = PATTERN[0x800:0xA00]
    snap2 = bytes(exp)
    exp[0xC00:0xE00] = PATTERN[0xC00:0xE00]
    snap3 = bytes(exp)
    writes_ok = (write_snapshots == [snap0, snap1, snap2, snap3, ORIGINAL])
    frames_ok = frames == want
    print(f"text copy {'OK' if text_ok else 'MISMATCH'} "
          f"save {'OK' if save_ok else 'MISMATCH'} "
          f"writes {'OK' if writes_ok else 'MISMATCH'} "
          f"frames {len(frames)}/{len(want)} block_calls={len(calls)}")
    for i, (got, exp) in enumerate(zip(frames, want)):
        name = ("magic" if i == 0 else "final" if i == len(want) - 1
                else f"frame {i}")
        print(f"  {name:8}: got {got:#018x}  want {exp:#018x}  "
              f"{'OK' if got == exp else 'FAIL'}")
    ok = (text_ok and save_ok and writes_ok and frames_ok and sector == ORIGINAL
          and len(calls) == 12)
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
