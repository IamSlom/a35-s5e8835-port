#!/usr/bin/env python3
"""Unicorn error-injection tests for stage2_flash_engine fail-closed abort.

Verifies that on the first non-zero status or verification mismatch, the
engine emits "S2ABORT!" + [(failing_op_index << 32) | reason] and HALTS with
zero further blk_bwrite calls.  Covers all 6 abort reasons:
  1 save-read status, 2 read-only status, 3 read-only mismatch,
  4 write status, 5 verify read status, 6 verify mismatch.
"""
import pathlib
import struct
import sys

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_W0,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
    UC_ARM64_REG_PC, UC_ARM64_REG_W11, UC_ARM64_REG_X9, UC_ARM64_REG_X10,
)
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import payloads  # noqa: E402

TX_FN = 0xF480FE9C
MMU_ENABLE = 0xF481DB4C
BLK_BREAD = 0xF4847BA0
BLK_BWRITE = 0xF4847D9C
DATA = 0xC6000000
SAVE = 0xC6100000
OPS = payloads.FLASH_OP_TABLE
VERIFY = payloads.FLASH_VERIFY_BUF
MAGIC = int.from_bytes(b"S2FLASH!", "little")
ABORT = 0x21544F4241323253   # "S2ABORT!"
COUNT = 0x100
FLAG_VERIFY, FLAG_CMP, FLAG_SAVE = 1, 2, 4


def frame_count(ops, upto=None):
    n = 1  # magic
    for i, (_s, _c, flags, _d, _dev) in enumerate(ops):
        if upto is not None and i > upto:
            break
        n += 1 if flags & FLAG_SAVE else 2 if flags & FLAG_CMP else 3
    return n


def run(ops, fault, fail_op, fail_reason, want_frames):
    """fault = (block_call_ordinal, mode)."""
    stage2 = payloads.stage2_flash_engine()
    payload = payloads.text_stage_payload(stage2)
    insns = list(Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(
        stage2, payloads.TEXT_STAGE2_ADDR))
    cmp_addr = next(i.address for k, i in enumerate(insns)
                    if i.mnemonic == "mov" and i.op_str == "w12, #0"
                    and insns[k - 1].mnemonic == "ret")
    cmp_ret = cmp_addr + 0x24

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(0xC5000000, payload)
    mu.mem_map(DATA, 0x10000)
    mu.mem_write(DATA, b"\x33" * (2 * COUNT))
    mu.mem_map(SAVE, 0x10000)
    mu.mem_map(VERIFY, 0x10000)
    mu.mem_map(OPS, 0x10000)
    mu.mem_write(OPS, b"".join(struct.pack("<QIIQII", *o, 0) for o in ops)
                 + struct.pack("<QIIQII", 0, 0, 0, 0, 0, 0))
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_map(0xF4800000, 0x200000)
    RET = bytes.fromhex("c0035fd6")
    for stub in (MMU_ENABLE, TX_FN, BLK_BREAD, BLK_BWRITE):
        mu.mem_write(stub, RET)

    frames = []
    writes = []
    storage = bytearray(b"\x33" * 0x1000)
    call_no = [0]

    def hook(uc, address, size, user_data):
        if address == TX_FN:
            n = uc.reg_read(UC_ARM64_REG_X1)
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            frames.append(int.from_bytes(bytes(uc.mem_read(ptr, n)), "little"))
            if len(frames) == want_frames:
                uc.emu_stop()
        elif address == cmp_addr:
            a = uc.reg_read(UC_ARM64_REG_X9)
            b = uc.reg_read(UC_ARM64_REG_X10)
            n = uc.reg_read(UC_ARM64_REG_W11)
            diff = sum(x != y for x, y in zip(bytes(uc.mem_read(a, n)),
                                              bytes(uc.mem_read(b, n))))
            uc.reg_write(UC_ARM64_REG_W0, diff)
            uc.reg_write(UC_ARM64_REG_PC, cmp_ret)
        elif address in (BLK_BREAD, BLK_BWRITE):
            this_call = call_no[0]
            call_no[0] += 1
            buf = uc.reg_read(UC_ARM64_REG_X0)
            start = uc.reg_read(UC_ARM64_REG_X2)
            count = uc.reg_read(UC_ARM64_REG_X3)
            off = (start - 0x14000) * 512
            if address == BLK_BWRITE:
                writes.append((start, count))
                uc.reg_write(UC_ARM64_REG_W0, 0)
                if (this_call, "write_status") == fault:
                    uc.reg_write(UC_ARM64_REG_W0, 0xFFFFFFFF)
                else:
                    storage[off:off + count] = bytes(uc.mem_read(buf, count))
            else:
                data = bytearray(storage[off:off + count])
                ret = 0
                if ((this_call, "save_status") == fault
                        or (this_call, "ro_status") == fault
                        or (this_call, "read_status") == fault):
                    ret = 0xFFFFFFFF
                elif (this_call, "mismatch") == fault or (this_call, "ro_mismatch") == fault:
                    data[0] ^= 1
                uc.mem_write(buf, bytes(data))
                uc.reg_write(UC_ARM64_REG_W0, ret)

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    mu.emu_start(0xC5000000, 0xDEAD, count=2_000_000)
    return frames, writes, want_frames


def main():
    pattern = bytes((i * 37 + 11) & 0xFF for i in range(COUNT))
    ops = [
        (0x14000, COUNT, FLAG_SAVE, SAVE, 0),
        (0x14000, COUNT, FLAG_CMP, DATA, 0),
        (0x14000, COUNT, FLAG_VERIFY, DATA, 0),
        (0x14002, COUNT, FLAG_VERIFY, DATA + COUNT, 0),
    ]
    cases = [
        # (call_ordinal, mode, failing_op, reason, expected blk_bwrite calls)
        (0, "save_status", 0, 1, 0),
        (1, "ro_status", 1, 2, 0),
        (1, "ro_mismatch", 1, 3, 0),
        (2, "write_status", 2, 4, 1),
        (3, "read_status", 2, 5, 1),
        (3, "mismatch", 2, 6, 1),
    ]
    all_ok = True
    for call_i, mode, op_i, reason, expected_writes in cases:
        want = frame_count(ops, op_i) + 2
        frames, writes, _ = run(ops, (call_i, mode), op_i, reason, want)
        ok = (len(frames) == want and frames[0] == MAGIC
              and frames[-2] == ABORT
              and frames[-1] == ((op_i << 32) | reason)
              and len(writes) == expected_writes)
        print(f"{'PASS' if ok else 'FAIL'}  {mode:<14} op={op_i} "
              f"reason={reason} frames={len(frames)}/{want} "
              f"writes={len(writes)} (expect {expected_writes}) "
              f"last={frames[-1]:#x}")
        all_ok &= ok
    print("PASS - fail-closed abort verified for all 6 reasons" if all_ok
          else "FAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
