#!/usr/bin/env python3
"""Unicorn self-test for the --observable post-fuse diagnostic variant.

Checks that the observable payloads write the expected status mailbox
(0xE0003000) and request a warm reset into Download Mode via INFORM3
(0x1186080c = 0x12345601) + reboot_in_bl (0x11863c00 bit 1) instead of
spinning silently:

  A) a35_fuse_flash_writer(observable=True) with bad otp_data CRC ->
     0xE0003000 = 0xdead, 0xE0003008 = SMC error, INFORM3 + bit 1 set.
  B) stage2_flash_engine(observable=True) with one clean op ->
     0xE0003000 = 0x600d, INFORM3 + bit 1 set.

Offline only: no hardware, no fuse, no flash.
"""
import struct
import sys

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_W0, UC_ARM64_REG_W1,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
    UC_ARM64_REG_X9, UC_ARM64_REG_X10, UC_ARM64_REG_X11, UC_ARM64_REG_PC,
)

import payloads  # noqa: E402

TX_FN = 0xF480FE9C
MMU_ENABLE = 0xF481DB4C
BLK_BREAD = 0xF4847BA0
BLK_BWRITE = 0xF4847D9C
STATUS = 0xE0003000
INFORM3 = 0x1186080C
REBOOT = 0x11863C00
RET = bytes.fromhex("c0035fd6")


def base_emu():
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_map(0xC5400000, 0x1000)
    mu.mem_map(payloads.FLASH_VERIFY_BUF, 0x1000)
    mu.mem_map(payloads.FLASH_OP_TABLE, 0x1000)
    mu.mem_map(0xE0000000, 0x200000)
    mu.mem_map(0xF4800000, 0x200000)
    mu.mem_map(0x11800000, 0x100000)
    mu.mem_write(TX_FN, RET)
    mu.mem_write(MMU_ENABLE, RET)
    mu.mem_write(BLK_BREAD, RET)
    mu.mem_write(BLK_BWRITE, RET)
    mu.reg_write(UC_ARM64_REG_SP, 0xE00FFE00)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    return mu


def test_writer():
    mu = base_emu()
    stage2 = payloads.stage2_flash_engine(observable=True)
    payload = payloads.a35_fuse_flash_writer(stage2, otp=0xE0002000,
                                             observable=True)
    mu.mem_write(0xC5000000, payload)
    frames = []

    def hook(uc, address, size, user_data):
        if address == TX_FN:
            frames.append(int.from_bytes(
                bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X0),
                                  uc.reg_read(UC_ARM64_REG_X1))), "little"))
        elif int.from_bytes(bytes(uc.mem_read(REBOOT, 4)), "little") & 2:
            uc.emu_stop()

    # Patch both SMCs so no real SMC can ever execute in this self-test.
    payload = payload.replace(bytes.fromhex("030000d4"),
                              bytes.fromhex("00008092"))  # movn x0, #0
    mu.mem_write(0xC5000000, payload)
    mu.hook_add(UC_HOOK_CODE, hook)
    mu.emu_start(0xC5000000, 0xDEAD, count=200000)
    status = int.from_bytes(bytes(mu.mem_read(STATUS, 8)), "little")
    smc_ret = int.from_bytes(bytes(mu.mem_read(STATUS + 8, 8)), "little")
    inform3 = int.from_bytes(bytes(mu.mem_read(INFORM3, 4)), "little")
    reboot = int.from_bytes(bytes(mu.mem_read(REBOOT, 4)), "little")
    ok = (frames == [0xFFFFFFFFFFFFFFFF] and status == 0xDEAD
          and smc_ret == 0xFFFFFFFFFFFFFFFF and inform3 == 0x12345601
          and (reboot & 2) == 2)
    print(f"{'PASS' if ok else 'FAIL'}  observable fuse error -> "
          f"status={status:#x} smc={smc_ret:#x} inform3={inform3:#x} "
          f"reboot={reboot:#x}")
    return ok


def test_stage2():
    mu = base_emu()
    stage2 = payloads.stage2_flash_engine(observable=True)
    mu.mem_write(payloads.TEXT_STAGE2_ADDR, stage2)
    op = struct.pack("<QIIQII", 0x1000, 0x200, 1, 0xC5400000, 0, 0)
    mu.mem_write(payloads.FLASH_OP_TABLE,
                 op + struct.pack("<QIIQII", 0, 0, 0, 0, 0, 0))
    mu.mem_write(0xC5400000, b"\x5a" * 0x200)
    frames = []
    cmp_addr = None
    insns = list(__import__("capstone").Cs(
        __import__("capstone").CS_ARCH_ARM64,
        __import__("capstone").CS_MODE_ARM).disasm(
            stage2, payloads.TEXT_STAGE2_ADDR))
    for k, i in enumerate(insns):
        if i.mnemonic == "mov" and i.op_str == "w12, #0" and insns[k - 1].mnemonic == "ret":
            cmp_addr = i.address
            cmp_ret = cmp_addr + 0x24
            break

    def hook(uc, address, size, user_data):
        if address == TX_FN:
            frames.append(int.from_bytes(
                bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X0),
                                  uc.reg_read(UC_ARM64_REG_X1))), "little"))
        elif int.from_bytes(bytes(uc.mem_read(REBOOT, 4)), "little") & 2:
            uc.emu_stop()
        elif address == cmp_addr:
            n = uc.reg_read(UC_ARM64_REG_X11)
            a = bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X9), n))
            b = bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X10), n))
            uc.reg_write(UC_ARM64_REG_W0, sum(x != y for x, y in zip(a, b)))
            uc.reg_write(UC_ARM64_REG_PC, cmp_ret)
        elif address in (BLK_BREAD, BLK_BWRITE):
            buf, _dev, start, count = (uc.reg_read(UC_ARM64_REG_X0),
                                       uc.reg_read(UC_ARM64_REG_X1),
                                       uc.reg_read(UC_ARM64_REG_X2),
                                       uc.reg_read(UC_ARM64_REG_X3))
            if address == BLK_BREAD:
                uc.mem_write(buf, bytes(mu.mem_read(0xC5400000, count)))
            uc.reg_write(UC_ARM64_REG_W0, 0)

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.emu_start(payloads.TEXT_STAGE2_ADDR, 0xDEAD, count=200000)
    status = int.from_bytes(bytes(mu.mem_read(STATUS, 8)), "little")
    inform3 = int.from_bytes(bytes(mu.mem_read(INFORM3, 4)), "little")
    reboot = int.from_bytes(bytes(mu.mem_read(REBOOT, 4)), "little")
    ok = (frames[:1] == [int.from_bytes(b"S2FLASH!", "little")]
          and frames[-1] == 1 and status == 0x600D
          and inform3 == 0x12345601 and (reboot & 2) == 2)
    print(f"{'PASS' if ok else 'FAIL'}  observable stage2 success -> "
          f"status={status:#x} inform3={inform3:#x} reboot={reboot:#x} "
          f"frames={len(frames)}")
    return ok


if __name__ == "__main__":
    all_ok = test_writer() and test_stage2()
    print("PASS - observable post-fuse reset variant" if all_ok else "FAIL")
    raise SystemExit(0 if all_ok else 1)
