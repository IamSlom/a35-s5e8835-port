#!/usr/bin/env python3
"""Offline Unicorn model of the A35 bank-2 fuse -> BL0 HMAC chain (NO hardware).

Models a MOCKED EL3 OTP controller with two banks, using the command table
independently published by xcracker000/CVE-2024-56426 and confirmed live:
  bank1: 0x1 / 0x2 / 0x100 / 0x101 (Samsung key, USE1=1 on retail)
  bank2: 0x16 / 0x17 / 0x114 / 0x115 (+ 0x18 / 0x116 BAN in Dec-2026 BL)

Runs payloads.fuse_smc_sequence() against mocked EL3 with our exact 0xa0
otp_data, then checks the re-signed fld.bin with the ARM64 BL0-style HMAC
arithmetic from emu_bl0_verify.py.  This is a MODEL, not BL0 ROM: BL0's real
verification order remains unobservable offline.
"""
import pathlib
import struct
import sys
import zlib

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (UC_ARM64_REG_LR, UC_ARM64_REG_PC,
                                 UC_ARM64_REG_SP, UC_ARM64_REG_X0)

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import emu_bl0_verify  # noqa: E402
import fuse_client as F  # noqa: E402
import key2  # noqa: E402
import payloads  # noqa: E402

SMC = payloads.LIVE_ID_SMC
OTP = 0xE0002000
STATUS = 0xE0003000
BASE = 0xC5000000
SMC_ENC = bytes.fromhex("030000d4")
NOP_ENC = bytes.fromhex("000080d2")  # mov x0, #0 (placeholder for smc #0)


def main():
    key = key2.fuse_key(ROOT / "keys-test")
    otp = bytearray(0xA0)
    otp[0:32] = key
    struct.pack_into("<II", otp, 0x80, 32, zlib.crc32(key) & 0xFFFFFFFF)
    otp = bytes(otp)

    # Mocked EL3 OTP state: bank1 Samsung-fused, bank2 blank.
    state = {"bank1": b"\xaa" * 32, "use1": 1,
             "bank2": None, "use2": 0, "ban2": 0, "log": []}

    def smc_handler(uc, sel, x2):
        if sel == 0x101:
            return 0, 0, state["use1"], 0
        if sel == 0x115:
            return 0, 0, state["use2"], 0
        if sel == 0x116:
            return 0, 0, state["ban2"], 0
        if sel == 0x114:
            data = bytes(uc.mem_read(x2, 0xA0))
            if state["bank2"] is None:
                return 0x30214, 0x3000, 0, 0  # NOT_FUSED
            return (0 if data[:32] == state["bank2"] else 0x30213), 0, 0, 0
        if sel == 0x16:
            if state["use2"] or state["ban2"]:
                return 0x3020A
            data = bytes(uc.mem_read(x2, 0xA0))
            if len(data) != 0xA0 or struct.unpack_from("<I", data, 0x80)[0] != 32:
                return 0x85001
            if struct.unpack_from("<I", data, 0x84)[0] != (zlib.crc32(data[:32]) & 0xFFFFFFFF):
                return 0x85001
            state["bank2"] = data[:32]
            return 0, 0, 0, 0
        if sel == 0x17:
            if state["bank2"] is None:
                return 0x30214
            state["use2"] = 1
            return 0, 0, 0, 0
        return 0xFFFFFFFF, 0, 0, 0

    code = payloads.fuse_smc_sequence()
    patched = bytearray(code)
    offs = []
    off = 0
    while True:
        i = patched.find(SMC_ENC, off)
        if i < 0:
            break
        offs.append(i)
        patched[i:i + 4] = NOP_ENC
        off = i + 4
    assert len(offs) == 3, f"expected 3 SMCs, got {len(offs)}"

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(BASE, 0x10000)
    mu.mem_write(BASE, bytes(patched))
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_write(OTP, otp)
    mu.mem_map(0xF4800000, 0x2000)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)

    # Instruction-level hook: at each NOP'd SMC site, emulate EL3 with the
    # live registers and write (x0,x1,x2,x3) results back.
    sites = {BASE + o for o in offs}

    def step(uc, address, size, user_data):
        if address not in sites:
            return
        from unicorn.arm64_const import (UC_ARM64_REG_W1, UC_ARM64_REG_X1,
                                         UC_ARM64_REG_X2, UC_ARM64_REG_X3)
        try:
            sel = uc.reg_read(UC_ARM64_REG_W1)
            x2 = uc.reg_read(UC_ARM64_REG_X2)
            state["log"].append(sel)
            r0, r1, r2, r3 = smc_handler(uc, sel, x2)
            uc.reg_write(UC_ARM64_REG_X0, r0)
        except Exception as exc:  # noqa: BLE001
            print("SMC hook error:", type(exc).__name__, exc, flush=True)
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, step)
    mu.emu_start(BASE, 0xDEAD, count=20000)
    print("final PC:", hex(mu.reg_read(UC_ARM64_REG_PC)), flush=True)
    results = [int.from_bytes(bytes(mu.mem_read(STATUS + 8 * i, 8)), "little")
               for i in range(3)]

    print("mocked EL3 SMC log:", [hex(x) for x in state["log"]],
          "results:", [hex(x) for x in results], flush=True)
    checks = [
        ("SMC sequence 0x16 -> 0x17 -> 0x101", state["log"] == [0x16, 0x17, 0x101]),
        ("all SMCs returned 0", results == [0, 0, 0]),
        ("bank2 key written == derived fuse_key", state["bank2"] == key),
        ("bank2 USE set, BAN still 0", state["use2"] == 1 and state["ban2"] == 0),
        ("bank1 untouched (USE1=1)", state["use1"] == 1),
    ]
    for name, ok in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name}", flush=True)

    print("\n-- re-signed fld.bin BL0-style HMAC check (bank2 key active) --",
          flush=True)
    bl0_ok = emu_bl0_verify.main() == 0
    print(f"\nBANK-2 MODEL: {'PASS' if all(ok for _, ok in checks) and bl0_ok else 'FAIL'}"
          " (mocked EL3 + BL0-style HMAC; real BL0 ROM still unavailable)",
          flush=True)
    return 0 if all(ok for _, ok in checks) and bl0_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
