#!/usr/bin/env python3
"""Unicorn validation of the A35-correct KEY2 OTP ABI (from LK strings).

Contrasts:
  - A35 ABI: sel 0x1 (program KEY2, 0xa0-byte struct), 0x2 (use key),
             0x100 (check), 0x101 (read use-key)  -> PASS with valid struct
  - M35 ABI: sel 0x16/0x17                        -> rejected (does not exist)
  - Bad CRC32 in otp_data                         -> rejected, no fuse

Mocked EL3 only; no hardware, no OTP writes, no fuse.
"""
import pathlib
import struct
import sys
import zlib

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_W0, UC_ARM64_REG_W1,
    UC_ARM64_REG_W8, UC_ARM64_REG_X0, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
    UC_ARM64_REG_PC,
)

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import key2  # noqa: E402
import payloads  # noqa: E402

OTP = 0xE0002000
STATUS = 0xE0003000
SMC_ENC = bytes.fromhex("030000d4")
NOP_ENC = bytes.fromhex("000080d2")


def a35_otp_data(key, bad_crc=False):
    """160-byte (0xa0) struct built by A35 LK 0xf481966c / 0xf4819460."""
    assert len(key) == 32
    b = bytearray(0xA0)
    b[0:32] = key
    struct.pack_into("<I", b, 0x80, 0x20)
    crc = zlib.crc32(key) & 0xFFFFFFFF
    struct.pack_into("<I", b, 0x84, crc ^ (1 if bad_crc else 0))
    return bytes(b)


def run(code, otp_data, key):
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
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(0xC5000000, bytes(patched))
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_write(OTP, otp_data)
    state = {"key_written": False, "use_enabled": False, "smcs": []}

    def hook(uc, address, size, user_data):
        if address not in offs:
            return
        sel = uc.reg_read(UC_ARM64_REG_W1)
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        x3 = uc.reg_read(UC_ARM64_REG_X3)
        w8 = uc.reg_read(UC_ARM64_REG_W8)
        state["smcs"].append((sel, x0, x2))
        ret = 0xFFFFFFFF  # unknown selector -> reject
        if sel == 0x1 and x0 == payloads.LIVE_ID_SMC and x3 == 0:
            data = bytes(uc.mem_read(x2, 0xA0))
            ok = (data[:32] == key
                  and struct.unpack_from("<I", data, 0x80)[0] == 0x20
                  and struct.unpack_from("<I", data, 0x84)[0]
                  == zlib.crc32(key) & 0xFFFFFFFF
                  and not any(data[0x20:0x80]) and not any(data[0x88:]))
            if ok:
                state["key_written"] = True
                ret = 0
        elif sel == 0x2 and x0 == payloads.LIVE_ID_SMC and x2 == 0 and x3 == 0:
            if state["key_written"]:
                state["use_enabled"] = True
                ret = 0
        elif sel == 0x100 and x0 == payloads.LIVE_ID_SMC and w8 == 0x00030213:
            ret = 0 if state["key_written"] else 0xFFFFFFFF
        elif sel == 0x101 and x0 == payloads.LIVE_ID_SMC:
            ret = 1 if state["use_enabled"] else 0
        uc.reg_write(UC_ARM64_REG_X0, ret)
        uc.reg_write(UC_ARM64_REG_PC, address + 4)

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    mu.emu_start(0xC5000000, 0xC5000000 + len(code) - 4, count=10000)
    rets = struct.unpack("<QQQQ", bytes(mu.mem_read(STATUS, 32)))
    return rets, state


def main():
    key = key2.fuse_key(ROOT / "keys-test")
    otp = a35_otp_data(key)
    assert len(otp) == 0xA0
    assert otp[0:32] == key and struct.unpack_from("<I", otp, 0x80)[0] == 0x20
    assert struct.unpack_from("<I", otp, 0x84)[0] == zlib.crc32(key) & 0xFFFFFFFF

    print("=== A35 ABI (0x1 -> 0x2 -> 0x100 -> 0x101) with valid 0xa0 struct ===")
    rets, st = run(payloads.a35_fuse_smc_sequence(), otp, key)
    print(f"  smcs={[hex(s) for s, _, _ in st['smcs']]} "
          f"returns={[hex(r) for r in rets]} "
          f"key_written={st['key_written']} use_enabled={st['use_enabled']}")
    ok1 = (rets == (0, 0, 0, 1) and st["key_written"] and st["use_enabled"]
           and [s for s, _, _ in st["smcs"]] == [0x1, 0x2, 0x100, 0x101])
    print("  PASS - A35 KEY2 ABI validated" if ok1 else "  FAIL")

    print("=== A35 ABI with bad CRC32 in otp_data ===")
    rets2, st2 = run(payloads.a35_fuse_smc_sequence(),
                     a35_otp_data(key, bad_crc=True), key)
    ok2 = (not st2["key_written"] and not st2["use_enabled"]
           and rets2[0] == 0xFFFFFFFF)
    print(f"  returns={[hex(r) for r in rets2]} key_written={st2['key_written']} "
          f"{'PASS' if ok2 else 'FAIL'}")

    print("=== M35 ABI (0x16 / 0x17) on A35 -> unknown selectors ===")
    rets3, st3 = run(payloads.fuse_smc_sequence(), otp, key)
    ok3 = (not st3["key_written"] and not st3["use_enabled"]
           and rets3[0] == 0xFFFFFFFF and rets3[1] == 0xFFFFFFFF)
    print(f"  smcs={[hex(s) for s, _, _ in st3['smcs']]} "
          f"returns={[hex(r) for r in rets3]} "
          f"{'PASS - M35 selectors rejected on A35' if ok3 else 'FAIL'}")

    all_ok = ok1 and ok2 and ok3
    print("\nPASS - A35 KEY2 ABI confirmed, M35 selectors disproved"
          if all_ok else "\nFAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
