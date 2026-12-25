#!/usr/bin/env python3
"""Unicorn end-to-end validation of the A35-correct single-session fuse+flash.

Emulates payloads.a35_fuse_flash_writer(stage2_flash_engine) with the real
12-image re-signed BL bundle + op table and a mocked EL3 implementing A35's
KEY2 ABI (docs/A35_KEY2_ABI.md):
  0x1 ROM_SECURE_BOOT_KEY program (0xa0 struct at 0xe0002000), 0x2 use-key.
Checks 2 fuse status frames + 38 flash-engine frames, 12 writes, exact data.
Negative: corrupted CRC32 in otp_data -> sel 0x1 fails, writer halts, zero
block writes.  Mocked EL3 only; no hardware, no OTP writes, no fuse.
"""
import pathlib
import struct
import sys
import zlib

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_W0, UC_ARM64_REG_W1,
    UC_ARM64_REG_W11, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
    UC_ARM64_REG_X3, UC_ARM64_REG_X9, UC_ARM64_REG_X10, UC_ARM64_REG_PC,
)
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import emu_a35_key2_abi as ABI  # noqa: E402
import flash_images as FI  # noqa: E402
import fuse_client as F  # noqa: E402
import key2  # noqa: E402
import payloads  # noqa: E402

OTP = 0xE0002000
TX_FN = 0xF480FE9C
MMU_ENABLE = 0xF481DB4C
BLK_BREAD = 0xF4847BA0
BLK_BWRITE = 0xF4847D9C
SMC_ENC = bytes.fromhex("030000d4")
NOP_ENC = bytes.fromhex("000080d2")
MAGIC = int.from_bytes(b"S2FLASH!", "little")
ABORT = 0x21544F4241323253   # "S2ABORT!"


def run(bundle, op_blob, entries, otp, key, fault_write_at=None):
    stage2 = payloads.stage2_flash_engine()
    payload = payloads.a35_fuse_flash_writer(stage2, otp=OTP)
    patched = bytearray(payload)
    smcs = []
    off = 0
    while True:
        i = patched.find(SMC_ENC, off)
        if i < 0:
            break
        smcs.append(0xC5000000 + i)
        patched[i:i + 4] = NOP_ENC
        off = i + 4
    insns = list(Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(
        stage2, payloads.TEXT_STAGE2_ADDR))
    cmp_addr = next(i.address for k, i in enumerate(insns)
                    if i.mnemonic == "mov" and i.op_str == "w12, #0"
                    and insns[k - 1].mnemonic == "ret")
    cmp_ret = cmp_addr + 0x24
    want = [0, 0, MAGIC] + [0] * (3 * len(entries)) + [len(entries)]

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(0xC5000000, bytes(patched))
    mu.mem_map(F.BUNDLE_ADDR, 0x2500000)
    mu.mem_write(F.BUNDLE_ADDR, bundle)
    mu.mem_map(payloads.FLASH_VERIFY_BUF, 0x800000)
    mu.mem_map(payloads.FLASH_SAVE_BUF, 0x1000000)
    mu.mem_map(payloads.FLASH_OP_TABLE, 0x10000)
    mu.mem_write(payloads.FLASH_OP_TABLE, op_blob)
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_write(OTP, otp)
    mu.mem_map(0xF4800000, 0x200000)
    RET = bytes.fromhex("c0035fd6")
    for stub in (MMU_ENABLE, TX_FN, BLK_BREAD, BLK_BWRITE):
        mu.mem_write(stub, RET)
    mu.mem_write(payloads.TEXT_STAGE2_ADDR, stage2)

    storage = {}
    frames = []
    fused = {"key_written": False, "use_enabled": False, "smc_sel": [],
             "writes": 0}

    def ensure(dev, end):
        arr = storage.setdefault(dev, bytearray())
        if len(arr) < end:
            arr.extend(bytes((i * 17 + 3) & 0xFF for i in range(end - len(arr))))

    def hook(uc, address, size, user_data):
        if address in smcs:
            sel = uc.reg_read(UC_ARM64_REG_W1)
            x2 = uc.reg_read(UC_ARM64_REG_X2)
            fused["smc_sel"].append(sel)
            ret = 0xFFFFFFFF
            if sel == 0x1 and x2 == OTP:
                data = bytes(uc.mem_read(x2, 0xA0))
                ok = (data[:32] == key
                      and struct.unpack_from("<I", data, 0x80)[0] == 0x20
                      and struct.unpack_from("<I", data, 0x84)[0]
                      == zlib.crc32(key) & 0xFFFFFFFF
                      and not any(data[0x20:0x80]) and not any(data[0x88:]))
                if ok:
                    fused["key_written"] = True
                    ret = 0
            elif sel == 0x2 and fused["key_written"]:
                fused["use_enabled"] = True
                ret = 0
            uc.reg_write(UC_ARM64_REG_X0, ret)
            uc.reg_write(UC_ARM64_REG_PC, address + 4)
        elif address == TX_FN:
            n = uc.reg_read(UC_ARM64_REG_X1)
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            if frames and len(frames) >= 2 and frames[-2] == ABORT:
                return  # abort magic already sent; let its reason frame through
            frames.append(int.from_bytes(bytes(uc.mem_read(ptr, n)), "little"))
            if len(frames) == len(want):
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
            buf = uc.reg_read(UC_ARM64_REG_X0)
            dev = uc.reg_read(UC_ARM64_REG_X1)
            start = uc.reg_read(UC_ARM64_REG_X2)
            count = uc.reg_read(UC_ARM64_REG_X3)
            off = start * 512
            ensure(dev, off + count)
            if address == BLK_BWRITE:
                fused["writes"] += 1
                if fault_write_at is not None and fused["writes"] == fault_write_at:
                    uc.reg_write(UC_ARM64_REG_W0, 0xFFFFFFFF)
                else:
                    storage[dev][off:off + count] = bytes(uc.mem_read(buf, count))
            else:
                uc.mem_write(buf, bytes(storage[dev][off:off + count]))
            uc.reg_write(UC_ARM64_REG_W0, 0)

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    try:
        mu.emu_start(0xC5000000, 0xDEAD, count=10000000)
    except Exception as exc:  # noqa: BLE001
        print(f"emulation stopped: {type(exc).__name__}: {exc}")
    return frames, want, fused, storage


def main():
    bundle, op_blob, entries, checks, version = FI.build_plan(
        ROOT / "work" / "BL_stock_RESIGNED.tar.md5",
        ROOT / "firmware" / "csc" / "A35X_EUR_OPEN.pit",
        ROOT / "keys-test")
    assert all(ok for _n, ok in checks)
    key = key2.fuse_key(ROOT / "keys-test")
    otp = ABI.a35_otp_data(key)
    frames, want, fused, storage = run(bundle, op_blob, entries, otp, key)
    ok = (frames == want and fused["smc_sel"] == [0x1, 0x2]
          and fused["key_written"] and fused["use_enabled"])
    print(f"A35 fuse: smcs={[hex(s) for s in fused['smc_sel']]} "
          f"key_written={fused['key_written']} use_enabled={fused['use_enabled']} "
          f"frames={len(frames)}/{len(want)} "
          f"{'PASS' if ok else 'FAIL'}")

    frames2, want2, fused2, _ = run(bundle, op_blob, entries,
                                    ABI.a35_otp_data(key, bad_crc=True), key)
    ok2 = (not fused2["key_written"] and len(frames2) == 1
           and frames2[0] == 0xFFFFFFFF)
    print(f"bad CRC:  frames={len(frames2)} smc0={frames2[0]:#x} "
          f"key_written={fused2['key_written']} "
          f"{'PASS' if ok2 else 'FAIL'}")
    all_ok = ok and ok2
    print(f"\n=== injected blk_bwrite failure at op 4 (fail-closed abort) ===")
    frames3, _, fused3, _ = run(bundle, op_blob, entries, otp, key,
                                fault_write_at=4)
    # 2 fuse statuses + magic + 3 frames/op for ops 0..3 + abort magic + reason
    want3_len = 2 + 1 + 3 * 4 + 2
    ok3 = (len(frames3) == want3_len and frames3[-2] == ABORT
           and (frames3[-1] & 0xFFFFFFFF) in (4, 6)
           and (frames3[-1] >> 32) == 3
           and fused3["writes"] == 4)
    print(f"  frames={len(frames3)}/{want3_len} abort={frames3[-1]:#x} "
          f"writes={fused3['writes']} {'PASS' if ok3 else 'FAIL'}")
    all_ok &= ok3
    print("\nPASS - A35 single-session fuse+flash validated (Unicorn only)"
          if all_ok else "\nFAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
