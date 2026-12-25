#!/usr/bin/env python3
"""Integrated virtual A35 Download-Mode session (Unicorn full-chain harness).

Executes the ENTIRE chain in one deterministic, traceable Unicorn instance:
  real LK slice at 0xf4800000
  -> real CONTEXT_RESTORE (0xf493c8e0) -> CLEAN_DCACHE -> LDP_BR_X2
     -> MMU_DISABLE -> a35_fuse_flash_writer payload (MMU off)
  -> SMC 0xc2001014 sel=0x1 (KEY2 program, 0xa0-byte otp_data) and sel=0x2
     (use-key enable) against a mocked EL3 implementing A35's verified ABI
  -> real MMU_ENABLE (0xf481db4c) -> text-resident MMU-on flash engine
  -> 12-image re-signed BL bundle written into simulated UFS storage via
     mocked blk_bwrite/blk_bread with dev = PIT lun (0/1/4)

Also runs real LK's ROM_SECURE_BOOT_KEY / USE_ROM_SEC_BOOT_KEY functions
(0xf4819478 / 0xf481966c / 0xf48198c8) and the BL0-style ARM64 HMAC check
on the re-signed fld.bin inside the same environment.

Only pure helpers (TX, memcpy/memset/dprintf, cache clean, block I/O, SMC)
and the MMU_ENABLE SCTLR flip are stubbed; LK's context-restore, MMU_DISABLE,
CLEAN_DCACHE, LDP_BR_X2 and OTP functions are REAL LK code.
Optional --trace prints stage transitions; --fault injects negative cases.
No hardware, no OTP writes, no fuse.
"""
import argparse
import hashlib
import hmac
import pathlib
import struct
import sys
import zlib

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_W0, UC_ARM64_REG_W1,
    UC_ARM64_REG_W2, UC_ARM64_REG_W8, UC_ARM64_REG_W11, UC_ARM64_REG_X0,
    UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X9,
    UC_ARM64_REG_X10, UC_ARM64_REG_PC,
)
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "signer"))
sys.path.insert(0, str(HERE))

import cs  # noqa: E402
import emu_a35_key2_abi as ABI  # noqa: E402
import key2  # noqa: E402
import flash_images as FI  # noqa: E402
import fuse_client as F  # noqa: E402
import payloads  # noqa: E402

LK_BASE = 0xF4800000
CTX_ADDR = 0xE0000000          # forged context frame
STACK_ADDR = 0xE0100000
OTP_ADDR = 0xE0002000
STATUS_ADDR = 0xE0003000
PAYLOAD_ADDR = 0xC5000000
TX_FN = 0xF480FE9C
HMAC_HOOK = 0xF480FE00
BLK_BREAD = 0xF4847BA0
BLK_BWRITE = 0xF4847D9C
PRINTF = 0xF485B4D4
MEMSET = 0xF485C3D8
MEMCPY = 0xF485C0E8
CLEAN_RANGE = 0xF481D7DC
CLEAN_DCACHE = 0xF481D6E0
LDP_BR_X2 = 0xF4827A18
MMU_DISABLE = 0xF481DBA4
MMU_ENABLE = 0xF481DB4C
CONTEXT_RESTORE = 0xF493C8E0
SMC_ENC = bytes.fromhex("030000d4")
NOP_ENC = bytes.fromhex("000080d2")
RET = bytes.fromhex("c0035fd6")
MAGIC = int.from_bytes(b"S2FLASH!", "little")
ABORT = 0x21544F4241323253
FLD_BUF = 0xC8200000
BL0_CODE = 0xC5002000   # separate TB from stage-1 payload at 0xc5000000
ST1_FOOTER = cs.ST1_FOOTER

# Live hardware OTP fingerprint baseline (docs/A35_OTP_READ_FINGERPRINT.md)
OTP_BASELINE = {
    0x15: (0, 0, 0, 0), 0x1F: (0, 0, 0, 0),
    0x100: (0x3023A, 0x1CA0, 0, 0), 0x101: (0, 0, 1, 0),
    0x102: (0x3020E, 0x3000, 0, 0), 0x105: (0, 0, 1, 0),
    0x106: (0, 0, 0xB, 0), 0x108: (0, 0, 0xB, 0),
    0x109: (0, 0, 0xB, 0), 0x10D: (0, 0, 0x1D8, 0),
    0x10E: (0, 0, 1, 0), 0x10F: (0, 0, 0, 0),
    0x110: (0, 0, 0, 0), 0x112: (0, 0, 1, 0),
    0x113: (0, 0, 1, 0), 0x114: (0x3023A, 0x1CA0, 0, 0),
    0x11D: (0, 0, 1, 0), 0xF0000: (0, 0, 0, 0),
}


def build_context():
    """Same forged frame as a35_exec.Session.build_context()."""
    ctx = bytearray(0x110)
    for off, value in ((0x10, MMU_DISABLE), (0x78, LDP_BR_X2),
                       (0xF0, LDP_BR_X2), (0xF8, STACK_ADDR),
                       (0x100, CLEAN_DCACHE), (0x108, 0x3C5)):
        struct.pack_into("<Q", ctx, off, value)
    return bytes(ctx)


def patch_smcs(image, base):
    out = bytearray(image)
    offs = []
    off = 0
    while True:
        i = out.find(SMC_ENC, off)
        if i < 0:
            break
        offs.append(base + i)
        out[i:i + 4] = NOP_ENC
        off = i + 4
    return bytes(out), offs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace", action="store_true",
                    help="print stage transitions and SMC/block traces")
    ap.add_argument("--fault",
                    choices=("bad_crc", "smc1_reject", "smc2_reject",
                             "smc1_nonzero_fused", "write_err", "write_err_last",
                             "readback_mismatch", "bl0_hmac_fail"),
                    help="inject a negative case")
    args = ap.parse_args()

    bundle, op_blob, entries, checks, version = FI.build_plan(
        ROOT / "work" / "BL_stock_RESIGNED.tar.md5",
        ROOT / "firmware" / "csc" / "A35X_EUR_OPEN.pit",
        ROOT / "keys-test")
    assert all(ok for _n, ok in checks), "offline plan failed"
    hmac_key = (ROOT / "keys-test" / "hmac.bin").read_bytes()
    key = key2.fuse_key(ROOT / "keys-test")  # derived KEY2 eFuse value
    keys = cs.Keys.load(ROOT / "keys-test")
    pub = cs.pub_blob(keys.st1)[:136]
    stock_bl = F.load_bl(
        ROOT / "firmware" /
        "BL_A356EXXUBEZJ2_A356EXXUBEZJ2_MQB115833660_REV00_user_low_ship_MULTI_CERT.tar.md5")
    stock_pit = F.parse_pit(
        (ROOT / "firmware" / "csc" / "A35X_EUR_OPEN.pit").read_bytes())

    otp = ABI.a35_otp_data(key, bad_crc=(args.fault == "bad_crc"))
    stage2 = payloads.stage2_flash_engine()
    writer = payloads.a35_fuse_flash_writer(stage2, otp=OTP_ADDR)
    writer_patched, writer_smcs = patch_smcs(writer, PAYLOAD_ADDR)
    bl0_key_addr = 0xE0002200
    bl0_code = payloads.bl0_hmac_check(FLD_BUF, bl0_key_addr, 0xE0002100,
                                       STATUS_ADDR, HMAC_HOOK, TX_FN)

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    lk = (ROOT / "firmware" / "sboot.bin").read_bytes()[0xF1000:]
    mu.mem_map(LK_BASE, 0x800000)
    mu.mem_write(LK_BASE, lk)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(PAYLOAD_ADDR, writer_patched)
    mu.mem_map(F.BUNDLE_ADDR, 0x2500000)
    mu.mem_write(F.BUNDLE_ADDR, bundle)
    mu.mem_map(FLD_BUF, 0x400000)
    mu.mem_write(FLD_BUF, stock_bl["fld.bin"])
    mu.mem_map(payloads.FLASH_VERIFY_BUF, 0x800000)
    mu.mem_map(payloads.FLASH_OP_TABLE, 0x10000)
    mu.mem_write(payloads.FLASH_OP_TABLE, op_blob)
    mu.mem_map(payloads.FLASH_SAVE_BUF, 0x100000)
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_write(CTX_ADDR, build_context())
    mu.mem_write(STACK_ADDR, struct.pack("<QQ", 0, PAYLOAD_ADDR) + bytes(0x10))
    mu.mem_write(OTP_ADDR, otp)
    mu.mem_write(0xE0002100, pub)
    mu.mem_write(bl0_key_addr, hmac_key)

    # Stub pure helpers plus MMU_ENABLE (SCTLR.M|C has no effect in Unicorn's
    # flat memory; enabling real translation there would fault on unset TTBR).
    for a in (TX_FN, HMAC_HOOK, PRINTF, MEMSET, MEMCPY, CLEAN_RANGE,
              BLK_BREAD, BLK_BWRITE, MMU_ENABLE):
        mu.mem_write(a, RET)
    for a in (0xF48195C4, 0xF48197C0, 0xF48198FC):
        mu.mem_write(a, NOP_ENC)
    insns = list(Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(
        stage2, payloads.TEXT_STAGE2_ADDR))
    cmp_addr = next(i.address for k, i in enumerate(insns)
                    if i.mnemonic == "mov" and i.op_str == "w12, #0"
                    and insns[k - 1].mnemonic == "ret")
    cmp_ret = cmp_addr + 0x24

    # Simulated UFS storage, initialized with stock images at PIT sectors
    storage = {}
    for name, data in stock_bl.items():
        part = stock_pit.get(name)
        if part and part["lun"] in (0, 1, 4):
            dev = part["lun"]
            off = part["start"] * 8 * 512
            arr = storage.setdefault(dev, bytearray())
            if len(arr) < off + len(data):
                arr.extend(bytes(off + len(data) - len(arr)))
            arr[off:off + len(data)] = data

    state = {"frames": [], "smcs": [], "blk_writes": 0, "blk_reads": 0,
             "key_written": False, "use_enabled": False,
             "lk_structs": [], "bl0_frame": None, "stage": "init",
             "check_only": False}

    def trace(msg):
        if args.trace:
            print(f"  [trace] {msg}", flush=True)

    def hook(uc, address, size, user_data):
        if args.trace and state["stage"] == "bl0_check" and address == 0xC5000054:
            trace(f"blr x9={uc.reg_read(UC_ARM64_REG_X9):#x}")
        if address == PRINTF:
            uc.reg_write(UC_ARM64_REG_W0, 0)
        elif address == MEMSET:
            dst, val, n = (uc.reg_read(UC_ARM64_REG_X0),
                           uc.reg_read(UC_ARM64_REG_W1) & 0xFF,
                           uc.reg_read(UC_ARM64_REG_W2))
            uc.mem_write(dst, bytes([val]) * n)
        elif address == MEMCPY:
            dst, src, n = (uc.reg_read(UC_ARM64_REG_X0),
                           uc.reg_read(UC_ARM64_REG_X1),
                           uc.reg_read(UC_ARM64_REG_W2))
            uc.mem_write(dst, bytes(uc.mem_read(src, n)))
        elif address == HMAC_HOOK:
            p, n, k, dst = (uc.reg_read(UC_ARM64_REG_X0),
                            uc.reg_read(UC_ARM64_REG_X1),
                            uc.reg_read(UC_ARM64_REG_X2),
                            uc.reg_read(UC_ARM64_REG_X3))
            uc.mem_write(dst, hmac.new(bytes(uc.mem_read(k, 32)),
                                       bytes(uc.mem_read(p, n)),
                                       hashlib.sha512).digest()[:32])
            if args.trace:
                trace(f"HMAC hook key={bytes(uc.mem_read(k,32)).hex()[:16]} "
                      f"pub={n}B result={bytes(uc.mem_read(dst,32)).hex()[:16]}")
        elif address == CONTEXT_RESTORE and state["stage"] == "init":
            state["stage"] = "context_restore"
            trace("real CONTEXT_RESTORE -> CLEAN_DCACHE -> LDP_BR_X2 -> MMU_DISABLE")
        elif address == MMU_ENABLE and state["stage"] != "mmu_enabled":
            state["stage"] = "mmu_enabled"
            trace("real MMU_ENABLE -> text-resident MMU-on flash engine")
        elif address in set(writer_smcs) | {0xF48195C4, 0xF48197C0, 0xF48198FC}:
            sel = uc.reg_read(UC_ARM64_REG_W1)
            x0, x2, x3, w8 = (uc.reg_read(UC_ARM64_REG_X0),
                              uc.reg_read(UC_ARM64_REG_X2),
                              uc.reg_read(UC_ARM64_REG_X3),
                              uc.reg_read(UC_ARM64_REG_W8))
            state["smcs"].append((address, sel))
            trace(f"SMC sel={sel:#x} x0={x0:#x} x2={x2:#x} x3={x3:#x} w8={w8:#x}")
            if address in (0xF48195C4, 0xF48197C0) and x2:
                state["lk_structs"].append(bytes(uc.mem_read(x2, 0xA0)))
            ret = 0xFFFFFFFF
            if sel == 0x1 and x0 == payloads.LIVE_ID_SMC and x3 == 0:
                data = bytes(uc.mem_read(x2, 0xA0))
                ok = (data[:32] == key
                      and struct.unpack_from("<I", data, 0x80)[0] == 0x20
                      and struct.unpack_from("<I", data, 0x84)[0]
                      == zlib.crc32(key) & 0xFFFFFFFF
                      and not any(data[0x20:0x80]) and not any(data[0x88:]))
                if args.fault == "smc1_nonzero_fused":
                    # Worst case: EL3 returns an error but still burned KEY2.
                    ret = 0xFFFFFFFF
                    if not state["check_only"]:
                        state["key_written"] = True
                elif ok and args.fault != "smc1_reject":
                    ret = 0
                    if not state["check_only"]:
                        state["key_written"] = True
            elif sel == 0x2 and x0 == payloads.LIVE_ID_SMC and x2 == 0 and x3 == 0:
                if state["key_written"] and args.fault != "smc2_reject":
                    ret = 0
                    if not state["check_only"]:
                        state["use_enabled"] = True
            elif sel == 0x100 and w8 == 0x00030213:
                ret = 0 if state["key_written"] else 0xFFFFFFFF
            elif sel == 0x101:
                ret = 1 if state["use_enabled"] else 0
            elif sel in OTP_BASELINE:
                ret = OTP_BASELINE[sel][0]
            uc.reg_write(UC_ARM64_REG_X0, ret)
            uc.reg_write(UC_ARM64_REG_PC, address + 4)
        elif address == cmp_addr:
            a, b, n = (uc.reg_read(UC_ARM64_REG_X9),
                       uc.reg_read(UC_ARM64_REG_X10),
                       uc.reg_read(UC_ARM64_REG_W11))
            diff = sum(x != y for x, y in zip(bytes(uc.mem_read(a, n)),
                                              bytes(uc.mem_read(b, n))))
            uc.reg_write(UC_ARM64_REG_W0, diff)
            uc.reg_write(UC_ARM64_REG_PC, cmp_ret)
        elif address in (BLK_BREAD, BLK_BWRITE):
            buf, dev, start, count = (uc.reg_read(UC_ARM64_REG_X0),
                                      uc.reg_read(UC_ARM64_REG_X1),
                                      uc.reg_read(UC_ARM64_REG_X2),
                                      uc.reg_read(UC_ARM64_REG_X3))
            off = start * 512
            arr = storage.setdefault(dev, bytearray())
            if len(arr) < off + count:
                arr.extend(bytes(off + count - len(arr)))
            if address == BLK_BWRITE:
                state["blk_writes"] += 1
                if ((args.fault == "write_err" and state["blk_writes"] == 4)
                        or (args.fault == "write_err_last"
                            and state["blk_writes"] == len(entries))):
                    uc.reg_write(UC_ARM64_REG_W0, 0xFFFFFFFF)
                    trace(f"injected blk_bwrite error at write #{state['blk_writes']}")
                else:
                    arr[off:off + count] = bytes(uc.mem_read(buf, count))
                    uc.reg_write(UC_ARM64_REG_W0, 0)
            else:
                state["blk_reads"] += 1
                data = bytearray(arr[off:off + count])
                if args.fault == "readback_mismatch" and state["blk_reads"] == 6:
                    data[0] ^= 1
                    trace("injected readback mismatch at verify read #6")
                uc.mem_write(buf, bytes(data))
                uc.reg_write(UC_ARM64_REG_W0, 0)
        elif address == TX_FN:
            ptr, n = uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1)
            frame = int.from_bytes(bytes(uc.mem_read(ptr, n)), "little")
            state["frames"].append(frame)
            if state["stage"] == "bl0_check":
                trace(f"BL0 frame={frame:#x} (total {len(state['frames'])})")
            positive = args.fault in (None, "bl0_hmac_fail")
            if state["stage"] == "bl0_check" or (
                    state["stage"] == "mmu_enabled"
                    and ((len(state["frames"]) >= 2
                         and state["frames"][-2] == ABORT)
                        or (positive
                            and len(state["frames"])
                            >= 2 + 1 + 3 * len(entries) + 1))):
                uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook)

    # --- Stage 1: real CONTEXT_RESTORE chain -> A35 fuse + MMU-on flash ---
    mu.reg_write(UC_ARM64_REG_X0, CTX_ADDR)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    try:
        mu.emu_start(CONTEXT_RESTORE, 0xDEAD, count=20000000)
    except Exception as exc:  # noqa: BLE001
        print(f"session stopped: {type(exc).__name__}: {exc}")

    # --- Stage 2: real LK OTP helper functions (independent ABI check) ---
    state["check_only"] = True
    for fn, w1 in ((0xF4819478, 0x20), (0xF481966C, 0x20), (0xF48198C8, 0)):
        mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
        mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
        mu.reg_write(UC_ARM64_REG_X0, OTP_ADDR)  # first 32 bytes = KEY2
        mu.reg_write(UC_ARM64_REG_W1, w1)
        mu.reg_write(UC_ARM64_REG_X2, 0)
        mu.reg_write(UC_ARM64_REG_X3, 0)
        mu.emu_start(fn, 0xDEAD, count=100000)

    # --- Stage 3: BL0-style HMAC check on re-signed fld.bin ---
    signed_fld = F.load_bl(ROOT / "work" / "BL_stock_RESIGNED.tar.md5")["fld.bin"]
    if args.fault == "bl0_hmac_fail":
        corrupt = bytearray(signed_fld)
        corrupt[0x36C8 + 1812] ^= 1
        signed_fld = bytes(corrupt)
    mu.mem_write(FLD_BUF, signed_fld)
    mu.mem_write(BL0_CODE, bl0_code)
    state["stage"] = "bl0_check"
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    mu.emu_start(BL0_CODE, 0xDEAD, count=200000)
    if args.trace:
        got_hmac = bytes(mu.mem_read(STATUS_ADDR, 32))
        want_hmac = signed_fld[0x36C8 + 1812:0x36C8 + 1844]
        trace(f"BL0 computed={got_hmac.hex()[:16]} want={want_hmac.hex()[:16]} "
              f"hmac={hmac_key.hex()[:16]} pub={pub.hex()[:16]}")

    want = ([0, 0, MAGIC] + [0] * (3 * len(entries)) + [len(entries)])
    # Stage 3 appends one BL0 HMAC frame at the end; split it off.
    bl0_frame = state["frames"][-1] if state["frames"] else None
    flash_frames = state["frames"][:-1]
    positive = (flash_frames == want
                and state["key_written"] and state["use_enabled"]
                and state["blk_writes"] == len(entries)
                and len(state["lk_structs"]) >= 2
                and state["lk_structs"][0] == ABI.a35_otp_data(key)
                and state["lk_structs"][1] == ABI.a35_otp_data(key))

    if args.fault == "bad_crc":
        ok = (flash_frames[:1] == [0xFFFFFFFF] and not state["key_written"]
              and state["blk_writes"] == 0 and bl0_frame == 1)
    elif args.fault == "smc1_reject":
        ok = (flash_frames[:1] == [0xFFFFFFFF] and not state["key_written"]
              and not state["use_enabled"] and state["blk_writes"] == 0
              and bl0_frame == 1)
    elif args.fault == "smc2_reject":
        ok = (flash_frames[:2] == [0, 0xFFFFFFFF] and state["key_written"]
              and not state["use_enabled"] and state["blk_writes"] == 0
              and bl0_frame == 1)
    elif args.fault == "smc1_nonzero_fused":
        ok = (flash_frames[:1] == [0xFFFFFFFF] and state["key_written"]
              and not state["use_enabled"] and state["blk_writes"] == 0
              and bl0_frame == 1)
    elif args.fault == "write_err":
        n = 2 + 1 + 3 * 4 + 2
        ok = (state["blk_writes"] == 4 and len(state["frames"]) == n + 1
              and flash_frames[-2] == ABORT and bl0_frame == 1)
    elif args.fault == "write_err_last":
        ok = (state["blk_writes"] == len(entries)
              and state["key_written"] and state["use_enabled"]
              and flash_frames[:2] == [0, 0] and flash_frames[-2] == ABORT
              and bl0_frame == 1)
    elif args.fault == "readback_mismatch":
        ok = (state["blk_writes"] == 6 and flash_frames[:2] == [0, 0]
              and flash_frames[-2] == ABORT and bl0_frame == 1)
    elif args.fault == "bl0_hmac_fail":
        ok = positive and bl0_frame == 0
    else:
        ok = positive and bl0_frame == 1

    expected_good = {
        None: len(entries),
        "bl0_hmac_fail": len(entries),
        "write_err_last": len(entries) - 1,
        "write_err": 3,
        "readback_mismatch": 6,
    }.get(args.fault, 0)
    data_ok = True
    for i, (src, sector, count, lun, name) in enumerate(entries):
        if i >= expected_good:
            continue
        got = bytes(storage[lun][sector * 512:sector * 512 + count])
        exp = bundle[src - F.BUNDLE_ADDR:src - F.BUNDLE_ADDR + count]
        if got != exp:
            data_ok = False
            print(f"  DATA MISMATCH {name} dev={lun} sector={sector:#x}")
    ok &= data_ok
    print(f"virtual A35 session: stage={state['stage']} "
          f"smcs={[hex(s) for _, s in state['smcs']]} "
          f"key_written={state['key_written']} use_enabled={state['use_enabled']} "
          f"frames={len(state['frames'])} blk_writes={state['blk_writes']} "
          f"lk_structs={len(state['lk_structs'])} data={'OK' if data_ok else 'BAD'}")
    print("PASS - virtual A35 Download-Mode session" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
