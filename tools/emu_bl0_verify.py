#!/usr/bin/env python3
"""Offline BL0-acceptance dry run for the re-signed `fld.bin` (no hardware).

Checks everything checkable without BL0 ROM / a KEY2 fuse:
  1. Structural diff: stock vs re-signed `fld.bin` layout (size, declared
     size, header fields, footer offset, ST1 record geometry). Only signature,
     certificate and CRC/HMAC bytes may differ.
  2. Full CodeSigner v5 signature check on all 9 BL images (`signer.check`)
     plus HMAC-SHA512(KEY2, st1_pub[:136])[:32] == fld footer HMAC.
  3. ARM64 Unicorn execution of `payloads.bl0_hmac_check()` over the real
     re-signed `fld.bin` bytes, using an HMAC crypto hook and comparing the
     computed digest against the footer at the exact BL0 offset (+0x36c8+1812).

Residual unknown: BL0 ROM's internal verification order and hardware fuse
policy (not in the OTA). This tool cannot and does not attempt a fuse.
"""
import hashlib
import hmac
import pathlib
import struct
import sys

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1,
    UC_ARM64_REG_X2, UC_ARM64_REG_X3,
)

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
SVE = ROOT.parent / "SVE-2026-3546-master"
sys.path.insert(0, str(SVE / "signer"))
sys.path.insert(0, str(SVE))
sys.path.insert(0, str(HERE))

import cs  # noqa: E402
import fuse_client as F  # noqa: E402
import payloads  # noqa: E402
import signer  # noqa: E402

FLD = 0xC5400000
KEY = 0xE0002000
PUB = 0xE0002100
RESULT = 0xE0003000
HOOK = 0xF480FE00
TX_FN = 0xF480FE9C
ST1_FOOTER = cs.ST1_FOOTER  # 0x938


def diff_ranges(a, b, limit=0x4000):
    """Return contiguous differing byte ranges in [0,limit)."""
    out = []
    start = None
    for i in range(limit):
        if a[i] != b[i]:
            if start is None:
                start = i
        elif start is not None:
            out.append((start, i))
            start = None
    if start is not None:
        out.append((start, limit))
    return out


def main():
    stock = (ROOT / "firmware" / "bl_zj2" / "fld.bin").read_bytes()
    bl = F.load_bl(ROOT / "work" / "BL_stock_RESIGNED.tar.md5")
    ours = bl["fld.bin"]
    key = (ROOT / "keys-test" / "hmac.bin").read_bytes()
    keys = cs.Keys.load(ROOT / "keys-test")
    pub = cs.pub_blob(keys.st1)[:136]

    checks = []

    def record(name, ok, detail=""):
        checks.append((name, ok))
        print(f"{'PASS' if ok else 'FAIL'}  {name:<28} {detail}", flush=True)

    layout_ok = (len(stock) == len(ours)
                 and struct.unpack_from("<I", stock, 0)[0]
                 == struct.unpack_from("<I", ours, 0)[0]
                 and stock[8:0x20] == ours[8:0x20])
    record("fld.bin geometry", layout_ok,
           f"len={len(ours):#x} declared={struct.unpack_from('<I', ours, 0)[0] * 512:#x}")

    ranges = diff_ranges(stock, ours, 0x4000)
    # Only CRC at +4 and the ST1 signature/cert/HMAC region may differ.
    footprint = [(a, b) for a, b in ranges if not (a == 4 and b == 8)
                 and not (a >= 0x100)]
    record("structural diff", not footprint,
           f"{len(ranges)} diff ranges in first 0x4000; "
           f"header_outside_crc_and_ST1={len(footprint)}")

    layout, images = signer.load_stock(
        ROOT / "work" / "BL_stock_RESIGNED.tar.md5", "s5e8835")
    info = signer.check(images, layout, keys)
    record("CodeSigner v5 signatures", bool(info.get("ok")),
           f"version {info.get('version')}")

    foot = struct.unpack_from("<I", ours, 0)[0] * 512 - ST1_FOOTER
    want_hmac = hmac.new(key, pub, hashlib.sha512).digest()[:32]
    got_hmac = ours[foot + 1812:foot + 1844]
    record("KEY2 HMAC triangle", got_hmac == want_hmac,
           f"footer={foot:#x} hmac={got_hmac.hex()[:16]}...")

    # ARM64 Unicorn BL0-style HMAC check on real fld.bin bytes
    code = payloads.bl0_hmac_check(FLD, KEY, PUB, RESULT, HOOK, TX_FN)
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(0xC5000000, code)
    mu.mem_map(FLD, 0x400000)
    mu.mem_write(FLD, ours)
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_write(KEY, key)
    mu.mem_write(PUB, pub)
    mu.mem_map(0xF4800000, 0x200000)
    mu.mem_write(HOOK, bytes.fromhex("c0035fd6"))
    mu.mem_write(TX_FN, bytes.fromhex("c0035fd6"))
    frames = []

    def hook(uc, address, size, user_data):
        if address == HOOK:
            p = uc.reg_read(UC_ARM64_REG_X0)
            n = uc.reg_read(UC_ARM64_REG_X1)
            k = uc.reg_read(UC_ARM64_REG_X2)
            dst = uc.reg_read(UC_ARM64_REG_X3)
            digest = hmac.new(bytes(uc.mem_read(k, 32)),
                              bytes(uc.mem_read(p, n)),
                              hashlib.sha512).digest()[:32]
            uc.mem_write(dst, digest)
        elif address == TX_FN:
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            frames.append(int.from_bytes(bytes(uc.mem_read(ptr, 8)), "little"))
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    try:
        mu.emu_start(0xC5000000, 0xDEAD, count=200000)
    except Exception as exc:  # noqa: BLE001
        print(f"emulation stopped: {type(exc).__name__}: {exc}")
    record("Unicorn BL0 HMAC check", frames == [1],
           f"frame={[hex(f) for f in frames]} code={len(code)}B "
           f"footer={foot:#x}")

    print("\nBL0 DRY-RUN OK - all checkable preconditions pass; "
          "BL0 ROM verification order / hardware fuse policy remains "
          "unobservable offline" if all(ok for _n, ok in checks)
          else "\nBL0 DRY-RUN FAILED")
    return 0 if all(ok for _n, ok in checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
