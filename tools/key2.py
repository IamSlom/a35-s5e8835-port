#!/usr/bin/env python3
"""Derive the 32-byte KEY2 eFuse value from a key set made by tools/keygen.py.

Two different 32-byte values matter:

  * hmac.bin is the HMAC secret used to sign fld.bin's ST1 footer:
        HMAC-SHA512(hmac.bin, st1_pub_blob[:136])[:32]
  * the value programmed into KEY2 OTP (otp_data.key[32]) is:
        fuse_key = HMAC-SHA512(hmac.bin, st1_pub_blob[:136])[:32] XOR hmac.bin

This matches henr1kas/Exynos `scripts/helpers.py:get_efuse_data(4, keys_dir)`
and the hardcoded demo key array in Gabriel2392/SVE-2026-3546
`loader/payload.c` byte-for-byte. Burning raw hmac.bin is wrong.
"""
import hashlib
import hmac
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "signer"))

import cs  # noqa: E402


def fuse_key(keys_dir):
    """Return the 32-byte KEY2 value for otp_data (not raw hmac.bin)."""
    keys = cs.Keys.load(pathlib.Path(keys_dir))
    digest = hmac.new(keys.hmac_key, cs.pub_blob(keys.st1)[:136],
                      hashlib.sha512).digest()[:32]
    return bytes(a ^ b for a, b in zip(digest, keys.hmac_key))


if __name__ == "__main__":
    print(fuse_key(sys.argv[1] if len(sys.argv) > 1 else ROOT / "keys-test").hex())
