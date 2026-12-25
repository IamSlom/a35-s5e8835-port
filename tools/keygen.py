#!/usr/bin/env python3
"""Generate a fresh A35 (s5e8835) key set for local testing and signing.

Layout expected by signer/cs.py Keys.load:
  <dir>/hmac.bin       32-byte KEY2 HMAC secret
  <dir>/4/st1.pem      P-384
  <dir>/4/st2r.pem     P-384 (REE)
  <dir>/4/st2t.pem     P-384 (TEE)
  <dir>/avb.pem        RSA-4096
  <dir>/avb.pubkey     AVB RSA public key blob

hmac.bin is the ST1 HMAC secret; the 32-byte KEY2 fuse value is derived from
it via tools/key2.py (HMAC-SHA512(hmac.bin, st1_pub[:136])[:32] XOR hmac.bin).

The output directory contains secret material. Keep it local, never commit it.
"""
import argparse
import os
import pathlib
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def avb_pub_blob(key):
    n = key.public_key().public_numbers().n
    bits = n.bit_length()
    n0inv = (-pow(n, -1, 1 << 32)) & 0xFFFFFFFF
    rr = pow(2, bits * 2, n)
    width = bits // 8
    return (struct.pack(">II", bits, n0inv)
            + n.to_bytes(width, "big") + rr.to_bytes(width, "big"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out", type=pathlib.Path)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    out = args.out
    if out.exists() and any(out.iterdir()) and not args.force:
        raise SystemExit(f"{out} is not empty (use --force)")
    (out / "4").mkdir(parents=True, exist_ok=True)

    pem = serialization.Encoding.PEM
    pkcs8 = serialization.PrivateFormat.PKCS8
    nocrypt = serialization.NoEncryption()
    for name in ("st1", "st2r", "st2t"):
        key = ec.generate_private_key(ec.SECP384R1())
        (out / "4" / f"{name}.pem").write_bytes(
            key.private_bytes(pem, pkcs8, nocrypt))
    avb = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    (out / "avb.pem").write_bytes(avb.private_bytes(pem, pkcs8, nocrypt))
    (out / "avb.pubkey").write_bytes(avb_pub_blob(avb))
    (out / "hmac.bin").write_bytes(os.urandom(32))
    print(f"key set written to {out.resolve()} (keep it private)")


if __name__ == "__main__":
    main()
