#!/usr/bin/env python3
"""Phase-0 fuse preflight - all checks, no writes.

Checks, in order:
  1. the re-signed BL package loads with the s5e8835 layout
  2. every signature verifies against the operator's keys
  3. the HMAC triangle closes: HMAC(KEY2, st1_pub[:136])[:32] == fld footer
  4. otp_data builds from KEY2 with a valid CRC and zero padding
  5. (optional --port) the live PIT matches the local PIT geometry
  6. the fuse table dry-run is consistent (arm word only with --irreversible)

Exit code 0 only if every check passes.
"""
import argparse
import hashlib
import hmac
import pathlib
import struct
import sys
import zlib

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
SVE = ROOT.parent / "SVE-2026-3546-master"
sys.path.insert(0, str(SVE / "signer"))
sys.path.insert(0, str(SVE))
sys.path.insert(0, str(HERE))

import a35_exec as A  # noqa: E402
import cs  # noqa: E402
import fuse_client as F  # noqa: E402
import signer  # noqa: E402
from layout import get  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bl", type=pathlib.Path,
                    default=ROOT / "work" / "BL_stock_RESIGNED.tar.md5")
    ap.add_argument("--pit", type=pathlib.Path,
                    default=ROOT / "firmware" / "csc" / "A35X_EUR_OPEN.pit")
    ap.add_argument("--keys", type=pathlib.Path, default=ROOT / "keys-test")
    ap.add_argument("--port", help="also compare the live PIT")
    ap.add_argument("--images", help="comma list for the table dry run")
    ap.add_argument("--irreversible", action="store_true")
    args = ap.parse_args()

    results = []

    def record(name, ok, detail=""):
        results.append((name, ok, detail))
        print(f"{'PASS' if ok else 'FAIL'}  {name:<28} {detail}", flush=True)
        return ok

    try:
        keys = cs.Keys.load(args.keys)
        record("keys load", True, str(args.keys))
    except Exception as exc:
        record("keys load", False, str(exc))
        return 1

    if not args.bl.is_file():
        record("BL package", False, f"missing {args.bl}")
        return 1

    layout = get("s5e8835")
    try:
        layout, images = signer.load_stock(args.bl, "s5e8835")
        record("BL layout", True, f"{len(images)} images")
    except Exception as exc:
        record("BL layout", False, str(exc))
        return 1

    try:
        info = signer.check(images, layout, keys)
        record("signatures", bool(info.get("ok")), f"version {info.get('version')}")
    except Exception as exc:
        record("signatures", False, str(exc))

    try:
        fld = images[layout.key_image]
        size = cs._u32(fld, 0) * 512
        foot = size - cs.ST1_FOOTER
        st1_pub = cs.pub_blob(keys.st1)
        want = hmac.new(keys.hmac_key, st1_pub[:136],
                        hashlib.sha512).digest()[:32]
        got = bytes(fld[foot + 1812:foot + 1844])
        record("HMAC triangle", got == want)
    except Exception as exc:
        record("HMAC triangle", False, str(exc))

    try:
        key = (args.keys / "hmac.bin").read_bytes()
        otp = F.otp_data(True, args.keys / "hmac.bin")
        stored = struct.unpack_from("<I", otp, 0x84)[0]
        ok = (len(key) == 32
              and struct.unpack_from("<I", otp, 0x80)[0] == 32
              and stored == zlib.crc32(key) & 0xFFFFFFFF
              and not any(otp[0x20:0x80]) and not any(otp[0x88:]))
        record("otp_data", ok, f"crc {stored:#010x}")
    except Exception as exc:
        record("otp_data", False, str(exc))

    local_pit = F.parse_pit(args.pit.read_bytes())
    if args.port:
        try:
            session = A.Session(args.port)
            session.handshake()
            live = F.parse_pit(session.pit)
            names = (args.images.split(",") if args.images
                     else [n for n in local_pit if local_pit[n]["flash"]])
            bad = []
            for name in names:
                if (live[name]["start"], live[name]["blocks"], live[name]["lun"]) != (
                        local_pit[name]["start"], local_pit[name]["blocks"],
                        local_pit[name]["lun"]):
                    bad.append(name)
            record("live PIT", not bad, "mismatch: " + ",".join(bad) if bad else
                   f"{len(names)} partitions")
        except Exception as exc:
            record("live PIT", False, str(exc))
    else:
        record("live PIT", True, "skipped (no --port)")

    try:
        bl_images = F.load_bl(args.bl)
        wanted = (args.images.split(",") if args.images
                  else [n for n in bl_images
                        if any(p["flash"] == n for p in local_pit.values())])
        bundle, entries = F.build_bundle(bl_images, local_pit, wanted)
        arm = F.ARM_WORD if args.irreversible else 0
        table = F.build_table(bundle, entries, arm)
        magic, count, total, fnv = struct.unpack_from("<4I", table)
        ok = (magic == 0x45535546 and count == len(entries)
              and total == len(bundle) and fnv == F.fnv32(bundle))
        record("table dry run", ok,
               f"{len(entries)} entries, {len(bundle):#x} bytes, arm={arm:#x}")
    except Exception as exc:
        record("table dry run", False, str(exc))

    failed = [name for name, ok, _ in results if not ok]
    print()
    if failed:
        print(f"PREFLIGHT FAILED: {', '.join(failed)}")
        return 1
    print("PREFLIGHT OK - nothing was written")
    if not args.irreversible:
        print("arm word is 0: the SMC cannot be reached")
    return 0


if __name__ == "__main__":
    sys.exit(main())
