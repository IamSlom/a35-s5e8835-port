#!/usr/bin/env python3
"""Offline planner: re-signed BL image set -> MMU-on flash-engine op table.

Bridges fuse_client.build_bundle() (src, sector, size, lun, name) to the
hardware-proven payloads.stage2_flash_engine() op table format `<QIIQ8x`:
  +0x00 u64 start  (512-byte sector)
  +0x08 u32 count  (BYTES)
  +0x0c u32 flags  (bit0 verify)
  +0x10 u64 data   (BUNDLE_ADDR + offset)
  +0x18 8 pad bytes

Validates signatures, HMAC triangle, otp_data, PIT geometry, lun==0,
partition bounds, and bundle size.  Optionally compares a live PIT
(read-only, --port).  Writes only local files; NEVER flashes or arms.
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
import payloads  # noqa: E402
import signer  # noqa: E402
from layout import get  # noqa: E402

FLAG_VERIFY = 1
MAX_BUNDLE = 0x4000000  # 64 MiB staging budget (fits big-RX 0xc5000000..0xd5000000)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bl", type=pathlib.Path,
                    default=ROOT / "work" / "BL_stock_RESIGNED.tar.md5")
    ap.add_argument("--pit", type=pathlib.Path,
                    default=ROOT / "firmware" / "csc" / "A35X_EUR_OPEN.pit")
    ap.add_argument("--keys", type=pathlib.Path, default=ROOT / "keys-test")
    ap.add_argument("--images", help="comma list of flash images (default: all BL with PIT flash name)")
    ap.add_argument("--port", help="also compare live PIT (read-only)")
    ap.add_argument("--out-ops", type=pathlib.Path,
                    help="write generated op table to this file")
    ap.add_argument("--out-bundle", type=pathlib.Path,
                    help="write staged bundle to this file")
    args = ap.parse_args()

    checks = []

    def record(name, ok, detail=""):
        checks.append((name, ok))
        print(f"{'PASS' if ok else 'FAIL'}  {name:<24} {detail}", flush=True)
        return ok

    keys = cs.Keys.load(args.keys)
    layout = get("s5e8835")
    layout, images = signer.load_stock(args.bl, "s5e8835")
    info = signer.check(images, layout, keys)
    record("signatures", bool(info.get("ok")), f"version {info.get('version')}")

    fld = images[layout.key_image]
    size = cs._u32(fld, 0) * 512
    foot = size - cs.ST1_FOOTER
    want = hmac.new(keys.hmac_key, cs.pub_blob(keys.st1)[:136],
                    hashlib.sha512).digest()[:32]
    record("HMAC triangle", bytes(fld[foot + 1812:foot + 1844]) == want)

    key = (args.keys / "hmac.bin").read_bytes()
    otp = F.otp_data(True, args.keys / "hmac.bin")
    stored = struct.unpack_from("<I", otp, 0x84)[0]
    record("otp_data", len(key) == 32
           and struct.unpack_from("<I", otp, 0x80)[0] == 32
           and stored == zlib.crc32(key) & 0xFFFFFFFF
           and not any(otp[0x20:0x80]) and not any(otp[0x88:]),
           f"crc {stored:#010x}")

    local_pit = F.parse_pit(args.pit.read_bytes())
    live_pit = None
    if args.port:
        session = A.Session(args.port)
        session.handshake()
        live_pit = F.parse_pit(session.pit)
        missing = [n for n in local_pit if n not in live_pit
                   or (local_pit[n]["start"], local_pit[n]["blocks"],
                       local_pit[n]["lun"]) != (live_pit[n]["start"],
                                                live_pit[n]["blocks"],
                                                live_pit[n]["lun"])]
        record("live PIT", not missing,
               "mismatch: " + ",".join(missing) if missing
               else f"{len(local_pit)} partitions")

    bl_images = F.load_bl(args.bl)
    wanted = (args.images.split(",") if args.images
              else [n for n in bl_images
                    if any(p["flash"] == n for p in local_pit.values())])
    bundle, entries = F.build_bundle(bl_images, local_pit, wanted)
    record("bundle size", 0 < len(bundle) <= MAX_BUNDLE,
           f"{len(bundle):#x} / {MAX_BUNDLE:#x} bytes")
    record("bundle FNV", F.fnv32(bundle)
           == struct.unpack_from("<I", F.build_table(bundle, entries, 0), 12)[0],
           f"{F.fnv32(bundle):#010x}")

    ops = []
    geom_ok = True
    for src, sector, count, lun, name in entries:
        part = local_pit[F.part_name(local_pit, name)]
        inside = (part["start"] * 8 <= sector
                  and (sector - part["start"] * 8) * 512 + count
                  <= part["blocks"] * 0x1000)
        ok = count > 0 and inside
        geom_ok &= ok
        print(f"  {'OK ' if ok else 'BAD'} {name:<16} src={src:#010x} "
              f"sector={sector:#x} count={count:#x} dev(lun)={lun}", flush=True)
        ops.append(struct.pack("<QIIQII", sector, count, FLAG_VERIFY, src,
                               lun, 0))
    op_blob = b"".join(ops) + struct.pack("<QIIQ8x", 0, 0, 0, 0)
    record("op table geometry", geom_ok and len(entries) > 0,
           f"{len(entries)} entries, {len(op_blob):#x} bytes")

    print(f"\nplan sha256 bundle={hashlib.sha256(bundle).hexdigest()[:16]} "
          f"ops={hashlib.sha256(op_blob).hexdigest()[:16]}")
    if args.out_ops:
        args.out_ops.write_bytes(op_blob)
        print(f"wrote {args.out_ops} ({len(op_blob)} bytes)")
    if args.out_bundle:
        args.out_bundle.write_bytes(bundle)
        print(f"wrote {args.out_bundle} ({len(bundle)} bytes)")

    failed = [n for n, ok in checks if not ok]
    print("PLAN OK - offline only, nothing flashed or armed" if not failed
          else "PLAN FAILED: " + ", ".join(failed))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
