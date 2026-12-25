#!/usr/bin/env python3
"""A35 fuse/flash driver with fail-closed preflight.

Safety model:
  * default mode is --selftest: the arm word stays 0, so the payload runs the
    full preflight (magic, count, FNV, otp CRC/pad/len, entry bounds) and then
    reports and resets WITHOUT issuing any OTP SMC or flash write.
  * --armed requires --irreversible, --key and --confirm FUSE-A35 to write the
    arm word 0xA5A5F00D that lets the payload reach the A35 OTP SMCs
    (0x1 program KEY2, 0x2 enable use-key) and blk_bwrite.
  * before staging, the live PIT read from the device is compared against the
    local PIT file; any mismatch aborts (issue #30 gate).
  * note: this legacy payload's flash loop runs MMU-off (hangs UFS on A35);
    the hardware-verified A35 flash path is `flash_images.py --flash`.
"""
import argparse
import struct
import sys
import tarfile
import time
import zlib
from pathlib import Path

import lz4.frame

import a35_exec as A

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

TABLE_ADDR = 0xC5200000
BUNDLE_ADDR = 0xC5300000
OTP_ADDR = 0xE0002000
STATUS_ADDR = 0xE0003000
ARM_WORD = 0xA5A5F00D
PIT_ENT = 0x84
PIT_SHIFT = 12
BLK_SHIFT = 9


def parse_pit(raw):
    if struct.unpack_from("<I", raw)[0] != 0x12349876:
        raise SystemExit("bad PIT magic")
    out = {}
    count = struct.unpack_from("<I", raw, 4)[0]
    for index in range(count):
        ent = raw[0x1C + index * PIT_ENT:0x1C + (index + 1) * PIT_ENT]
        words = struct.unpack_from("<9I", ent)
        name = ent[0x24:0x44].split(b"\0", 1)[0].decode("ascii", "replace")
        flash = ent[0x44:0x64].split(b"\0", 1)[0].decode("ascii", "replace")
        out[name] = {"flash": flash, "dev": words[1], "start": words[5],
                     "blocks": words[6], "lun": words[7]}
    return out


def load_bl(path):
    images = {}
    with tarfile.open(path, "r:*") as tar:
        for item in tar.getmembers():
            if item.isfile() and item.name.endswith(".lz4"):
                images[item.name.removesuffix(".lz4")] = lz4.frame.decompress(
                    tar.extractfile(item).read())
    return images


def fnv32(data):
    value = 0x811C9DC5
    for byte in data:
        value = ((value ^ byte) * 0x01000193) & 0xFFFFFFFF
    return value


def build_bundle(images, pit, wanted):
    bundle = bytearray()
    entries = []
    for name in wanted:
        data = images[name]
        part = pit[part_name(pit, name)]
        src = BUNDLE_ADDR + len(bundle)
        bundle += data
        entries.append((src, part["start"] << (PIT_SHIFT - BLK_SHIFT),
                        len(data), part["lun"], name))
    return bytes(bundle), entries


def part_name(pit, image_name):
    for name, item in pit.items():
        if item["flash"] == image_name:
            return name
    raise SystemExit(f"no PIT partition for {image_name}")


def build_table(bundle, entries, arm):
    header = struct.pack("<8I", 0x45535546, len(entries), len(bundle),
                         fnv32(bundle), arm, 0, 0, 0)
    body = bytearray()
    for src, sector, size, lun, _name in entries:
        body += struct.pack("<QIIII", src, sector, size, lun, 0)
    return header + bytes(body)


def otp_data(armed, key_path):
    if armed:
        # key_path is <keys_dir>/hmac.bin; derive the actual KEY2 fuse value
        # = HMAC-SHA512(hmac.bin, st1_pub[:136])[:32] XOR hmac.bin.
        import key2
        keys_dir = key_path.parent if Path(key_path).is_file() else Path(key_path)
        key = key2.fuse_key(keys_dir)
    else:
        key = bytes(range(32))  # dummy, never leaves DRAM
    data = bytearray(0xA0)  # A35 LK 0xf481966c layout (160 bytes)
    data[0:32] = key
    struct.pack_into("<II", data, 0x80, 32, zlib.crc32(key) & 0xFFFFFFFF)
    return bytes(data)


def stage(session, blobs):
    cursor = 0
    for addr, blob in blobs:
        for off in range(0, len(blob), 0x7FFF0):
            chunk = blob[off:off + 0x7FFF0]
            cursor = session.write_mem(cursor, addr + off, chunk)
    return cursor


def collect(session, tries=6):
    status_frames = []
    for _ in range(tries):
        try:
            session.d.out(A.pkt(102, 0), timeout=5000)
            data = session.d.inp(8, timeout=8000)
        except Exception:
            break
        words = struct.unpack("<II", data)
        if words[0] == 102:
            continue
        status_frames.append(data)
        try:
            status_frames.append(session.d.inp(8, timeout=8000))
        except Exception:
            pass
        break
    return status_frames


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True)
    ap.add_argument("--bl", type=Path,
                    default=ROOT / "firmware" /
                    "BL_A356EXXUBEZJ2_A356EXXUBEZJ2_MQB115833660_REV00_user_low_ship_MULTI_CERT_RESIGNED.tar.md5")
    ap.add_argument("--pit", type=Path,
                    default=ROOT / "firmware" / "csc" / "A35X_EUR_OPEN.pit")
    ap.add_argument("--images", help="comma separated BL image names (default: all in PIT)")
    ap.add_argument("--key", type=Path, help="32-byte KEY2 file (armed only)")
    ap.add_argument("--armed", action="store_true")
    ap.add_argument("--irreversible", action="store_true")
    ap.add_argument("--early-abort", action="store_true",
                    help="self-test variant: abort right after the magic check")
    ap.add_argument("--confirm", default="",
                    help="explicit confirmation token FUSE-A35 for --armed")
    args = ap.parse_args()

    if args.armed and not args.irreversible:
        raise SystemExit("--armed requires --irreversible")
    if args.armed and not args.key:
        raise SystemExit("--armed requires --key")
    if args.armed and args.confirm != "FUSE-A35":
        raise SystemExit("--armed requires --confirm FUSE-A35")

    payload_path = ROOT / "payloads" / "fuse_a35.bin"
    if not payload_path.is_file():
        raise SystemExit("run fuse_payload.py first")
    payload = payload_path.read_bytes()
    images = load_bl(args.bl)
    local_pit = parse_pit(args.pit.read_bytes())

    session = A.Session(args.port)
    session.handshake()
    live_pit = parse_pit(session.pit)
    wanted = (args.images.split(",") if args.images
              else [n for n in images if any(p["flash"] == n for p in local_pit.values())])

    # issue #30 gate: live PIT geometry must match the local PIT
    for name in wanted:
        part = part_name(local_pit, name)
        live = live_pit.get(part)
        if live is None or (live["start"], live["blocks"], live["lun"]) != (
                local_pit[part]["start"], local_pit[part]["blocks"],
                local_pit[part]["lun"]):
            raise SystemExit(f"live PIT mismatch for {part}: {live} vs {local_pit[part]}")
    print(f"[gate] live PIT matches for {len(wanted)} partitions")

    bundle, entries = build_bundle(images, local_pit, wanted)
    arm = ARM_WORD if args.armed else 0
    count = len(entries) | (0x80000000 if args.early_abort else 0)
    table = build_table(bundle, entries, arm)
    table = table[:4] + struct.pack("<I", count) + table[8:]
    otp = otp_data(args.armed, args.key)

    print(f"[stage] {len(entries)} entries, bundle {len(bundle):#x}, "
          f"arm={arm:#x}, early_abort={args.early_abort}")

    ctx = A.Session.build_context(A.MMU_DISABLE, A.LDP_BR_X2, A.LDP_BR_X2,
                                  A.STACK_ADDR, A.CLEAN_DCACHE, A.SPSR_EL1H_MASKED)
    stack = struct.pack("<QQ", 0, A.OUT_BASE) + bytes(0x10)

    session.enter_compressed()
    stage(session, [
        (A.OUT_BASE, payload),
        (TABLE_ADDR, table),
        (BUNDLE_ADDR, bundle),
        (A.CTX_ADDR, ctx),
        (OTP_ADDR, otp),
        (A.STACK_ADDR, stack),
        (A.REPLY_PTR, struct.pack("<Q", A.CTX_ADDR)[:6]),
    ])
    session.reset_cursor()
    print(f"[arm] {A.TX_TRAMPOLINE:#x} <- {A.CONTEXT_RESTORE:#x}")
    try:
        session.write_mem(0, A.TX_TRAMPOLINE,
                          struct.pack("<Q", A.CONTEXT_RESTORE), raw=True)
    except Exception:
        pass
    frames = collect(session)
    if not frames:
        print("[status] no report received")
        return 1
    marker, reason = struct.unpack("<II", frames[0])
    print(f"[status] marker={marker:#x} reason={reason:#x}")
    if len(frames) > 1:
        ret16, ret17 = struct.unpack("<II", frames[1])
        print(f"[status] smc16={ret16:#x} smc17={ret17:#x}")
    if args.armed:
        print("[WARNING] armed run: do not power off while the payload works")
    return 0


if __name__ == "__main__":
    sys.exit(main())
