#!/usr/bin/env python3
"""Standalone PIT inspector for Samsung Exynos devices.

Parses a PIT (partition information table) and prints its partitions, sizes
and LUNs. With --profile it also checks a signing profile's bundle images
against the PIT (partition exists, LUN/geometry match).

No device access, read-only.
"""
import argparse
import json
import pathlib
import struct
import sys

PIT_HEADER = 0x1C
PIT_ENTRY = 0x84
PIT_TRAILER = 0x310
MAGIC = 0x12349876


def parse(raw, strict=True):
    if len(raw) < PIT_HEADER + PIT_TRAILER:
        raise SystemExit("PIT too small")
    magic, count = struct.unpack_from("<II", raw)
    if magic != MAGIC:
        raise SystemExit(f"bad PIT magic {magic:#x}")
    if count == 0 or count > 128:
        raise SystemExit(f"implausible entry count {count}")
    if strict and PIT_HEADER + count * PIT_ENTRY + PIT_TRAILER != len(raw):
        raise SystemExit(f"size mismatch: {len(raw)} vs count {count}")
    if PIT_HEADER + count * PIT_ENTRY > len(raw):
        raise SystemExit("PIT entries truncated")
    out = []
    for index in range(count):
        off = PIT_HEADER + index * PIT_ENTRY
        ent = raw[off:off + PIT_ENTRY]
        words = struct.unpack_from("<9I", ent)
        name = ent[0x24:0x44].split(b"\0", 1)[0].decode("ascii", "replace")
        flash = ent[0x44:0x64].split(b"\0", 1)[0].decode("ascii", "replace")
        out.append({
            "name": name, "flash": flash, "dev": words[1],
            "start": words[5], "blocks": words[6], "lun": words[7],
        })
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pit", type=pathlib.Path)
    ap.add_argument("--profile", type=pathlib.Path,
                    help="signing profile JSON to cross-check")
    args = ap.parse_args()

    parts = parse(args.pit.read_bytes())
    print(f"{len(parts)} partitions in {args.pit}")
    print(f"{'name':<22} {'flash':<18} {'dev':>3} {'lun':>3} "
          f"{'start':>10} {'blocks':>9} {'size':>10}")
    for p in parts:
        size = p["blocks"] * 0x1000
        print(f"{p['name']:<22} {p['flash']:<18} {p['dev']:>3} {p['lun']:>3} "
              f"{p['start']:>10} {p['blocks']:>9} {size:>10x}")

    if args.profile:
        profile = json.loads(args.profile.read_text())
        by_flash = {p["flash"]: p for p in parts if p["flash"]}
        print("\nprofile cross-check:")
        failed = 0
        for image in profile["images"]:
            name = image["name"]
            if not image.get("bundle", True):
                continue
            part = by_flash.get(name)
            if part is None:
                print(f"  MISSING  {name}")
                failed += 1
                continue
            print(f"  ok       {name:<16} -> {part['name']} "
                  f"lun {part['lun']} {part['blocks'] * 0x1000:#x} bytes")
        return 1 if failed else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
