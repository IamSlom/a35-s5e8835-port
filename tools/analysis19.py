#!/usr/bin/env python3
"""A35 analysis 19: string-table diff between ZJ2 (Oct) and ZK2 (Nov) LK."""
import pathlib
import re

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"
SLICE = 0xF1000
PATTERN = re.compile(rb"[\x20-\x7e]{8,}")
INTEREST = re.compile(
    rb"verif|sign|secure|download|odin|param|key2|otp|fuse|avb|hash|"
    rb"debug|error|fail|lock|unlock|boot|crypto|rsa|ecdsa|hmac|sha", re.I)


def strings(data):
    out = set()
    for match in PATTERN.finditer(data):
        out.add(match.group().decode("ascii"))
    return out


def main():
    a = strings(lkm.LK(FW / "sboot.bin").data[SLICE:])
    b = strings(lkm.LK(FW / "zk2" / "sboot.bin").data[SLICE:])
    only_a = sorted(a - b)
    only_b = sorted(b - a)
    print(f"ZJ2 strings: {len(a)}  ZK2 strings: {len(b)}")
    print(f"only in ZJ2: {len(only_a)}  only in ZK2: {len(only_b)}")

    (HERE.parent / "strings_zj2_only.txt").write_text("\n".join(only_a), encoding="utf-8")
    (HERE.parent / "strings_zk2_only.txt").write_text("\n".join(only_b), encoding="utf-8")

    print("\n--- interesting strings only in ZJ2 (October) ---")
    for item in only_a:
        if INTEREST.search(item.encode()):
            print(" ", item[:120])

    print("\n--- interesting strings only in ZK2 (November) ---")
    for item in only_b:
        if INTEREST.search(item.encode()):
            print(" ", item[:120])


if __name__ == "__main__":
    main()
