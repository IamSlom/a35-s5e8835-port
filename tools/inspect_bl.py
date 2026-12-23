#!/usr/bin/env python3
"""A35 BL image inspection for the s5e8835 signing profile.

Decompresses the BL tar members and reports, per image: size, AVB boundary,
ST2 footer fields (image_type / key kind), and for fld.bin the ST1 footer.
"""
import pathlib
import re
import struct
import sys
import tarfile

import lz4.frame

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"
OUT = FW / "bl_zj2"
TAR = FW / "BL_A356EXXUBEZJ2_A356EXXUBEZJ2_MQB115833660_REV00_user_low_ship_MULTI_CERT.tar.md5"

VERSION = re.compile(rb"(?<![A-Z0-9])[A-Z][0-9]{3}[A-Z][A-Z0-9]{8}(?![A-Z0-9])")


def boundary(buf):
    if len(buf) >= 0x40 and buf[-0x40:-0x3C] == b"AVBf":
        val = struct.unpack_from(">Q", buf, len(buf) - 0x34)[0]
        if 0 < val <= len(buf):
            return val
    return len(buf)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    images = {}
    with tarfile.open(TAR, "r:*") as tar:
        for item in tar.getmembers():
            if not item.isfile() or not item.name.endswith(".lz4"):
                continue
            name = item.name.removesuffix(".lz4")
            data = lz4.frame.decompress(tar.extractfile(item).read())
            (OUT / name).write_bytes(data)
            images[name] = data
    for name, data in images.items():
        end = boundary(data)
        line = f"{name:<16} size={len(data):#09x} boundary={end:#09x}"
        if end >= 0x210:
            foot = end - 0x210
            image_type, kind = struct.unpack_from("<II", data, foot + 4)
            line += f" ST2 type={image_type} kind={kind}"
        if name == "fld.bin":
            foot = len(data) - 2360
            version, image_type = struct.unpack_from("<II", data, foot + 8)[0], \
                struct.unpack_from("<I", data, foot + 28)[0]
            line += f" ST1 version={version} type={image_type}"
        versions = {v.decode() for v in VERSION.findall(data)}
        if versions:
            line += f" versions={sorted(versions)}"
        print(line)


if __name__ == "__main__":
    sys.exit(main())
