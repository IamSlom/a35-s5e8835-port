#!/usr/bin/env python3
"""Per-part ST2/ST1 verification debug for the s5e8835 layout."""
import pathlib
import struct
import sys

ROOT = pathlib.Path(r"SVE-2026-3546-master").resolve()
sys.path.insert(0, str(ROOT / "signer"))
sys.path.insert(0, str(ROOT))
import avb  # noqa: E402
import cs  # noqa: E402
import signer  # noqa: E402
from layout import get  # noqa: E402

TAR = pathlib.Path(r"a35-port\firmware\BL_A356EXXUBEZJ2_A356EXXUBEZJ2_MQB115833660_REV00_user_low_ship_MULTI_CERT.tar.md5")


def footer(buf):
    end = cs.boundary(buf)
    if end < 0x210:
        return None
    foot = end - 0x210
    return end, struct.unpack_from("<4I", buf, foot)


def main():
    layout = get("s5e8835")
    images = signer._members(TAR, layout)
    print("image set:", sorted(images) == sorted(layout.names))
    for name in sorted(images):
        print(f"{name:<16} size={len(images[name]):#09x} footer={footer(images[name])}")

    fld = images[layout.key_image]
    tee, ree = cs.stock_keys(fld, layout.signing_type)
    print("\nstock tee/ree keys from fld.bin:", tee, ree)

    print("\nparts:")
    for img in layout.images:
        data = images[img.name]
        for part in img.parts:
            raw = data[part.start:part.end]
            pub = tee if part.key == "tee" else ree
            try:
                rec = cs.verify_st2(raw, pub, part.key or "", part.header,
                                    layout.signing_type)
                print(f"  {img.name}/{part.name:<14} OK  {rec}")
            except Exception as exc:
                print(f"  {img.name}/{part.name:<14} FAIL {type(exc).__name__}: {exc}"
                      f"  footer={footer(raw)}")


if __name__ == "__main__":
    main()
