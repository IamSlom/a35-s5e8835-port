#!/usr/bin/env python3
"""Decode Samsung TZAR (TEE archive) images and inspect their ELF contents.

Header (observed on A356EXXUBEZJ2 `tzar.img`):
  +0x00 u32 uncompressed size (0x006e240b = 7,218,187)
  +0x04 u32 ? (0x003221e6, close to compressed payload size)
  +0x08 u32 0x184c2102 (LZ4 legacy frame magic)
  +0x0c u32 LZ4 compressed block size
  +0x10    LZ4 block data (single block; rest of file is signature/metadata)

The decoded archive contains 33 AArch64 (e_machine=0xb7) ET_DYN ELF objects:
the GPD/Trustonic TEE OS and trusted applications.  It is REE-signed with
ST2 (`ree` key), NOT the EL3 eFuse SMC handler.

Important: strings matching "FUSE" are Linux `/dev/fuse` (AntiRB), and "KEY2"
is OpenSSL `EVP_PKEY2PKCS8`; neither relates to the Samsung KEY2 eFuse.
"""
import argparse
import pathlib
import re
import struct
import sys

import lz4.block

MAGIC = 0x184C2102


def decode(raw):
    usize, u4, magic, csize = struct.unpack_from("<IIII", raw, 0)
    if magic != MAGIC:
        raise SystemExit(f"bad LZ4 legacy magic {magic:#x}")
    data = lz4.block.decompress(raw[16:16 + csize], uncompressed_size=usize)
    return data, usize, u4, csize


def elf_offsets(data):
    out = []
    i = 0
    while True:
        i = data.find(b"\x7fELF", i)
        if i < 0:
            break
        out.append(i)
        i += 1
    return [o for o in out if o + 64 <= len(data)
            and struct.unpack_from("<H", data, o + 18)[0] == 0xB7
            and struct.unpack_from("<H", data, o + 16)[0] == 3]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image", type=pathlib.Path,
                    default=pathlib.Path("firmware/bl_zj2/tzar.img"),
                    nargs="?")
    ap.add_argument("--out", type=pathlib.Path,
                    help="write decompressed archive")
    args = ap.parse_args()

    raw = args.image.read_bytes()
    data, usize, u4, csize = decode(raw)
    print(f"{args.image}: file={len(raw):#x} uncompressed={usize:#x} "
          f"header+4={u4:#x} lz4_block={csize:#x}")
    offs = elf_offsets(data)
    print(f"AArch64 ET_DYN ELF objects: {len(offs)} "
          f"({', '.join(hex(o) for o in offs[:15])})")
    for pat in (b"OTP", b"KEY2", b"FUSE", b"/dev/fuse", b"smc"):
        hits = [m.start() for m in re.finditer(re.escape(pat), data)]
        print(f"  {pat.decode():<12} {len(hits):3} hits "
              f"{[hex(h) for h in hits[:6]]}")
    for pat in (b"KEY2", b"FUSE"):
        for m in re.finditer(re.escape(pat), data):
            o = m.start()
            ctx = re.sub(rb"[^ -~]", b".", data[max(0, o - 50):o + 90])
            print(f"    {pat.decode()}@{o:#x}: {ctx.decode('ascii')}")
    if args.out:
        args.out.write_bytes(data)
        print(f"wrote {args.out} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
