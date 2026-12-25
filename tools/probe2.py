#!/usr/bin/env python3
"""Extra resolver rows on an s5e8835 sboot.bin (beyond the yuki493 probe)."""
import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import resolve


def main(path):
    raw = pathlib.Path(path).read_bytes()
    start = 0xF1000
    data = raw[start:]
    base, end, lo, hi = resolve.image_map(data)
    resolve.LK_BASE = base
    print(f"slice={start:#x} base={base:#x} end={end:#x} bss=[{lo:#x},{hi:#x})")

    def step(name, fn):
        try:
            print(f"PASS  {name:<24} {fn()}")
        except Exception as exc:
            print(f"FAIL  {name:<24} {type(exc).__name__}: {exc}")

    step("control_fns", lambda: tuple(hex(v) for v in resolve.control_fns(data)))
    step("l2_table", lambda: hex(resolve.l2_table(data)))
    step("blk_bread", lambda: tuple(hex(v) if isinstance(v, int) else v
                                    for v in resolve.named_fn(data, b"blk_bread")))
    step("blk_bwrite", lambda: tuple(hex(v) if isinstance(v, int) else v
                                     for v in resolve.named_fn(data, b"blk_bwrite")))
    step("io_shift", lambda: resolve.io_shift(
        data, resolve.named_fn(data, b"blk_bread")[0]))


if __name__ == "__main__":
    main(sys.argv[1])
