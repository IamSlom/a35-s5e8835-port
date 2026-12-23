#!/usr/bin/env python3
"""A35 analysis 12: find the CONTEXT_RESTORE chain gadgets by instruction shape."""
import pathlib
import pickle

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

import lk as lkm

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent / "firmware"
CACHE = HERE.parent / "disasm.pkl"


def load(lk):
    if CACHE.exists():
        return pickle.loads(CACHE.read_bytes())
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.skipdata = True
    out = []
    for ins in md.disasm(lk.data, lk.base):
        out.append((ins.address, ins.mnemonic, ins.op_str, ins.bytes))
    CACHE.write_bytes(pickle.dumps(out))
    return out


def main():
    lk = lkm.LK(FW / "sboot.bin")
    insns = load(lk)
    print(f"{len(insns)} instructions")

    # (a) ldp x29,x30,[sp],#0x20 ; autibsp ; br x2
    print("\n=== ldp x29,x30,[sp],#0x20 ; autibsp ; br x2 ===")
    for i in range(len(insns) - 2):
        a, b, c = insns[i], insns[i + 1], insns[i + 2]
        if (a[1] == "ldp" and "x29, x30, [sp], #0x20" in a[2]
                and b[1] == "autibsp" and c[1] == "br" and c[2] == "x2"):
            print(f"  {a[0]:#x}")

    # (b) dcache clean function: mrs clidr_el1 somewhere in a run with dc ops
    print("\n=== functions mentioning clidr_el1 + dc/ic ===")
    hits = []
    for i, ins in enumerate(insns):
        if ins[1] == "mrs" and "clidr_el1" in ins[2]:
            window = insns[max(0, i - 20):i + 60]
            if any(w[1] in ("dc", "ic") for w in window):
                hits.append(ins[0])
    for h in hits:
        print(f"  {h:#x}")

    # (c) 0x12345601 movz/movk pair (INFORM3 reset value)
    print("\n=== 0x12345601 mov pair ===")
    for i in range(len(insns) - 8):
        a = insns[i]
        if a[1] != "mov" or not a[2].startswith("w"):
            continue
        if a[2].endswith("#0x5601"):
            for j in range(i + 1, min(i + 4, len(insns))):
                b = insns[j]
                if b[1] == "movk" and "#0x1234" in b[2]:
                    print(f"  {a[0]:#x}: {a[1]} {a[2]} / {b[1]} {b[2]}")
                    for k in range(j, min(j + 8, len(insns))):
                        w = insns[k]
                        print(f"    {w[0]:#x}: {w[1]:<8} {w[2]}")


if __name__ == "__main__":
    main()
