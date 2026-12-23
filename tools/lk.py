#!/usr/bin/env python3
"""Minimal LK analysis helper for one sboot.bin (s5e8835 family).

Usage as a library:
    lk = LK(path)
    lk.u32(file_off), lk.va(file_off), lk.file(va)
    lk.disasm(va_start, count)
    lk.adrp_add_refs(target_va)   -> [(adrp_off, add_off, dst_reg)]
    lk.callers(target_va)         -> [bl_off]
"""
import pathlib
import struct

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

SLICE = 0xF1000
BASE = 0xF4800000


def adrp(insn, pc):
    if insn & 0x9F000000 != 0x90000000:
        return None
    imm = ((insn >> 29) & 3) | (((insn >> 5) & 0x7FFFF) << 2)
    if imm & (1 << 20):
        imm -= 1 << 21
    return (pc & ~0xFFF) + (imm << 12), insn & 31


def add_imm(insn):
    if insn & 0xFF000000 != 0x91000000:
        return None
    val = (insn >> 10) & 0xFFF
    if insn >> 22 & 1:
        val <<= 12
    return val, insn & 31, insn >> 5 & 31


def mov_wide(insn):
    kind = insn & 0x7F800000
    if kind not in (0x52800000, 0x72800000):
        return None
    return (((insn >> 5) & 0xFFFF) << (16 * ((insn >> 21) & 3)),
            insn & 31, insn >> 31, kind)


def mov_imm(insn):
    kind = insn & 0x7F800000
    if kind not in (0x52800000, 0x72800000):
        return None
    return ((insn >> 5) & 0xFFFF) << (16 * ((insn >> 21) & 3)), \
        insn & 31, insn >> 31, kind


class LK:
    def __init__(self, path):
        raw = pathlib.Path(path).read_bytes()
        start = SLICE
        self.data = raw[start:]
        self.base = BASE
        self.md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def u32(self, off):
        return struct.unpack_from("<I", self.data, off)[0]

    def va(self, off):
        return self.base + off

    def file(self, va):
        return va - self.base

    def insn(self, off):
        return self.u32(off)

    def disasm(self, va, count=32):
        off = self.file(va)
        return list(self.md.disasm(self.data[off:off + count * 4], va))

    def find_all(self, pattern):
        out = []
        i = self.data.find(pattern)
        while i >= 0:
            out.append(i)
            i = self.data.find(pattern, i + 1)
        return out

    def adrp_add_refs(self, target, window=0x24):
        out = []
        for off in range(0, len(self.data) - window, 4):
            got = adrp(self.u32(off), self.va(off))
            if got is None:
                continue
            page, reg = got
            for second in range(off + 4, off + window, 4):
                add = add_imm(self.u32(second))
                if add is None:
                    continue
                val, dst, src = add
                if src == reg and page + val == target:
                    out.append((off, second, dst))
                    break
        return out

    def callers(self, target):
        out = []
        for off in range(0, len(self.data) - 4, 4):
            insn = self.u32(off)
            if insn & 0xFC000000 != 0x94000000:
                continue
            imm = insn & 0x03FFFFFF
            if imm & 0x02000000:
                imm -= 0x04000000
            if self.va(off) + imm * 4 == target:
                out.append(off)
        return out

    def func_start(self, off, limit=0x2000):
        """Scan backwards for a typical AArch64 function prologue."""
        for at in range(off & ~3, max(-1, off - limit), -4):
            insn = self.u32(at)
            if insn & 0xFFC07FFF == 0xA9807BFD:  # stp x29,x30,[sp, ...]
                return at
        return None

    def literal_refs(self, target):
        """ldr xN, #literal (LDR literal) referencing target."""
        out = []
        for off in range(0, len(self.data) - 4, 4):
            insn = self.u32(off)
            if insn & 0xFF000000 != 0x58000000:
                continue
            imm = insn >> 5 & 0x7FFFF
            if imm & 0x40000:
                imm -= 0x80000
            if self.va(off) + imm * 4 == target:
                out.append((off, insn & 31))
        return out
