#!/usr/bin/env python3
"""Generate the A35 (s5e8835) fuse/flash payload.

A35 LK's own `[OTP]` string -> SMC mapping (`docs/A35_KEY2_ABI.md`) gives:
  0x1   ROM_SECURE_BOOT_KEY program (0xa0-byte otp_data, x2=&otp_data)
  0x2   USE_ROM_SEC_BOOT_KEY program (enable)
  0x100 ROM_SECURE_BOOT_KEY check, 0x101 USE_ROM_SEC_BOOT_KEY read

Note: this payload's flash loop runs MMU-off, which hangs UFS on A35
(`A35_INCIDENT_2.md`). The hardware-verified A35 flash path is the MMU-on text
stage-2 flash engine (`tools/flash_images.py --flash`), which stages the full
bundle and op table before invoking the same `0x1` -> `0x2` -> flash sequence.

Layout (DRAM, staged by the host through the download-mode write primitive):

  0xc5200000  table header (0x20 bytes)
              +0x00 u32 magic 0x45535546 "FUSE"
              +0x04 u32 count (bit 31 set = SELF-TEST: no SMC, no flash)
              +0x08 u32 total_bytes of the bundle
              +0x0c u32 expected FNV-1a-32 of the bundle
              +0x10 u32 arm word 0xA5A5F00D (required before any SMC)
              +0x14 u32 reserved
              +0x18 u32 reserved
              +0x1c u32 reserved
  0xc5200020  entries, 32 bytes each:
              +0x00 u64 src (inside the bundle)
              +0x08 u32 sector (PIT block_start << 3)
              +0x0c u32 bytes
              +0x10 u32 lun
              +0x14 u32 reserved
  0xc5300000  bundle (concatenated images)
  0xe0002000  otp_data (0xa0=160 bytes: key[32], zero[96], key_len@0x80, crc32@0x84, zero[24])
  0xe0003000  status (u32 marker, u32 smc16 ret, u32 smc17 ret, u32 read101,
              u32 abort reason, u32 detail)

Behaviour:
  * preflight failures  -> status 0x1ff/reason, report, RESET (safe)
  * any failure after the first OTP SMC -> status 0x1ff/reason, report, HALT
  * success -> status 0x150, report, RESET
  * the SELF-TEST bit stops before the SMC and before any flash write
"""
import pathlib
import sys

from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE.parent / "payloads"

TABLE = 0xC5200000
BUNDLE = 0xC5300000
OTP = 0xE0002000
STATUS = 0xE0003000
TXD = 0xF480FE9C
BWRITE = 0xF4847D98

PROLOGUE = f"""
    movz x19, #0x3000
    movk x19, #0xe000, lsl #16
    str xzr, [x19]
    str xzr, [x19, #8]
    str xzr, [x19, #0x10]
    mov w8, #0x100
    str w8, [x19]

    movz x20, #0x0000
    movk x20, #0xc520, lsl #16
    ldr w8, [x20]
    movz w9, #0x5546
    movk w9, #0x4553, lsl #16
    cmp w8, w9
    b.ne abort1

    ldr w22, [x20, #4]
    cbz w22, abort2
    tbz w22, #31, count_check
    mov w8, #0x110
    str w8, [x19]
    b report
count_check:
    cmp w22, #46
    b.hi abort2

    ldr w23, [x20, #8]
    movz x0, #0x0000
    movk x0, #0xc530, lsl #16
    mov x1, x23
    bl fnv32
    ldr w9, [x20, #0xc]
    cmp w2, w9
    b.ne abort3

    movz x21, #0x2000
    movk x21, #0xe000, lsl #16
    ldr w8, [x21, #0x80]
    cmp w8, #0x20
    b.ne abort6
    mov x0, x21
    mov x1, #0x20
    bl crc32
    ldr w8, [x21, #0x84]
    cmp w2, w8
    b.ne abort4
    add x0, x21, #0x20
    mov x1, #96
    bl chkzero
    cbnz w2, abort5
    add x0, x21, #0x88
    mov x1, #24
    bl chkzero
    cbnz w2, abort5

    ldr w23, [x20, #8]
    movz x24, #0x0000
    movk x24, #0xc530, lsl #16
    add x24, x24, x23
    ldr w22, [x20, #4]
    add x21, x20, #0x20
bounds_loop:
    cbz w22, preflight_ok
    ldr x0, [x21]
    ldr w1, [x21, #16]
    ldr w3, [x21, #12]
    movz x9, #0x0000
    movk x9, #0xc530, lsl #16
    cmp x0, x9
    b.lo abort7
    add x10, x0, x3
    cmp x10, x24
    b.hi abort7
    cbz w3, abort7
    movz w9, #0xf000
    movk w9, #0x000f, lsl #16
    cmp w3, w9
    b.hi abort7
    cbz w1, bounds_next
    cmp w1, #1
    b.eq bounds_next
    cmp w1, #4
    b.ne abort7
bounds_next:
    add x21, x21, #32
    sub w22, w22, #1
    b bounds_loop

preflight_ok:
    mov w8, #0x110
    str w8, [x19]

    ldr w8, [x20, #0x10]
    movz w9, #0xf00d
    movk w9, #0xa5a5, lsl #16
    cmp w8, w9
    b.ne report

    movz x0, #0x1014
    movk x0, #0xc200, lsl #16
    mov w1, #0x1
    movz x2, #0x2000
    movk x2, #0xe000, lsl #16
    mov x3, #0
    smc #0
    str w0, [x19, #4]
    cbnz w0, halt8
    mov w8, #0x120
    str w8, [x19]

    movz x0, #0x1014
    movk x0, #0xc200, lsl #16
    mov w1, #0x2
    mov x2, #0
    mov x3, #0
    smc #0
    str w0, [x19, #8]
    cbnz w0, halt9
    mov w8, #0x130
    str w8, [x19]

    movz x0, #0x1014
    movk x0, #0xc200, lsl #16
    mov w1, #0x101
    mov x2, #0
    mov x3, #0
    smc #0
    str w0, [x19, #0xc]

    mov w8, #0x140
    str w8, [x19]
    ldr w22, [x20, #4]
    add x21, x20, #0x20
flash_loop:
    cbz w22, flash_done
    ldr x0, [x21]
    ldr w1, [x21, #12]
    bl clean_range
    ldr x0, [x21]
    ldr w1, [x21, #16]
    ldr w2, [x21, #8]
    ldr w3, [x21, #12]
    movz x16, #0x7d98
    movk x16, #0xf484, lsl #16
    blr x16
    cbnz w0, halt_flash
    add x21, x21, #32
    sub w22, w22, #1
    b flash_loop
flash_done:
    mov w8, #0x150
    str w8, [x19]
    b report

abort1:
    mov w8, #1
    b abort_pre
abort2:
    mov w8, #2
    b abort_pre
abort3:
    mov w8, #3
    b abort_pre
abort4:
    mov w8, #4
    b abort_pre
abort5:
    mov w8, #5
    b abort_pre
abort6:
    mov w8, #6
    b abort_pre
abort7:
    mov w8, #7
abort_pre:
    str w8, [x19, #0x10]
    mov w8, #0x1ff
    str w8, [x19]
    b report

halt8:
    mov w8, #8
    b halt_common
halt9:
    mov w8, #9
    b halt_common
halt_flash:
    mov w8, #10
halt_common:
    str w8, [x19, #0x10]
    mov w8, #0x1ff
    str w8, [x19]
    b halt_report

report:
    ldr w8, [x19]
    ldr w9, [x19, #0x10]
    stp w8, w9, [x19, #0x20]
    ldr w8, [x19, #4]
    ldr w9, [x19, #8]
    stp w8, w9, [x19, #0x28]
    add x0, x19, #0x20
    mov w1, #8
    movz x9, #0xfe9c
    movk x9, #0xf480, lsl #16
    blr x9
    add x0, x19, #0x28
    mov w1, #8
    movz x9, #0xfe9c
    movk x9, #0xf480, lsl #16
    blr x9
    movz w10, #0x3c00
    movk w10, #0x1186, lsl #16
    ldr w11, [x10]
    orr w11, w11, #2
    str w11, [x10]
spin:
    b spin

halt_report:
    ldr w8, [x19]
    ldr w9, [x19, #0x10]
    stp w8, w9, [x19, #0x20]
    ldr w8, [x19, #4]
    ldr w9, [x19, #8]
    stp w8, w9, [x19, #0x28]
    add x0, x19, #0x20
    mov w1, #8
    movz x9, #0xfe9c
    movk x9, #0xf480, lsl #16
    blr x9
    add x0, x19, #0x28
    mov w1, #8
    movz x9, #0xfe9c
    movk x9, #0xf480, lsl #16
    blr x9
halt:
    b halt

fnv32:
    movz w2, #0x9dc5
    movk w2, #0x811c, lsl #16
    movz w3, #0x0193
    movk w3, #0x0100, lsl #16
fnv_loop:
    cbz x1, fnv_done
    ldrb w4, [x0], #1
    eor w2, w2, w4
    mul w2, w2, w3
    sub x1, x1, #1
    b fnv_loop
fnv_done:
    ret

crc32:
    mvn w2, wzr
    movz w8, #0x8320
    movk w8, #0xedb8, lsl #16
crc_byte:
    cbz x1, crc_done
    ldrb w4, [x0], #1
    eor w2, w2, w4
    mov w5, #8
crc_bit:
    lsr w6, w2, #1
    and w7, w2, #1
    cbz w7, crc_skip
    eor w6, w6, w8
crc_skip:
    mov w2, w6
    subs w5, w5, #1
    b.ne crc_bit
    sub x1, x1, #1
    b crc_byte
crc_done:
    mvn w2, w2
    ret

chkzero:
    mov w2, #0
chk_loop:
    cbz x1, chk_done
    ldrb w4, [x0], #1
    orr w2, w2, w4
    sub x1, x1, #1
    b chk_loop
chk_done:
    ret

clean_range:
    cbz x1, clean_done
    mrs x9, ctr_el0
    lsr x9, x9, #16
    and x9, x9, #0xf
    mov w10, #4
    lsl x9, x10, x9
    sub x11, x9, #1
    bic x0, x0, x11
    add x1, x1, x0
    add x1, x1, x11
clean_loop:
    cmp x0, x1
    b.hs clean_done
    dc civac, x0
    add x0, x0, x9
    b clean_loop
clean_done:
    dsb sy
    isb
    ret
"""


def build():
    ks = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
    encoding, _ = ks.asm(PROLOGUE)
    return bytes(encoding)


def main():
    code = build()
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "fuse_a35.bin").write_bytes(code)
    print(f"fuse_a35.bin: {len(code)} bytes")
    if "--disasm" in sys.argv:
        from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        for ins in md.disasm(code, 0xC5000000):
            print(f"{ins.address:#010x}: {ins.mnemonic:<8} {ins.op_str}")


if __name__ == "__main__":
    main()
