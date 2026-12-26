# A35 `fld.bin` = plaintext BL1 (ARM64), not BL0 ROM

Contrary to `docs/A35_SECURE_IMAGES_RE.md`, `firmware/bl_zj2/fld.bin`
(4 MiB) is **not encrypted**. Only `0x0..0x2600` and the last 4 KiB signature
footer `0x3ff000..0x3fffff` are non-zero; `0x0..0x2600` is **executable ARM64
BL1 code** with a helper vtable and literal pools.

## Load address and layout

- `0x0` = header (`u32[0]=0x20` → declared 0x4000), `0x4` = header CRC.
- Literal pool `0xE0..0x108`: `0x02024660`, `0x02024684`, `0x02020128`
  → **BL1 virtual base = `0x02020000`** (file offset `f` → VA `0x02020000+f`).
- `0x0028..0x009C`: early setup, `br x4` → `0x02020138`.
- `0x0100..0x2600`: main BL1 code, using `blr x8` calls through a helper
  vtable at `0x020200A4`/`0x0202002C`/`0x020200C` and MMIO
  (`0x11860990`, `0x12821500`, `0x1296F000`, `0x1191090`, `0x11962020`).

## Confirmed strings/xrefs (VA `0x0202xxxx`)

| string | xref |
|---|---|
| `"BL1:ver "` (`0x2022602`) | `0x202248c` |
| `"Ready to rx EPBL"` (`0x202260b`) | `0x2020f4c` |
| `"EPBL rx done"` (`0x202261c`) | `0x2020f9c` |
| `"EPBL Header fail"` (`0x2022629`) | `0x2020fd4`, `0x2020fec` |
| `"EPBL rx fail"` (`0x202263a`) | `0x2020fd4`, `0x2020fd4`, `0x2020fd4` |
| `"EPBL Header pass"` (`0x2022647`) | `0x2020fbc` |

- `0x2020f38`: EPBL USB receive function; calls `0x2021504` and branches to
  "EPBL Header pass" on `w0==0`, "EPBL Header fail" otherwise.
- `0x2021504`: header geometry check (`w19 >= 3`, block count vs rx size).
- **Zero `smc` instructions** in `fld.bin`: BL1 runs at EL3 and accesses OTP /
  crypto via MMIO and `blr x8` helpers, not SMC.

## Why this matters

BL1 is the code that actually receives and verifies EPBL in Download Mode —
the missing link for determining whether bank 2 (`0x16`/`0x17`) is consulted
after fuse. Next step: map the `blr x8` vtable at `0x020200A4` and trace the
EPBL signature/HMAC verification and OTP MMIO reads to see bank-1 vs bank-2
key selection. Real BL0 BootROM is still not in any OTA image.
