# A35 (`s5e8835`) KEY2 OTP ABI — authoritative from LK (2026-12-24)

Derived by mapping A35 LK's **110 `[OTP]` log strings** to their `0xC2001014`
SMC call sites in `sboot.bin` (`A356EXXUBEZJ2`). This is **A35-specific
evidence**, not inherited from M35.

> **2026-12-26 correction:** `0x1`/`0x2`/`0x100`/`0x101` are **bank 1**
> (Samsung's, live `0x101=1` — already fused). A35 EL3 also implements a
> **second, blank bank**: live `otp-key2-probe` returned `0x114` implemented,
> `0x115` (USE bank2) = `0`, `0x116` (BAN bank2) = `0`, and Dec-2026 BL adds
> `0x18`/`0x116` = `BAN_ROM_SEC_BOOT_KEY2`. So `0x16`/`0x17` are absent from
> **LK** (LK never uses bank 2) but are **not unknown to EL3** — they are the
> bank-2 program/enable selectors, which `payloads.fuse_smc_sequence()` uses.
> See `docs/A35_BOOTLOADER_UNLOCK.md`. The table below still accurately
> describes bank 1 / LK, but the headline "`0x16`/`0x17` are WRONG for A35"
> is superseded.

## Critical finding (bank 1 / LK): M35's `0x16`/`0x17` are not used by A35 LK

| Operation | M35 / upstream PoC | **A35 (from LK)** |
|---|---|---|
| program KEY2 (`ROM_SECURE_BOOT_KEY`) | `0x16` | **`0x1`** (`0xf48195b8`, SMC @ `0xf48195c4`) |
| enable KEY2 (`USE_ROM_SEC_BOOT_KEY`) | `0x17` | **`0x2`** (`0xf48198c8`, SMC @ `0xf48198fc`) |
| check KEY2 | (not used) | **`0x100`** (`0xf48197b8`, SMC @ `0xf48197c0`) |
| read use-key bit | `0x101` | **`0x101`** (`0xf4819970`, SMC @ `0xf48199ac`) |
| `otp_data` size | 192 bytes (`0xc0`) | **160 bytes (`0xa0`)** |

`0x16` and `0x17` do not appear anywhere in A35's OTP selector space (highest
LK program selector is `0x1f` = `SE1_RECOVERY_DISABLE`). Calling them on A35
would target unknown/unmapped EL3 operations. Our earlier `fuse_payload.py`
inherited the M35 selectors — **it is not valid for A35**.

## A35 KEY2 `otp_data` struct (0xa0 = 160 bytes, 64-byte aligned)

Built by `0xf481966c` (`ROM_SECURE_BOOT_KEY` check/program helper) and
`0xf4819460` (program):

```
+0x00  u8  key[32]       KEY2 fuse value = HMAC-SHA512(hmac.bin, st1_pub[:136])[:32] XOR hmac.bin
                         (NOT raw hmac.bin; matches henr1kas/Exynos get_efuse_data(4)
                          and SVE-2026-3546 loader/payload.c demo key array)
+0x20  u8  zero[96]      zeroed by memset(sp, 0, 0xa0)
+0x80  u32 key_len       0x20
+0x84  u32 crc32         IEEE CRC32 of key[0:32] (poly 0xedb88320, init ~0)
+0x88  u8  zero[24]      zero padding
```

Cache cleaned over `0xa0` bytes (`bl 0xf481d7dc`) before
`SMC(0xc2001014, 0x1, x2=&otp_data, x3=0)`; `0xf48197c0` also sets
`w8 = 0x00030213` for the `0x100` check call.

## Complete A35 OTP selector map (from `[OTP]` string → SMC call site)

| sel | LK name | function | sel | LK name | function |
|---|---|---|---|---|---|
| `0x1` | `ROM_SECURE_BOOT_KEY` program | `0xf48195b8` | `0x101` | `USE_ROM_SEC_BOOT_KEY` read | `0xf4819970` |
| `0x2` | `USE_ROM_SEC_BOOT_KEY` program | `0xf48198c8` | `0x105` | `JTAG_SW_LOCK` read | `0xf481a65c` |
| `0x6` | `JTAG_SW_LOCK` program | `0xf481a5b4` | `0x106` | `ANTIRBK_NS_AP0` read | `0xf4819d84` |
| `0xc` | `CUSTOM_FLAG` program | `0xf481a718` | `0x108` | `ANTIRBK_SEC_AP` read | `0xf4819e40` |
| `0xe` | `MODEL_ID` program | `0xf481aa28` | `0x109` | `ANTIRBK_SEC_CP` read | `0xf481a0a8` |
| `0xf` | `COMMERCIAL` program | `0xf481ab90` | `0x10b` | `CUSTOM_FLAG` read | `0xf481a7e4` |
| `0x11` | `WARRANTY` program | `0xf481adcc` | `0x10d` | `MODEL_ID` read | `0xf481aad4` |
| `0x14` | `ENABLE_ANTIRBK` program | `0xf4819a2c` | `0x10e` | `COMMERCIAL` read | `0xf481ac54` |
| `0x15` | `ENABLE_MODEL_ID` program | `0xf481a8c4` | `0x10f` | `TEST` read | `0xf481ad10` |
| `0x1f` | `SE1_RECOVERY_DISABLE` program | `0xf481af30` | `0x110` | `WARRANTY` read | `0xf481ae74` |
| `0x100` | `ROM_SECURE_BOOT_KEY` check | `0xf48197b8` | `0x112` | `ENABLE_ANTIRBK` read | `0xf4819ad4` |
| `0x1003` | `OTP_SW_BLOCK` enable | `0xf48193d0` | `0x113` | `ENABLE_MODEL_ID` read | `0xf481a96c` |
| `0xf0000` | `OTP_TUNE` program | `0xf481b094` | `0x11d` | `SE1_RECOVERY_DISABLE` read | `0xf481afd8` |

Live read-only fingerprint of the zero-arg reads:
`docs/A35_OTP_READ_FINGERPRINT.md` (73/73 frames, all `x0=0`).

## What is still unknown (irreversible)

We now know the **correct A35 selectors and struct format** with certainty.
Still unresolvable offline: EL3's validation order vs. charge-pump activation,
error semantics on partial failure, and whether BL0 boots our re-signed chain.
M35's audit documents the hardware risk of invoking the KEY2 program selector;
the fuse+flash test is opt-in and should be run on a sacrificial device.
