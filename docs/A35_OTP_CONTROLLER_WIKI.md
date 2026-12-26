# Exynos OTP controller architecture — external research (2026-12-26)

## Halal-beef / Nura Wiki: "Samsung Exynos OTP controller"

Source: `wiki.nura.eco/wiki/User:Halal-beef/Exynos-OTP-Controller` (indexed text).

- Two known revisions (Exynos7-era, Exynos9-era); **same MMIO base `0x10000100`**
  (`OTP_BASE + 0x0100`) and same register offsets:
  | offset | name | purpose |
  |---|---|---|
  | `0x08` | `DATA0` | 1st data in/out register |
  | `0x0C` | `DATA1` | 2nd data in/out register |
  | `0x10` | `CMD` | init / read / program / exit |
  | `0x18` | `ADDR` | OTP shadow address (not a direct offset) |
  | `0x1C` | `STATUS` | command status poll |
- **"Controllers are only allowed access in EL3 and are managed in LDFW
  (LoaDable FirmWare). To read fuses when not in EL3, you must call into SMC,
  though most OTP reads are blocked after bootloader handoff, due to
  `CM_OTP_SW_BLOCK` not allowing the read of eFuses."**

### Why this settles where the OTP code lives
Our `SMC 0xC2001014` calls from LK/EL1 are serviced by **LDFW / EL3**, not by
`fld.bin` (BL1), `sboot.bin` (LK), or `harx.bin` (BL31 plug-in) — none of which
contain `0xC2001014`. In our A35 BL package the EL3 monitor / LDFW is
`tzsw.img` and `ldfw.img` (`CryptoManagerV60`), both **high-entropy encrypted**
(7.97–8.0) in the OTA. Our live `otp-read-sweep` (`0x100..0x11f`) still works
in Download Mode, so `CM_OTP_SW_BLOCK` is not (yet) fully locking OTP reads
there; note `0x1003` (`OTP_SW_BLOCK` enable) is a setter we never call.

`fld.bin`'s MMIO constants include `0x10001008`, `0x10003000`, `0x10008000` —
consistent with the `0x1000xxxx` OTP/SECKEY peripheral region.

## Independent confirmation of the blank-bank strategy
`VDavid003/OpenExyBootchain` README:
> "Boot permanently by fusing your own (or a community) secure boot key in the
> SoC (This is actually possible on retail devices as long as at least one of
> the key banks are unused and not permanently disabled, which seems true for
> most devices!)"

This matches our live bank-2 finding (`0x115=0`, `0x116=0`, `0x114=0x30214`).

## Chimera / One UI 9
Chimera's Aug-2026 Exynos 1380 (SM-A356E) support offers
"Unlock/Relock Bootloader **below Android 16**, when no emtoken required".
Our `A356EXXUBEZJ2` is Android 17 / One UI 9, so even the paid path does not
apply — KEY2 bank 2 remains the only route.

## Upstream issue #22 (SM-A35 5G)
Gabriel2392: *"This repo as is, no. You need to port it to 1380."*
`bitiza`: linked the M35 `s5e8835` research (ended in a brick).
`IamSlom` (this project) linked `a35-s5e8835-port`.
