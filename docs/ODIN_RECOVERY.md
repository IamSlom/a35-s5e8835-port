# Odin recovery runbook - A35 (SM-A356E), `A356EXXUBEZJ2`

Goal: clear the `download failed detected: UL_KEYS` state **without wiping data**.

> **Use Brokkr-flash, not Odin.** Odin does not detect this phone: its Download
> Mode is a standard CDC interface and Odin only looks for Samsung's
> proprietary serial interfaces. `Gabriel2392/brokkr-flash` works on this
> device (see `WINDOWS_TRANSPORT.md`). The steps below are the same in either
> tool - it is a normal Odin-protocol flash of the stock firmware.

Files (in `a35-port/odin/`, from `SAMFW.COM_SM-A356E_KSA_A356EXXUBEZJ2_fac.zip`):

| Odin slot | File |
|---|---|
| BL | `BL_A356EXXUBEZJ2_..._MULTI_CERT.tar.md5` |
| AP | `AP_A356EXXUBEZJ2_..._meta_OS17.tar.md5` |
| CP | `CP_A356EXXUBEZJ2_CP36790748_..._MULTI_CERT.tar.md5` |
| CSC | `HOME_CSC_OJM_A356EOJMBEZJ2_..._MULTI_CERT.tar.md5` |

Never load `CSC_OJM_...` if the data must be kept - it factory-resets.

## Steps

1. Driver: done on the PC (Samsung stack restored). Odin should log a COM port
   when the phone is connected.
2. Phone: Download Mode
   - Power + Volume Down with USB connected, then Volume Up on the warning
     screen (or Volume Up on the "error updating device software" screen).
3. Odin 3.13/3.14:
   - `Options`: only `Auto Reboot` and `F. Reset Time` (leave `Re-Partition`
     unchecked).
   - Load BL, AP, CP, and HOME_CSC as above.
   - `Start`.
4. Expected: `PASS!` in Odin, phone reboots, Android starts with data intact.

## If it fails

| Odin output | meaning | action |
|---|---|---|
| `All threads completed. (succeed 0 / failed 1)` with a MD5 error | corrupt download | re-extract the tar |
| `SW REV CHECK FAIL` | firmware older than the fused revision | get the exact newer build |
| `FAIL! (Auth)` | BL/AP mismatch | use files from the same package |
| stuck at `SetupConnection` | driver / cable | reinstall Samsung driver, other port/cable |

If the phone still shows the error after a PASS, boot to recovery
(Power + Volume Up) once and choose `Reboot system now`.

Last resort only: full `CSC` flash (wipes data).

## Context

The state came from an exploit session that reset the bootloader mid-download
(see `A35_INCIDENT_1.md`). It is a PARAM status flag, not a trust-chain
failure; the bootloader is intact.
