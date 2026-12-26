# Safe information available in Odin / Download Mode

Summary of what can be learned from our A35 **without** any OTP write, fuse,
or flash. All commands below run from `a35-port` with the phone in Download
Mode (`04e8:685d`, `COMx`).

## 1. Download Mode screen fields

| Field | Meaning for our work |
|---|---|
| `PRODUCT NAME` / `CURRENT BINARY` / `RP SWREV: B:x K:x S:x` | Anti-rollback fuse levels; our re-signed BL uses rollback `11`, equal to stock, so no downgrade rejection |
| `WARRANTY VOID: 0x0` | Knox fuse intact |
| `OEM LOCK` / `FRP LOCK` / `KG STATUS` | Bootloader/account/Knox Guard state (unrelated to KEY2) |

None of these display KEY2 fuse state directly.

## 2. Read-only actions in `tools/a35_exec.py`

```powershell
python tools\a35_exec.py --port COMx pit
python tools\a35_exec.py --port COMx live-identity
python tools\a35_exec.py --port COMx otp-fingerprint
python tools\a35_exec.py --port COMx dump-param
python tools\a35_exec.py --port COMx dump-param8
python tools\a35_exec.py --port COMx read 0xf4caa620 0x20
python tools\a35_exec.py --port COMx read 0xf4caaf50 0x20
```

- `otp-fingerprint` (already PASS, 73/73 frames): 18 zero-arg OTP read
  selectors; `0x10d = 0x1d8` (MODEL_ID), `0x101/0x112/0x113 = 1`,
  `0x106/0x108/0x109 = 0xb` — a reproducible read-only baseline for detecting
  post-fuse OTP changes.
- `dump-param` / `dump-param8`: PARAM items (item 4 = download-failure flag,
  plus debug/security flags).
- `read`: arbitrary LK RAM read via the PIT-source pointer. Good candidates
  are the BSS globals written by `make_security_decisions` (`0xf488a9d0`):
  `0xf4caa620..0xf4caa62c` (decision flags) and `0xf4caaf50` (set to `1`
  right after the `0x2` use-key enable + `0x101` read at `0xf488ac58`).
  These can indicate whether LK's normal-boot path completed KEY2
  use-key enable — note Download Mode may take a different path, so a zero
  here is not conclusive.

## 3. Static discovery: LK's own factory KEY2 provisioning path

Disassembly of `make_security_decisions` (`0xf488a9d0`, from
`firmware/sboot.bin` LK slice):

```
0xf488ab14: cmp  w1, #0x1d8             ; MODEL_ID == 0x1d8 (retail)
0xf488abf8: bl   0xf481966c              ; 0x100 ROM_SECURE_BOOT_KEY check
0xf488abfc: cbz  x0, 0xf488ac28          ; 0 = already valid -> skip
0xf488ac00: mov  w8, #0x214; movk w8, #3, lsl #16   ; 0x3000214 = "not programmed yet"
0xf488ac0c: cmp  x0, x8
0xf488ac10: b.ne 0xf488ad00
0xf488ac20: bl   0xf4819478              ; 0x1 program ROM_SECURE_BOOT_KEY
0xf488ac24: cbnz x0, 0xf488ace0
0xf488ac38: bl   0xf48198c8              ; 0x2 enable use-key
0xf488ac44: bl   0xf4819970              ; 0x101 read use-key
0xf488ac58: strb w8, [x22, #0x5f0]       ; 0xf4caaf50 = 1
```

This is Samsung's own factory provisioning flow in LK, gated on
`MODEL_ID == 0x1d8` — exactly the value our live OTP fingerprint reports at
`0x10d`. It is the strongest static evidence that retail A35 units have a
blank KEY2 slot until provisioning, and it confirms the return-code meanings
(`0` = valid/key present, `0x3000213` = invalid, `0x3000214` = not
programmed yet).

### Samsung OTP v2.0 header (`halal-beef/lk3rd`, `platform/maestro9610/include/platform/otp_v20.h`)

Official Samsung LK header confirming our exact ABI and return codes:
`SMC 0xc2001014`, `CMD_W_ROM_SEC_BOOT_KEY = 0x1`,
`CMD_W_USE_ROM_SEC_BOOT_KEY = 0x2`, `CMD_C_ROM_SEC_BOOT_KEY = 0x100`,
`CMD_R_USE_ROM_SEC_BOOT_KEY = 0x101`, `CMD_R_BAN_ROM_SEC_BOOT_KEY = 0x102`,
`CMD_W_OTP_SW_BLOCK = 0x1003`; `RV_OTP_CHECK_KEY_CMP_FAIL = 0x30213`,
`RV_OTP_CHECK_KEY_NOT_FUSED = 0x30214`, `RV_OTP_PARAM_INVALID_KEY_LEN =
0x85001`. `cm_otp_read_use_rom_sec_boot_key(uint64_t *output)` returns the
use-key bit in `x2`.

**Important risk this reveals:** `platform/exynos9830/security/otp_v20.c`
implements `cm_otp_read_use_rom_sec_boot_key()` as `r1 = CMD_R_USE_ROM_SEC_BOOT_KEY
(0x101)`, `r2 = 0`, then `*output = r2` — so `x2` is literally the
USE_ROM_SEC_BOOT_KEY bit. Our live `otp-fingerprint` reported `x2 = 1` for
`0x101` (and `0x102` BAN = `0`). That means Samsung's KEY2 use-key bit is
**already set** on this booted retail unit: KEY2 is almost certainly already
programmed and active (either at the factory or by LK's own
`make_security_decisions` auto-provision path on first boot). A one-way OTP
cannot be overwritten with our key — so a custom KEY2 `0x1` program on this
phone is unlikely to work and risks bricking it.

**Update (2026-12-26, `otp-key2-probe`):** that "only remaining hope" is now
confirmed. A35 EL3 does have a *second* blank key bank: `0x114` (check),
`0x115` (read USE), `0x116` (read BAN) are implemented on our ZJ2 EL3, and
live readback gave **`0x115=0`, `0x116=0`** (bank 2 not enabled, not banned),
while bank 1 `0x101=1` is Samsung's. Dec-2026 BL `A356EXXSDEZL1` adds
`0x18`/`0x116` = `BAN_ROM_SEC_BOOT_KEY2`, confirming the bank-2 naming.
`0x1`/`0x2` (our `--flash` path) targets bank 1 and is a dead end; `0x16`/`0x17`
targets bank 2 — but an `0x16`/`0x17` attempt hard-bricked a sibling s5e8835
M35. See `docs/A35_BOOTLOADER_UNLOCK.md`.

### Hardware result (`tools/a35_dump_security.py --port COMx`, 2026-12-26)

Read-only EL1 dump in Download Mode returned 6/7 frames (last PARAM frame
dropped by usbser), all **zero**:

```
decision flags 0xf4caa620..0xf4caa638: 0 x 4
use-key flag   0xf4caaf50..0xf4caaf60: 0 x 2
```

So Download Mode does **not** run (or does not preserve) the normal-boot
`make_security_decisions` flag path — these BSS flags cannot tell us whether
KEY2 is fused. No OTP write, no SMC, no flash; payload ends in `b spin`
(reboot into Download Mode afterwards).

**Still unobservable safely:** whether KEY2 is already programmed on a
particular retail unit (the `0x100` check with synthetic keys crashed EL3 on
this hardware), EL3's charge-pump validation order, and BL0's acceptance of
the re-signed chain. Those need either a BootROM/EL3 dump or one sacrificial
`--observable` run.

Related: `docs/A35_KEY2_ABI.md`, `docs/A35_OTP_READ_FINGERPRINT.md`,
`docs/A35_SECLOG_DIAGNOSTICS.md`, `docs/A35_EUB_SOFTWARE_SWITCH.md`.
