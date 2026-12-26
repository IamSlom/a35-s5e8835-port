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
