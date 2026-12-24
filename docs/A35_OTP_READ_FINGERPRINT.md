# A35 read-only OTP selector fingerprint (2026-12-24)

Static classification of all 58 `0xC2001014` (`SMC_OTP_CONTROL`) builders in
A35 LK (`docs/A35_OTP_ABI_LOCATIONS.md`) shows which selectors LK calls with
`x2=x3=0` (zero argument / no DRAM pointer passed to EL3). Only those are used
in the safe fingerprint; `0x1003` (`OTP_SW_BLOCK` enable) and every selector
that passes a DRAM pointer in `x2` are **excluded**.

| Selector | A35 LK call site | x2 / x3 | Class |
|---|---|---|---|
| `0x15` | `0xf481a8e8` | 0 / 0 | read/status |
| `0x1f` | `0xf481af54` | 0 / 0 | read/status |
| `0x100` | `0xf48197b8` | 0 / 0 | read/status |
| `0x101` | `0xf481999c` | 0 / 0 | read/status |
| `0x102` | `0xf48198ec` | 0 / 0 | read/status |
| `0x105` | `0xf481a688` | 0 / 0 | read/status |
| `0x106` | `0xf4819db0` | 0 / 0 | read/status |
| `0x108` | `0xf4819e6c` / `0xf4819f50` | 0 / 0 | read/status |
| `0x109` | `0xf481a0d4` | 0 / 0 | read/status |
| `0x10d` | `0xf481ab00` | 0 / 0 | read/status |
| `0x10e` | `0xf481ac80` | 0 / 0 | read/status |
| `0x10f` | `0xf481ad3c` | 0 / 0 | read/status |
| `0x110` | `0xf481aea0` | 0 / 0 | read/status |
| `0x112` | `0xf4819b00` | 0 / 0 | read/status |
| `0x113` | `0xf481a998` | 0 / 0 | read/status |
| `0x114` | `0xf481abb4` | 0 / 0 | read/status |
| `0x11d` | `0xf481b004` | 0 / 0 | read/status |
| `0xf0000` | `0xf481b0b8` | 0 / 0 | read/status |

`0x16` (`OTP_WRITE_KEY2`) and `0x17` (`OTP_USE_KEY2`) are **never called**:
they are the irreversible fuse and cannot be probed on the working phone.
`0x1003` (`OTP_SW_BLOCK` enable, wrapper `0xf48193d0`) is also excluded.

## Tooling

- `payloads.otp_read_payload(OTP_READ_SELECTORS)` calls each selector with
  `x0=0xc2001014, w1=selector, x2=0, x3=0` and streams `"OTPFPRNT!"` + 4
  u64 frames `(x0, x1, x2, x3)` per selector (73 frames total). No DRAM
  pointer is passed to EL3.
- `tools/emu_otp_fingerprint.py` -> **PASS** (73/73 frames, 18 SMCs with
  `x2=x3=0`).
- `a35_exec.py otp-fingerprint [--resume]` parses and prints the table.

This gives the maximum safe live visibility into EL3's OTP/rollback/lock
state without risking the KEY2 fuse. It cannot reveal EL3's `0x16`/`0x17`
validation order or charge-pump behaviour (EL3 code is not in the OTA), so
the fuse remains forbidden on the working phone.
