# A35 secure-world log channel (root-only, read-only)

Samsung's published s5e8835 kernel includes `drivers/soc/samsung/exynos-seclog.c`
(`Mesa-Labs-Archive/android_kernel_samsung_s5e8835`, branch `sep-15/stock`).
It registers a reserved memory buffer with EL3/LDFW via
`exynos_smc(SMC_CMD_SEC_LOG_INFO, phys_addr, size, hwirq)` and prints
secure-world log messages into the normal kernel log:

```
[SECLOG C<cpu>] [<sec>.<usec>] <secure-world message>
[SECLOG Error C<cpu>] Sec_log is full!!
```

Debugfs also exposes `/sys/kernel/debug/seclog/seclog_debug` (bool, 0600).

## What this gives us

- On a **rooted A35** (Magisk / KernelSU), `dmesg | grep SECLOG` is a
  read-only window into EL3/LDFW diagnostic messages without disassembling the
  phone or using EUB/test points.
- Useful as **extra telemetry on a sacrificial `--observable` run**: alongside
  the `0xe0003000` status mailbox, OTP read selectors and partition hashes,
  capture `dmesg` before/after the run to see whether EL3 logged the KEY2 SMC
  (`0x1`/`0x2`), a validation error, or a charge-pump failure.

## Limits

- It does **not** expose BL0/EL3 ROM code, and it is of no use until a fuse SMC
  is actually issued — so it cannot observe EL3 on the working phone, where we
  never call `0x1`/`0x2`.
- The kernel has no root-readable OTP/eFuse sysfs for KEY2 status
  (`drivers/soc/samsung` and `drivers/misc/samsung` contain no OTP driver), so
  "is the KEY2 slot blank on retail units?" cannot be answered from Android.
- Whether A35's EL3 emits messages for OTP SMCs is unverified; secure logs may
  be sparse or disabled in production builds.

## Procedure for a sacrificial run

1. Root the sacrificial device and have `dmesg -w | grep -i seclog` logging to
   a host file over `adb` before starting.
2. Run `python tools\flash_images.py --flash --irreversible --confirm FUSE-A35
   --observable ...` from Download Mode.
3. After it re-enters Download Mode, read the mailbox
   (`a35_exec.py read 0xe0003000 0x20`), `otp-fingerprint`, and `text-dev-probe`,
   and correlate with the captured `seclog` lines and BL0 screen state.

Related: `docs/A35_VIRTUAL_SESSION.md` (observable payload),
`docs/A35_OTP_READ_FINGERPRINT.md` (read-only OTP baseline),
`docs/A35_SECURE_IMAGES_RE.md` (why EL3/BL0 code is not in the OTA).
