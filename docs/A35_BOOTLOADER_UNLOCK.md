# Bootloader unlock on A35 (`A356EXXUBEZJ2`) — what is actually possible

The goal here is **bootloader unlock**, not fusing our own key. This document
records static proof of why Samsung's One UI 8/9 build cannot be unlocked via
the OEM toggle, and the new Dec-2026 evidence that a **second OTP secure-boot
key bank** exists on Exynos 1380.

## 1. OEM unlock is compiled out of this bootloader

Disassembly of `firmware/sboot.bin` (= `BL_A356EXXUBEZJ2.../sboot.bin.lz4`,
LK base `0xf4800000`, LK slice at file offset `0xf1000`):

- Kernel cmdline builder at `0xf487e994` loads
  `"androidboot.other.locked=%d"` (`0xf4977ad5`) with **`mov w1, #1`**
  (`0xf487e99c`) — unconditionally `locked=1`.
- Strings `"OEM LOCK : %s"`, `"[OEM]"`, `"Unlock bootloader"`, `"Unlock device"`
  do not exist anywhere in the 8 MiB LK image. There is no Download Mode OEM
  unlock handler.
- `get_oem_unlock_val()` at `0xf4889678` **still exists**: it looks up the
  `"PERSISTENT"` partition (`0xf4971e0c`), verifies its 32-byte SHA-256 digest
  header, computes the last 0x200-byte block, and returns its final byte
  (`[sp, #0x1ff]`), i.e. Android's `PersistentDataBlockService` OEM-unlock flag.
  **It has zero `BL` callers** — dead code left behind when
  `CONFIG_OEM_LOCK` was disabled.
- `A356EXXSDEZL1` (Dec-2026, bit 13) still hardcodes
  `androidboot.other.locked=1` at `0xf487ecfc`. Samsung did not restore it.
- Downgrade to One UI 7 (where the toggle existed) is blocked by anti-rollback:
  this phone is on bootloader bit **11**, and One UI 7 builds for SM-A356E are
  bit **7/8** (`firmwareindex.com` build history). Odin rejects with
  `SW REV CHECK FAIL`.

**Consequence:** writing the `PERSISTENT` unlock byte from Download Mode would
not unlock the bootloader. Even patching `locked=1` → `locked=0` in LK RAM is
lost on the next normal boot, because BL0 verifies `sboot.bin` against the
fused secure-boot key before LK runs. A persistent unlock requires either a
custom key in the fused bank or a BL0/EL3 secure-boot bypass.

## 2. New evidence: a second OTP key bank (`ROM_SEC_BOOT_KEY2`)

Free public Dec-2026 bootloader `BL_A356EXXSDEZL1` (8.57 MB, downloaded from
Samsung FUS with `samloader download -m SM-A356E -r XTC -s bl`) adds **two new
`0xc2001014` SMC wrappers** compared with our Oct-2026 `A356EXXUBEZJ2`:

| wrapper | string in ZL1 LK |
|---|---|
| `0xf4819ad4`, `w1=0x18` | `[OTP] BAN_ROM_SEC_BOOT_KEY2 program start` |
| `0xf4819b84`, `w1=0x116` | `[OTP] BAN_ROM_SEC_BOOT_KEY2 read start` |

Public `otp_v20.h` (Samsung leak) ends at `CMD_W_ENABLE_MODEL_ID = 0x15` /
`CMD_R_ENABLE_MODEL_ID = 0x114`. A35 ZL1 extends the enum with a second
secure-boot key bank:

```
0x16  W_ROM_SEC_BOOT_KEY2        (inferred)
0x17  W_USE_ROM_SEC_BOOT_KEY2    (inferred)
0x18  W_BAN_ROM_SEC_BOOT_KEY2    CONFIRMED in ZL1 LK
0x114 C_ROM_SEC_BOOT_KEY2        (inferred; our live 0x114 zero-arg check returned same error as 0x100)
0x115 R_USE_ROM_SEC_BOOT_KEY2    (inferred)
0x116 R_BAN_ROM_SEC_BOOT_KEY2    CONFIRMED in ZL1 LK
```

This lines up with **CVE-2026-21204 / SVE-2026-4872** (patched in SMR
Dec-2026 Release 1): *"Improper privilege management in Bootloader prior to
SMR Dec-2026 Release 1 allows physical privileged attackers to bypass secure
boot."* Samsung's fix adds the ban control for the second key bank.

### Read-only live probe

New action `tools/a35_exec.py --port COM5 otp-key2-probe` calls the six
read-class selectors `(0x100, 0x101, 0x102, 0x114, 0x115, 0x116)` with
`x2=x3=0`, no DRAM pointer, no OTP writes:

```
python tools\a35_exec.py --port COM5 otp-key2-probe
```

- `x2=0` on `0x115` (read USE of bank 2) means bank 2 is **not enabled** —
  the custom-key fuse path on bank 2 may be viable.
- `x2=1` means bank 2 is already active too (like bank 1's `0x101=1`).
- Error codes on `0x115`/`0x116` mean those selectors are not implemented in
  the older ZJ2 EL3.

The payload ends in `b spin`, so reboot into Download Mode after running it.

## 3. Honest summary

- Conventional OEM unlock: **impossible in software on this BL bit** — stripped
  from LK, downgrade blocked by anti-rollback.
- Custom key in bank 1 (`0x1`/`0x2`): **already fused** (`0x101=1`).
- Custom key in bank 2 (`0x16`/`0x17`): **newly discovered possibility**,
  pending the read-only `otp-key2-probe` result and EL3 command support on ZJ2.
- CVE-2026-21204 secure-boot bypass: real, affects this exact build, no public
  PoC; the ZL1 diff now identifies `BAN_ROM_SEC_BOOT_KEY2` as part of the fix.

See also: `docs/A35_OTHER_EXPLOITS.md`, `docs/A35_KEY2_ABI.md`,
`docs/A35_ODIN_INFO.md`.
