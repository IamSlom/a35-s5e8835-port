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

**Independent public confirmation:** `xcracker000/CVE-2024-56426` (Exynos9830
BootROM exploit, SM-G985F) publishes the exact Samsung OTP key-bank table:

| Key 1 | value | Key 2 | value |
|---|---|---|---|
| `CMD_W_ROM_SEC_BOOT_KEY1` | `0x001` | `CMD_W_ROM_SEC_BOOT_KEY2` | `0x016` |
| `CMD_W_USE_ROM_SEC_BOOT_KEY1` | `0x002` | `CMD_W_USE_ROM_SEC_BOOT_KEY2` | `0x017` |
| `CMD_C_ROM_SEC_BOOT_KEY1` | `0x100` | `CMD_C_ROM_SEC_BOOT_KEY2` | `0x114` |
| `CMD_R_USE_ROM_SEC_BOOT_KEY1` | `0x101` | `CMD_R_USE_ROM_SEC_BOOT_KEY2` | `0x115` |

plus `0x18`/`0x116` for BAN_KEY2 confirmed in A35 ZL1. Every inferred bank-2
selector matches. Their flow also patches LK's SMC IDs to key-2 and embeds the
32-byte eFuse key in `sboot.bin` — on A35 our Download Mode payload calls
`0x16`/`0x17` directly, so no LK SMC patch is needed for the fuse itself.

### One UI 8.5 (`A356EXXSBDZH1`, bit 11) comparison
Same bootloader bit B (11) as `A356EXXUBEZJ2`, so downgrade is permitted.
LK diff: 1.73 MB changed bytes, but **identical** OEM-unlock and OTP posture —
no `"OEM LOCK"`, `androidboot.other.locked=1` hardcoded (`0xf487e678`,
`mov w1,#1`), `get_oem_unlock_val` dead code, and the same SMC selector set.
Downgrading to 8.5 changes nothing about bank 2 or OEM unlock.

### Read-only live probe — RESULT (2026-12-26)

`tools/a35_exec.py --port COM5 otp-key2-probe` calls the six read-class
selectors `(0x100, 0x101, 0x102, 0x114, 0x115, 0x116)` with `x2=x3=0`, no DRAM
pointer, no OTP writes:

```
[key2] sel=0x00100 x0=0x3023a x1=0x3040 x2=0x0 x3=0x0   # bank1 CHECK (needs otp_data ptr)
[key2] sel=0x00101 x0=0x0     x1=0x0    x2=0x1 x3=0x0   # bank1 USE = 1 (Samsung key fused)
[key2] sel=0x00102 x0=0x3020e x1=0x3000 x2=0x0 x3=0x0   # bank1 BAN read
[key2] sel=0x00114 x0=0x3023a x1=0x3000 x2=0x0 x3=0x0   # bank2 CHECK (implemented!)
[key2] sel=0x00115 x0=0x0     x1=0x0    x2=0x0 x3=0x0   # bank2 USE = 0 (NOT enabled)
[key2] sel=0x00116 x0=0x0     x1=0x0    x2=0x0 x3=0x0   # bank2 BAN = 0 (NOT banned)
```

This is decisive:

1. **Bank 2 exists and is implemented on our ZJ2 EL3** — `0x114`, `0x115`,
   `0x116` all return valid responses (not "unknown selector").
2. **Bank 2 is blank**: USE=0, BAN=0. So the earlier "KEY2 is already fused,
   <10% chance" conclusion applied only to **bank 1** (`0x1`/`0x2`), which
   `flash_images.py --flash` targets. Bank 1 is Samsung's and cannot be reused.
3. The correct bank-2 program/enable SMCs (`0x16` / `0x17`) are already
   implemented in `tools/payloads.py::fuse_smc_sequence()` and modelled in
   `tools/emu_fuse_flash.py` / `tools/emu_otp_abi.py`.

### Read-only bank-2 CHECK with our `otp_data` — RESULT (2026-12-26)

`tools/a35_exec.py --port COM5 otp-key2-check` stages the exact 0xA0-byte
`otp_data` (derived `fuse_key`, `key_len=0x20`, `CRC32`) at `0xE0002000` and
issues only `SMC(0xC2001014, x1=0x114, x2=0xE0002000, x3=0)`:

```
[key2chk] derived fuse_key=a4523c178df166e3... crc32=0xf11d4c2b
[key2chk] sel=0x114 x0=0x30214 x1=0x3040 x2=0x0 x3=0x0
[key2chk] RV_OTP_CHECK_KEY_NOT_FUSED (bank 2 blank - expected)
```

`0x30214` is Samsung's documented `RV_OTP_CHECK_KEY_NOT_FUSED`. This confirms
**both** that bank 2 is unfused **and** that EL3 accepts our exact `otp_data`
layout for bank 2 (no crash, unlike bank 1's `0x100` with a synthetic key).
The fuse-write ABI is therefore as validated as possible without spending the
fuse — the remaining unknown is BL0's behaviour after `0x16`/`0x17`.

### Full read-class OTP sweep (`otp-read-sweep`, 0x100..0x11F)

32 zero-arg selectors, 129 frames, nothing written. `0x115` / `0x116` are
the **last implemented** selectors (`0x117..0x11c` return `0x3020e x1=0x3000`,
`0x11e`/`0x11f` return `0x3020e x1=0x1ca0` — unsupported). So there are no
hidden bank-2 read commands past `0x116`, exactly matching the Dec-2026 BL's
`BAN_ROM_SEC_BOOT_KEY2` read at `0x116`. Bank-2 read state is stable:
`USE=0`, `BAN=0`, `CHECK=0x30214` (NOT_FUSED).

### EL1 `0xc200101d` AVB SMC probe (safe, no crash)
`tools/a35_exec.py --port COM5 sip-key-probe --sel <id>` calls Samsung's
`0xc200101d` CM/AVB SMC with `harx.bin`'s register shape and a zeroed 0xC0
physical buffer. From EL1 Download Mode:
- `w1=7` (harx.bin's key-getter): `x0=0x51012`, no crash
- `w1=0x10` (LK's read AVB pubkey): `x0=0x51019`, no crash

Both are state-gated to normal boot; neither leaks key material. LK's strings
mark `w1=5` (erase public_key), `9` (block AVB commands), and
`3/4/0xa/0xb/0x11/0x12` (setters) — **never call those**.

### Demo-keyset signed BL prepared locally
`keys-demo/` (gitignored copy of upstream `signer/keys`) used with
`tools/sign_bl.py work/demo/BL_stock.tar.md5 firmware/csc/A35X_EUR_OPEN.pit
--keys keys-demo --soc s5e8835 --rollback 11 --force` →
`work/demo/BL_stock_RESIGNED.tar.md5` (`--check ok: true`, all 12 images),
`fld.bin` ST1 HMAC matches demo `hmac.bin`, corresponding bank-2 fuse value
`43c88ab6aa5835c00372ea3515478b0655854b6938c9826102e33139d515b612`
(`crc32=0x8C53BDC3`). This is the keyset our silicon-like model says BL0 would
accept, generated via our standalone tooling with no SVE-folder dependency.
Hardware read-only confirmation with that exact keyset:
`otp-key2-check --keys keys-demo` → `fuse_key=43c88ab6aa5835c0...`,
`crc32=0x8c53bdc3`, `0x114` → **`0x30214` (NOT_FUSED)**.
**Correction (2026-12-26, Frédéric Basse's Exynos iROM derivation):** BL0
computes `Key = signedData XOR OTP_key` at runtime, so **freshly generated keys
work just as well as the demo keys**; a fuse/image keyset mismatch is the real
brick mechanism (SVE issue #20), not key freshness. See `A35_BL1_RE.md`.

### Hard-warning precedent (same SoC)

`m356b-key2-research-master/docs/M35_FUSE_ATTEMPT_1.md` records a real
`0x16`/`0x17` + re-signed `fld.bin` run on a Galaxy M35 5G (also Exynos 1380,
`s5e8835`): the device **hard-bricked** — no power, no USB, no Download Mode.
Fusing bank 2 is one-way and may override or disable the bank-1 trust chain.
**Do not run `0x16`/`0x17` on the working phone.** Our offline BL0 chain audit
(`docs/A35_BL0_DRYRUN.md`, 7/7 PASS) verifies our own side of the signing, but
cannot prove BL0's behaviour once bank 2 is enabled.

The payload ends in `b spin`, so reboot into Download Mode after running it.

## 3. Honest summary

- Conventional OEM unlock: **impossible in software on this BL bit** — stripped
  from LK, downgrade blocked by anti-rollback.
- Custom key in bank 1 (`0x1`/`0x2`): **already fused** (`0x101=1`) — dead end.
- Custom key in bank 2 (`0x16`/`0x17`): **blank and live on this phone**
  (`0x115=0`, `0x116=0`) — the only realistic path to a custom-bootable
  bootloader, but **irreversible and proven to hard-brick a sibling s5e8835
  device**. Needs a sacrificial device or informed explicit authorization.
- CVE-2026-21204 secure-boot bypass: real, affects this exact build, no public
  PoC; the ZL1 diff identifies `BAN_ROM_SEC_BOOT_KEY2` as part of the fix.

See also: `docs/A35_OTHER_EXPLOITS.md`, `docs/A35_KEY2_ABI.md`,
`docs/A35_ODIN_INFO.md`.
