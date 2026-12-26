# Galaxy A35 5G (`s5e8835`) Secure Boot KEY2 research

Research port of SVE-2026-3546 / CVE-2026-21155 to the Samsung Galaxy A35 5G
(`SM-A356E`, Exynos 1380, `A356EXXUBEZJ2`, SW REV B / bit 11). This repo is
**standalone**: it contains our own key generator, CodeSigner/AVB signing stack,
download-mode client, payloads, Unicorn models and documentation. It does not
need `SVE-2026-3546-master` to generate keys or sign images.

> **Read this before anything else.** The KEY2 fuse is one-way. A failed fuse,
> or a flash that fails after the fuse, leaves a phone with **no boot, no USB
> and no Download Mode**. The only real `0x16`/`0x17` attempt on this SoC
> (Galaxy M35, `s5e8835`) hard-bricked. **No fuse, OTP write or re-signed-image
> flash has been performed on the working A35 used for this research.** All
> hardware commands documented below are read-only.

## What we established

| Finding | Evidence |
|---|---|
| A35 EL3 OTP has **two** secure-boot key banks | Dec-2026 BL `A356EXXSDEZL1` adds `BAN_ROM_SEC_BOOT_KEY2` (`0x18`/`0x116`); `xcracker000/CVE-2024-56426` publishes the bank-1/bank-2 selector table |
| **Bank 1** (`0x1`/`0x2`/`0x100`/`0x101`) is Samsung's and **already fused** on retail units | live `0x101 = 1`, LK's `make_security_decisions` auto-provisions it when `MODEL_ID == 0x1d8` |
| **Bank 2** (`0x16`/`0x17`/`0x114`/`0x115`) is **blank and unfused** on our phone | live `0x115 = 0`, `0x116 = 0`; `0x114` with our `0xA0` `otp_data` returned `0x30214` (`RV_OTP_CHECK_KEY_NOT_FUSED`) |
| Our `otp_data` layout and CRC match upstream | `0xA0` bytes, `key_len=0x20` at `+0x80`, `crc32(key)` at `+0x84` (`0x8C53BDC3` for the demo key) |
| BL0 derives the HMAC key from the fuse at runtime | `Key = signedData XOR OTP_key` (Frédéric Basse, Exynos iROM emulation); fresh keys work, a fuse/image keyset mismatch bricks (upstream issue #20) |
| Samsung's OEM unlock toggle is compiled out on One UI 8/9 | `androidboot.other.locked=1` hardcoded in LK, `get_oem_unlock_val` has zero callers, `PERSISTENT` flag = 0, downgrade blocked by SW REV |
| OTP controller is EL3-only / managed in LDFW | Halal-beef's Exynos OTP controller wiki; MMIO `0x10000100`, SMC `0xC2001014` serviced by encrypted `tzsw.img`/`ldfw.img` |

Read `docs/A35_BOOTLOADER_UNLOCK.md`, `docs/A35_M35_BRICK_ANALYSIS.md` and
`docs/A35_OTP_CONTROLLER_WIKI.md` for the full reasoning.

## Requirements

- Python 3.12, Windows (PowerShell) or Linux
- `python -m pip install -r requirements.txt`
- WinUSB driver for Download Mode (`04e8:685d`): `tools\zadig.exe` or
  `tools\a35-winusb.inf`; see `docs/WINDOWS_TRANSPORT.md`
- Stock `A356EXXUBEZJ2` BL tar.md5 and `A35X_EUR_OPEN.pit` (not redistributed here)

```powershell
git clone https://github.com/IamSlom/a35-s5e8835-port.git
cd a35-port
python -m pip install -r requirements.txt
```

## 1. Place the stock firmware

```powershell
New-Item -ItemType Directory -Force work, firmware\csc | Out-Null
Copy-Item path\to\BL_A356EXXUBEZJ2_*.tar.md5 work\BL_stock.tar.md5
Copy-Item path\to\A35X_EUR_OPEN.pit firmware\csc\A35X_EUR_OPEN.pit
```

`firmware/`, `work/`, `keys-local/`, `keys-test/`, `keys-demo/` are gitignored.

## 2. Generate your own keys (standalone)

```powershell
python tools\keygen.py keys-local
python tools\key2.py keys-local
```

`tools/keygen.py` writes `hmac.bin` (32 B), `4/st1.pem`, `4/st2r.pem`,
`4/st2t.pem` (P-384), `avb.pem` (RSA-4096) and `avb.pubkey`. Keep the directory
private; PEM files are unencrypted. Add `--force` to replace an existing set.

`tools/key2.py` prints the 32-byte **fuse value** (not raw `hmac.bin`):

```
st1_hmac = HMAC-SHA512(hmac.bin, st1_pub_blob[:136])[:32]
fuse_key = st1_hmac XOR hmac.bin
```

This matches `henr1kas/Exynos:get_efuse_data(4, keys_dir)` and the demo key in
upstream `loader/payload.c` byte-for-byte.

## 3. Re-sign the bootloader (our signing tool)

`tools/sign_bl.py` uses the standalone `signer/` CodeSigner v5 + AVB
implementation and `signer/s5e8835.json`. It is offline only.

```powershell
python tools\sign_bl.py --keys keys-local `
    work\BL_stock.tar.md5 firmware\csc\A35X_EUR_OPEN.pit
python tools\sign_bl.py --check work\BL_stock_RESIGNED.tar.md5 --keys keys-local
```

Expect `"ok": true` and a single consistent `key_index` across all images. It
signs every BL image, countersigns the PIT with your REE ST2 key and writes
`work\BL_stock_RESIGNED.tar.md5` and
`firmware\csc\A35X_EUR_OPEN_RESIGNED.pit`. Add `--force` to overwrite outputs.
Without `--keys`, `--check` verifies the stock signature chain.

**Never flash a re-signed BL on an unfused phone** — it will not boot.

Optional: re-sign AP/CP/CSC with the same keys using our Rust tool
(`android-resigner/README.md`):

```powershell
cargo +stable-x86_64-pc-windows-gnu build --release --manifest-path android-resigner\Cargo.toml
android-resigner\target\release\android-resigner.exe --soc s5e8835 `
    odin\AP_A356EXXUBEZJ2_*.tar.md5 odin\CP_A356EXXUBEZJ2_*.tar.md5 `
    odin\CSC_*_A356EOJM*.tar.md5 `
    --bl work\BL_stock_RESIGNED.tar.md5 --keys keys-local `
    -o work\AP_RESIGNED.tar.md5 --force
```

## 4. Offline verification

```powershell
python tools\flash_image_plan.py --keys keys-local `
    --bl work\BL_stock_RESIGNED.tar.md5 `
    --pit firmware\csc\A35X_EUR_OPEN.pit `
    --out-bundle work\flash_bundle.bin --out-ops work\flash_ops.bin
python tools\preflight.py --keys keys-local `
    --bl work\BL_stock_RESIGNED.tar.md5 `
    --pit firmware\csc\A35X_EUR_OPEN.pit
python tools\emu_bl0_verify.py
python tools\emu_bl0_chain_audit.py
python tools\emu_silicon_chain.py
python tools\emu_a35_fuse_matrix.py
```

`emu_bl0_verify.py` and `emu_bl0_chain_audit.py` check our side of the chain
(geometry, CodeSigner v5 signatures, KEY2 HMAC triangle, ARM64 BL0-style HMAC
arithmetic). `emu_silicon_chain.py` runs real BL1/fuse/HMAC ARM64 code against a
mocked two-bank EL3 and BL0. `emu_a35_fuse_matrix.py` runs the 9-case virtual
Download-Mode matrix. All are offline and touch no device.

## 5. Windows USB driver and phone rules

Install the WinUSB driver for `04e8:685d` with Zadig (`tools\zadig.exe`) or
`tools\a35-winusb.inf`, then find the `COMx` port in Device Manager. Odin does
not see this phone; `brokkr-flash` can restore stock (`docs/ODIN_RECOVERY.md`).

Two rules for every hardware run:
- `ODIN`→`LOKE` answers **once per Download Mode boot**. Reboot or use `--resume`.
- Every stage-2 payload ends in `b spin` (DAIF masked), so power-cycle
  (Volume Down + Side ~7 s) into Download Mode before the next run.

## 6. Read-only hardware diagnostics

All commands below are safe, reversible and write nothing to OTP or flash.

```powershell
# OTP state (read-only)
python tools\a35_exec.py --port COMx otp-fingerprint
python tools\a35_exec.py --port COMx otp-read-sweep
python tools\a35_exec.py --port COMx otp-key2-probe          # 0x114/0x115/0x116
python tools\a35_exec.py --port COMx otp-key2-check --keys keys-local   # 0x114 CHECK with our otp_data
python tools\a35_exec.py --port COMx sip-key-probe --sel 0x10 # 0xc200101d AVB SMC (state-gated)

# Boot state / liveliness
python tools\a35_exec.py --port COMx live-identity
python tools\a35_exec.py --port COMx unlock-state             # PERSISTENT OEM flag
python tools\a35_exec.py --port COMx bl0-info                 # BL1 BSS / partition table
python tools\a35_exec.py --port COMx text-blk-probe
python tools\a35_exec.py --port COMx text-dev-probe

# Live fail-closed preflight and staged-payload self-test
python tools\flash_images.py --preflight --port COMx --keys keys-local `
    --bl work\BL_stock_RESIGNED.tar.md5 --pit firmware\csc\A35X_EUR_OPEN.pit
python tools\flash_images.py --stage-verify --port COMx --keys keys-local `
    --bl work\BL_stock_RESIGNED.tar.md5 --pit firmware\csc\A35X_EUR_OPEN.pit
python tools\flash_images.py --selftest --bank2 --port COMx --keys keys-local `
    --bl work\BL_stock_RESIGNED.tar.md5 --pit firmware\csc\A35X_EUR_OPEN.pit
```

`--selftest` stages the exact (bank 1 or `--bank2`) fuse writer with the fuse
`smc #0` instructions patched to `movn x0,#0` and a corrupted `otp_data` CRC:
no SMC, no flash, no fuse. For `--bank2`, the three read-only guard SMCs
(`0x114`/`0x115`/`0x116`) are branched over in selftest so the two fuse SMC
status frames can be validated; the guard itself is active in `--flash`.
Hardware-verified on `A356EXXUBEZJ2`: `smc_0x1_disabled=0xffffffffffffffff`,
`SELFTEST OK`, 0 writes, 0 fuse.
Add `--bank2` to `--preflight` to also verify bank 2 is still blank
(`0x114 = 0x30214`, `0x115 = 0`, `0x116 = 0`).

## 7. Armed fuse + flash — sacrificial device only

**Do not run this on your working phone.** Bank 2 is the only viable target;
bank 1 (`0x1`/`0x2`, default without `--bank2`) is Samsung's fused key.

```powershell
python tools\flash_images.py --flash --bank2 --irreversible `
    --confirm FUSE-A35-BANK2 --port COMx --keys keys-local `
    --bl work\BL_stock_RESIGNED.tar.md5 `
    --pit firmware\csc\A35X_EUR_OPEN.pit [--observable]
```

`--bank2` uses `w1=0x16` (program) and `w1=0x17` (enable) with an **in-payload
read-only guard** (`0x114` CHECK must return `0x30214` NOT_FUSED, `0x115` USE=0,
`0x116` BAN=0) that aborts before the first write SMC if bank 2 is not blank.
It requires the separate `--confirm FUSE-A35-BANK2` token; without all three of
`--irreversible`, the matching `--confirm`, and `--port`, the tool exits before
any USB traffic. In one session it then re-enables the MMU and flashes all 12
re-signed BL images with read-back verification (`40/40` frames).

`--observable` writes progress/status to `0xe0003000` and warm-resets back into
Download Mode instead of spinning, so a sacrificial run can be diagnosed:

```powershell
python tools\a35_exec.py --port COMx read 0xe0003000 0x20
python tools\a35_exec.py --port COMx otp-key2-probe
```

Mailbox codes: `0x1` = program SMC attempted, `0x2` = enable SMC attempted,
`0x600d` = all 12 images flashed and verified, `0xdead` = aborted (`+0x8` =
program SMC error, `+0x10` = enable SMC error or flash
`(op<<32)|reason`). Modelled by `tools\emu_observable_reset.py`.

## 8. After the fuse — flash re-signed BL/AP and reboot

A successful `--flash --bank2` already flashes and verifies all 12 re-signed BL
images in the same session. Reboot normally; from now on **every** bootloader
and Android image must be signed with the same keyset. Stock Samsung firmware
will be rejected.

If you only fused (or the flash aborted), re-enter Download Mode and flash the
re-signed packages with **[Gabriel2392/brokkr-flash](https://github.com/Gabriel2392/brokkr-flash)**
— **Odin does not detect this phone** (CDC `04e8:685d`, see
`docs/WINDOWS_TRANSPORT.md` and `docs/ODIN_RECOVERY.md`):

| Slot | File |
|---|---|
| BL | `work\BL_stock_RESIGNED.tar.md5` (or the matching build re-signed with `tools/sign_bl.py`) |
| AP | `work\AP_RESIGNED.tar.md5` from `android-resigner` with the **same** keyset |
| CP | stock CP from the same firmware package |
| CSC | `HOME_CSC_*` to keep data (plain `CSC_*` wipes) |

With Brokkr-flash: load BL, AP, CP and HOME_CSC, leave `Re-Partition` unchecked
unless you are flashing `A35X_EUR_OPEN_RESIGNED.pit`, press `Start`, wait for
`PASS!`, then reboot. If the phone shows `download failed detected: UL_KEYS`,
flash the re-signed BL again (and the re-signed PIT if needed), then reboot.

Notes:
- Keep `keys-local/` backed up offline. Losing the keys after the one-way fuse
  means the phone can never boot again.
- Every future Samsung update must first be re-signed with `tools/sign_bl.py`
  and `android-resigner` using that same keyset (same version / SW REV or newer).
- Once your own key is active, the bootloader is permanently locked to *your*
  chain — custom recovery, root and GSIs are possible by signing your own
  boot/AP images; stock Samsung binaries are no longer accepted (upstream issue
  #24 describes the same end state).

## Tool index

| Path | Purpose |
|---|---|
| `tools/keygen.py`, `tools/key2.py` | standalone key generation; derived KEY2 fuse value |
| `tools/sign_bl.py`, `signer/`, `signer/s5e8835.json` | CodeSigner v5 + AVB BL/PIT signing and verification |
| `android-resigner/` | Rust AP/CP/CSC re-signer (`s5e8835`) |
| `tools/a35_exec.py`, `tools/payloads.py`, `tools/offsets.py` | Download Mode EL1 client, payloads, resolved addresses |
| `tools/flash_image_plan.py`, `tools/preflight.py`, `tools/flash_images.py` | offline planner, fail-closed preflight, staging/armed runner |
| `tools/emu_*.py` | Unicorn models, virtual sessions, fail-closed negative tests |
| `profile/a35-s5e8835.json` | resolved LK addresses with evidence |
| `docs/` | index in `docs/README.md` |

Start with `docs/A35_BOOTLOADER_UNLOCK.md`,
`docs/A35_KEY2_ABI.md`, `docs/A35_M35_BRICK_ANALYSIS.md`,
`docs/A35_BL1_RE.md`, `docs/A35_OTP_CONTROLLER_WIKI.md` and
`docs/WINDOWS_TRANSPORT.md`.

## Credits

- [Gabriel2392/SVE-2026-3546](https://github.com/Gabriel2392/SVE-2026-3546) —
  SVE-2026-3546 / CVE-2026-21155 PoC and key derivation
- [bitiza/m356b-key2-research](https://github.com/bitiza/m356b-key2-research) —
  M35 (`s5e8835`) fuse attempt and retrospective
- [yuki493/s5e8835-sboot-probe](https://github.com/yuki493/s5e8835-sboot-probe) —
  static s5e8835 LK resolver study
