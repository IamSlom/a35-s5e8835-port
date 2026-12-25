# SVE-2026-3546 / CVE-2026-21155 — Galaxy A35 5G (`s5e8835`) research port

Download-mode research port of the public SVE-2026-3546 proof of concept to the
Galaxy A35 5G, plus our own standalone key generator and bootloader signing
tool for `s5e8835` (`A356EXXUBEZJ2`). Everything needed to generate keys,
re-sign a BL package, verify the plan, and run the read-only or armed payloads
lives in this repo.

**Safety:** the KEY2 fuse is one-way and there is no documented recovery path
(EUB/test points) for the A35. A failed fuse, or a flash that fails after the
fuse, leaves a phone with no boot, no USB and no Download Mode. All commands
below are offline or reversible except the final `--flash`, which refuses to
run without `--irreversible --confirm FUSE-A35 --port` on an expendable device.
No fuse, no OTP write and no re-signed-image flash was performed on the working
phone during this research. Read `docs/KEY2_STATUS.md` first.

---

## Step 0 — Clone this repo and install Python packages

```powershell
git clone https://github.com/IamSlom/a35-s5e8835-port.git a35-port
cd a35-port
python -m pip install -r requirements.txt
```

`requirements.txt`: capstone, keystone-engine, cryptography, lz4, pyserial,
pyusb, libusb-package, unicorn, pytest. Python 3.12 on Windows.

Optional (only to re-sign AP/CP/CSC, not needed for the BL fuse path): Rust
GNU toolchain + MinGW-w64 to build our `android-resigner/` (see
`android-resigner/README.md`).

**All commands below are run from the `a35-port` directory.**

## Step 1 — Put your stock BL package and PIT in the local folders

Get the stock `A356EXXUBEZJ2` firmware for your A35 (BL tar.md5 and the
`A35X_EUR_OPEN.pit` from the CSC package) and place them here:

```powershell
New-Item -ItemType Directory -Force work, firmware\csc | Out-Null
Copy-Item path\to\BL_A356EXXUBEZJ2_*.tar.md5 work\BL_stock.tar.md5
Copy-Item path\to\A35X_EUR_OPEN.pit firmware\csc\A35X_EUR_OPEN.pit
```

`firmware/`, `work/` and `keys-local/` are local and gitignored; firmware and
keys are never committed. No firmware is redistributed with this repo.

## Step 2 — Generate your own key set (our tool)

```powershell
python tools\keygen.py keys-local
# key set written to ...\a35-port\keys-local (keep it private)
```

Add `--force` to replace an existing set. No key bytes are printed. It writes:

| File | Role |
|---|---|
| `hmac.bin` (32 B raw) | HMAC secret used in `fld.bin`'s ST1 footer; the 32-byte KEY2 **fuse value** is derived from it (below) |
| `4/st1.pem` (P-384) | ST1 signer; first 136 bytes of its public blob are HMAC'd with KEY2 |
| `4/st2r.pem` (P-384) | REE ST2 signer for BL images and PIT |
| `4/st2t.pem` (P-384) | TEE ST2 signer |
| `avb.pem` (RSA-4096) | AVB private key |
| `avb.pubkey` | AVB public key blob embedded in the images |

The 160-byte (`0xa0`) `otp_data` is what gets fused:
`key[32]` at `+0x00`, 96 zero bytes, `u32 key_len=0x20` at `+0x80`,
`u32 crc32(key)` at `+0x84`, 24 zero bytes. **Do not put raw `hmac.bin` in
`key[32]`.** The actual KEY2 fuse value is derived from the key set
(`tools/key2.py`):

```
st1_hmac = HMAC-SHA512(hmac.bin, st1_pub_blob[:136])[:32]   # fld.bin footer HMAC
fuse_key = st1_hmac XOR hmac.bin                             # otp_data.key[32]
```

This derivation matches both `henr1kas/Exynos:get_efuse_data(4, keys_dir)` and
the hardcoded demo key array in the upstream PoC's `loader/payload.c`
byte-for-byte. All our tools (`sign_bl.py`, `flash_images.py`, `fuse_client.py`,
`preflight.py`) derive it automatically from `--keys`.

Keep `keys-local` private and offline; the PEM files are unencrypted.
`keys-test/` is the ignored local test key set used by the emulators.

## Step 3 — Re-sign the bootloader with our signing tool

`tools/sign_bl.py` is our A35 (`s5e8835`) image signing tool; the CodeSigner/AVB
implementation lives in `signer/` and the A35 profile in
`signer/s5e8835.json`, both in this repo. It is offline only.

```powershell
python tools\sign_bl.py --keys keys-local work\BL_stock.tar.md5 firmware\csc\A35X_EUR_OPEN.pit
# D2: absent
# s5e8835: ...\work\BL_stock_RESIGNED.tar.md5
# ...\firmware\csc\A35X_EUR_OPEN_RESIGNED.pit
```

Add `--force` to overwrite existing `*_RESIGNED` files. It verifies the stock
image set, signs every BL image with your keys, replaces the `Samsung Official`
tag in LK with ` Rakesh Official`, countersigns the PIT with the new REE ST2
key, and writes the outputs next to the inputs (no D2 reboot-screen patch on
A35).

Check the result (expect `"ok": true`):

```powershell
python tools\sign_bl.py --check work\BL_stock_RESIGNED.tar.md5 --keys keys-local
```

Without `--keys`, `--check` verifies the stock signature chain instead. If you
omit `--keys` in sign mode, set `S5E8835_KEYS` or `EXYNOS_KEYS`; there are no
bundled keys.

**Do not flash a re-signed BL on an unfused phone.** It only boots after the
matching KEY2 fuse is written.

### Optional: re-sign AP / CP / CSC with the same keys

Our Rust `android-resigner/` lives in this repo. Build it and sign the big
Android packages with the **same** `keys-local` set:

```powershell
cargo +stable-x86_64-pc-windows-gnu build --release --manifest-path android-resigner\Cargo.toml
android-resigner\target\release\android-resigner.exe --soc s5e8835 `
    odin\AP_A356EXXUBEZJ2_*.tar.md5 `
    odin\CP_A356EXXUBEZJ2_*.tar.md5 `
    odin\CSC_OJM_A356EOJMBEZJ2_*.tar.md5 `
    --bl work\BL_stock_RESIGNED.tar.md5 --keys keys-local `
    -o work\AP_RESIGNED.tar.md5 --force
```

It writes `work\AP_RESIGNED.tar.md5` and updates `vbmeta.img` inside
`work\BL_stock_RESIGNED.tar.md5`. Full details: `android-resigner/README.md`.

## Step 4 — Offline plan and preflight checks

Build the 12-image op table and staged bundle, checking signatures, HMAC
triangle, `otp_data` CRC, bundle size and PIT geometry:

```powershell
python tools\flash_image_plan.py --keys keys-local `
    --bl work\BL_stock_RESIGNED.tar.md5 `
    --pit firmware\csc\A35X_EUR_OPEN.pit `
    --out-bundle work\flash_bundle.bin --out-ops work\flash_ops.bin
```

Every check prints `PASS` or `OK`, ending with
`PLAN OK - offline only, nothing flashed or armed`. Add `--port COMx` to also
compare a live PIT read-only.

Full offline Phase-0 preflight (same gates plus table dry run):

```powershell
python tools\preflight.py --keys keys-local `
    --bl work\BL_stock_RESIGNED.tar.md5 `
    --pit firmware\csc\A35X_EUR_OPEN.pit
```

Expect `PREFLIGHT OK - nothing was written` and `arm word is 0: the SMC cannot be reached`.

Note: `flash_image_plan.py`, `flash_images.py` and `preflight.py` default to
`--keys keys-test`, `--bl work/BL_stock_RESIGNED.tar.md5` and
`--pit firmware/csc/A35X_EUR_OPEN.pit`. Always pass `--keys keys-local` when
working with your own keys.

## Step 5 — Virtual (Unicorn) checks — no phone, no USB

These use the local `work/BL_stock_RESIGNED.tar.md5` and `keys-test/` (the test
key set), so re-sign with `keys-test` first if you replaced that file:

```powershell
python tools\keygen.py keys-test --force
python tools\sign_bl.py --keys keys-test work\BL_stock.tar.md5 firmware\csc\A35X_EUR_OPEN.pit --force
```

Full virtual A35 session (real LK chain + mocked EL3/UFS + BL0 HMAC check):

```powershell
python tools\emu_a35_fuse_matrix.py                 # all 9 cases below in one command
python tools\emu_a35_session.py                     # positive full chain
python tools\emu_a35_session.py --fault bad_crc     # otp_data CRC rejected, 0 writes
python tools\emu_a35_session.py --fault smc1_reject # EL3 rejects 0x1, 0 writes
python tools\emu_a35_session.py --fault smc2_reject # EL3 rejects 0x2, 0 writes
python tools\emu_a35_session.py --fault smc1_nonzero_fused  # error return but KEY2 burned
python tools\emu_a35_session.py --fault write_err   # write #4 fails -> S2ABORT!
python tools\emu_a35_session.py --fault write_err_last     # write #12 fails -> S2ABORT!
python tools\emu_a35_session.py --fault readback_mismatch  # verify mismatch -> S2ABORT!
python tools\emu_a35_session.py --fault bl0_hmac_fail      # BL0 HMAC check rejects
python tools\emu_bl0_verify.py                      # BL0 acceptance dry run
python tools\emu_bl0_chain_audit.py                 # full 12-image BL0 chain audit (7/7)
python tools\emu_a35_fused_flash.py                 # A35 0x1/0x2 fuse + 12-image flash
python tools\emu_lk_otp_real.py                    # real A35 LK OTP machine code
```

Checks that need only this repo (no firmware or keys):

```powershell
python tools\emu_stage2.py
python tools\emu_stage2_write.py
python tools\emu_flash_engine.py
python tools\emu_flash_errors.py
python tools\emu_flash_images.py
python tools\emu_fuse_flash.py
python tools\emu_smp.py
python tools\emu_smp_text.py
python tools\emu_dev_probe.py
python tools\emu_live_identity.py
python tools\emu_stage_verify.py
python tools\emu_preflight_failclosed.py
python tools\emu_otp_abi.py
python tools\emu_otp_fingerprint.py
python tools\emu_a35_key2_abi.py
python tools\emu_scan.py
```

## Step 6 — Windows USB driver and phone setup

Install the WinUSB driver for the phone in Download Mode (`04e8:685d`, 115200
8N1) with Zadig (`tools\zadig.exe`) or the bundled INF (`tools\a35-winusb.inf`).
Find the port in Device Manager (`COMx`). See `docs/WINDOWS_TRANSPORT.md`.
Odin does not see this phone; use `brokkr-flash` to restore stock firmware
(`docs/ODIN_RECOVERY.md`).

Two rules for every hardware run:

- The `ODIN`→`LOKE` handshake answers **once per Download Mode boot**. Use
  `--resume` to attach to an existing LOKE session, or reboot into Download Mode.
- Every stage-2 payload ends in `b spin` with interrupts masked, so the phone
  stops answering after the run. Power-cycle it (Volume Down + Side ~7 s) into
  Download Mode before the next run.

## Step 7 — Read-only / reversible hardware checks

Reversible client probes (no OTP write, no flash; `text-write-probe` and
`text-flash-test` write only to disposable `fmp_selftest` and restore it):

```powershell
python tools\a35_exec.py --port COMx text-blk-probe
python tools\a35_exec.py --port COMx text-write-probe
python tools\a35_exec.py --port COMx text-flash-test
python tools\a35_exec.py --port COMx text-dev-probe
python tools\a35_exec.py --port COMx smp-text-hook
python tools\a35_exec.py --port COMx otp-fingerprint
```

Add `--resume` after the action if the current Download Mode boot has already
handshaked, e.g. `python tools\a35_exec.py --port COMx text-dev-probe --resume`.

Live fail-closed preflight with your keys (read-only):

```powershell
python tools\flash_images.py --preflight --port COMx `
    --keys keys-local `
    --bl work\BL_stock_RESIGNED.tar.md5 `
    --pit firmware\csc\A35X_EUR_OPEN.pit
```

Checks live LK version `A356EXXUBEZJ2`, OTP read baseline `x0=0/0/0`, live PIT
(49 partitions) vs local PIT, signatures, HMAC triangle, `otp_data` and op
table. Ends with `PREFLIGHT OK - fail-closed gates pass, nothing written`.

Full-bundle RAM staging check (no `blk_bwrite`, no OTP write):

```powershell
python tools\flash_images.py --stage-verify --port COMx `
    --keys keys-local `
    --bl work\BL_stock_RESIGNED.tar.md5 `
    --pit firmware\csc\A35X_EUR_OPEN.pit
```

Stages the 38.7 MiB bundle + 416 B op table into RAM and verifies FNV32 in RAM
with the MMU on: 5 frames, `S2STGOK!`. Add `--resume` if this boot already
handshaked.

Safe hardware self-test of the **exact fuse payload** (both `smc #0` instructions
patched to `movn x0, #0` so no SMC is issued, plus a corrupted `otp_data` CRC —
zero block writes, zero fuse risk):

```powershell
python tools\flash_images.py --selftest --port COMx `
    --keys keys-local `
    --bl work\BL_stock_RESIGNED.tar.md5 `
    --pit firmware\csc\A35X_EUR_OPEN.pit
```

It streams one `0xffffffffffffffff` frame and halts, so power-cycle into
Download Mode afterwards. `--selftest` and `--flash` are mutually exclusive.

## Step 8 — Armed fuse + flash (sacrificial device only)

From a fresh Download Mode boot on the expendable phone:

```powershell
python tools\flash_images.py --flash --irreversible --confirm FUSE-A35 --port COMx `
    --keys keys-local `
    --bl work\BL_stock_RESIGNED.tar.md5 `
    --pit firmware\csc\A35X_EUR_OPEN.pit
```

Without all three of `--irreversible`, `--confirm FUSE-A35`, `--port`, the tool
prints `opt-in required for --flash` (exit 2) before any USB traffic. With all
three, in one session with no reboot:

1. `SMC 0xc2001014, w1=0x1` program KEY2 from `otp_data` at `0xe0002000`
   (non-zero status halts before any flash);
2. `w1=0x2` enable use-key (non-zero status halts);
3. re-enable MMU and run `stage2_flash_engine` to write all 12 re-signed BL
   images with read-back verification.

Clean run:

```
[fuse] smc_0x1=0x0 smc_0x2=0x0 frames=40/40
[fuse] PASS - A35 KEY2 fuse + flash completed (40/40 frames)
```

The 40 frames are the two SMC statuses, `S2FLASH!`, three per image (write
status, read status, mismatch — all zero), and final count `12`. The first
non-zero status or mismatch sends `S2ABORT!` + reason and spins. Reboot after a
pass; if Download Mode is gone, the device is bricked — the same if the fuse
succeeded and the flash aborted mid-way.

### Observable post-fuse diagnostics (sacrificial device)

By default the payload ends in `b spin`, so a failure after the fuse is
unobservable. Adding `--observable` to the `--flash` command writes progress
and status to the DRAM mailbox at `0xe0003000` and warm-resets back into
Download Mode (`INFORM3 0x1186080c = 0x12345601` + `reboot_in_bl` bit 1)
instead of spinning. In the next Download Mode session, read:

```powershell
python tools\a35_exec.py --port COMx read 0xe0003000 0x20
python tools\a35_exec.py --port COMx otp-fingerprint
python tools\a35_exec.py --port COMx text-dev-probe
```

Mailbox codes: `0x1` = `0x1` SMC attempted, `0x2` = `0x2` attempted,
`0x600d` = all 12 images flashed and verified, `0xdead` = aborted (`+0x8` =
`0x1` SMC error, `+0x10` = `0x2` SMC error or flash `(op<<32)|reason`). This
lets you tell whether EL3 rejected the fuse or BL0 rejected the chain instead
of guessing from a dead USB port. Verified in Unicorn by
`python tools\emu_observable_reset.py`. `--observable` requires `--flash` and
is never used on the working phone.

---

## Every tool, one line each

Static / offline analysis:

```powershell
python tools\emu_a35_fuse_matrix.py
python tools\emu_observable_reset.py
python tools\emu_bl0_chain_audit.py
python tools\find_lk.py firmware\sboot.bin
python tools\probe2.py firmware\sboot.bin
python tools\input_diag.py firmware\sboot.bin
python tools\inspect_bl.py
python tools\debug_layout.py
python tools\pit_info.py firmware\csc\A35X_EUR_OPEN.pit --profile signer\s5e8835.json
python tools\keygen.py keys-local [--force]
python tools\key2.py keys-local
python tools\sign_bl.py --keys keys-local work\BL_stock.tar.md5 firmware\csc\A35X_EUR_OPEN.pit [--force]
python tools\sign_bl.py --check work\BL_stock_RESIGNED.tar.md5 --keys keys-local
python signer\signer.py check work\BL_stock_RESIGNED.tar.md5 --soc s5e8835 --keys keys-local
python tools\flash_image_plan.py --keys keys-local --bl work\BL_stock_RESIGNED.tar.md5 --pit firmware\csc\A35X_EUR_OPEN.pit --out-bundle work\flash_bundle.bin --out-ops work\flash_ops.bin
python tools\preflight.py --keys keys-local --bl work\BL_stock_RESIGNED.tar.md5 --pit firmware\csc\A35X_EUR_OPEN.pit
python tools\flash_images.py --keys keys-local --bl work\BL_stock_RESIGNED.tar.md5 --pit firmware\csc\A35X_EUR_OPEN.pit
```

Read-only / reversible hardware actions (`--port COMx`, add `--resume` on an
already-handshaked boot where supported):

```powershell
python tools\a35_exec.py --port COMx pit
python tools\a35_exec.py --port COMx proof
python tools\a35_exec.py --port COMx otp-scan
python tools\a35_exec.py --port COMx otp-fingerprint [--resume]
python tools\a35_exec.py --port COMx live-identity [--resume]
python tools\a35_exec.py --port COMx text-blk-probe
python tools\a35_exec.py --port COMx text-write-probe
python tools\a35_exec.py --port COMx text-flash-test [--resume]
python tools\a35_exec.py --port COMx text-dev-probe [--resume]
python tools\a35_exec.py --port COMx smp-text-hook [--resume]
python tools\a35_exec.py --port COMx dump-arm
python tools\a35_exec.py --port COMx dump-trigger
python tools\flash_images.py --preflight --port COMx --keys keys-local --bl work\BL_stock_RESIGNED.tar.md5 --pit firmware\csc\A35X_EUR_OPEN.pit
python tools\flash_images.py --stage-verify --port COMx --keys keys-local --bl work\BL_stock_RESIGNED.tar.md5 --pit firmware\csc\A35X_EUR_OPEN.pit [--resume]
python tools\flash_images.py --selftest --port COMx --keys keys-local --bl work\BL_stock_RESIGNED.tar.md5 --pit firmware\csc\A35X_EUR_OPEN.pit
python tools\flash_images.py --flash --irreversible --confirm FUSE-A35 --port COMx --keys keys-local --bl work\BL_stock_RESIGNED.tar.md5 --pit firmware\csc\A35X_EUR_OPEN.pit [--observable]
python tools\a35_exec.py --port COMx read 0xe0003000 0x20
```

Legacy tools (not for A35 flashing): `tools/fuse_payload.py` (self-test) and
`tools/fuse_client.py --port COMx --images uh.bin` (self-test by default;
`--armed` also needs `--irreversible --key keys-local\hmac.bin --confirm
FUSE-A35`). Their flash loop runs MMU-off and hangs UFS on A35
(`docs/A35_INCIDENT_2.md`); upstream's M35 `0x16`/`0x17` selectors do not
exist on A35. Use `flash_images.py --flash`.

## Status

Proven on hardware (all reversible): EL1 payload execution, MMU-on execution
from LK RO+X text padding (`0xf493c980`), MMU-on `blk_bread`/`blk_bwrite` with
`dev == PIT lun`, 20/20-frame scratch flash engine, text-resident SMP wrapper,
live fail-closed preflight, 18-selector read-only OTP fingerprint (73/73
frames), and staging + in-RAM FNV32 verification of the full bundle and op
table (5/5 frames), and the exact fuse payload's fail-closed hardware selftest
(`--selftest`, SMCs patched to `movn x0,#0`, corrupted `otp_data` CRC: one
`0xffffffffffffffff` frame, zero writes, no fuse).

A35 KEY2 ABI (from real LK OTP code, verified in Unicorn): `SMC 0xc2001014`,
`w1=0x1` program KEY2 with the `0xa0`-byte struct, `w1=0x2` enable use-key,
`w1=0x100` check, `w1=0x101` read use-key. See `docs/A35_KEY2_ABI.md`.

Still unknown and only testable with the one-way fuse: EL3's validation order
and charge-pump/error semantics for `0x1`/`0x2`, and BL0 acceptance of the
re-signed `fld.bin` with new KEY2. The virtual session passes with mocked EL3;
the armed hardware test has never been run.

## Layout and docs

- `signer/` — our forked A35 CodeSigner/AVB implementation + `s5e8835.json` profile
- `android-resigner/` — our Rust AP/CP/CSC re-signer (`s5e8835` config)
- `tools/keygen.py`, `tools/sign_bl.py` — our key generator and BL signing tool
- `tools/payloads.py`, `tools/a35_exec.py` — payloads and download-mode client
- `tools/flash_image_plan.py`, `tools/flash_images.py`, `tools/preflight.py` —
  offline planner, preflight/staging/armed runner
- `tools/emu_*.py` — Unicorn emulators and self-tests
- `profile/a35-s5e8835.json` — resolved addresses with evidence
- `docs/` — index in `docs/README.md`; start with `docs/KEY2_STATUS.md`,
  `docs/A35_KEY2_ABI.md`, `docs/A35_SIGNING_PORT.md`,
  `docs/A35_STRATEGY_C_SMP.md`, `docs/A35_PROTOCOL_MAP.md`,
  `docs/WINDOWS_TRANSPORT.md`, `docs/ODIN_RECOVERY.md`
- `NOTES.md` — handoff and hardware results

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| COM port fails / write timeout | payload spinning with DAIF masked; power-cycle into Download Mode |
| no `LOKE` handshake | handshake already used in this boot; reboot or pass `--resume` |
| Odin does not detect the phone | use the WinUSB driver and `brokkr-flash`; see `docs/WINDOWS_TRANSPORT.md` |
| `download failed detected: UL_KEYS` | interrupted download; restore stock with `HOME_CSC` |
| `error: output exists; use --force` | `_RESIGNED` files already exist; add `--force` |
| `opt-in required for --flash` | add all of `--irreversible --confirm FUSE-A35 --port` |
| `PREFLIGHT FAIL CLOSED` | live version, OTP baseline, PIT or plan mismatch; check `--bl`, `--pit`, `--keys` and firmware build |

## Glossary

LK / S-LK — Samsung's Little Kernel (`sboot.bin`). EPBL / BL2 — earlier boot
stages inside `sboot.bin`. PIT — partition table (name, LUN, start, size).
KEY2 — the one-way BL0 secure-boot key. ST1 / ST2 — CodeSigner signature
records. MMU / PXN — memory management unit / privileged execute-never.
`fmp_selftest` — 1-block disposable partition for reversible block-write
tests. `UL_KEYS` — scratch partition named in the "download failed" message.

Upstream PoC reference: Gabriel2392/SVE-2026-3546. Related research:
bitiza/m356b-key2-research, yuki493/s5e8835-sboot-probe.
