# SVE-2026-3546 / CVE-2026-21155 — Galaxy A35 5G (`s5e8835`) research port

This is a download-mode research port of the public SVE-2026-3546 proof of
concept (Gabriel2392) to the Galaxy A35 5G, plus the reverse-engineered map of
its bootloader (`A356EXXUBEZJ2`). It explains how to generate your own signing
keys, re-sign the bootloader with them, run the offline and read-only checks,
and — only on an expendable device — run the one-way KEY2 fuse + flash.

**Safety:** the KEY2 fuse is one-way. There is no documented recovery path
(EUB/test points) for the A35, so a failed fuse or a failed flash after the
fuse leaves a phone with no boot, no USB and no Download Mode. Nothing here is
a flashing service. Read `docs/KEY2_STATUS.md` before touching hardware. The
armed path is opt-in: `flash_images.py --flash` refuses to run without
`--irreversible --confirm FUSE-A35 --port`. No fuse, no OTP write and no
re-signed-image flash was performed on the working phone during this research;
all hardware runs were reversible (RAM-only or `fmp_selftest` with restore).

---

## 1. What you need

Commands in this guide run from the `a35-port` directory.

- **This repo** (`a35-port`) — tools, payloads, docs, profile. On GitHub this is
  `IamSlom/a35-s5e8835-port`.
- **A sibling upstream checkout** at `../SVE-2026-3546-master` with the local
  `s5e8835` signing profile applied. It provides `sign_bl.py` and `signer/`,
  which are **not** in this repo and are not in the public upstream tree.
  `docs/A35_SIGNING_PORT.md` lists the exact changes needed (`s5e8835.json`,
  `signer/layout.py`, `signer/cs.py`, `patches.py`, `android-resigner`).
- **Stock firmware for your A35**, build `A356EXXUBEZJ2`: the BL tar.md5
  (`work/BL_stock.tar.md5`) and PIT (`firmware/csc/A35X_EUR_OPEN.pit`). Put
  them in those local paths or pass your own with `--bl` / `--pit`.
  `firmware/`, `work/` and `keys-local/` are gitignored and never on GitHub;
  no firmware images are redistributed here.
- **Python 3.12** with `capstone`, `keystone-engine`, `cryptography`, `lz4`,
  `pyserial`, `pyusb`, `pytest`.
- **Windows USB serial driver** for Download Mode (`04e8:685d`, 115200 8N1),
  giving a `COMx` port. See `docs/WINDOWS_TRANSPORT.md`. Odin does not see this
  phone; `brokkr-flash` can restore stock firmware (`docs/ODIN_RECOVERY.md`).
- **Optional:** Rust 1.100 + GNU toolchain/MinGW-w64 to build
  `android-resigner` for AP/CP/CSC packages. Not needed for the BL fuse path.
- **For the last step only:** a sacrificial SM-A356B/E/U on `A356EXXUBEZJ2`,
  with total loss accepted.

Key directory below is called `keys-local`. Keep it private and out of git;
the PEM files are unencrypted.

## 2. Generate your key set

We use our own key generator, `tools/keygen.py` — do not use the upstream
checkout's bundled test keys (`signer/keys`).

```powershell
python tools\keygen.py keys-local
```

Add `--force` to replace an existing set. It prints only
`key set written to ... (keep it private)`; no key bytes appear on screen.

| File | Role |
|---|---|
| `hmac.bin` (32 B raw) | **KEY2**, the secret that gets fused into OTP and is used for the `fld.bin` HMAC |
| `4/st1.pem` (P-384) | ST1 signer; the first 136 bytes of its public blob are HMAC'd with KEY2 |
| `4/st2r.pem` (P-384) | REE ST2 signer for the BL images and PIT |
| `4/st2t.pem` (P-384) | TEE ST2 signer |
| `avb.pem` (RSA-4096) | AVB private key |
| `avb.pubkey` | AVB public key blob embedded in the signed images |

Two derived values matter for the fuse:

- `otp_data` (160 bytes / `0xa0`) is built from `hmac.bin`:
  `key[32]` at `+0x00`, 96 zero bytes, `u32 key_len = 0x20` at `+0x80`,
  `u32 crc32(key)` at `+0x84`, 24 zero bytes. This struct is what
  `SMC 0xc2001014, sel=0x1` programs into KEY2.
- The HMAC triangle stored in `fld.bin`'s footer:
  `HMAC-SHA512(KEY2, st1_pub_blob[:136])[:32]` at `footer + 1812`.

`tools/keys-test` is an ignored local test key set used by the emulators; it
is not for real signing.

## 3. Re-sign the bootloader with your keys

```powershell
python ..\SVE-2026-3546-master\sign_bl.py --soc s5e8835 --keys keys-local work\BL_stock.tar.md5 firmware\csc\A35X_EUR_OPEN.pit
```

This reads all BL images from the stock tar.md5, signs them with the keys in
`keys-local`, updates the `fld.bin` KEY2 HMAC footer, countersigns the PIT,
and writes next to the inputs:

- `work\BL_stock_RESIGNED.tar.md5`
- `firmware\csc\A35X_EUR_OPEN_RESIGNED.pit`

If either `*_RESIGNED` file already exists, add `--force` to overwrite it.

`sign_bl.py` also replaces the `Samsung Official` string in LK with
` Rakesh Official` (the Download Mode text patch); on A35 the D2 reboot-screen
patch is absent (`D2: absent`). Check the result:

```powershell
python ..\SVE-2026-3546-master\signer\signer.py check work\BL_stock_RESIGNED.tar.md5 --soc s5e8835
```

Look for `"ok": true`. If you omit `--keys`, `sign_bl.py` also accepts
`EXYNOS_KEYS` or `S5E8835_KEYS` pointing at the key directory, otherwise it
falls back to upstream's bundled test keys — pass `--keys` explicitly.

Optional full-firmware re-signing (AP/CP/CSC, not needed for the fuse path):

```powershell
android-resigner.exe --soc s5e8835 <AP> <CP> <CSC> --bl work\BL_stock_RESIGNED.tar.md5
```

**Do not flash a re-signed BL on an unfused phone.** Without the matching KEY2
fuse it will not boot.

## 4. Offline checks (no phone needed)

Build the 12-image op table and staged bundle from your re-signed BL and check
the signatures, HMAC triangle, `otp_data` CRC, bundle size and partition
geometry:

```powershell
python tools\flash_image_plan.py --keys keys-local `
    --bl work\BL_stock_RESIGNED.tar.md5 `
    --pit firmware\csc\A35X_EUR_OPEN.pit `
    --out-bundle work\flash_bundle.bin --out-ops work\flash_ops.bin
```

Every check prints `PASS` or `OK`, ending with
`PLAN OK - offline only, nothing flashed or armed`. Add `--port COMx` to also
compare a live PIT read-only.

Then run the virtual A35 session (Unicorn; real LK code + mocked EL3/UFS):

```powershell
python tools\emu_a35_session.py
python tools\emu_a35_session.py --fault bad_crc     # rejected before any flash
python tools\emu_a35_session.py --fault write_err   # fail-closed S2ABORT!
python tools\emu_bl0_verify.py                      # BL0 acceptance dry run
```

These need the local `firmware/`, `work/`, `keys-test/` and the patched sibling
checkout. The following Unicorn checks need **only this repo**:

```powershell
python tools\emu_stage2.py
python tools\emu_stage2_write.py
python tools\emu_flash_engine.py
python tools\emu_flash_errors.py
python tools\emu_smp.py
python tools\emu_smp_text.py
python tools\emu_dev_probe.py
python tools\emu_live_identity.py
python tools\emu_stage_verify.py
python tools\emu_preflight_failclosed.py
python tools\emu_otp_abi.py
python tools\emu_otp_fingerprint.py
python tools\emu_scan.py
```

## 5. Phone setup and read-only hardware checks

Put the phone in Download Mode with the USB serial driver loaded. Two rules
for every hardware run:

- The `ODIN`→`LOKE` handshake happens once per Download Mode boot. After the
  first run, use `--resume` to attach without a new handshake, or reboot into
  Download Mode.
- Every stage-2 payload ends in `b spin` with interrupts masked, so the phone
  stops answering when the run finishes. Power-cycle it (Volume Down + Side
  ~7 s) into Download Mode before the next run.

Reversible client probes (no OTP write, no flash; `text-write-probe` and
`text-flash-test` write only to `fmp_selftest` and restore it):

```powershell
python tools\a35_exec.py --port COMx text-blk-probe
python tools\a35_exec.py --port COMx text-write-probe
python tools\a35_exec.py --port COMx text-flash-test
python tools\a35_exec.py --port COMx text-dev-probe
python tools\a35_exec.py --port COMx smp-text-hook
python tools\a35_exec.py --port COMx otp-fingerprint
```

Live fail-closed preflight with your key set:

```powershell
python tools\flash_images.py --preflight --port COMx `
    --keys keys-local `
    --bl work\BL_stock_RESIGNED.tar.md5 `
    --pit firmware\csc\A35X_EUR_OPEN.pit
```

It checks the live LK version (`A356EXXUBEZJ2`), the read-only OTP baseline
(`x0=0/0/0`), that the live PIT (49 partitions) matches the local PIT by
name/start/blocks/lun, plus the offline signatures, HMAC triangle, `otp_data`
and op table. Success ends with `PREFLIGHT OK - fail-closed gates pass, nothing
written`.

Reversible RAM staging check (no `blk_bwrite`, no OTP write):

```powershell
python tools\flash_images.py --stage-verify --resume --port COMx `
    --keys keys-local `
    --bl work\BL_stock_RESIGNED.tar.md5 `
    --pit firmware\csc\A35X_EUR_OPEN.pit
```

This stages the full 38.7 MiB bundle and 416 B op table into RAM and verifies
their FNV32 in RAM with the MMU on: 5 frames, `S2STGOK!`.

**Defaults:** `flash_images.py`, `flash_image_plan.py` and `preflight.py`
default to `--keys keys-test`, `--bl work/BL_stock_RESIGNED.tar.md5` and
`--pit firmware/csc/A35X_EUR_OPEN.pit`. Pass `--keys keys-local` (or your own
path) whenever you use your generated keys.

## 6. Armed fuse + flash (sacrificial device only)

From a fresh Download Mode boot on the expendable phone:

```powershell
python tools\flash_images.py --flash --irreversible --confirm FUSE-A35 `
    --port COMx --keys keys-local `
    --bl work\BL_stock_RESIGNED.tar.md5 `
    --pit firmware\csc\A35X_EUR_OPEN.pit
```

Missing any of `--irreversible`, `--confirm FUSE-A35` or `--port` prints
`opt-in required for --flash` (exit 2) before any USB traffic. With all three,
the tool rebuilds the fail-closed plan against the live PIT, stages the
payload, bundle, op table and `otp_data`, and arms the TX trampoline. The
payload runs in one session with no reboot:

1. `SMC 0xc2001014, w1=0x1` — program KEY2 from `otp_data` at `0xe0002000`.
   A non-zero status halts before any flash.
2. `w1=0x2` — enable use-key. Again halts on non-zero.
3. Re-enable the MMU and run `stage2_flash_engine` to write all 12 re-signed
   BL images and read each one back.

A clean run prints:

```
[fuse] smc_0x1=0x0 smc_0x2=0x0 frames=40/40
[fuse] PASS - A35 KEY2 fuse + flash completed (40/40 frames)
```

The 40 frames are the two SMC statuses, `S2FLASH!`, three frames per image
(write status, read status, mismatch — all zero), and the final count `12`.
On the first non-zero status or mismatch the engine sends `S2ABORT!` and a
reason code and spins; it never continues to the next image. Afterwards the
phone spins, so reboot it. If it boots the re-signed chain, the fuse and flash
worked; if Download Mode is gone, the device is bricked, including when the
fuse succeeded and the flash aborted mid-way.

## 7. Legacy tools — not for A35 flashing

- Upstream `../SVE-2026-3546-master/flash_and_fuse.py` and `loader/payload.c`
  use M35 selectors `0x16`/`0x17` and an M35-sized struct. Those selectors do
  not exist on A35.
- `tools/fuse_client.py --armed` and `tools/fuse_payload.py` were updated to
  A35's `0x1`/`0x2`, but their flash loop runs with the MMU off, which hangs
  the UFS ring on A35 (`docs/A35_INCIDENT_2.md`). `fuse_client.py` is a
  self-test by default; `--armed` also needs `--irreversible --key <hmac.bin>
  --confirm FUSE-A35`.
- Use `tools/flash_images.py --flash` for A35.

## 8. Status

Proven on hardware (reversible): EL1 payload execution, MMU-on execution from
LK RO+X text padding (`0xf493c980`), MMU-on `blk_bread`/`blk_bwrite` with
`dev == PIT lun`, 20/20-frame scratch flash engine, text-resident SMP wrapper,
live fail-closed preflight, 18-selector read-only OTP fingerprint (73/73
frames), and staging + in-RAM FNV32 verification of the full bundle and op
table (5/5 frames). See the hardware log in `docs/A35_STRATEGY_C_SMP.md` and
`docs/KEY2_STATUS.md`.

A35 KEY2 ABI (from real LK OTP code, verified in Unicorn):
`SMC 0xc2001014`, `w1=0x1` program KEY2 with the `0xa0`-byte struct,
`w1=0x2` enable use-key, `w1=0x100` check, `w1=0x101` read use-key. See
`docs/A35_KEY2_ABI.md` and `tools/emu_lk_otp_real.py`.

Still unknown and only testable with the one-way fuse: EL3's validation order
and charge-pump/error semantics for `0x1`/`0x2`, and BL0 accepting the
re-signed `fld.bin` with new KEY2. EL3/BL1 ROM is not in the OTA, so a
non-zero SMC return is not proof that nothing was written. The virtual session
(`tools/emu_a35_session.py`, `tools/emu_a35_fused_flash.py`) passes with
mocked EL3; the armed hardware test has never been run.

## 9. Layout and documentation

- `profile/a35-s5e8835.json` — resolved addresses with evidence
- `tools/keygen.py` — our own key-set generator
- `tools/payloads.py`, `tools/a35_exec.py` — payloads and download-mode client
- `tools/flash_image_plan.py`, `tools/flash_images.py`, `tools/preflight.py` —
  offline planner, preflight/staging/armed runner
- `tools/emu_*.py` — Unicorn emulators and self-tests
- `docs/` — index in `docs/README.md`; start with `docs/KEY2_STATUS.md`,
  `docs/A35_KEY2_ABI.md`, `docs/A35_SIGNING_PORT.md`,
  `docs/A35_STRATEGY_C_SMP.md`, `docs/A35_PROTOCOL_MAP.md`,
  `docs/WINDOWS_TRANSPORT.md`, `docs/ODIN_RECOVERY.md`

## 10. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| COM port fails / write timeout | payload is spinning with DAIF masked; power-cycle into Download Mode |
| no `LOKE` handshake | handshake already used in this boot; reboot or pass `--resume` |
| Odin does not detect the phone | use the USB serial driver and `brokkr-flash`; see `docs/WINDOWS_TRANSPORT.md` |
| `download failed detected: UL_KEYS` | interrupted download; restore stock with `HOME_CSC` |
| `opt-in required for --flash` | add all of `--irreversible --confirm FUSE-A35 --port` |
| `PREFLIGHT FAIL CLOSED` | live version, OTP baseline, PIT or plan mismatch; check your `--bl`, `--pit`, `--keys` and firmware build |

## 11. Glossary

LK / S-LK — Samsung's Little Kernel (`sboot.bin`). EPBL / BL2 — earlier boot
stages inside `sboot.bin`. PIT — partition table (name, LUN, start, size).
KEY2 — the one-way BL0 secure-boot key. ST1 / ST2 — CodeSigner signature
records. MMU / PXN — memory management unit / privileged execute-never.
`fmp_selftest` — 1-block disposable partition for reversible block-write
tests. `UL_KEYS` — scratch partition named in the "download failed" message.

Upstream PoC: Gabriel2392/SVE-2026-3546. Related:
bitiza/m356b-key2-research, yuki493/s5e8835-sboot-probe.
