# SVE-2026-3546 / CVE-2026-21155 - Exynos 1380 (`s5e8835`) port for Galaxy A35 5G

Download-mode research port of the public SVE-2026-3546 proof of concept
(Gabriel2392) to the Galaxy A35 5G, plus a full static and on-device map of the
`s5e8835` bootloader.

> **Safety:** this repository is research material for a device you own. The
> KEY2 fuse step is irreversible and has destroyed a device once. Nothing here
> is a flashing or fusing service. Read `docs/KEY2_STATUS.md` before doing
> anything on hardware.

> **DO NOT FUSE YET.** The flash phase of the fuse payload is not viable on the
> A35: block I/O from the MMU-off payload hangs the UFS ring
> (`docs/A35_INCIDENT_2.md`). A fuse without a matching flash bricks the phone,
> so no armed run may be attempted until an MMU-on execution context is
> implemented and tested. `fuse_client.py` refuses `--armed` for this reason.

Status (2026-12-23): EL1 execution proven on an A35, signing profile validated,
AP re-sign validated, OTP read baseline captured, fuse-payload preflight
self-tested, block I/O from the MMU-off payload shown not to work. No fuse was
ever attempted from this work.

---

## Device / firmware

| Item | Value |
|---|---|
| Device | Galaxy A35 5G (SM-A356B / SM-A356E / SM-A356U) |
| SoC | Exynos 1380 (`s5e8835`) |
| Firmware analysed | `A356EXXUBEZJ2` |
| `sboot.bin` sha256 | `5a84f29aff7b03dfcc46793417c0d107aa71656d6e119fe482a2ea09aa02fe3c` |
| LK slice / base / end | `0xf1000` / `0xf4800000` / `0xf6000000` |
| BSS (this build) | `0xf4c44000 .. 0xf5087270` |

## What has been established

| Area | Result | Evidence |
|---|---|---|
| EL1 code execution | payload runs at EL1, MMU off, and replies over USB | `A35EL1OK`, OTP scan, fuse-payload self-test |
| Download protocol | LOKE handshake, PIT, op 102 staging, cursor-walk write into LK BSS | chain execution requires the BSS writes |
| Session / TX map | `0xf4f0031e` session, `0xf4c48fa8`/`0fb0` TX trampolines | `docs/A35_PROTOCOL_MAP.md` |
| Signing profile | `signer.py check` on stock BL -> `"ok": true` | `docs/A35_SIGNING_PORT.md` |
| Re-signer | `android-resigner` A35 config; AP/CP/CSC re-sign validated | `AP_RESIGNED.tar.md5` |
| Own key set | fresh keys, re-signed BL verifies, HMAC triangle closes | `docs/KEY2_STATUS.md` |
| OTP read selectors | `0x101/0x112/0x113` return `0` (unfused baseline) | on-device |
| Fuse payload self-test | preflight passes, SMC unreachable with arm word 0 | on-device |
| Block I/O from payload | **not viable MMU-off**: `blk_bwrite` and `blk_bread` hang the UFS ring | port dies, phone needs a power cycle |

## What is left

| Item | Type | Status |
|---|---|---|
| MMU-on execution context for the flash phase | build | not started - required before any fuse |
| `0x16`/`0x17` actually writing KEY2 | **irreversible** | unknown |
| BL0 accepting the re-signed chain | **irreversible** | unknown |
| Recovery path (EUB/test points) | planning | none known |
| Sacrificial device + go/no-go | decision | pending |

Details and gates: [`docs/KEY2_STATUS.md`](docs/KEY2_STATUS.md).

## Layout

```
profile/a35-s5e8835.json   resolved addresses with evidence
docs/                      write-ups (index in docs/README.md)
tools/lk.py                capstone-based LK analysis helper
tools/find_lk.py           s5e8835 resolver probe (from yuki493)
tools/probe2.py            extra resolver rows (control_fns, block wrappers)
tools/analysis*.py         the searches that resolved each address
tools/payloads.py          keystone-assembled A35 payloads
tools/fuse_payload.py      the A35 fuse/flash payload generator
tools/fuse_client.py       fail-closed fuse driver (self-test by default)
tools/a35_exec.py          non-destructive download-mode client
tools/sign_bl.py etc.      see the upstream SVE-2026-3546 checkout
```



## Environment used

Windows host, Python 3.12 (capstone, keystone-engine, cryptography, lz4,
pyserial, pyusb, pytest), Rust 1.100 with the GNU toolchain and MinGW-w64 for
`android-resigner`. The phone is reached through the inbox USB serial driver
(`COMx`); see `docs/WINDOWS_TRANSPORT.md`.

## Quick start (host side)

```powershell
# static probe on your own sboot.bin
python a35-port\tools\find_lk.py path\to\sboot.bin

# validate the signing profile against a stock BL package
python SVE-2026-3546-master\signer\signer.py check BL_*.tar.md5 --soc s5e8835

# build the fuse payload, then run the no-fuse self-test on a phone in Download Mode
python a35-port\tools\fuse_payload.py
python a35-port\tools\fuse_client.py --port COMx --images uh.bin
```

## Safety and scope

- The KEY2 fuse is one-way. A wrong fuse, or a fuse without the matching
  re-signed boot chain, bricks the phone.
- The only prior `s5e8835` fuse attempt (SM-M356B) left a device with no boot,
  no USB and no Download Mode.
- The exploit is fixed in the November 2026 SMR; patched devices are out of scope.
- Re-signed artifacts in this project use test keys. **Do not flash them** on an
  unfused device.

## References

- Gabriel2392 / SVE-2026-3546 (upstream PoC)
- bitiza / m356b-key2-research (hardware-verified `s5e8835` chain)
- yuki493 / s5e8835-sboot-probe (resolver probe)
- riccardomarino, jroovy and others in SVE-2026-3546 issues #8 / #14 / #17

No firmware is redistributed here.
