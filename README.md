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

## How the exploit works (short version)

1. Download Mode replies are sent through a **writable function pointer in
   LK BSS** (the "TX trampoline" at `0xf4c48fa8`).
2. The decompressor **cursor walk** lets us write arbitrary LK memory: stored
   blocks advance an output cursor, and a final big transfer lands our bytes at
   `cursor` - even past the RX buffer into BSS.
3. We overwrite the trampoline with LK's own **context restore** routine
   (`0xf493c8e0`) and the reply pointer with a forged frame.
4. The next reply jumps there: registers are restored, `eret` runs a cache
   clean (`0xf481d6e0`), a `ldp/br` gadget (`0xf4827a18`), LK's MMU-disable
   (`0xf481dba4`), which returns into **our payload at EL1, MMU off**
   (`0xc5000000`).

## Key addresses at a glance

| What | Address |
|---|---|
| LK base / end | `0xf4800000` / `0xf6000000` |
| Session object | `0xf4f0031e` |
| TX trampoline (hijack slot) | `0xf4c48fa8` |
| `CONTEXT_RESTORE` | `0xf493c8e0` |
| `CLEAN_DCACHE` / `LDP_BR_X2` / `MMU_DISABLE` | `0xf481d6e0` / `0xf4827a18` / `0xf481dba4` |
| Payload staging (big RX) | `0xc5000000` |
| `blk_bread` / `blk_bwrite` | `0xf4847ba0` / `0xf4847d9c` |
| Param image / item 4 | `0xf4c7d6b4` / `0xf4c7d8c4` |
| Reset stub, `INFORM3`, `reboot_in_bl` | `0xf48023fc`, `0x1186080c`, `0x11863c00` |

Full table with evidence: [`profile/a35-s5e8835.json`](profile/a35-s5e8835.json).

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

## Reading order

1. This README
2. [`docs/KEY2_STATUS.md`](docs/KEY2_STATUS.md) - what is done, what is left, the risks
3. [`docs/A35_PROTOCOL_MAP.md`](docs/A35_PROTOCOL_MAP.md) - how the exploit works
4. [`docs/A35_RESOLVER_ZJ2.md`](docs/A35_RESOLVER_ZJ2.md) - the resolver rows
5. [`docs/A35_SIGNING_PORT.md`](docs/A35_SIGNING_PORT.md) - the signing pipeline
6. [`docs/A35_INCIDENT_1.md`](docs/A35_INCIDENT_1.md) / [`A35_INCIDENT_2.md`](docs/A35_INCIDENT_2.md) - what happened on hardware
7. [`docs/WINDOWS_TRANSPORT.md`](docs/WINDOWS_TRANSPORT.md) / [`docs/ODIN_RECOVERY.md`](docs/ODIN_RECOVERY.md) - host setup and recovery

## Glossary

| Term | Meaning |
|---|---|
| LK / S-LK | Samsung's Little Kernel bootloader (`sboot.bin`) |
| EPBL / BL2 | earlier boot stages inside `sboot.bin` |
| Download Mode | USB mode of the bootloader, used by Odin / Smart Switch |
| Odin | Samsung's Windows flashing tool; speaks the LOKE protocol |
| PIT | partition information table (name, LUN, start block, size) |
| KEY2 | Secure Boot key BL0 uses to verify the boot chain; fusing it is one-way |
| ST1 / ST2 | CodeSigner signature records in Samsung images |
| EL1 / EL3 | ARM exception levels: normal privileged / secure monitor |
| MMU | memory management unit |
| `UL_KEYS` | scratch partition; also the name in the "download failed" message |

## FAQ

**Is this a root/unlock exploit?** Not by itself. It runs our code in the
bootloader. Accepting custom firmware requires the KEY2 fuse.

**Does it wipe data?** No. Recovery flashes with `HOME_CSC` keep data; only the
plain `CSC` wipes.

**Can I flash the re-signed BL/AP?** No. They only boot after a KEY2 fuse. On an
unfused phone they brick it.

**Why does it say `download failed detected: UL_KEYS`?** A download session was
interrupted (e.g. by an exploit reset). A stock flash clears it.

**Is my phone at risk?** Nothing in this project fuses. The worst observed
outcome is a hung session that needs a power cycle.

**Which patch level is vulnerable?** Before the November 2026 SMR.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| COM port fails with "device not functioning" | payload spinning or UFS ring hang | power-cycle the phone |
| Handshake returns no `LOKE` | session already used in this boot | reboot into Download Mode |
| Odin does not detect the phone | Samsung modem driver issue on the PC | see `docs/WINDOWS_TRANSPORT.md` |
| `download failed detected: UL_KEYS` | interrupted download | stock flash with `HOME_CSC` (`docs/ODIN_RECOVERY.md`) |
| Reply mismatch right after a hijack | payload TX bytes left in the pipe | drain the port / reconnect |

## References

- Gabriel2392 / SVE-2026-3546 (upstream PoC)
- bitiza / m356b-key2-research (hardware-verified `s5e8835` chain)
- yuki493 / s5e8835-sboot-probe (resolver probe)
- riccardomarino, jroovy and others in SVE-2026-3546 issues #8 / #14 / #17

No firmware is redistributed here.
