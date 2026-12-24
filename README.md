# SVE-2026-3546 / CVE-2026-21155 - Exynos 1380 (`s5e8835`) port for Galaxy A35 5G

Download-mode research port of the public SVE-2026-3546 proof of concept
(Gabriel2392) to the Galaxy A35 5G, plus a full static and on-device map of the
`s5e8835` bootloader.

> **Safety:** this repository is research material for a device you own. The
> KEY2 fuse step is irreversible and has destroyed a device once. Nothing here
> is a flashing or fusing service. Read `docs/KEY2_STATUS.md` before doing
> anything on hardware.

> **DO NOT FUSE YET.** The flash phase of the fuse payload is still incomplete,
> and the irreversible OTP ABI (`0x16`/`0x17` actually writing KEY2) and BL0
> re-signed-chain acceptance are unknown on `s5e8835`. Block I/O from the
> MMU-off reply payload hangs the UFS ring (`docs/A35_INCIDENT_2.md`), but
> **MMU-on block reads are now proven** from our own code running in LK text
> (`docs/A35_STRATEGY_C_SMP.md` section 5.1). A fuse without a matching flash
> bricks the phone, so no armed run may be attempted until the flash phase is
> implemented and tested on a sacrificial device. `fuse_client.py` refuses
> `--armed` for this reason.

Status (2026-12-24): EL1 execution proven on an A35, signing profile validated,
AP re-sign validated, OTP read baseline captured, fuse-payload preflight
self-tested, **MMU-on code execution and `blk_bread` proven from code written
into LK's executable text** (status 0, first 32 bytes of `sboot.bin` echoed
over USB). No fuse was ever attempted from this work.

---

Device / firmware

| Item | Value |
|---|---|
| Device | Galaxy A35 5G (SM-A356B / SM-A356E / SM-A356U) |
| SoC | Exynos 1380 (`s5e8835`) |
| Firmware analysed | `A356EXXUBEZJ2` |
| `sboot.bin` sha256 | `5a84f29aff7b03dfcc46793417c0d107aa71656d6e119fe482a2ea09aa02fe3c` |
| LK slice / base / end | `0xf1000` / `0xf4800000` / `0xf6000000` |
| BSS (this build) | `0xf4c44000 .. 0xf5087270` |

The installed bootloader partition (`epbl`, pulled from the device with root,
2026-12-23) matches the analysed `sboot.bin` byte-for-byte in the LK slice;
the only differences are in the pre-LK bl2/pad area (`0x97000..0xa0ff9`, data
on the device, zeros in the shipped tar). `ro.boot.bootloader` reports
`A356EXXUBEZJ2` and verified boot is green.

## What has been established

| Area | Result | Evidence |
|---|---|---|
| EL1 code execution | payload runs at EL1, MMU off, and replies over USB | `A35EL1OK`, OTP scan, fuse-payload self-test |
| Download protocol | LOKE handshake, PIT, op 102 staging, cursor-walk write into LK BSS | chain execution requires the BSS writes |
| Session / TX map | `0xf4f0031e` session, `0xf4c48fa8`/`0fb0` TX trampolines | `docs/A35_PROTOCOL_MAP.md` |
| MMU-on execution | MMU-off payload writes stage-2 into RO+X LK text padding `0xf493c980`, re-enables the MMU via `0xf481db4c`, and stage-2 runs with LK's page tables (`SCTLR_EL1=0xc5183f`, M=1, C=1) | `S2ALIVE!` + `SCTLR_EL1`/`TTBR0_EL1`/`TCR_EL1` frames; `tools/emu_stage2.py` PASS |
| MMU-on block read | `blk_bread(0xc5400000, 0, 0x14000, 0x200)` returns status 0 and `firmware/sboot.bin[0:32]` byte-for-byte | `a35_exec.py text-blk-probe`, `docs/A35_STRATEGY_C_SMP.md` §5.1 |
| Block I/O from MMU-off payload | **not viable MMU-off**: `blk_bwrite` and `blk_bread` hang the UFS ring; use the MMU-on text stage-2 instead | port dies, phone needs a power cycle; `docs/A35_INCIDENT_2.md` |
| Strategy C SMP hook | worker callback `[0xf4f00690]` hook fires on hardware, but the BSS cave `0xf4ce2000` is PXN -> fault; text-resident wrapper is the remaining option | `docs/A35_STRATEGY_C_SMP.md` §§2-4, `tools/emu_smp.py` PASS |
| Signing profile | `signer.py check` on stock BL -> `"ok": true` | `docs/A35_SIGNING_PORT.md` |
| Re-signer | `android-resigner` A35 config; AP/CP/CSC re-sign validated | `AP_RESIGNED.tar.md5` |
| Own key set | fresh keys, re-signed BL verifies, HMAC triangle closes | `docs/KEY2_STATUS.md` |
| OTP read selectors | `0x101/0x112/0x113` return `0` (unfused baseline) | on-device |
| Fuse payload self-test | preflight passes, SMC unreachable with arm word 0 | on-device |

## What is left

| Item | Type | Status |
|---|---|---|
| Stage-2 `blk_bwrite` on a disposable partition + readback | build | **Proven on hardware** (`text-write-probe`, 512B write/readback/restore, all statuses 0; match-frame zeroing fixed in `08c15e6`) |
| Flash phase inside the proven MMU-on context | build | **Hardware PASS** (`text-flash-test`: 20/20 frames, 7 ops restored; `--preflight` live identity/PIT PASS; `--stage-verify` staged full 38.7 MiB bundle + op table with RAM FNV32 PASS; 13/13 Unicorn emulations PASS). Real signed-image flash refused on working phone. |
| Text-resident SMP worker wrapper | build | **Hardware PASS** (`smp-text-hook`: 7/7 frames, marker `0x1337c0de`, EL1 MMU-on, `w0=0x1234`, `[0xf4f00690]=0xf493c980`) |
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
5. With the MMU off, the payload writes a **stage-2** blob into LK's unused
   RO+X text padding (`0xf493c980`, `0x680` zero bytes, unreferenced), cleans
   caches, and branches to the `MMU_ENABLE` gadget (`0xf481db4c`) with
   `x30 = 0xf493c980`. The gadget's `ret` lands on stage-2 with the MMU and
   caches on, running under LK's existing page tables. From there the LK USB TX
   (`0xf480fe9c`) and `blk_bread`/`blk_bwrite` are callable directly; this is
   the first proven MMU-on block-read channel (`text-blk-probe`).

## Key addresses at a glance

| What | Address |
|---|---|
| LK base / end | `0xf4800000` / `0xf6000000` |
| Session object | `0xf4f0031e` |
| TX trampoline (hijack slot) | `0xf4c48fa8` |
| `CONTEXT_RESTORE` | `0xf493c8e0` |
| `CLEAN_DCACHE` / `LDP_BR_X2` / `MMU_DISABLE` / `MMU_ENABLE` | `0xf481d6e0` / `0xf4827a18` / `0xf481dba4` / `0xf481db4c` |
| LK text (EL1 RO+X) | `0xf4800000 .. 0xf4944c28` |
| Text stage-2 destination | `0xf493c980` (`0x680` zero padding) |
| BSS cave `0xf4ce2000` | RW, **PXN** - do not execute code there |
| SMP getter slot (Strategy C hook) | `0xf4f00690` (orig `0xf4864b4c`) |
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
tools/payloads.py          keystone-assembled A35 payloads + text stage-2
tools/emu_stage2.py        Unicorn check of the MMU-off writer + MMU-on stage-2 (PASS)
tools/emu_smp.py           Unicorn check of the SMP worker wrapper (PASS)
tools/fuse_payload.py      the A35 fuse/flash payload generator
tools/fuse_client.py       fail-closed fuse driver (self-test by default)
tools/a35_exec.py          non-destructive download-mode client (incl. text-blk-probe)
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

# MMU-on text stage-2 probe (read-only: blk_bread status + sboot.bin head)
# requires a fresh Download Mode boot; the stage-2 spins at the end, so
# power-cycle into Download Mode afterwards
python a35-port\tools\a35_exec.py --port COMx text-blk-probe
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
3. [`docs/A35_STRATEGY_C_SMP.md`](docs/A35_STRATEGY_C_SMP.md) - MMU map, Strategy C, and the verified text stage-2 route
4. [`docs/A35_PROTOCOL_MAP.md`](docs/A35_PROTOCOL_MAP.md) - how the exploit works
5. [`docs/A35_RESOLVER_ZJ2.md`](docs/A35_RESOLVER_ZJ2.md) - the resolver rows
6. [`docs/A35_SIGNING_PORT.md`](docs/A35_SIGNING_PORT.md) - the signing pipeline
7. [`docs/A35_INCIDENT_1.md`](docs/A35_INCIDENT_1.md) / [`A35_INCIDENT_2.md`](docs/A35_INCIDENT_2.md) - what happened on hardware
8. [`docs/WINDOWS_TRANSPORT.md`](docs/WINDOWS_TRANSPORT.md) / [`docs/ODIN_RECOVERY.md`](docs/ODIN_RECOVERY.md) - host setup and recovery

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
