# SVE-2026-3546 / CVE-2026-21155 - Exynos 1380 (`s5e8835`) port for Galaxy A35 5G

Download-mode research port of the public SVE-2026-3546 proof of concept
(Gabriel2392) to the Galaxy A35 5G, plus a full static and on-device map of the
`s5e8835` bootloader.

> **Safety:** this repository is research material for a device you own. The
> KEY2 fuse step is irreversible and has destroyed a device once. Nothing here
> is a flashing or fusing service. Read [`docs/KEY2_STATUS.md`](docs/KEY2_STATUS.md)
> before doing anything on hardware.

> **Fuse status:** every *reversible* stage of the chain is now built and
> hardware-verified. The remaining irreversible test is A35's KEY2 program
> (`SMC 0xc2001014, sel=0x1` with the 0xa0-byte struct) and use-key enable
> (`sel=0x2`), followed by flashing the matching re-signed BL in the same
> session (`docs/A35_KEY2_ABI.md`). M35's `0x16`/`0x17` selectors do not exist
> on A35. EL3/BL1 ROM is not in the OTA, so EL3 validation order and BL0
> acceptance of the re-signed chain can only be answered by a one-way test;
> there is no known recovery path. Armed runs are explicit opt-in
> (`--irreversible --confirm FUSE-A35`) on an expendable device.
> **No fuse, no OTP write and no re-signed-image flash was performed on the
> working phone by this work.**

**Status (2026-12-24):** EL1 execution, MMU-on code execution from LK text,
MMU-on `blk_bread`/`blk_bwrite`, verified scratch flash engine, text-resident
SMP worker wrapper, live fail-closed identity/PIT preflight, read-only OTP
fingerprint, A35 KEY2 ABI discovery, and staging + in-RAM FNV32 verification
of the complete 38.7 MiB re-signed BL bundle and 416 B op table are **all
proven on hardware**. 19/19 Unicorn self-tests PASS, including a full 12-image
flash emulation and A35 single-session `0x1`→`0x2`→MMU-on fuse+flash ordering.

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

The installed bootloader partition (`epbl`, pulled from the device with root,
2026-12-23) matches the analysed `sboot.bin` byte-for-byte in the LK slice;
the only differences are in the pre-LK bl2/pad area (`0x97000..0xa0ff9`, data
on the device, zeros in the shipped tar). Live LK version was confirmed as
`A356EXXUBEZJ2` via `flash_images.py --preflight`.



> **Sacrificial device only.** The fuse is one-way and no recovery path (EUB /
> test points) is documented for the A35. A failure after the fuse leaves a
> phone with no boot, no USB and no Download Mode. Running this on the working
> phone is not a supported use.

### 1. Requirements

## What has been established (hardware PASS)

| Area | Result | Evidence / command |
|---|---|---|
| EL1 code execution | payload runs at EL1, MMU off, and replies over USB | `A35EL1OK`, `proof`, OTP scan, fuse-payload self-test |
| Download protocol | LOKE handshake, PIT, op 102 staging, cursor-walk write into LK BSS | `docs/A35_PROTOCOL_MAP.md` |
| Session / TX map | `0xf4f0031e` session, `0xf4c48fa8`/`0fb0` TX trampolines | `docs/A35_PROTOCOL_MAP.md` |
| MMU map | text `0xf4800000..0xf4944c28` is EL1 RO+X; BSS cave `0xf4ce2000` is RW+**PXN** (first SMP hook faulted there) | `docs/A35_STRATEGY_C_SMP.md` §4 |
| MMU-on code execution | MMU-off payload copies stage-2 into RO+X text padding `0xf493c980`, re-enables MMU via `0xf481db4c`; stage-2 runs under LK's page tables (`SCTLR_EL1=0xc5183f`, M=1, C=1) | `a35_exec.py text-blk-probe` (`S2ALIVE!`, `TTBR0_EL1=0xf49f2000`, `TCR=0x11b51c351c`) |
| MMU-on block read | `blk_bread(buf, dev=0, start=0x14000, count=0x200)` returns status 0 and `firmware/sboot.bin[0:32]` byte-for-byte | `text-blk-probe`, `docs/A35_STRATEGY_C_SMP.md` §5.1 |
| MMU-on block write | 512-byte `blk_bwrite` to disposable `fmp_selftest` sector `0x11d580`, readback == 32-byte pattern, `match=1`, original restored; all 5 statuses 0 | `a35_exec.py text-write-probe` (`08c15e6`, `01aae97`) |
| Block I/O ABI | `start` is in **512-byte sectors**, `count` is in **BYTES**, `dev` is the **PIT lun** (0/1/4 confirmed) | LK callers `0xf4823974 lsl w3,w10,#9`, `0xf4850b74 mov w3,#0x200`; `text-dev-probe` (BOOTLOADER, FLD, LDFW, TZSW matched) |
| Scratch flash engine | MMU-on RAM-op-table engine `<QIIQII`: save original → four verified 0x200 B writes → restore → read-only compare; **20/20 frames**, all statuses/mismatches 0, target restored; fail-closed abort on first error (6 reasons) | `a35_exec.py text-flash-test`, `tools/emu_flash_errors.py` |
| Multi-dev `dev == lun` | dev 0 BOOTLOADER, dev 1 FLD, dev 4 LDFW/TZSW all status 0 with matching headers | `a35_exec.py text-dev-probe` |
| Text-resident SMP wrapper | 64 B `bti jc` + `pacibsp`/`autibsp`/`ret` getter at `0xf493c980`; `[0xf4f00690]` patched to text; called with the worker ABI (`blr x9`, x0=job), **7/7 frames**, marker `0x1337c0de`, EL1 MMU-on, `w0=0x1234` | `a35_exec.py smp-text-hook`, `tools/emu_smp_text.py` |
| Live fail-closed preflight | live LK version `A356EXXUBEZJ2`, OTP `x0` status `0/0/0`, live PIT 49 partitions, signatures, HMAC triangle, `otp_data`, 12-entry op table all OK | `flash_images.py --preflight --port COMx` |
| Read-only OTP fingerprint | 18 zero-arg read selectors, 73/73 frames, all `x0=0` (live/unblocked for reads); `x2` holds OTP data (`0x101/0x112/0x113=1`, `0x106/0x108/0x109=0xb`, `0x10d=0x1d8`, `0x100/0x102/0x114` info words in x0/x1) | `a35_exec.py otp-fingerprint`, `docs/A35_OTP_READ_FINGERPRINT.md` |
| **A35 KEY2 OTP ABI** | mapped from 110 LK `[OTP]` strings: `0x1` program KEY2 (`0xa0`-byte struct), `0x2` enable use-key, `0x100` check, `0x101` read use-key; **M35's `0x16`/`0x17` do not exist on A35** (Unicorn PASS) | `docs/A35_KEY2_ABI.md`, `tools/emu_a35_key2_abi.py` |
| Full-image staging | complete 38.7 MiB (`0x24f2358`) re-signed BL bundle + 416 B op table staged in RAM and FNV32-verified in RAM MMU-on: **5/5 frames**, fnv `0xcda02db9` / `0xa2d865a4` matching offline plan; no `blk_bwrite`, OTP or flash | `flash_images.py --stage-verify --resume --port COMx` |
| MMU-off block I/O | **not viable**: `blk_bwrite`/`blk_bread` hang the UFS ring; resolved by using the MMU-on text stage-2 | `docs/A35_INCIDENT_2.md` |
| Signing profile & re-signer | `signer.py check` on stock BL -> `"ok": true`; `android-resigner` A35 config; AP/CP/CSC re-sign validated | `docs/A35_SIGNING_PORT.md`, `AP_RESIGNED.tar.md5` |
| Own key set | fresh keys, re-signed BL verifies, `HMAC(KEY2, st1_pub[:136])[:32] == fld` footer | `docs/KEY2_STATUS.md` |
| OTP ABI / single-session | SMC `0xc2001014` ABI self-consistency, single-session `0x16`→`0x17`→`0x101`→flash ordering (mocked EL3), 6 response hypotheses, 3 fail-closed negatives — **Unicorn only** | `tools/emu_otp_abi.py`, `tools/emu_fuse_flash.py` |

## What is left

Everything reversible is done and hardware-verified. What remains:

| # | Item | Type | Status | What remains |
|---|---|---|---|---|
| 1 | EL3 validation order / charge-pump & error semantics for `0x1`/`0x2` on `s5e8835` | **irreversible unknown** | Unresolvable offline | A35 ABI (`0x1`/`0x2` + 0xa0 struct) confirmed from LK code (`emu_lk_otp_real.py`); EL3/BL1 ROM is not in the OTA. A non-zero return is not proof of "nothing happened". |
| 2 | BL0 accepting the re-signed `fld.bin` with new KEY2 | **irreversible unknown** | Unresolvable offline | Wrong ST1 HMAC/signature chain = no boot and no Download Mode. |
| 3 | Recovery path (EUB / test points) | planning | none known | Without one, any post-fuse failure is a hard brick. |
| 4 | Sacrificial device + explicit go/no-go | decision | pending | The fuse is one-way; run the test only on a sacrificial device. |
| 5 | Armed fuse → flash on sacrificial hardware | irreversible | Unicorn PASS only | Single-session A35 `0x1`→`0x2`→MMU-on flash ordering + fail-closed gates verified with mocked EL3 (`tools/emu_a35_fused_flash.py`, 40/40 frames); `--flash` available with explicit opt-in. |

Details and gates: [`docs/KEY2_STATUS.md`](docs/KEY2_STATUS.md),
[`docs/FUSE_PATH_DESIGN.md`](docs/FUSE_PATH_DESIGN.md).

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
   (`0xf480fe9c`) and `blk_bread`/`blk_bwrite` are callable directly, and the
   RAM op-table flash engine runs fail-closed (abort frame + halt on first
   non-zero status or mismatch).

## Key addresses at a glance

| What | Address |
|---|---|
| LK base / end | `0xf4800000` / `0xf6000000` |
| LK text (EL1 RO+X) | `0xf4800000 .. 0xf4944c28` |
| Text stage-2 destination | `0xf493c980` (`0x680` zero padding) |
| BSS cave `0xf4ce2000` | RW, **PXN** - do not execute code there |
| Session object | `0xf4f0031e` |
| TX trampoline (hijack slot) | `0xf4c48fa8` |
| `CONTEXT_RESTORE` / `CLEAN_DCACHE` / `LDP_BR_X2` | `0xf493c8e0` / `0xf481d6e0` / `0xf4827a18` |
| `MMU_DISABLE` / `MMU_ENABLE` | `0xf481dba4` / `0xf481db4c` |
| SMP getter slot (Strategy C hook) | `0xf4f00690` (orig `0xf4864b4c`, now `0xf493c980` in hook test) |
| Payload staging (big RX) | `0xc5000000` |
| Full-image bundle / op table / verify / save | `0xc5300000` / `0xc8000000` / `0xc7800000` / `0xc8100000` |
| `blk_bread` / `blk_bwrite` | `0xf4847ba0` / `0xf4847d9c` |
| OTP staging `otp_data` / fuse status | `0xe0002000` / `0xe0003000` |
| OTP SMC / read selectors | `0xc2001014` / `0x101`, `0x112`, `0x113` |
| Param image / item 4 | `0xf4c7d6b4` / `0xf4c7d8c4` |
| Reset stub, `INFORM3`, `reboot_in_bl` | `0xf48023fc`, `0x1186080c`, `0x11863c00` |
| Live LK version string | `0xf49544fd` (`A356EXXUBEZJ2`) |

Full table with evidence: [`profile/a35-s5e8835.json`](profile/a35-s5e8835.json).

## Layout

```
profile/a35-s5e8835.json   resolved addresses with evidence
docs/                      write-ups (index in docs/README.md)
tools/lk.py                capstone-based LK analysis helper
tools/find_lk.py           s5e8835 resolver probe (from yuki493)
tools/probe2.py            extra resolver rows (control_fns, block wrappers)
tools/analysis*.py         the searches that resolved each address
tools/payloads.py          keystone payloads, text stage-2, flash engine, SMP wrapper,
                           live-identity + fuse-SMC sequences
tools/a35_exec.py          download-mode client: text-blk-probe, text-write-probe,
                           text-flash-test, smp-text-hook, text-dev-probe,
                           live-identity, dump/scan/otp/mmu actions
tools/flash_images.py      offline + live fail-closed preflight, --stage-verify
                           (--flash requires --irreversible --confirm FUSE-A35)
tools/flash_image_plan.py  offline 12-image op-table planner
tools/tzar_decode.py       LZ4 legacy-frame decoder for tzar.img + ELF/string survey
tools/secure_img_info.py   offline header/entropy/region survey of LUN-4 secure images
tools/fuse_payload.py      legacy fuse/flash payload generator
tools/fuse_client.py       fail-closed fuse driver (self-test by default)
tools/preflight.py         Phase-0 offline + live-PIT preflight
tools/emu_*.py             13 Unicorn self-tests (all PASS), including:
                           emu_flash_images.py  full 12-image flash end-to-end
                           emu_fuse_flash.py    single-session 0x16->0x17->flash
                           emu_flash_errors.py  fail-closed abort (6 injections)
                           emu_preflight_failclosed.py  live identity gate
                           emu_otp_abi.py       SMC ABI + 6 mocked-EL3 hypotheses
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

# offline 12-image flash plan (no hardware)
python a35-port\tools\flash_image_plan.py

# run the 13 Unicorn self-tests (no hardware)
python a35-port\tools\emu_stage2.py
python a35-port\tools\emu_stage2_write.py
python a35-port\tools\emu_flash_engine.py
python a35-port\tools\emu_flash_images.py
python a35-port\tools\emu_flash_errors.py
python a35-port\tools\emu_smp.py
python a35-port\tools\emu_smp_text.py
python a35-port\tools\emu_dev_probe.py
python a35-port\tools\emu_live_identity.py
python a35-port\tools\emu_stage_verify.py
python a35-port\tools\emu_preflight_failclosed.py
python a35-port\tools\emu_fuse_flash.py
python a35-port\tools\emu_otp_abi.py
python a35-port\tools\emu_otp_fingerprint.py
python a35-port\tools\emu_a35_key2_abi.py
python a35-port\tools\emu_lk_otp_real.py
python a35-port\tools\emu_a35_fused_flash.py

# hardware (READ-ONLY / RAM-ONLY; each payload spins at the end, so reboot
# into Download Mode between runs; one ODIN->LOKE handshake per boot):
python a35-port\tools\a35_exec.py --port COMx text-blk-probe
python a35-port\tools\a35_exec.py --port COMx text-write-probe
python a35-port\tools\a35_exec.py --port COMx text-flash-test
python a35-port\tools\a35_exec.py --port COMx text-dev-probe
python a35-port\tools\a35_exec.py --port COMx smp-text-hook
python a35-port\tools\flash_images.py --preflight --port COMx
python a35-port\tools\flash_images.py --stage-verify --resume --port COMx

# fuse self-test (arm word 0, SMC unreachable):
python a35-port\tools\fuse_payload.py
python a35-port\tools\fuse_client.py --port COMx --images uh.bin
```

## Hardware verification log (2026-12-24)

All runs reversible; `fmp_selftest` was saved and restored, no OTP write and no
fuse or signed-image flash was executed.

| Run | Result |
|---|---|
| `text-blk-probe` | `S2ALIVE!`, `SCTLR=0xc5183f` (M=1), status 0, `sboot.bin[0:32]` MATCH |
| `text-write-probe` | 5 statuses 0, 512 B pattern written/read back, `match=1`, restored (`count` is bytes, not sectors) |
| `text-flash-test` | 20/20 frames, 7 ops (save, 4 verified 0x200 B writes, restore, compare), restored |
| `text-dev-probe` | dev 0 BOOTLOADER, dev 1 FLD (stock), dev 4 LDFW/TZSW all MATCH -> `dev == lun` |
| `smp-text-hook` | 7/7 frames, marker `0x1337c0de`, EL1 MMU-on, `w0=0x1234`, `[0xf4f00690]=0xf493c980` |
| `flash_images.py --preflight` | live version `A356EXXUBEZJ2`, OTP `0/0/0`, live PIT 49 partitions, signatures/HMAC/`otp_data`/op table OK |
| `flash_images.py --stage-verify --resume` | 5/5 frames, `"S2STGOK!"`, bundle FNV `0xcda02db9`, op FNV `0xa2d865a4`, lengths `0x24f2358`/`0x1a0` |

## Safety and scope

- The KEY2 fuse is one-way. A wrong fuse, or a fuse without the matching
  re-signed boot chain, bricks the phone.
- Flashing a re-signed BL without fusing is also a one-way trust transition:
  after it, stock firmware is refused (SVE-2026-3546 issue #24).
- The only prior `s5e8835` fuse attempt (SM-M356B) left a device with no boot,
  no USB and no Download Mode.
- The exploit is fixed in the November 2026 SMR; patched devices are out of scope.
- Re-signed artifacts in this project use test keys. **Do not flash them** on an
  unfused device.
- Every stage-2 payload ends in `b spin` (DAIF masked), so the phone stops
  answering after each run; power-cycle into Download Mode before the next one.

## Reading order

1. This README
2. [`docs/KEY2_STATUS.md`](docs/KEY2_STATUS.md) - what is done, what is left, the risks
3. [`docs/A35_STRATEGY_C_SMP.md`](docs/A35_STRATEGY_C_SMP.md) - MMU map, Strategy C, text stage-2, flash engine, Stage C wrapper
4. [`docs/A35_PROTOCOL_MAP.md`](docs/A35_PROTOCOL_MAP.md) - how the exploit works
5. [`docs/FUSE_PATH_DESIGN.md`](docs/FUSE_PATH_DESIGN.md) - fuse-path strategies and gates
6. [`docs/A35_RESOLVER_ZJ2.md`](docs/A35_RESOLVER_ZJ2.md) - the resolver rows
7. [`docs/A35_SIGNING_PORT.md`](docs/A35_SIGNING_PORT.md) - the signing pipeline
8. [`docs/A35_INCIDENT_1.md`](docs/A35_INCIDENT_1.md) / [`A35_INCIDENT_2.md`](docs/A35_INCIDENT_2.md) - what happened on hardware (and how MMU-off block I/O was superseded)
9. [`docs/WINDOWS_TRANSPORT.md`](docs/WINDOWS_TRANSPORT.md) / [`docs/ODIN_RECOVERY.md`](docs/ODIN_RECOVERY.md) - host setup and recovery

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
| MMU / PXN | memory management unit / privileged execute-never |
| `UL_KEYS` | scratch partition; also the name in the "download failed" message |
| `fmp_selftest` | 1-block disposable PIT partition used for reversible block-write tests |

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| COM port fails with "device not functioning" / write timeout | payload spinning with DAIF masked | power-cycle into Download Mode |
| Handshake returns no `LOKE` | one-shot handshake already used in this boot | reboot into Download Mode |
| Odin does not detect the phone | Samsung modem driver issue on the PC | see `docs/WINDOWS_TRANSPORT.md` |
| `download failed detected: UL_KEYS` | interrupted download | stock flash with `HOME_CSC` (`docs/ODIN_RECOVERY.md`) |
| Reply mismatch right after a hijack | payload TX bytes left in the pipe | drain the port / reconnect |
| `normal reply first - re-triggering` | async cursor-walk arm write has not landed yet | normal; host polls up to 40 x 0.5 s |

## References

- Gabriel2392 / SVE-2026-3546 (upstream PoC)
- bitiza / m356b-key2-research (hardware-verified `s5e8835` chain)
- yuki493 / s5e8835-sboot-probe (resolver probe)
- riccardomarino, jroovy and others in SVE-2026-3546 issues #8 / #14 / #17

No firmware is redistributed here.
