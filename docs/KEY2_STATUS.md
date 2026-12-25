# KEY2 fuse - status on the A35 (`s5e8835`)

> **Fuse status:** All *reversible* stages of the flash phase are built
> and hardware-verified (MMU-on text stage-2, `blk_bread`/`blk_bwrite`, scratch
> flash engine, live preflight, and full-image staging with RAM FNV32 check).
> The remaining blockers are the **irreversible** OTP ABI (`0x16`/`0x17`
> actually writing KEY2 on silicon), BL0 acceptance of the re-signed chain,
> and the lack of a recovery path. Fusing without a matching flash bricks the
> phone, so no armed run may be attempted on the working device;
> `fuse_client.py --armed` and `flash_images.py --flash` require `--irreversible --confirm FUSE-A35`.

> The KEY2 fuse is irreversible. There is no dry run. The only fuse attempt on
> an s5e8835 device (SM-M356B, `bitiza/m356b-key2-research`) never came back:
> no boot, no USB, no Download Mode.

## Done

| Item | Evidence |
|---|---|
| EL1 code execution on A35 | payload sent `A35EL1OK` over LK's USB TX |
| Write primitive (decompressor cursor walk) | required for the chain above |
| Session/trampoline map | `A35_PROTOCOL_MAP.md` |
| Block I/O addresses + sector shift | `blk_bread 0xf4847ba0`, `blk_bwrite 0xf4847d9c`, shift 9 |
| Param save helper | `0xf485eb14`, image at `0xf4c7d6b4` |
| Reset path | `0xf48023fc`, `INFORM3 0x1186080c`, `reboot_in_bl 0x11863c00` |
| `s5e8835` signing profile | `signer.py check` -> `"ok": true` |
| `android-resigner` s5e8835 config | built and validated through the BL path |
| AP-side resign rules | `AP_RESIGNED.tar.md5` produced (all AP images CodeSigned, `system_dlkm` rule added) |
| OTP read selectors on A35 | `0x101`/`0x112`/`0x113` return `0` (unfused baseline, read-only) |
| Fuse payload self-test on A35 hardware | preflight passed (`marker 0x110`), `smc16 = smc17 = 0` - the SMC was never reachable with the arm word 0 |
| Block I/O from an MMU-off payload | **NOT viable MMU-off**: `blk_bwrite`/`blk_bread` hang the UFS ring (`A35_INCIDENT_2.md`). Superseded by the MMU-on text stage-2 below; no persistent write was made in the MMU-off tests |
| LK memory dump channel | payload reads LK memory and streams it over USB in 8-byte chunks; the COM flow is `dump-arm` + `dump-trigger` (fresh process, trigger sent once) |
| ST2 verification key location | **not in LK RAM**: runtime scan of all BSS for BE `x`, LE-limb `x`, BE `y` returned no hits -> keys live in EL3 -> Strategy B impossible |
| v3 SMP worker dispatch table | runtime dump of `0xf4f00620..0xf4f00698` (2026-12-24); callbacks at `0xf4f00670..0xf4f00690` are writable BSS pointers used in ordinary download sessions (`A35_STRATEGY_C_SMP.md`) |
| Strategy C -> text stage-2 | first hook at NX cave `0xf4ce2000` faulted; **text stage-2 route hardware-verified**: MMU-off payload writes stage-2 into RO+X text `0xf493c980`, re-enables MMU via `0xf481db4c`, `blk_bread` status 0 + `sboot.bin[0:32]` MATCH; text-resident PAC/BTI SMP getter at `0xf493c980` with `[0xf4f00690]` patched passed 7/7 frames (`marker 0x1337c0de`, EL1 MMU-on, `w0=0x1234`) (`smp-text-hook`); `dev=lun` 0/1/4 confirmed (`text-dev-probe`); `docs/A35_STRATEGY_C_SMP.md` §§4-7 |
| MMU-on block write + scratch flash engine | **Hardware PASS**: `text-write-probe` 512 B write/readback/restore on `fmp_selftest` (`count` in bytes, `start` in 512-B sectors), 5 statuses 0, `match=1`; `text-flash-test` RAM-op-table engine 20/20 frames, 7 ops, restored; fail-closed abort on first status/mismatch (6 injection tests in `emu_flash_errors.py`) |
| Live preflight + full-image staging | **Hardware PASS**: `flash_images.py --preflight` live version `A356EXXUBEZJ2`, OTP `0/0/0`, live PIT 49 partitions, signatures/HMAC/`otp_data`/op table OK; `flash_images.py --stage-verify --resume` staged full 38.7 MiB re-signed BL bundle + 416 B op table and verified FNV32 in RAM (5/5 frames, `0xcda02db9`/`0xa2d865a4`), no `blk_bwrite`/OTP/flash |
| Unicorn end-to-end validation | 13/13 `tools/emu_*.py` PASS: full 12-image flash (38/38 frames, 24 block calls), single-session `0x16`→`0x17`→`0x101`→flash with mocked EL3 + 3 fail-closed negatives, 6 mocked-EL3 OTP ABI hypotheses, 6 preflight fail-closed cases |
| Fresh key set + HMAC triangle | generated locally (`a35-port/keys-test`), BL re-signed with it, `check ok: True` against our own public keys, `HMAC(KEY2, st1_pub[:136])[:32] == fld` footer |
| Re-signed BL produced offline | `BL_..._RESIGNED.tar.md5` (test keys, do not flash) |
| Stock BL + PIT archived | `a35-port/firmware/` |

## Left

| # | Item | Type | What exactly |
|---|---|---|---|
| 1 | A35 fuse payload | build | All reversible stages are **DONE and hardware-verified** (preflight, MMU-on block read/write, scratch flash engine, live identity/PIT gate, full 38.7 MiB bundle + op table staging with RAM FNV32; fail-closed abort; 13/13 Unicorn PASS). **Remaining test:** real A35 KEY2 fuse + re-signed BL flash on a sacrificial device — on a sacrificial device with explicit opt-in after resolving items 2–5. |
| 2 | `0x16`/`0x17` actually writing KEY2 | **irreversible** | Unknown on s5e8835. EL3 may reject the write, or a non-zero return may not mean "nothing happened". Only one real attempt exists (M35) and it bricked the device. |
| 3 | BL0 accepting the re-signed `fld.bin` | **irreversible** | Unknown. After the fuse, BL0 verifies `fld.bin` with KEY2; if our ST1 HMAC/signature chain is wrong the phone cannot boot and Download Mode is gone. |
| 4 | Recovery path (EUB/test points) | planning | No reliable path is known for A35. Without one, any post-fuse failure is a hard brick. |
| 5 | Sacrificial device + go/no-go | decision | The fuse must not be attempted on the only working phone. |

## What the fuse requires

1. A fresh key set: 32-byte HMAC secret, `st1`/`st2r`/`st2t` EC keys, AVB RSA key
   (`signer` key layout: `hmac.bin`, `4/st1.pem`, `4/st2r.pem`, `4/st2t.pem`,
   `avb.pem`, `avb.pubkey`). The 32-byte KEY2 fuse value is derived as
   `HMAC-SHA512(hmac.bin, st1_pub[:136])[:32] XOR hmac.bin` (see `tools/key2.py`),
   not raw `hmac.bin`.
2. The full BL image set re-signed, with `fld.bin`'s ST1 footer carrying
   `HMAC-SHA512(KEY2, st1_pub[:136])[:32]`.
3. `otp_data` (192 bytes): `key[128]`, `key_len`, `crc32(key)`, `reserved[3]`.
4. One session: write KEY2 (`0x16`), enable it (`0x17`), then flash the matching
   re-signed BL - no reboot in between. Fuse without flash bricks; flash
   without fuse bricks.
5. A recovery path you have tested.

## OTP read baseline (A35, 2026-12-23)

First on-device read of the OTP state selectors from an EL1 payload
(`a35_exec.py otp-scan`, payload `OTP_SCAN`):
no write/use selector was issued.

| Selector | `x0` returned |
|---|---|
| `0x101` | `0x0` |
| `0x112` | `0x0` |
| `0x113` | `0x0` |

Interpretation: this is the **unfused baseline**. Per the M35 analysis the
return polarity ("KEY2 active") is uncharacterized, so `0` cannot be read as a
positive statement beyond "no error and no active key state". The device was
left spinning by the payload and needs a power-cycle; the `UL_KEYS`
interrupted-download flag may reappear and is cleared by a stock flash.

## Lessons from the issue tracker (SVE-2026-3546)

Reviewed 2026-12-23 (all 31 issues, threads of #18/#19/#20/#24/#30).

| Issue | What happened | Consequence for our A35 work |
|---|---|---|
| #20 (SM-S908B) | `flash_and_fuse.py` used the **prebuilt** `loader/bundle.bin`, which was signed with different keys than `signer/keys/`. KEY2 was fused, the mismatched BL flashed, and the phone went permanently dead. | Never use prebuilt bundles. Fuse and flash must use the *same* key set, built from our own `_RESIGNED` files. |
| #24 (SM-A336E) | After resigning, the device only accepts firmware signed with the owner's keys; stock firmware is refused. `UL_KEYS` disappeared after flashing the matching resigned BL. | The re-sign is a one-way trust transition. Our A35 has not been transitioned - keep it that way. |
| #18 (SM-S908B) | Post-fuse `UL_KEYS` state; recovered by flashing the matching resigned BL (and vbmeta handling). | `UL_KEYS` after a fuse is expected; only a matching resigned BL clears it. |
| #19 | `odin4` rejects `AP_RESIGNED.tar.md5` because `android-resigner.json` is not a partition. Workarounds: Odin3, Brokrr, or flashing vbmeta separately. | Use Odin3 on Windows for resigned APs, or strip the JSON. |
| #30 | Audit: `flash_and_fuse.py` has no live PIT/BL/rollback identity preflight, and the payload fuses before checking the flash table. | Our A35 payload must validate model/PIT/BL/rollback and fail closed *before* the first OTP SMC. |
| #8/#14 | The SVE is fixed in the November 2026 SMR. | A patched A35 is not a target; ours is an October build. |

## Irreducible unknowns

- Whether EL3 accepts `0x16`/`0x17` on this silicon (the M35 attempt is the only
  data point and it bricked).
- Whether BL0 boots a chain re-signed with the new KEY2.

Both can only be answered by spending a device.

## Safety gates (from the M35 retrospective)

- [x] stock firmware of the exact build archived (`firmware/`)
- [x] key custody and independent verification of the HMAC triangle (`keys-test/`, `preflight.py`)
- [x] non-destructive tests pass repeatedly (read-back, block I/O + restore on scratch, payload reset)
- [x] fuse/flash payload fail-closed negatives verified in Unicorn (`emu_fuse_flash.py`, `emu_flash_errors.py`, `emu_preflight_failclosed.py`); [ ] invalid-table abort on hardware
- [ ] post-fuse state observable (payload returns to Download Mode or a mailbox
      that the next session can read) - cannot be tested without spending a device
- [ ] sacrificial device and accepted total loss
- [ ] explicit go/no-go

## Recommendation

Finish everything reversible first. On a working main phone the fuse is not
justified; if it is ever done, it should be on a second, expendable unit with a
recovery path.
