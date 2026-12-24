# KEY2 fuse path - design for the A35 (`s5e8835`)

Status: design only. Nothing in this document has been executed. The fuse is
irreversible and the only prior attempt on this SoC destroyed its device.

---

## 1. Goal and non-goals

Goal: after a successful run, the phone boots a boot chain signed with the
operator's own keys, with the matching KEY2 fused, without losing Download Mode.

Non-goals: unlocking the user's bootloader for its own sake, bypassing
somebody else's device, or running the fuse on a device that cannot be lost.

## 2. Hard constraints (from the research)

| Constraint | Source |
|---|---|
| Fuse and matching flash must happen in one session, no reboot | M35 research, `KEY2_FUSE_STEP_BY_STEP.md` |
| Fuse without flash bricks; flash without fuse bricks | same |
| No dry run exists for the OTP write | yuki probe findings / safety notes |
| The only s5e8835 fuse attempt (SM-M356B) ended in a hard brick | m356b-key2-research |
| Unverified OTP selectors can crash EL3 (observed with `0x100` + synthetic key) | this project |
| Block I/O from a hijacked reply context hangs the UFS ring | this project, `A35_INCIDENT_2.md` |
| A prebuilt bundle signed with different keys = guaranteed brick | SVE issue #20 |

## 3. The OTP ABI (evidence)

From LK's own secure-boot decision code (`0xf488a9d0`, helpers
`0xf481966c`, `0xf4819478`, `0xf48193d0`):

```
SMC  x0 = 0xC2001014, x1 = selector, x2 = argument, x3 = 0
  0x100  check ROM secure boot key     x2 = &otp_data
         -> 0      : key valid (already programmed, matches)
         -> 0x3000213 : invalid key
         -> 0x3000214 : not programmed yet
  1      program ROM secure boot key   x2 = &otp_data
  0x1003 OTP software block enable     x2 = 0
  0x101/0x112/0x113  state reads       x2 = 0   (returned 0 on the A35)

otp_data (192 bytes): key[32], zero padding, key_len at +0x80,
                      crc32(key) at +0x84, reserved zeros
```

The `0x16`/`0x17` selectors used by the upstream payload are **not**
supported by any A35 BL component and are not evidenced on this SoC.

## 4. Design space for the flash phase

### 4.1 Strategy A - payload does the flashing (upstream style)

Payload calls `blk_bwrite` directly.

- On A35: hangs the UFS ring (`A35_INCIDENT_2.md`). **Deprecated.**

### 4.2 Strategy B - patch verification, flash from the host

1. Payload overwrites the in-RAM ST2 public key used by the download path
   with the operator's key (BSS write, our primitive supports BSS).
2. Host flashes the re-signed BL through the normal download path
   (the path Brokkr uses successfully).
3. Payload fuses KEY2.

Advantages: uses LK's own UFS code (proven on this device); no block I/O from
our context.
Unknowns: where exactly the verification key lives in RAM (findable with the
memory-dump channel), whether LK re-reads it per image, and whether the
patched key survives the flash processing.

Evidence gathered 2026-12-23 that puts this strategy at risk: LK's
`[CM] set publick_key` function (`0xf4818b88`) hands the ST1 public keys to
EL3 with `SMC(0xC200101D, x1=3, x2=key, x3=len)` - it does not keep them in
RAM. The LK-side verification chain is `GetSignerInfo` / `GetSignerSig`
(`0xf488affc`, `0xf488b108`, `0xf488b120` in the secure-boot decision function
`0xf488a9d0`). If ST2 verification ultimately uses the EL3-held keys,
patching an in-RAM key is impossible and Strategy B fails (Strategy C would
be the only route). Tracing that chain is the next step.

Further evidence (same day): the ECDSA wrapper `em_crypto_verify_signature`
(`0xf48655ac`) is reached only through a runtime-built ops table, and a
runtime scan with our dump channel (`a35_exec.py scan-key` + `scan-trigger`,
payload verified in Unicorn first) searched LK BSS
`0xf4c44000..0xf5087270` for all three representations of the ST2 public key
(big-endian `x`, little-endian-limb `x`, big-endian `y`): **no hits**. The
verification keys are not in LK RAM, they live in EL3.

**Consequence: Strategy B is not possible.** The flash phase must either use
Strategy C (code execution in a real LK thread context) or the fuse cannot be
combined with a matching flash.

### 4.3 Strategy C - in-thread hook (now the primary route)

Hijack a callback that runs in a real LK thread with the MMU on, then do block
I/O there.

**2026-12-24: Strategy C is hardware-proven.** The v3 SMP parallel-download
worker dispatch pointers sit in writable BSS at `0xf4f00670..0xf4f00698` and
are called at `0xf48c0b04`, `0xf48c0740`, `0xf48c0750`, `0xf48c0808`. The
first hook at `[0xf4f00690]` pointed at the BSS cave `0xf4ce2000` and faulted
(PXN under LK's MMU). The working route is now **text stage-2**: the MMU-off
reply payload copies code into RO+X text padding `0xf493c980`, re-enables the
MMU through `0xf481db4c`, and runs MMU-on with LK's page tables. That route
has hardware-proven `blk_bread`/`blk_bwrite`, a fail-closed RAM-op-table flash
engine, and the text-resident PAC/BTI SMP getter (`smp-text-hook`, 7/7 frames,
marker `0x1337c0de`, `[0xf4f00690]=0xf493c980`). Live preflight and full
38.7 MiB bundle + op-table staging with RAM FNV32 verification also passed.
Details and exact results: `A35_STRATEGY_C_SMP.md` and `README.md`.

**Recommendation: Strategy C (proven reversible); do not attempt the fuse on
the working phone.** Strategy B is dead (ST2 verify keys live in EL3).

## 5. Proposed sequence (Strategy B)

All steps in one Download Mode session.

### Phase 0 - host preflight (no writes)

Implemented as `tools/preflight.py` (all checks pass on the A35 BL).

- [ ] Live PIT read; compare model/partition geometry against the expected
      PIT (issue #30 gate).
- [ ] `BL_RESIGNED.tar.md5` verified offline against the operator's keys
      (`signer.py check --keys ...`).
- [ ] HMAC triangle verified: `HMAC(KEY2, st1_pub[:136])[:32] == fld` footer.
- [ ] `otp_data` built from the operator's KEY2; CRC checked.
- [ ] Fuse table built only with the explicit `--irreversible` flag.

### Phase 1 - payload preflight (fail -> report -> RESET, device untouched)

- [ ] Table magic/count/FNV/otp/entry bounds (implemented, self-tested).
- [ ] Live identity gate: read the running LK version string and compare to
      the expected hash in the table (possible with the dump channel).
- [ ] Abort if the arm word is absent (implemented).

### Phase 2 - verification patch (reversible within the session)

- [ ] Write the operator's public key over LK's in-RAM ST2 key.
- [ ] Flash an idempotent stock image to prove the path still works.
- [ ] Restore is always possible: the original key bytes are kept in RAM.

### Phase 3 - flash the re-signed BL (host, normal path)

- [ ] Flash `fld.bin` then `sboot.bin` last (write order matters: last image
      is the one whose failure is most recoverable).
- [ ] Each commit reply checked.

### Phase 4 - fuse (payload SMC, post-fuse failures HALT)

- [ ] `SMC(0xC2001014, 1, &otp_data)` - program.
- [ ] `SMC(0xC2001014, 0x1003, 0, 0)` - software block, if required.
- [ ] Any non-zero return: report and **HALT** (never reset).

### Phase 5 - outcome

- [ ] Success: report, reset, boot the re-signed chain.
- [ ] Fuse rejected: restore the original key, re-flash the stock BL,
      reset to stock (the only designed-in rollback).
- [ ] Anything after a successful fuse: HALT, accept the loss.

## 6. Observability

- Status mailbox in DRAM (`0xe0003000`): marker, SMC returns, reason.
- USB 8-byte reports before reset/halt (proven twice on the A35).
- Halt on any post-fuse failure so the state can be inspected rather than
  silently rebooting (issue #20's failure mode was a silent brick).

## 7. Open questions before an armed run

1. Where does LK keep the ST2 verification key in RAM, and is it re-read?
2. Does the patched key survive the whole flash path?
3. Does the OTP already contain a programmed secure boot key on retail units?
   If yes, no fuse is possible and the project ends there (cannot be tested
   without a disposable device).
4. Does selector `1` actually program KEY2, or a different OTP slot?
5. Does BL0 accept the re-signed chain after the fuse?

Questions 1-2 are answerable on this phone, reversibly. 3-5 need a
sacrificial device.

## 8. Go / no-go checklist

- [ ] Operator can lose the device completely
- [ ] Second identical (or compatible) device or a tested recovery path
- [ ] Stock firmware of the exact build archived
- [ ] Key custody: fresh keys, offline, backed up
- [ ] Phases 0-2 green twice
- [ ] Fuse payload run with an invalid table and the expected abort marker
- [ ] Explicit written decision to spend the device
