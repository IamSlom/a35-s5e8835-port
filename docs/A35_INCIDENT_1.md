# A35 exploit session 1 - EL1 execution and the `UL_KEYS` download-failed state

Date: 2026-12-22
Device: Galaxy A35 5G (SM-A356E, Exynos 1380 / `s5e8835`)
Firmware: `A356EXXUBEZJ2` (BL `sboot.bin` sha256 `5a84f29aff7b03dfcc46793417c0d107aa71656d6e119fe482a2ea09aa02fe3c`)
Host: Windows, Python 3.12, phone reachable as `USB Serial Device (COM4)` (usbser on the CDC data interface)

> Status: **EL1 code execution observed on the A35.** The device was left in
> the standard Samsung interrupted-download state and is recovered by a stock
> Odin flash. No OTP, fuse, or boot-chain change was involved.

---

## 1. What was run

All steps are non-destructive by design: no flash write, no OTP access, no fuse.

1. `resolve.py` (patched for the s5e8835 slot-register layout) resolved the
   LK slice `0xf1000`, base `0xf4800000`, BSS `0xf4c44000..0xf5087270`.
2. The download session object was mapped statically:
   `0xf4f00322` (mode), `0xf4f00346` (PIT source), `0xf4f0035e` (reply pointer),
   `0xf4f00366` (error-reply destination).
3. The TX trampoline pair was located: `0xf4c48fa8` (every reply) and
   `0xf4c48fb0` (error replies), initialised to `0xf480fe9c` / `0xf480febc`.
4. A `read` through the PIT source pointer was attempted.
5. A proof payload was assembled with keystone and booted via the
   TX-trampoline hijack:
   `error reply -> *0xf4c48fa8 (CONTEXT_RESTORE 0xf493c8e0) -> CLEAN_DCACHE
   (0xf481d6e0) -> LDP_BR_X2 (0xf4827a18) -> MMU_DISABLE (0xf481dba4)
   -> payload at 0xc5000000`.

## 2. Observations

### 2.1 PIT source pointer is not host-relocatable on this build

Writing `0xf4800000` to `0xf4f00346` and setting mode `1` still returned the
stock PIT:

```
7698341231000000434f4d5f54415232533545383833350005...
^ 0x12349876  ^ count 0x31   "COM_TAR2S5E8835"
```

The op-101 handler re-initialises that field (`str` of the buffer base at the
sub-op entry) before streaming, so the M35-style "repoint the PIT pointer for an
arbitrary read" primitive does not exist in this shape here.

### 2.2 The decompressor cursor walk does reach LK memory

The proof payload could only execute if all of these writes had landed at their
computed addresses through the cursor walk:

| write | target | distance from `0xc5000000` |
|---|---|---|
| context frame | `0xe0000000` | `0x1b000000` |
| stack | `0xe0100000` | `0x1b100000` |
| reply pointer | `0xf4f0035e` | `0x2ff0035e` |
| TX trampoline | `0xf4c48fa8` | `0x2fc48fa8` |

The payload executed, so the walk and the BSS writes are proven on this build.

### 2.3 EL1 execution observed

The proof payload calls LK's USB TX (`0xf480fe9c`) with the literal
`"A35EL1OK"` before setting a DRAM marker and requesting a reboot.

The arming command's own reply arrived normally (`66 00 00 00 00 00 00 00`),
i.e. the trampoline value was not yet visible to that reply. The hijack fired
on the **next** TX, one command later:

```
RuntimeError: reply mismatch: sent 102/0 got 0x45353341
```

`0x45353341` is `"A35E"` and `0x4B4F314C` is `"L1OK"`. The string is built at
runtime from `movz/movk` and does not exist anywhere in the payload bytes or in
any host-written buffer, so this is direct evidence that the payload ran at EL1
and called the TX function itself.

### 2.4 Device state afterwards

The payload requested a reboot (`reboot_in_bl`, `0x11863c00` bit 1). The next
boots show:

```
download failed detected: UL_KEYS
An error has occurred while updating the device software
```

## 3. Root cause of the `UL_KEYS` screen

Same mechanism as `TEST_RECORD_DLEXEC.md` T3 in the M35 research: a reset in
the middle of a download session leaves **PARAM item 4** (download status word)
non-zero, and `sbl_check_download()` reports "download failed" on the next
boot. `UL_KEYS` is the scratch partition the session wrote to.

This is a state flag, not a trust-chain failure. The bootloader is intact and
still enumerates as `04e8:685d`.

## 4. Recovery

1. Plain reboot - may boot Android directly.
2. Otherwise: Odin flash of the stock firmware set from the same build
   (`BL + AP + CP + HOME_CSC` keeps user data; `CSC` wipes).
3. Host driver: the phone's CDC interface had been bound to `usbser` for the
   COM port. Uninstall `USB Serial Device` in Device Manager and replug so the
   Samsung driver is restored for Odin.
4. Advanced (not needed if 2 succeeds): M35's T3 cleared item 4 through the
   exploit with `param_set(4, 0, save=1)`.

## 5. Established vs unknown

Established:
- The TX-trampoline -> `CONTEXT_RESTORE` -> `CLEAN_DCACHE` -> `LDP_BR_X2` ->
  `MMU_DISABLE` chain reaches EL1 on the A35, and a payload of our own runs.
- The decompressor cursor walk writes to LK BSS at computed addresses on the
  A35.
- One LOKE session per Download Mode boot; after a session the protocol stops
  answering until a reboot.
- The reply stream desynchronises after a hijack: the payload's own TX bytes
  are left in the pipe for the next read.

Unknown:
- Whether the PIT-source pointer can be relocated by another field.
- Whether a payload can return to the LK download loop instead of resetting
  (the M35 P0 recommendation).
- OTP/fuse behaviour on s5e8835 - **never attempted here**; the one M35 attempt
  destroyed its device.

## 6. Lessons for the next session

1. **Do not reset the device from the first payload.** Return to the download
   loop, or at least leave a status mailbox readable in the same boot.
2. **Drain the serial/USB input before every command** after a hijack, or the
   next command reads the payload's leftovers as its reply.
3. **Do not trust mode-flag experiments without a clean session.** The first
   PIT-read attempt set mode `1`, which contaminated the following marker test.
4. **Prefer minimal-walk staging.** Staging the context near `OUT_BASE`
   instead of `0xe0000000` removes 0x1b000000 of walk per buffer, which also
   reduces the failure surface.
5. `UL_KEYS` scratch writes and the download-failed flag are expected
   side effects; a stock flash restores both.
