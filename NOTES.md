# Handoff notes (for the next session)

Last update: 2026-12-24. Everything reversible; **no fuse, no OTP write**.
Read this first, then `docs/A35_STRATEGY_C_SMP.md`.

- **Hardware PASS (`flash_images.py --preflight --port COM5`, 2026-12-24):**
  live LK version `A356EXXUBEZJ2`, OTP `x0` status `0/0/0` for
  `0x101/0x112/0x113` (real read data is in `x2`, see below),
  live PIT 49 partitions matching local, signatures/HMAC triangle/otp_data,
  12-image op table geometry OK. PREFLIGHT OK, nothing written. Phone wedged
  by the identity payload's spin -> reboot into Odin for `--stage-verify`.
- **Hardware PASS (`flash_images.py --stage-verify --resume --port COM5`,
  2026-12-24):** staged the complete 0x24f2358-byte re-signed BL bundle at
  `0xc5300000` + 0x1a0-byte op table at `0xc8000000` + read-only MMU-on FNV32
  verifier in LK text; 5/5 frames (`"S2STGOK!"`, fnv_bundle `0xcda02db9`,
  fnv_ops `0xa2d865a4`, lengths `0x24f2358`/`0x1a0`) exactly match the offline
  plan. NO `blk_bwrite`, NO OTP write, NO flash. Every reversible piece of
  items 1–5 is now hardware-verified; phone wedged by verifier's spin (reboot).
- **Read-only OTP baseline (`a35_exec.py otp-fingerprint`, 2026-12-24):**
  73/73 frames, 18 zero-arg selectors, all `x0=0` (conduit live/unblocked
  for reads, unlike M35's `0x1000` on `0x113`); `x2` holds OTP read data
  (`0x101/0x112/0x113=1`, `0x106/0x108/0x109=0xb`, `0x10d=0x1d8`,
  `0x100/0x102/0x114` info words in x0/x1). Full table:
  `docs/A35_OTP_READ_FINGERPRINT.md`. `0x16`/`0x17` still never invoked.

## Current state (2026-12-24, after the last action)

- The exploit works: EL1 payloads run via the TX trampoline hijack
  (`boot_payload`), write primitive = decompressor cursor walk, memory read =
  PIT-source read (`a35_exec.py read`) or payload dump channel
  (`dump-arm` + `dump-trigger`).
- Strategy B is **dead**: runtime scan of LK BSS for the ST2 key in 3
  representations found nothing; verify keys live in EL3.
- Strategy C hook surface found: v3 SMP parallel-download worker table at
  `0xf4f00670..0xf4f00698` (writable BSS, populated during ordinary download
  sessions). Hook built for `[0xf4f00690]` (`0xf4864b4c` =
  `ldr w0,[x0,#0x28]; ret`), wrapper at `CODE_CAVE=0xf4ce2000`, Unicorn PASS.
- **First Strategy C hardware run (2026-12-24, `smp-hook --resume`):**
  - cave written, slot patched, trigger transfer COMPLETED,
  - then marker read failed `SerialTimeoutException: Write timeout`, COM5
    vanished; phone rebooted to the download-failed (UL_KEYS) screen; the user
    then rebooted it into Odin/Download Mode.
  - **Root cause (static, from the image): the cave is NX.** LK's MMU maps only
    `0xf4800000..0xf4944c28` (text) as EL1-executable, and it is RO. Everything
    >= `0xf4a33000` (incl. `0xf4ce2000`, BSS, `0xf4f0xxxx`) is RW + PXN; the
    ranges `0xf4944c28..0xf49c27b8` and `0xf49f2000..0xf4a33000` are RO + PXN.
    The worker's `blr` to the NX cave faults -> reset. Full derivation:
    `docs/A35_STRATEGY_C_SMP.md` section 4.
- **Text stage-2 route VERIFIED on hardware (2026-12-24): MMU-on execution
  from code written into RO+X text + `blk_bread` status 0 + real BOOTLOADER
  data.**
  - The reply-context payload runs with the MMU **off**, so stores to LK text
    bypass AP[2]=1 (RO). Text padding `0xf493c980..0xf493d000` is `0x680`
    zero bytes inside the executable range, unreferenced.
  - `payloads.text_stage_payload(stage2)` = writer embedded in a payload; it
    copies the blob to `0xf493c980`, `dc civac`, `ic ialluis`, `tlbi
    vmalle1is`, sets `x30 = 0xf493c980` and `br`s to the `MMU_ENABLE` gadget
    `0xf481db4c` (`sctlr_el1 |= 0x5; isb; ret`); the `ret` lands on stage-2
    with the MMU on (existing TTBR0/TTBR1/TCR/MAIR).
  - `payloads.stage2_block_probe()` (360 B, starts with raw `bti jc`) sends
    4 x 8-byte TX frames `"S2ALIVE!"`, `SCTLR_EL1`, `TTBR0_EL1`, `TCR_EL1`,
    calls `blk_bread(0xc5400000, 0, 0x14000, 0x200)`, invalidates the buffer
    lines, sends 5 more frames: status (u64), buf[0:8], buf[8:16],
    buf[16:24], buf[24:32], then spins.
  - `a35_exec.py text-blk-probe` does handshake -> stage writer/ctx/stack/
    REPLY_PTR -> arm TX_TRAMPOLINE <- CONTEXT_RESTORE -> same session/port (no
    close/reopen), sends `pkt(102,0)` every 0.5 s (max 40) until the normal
    `66 00 00 00` reply stops -> reads 9 frames and compares data to
    `firmware/sboot.bin[:32]`.  If the payload fires on the arming reply
    itself, that reply is kept as frame 0 and the trigger is not sent again.
  - `tools/emu_stage2.py` -> PASS (text copy, 9 frames, blk_bread stub args
    `(0xc5400000, 0, 0x14000, 0x200)`).
  - **Hardware result (all 9 frames):**
    `frame 0 = "S2ALIVE!"`, `sctlr_el1 = 0xc5183f` (M=1, C=1),
    `ttbr0_el1 = 0xf49f2000`, `tcr_el1 = 0x11b51c351c`, `status = 0`,
    `data[0:32] = 98000000 63c6d2a9 64616568 00000000 04000014 00000000
    00006007 00000000` == `firmware/sboot.bin[0:32]` (MATCH; the BOOTLOADER
    partition starts with a binary header, not code).
  - Timing lesson: 3 triggers sent within ms after the arm reply got normal
    replies (async cursor-walk write had not landed). A raw `pkt(102,0)` sent
    shortly after (new process, same live LOKE session) fired the chain on
    its first attempt. The action now polls with 0.5 s sleeps.
  - The phone is now **wedged in stage-2's `spin` loop** (DAIF masked, no
    answer on COM5) -> **must be power-cycled / rebooted into Download Mode
    before the next run** (fresh one-shot handshake after that).

## Session rules learned (important)

- **`ODIN`->`LOKE` handshake answers only once per Download Mode boot.**
  After a process ends, a new process cannot handshake (`short read 0/4`);
  it CAN still send raw commands on the live LOKE session (that's how
  `dump-trigger` works).
- Read-only follow-ups after a session-exit: use `--resume` mode (no
  handshake, `scratch=(8,0x64)`) or do the read **in the same process**
  (`smp-hook` does the marker read itself before returning; `text-blk-probe`
  reads everything in its own process).
- After a payload that spins / resets / hangs the phone, the port disappears
  until reboot; one handshake per Download Mode boot.
- The decompressor cursor walk / `write_mem` is applied asynchronously by the
  SMP worker; the reply to the arming write can arrive before the write lands.
  The next command is the one that sees it (hence the trigger/re-trigger loop).

## Immediate next step

**1. Reboot the phone into Download Mode** (it is spinning in stage-2's `spin`
loop with DAIF masked; COM5 no longer answers). A normal reboot/power-cycle
into Odin/Download Mode gives a fresh one-shot handshake.

**2. Run the block-write probe (built + emulated; first hardware run diagnosed).**
- `blk_bwrite` (`0xf4847d9c`) is a structural mirror of `blk_bread`
  (`0xf4847ba0`): `(buf, dev, start, count)` with vtable slot `+0xb0` vs
  `+0xa8`, same device lookup `0xf4847a0c`. **Units: `start` is in 512-byte
  sectors, `count` is in BYTES** (LK callers: `0xf4823974 lsl w3,w10,#9`,
  `0xf4850ce8`/`0xf4850b74 mov w3,#0x200` with 0x200-byte buffers).
- `payloads.stage2_write_probe()` (880 B, embedded at `payload+0x400`,
  total writer payload 1904 B) reads the original sector, saves 512 bytes,
  writes `WRITE_PATTERN` + `0xA5` filler, reads back and compares, then
  restores the original 512 bytes and verifies the restore. 16 x 8-byte
  frames starting with `S2WRITE!`. Default `count=0x200` (512 bytes).
- Safe target: `fmp_selftest` (lun 0, PIT start 146096 blocks of 0x1000,
  blocks=1 -> sector `0x11D580`, 8 sectors available). The host action
  derives `sector = start * 8` from the **runtime PIT** (parsed with
  `pit_info.parse(..., strict=False)` because runtime PIT is 0x2000 bytes
  with a longer trailer than the standalone PIT file) and refuses if
  blocks < 1 or lun != 0. Never CACHE or bootloader. `--resume` attaches
  without handshake to a live LOKE session.
- `tools/emu_stage2_write.py` -> **PASS** (text copy, 16 frames, 5 block
  calls, pattern/filler, match=1, full 512-byte restore).
- **First hardware run (`text-write-probe --resume`, `count=1`)**: all 5 block
  calls returned status 0, original sector all zeros, restore verified, but
  readback was `53 00 00 ...` and `match=0`: only 1 byte was written/read
  (the `0x53` = 'S' first byte of `WRITE_PATTERN`). That confirmed `count` is
  bytes, not sectors; fixed to `count=0x200`.
- **Second hardware run (`text-write-probe`, `count=0x200`)**: all 5 statuses
  0, readback == `WRITE_PATTERN` (full 32 bytes), `match` low word = 1,
  restored == original (all zeros). Only a stale upper-4-bytes reporting bug
  in frame 15 caused FAIL; fixed with `str wzr,[sp,#0x7c]` + host u32 mask
  (`08c15e6`). **512-byte MMU-on `blk_bwrite` + readback + restore proven on
  hardware.**
- Exact command after reboot into Download Mode (COM5):
  ```powershell
  $py = "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe"
  $env:PYTHONPATH = (Resolve-Path 'tools').Path
  & $py tools\a35_exec.py --port COM5 text-write-probe
  ```
  It uses the shared `_stage_and_stream` helper (40 x 0.5 s polling).
  Stage-2 spins at the end -> reboot into Download Mode afterwards.

**3. Flash engine built + emulated (item 2 of the fuse/flash checklist).**
- `payloads.stage2_flash_engine()` (584 B) is a RAM-op-table driven MMU-on
  flash loop in LK text: entries `<QIIQII` (0x20 B) = start sector (u64),
  count bytes (u32), flags (u32), data addr (u64), dev (u32), pad; terminated
  by count=0. Flags: bit0 verify, bit1 read-only compare, bit2 save-read.
  Cleans `data..data+count` lines, calls `blk_bwrite`/`blk_bread` with per-op
  dev, reads back into `0xc7800000` (moved above the 38.7 MiB bundle at
  `0xc5300000..0xc77f2358` after Unicorn caught an overlap), compares
  byte-by-byte, sends frames; magic `"S2FLASH!"` then per-op statuses/
  mismatches then final `ops_done | (total_mismatch<<32)`.
  Unicorn caught and fixed two bugs: `w24` (dev) was reused as read status,
  and the old verify buffer overlapped the bundle.
- `a35_exec.py text-flash-test [--resume] [--part NAME]` stages a 0x1000-byte
  pattern at `0xc6000000` and a 7-op table at `0xc8000000` for `fmp_selftest`,
  then runs save → 4 verified 0x200 B writes → restore → read-only compare;
  expects 20 frames. `tools/emu_flash_engine.py` -> **PASS** (20/20 frames,
  12 block calls, full restore). **Hardware PASS (2026-12-24,
  	ext-flash-test):** 20/20 frames OK, 7 ops, all statuses/mismatches 0,
  ops_done=7, target restored; foundation for the real flash phase.
- `tools/emu_flash_images.py`: end-to-end Unicorn emulation of the real
  12-image re-signed BL op table + 38.7 MiB bundle with dev-aware simulated
  storage for dev 0/1/4 (38 frames); caught the `w24` dev-reuse bug and the
  verify-buffer/bundle overlap, both fixed.
- **Item 5 (single-session ordering) Unicorn PASS (`tools/emu_fuse_flash.py`):**
  mocked EL3 SMC (`0xc2001014`) models `0x16` (KEY2 write from `otp_data`),
  `0x17` (enable), `0x101` (post-fuse state), then the MMU-on flash engine in
  the SAME emulated session with no reboot. `fused=True` before first
  `blk_bwrite`, 38/38 frames, all 12 images landed byte-for-byte. Three
  fail-closed negatives (corrupted `otp_data`, bundle FNV mismatch, bad
  op-table geometry) produce zero block writes. Pure emulation — no hardware,
  no OTP/fuse writes; fuse test is opt-in (`--irreversible --confirm FUSE-A35`) on a sacrificial device.
- Safe: only disposable `fmp_selftest`, restored at the end; no OTP/fuse.

**4. Text-resident SMP worker wrapper (item 3) built + emulated.**
- `payloads.smp_text_wrapper_code()` = 64 B at `0xf493c980`: `bti jc`
  landing pad + `pacibsp`/`autibsp`/`ret` around the getter body (marker
  `0x1337c0de` + sctlr/daif/currentel at `0xf4f00400`, returns
  `ldr w0,[x0,#0x28]`).
- `payloads.text_smp_install_payload()` (MMU-off writer, 1316 B total):
  copies wrapper to `0xf493c980` + MMU-on verifier (228 B) to
  `0xf493ca00`, patches `[0xf4f00690] = 0xf493c980`, cleans text/slot
  caches, flushes I-cache/TLB, re-enables MMU with `x30 = 0xf493ca00`.
- `a35_exec.py smp-text-hook [--resume]` verifies the worker ABI via
  `blr x9` (x0 = dummy job with [job+0x28]=0x1234) and streams 7 frames:
  `"SMPTEXT!"`, marker, sctlr, daif, currentel, w0=0x1234, slot.
- `tools/emu_smp_text.py` -> **PASS**. **Hardware PASS (2026-12-24,
  `smp-text-hook`)**: 7/7 frames — `"SMPTEXT!"`, marker `0x1337c0de`,
  `sctlr=0xc5183f` (M=1), `daif=0`, `currentel=0x4`, `w0=0x1234`,
  slot `0xf493c980`. Item 3 complete.

## Already-verified `text-blk-probe` output (for reference)

```
[s2] frame 0 magic: 53 32 41 4c 49 56 45 21   ("S2ALIVE!")
[s2] frame 1 sctlr_el1: 3f 18 c5 00 00 00 00 00   (0xc5183f, M=1, C=1)
[s2] frame 2 ttbr0_el1: 00 20 9f f4 00 00 00 00   (0xf49f2000)
[s2] frame 3 tcr_el1: 1c 35 1c b5 11 00 00 00   (0x11b51c351c)
[s2] frame 4 blk_bread status: 00...             (0)
[s2] frame 5..8 data[0..3]: 98000000 63c6d2a9 64616568 ... == sboot.bin[0:32]
```


## Key addresses

| Item | Value |
|---|---|
| COM port | `COM5` (usbser CDC; may re-enumerate after reboot) |
| Profile | `profile/a35-s5e8835.json` |
| Firmware | `firmware/sboot.bin` (LK slice), `firmware/bl_zj2/` |
| CODE_CAVE (NX! do not exec) | `0xf4ce2000` (RW, PXN) |
| Executable EL1 range | `0xf4800000..0xf4944c28` (RO, X, PXN cleared) |
| Text stage-2 destination | `0xf493c980` (0x680 zero pad, unreferenced, inside text range) |
| RO non-exec | `0xf4944c28..0xf49c27b8`; `0xf49f2000..0xf4a33000` |
| RW non-exec | `0xf49c27b8..0xf49f2000`; `0xf4a33000..0xf6000000` |
| MMU map builder | `0xf4821ca8`; secondary init `0xf4821e54` |
| MMU_ENABLE gadget | `0xf481db4c` (`SCTLR_EL1 |= M|C; isb; ret`) |
| MMU_DISABLE gadget | `0xf481dba4` (`SCTLR_EL1 &= ~(M|C); isb; ret`) |
| Region table | `0xf49c9758` (11 x 0x28: start,end,paddr,flags,name) |
| Page tables | `0xf49f2000` TTBR0/TTBR1; L3 base `0xf4a23000` |
| SMP getter slot (hooked) | `0xf4f00690` (orig `0xf4864b4c`) |
| SMP other callbacks | `0x670`=CPU_ON `0xf493c134`, `0x678`=`0xf4864ce0`, `0x688`=`0xf4864c94`, `0x680`=`0xf4864d98` |
| SMP worker | `0xf48c08d0` register, `0xf48c061c` worker entry, `0xf493c070` secondary entry |
| parallel_download_init | `0xf4864e20`, called from `0xf48639c4` |
| marker addr (unused, unreferenced) | `0xf4f00400` |
| block I/O | `blk_bread 0xf4847ba0`, `blk_bwrite 0xf4847d9c`, shift 9 |
| blk_bread probe buffer | `0xc5400000` (mapped RW RAM at EL1) |
| stage-2 stack | `0xe00ffe00` (existing boot_payload stack was `0xe0100000`) |
| job ptr globals | `[0xf4f007a0]` current job, `[0xf4f007b0]` job arg |

## Tool gotchas

- `boot_payload` arms the trampoline; the payload runs on the **next**
  command (or replaces the arming reply itself). `dump-arm`/`scan-key` stage
  and exit; `dump-trigger`/`scan-trigger` open the port fresh and send
  `102/0`. `text-blk-probe` does the whole sequence in one process on the
  same open port after arming (no close/reopen, no handshake).
- Once the payload runs, do NOT send more commands: just read frames.
  Re-sending `102/0` is only for the case where the normal `66 00 00 00`
  reply arrived and the hijack has not fired yet (`text-blk-probe` does this).
- Any payload that ends in `spin` wedges the port -> power-cycle into Download
  Mode before the next run. `text-blk-probe`'s stage-2 spins after the 9
  frames, so expect to reboot afterwards.
- `smp-hook` (no `--resume`) is one process; `--resume` attaches without
  handshake to a live session (needed if a prior process already handshaked).
- Git push (PowerShell, from `a35-port`):
  `$env:Path = 'C:\Program Files\Git\cmd;' + $env:Path; git add -A; git commit -m "..."; git pull --rebase origin main; git push`

## After MMU-on block I/O is proven (in order)

1. ~~Confirm data matches `sboot.bin[:32]` and status=0.~~ **DONE** (MATCH).
2. Stage-2 `blk_bwrite` test on a disposable partition that is NOT CACHE
   (e.g. the `UL_KEYS` scratch region already used by the session, or another
   harmless scratch) - read back and verify; never write bootloader/CACHE.
3. Put the flash phase into the SMP worker thread as well: set
   `[0xf4f00690]` to `0xf493c980`-style stage-2 text wrapper (with
   `pacibsp`/`bti` prologue matching the worker ABI) so the fuse payload can
   run in the real download worker context. Validate in `tools/emu_smp.py`.
4. Only then: armed fuse run (still blocked on the sacrificial-device decision
   and the unresolved OTP `0x16/0x17` vs selector `1`/`0x1003` ABI question).
   `fuse_client.py --armed` uses explicit opt-in (`--irreversible --confirm FUSE-A35`).

## Hard constraints (do not break)

- **Never** run the fuse/OTP write (`0x16`, `0x17`, selector `1`, `0x1003`) on
  the working phone; `fuse_client.py --armed` uses explicit opt-in.
- Never probe OTP selector `0x100` with synthetic keys (crashed EL3).
- Do not patch sd0's ops slot `0xf4c77e08` or the registration code (known
  dead ends from incident docs).
- Do not write CACHE partition (integrity-checked, `SECURE CHECK FAIL`).
- Recovery from `UL_KEYS` / download-failed screen: stock flash with
  `HOME_CSC` (keeps data); a plain reboot into Download Mode is enough for
  memory-only experiments.
- Phone safety first; all current work is RAM-only and reversible by reboot.

## Repo

- GitHub: https://github.com/IamSlom/a35-s5e8835-port, branch `main`.
- Docs: `docs/A35_STRATEGY_C_SMP.md` (Strategy C, MMU map, text stage-2
  route, decision table), `docs/FUSE_PATH_DESIGN.md` (strategies),
  `docs/KEY2_STATUS.md`, `docs/A35_PROTOCOL_MAP.md`, `docs/A35_INCIDENT_1.md`,
  `docs/A35_INCIDENT_2.md`.
- Analysis helper scripts that lived only in temp (not committed):
  `dis_smp.py`, `ana*.py` in `C:\Users\Administrator\AppData\Local\Temp\opencode\`.
