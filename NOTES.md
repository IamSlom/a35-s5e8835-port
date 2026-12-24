# Handoff notes (for the next session)

Last update: 2026-12-24. Everything reversible; **no fuse, no OTP write**.
Read this first, then `docs/A35_STRATEGY_C_SMP.md`.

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
- **NEW: text stage-2 route built + emulated (not yet run on hardware).**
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
    REPLY_PTR -> arm TX_TRAMPOLINE <- CONTEXT_RESTORE -> reopen COM (no
    handshake) -> send `pkt(102,0)` (re-sends if the normal `66 00 00 00`
    reply comes first, max 3) -> reads 9 frames and compares data to
    `firmware/sboot.bin[:32]`.
  - `tools/emu_stage2.py` -> **PASS** (text copy, 9 frames, blk_bread stub
    args `(0xc5400000, 0, 0x14000, 0x200)`).
- **Phone now: in Download Mode (Odin) with a fresh boot; no handshake has been
  done since the last reboot** -> the one-shot `ODIN`->`LOKE` handshake is
  available. If unsure, power-cycle into Download Mode first.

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

## Immediate next step (exact command)

Phone must be in Download Mode (COM5). From
`C:\Users\Administrator\Documents\Default Project\a35-port`:

```powershell
$py = "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe"
$env:PYTHONPATH = (Resolve-Path 'tools').Path
& $py tools\a35_exec.py --port COM5 text-blk-probe
```

This is single-process, read-only (no flash write, no OTP, no fuse). It
replaces the earlier "text-writability probe": text is RO for ordinary
(MMU-on) CPU stores, so the cursor-walk primitive cannot write it; only the
MMU-off reply payload can, which is what `text-blk-probe` does.

Expected output if everything works:

```
[s2] frame 0 magic: 53 32 41 4c 49 56 45 21   ("S2ALIVE!")
[s2] frame 1 sctlr_el1: ...                  (bit 0 = 1, M bit set)
[s2] frame 2 ttbr0_el1: ...
[s2] frame 3 tcr_el1: ...
[s2] frame 4 blk_bread status: 00...         (status 0)
[s2] frame 5..8 data[0..3]: <first 32 bytes of sboot.bin>
[s2] vs local sboot.bin head: MATCH
```

Decision table:

| observation | meaning | next |
|---|---|---|
| no `S2ALIVE!`, only normal replies | hijack did not fire / payload did not run | reboot Download Mode, retry; add a DRAM marker in writer before the jump |
| `S2ALIVE!` + sctlr bit0=1, then timeout | MMU-on text stage worked; `blk_bread` hung/reset | try `msr daifclr, #3` before the call, or do block I/O in the SMP worker with the wrapper in text |
| 9 frames, status=0, data == sboot[:32] | **MMU-on block I/O proven** | build stage-2 `blk_bwrite` on a disposable partition (NOT CACHE) and a text-based SMP worker wrapper for the fused flash phase |
| 9 frames, status=0xffffffff | device lookup/read failed | inspect device mode/name under MMU-on (`0xf4c7c5f8` mode, `0xf4847a0c` lookup) |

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
  command. `dump-arm`/`scan-key` stage and exit; `dump-trigger`/`scan-trigger`
  open the port fresh and send `102/0`. `text-blk-probe` does the whole
  sequence in one process (reopens the COM port after arming, no handshake).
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

1. Confirm data matches `sboot.bin[:32]` and status=0.
2. Stage-2 `blk_bwrite` test on a disposable partition that is NOT CACHE
   (e.g. the `UL_KEYS` scratch region already used by the session, or another
   harmless scratch) - read back and verify; never write bootloader/CACHE.
3. Put the flash phase into the SMP worker thread as well: set
   `[0xf4f00690]` to `0xf493c980`-style stage-2 text wrapper (with
   `pacibsp`/`bti` prologue matching the worker ABI) so the fuse payload can
   run in the real download worker context. Validate in `tools/emu_smp.py`.
4. Only then: armed fuse run (still blocked on the sacrificial-device decision
   and the unresolved OTP `0x16/0x17` vs selector `1`/`0x1003` ABI question).
   `fuse_client.py --armed` must keep refusing until then.

## Hard constraints (do not break)

- **Never** run the fuse/OTP write (`0x16`, `0x17`, selector `1`, `0x1003`) on
  the working phone; `fuse_client.py --armed` must keep refusing.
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
