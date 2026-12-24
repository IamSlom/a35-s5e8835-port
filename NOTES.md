# Handoff notes (for the next session)

Last update: 2026-12-24. Everything reversible; **no fuse, no OTP write**.
Read this first, then `docs/A35_STRATEGY_C_SMP.md`.

## Where we are

- The exploit works: EL1 payloads run via the TX trampoline hijack
  (`boot_payload`), write primitive = decompressor cursor walk, memory read =
  PIT-source read (`a35_exec.py read`) or payload dump channel
  (`dump-arm` + `dump-trigger`).
- Strategy B is **dead**: runtime scan of LK BSS for the ST2 key in 3
  representations found nothing; the verify keys live in EL3.
- Strategy C **has a hook**: the v3 SMP parallel-download worker table at
  `0xf4f00670..0xf4f00698` is in writable BSS, populated during ordinary
  download sessions. We designed a wrapper for `[0xf4f00690]`
  (`0xf4864b4c` -> `ldr w0,[x0,#0x28]; ret`).
- `smp-hook` action and wrapper are coded and Unicorn-verified
  (`tools/emu_smp.py` PASS). **Not yet run on hardware** - the phone was
  spinning from the last dump and needs a power-cycle into Download Mode.

## Immediate next step (exact commands)

Phone: power-cycle into Download Mode (Power ~10 s -> Vol Down -> Vol Up).
Then from `C:\Users\Administrator\Documents\Default Project\a35-port`:

```powershell
$py = "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe"
$env:PYTHONPATH = (Resolve-Path 'tools').Path
& $py tools\a35_exec.py --port COM5 smp-hook
& $py tools\a35_exec.py --port COM5 read 0xf4f00400 4
```

Expected if the hook runs in the SMP worker: `smp-hook` ends with
`[smp] trigger transfer completed` and `read` prints `dec03713`
(marker `0x1337c0de` LE). If the read fails or marker absent, check whether
`smp-hook` completed and whether the marker is visible in a fresh boot
(marker is in LK RAM, so it must be read in the same boot).

If `smp-hook` completes but no marker: the callback may not have been
exercised in that transfer; retry with more/bigger writes (each `write_mem`
is a download transfer). If `smp-hook` hangs: cave may be NX under MMU on or
the pointer hit at a bad time - reboot and try the other getter
`[0xf4f00688]`/`0xf4f00678` hook or check with an SCTLR/marker wrapper.

## Key addresses

| Item | Value |
|---|---|
| COM port | `COM5` (usbser CDC; COM may change after reboot - check Device Manager) |
| Profile | `profile/a35-s5e8835.json` |
| Firmware | `firmware/sboot.bin` (LK slice), `firmware/bl_zj2/` |
| CODE_CAVE | `0xf4ce2000` |
| SMP getter slot (hooked) | `0xf4f00690` (orig `0xf4864b4c`) |
| SMP other callbacks | `0x670`=CPU_ON `0xf493c134`, `0x678`=`0xf4864ce0`, `0x688`=`0xf4864c94`, `0x680`=`0xf4864d98` |
| SMP worker | `0xf48c08d0` register, `0xf48c061c` worker entry, `0xf493c070` secondary entry |
| parallel_download_init | `0xf4864e20`, called from `0xf48639c4` |
| marker addr | `0xf4f00400` |
| block I/O | `blk_bread 0xf4847ba0`, `blk_bwrite 0xf4847d9c`, shift 9 |

## Tool gotchas

- `boot_payload` arms the trampoline; the payload runs on the **next**
  command from a **fresh process**. `dump-arm`/`scan-key` stage and exit;
  `dump-trigger`/`scan-trigger` open the port fresh and send `102/0`.
- `dump-trigger` sends `102/0` **once** then only reads frames. Re-sending
  `102/0` between frames hangs the second TX (payload spins).
- Any payload that ends in `spin` wedges the port -> power-cycle into Download
  Mode before the next run.
- `smp-hook` is one process (it does not rely on the hijack; normal `write_mem`
  session).
- Git push (PowerShell, from `a35-port`):
  `$env:Path = 'C:\Program Files\Git\cmd;' + $env:Path; git add -A; git commit -m "..."; git pull --rebase origin main; git push`

## After the hook is proven (in order)

1. Store SCTLR_EL1/DAIF/CurrentEL next to marker in the wrapper to confirm
   MMU-on thread context.
2. Block-I/O probe in the worker wrapper: call `blk_bread(buf, 5, start, count)`
   into a DRAM buffer, copy first bytes to the marker area, then run the
   original getter (`ldr w0,[x0,#0x28]; ret`). Call via `blr` with x30 saved.
3. If `blk_bread` works in the worker context: design `blk_bwrite` flash phase
   in the same wrapper (signed BL image from host side or staged in RAM).
4. Only then: armed fuse run (still blocked on sacrificial-device decision and
   the unresolved OTP `0x16/0x17` vs `1/0x1003` ABI question).

## Hard constraints (do not break)

- **Never** run the fuse/OTP write (`0x16`, `0x17`, selector `1`, `0x1003`) on
  the working phone; `fuse_client.py --armed` must keep refusing.
- Never probe OTP selector `0x100` with synthetic keys (crashed EL3).
- Do not patch sd0's ops slot `0xf4c77e08` or the registration code (known
  dead ends from incident docs).
- Do not write CACHE partition (integrity-checked, `SECURE CHECK FAIL`).
- Recovery from `UL_KEYS`: stock flash with `HOME_CSC` (keeps data).
- Phone safety first; all current work is RAM-only and reversible by reboot.

## Wait state

Phone last seen spinning after `dump-trigger` of `0xf4f00560` (successful
dump, all 0x100 bytes received). Needs power-cycle before `smp-hook`.
