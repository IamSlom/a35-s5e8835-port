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
- **First hardware run (2026-12-24, `smp-hook --resume`):**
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
- **Phone now: rebooted by the user into Download Mode (Odin). No handshake
  has been done since that reboot** -> the one-shot `ODIN`->`LOKE` handshake
  is available.

## Session rules learned (important)

- **`ODIN`->`LOKE` handshake answers only once per Download Mode boot.**
  After a process ends, a new process cannot handshake (`short read 0/4`);
  it CAN still send raw commands on the live LOKE session (that's how
  `dump-trigger` works).
- Read-only follow-ups after a session-exit: use `--resume` mode (no
  handshake, `scratch=(8,0x64)`) or do the read **in the same process**
  (`smp-hook` does the marker read itself before returning).
- After a payload that spins / resets / hangs the phone, the port disappears
  until reboot; one handshake per Download Mode boot.

## Immediate next steps (exact commands)

Phone must be in Download Mode (it is, per the last user message). From
`C:\Users\Administrator\Documents\Default Project\a35-port`:

```powershell
$py = "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe"
$env:PYTHONPATH = (Resolve-Path 'tools').Path
& $py tools\a35_exec.py --port COM5 smp-hook
```

(the non-resume `smp-hook`: fresh handshake, cave write, slot patch, trigger,
same-process marker read).

But BEFORE re-running the NX cave, read option list in
`docs/A35_STRATEGY_C_SMP.md` section 5. The cheapest new experiment:

1. **Text-writability probe** (reversible, one boot): in one session, write
   2 bytes to an unused text padding address in `0xf4800000..0xf4944c28`,
   read it back in the same process (`read_mem`), see whether the write
   lands. If yes -> put the wrapper into text padding instead of
   `0xf4ce2000`; the rest of `smp-hook` is unchanged.
2. If text is RO (write fails), try writing the page-table PTE for
   `0xf4ce2000` (tables at `0xf49f2000..`; L3 base `0xf4a23000` per the
   mapper `x16`) to clear bit 53 (PXN) - same RO question.
3. If RO memory cannot be written by the cursor-walk primitive: redirect
   `[0xf4f00690]` to an **existing text** target and observe the transfer
   behavior (proves callback invocation without faulting), then look for a
   text helper that does block I/O with x0 = job ptr (`[0xf4f007a0]`) or
   can be chained.

## Key addresses

| Item | Value |
|---|---|
| COM port | `COM5` (usbser CDC; may re-enumerate after reboot) |
| Profile | `profile/a35-s5e8835.json` |
| Firmware | `firmware/sboot.bin` (LK slice), `firmware/bl_zj2/` |
| CODE_CAVE (NX! do not exec) | `0xf4ce2000` (RW, PXN) |
| Executable EL1 range | `0xf4800000..0xf4944c28` (RO, X, PXN cleared) |
| RO non-exec | `0xf4944c28..0xf49c27b8`; `0xf49f2000..0xf4a33000` |
| RW non-exec | `0xf49c27b8..0xf49f2000`; `0xf4a33000..0xf6000000` |
| MMU map builder | `0xf4821ca8`; secondary init `0xf4821e54` |
| Region table | `0xf49c9758` (11 x 0x28: start,end,paddr,flags,name) |
| Page tables | `0xf49f2000` TTBR0/TTBR1; L3 base `0xf4a23000` |
| SMP getter slot (hooked) | `0xf4f00690` (orig `0xf4864b4c`) |
| SMP other callbacks | `0x670`=CPU_ON `0xf493c134`, `0x678`=`0xf4864ce0`, `0x688`=`0xf4864c94`, `0x680`=`0xf4864d98` |
| SMP worker | `0xf48c08d0` register, `0xf48c061c` worker entry, `0xf493c070` secondary entry |
| parallel_download_init | `0xf4864e20`, called from `0xf48639c4` |
| marker addr (unused, unreferenced) | `0xf4f00400` (8B marker + sctlr/daif/currentel at +8/+0x10/+0x18) |
| block I/O | `blk_bread 0xf4847ba0`, `blk_bwrite 0xf4847d9c`, shift 9 |
| job ptr globals | `[0xf4f007a0]` current job, `[0xf4f007b0]` job arg |

## Tool gotchas

- `boot_payload` arms the trampoline; the payload runs on the **next**
  command from a **fresh process**. `dump-arm`/`scan-key` stage and exit;
  `dump-trigger`/`scan-trigger` open the port fresh and send `102/0`.
- `dump-trigger` sends `102/0` **once** then only reads frames. Re-sending
  `102/0` between frames hangs the second TX (payload spins).
- Any payload that ends in `spin` wedges the port -> power-cycle into Download
  Mode before the next run.
- `smp-hook` (no `--resume`) is one process; `--resume` attaches without
  handshake to a live session (needed if a prior process already handshaked).
- Git push (PowerShell, from `a35-port`):
  `$env:Path = 'C:\Program Files\Git\cmd;' + $env:Path; git add -A; git commit -m "..."; git pull --rebase origin main; git push`

## After the hook is proven (in order)

1. Confirm MMU-on worker context: `smp-hook` prints sctlr_el1/daif/currentel
   from the marker area; expect sctlr bit0=1, currentel=EL1.
2. Block-I/O probe in the worker wrapper: call
   `blk_bread(buf, 5, start, count)` (or open `sd0` device node at
   `0xf4c77d48` like `mmu-read`) into a DRAM buffer, copy first bytes to the
   marker area, then run the original getter (`ldr w0,[x0,#0x28]; ret`).
   Keep the original getter's return value so the SMP protocol stays intact.
3. If `blk_bread` works in the worker context: design `blk_bwrite` flash
   phase in the same wrapper (re-signed BL image staged in RAM or by host).
   Never write CACHE (integrity-checked, `SECURE CHECK FAIL`).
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
  memory-only experiments (what the phone is in now).
- Phone safety first; all current work is RAM-only and reversible by reboot.

## Repo

- GitHub: https://github.com/IamSlom/a35-s5e8835-port, branch `main`.
- Docs: `docs/A35_STRATEGY_C_SMP.md` (Strategy C, MMU map, options),
  `docs/FUSE_PATH_DESIGN.md` (strategies), `docs/KEY2_STATUS.md`,
  `docs/A35_PROTOCOL_MAP.md`, `docs/A35_INCIDENT_1.md`, `docs/A35_INCIDENT_2.md`.
- Analysis helper scripts that lived only in temp (not committed):
  `dis_smp.py`, `ana*.py` in `C:\Users\Administrator\AppData\Local\Temp\opencode\`.
