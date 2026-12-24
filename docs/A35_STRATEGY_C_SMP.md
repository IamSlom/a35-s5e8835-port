# Strategy C - in-thread execution via the v3 SMP parallel-download worker

Status: **hook designed and emulated; first hardware run pending** (2026-12-24).
Everything here is reversible: only LK RAM is written. No OTP, no fuse, no flash.

## 1. Why this matters

The reply-context payload runs with the MMU off and can only write RAM; block
I/O from it hangs the UFS ring (`A35_INCIDENT_2.md`). Strategy B (patching the
ST2 verification key) was ruled out because the keys are in EL3, not LK RAM
(`FUSE_PATH_DESIGN.md` section 4.2).

Strategy C needs code execution in a **real LK thread with the MMU on**. The v3
SMP parallel-download worker is exactly that, and its dispatch table sits in
writable BSS. One 8-byte pointer overwrite redirects it.

## 2. The v3 SMP parallel-download worker

Reached from the normal Odin download handler:
`0xf48639c4` (`bl parallel_download_init`) ->
`0xf4864e20 parallel_download_init` -> `0xf48c08d0 v3_smp_register` ->
`[0xf4f00670]` (`0xf493c134` PSCI `CPU_ON` wrapper, SMC `0xC4000003`) with
`x0 = 0xf48c061c` (worker entry).

- `0xf493c070` is the PSCI secondary-core entry: it sets VBAR, computes the
  core stack, calls `0xf4821e54` (secondary-core init incl. MMU), then
  `0xf493c254`: `ldr x8, [0xf4f032b0] ; blr x8` (calls the registered handler).
- `0xf48c061c` / `0xf48c0620` is the SMP worker loop
  (`[CD_SMP][%s(%d)]: smp started` / `Error in parallel download(%d)`).
- `0xf4f0057c` is the "registered" byte (1 after `v3_smp_register`); the
  register call returns early (code 2) if already set, so it runs once per boot.
- The registration actually happens during ordinary download transfers: a
  runtime dump after a normal session showed all globals populated.

### 2.1 Runtime state (dumped 2026-12-24 from `0xf4f00560..0xf4f00660`)

The structure built by `parallel_download_init` (`0xf4864e20`) and copied into
the global block starting at `0xf4f00648` by `v3_smp_register`:

| Address | Value | Meaning |
|---|---|---|
| `0xf4f00620` | `4` | worker count (`w19` = cpus) |
| `0xf4f00624` | `3` | ring index |
| `0xf4f00628` | `0x5fb00202` | flags/state |
| `0xf4f00630` | `0xf5492230` | buffer/queue ptr |
| `0xf4f00638` | `0xf5492340` | buffer/queue ptr |
| `0xf4f00640` | `0xf54921c0` | buffer/queue ptr |
| `0xf4f00648` | `0xce800000` | arg 0 (DRAM base) |
| `0xf4f00650` | `0x07e00000` | arg 1 (size) |
| `0xf4f00658` | `0x40` | arg 2 |
| `0xf4f00660` | `8` | arg 3 |
| `0xf4f00668` | `0x01e00000` | arg 4 |
| `0xf4f00670` | `0xf493c134` | PSCI CPU_ON wrapper (register path) |
| `0xf4f00678` | `0xf4864ce0` | job verify/validate callback |
| `0xf4f00680` | `0xf4864d98` | job callback |
| `0xf4f00688` | `0xf4864c94` | job getter (`[x0+0x20]`) |
| `0xf4f00690` | `0xf4864b4c` | job getter (`[x0+0x28]`) |
| `0xf4f00698` | `0xf52901c0` | buffer/queue ptr |

Older capture at `0xf4f00660` and `0xf4f00780` (`A35_PROTOCOL_MAP.md` section
8.2/8.3) shows the same table and the unrelated v3 callback block at
`0xf4f00790` (`0xf4864ca8` is the trivial getter that was examined earlier).

### 2.2 Worker loop callback sites

All callbacks are plain 64-bit unsigned pointers (no PAC) in writable BSS.

```
0xf48c0b04  blr x8    x8 = [0xf4f00670] = 0xf493c134, x0 = 0xf48c061c
                      (primary core, v3_smp_register: boots the workers)
0xf48c0740  blr x8    x8 = [0xf4f00678] = 0xf4864ce0, x0 = [0xf4f007a0]
0xf48c0750  blr x8    x8 = [0xf4f00690] = 0xf4864b4c, x0 = [0xf4f007a0]
0xf48c0808  blr x8    x8 = [0xf4f00688] = 0xf4864c94, x0 = [0xf4f007a0]
0xf48c05dc  br  x0    x0 = [0xf4f00680] = 0xf4864d98 (tail call helper)
```

Targets:

- `0xf4864b4c`: `pacibsp ; ldr w0, [x0, #0x28] ; autibsp ; ret` (simple getter)
- `0xf4864c94`: `cbz x0, +0x10 ; ldr x0, [x0, #0x20] ; ret`
- `0xf4864ce0`: validation; returns non-zero -> worker logs an error and spins
- `0xf4864d98`: loop calling `0xf48c05ec` and `0xf48c0420` (queue wait)

`0xf4f00690` was chosen for the first hook because its replacement is trivial:
return `[x0 + 0x28]` and write a marker.

## 3. The hook

Wrapper at `CODE_CAVE = 0xf4ce2000` (`payloads.smp_marker_wrapper`):

```
movz x9, #0x0400
movk x9, #0xf4f0, lsl #16      ; x9 = 0xf4f00400 (marker)
movz w10, #0xc0de
movk w10, #0x1337, lsl #16     ; w10 = 0x1337c0de
str w10, [x9]                  ; EL1 marker write
ldr w0, [x0, #0x28]            ; same result as the original getter
ret
```

28 bytes, verified in Unicorn (`emu_smp.py`: marker `0x1337c0de`, return
`0x1234` preserved).

`a35_exec.py smp-hook`:

1. `handshake`, `enter_compressed`
2. write the wrapper to `0xf4ce2000` (`write_mem`, walk-write primitive)
3. write `0xf4ce2000` to `[0xf4f00690]`
4. one more `write_mem` (re-write same slot) to issue a download transfer with
   the hook active
5. returns; then `a35_exec.py --port COM5 read 0xf4f00400 4` reads the marker
   via the PIT-source read primitive.

Expected if Strategy C works: the trigger transfer completes (getter result
unchanged) and `read 0xf4f00400 4` prints `de c0 37 13` (little-endian
`0x1337c0de`; the read command returns raw bytes, decode as `<I4`).

Failure modes: if the cave is not executable under LK's MMU, the secondary
core faults (primary session may survive or time out); if the pointer is hit
while the worker is already inside, worst case is a hung worker and reboot.
Both are cleared by a power cycle.

## 4. Next steps

1. **Hardware proof of the hook** (pending reboot): `smp-hook` then
   `read 0xf4f00400 4`. Repeat a second time if ambiguous.
2. **Confirm thread/MMU context**: in the hook, read `SCTLR_EL1` (x?) or
   `CurrentEL`/`DAIF` and store them next to the marker. MMU-on is expected
   (bit 0 of SCTLR_EL1); record IRQ mask state.
3. **Block I/O probe from the worker**: replace the hook with a wrapper that
   calls `blk_bread` (`0xf4847ba0`) on the BOOTLOADER partition into a DRAM
   buffer, stores the first bytes at the marker address, then calls the
   original getter. Same shape as `mmu-read` but in the worker context.
   - `blk_bread(buf, dev, start, count)`; `dev = 5` opens `sd0`.
   - If the read works, extend to `blk_bwrite` on a disposable partition
     (CACHE is integrity-checked: do NOT write it) or directly to the BOOT
     partition only when the flash phase is armed.
4. **Signal safety**: keep the hook returning exactly the original getter
   value so the parallel-download protocol stays intact unless we deliberately
   want to abort.
5. **Flash phase design** (only after 1-3 proven): the hook performs the
   partition writes using the re-signed BL while the primary download session
   stays alive; then the fuse SMC only in an armed run. The fuse itself stays
   irreversible and blocked on the sacrificial-device decision.

## 5. Files

| File | Role |
|---|---|
| `tools/a35_exec.py` | `smp-hook`, `dump-arm`/`dump-trigger`, `scan-key`/`scan-trigger` |
| `tools/payloads.py` | `smp_marker_wrapper`, `mem_dump`, `scan_keys` |
| `tools/emu_smp.py` | Unicorn check of the wrapper |
