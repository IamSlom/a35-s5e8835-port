# Strategy C - in-thread execution via the v3 SMP parallel-download worker

Status (2026-12-24): **all reversible stages are hardware-verified** - MMU-on
execution from code written into RO+X LK text padding (`0xf493c980`),
`blk_bread`/`blk_bwrite` + 512-byte readback/restore, scratch flash engine
(20/20 frames), text-resident SMP PAC/BTI wrapper (7/7 frames), live
fail-closed preflight, and staging + in-RAM FNV32 verification of the full
38.7 MiB re-signed BL bundle and 416 B op table. 13/13 Unicorn self-tests PASS.
Earlier: the first `smp-hook` run faulted because cave `0xf4ce2000` is NX.
Everything here is reversible: only LK RAM and the disposable `fmp_selftest`
partition were touched. No OTP write, no fuse, no signed-image flash.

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

Also `0xf4f007a0` = current job pointer (job struct, non-null during a
transfer), `0xf4f007b0` = job arg.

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

## 3. The hook (built, emulated, first hardware run done)

Wrapper at `CODE_CAVE = 0xf4ce2000` (`payloads.smp_marker_wrapper`), 52 bytes:

```
movz x9, #0x0400
movk x9, #0xf4f0, lsl #16      ; x9 = 0xf4f00400 (marker)
movz w10, #0xc0de
movk w10, #0x1337, lsl #16     ; w10 = 0x1337c0de
str w10, [x9]                  ; EL1 marker write
mrs x11, sctlr_el1  ; str x11, [x9, #8]
mrs x11, daif       ; str x11, [x9, #0x10]
mrs x11, currentel  ; str x11, [x9, #0x18]
ldr w0, [x0, #0x28]            ; same result as the original getter
ret
```

Verified in Unicorn: `tools/emu_smp.py` -> `PASS` (marker `0x1337c0de`, w0
`0x1234`, currentel EL1). `0xf4f00400` has no static references in the image
(checked with `adrp+add`/offset scan) and is zero in `sboot.bin`.

`a35_exec.py smp-hook [--resume]`:

1. `handshake` (unless `--resume`, see 3.1)
2. `enter_compressed`, write the wrapper to `0xf4ce2000`
3. write `0xf4ce2000` to `[0xf4f00690]`
4. one more `write_mem` (big transfer) to issue a download transfer with the
   hook active
5. **in the same process** `read_mem(0xf4f00400, 0x20)` and print
   marker / sctlr_el1 / daif / currentel.

### 3.1 Session facts (learned the hard way, 2026-12-24)

- **`ODIN` -> `LOKE` handshake answers only once per Download Mode boot.**
  A second process doing `handshake()` gets `short read 0/4` at `ODIN`.
- **The LOKE session stays alive across processes** until reboot: a new process
  can open the COM port and send raw commands (`102/0`, etc.) without any
  handshake. That is why `dump-arm` + `dump-trigger` works.
- Therefore any follow-up read must either be in the same process, or use
  `--resume` mode (construct `Session` without handshake, `scratch=(8,0x64)`,
  `invoke=scratch`), as `otp-state --resume` already did.

### 3.2 First hardware run (2026-12-24, `smp-hook --resume`)

Sequence printed by the tool:

```
[smp] wrapper (52 bytes): ...
[smp] cave 0xf4ce2000, slot 0xf4f00690 patched; triggering a download transfer
[smp] trigger transfer completed
[smp] marker read failed: SerialTimeoutException: Write timeout
```

Afterwards COM5 vanished; the phone had **rebooted to the
download-failed/UL_KEYS screen** (user rebooted it back into Download Mode).

Interpretation: the trigger transfer itself completed (all acks received), and
the reboot happened right after while the next command was being written. This
is consistent with the worker thread calling the redirected `[0xf4f00690]`
callback, jumping to `0xf4ce2000`, and faulting there (the marker read was never
possible because the phone was resetting).

## 4. Root cause: LK's MMU map makes `0xf4ce2000` non-executable (NX)

Found statically from the image on 2026-12-24 (independent of the failed run,
explains it):

- The MMU map is built at `0xf4821ca8` (called on the primary core; secondary
  cores call `0xf4821e54`, which uses the same page tables with
  `TTBR0_EL1/TTBR1_EL1 = 0xf49f2000`, `TCR = 0x11b51c351c`,
  `MAIR = 0xff44`, `SCTLR_EL1 |= 4` (M bit)).
- Region table at `0xf49c9758`: 11 descriptors of 40 bytes
  `{start, end, paddr, flags, name}`:

| # | start..end | flags | name | resulting EL1 perms |
|---|---|---|---|---|
| 0 | `0x0..0xbfffffff` | `0x0` | none | unmapped |
| 1 | `0x2000000..0x23fffff` | `0x6000000000040d` | IRAM | PXN+UXN |
| 2 | `0x10000000..0x1fffffff` | `0x6000000000040d` | SFR | PXN+UXN |
| 3 | `0x80000000..0xf47fffff` | `0x20000000000745` | RAM | RW + PXN |
| 4 | `0xf4800000..0xf6000000` | `0x20000000000745` | LK | split per page (below) |
| 5 | `0xf6000000..0xfa200000` | `0x20000000000745` | RAM | RW + PXN |
| 6 | `0xfa200000..0xfb5fffff` | `0x701` | FB | executable, device |
| 7 | `0xfb600000..0xffffffff` | `0x20000000000745` | BMP | RW + PXN |
| 8 | `0x91200000..0x913fffff` | `0x701` | SDN | executable, device |
| 9 | `0xfd000000..0xfd1fffff` | `0x701` | DSS | executable, device |
| 10 | `0x880000000..0xaffffffff` | `0x20000000000745` | RAM | RW + PXN |

- `0x745` = page/block valid + AttrIdx normal memory + AP[1] (RW) + SH=3 + AF.
  Bit 53 (`0x20000000000000`) = **PXN** (privileged execute-never). Bit 54
  (`0x40000000000000`) = UXN.
- Inside the "LK" region the mapper splits at `0xf4944c28`, `0xf49c27b8`,
  `0xf49f2000`, `0xf4a33000`:

| range | descriptor | perms |
|---|---|---|
| `0xf4800000..0xf4944c28` | `flags\|0x80` with PXN **cleared** (`x2`) | **RO, executable at EL1** (LK text) |
| `0xf4944c28..0xf49c27b8` | `flags\|0x80` (PXN set) | RO, not executable (rodata) |
| `0xf49c27b8..0xf49f2000` | `flags` (PXN set) | RW, not executable (globals) |
| `0xf49f2000..0xf4a33000` | `flags\|0x80` (PXN set) | RO, not executable (page tables) |
| `0xf4a33000..0xf6000000` | `flags` (PXN set) | RW, not executable (BSS) |

**Conclusion:** `CODE_CAVE = 0xf4ce2000` is in `0xf4a33000..0xf6000000`:
writable but **PXN**. An indirect branch (`blr x8`) from the worker to
`0xf4ce2000` takes an instruction abort on the secondary core -> LK fault path
-> system reset to the interrupted-download screen. That fully explains the
first hardware run without needing any other assumption.

BTI: not evaluated yet; `SCTLR_EL1` at runtime and the fault status would tell
(not needed if text is used, the existing targets all start with `pacibsp`).

## 5. Text stage-2 route: self-contained MMU-on execution (built + emulated)

The reply-context payload (`boot_payload` chain) runs at EL1 with the **MMU
off**. With the MMU off, stores to LK text bypass the AP[2]=1 read-only
permission, so the payload can copy code into the LK text padding at
`0xf493c980`:

- `0xf493c980..0xf493d000` is `0x680` zero bytes inside the executable map
  (`0xf4800000..0xf4944c28`), directly after the `msr vbar_el1,x0; ret` helper
  at `0xf493c978` and before a function at `0xf493d000`; no `adrp+add` or
  literal references exist in the image.
- The writer payload (`payloads.text_stage_payload`) embeds the stage-2 blob
  at `payload+0x400`, copies it to `0xf493c980`, runs `dc civac` over it,
  `dsb sy; ic ialluis; dsb ish; isb`, `tlbi vmalle1is; dsb ish; isb`, then
  sets `x30 = 0xf493c980` and `br` to the `MMU_ENABLE` gadget `0xf481db4c`
  (`mrs sctlr_el1; orr #1; orr #4; msr; isb; ret`). The gadget's `ret` lands
  on stage-2 with the MMU (and caches) back on, using LK's existing
  TTBR0/TTBR1/TCR/MAIR.
- Stage-2 (`payloads.stage2_block_probe`, 360 bytes, starts with raw
  `bti jc` = `0xd50324df`) runs from text with `sp` switched to `0xe00ffe00`
  (mapped RW RAM). It sends 4 x 8-byte frames through the LK USB TX
  (`0xf480fe9c`):
  - `"S2ALIVE!"`, `SCTLR_EL1`, `TTBR0_EL1`, `TCR_EL1`;
  then fills `0xc5400000` with `0xdeadbeef`, cleans the lines, calls
  `blk_bread(0xc5400000, 0, 0x14000, 0x200)`, invalidates the buffer lines,
  and sends 5 more frames:
  - `status` (u64 from w0), `buf[0:8]`, `buf[8:16]`, `buf[16:24]`, `buf[24:32]`.
  It then spins.

Host action (one process, does its own handshake):

```powershell
$py = "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe"
$env:PYTHONPATH = (Resolve-Path 'tools').Path
& $py tools\a35_exec.py --port COM5 text-blk-probe
```

`a35_exec.py text-blk-probe`: handshake -> stage writer payload at OUT_BASE,
ctx, stack, REPLY_PTR via the cursor walk -> reset cursor -> arm TX_TRAMPOLINE
<- CONTEXT_RESTORE (the arming reply itself is kept as frame 0 if the payload
fires on it) -> same session/port, send `pkt(102,0)` every 0.5 s (max 40) until
the normal `66 00 00 00` reply stops and the frames start -> read the 9 8-byte
frames.
The arming cursor-walk write is applied **asynchronously by the download
worker**: 3 triggers sent within milliseconds of the arm reply were all
answered normally (the write had not landed yet); a trigger sent shortly after
fired the chain on its first attempt.

Emulation: `tools/emu_stage2.py` -> PASS. It stubs the MMU_ENABLE gadget as
`ret`, stubs TX and blk_bread, and checks the text copy, the 9 frames
(`"S2ALIVE!"`, sctlr, ttbr0, tcr, status 0, 4 pattern qwords) and the call
arguments `(0xc5400000, 0, 0x14000, 0x200)`.

### 5.1 Hardware result (2026-12-24): MMU-on block I/O proven

First run: `text-blk-probe` staged/armed fine, but its three immediate triggers
got normal replies (async arm write had not landed), so it exited without
frames. A follow-up raw `pkt(102,0)` (new process, same live LOKE session)
fired the chain and returned all 9 frames:

```
frame 0 magic          53 32 41 4c 49 56 45 21   "S2ALIVE!"
frame 1 sctlr_el1      3f 18 c5 00 00 00 00 00   0xc5183f   (M=1, C=1)
frame 2 ttbr0_el1      00 20 9f f4 00 00 00 00   0xf49f2000
frame 3 tcr_el1        1c 35 1c b5 11 00 00 00   0x11b51c351c
frame 4 blk_bread      00 00 00 00 00 00 00 00   status = 0
frame 5 data[0:8]      98 00 00 00 63 c6 d2 a9
frame 6 data[8:16]     64 61 65 68 00 00 00 00
frame 7 data[16:24]    04 00 00 14 00 00 00 00
frame 8 data[24:32]    00 00 60 07 00 00 00 00
```

Frames 5..8 equal `firmware/sboot.bin[0:32]` byte for byte (the BOOTLOADER
partition starts with a binary header, not code: `98000000 63c6d2a9 "daeh"...`).

What this proves:
- stores with the MMU off reach the LK text physically and the patched text
  executes once the MMU is back on (same page tables, RO+X, identity mapped);
- the MMU_ENABLE gadget returns into our stage-2 with the MMU and caches on;
- the LK USB TX (`0xf480fe9c`) works from our stage-2 (9 frames over the wire);
- **`blk_bread(buf=0xc5400000, dev=0, start=0x14000, count=0x200)` works from
  our code with the MMU on, status 0, and returns real partition data**
  (`start`/`count` are 512-byte sectors: `0x14000` is the BOOTLOADER start).

Notes:
- Stage-2 ends in `b spin` (DAIF masked), so the phone stops answering and the
  COM port goes quiet until a manual reboot into Download Mode.
- The earlier `mmu-read` call with the same arguments "never returned data"
  because it had `x30 = RESET_STUB`: `blk_bread` returned 0 and the reset stub
  rebooted the phone before the host saw anything. No interrupts are needed
  (DAIF stayed masked).

## 6. Other options considered (if the text stage-2 route fails)

1. **Redirect the callback to existing LK text (no new code).** The text is
   executable and RO. We can point `[0xf4f00690]` at any existing text address
   and the `blr x8` (x0 = job ptr, x1 = arg) runs it in the worker context.
   We need a text function/gadget that gives a useful effect with x0 = job
   pointer, e.g. calls a block function or stores something observable; or a
   short gadget chain. There is no free writable+executable region anywhere in
   the map, so a native wrapper must live in text - see option 2.
2. **Write into RO text via the cursor-walk primitive.** Open question: does
   the decompressor store through the MMU (RO would fault) or via a physical
   / high-alias path? Everything written so far (BSS, `0xf4f0xxxx`) is in RW
   pages. Test cheaply: try writing a byte to an unused text padding address
   (e.g. between functions) and read back in the same session (read primitive
   is the PIT-source one). If writes to text succeed, place the wrapper in
   text and the hook works with the current design. If they fault/do not
   persist, option 3/4.
3. **Patch the page table entry for a RW region to clear PXN.** The page tables
   at `0xf49f2000..0xf4a33000` are `rodata`-RO; same write-question as option 2
   (write via the cursor walk). The exact L3 PTE for `0xf4ce2000` can be
   computed: `0xf49f2000` is TTBR0, tables per block at `0xf4a23000` (L3 base
   from `x16` in the mapper). If the write reaches RO memory, clearing bit 53
   in that one PTE (and maybe an `ic ialluis`/TLB flush) makes `0xf4ce2000`
   executable - smallest change. `0xf4f00000` etc. have PTEs too.
4. **Use the PLT/alias**: the high alias `0x880000000..` is the same RAM with
   the same PXN flags (x10 desc), so no.
5. **Direct call from the reply-context payload** (PSCI CPU_ON via
   `0xf493c134` with a text entry) - same NX constraint for our code; could
   only call existing text functions.

Note: the *write primitive* itself (decompressor cursor walk) does its stores
from the normal download handler in EL1 with the MMU on unless proven
otherwise; check by reading a text page before/after a write to an unused text
address.

## 7. Next steps

1. **Phone state: wedged in stage-2's `spin` loop** (DAIF masked, no answer on
   COM5). Power-cycle / reboot into Download Mode before the next run.
2. **Run the built + emulated stage-2 block-write probe**:
   `& $py tools\a35_exec.py --port COM5 text-write-probe`
   - `payloads.stage2_write_probe()` (880 B) reads the original sector of a
     disposable PIT partition (default `fmp_selftest`, lun 0, PIT start 146096
     blocks of 0x1000 -> sector `0x11D580`), saves 512 bytes, writes
     `WRITE_PATTERN` + `0xA5` filler with `blk_bwrite`, reads it back with
     `blk_bread`, compares, then restores the original 512 bytes and verifies.
     16 x 8-byte frames starting with `"S2WRITE!"`.
     **Argument units:** `start` in 512-byte sectors, `count` in BYTES
     (`0x200` = one sector); proved by LK callers
     (`0xf4823974 lsl w3,w10,#9`, `0xf4850b74 mov w3,#0x200`).
     First hardware run used `count=1` and wrote/read exactly 1 byte
     (`0x53`, first byte of the pattern), all 5 statuses 0, original sector
     all zeros, restore verified -> fixed to `count=0x200`. Second hardware
     run with `count=0x200` succeeded: all 5 statuses 0, readback ==
     `WRITE_PATTERN` (32 bytes), `match` low word = 1, restored == original
     zeros; fixed a stale upper-4-bytes reporting bug in the match frame
     (`str wzr,[sp,#0x7c]`, commit `08c15e6`).
   - **Flash engine hardware PASS (2026-12-24, `text-flash-test`, `445111a`):**
     20/20 frames OK, 7 ops (save, 4 verified 0x200-byte writes, restore,
     read-only compare), all statuses/mismatches 0, final `ops_done=7`,
     `fmp_selftest` restored. EMS: `start` sectors, `count` bytes.
   - Host derives `sector = start * 8` from the runtime PIT, refuses blocks<1
     or lun!=0; never writes CACHE or bootloader. Uses `_stage_and_stream`
     (40 x 0.5 s polling after arming).
   - `tools/emu_stage2_write.py` -> PASS (text copy, 16 frames, 5 block calls,
     pattern/filler, match=1, full 512-byte restore).
   - Stage-2 spins at the end -> reboot into Download Mode afterwards.
3. **Flash engine — hardware PASS** (`a35_exec.py text-flash-test`,
   `payloads.stage2_flash_engine()`, `tools/emu_flash_engine.py` PASS):
   RAM op table `<QIIQII` (0x20 B: start sector, count bytes, flags, data,
   dev, pad; count=0 terminates) at `0xc8000000`; verify buffer `0xc7800000`,
   save buffer `0xc8100000`, bundle `0xc5300000..0xc77f2358` (moved above the
   bundle after Unicorn caught an overlap). Flags: bit0 verify, bit1 read-only
   compare, bit2 save-read; `dev` = PIT lun (0/1/4). Hardware `text-flash-test`:
   save → four verified 0x200-byte writes → restore → read-only compare on
   `fmp_selftest`, **20/20 frames**, all statuses/mismatches 0, target restored.
   Fail-closed abort on first non-zero status or mismatch (`"S2ABORT!"` +
   `[(failing_op_index << 32) | reason]`, 6 reasons; `emu_flash_errors.py` PASS).
   Full 12-image end-to-end flash PASS in `emu_flash_images.py` (38/38 frames).
   A35-ABI `--flash` available with explicit opt-in confirmation.
4. **Text-resident SMP worker wrapper** (`[0xf4f00690]` -> text stage-2):
   built + emulated (`tools/emu_smp_text.py` PASS).
   - `smp_text_wrapper_code()` (64 B at `0xf493c980`): `bti jc` + `pacibsp`/
     `autibsp`/`ret` around the getter body (`ldr w0,[x0,#0x28]`), writes
     marker `0x1337c0de` + sctlr/daif/currentel to `0xf4f00400`.
   - `text_smp_install_payload()` (MMU-off writer): copies wrapper to text,
     patches `[0xf4f00690]`, flushes caches/TLB, re-enables MMU into a
     228 B MMU-on verifier at `0xf493ca00` that calls the wrapper with the
     worker ABI (`blr x9`, x0 = job, w1 = 0) and sends 7 frames
     (`"SMPTEXT!"`, marker, sctlr, daif, currentel, w0=0x1234, slot).
   - Host: `a35_exec.py smp-text-hook [--resume]`; **hardware PASS
     (2026-12-24, `05a1e4c`)**: 7/7 frames (`"SMPTEXT!"`, marker
     `0x1337c0de`, `SCTLR_EL1=0xc5183f`, `DAIF=0`, `CurrentEL=0x4`,
     `w0=0x1234`, slot `0xf493c980`). The text-resident PAC/BTI getter
     works MMU-on with the worker ABI and `[0xf4f00690]` points at text.
   - **Fail-closed abort (`9d165b3`+):** on the first non-zero status or
     verification mismatch the engine streams `"S2ABORT!"` +
     `[(failing_op_index << 32) | reason]` (reasons 1..6) and HALTS before
     any further `blk_bwrite`. `tools/emu_flash_errors.py` -> PASS all 6.
4. Only after block write/readback is proven on hardware: design the flash
   phase and armed fuse run (still blocked on the sacrificial-device decision
   and the unresolved OTP `0x16/0x17` vs selector `1`/`0x1003` ABI question).
   `fuse_client.py --armed` uses explicit opt-in (`--irreversible --confirm FUSE-A35`).

## 8. Files

| File | Role |
|---|---|
| `tools/a35_exec.py` | `text-blk-probe`, `text-write-probe`, `smp-hook [--resume]`, `dump-arm`/`dump-trigger`, `scan-key`/`scan-trigger`, `read` |
| `tools/payloads.py` | `stage2_block_probe`, `stage2_write_probe`, `text_stage_payload`, `smp_marker_wrapper`, `mem_dump`, `scan_keys` |
| `tools/emu_smp.py` | Unicorn check of the SMP wrapper (PASS) |
| `tools/emu_stage2.py` | Unicorn check of the text writer + stage-2 block probe (PASS) |
| `tools/emu_stage2_write.py` | Unicorn check of the text writer + stage-2 write/readback/restore probe (PASS) |
| `tools/emu_flash_engine.py` | Unicorn check of the text writer + RAM-op-table flash engine (PASS) |
| `tools/emu_smp_text.py` | Unicorn check of the text-resident SMP getter wrapper + install payload (PASS) |
| `tools/emu_flash_images.py` | Unicorn end-to-end emulation of the full 12-image re-signed BL flash (PASS) |
| `tools/emu_fuse_flash.py` | Unicorn emulation of single-session `0x16`→`0x17`→`0x101`→flash ordering + fail-closed negatives (M35 comparison model, PASS) |
| `tools/emu_a35_fused_flash.py` | Unicorn end-to-end A35 single-session fuse+flash + error injection (PASS) |
| `tools/emu_lk_otp_real.py` | Unicorn execution of real A35 LK `ROM_SECURE_BOOT_KEY` functions confirming ABI + 0xa0 struct (PASS) |
| `tools/emu_flash_errors.py` | Unicorn error-injection check of engine fail-closed abort (all 6 reasons, PASS) |
| `tools/emu_preflight_failclosed.py` | Unicorn + host-gate check of live identity preflight fail-closed (PASS) |
| `tools/emu_otp_abi.py` | Unicorn ABI self-check + 6 mocked-EL3 response hypotheses for `0x16`/`0x17` (PASS; EL3 image encrypted/unavailable) |
