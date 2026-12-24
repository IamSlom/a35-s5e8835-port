# Strategy C - in-thread execution via the v3 SMP parallel-download worker

Status: **hook surface proven reachable; first hardware run faulted because the
cave is NX under LK's MMU** (2026-12-24).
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

## 5. Options from here (in order of preference)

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

## 6. Next steps

1. Power state: user rebooted the phone to Odin/Download Mode after the failed
   run. A fresh Download Mode boot has a fresh one-shot handshake.
2. **Check text writability** (one boot, reversible): in `--resume`/normal
   flow, `write_mem(0, <unused text addr>, b"AB")` then `read_mem(<addr>, 4)`
   in the same process. If it returns `4142` -> option 2 viable.
   - Expected if CPU store with MMU: write command fails / session hangs.
3. If text is writable: put the 52-byte wrapper into unused text padding, set
   `[0xf4f00690]` and trigger (same `smp-hook` flow; expect marker in the same
   session, sctlr bit0=1, currentel=EL1).
4. If text is NOT writable: test writing a PTE (same RO question - likely same
   answer), so fall back to option 1: point `[0xf4f00690]` at an existing text
   target and observe. Candidates to explore: any text wrapper that uses x0 as
   a job pointer and calls `blk_bread`/`blk_bwrite`, e.g. functions around
   `0xf4864bxx` (the v3 helpers) or `0xf4864d98` (loop). Even simpler:
   redirect to a text function that just returns a different value to confirm
   the callback is actually invoked in this transfer (no marker needed, no
   fault): e.g. `0xf4864b5c` (`ldr w0,[x0,#0x28]; ret` without PAC?) or any
   `mov w0,#imm; ret` in text; behavior change in the transfer tells us the
   hook ran. Once invocation is proven without a fault, think about chaining
   into block I/O.
5. If worker-context block I/O works: prototype `blk_bread` into DRAM and copy
   bytes to a readable address; then `blk_bwrite` on a disposable partition
   (NOT CACHE); then only-in-armed-run flash phase and fuse.

## 7. Files

| File | Role |
|---|---|
| `tools/a35_exec.py` | `smp-hook [--resume]`, `dump-arm`/`dump-trigger`, `scan-key`/`scan-trigger`, `read` |
| `tools/payloads.py` | `smp_marker_wrapper`, `mem_dump`, `scan_keys` |
| `tools/emu_smp.py` | Unicorn check of the wrapper (PASS) |
