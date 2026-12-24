# A35 download protocol and exploit chain map

Device: Galaxy A35 5G (SM-A356E), Exynos 1380 (`s5e8835`)
Firmware analysed: `A356EXXUBEZJ2` (`sboot.bin` sha256
`5a84f29aff7b03dfcc46793417c0d107aa71656d6e119fe482a2ea09aa02fe3c`)
LK: slice file `0xf1000`, base `0xf4800000`, end `0xf6000000`,
BSS `0xf4c44000..0xf5087270`

All addresses below are runtime addresses in the LK image.

---

## 1. Transport

- USB ID `04e8:685d` in Download Mode, interface 1 (CDC data), bulk endpoints
  `0x01` OUT / `0x81` IN.
- On Windows the interface can be driven through the inbox `usbser` driver as a
  COM port; the bootloader speaks the same protocol over it
  (`ODIN` -> `LOKE` handshake verified). See `WINDOWS_TRANSPORT.md`.
- **One LOKE session per Download Mode boot.** After a session ends (or is
  interrupted) the bootloader stops answering until the phone is rebooted.

## 2. Packet format

Every command and reply is a 0x400-byte packet of 256 little-endian `u32`:

```
word 0 : op
word 1 : sub
word 2+: arguments
```

Replies are 8 bytes: `(op, return)`.

## 3. Ops used by the port

| Op/sub | Meaning | Arguments |
|---|---|---|
| `100/0` | protocol version | reply `0x28000` |
| `100/2` | set max transfer size | `0x7fffffff` |
| `100/5` | set block size | `8` or `0x100000` |
| `101/1` | PIT size | - |
| `101/2` | PIT chunk | index `i` (500 bytes per chunk, `0x2000` total) |
| `102/0` | enter compressed mode | - |
| `102/5` | start compressed session | - |
| `102/6` | declare next transfer | size |
| `102/7` | commit transfer | `(0, len, 0, dev_type, part_id, final)` |

Scratch/invoke partition: PIT `UL_KEYS` (`dev_type 8`, id `0x64`).

## 4. Session object (`0xf4f0031e`)

| Offset | Address | Role |
|---|---|---|
| `+0x00` | `0xf4f0031e` | object start |
| `+0x04` | `0xf4f00322` | mode word (read at `0xf48be630`, switches block handling) |
| `+0x08` | `0xf4f00326` | flag compared with 1 at `0xf48be2b4` |
| `+0x28` | `0xf4f00346` | PIT source pointer (500-byte chunk loop at `0xf48befa4`) |
| `+0x30` | `0xf4f0034e` | second buffer pointer |
| `+0x40` | `0xf4f0035e` | reply buffer pointer (fed to TX as `x0`) |
| `+0x48` | `0xf4f00366` | destination pointer (error reply sends 0x400 bytes from it) |
| `+0x52` | `0xf4f00370` | PIT staging buffer base |

Notes:
- The PIT source pointer (`0xf4f00346`) is **re-initialised by the op-101
  handler**, so the M35-style "repoint for arbitrary read" does not work here.
- All pointers are stored as packed 6-byte little-endian values, read byte-wise
  with `ldrb`/`bfi`.

## 5. USB TX path (hijack target)

| Item | Address |
|---|---|
| TX trampoline A (all replies) | `0xf4c48fa8` |
| TX trampoline B (error replies) | `0xf4c48fb0` |
| Initial values | `0xf480fe9c` / `0xf480febc` |
| Initialiser | `0xf480fe70` |
| Trampoline code | `0xf480fe48` (`pacibsp; adrp; ldr x2; autibsp; br x2`) / `0xf480fe5c` |
| Reply function | `0xf48be14c` |

The reply function sends `[op, ret]` (8 bytes) through A. When `op == -1` it
also assembles the pointer at `0xf4f00366` and sends `0x400` bytes through B.

## 6. Buffers

| Item | Value |
|---|---|
| Big-RX base | `0xc5000000` (size `0x8000000`) |
| V3 input | base `0x890010000`, size `0x8000000`, slot `0x2000000` (4 slots) |
| V3 parallel | base `0xce800000`, size `0x7e00000`, slot `0x1e00000` |
| Decompressor input | `0x898010000` |
| Decompressor output | `0x89a010000`, block `0x100000`, carried size cap `0x1e00000` |

## 7. Write primitive (cursor walk)

1. `102/0`, `100/5(8)`, `102/5` - enter compressed mode.
2. `100/5(8)` + `102/6(8)` + send `(len|0x80000000, 0)` + `102/7(0,8,0,8,0x64,1)`
   - resets the decompressor cursor.
3. Repeat stored blocks: `102/6(8)` + send `(step|0x80000000, 0)` +
   `102/7(0,8,0,8,0x64,0)` - advances the output cursor by `step`.
4. `100/5(0x100000)` + `102/6(0x2100000)` + stream `0x2100000` bytes (first
   block starts with `len|0x80000000` + data) + `102/7(0,8,0,8,0x64,0)` -
   writes the data at the walked address.

**Hardware proof:** the chain in section 8 only executes if the writes to
`0xe0000000`, `0xe0100000`, `0xf4f0035e` and `0xf4c48fa8` all landed.

## 8. EL1 chain (hardware-verified)

```
error reply (op 101/9 or any op returning -1)
  -> *TX_TRAMPOLINE_A (0xf4c48fa8)        overwritten with CONTEXT_RESTORE
  -> CONTEXT_RESTORE (0xf493c8e0)
       sp = x0 (context), ELR/SPSR from ctx+0x100/0x108, restore x0..x30,
       ldp x30,x0,[sp],#0x10 ; mov sp,x0 ; mov x0,#-1 ; eret
  -> CLEAN_DCACHE (0xf481d6e0)             dc csw ; ... ; ret x15
  -> LDP_BR_X2 (0xf4827a18)                ldp x29,x30,[sp],#0x20; autibsp; br x2
  -> MMU_DISABLE (0xf481dba4)              clears SCTLR_EL1.M|C ; ret
  -> payload at 0xc5000000                 EL1, MMU off
```

Context frame (`0x110` bytes, dlexec layout):

| Offset | Register |
|---|---|
| `0x10` | `x2` = `MMU_DISABLE` |
| `0x78` | `x15` = `LDP_BR_X2` (A35 clean routine returns via `x15`) |
| `0xf0` | `x30` = `LDP_BR_X2` |
| `0xf8` | `sp` = stack address |
| `0x100` | ELR = `CLEAN_DCACHE` |
| `0x108` | SPSR = `0x3c5` |

Stack: `[0] = 0`, `[8] = 0xc5000000` (payload address returned to via `x30`).

**Proof of execution:** the payload called `0xf480fe9c` (real TX) with the
runtime-built string `A35EL1OK`. The string exists nowhere in the payload or in
host-written buffers; the host received `0x45353341` ("A35E") as the reply to
the next command.

### 8.1 MMU-on function call

`CONTEXT_RESTORE` erets to any `ELR` with `x0..x30` restored from the frame and
the MMU untouched. Setting `ELR` to an LK function therefore calls it with full
argument control in LK's own context:

```
frame: x0..x3 = arguments, x30 = return address (e.g. RESET_STUB),
       sp = valid stack, ELR = function, SPSR = 0x3c5
```

This is the route for block I/O: `blk_bread` / `blk_bwrite` run with the MMU on,
which the MMU-off payload cannot do (the UFS ring hangs). No executable mapping
of our own code is needed. `a35_exec.py mmu-read` uses it to read the
BOOTLOADER partition and then reboot through the reset stub.

First hardware result (2026-12-23): the device **warm-rebooted on its own**
after the call, i.e. control reached the reset stub - the MMU-off attempts
instead left the USB ring hung until a manual power cycle. A fault-reboot
cannot be excluded yet without a positive data signal (the read buffer is not
observable from the host). The phone returned to the `UL_KEYS` interrupted-
download screen, which any interrupted session produces and a stock flash
clears.

Follow-up attempt (`mmu-dump`, 2026-12-23): chain `blk_bread` into LK's
error-reply sender so the phone streams the read bytes back over USB. No dump
arrived and the device hung again. At that point a positive data signal was
still missing; see the resolution immediately below.

**Resolved 2026-12-24: block I/O works from our own MMU-on text code**
(`A35_STRATEGY_C_SMP.md` section 5.1). The reply-context payload (MMU off)
copies stage-2 code into the RO+X text padding at `0xf493c980`, re-enables
the MMU through the `0xf481db4c` gadget and runs stage-2 there. Stage-2 sent
`S2ALIVE!`, `SCTLR_EL1=0xc5183f` (M=1, C=1), `TTBR0_EL1=0xf49f2000`,
`TCR_EL1=0x11b51c351c`, then
`blk_bread(buf=0xc5400000, dev=0, start=0x14000, count=0x200)` returned
**status 0** and the buffer's first 32 bytes equal `firmware/sboot.bin[0:32]`
(the BOOTLOADER partition header `98000000 63c6d2a9 "daeh" ...`). `dev=0,
start=0x14000` therefore selects the BOOTLOADER partition at its PIT start;
DAIF stayed masked (no interrupts needed). The earlier `mmu-read` hang was the
reset-stub return rebooting the phone before any data could be observed.
Subsequently hardware-proven: 512-byte `blk_bwrite` + readback + restore
(`text-write-probe`), the 7-op fail-closed RAM-op-table flash engine
(`text-flash-test`, 20/20 frames), `dev == PIT lun` for 0/1/4
(`text-dev-probe`), and full 38.7 MiB bundle + op-table staging with RAM
FNV32 verification (`flash_images.py --stage-verify`).

Full block-I/O path analysis:

- `blk_bread(buf, dev, start, count)` / `blk_bwrite(buf, dev, start, count)`
  are wrappers: they look up a **runtime device object** via `0xf4847a0c`,
  then call `[dev + 0xa8]` / `[dev + 0xb0]`. There is no static vtable, and
  `count == 0` returns early.
- **Argument units (proved by LK callers + hardware): `start` is in 512-byte
  sectors, `count` is in BYTES.** Evidence:
  `0xf4823974 lsl w3, w10, #9` and `0xf48185fc lsl w3, w8, #9` (sectors →
  bytes) before `blk_bread`; `0xf4850ce8` (`blk_bread`, `w3=0x200` into a
  0x200-byte stack buffer) and `0xf4850b74` (`blk_bwrite`, `w3=0x200` with a
  0x200-byte buffer and `w2=8`). Hardware confirmation: `text-write-probe`
  with `count=1` wrote/read exactly **1 byte** (`0x53`, first byte of the
  pattern), while `blk_bread(..., 0x14000, 0x200)` returned 512 bytes of
  BOOTLOADER starting at sector `0x14000` (PIT start `10240 * 8`).
- A second argument family exists: `dev_type` in `x4` (`5` = open `sd0`).
  Passing `x4 = 5` did not change the outcome.
- MMU-off payload: hang (UFS ring), both read and write.
- MMU-on function call: first run reached the reset stub (self-reboot), later
  runs hung. A return into the reply function would re-enter the still-hijacked
  TX trampoline recursively, so that variant cannot prove anything either.
- MMU-on with DAIF unmasked (interrupts enabled): hung as well, so a missing
  UFS completion interrupt is not the cause.
- The device open path (`0xf4911f20`) is a locked linked-list lookup and the
  read/write pointers are installed into the device node at runtime
  (`+0xa8`/`+0xb0`), so they cannot be resolved from the image.
- Conclusion: no positive data signal was obtained, and no remaining
  reply-context variant can produce one. Proving block I/O needs a real LK
  thread context (e.g. the worker callbacks above) or emulation.
- **Root cause (emulation, 2026-12-23):** using a device node dumped from
  hardware, the read entry `0xf4913224` runs to
  `ldr x8, [x23, #0xc0] ; blr x8` with `x8 = 0` - it jumps to address 0 and
  aborts into LK's exception handler. Emulator: `tools/emu_blk.py`.
- **Correction (2026-12-23):** the dumped node (`0xf4c7a998`, first in the
  device list) is *not* `sd0`. `sd0` is registered at `0xf482b0a0` with its node
  in the array at `0xf4c77d48` (stride `0x130`) and real ops installed:
  `+0xc0 = 0xf482c870`, `+0xc8 = 0xf482ccc8`. The submit wrapper calls
  `[host+0x118]`. So the NULL jump applies to a different device, and the
  `sd0` read hang is inside the UFS submit path (consistent with the
  hardware-hang observations). Emulation with a stub callback completes the
  function (returns `-1` only because the stub does not write the result
  field), so the call flow itself is sound.
- **CACHE is not scratch (2026-12-23):** after a normal-path 1 MiB write of a
  pattern to CACHE (data ack + `102/3` commit both succeeded), the next boot
  showed `SECURE CHECK FAIL : CACHE` - the partition is integrity-checked.
  Do not use it for experiments. Recovery: stock flash with `HOME_CSC`.
  A normal-path partition write from a live session does work mechanically
  (this is the path Brokkr uses).

Next lead (not yet pursued): the v3 worker calls two indirect callbacks,
`blr x8` at `0xf48c0b04` (global `0xf4f00670`, argument `0xf48c061c`) and
`blr x9` at `0xf48c11c0` (global `0xf4f00790`, argument `[0xf4f007a8]`). Both
globals have no static writer (runtime-initialised through a computed base,
like M35's hook 4), so their values and call conditions cannot be established
from the image alone. Hijacking one would give code execution inside the
worker thread, where block I/O is native - that is the right place for a
future flash phase.

### 8.2 Memory dump channel (works)

`payloads.mem_dump(addr, chunks)` copies 8 bytes at a time to the aligned
stack and calls the USB TX (`0xf480fe9c`) in a loop, keeping state in
callee-saved `x19/x20`. This gives an arbitrary read of LK memory from our own
EL1 code, in 8-byte chunks.

First capture (`0x40` bytes at `0xf4f00660`):

```
0xf4f00660: 08 00 00 00 00 00 00 00  00 00 e0 01 00 00 00 00
0xf4f00670: 34 c1 93 f4 00 00 00 00  e0 4c 86 f4 00 00 00 00
0xf4f00680: 98 4d 86 f4 00 00 00 00  94 4c 86 f4 00 00 00 00
0xf4f00690: 4c 4b 86 f4 00 00 00 00  c0 01 29 f5 00 00 00 00
```

Resolved pointers: `0xf4f00670 -> 0xf493c134` (the worker callback),
`0xf4f00678 -> 0xf4864ce0`, `0xf4f00680 -> 0xf4864d98`,
`0xf4f00688 -> 0xf4864c94`, `0xf4f00690 -> 0xf4864b4c`,
`0xf4f00698 -> 0xf52901c0`.

Second capture (`0x40` bytes at `0xf4f00780`):

```
0xf4f00780: 3c 4d 86 f4 00 00 00 00  dc 4d 86 f4 00 00 00 00
0xf4f00790: a8 4c 86 f4 00 00 00 00  5c 4b 86 f4 00 00 00 00
0xf4f007a0: 70 21 49 f5 00 00 00 00  70 23 49 f5 00 00 00 00
0xf4f007b0: 60 a9 08 f5 00 00 00 00  60 ab 08 f5 00 00 00 00
```

Characterisation of the callbacks:

- `0xf493c134`: a real secure firmware-update handler (state at
  `0xf4f03290`, issues `SMC 0xC4000003` through `0xf48181d4`).
- `0xf4864ca8` (`blr x9` target): a trivial getter -
  `if (x0) return *(x0 + 0x20)`.

So the v3 callback table is job bookkeeping, not a rich hijack surface.

### 8.3 v3 SMP parallel-download worker (2026-12-24)

The parallel-download worker is the Strategy C hook target
(`A35_STRATEGY_C_SMP.md` for full detail). Globals at `0xf4f0057c` (registered
flag), `0xf4f00620` (worker table) and the callback table:

```
0xf4f00670 -> 0xf493c134  PSCI CPU_ON wrapper (SMC 0xC4000003), called with
                           x0 = 0xf48c061c (worker entry)
0xf4f00678 -> 0xf4864ce0  job verify callback  (called at 0xf48c0740)
0xf4f00680 -> 0xf4864d98  queue/tail helper    (branch at 0xf48c05dc)
0xf4f00688 -> 0xf4864c94  job getter [x0+0x20](called at 0xf48c0808)
0xf4f00690 -> 0xf4864b4c  job getter [x0+0x28](called at 0xf48c0750)
```

`v3_smp_register` (`0xf48c08d0`) is called from `parallel_download_init`
(`0xf4864e20`), itself called from the download handler at `0xf48639c4`
(strings `parallel_download_init`, `%s: fallback to normal download`). The
register call is once per boot (flag `0xf4f0057c`). Secondary cores enter at
`0xf493c070`, which does VBAR + stack + `0xf4821e54` (core init) then tail-calls
`[0xf4f032b0]` via `0xf493c254`.

The `dump` flow over COM is two processes: `dump-arm ADDR LEN` (stages the
`mem_dump` payload and arms the trampoline) then `dump-trigger ADDR LEN`
(fresh process, sends `102/0` once, then only reads frames). Do not re-send
`102/0` between frames: it wedges the second TX. The payload spins at the end,
so reboot into Download Mode afterwards.

`scan-key`/`scan-trigger` use the same two-process pattern; the scanner accepts
`--values HEX[,HEX]` and `--mask32` (compare low 32 bits for PAC-signed
pointers) and prints `((pattern_index+1)<<32)|address` hits plus an end marker
`0xffffffffffffffff`.

### 8.4 LK MMU map (2026-12-24)

Built by `0xf4821ca8` (secondary: `0xf4821e54`, same tables at `0xf49f2000`;
`TCR=0x11b51c351c`, `MAIR=0xff44`, `SCTLR_EL1 |= 4`). Region table at
`0xf49c9758` (11 x 0x28 `{start,end,paddr,flags,name}`); flags `0x745` =
RW normal mem, bit 53 (`0x20000000000000`) = PXN, bit 54 = UXN; `|0x80` = RO.
Resulting EL1 permissions:

| range | perms |
|---|---|
| `0xf4800000..0xf4944c28` | RO + executable (LK text) |
| `0xf4944c28..0xf49c27b8` | RO, PXN |
| `0xf49c27b8..0xf49f2000` | RW, PXN |
| `0xf49f2000..0xf4a33000` | RO, PXN (page tables) |
| `0xf4a33000..0xf6000000` | RW, PXN (incl. BSS `0xf4f00000` and `0xf4ce2000`) |

There is no writable+executable page: the code cave `0xf4ce2000` faults on
`blr` from the SMP worker (first Strategy C hardware run reset the phone).

## 9. Useful LK helpers

| Helper | Address |
|---|---|
| `blk_bread` (vtable slot `0xa8`) | `0xf4847ba0` (entry `0xf4847b9c`) |
| `blk_bwrite` (vtable slot `0xb0`) | `0xf4847d9c` (entry `0xf4847d98`) |
| block API shift | 9 (512-byte sectors; PIT blocks are `1<<12`) |
| `memcpy` | `0xf485c0e8` |
| param image base / size | `0xf4c7d6b4` / `0x23300` |
| param save offset (flash) | `0x700000` (read from the device's PARAM partition) |
| param save offset pointer | `0xf4c7d6a0` |
| param save function | `0xf485eb14` |
| param items base / item 4 | `0xf4c7d8b4` / `0xf4c7d8c4` |

PARAM ground truth (pulled from the device via Android root, 2026-12-23):
header magic `0xcafe0003` at partition offset `0x700000`, size `0x100`,
`item[2] = 0x4f4c` (matches the LK init store at `+0x208`),
`item[4] = 0` (download status; non-zero in the `UL_KEYS` state),
`item[6] = "MID"`, `item[13] = "XSG"`.
A full known-good backup is kept locally as `work/param.bin` (not committed).

Boot state reported to Android (`getprop`), 2026-12-23:

- `ro.boot.flash.locked=1`, `ro.boot.other.locked=1`,
  `ro.boot.vbmeta.device_state=locked`, `ro.boot.verifiedbootstate=green`
- `ro.boot.warranty_bit=0`, `ro.boot.rp=11`, `ro.boot.asb=9`,
  `ro.boot.kg=0x1` (state `Checking`), `ro.boot.kg.bit=00`
- `ro.boot.ddr_size=8` (GB), `ro.boot.boot_devices=13500000.ufs`
- `ro.boot.sec_atd.tty=/dev/ttySAC0` (the LK console is the UART)
- PARAM field offsets are exposed as `ro.boot.*.param.offset`
  (e.g. `carrierid.param.offset=7340596` = `0x700034`)
| reset stub | `0xf48023fc` |
| `INFORM3` / `reboot_in_bl` | `0x1186080c` / `0x11863c00` |

### 9.1 Block I/O from an MMU-off payload is not viable on A35

Both `blk_bwrite` (pattern to the disposable CACHE partition,
LUN 0, sector `0x1AD0000`) and `blk_bread` (BOOTLOADER partition) caused the USB
endpoint to stop responding: the UFS host-controller ring hangs and the phone
must be power-cycled. No persistent write was observed.

Consequence for a fuse payload: the flash phase cannot run in the MMU-off
context. It needs an MMU-on execution context (mapped executable memory) before
any KEY2 write is attempted.

## 10. OTP ABI (from the M35 research, **not verified on A35**)

```
SMC  x0 = 0xC2001014, x1 = selector, x2 = argument, x3 = 0
  0x16  write KEY2      x2 = &otp_data
  0x17  use KEY2        x2 = 0
  0x101 read state      x2 = 0   (diagnostic only)
otp_data (192 bytes): key[128], key_len, crc32(key), reserved[3]
```

A35 static observations:

- All 30 `SMC 0xC2001014` call sites in the A35 BL are in **bl2**
  (selectors `1..0x1f, 0x101, 0x105, 0x106, 0x108, 0x109, 0x10b,
  0x10d..0x110, 0x112, 0x113, 0x11d, 0x1003, 0xf0000`).
- No BL component uses `0x16` or `0x17`, and the SMC ID is not materialized as
  a constant anywhere in the EL3 monitor region, so the EL3 handler for the
  fuse selectors cannot be located statically.
- On hardware, the read selectors `0x101`/`0x112`/`0x113` returned `0`.

### 10.1 ROM secure-boot key path in LK (structure only, no key material)

LK contains Samsung's factory path for the ROM secure boot key:

| Function | Role | SMC |
|---|---|---|
| `0xf481966c` | check the key (`otp_data` from a 32-byte key) | `0xC2001014, x1=0x100, x2=&otp_data` |
| `0xf4819478` | program the key | `0xC2001014, x1=1, x2=&otp_data` |
| `0xf48193d0` | OTP software block enable | `0xC2001014, x1=0x1003` |

Return values of the check (from LK's own messages):

- `0` - "valid key"
- `0x3000213` - "invalid key"
- `0x3000214` - "hasn't been programed yet" (caller then programs it)

The `otp_data` layout built by LK matches the fuse payload exactly:
32-byte key at `+0x00`, `key_len` at `+0x80`, CRC32 at `+0x84`, cache cleaned
before the SMC.

> **Do not call the program function.** It writes the secure boot OTP. The
> check (`0x100`) is the only read-only use.

This is real evidence that the `0x16`/`0x17` selector pair from the M35
research is not the only (and possibly not the correct) ABI for s5e8835.

Hardware observation (2026-12-23): issuing the `0x100` check from an EL1 payload
with a synthetic 32-byte key **crashed the device** (black screen, needed a
reboot). Emulation of the same payload (`tools/emu_otp.py`) shows the payload
itself was correct at the SMC (`x0=0xC2001014, x1=0x100, x2=&otp_data`,
`key_len=0x20`, CRC matches), so the crash came from EL3's handling of the
selector with a non-matching key. Do not retry OTP selectors with synthetic
key material.

The program/check path is part of LK's secure-boot decision function
`0xf488a9d0` (strings: `Fuse_OTPs`, `make_security_decisions`, `GetSignerInfo`,
`CheckSystemRP`, `warranty violation/okay`, `SVB1.0`, all boot partition names).

Open question that decides the whole fuse premise: whether the ROM secure boot
key slot is already programmed on retail units. A retail phone verifies
Samsung firmware, which suggests the key is present - in which case a KEY2
reprogram is impossible and the upstream fuse only applies to devices where
that slot is blank. This cannot be answered safely with the SMC check (it
crashes with synthetic keys) and would need either the real key material
(not an option) or a sacrificial device.
