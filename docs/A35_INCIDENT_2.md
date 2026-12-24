# A35 exploit session 2 - block I/O from an MMU-off payload

Date: 2026-12-23
Device: Galaxy A35 5G (SM-A356E, `s5e8835`), `A356EXXUBEZJ2`
Transport: `USB Serial Device (COM5)` (usbser on the CDC data interface)

Goal: exercise the block I/O wrappers (`blk_bwrite 0xf4847d98`,
`blk_bread 0xf4847b9c`) from the EL1 MMU-off payload - the last reversible
on-device test.

---

## 1. Run 1 - write to CACHE

Payload `BLK_WRITE` (192 bytes):
1. fills 512 bytes of stack with a 64-bit counter pattern starting at
   `0x56781234deadbeef`,
2. cleans the range (`dc civac`, `dsb sy`, `isb`),
3. calls `blk_bwrite(buf, dev=0, start=0x1AD0000, count=0x200)`
   (CACHE partition: PIT start 3514624 blocks x 8),
4. reports the return code with an 8-byte USB TX.

Result: staging and arming succeeded, no status report arrived, and the port
died:

```
SerialException: Cannot configure port ... PermissionError(13,
'A device attached to the system is not functioning.')
```

## 2. Run 2 - read BOOTLOADER

After a power cycle, payload `BLK_READ` (176 bytes) invalidates the target
range and calls `blk_bread(buf, dev=0, start=0x14000, count=0x200)`
(BOOTLOADER partition, sector 0x14000), then reports.

Result: identical - no report, port dead with `OSError(22)`.

## 3. Interpretation

Block I/O from the MMU-off payload hangs the UFS host-controller ring on the
A35. This matches the M35 findings (`T5`, `M35_PREFLASH_ARCHITECTURE_AUDIT`:
"issuing blk_bread immediately following blk_bwrite in MMU-off EL1 crashes the
UFS block driver host controller ring").

It also means the call signature is not the only problem: a pure read with no
preceding write failed the same way.

## 4. Blast radius

- The write targeted the disposable CACHE partition (LUN 0,
  sector `0x1AD0000`), not bootloader or user data.
- The read wrote nothing.
- Both hangs were recovered by a power cycle. If the `UL_KEYS` download-failed
  screen appears, a stock flash clears it (`ODIN_RECOVERY.md`).

## 5. Consequence for the KEY2 fuse

The flash phase of a fuse payload cannot run in the MMU-off context. A real
fuse payload needs MMU-on execution in mapped executable memory, or the
flashing must be done by a different stage.

## 6. Resolution (2026-12-24)

**Solved.** The hang was specific to the MMU-off reply context, not to UFS or
block I/O in general. The MMU-off reply payload now acts only as a *loader*:
it copies a stage-2 blob into LK's RO+X text padding (`0xf493c980`) with the
MMU off (bypassing AP[2] RO), cleans caches, and re-enables the MMU through
`0xf481db4c`. Stage-2 then runs MMU-on under LK's own page tables and calls
`blk_bread`/`blk_bwrite` directly with no hang:

- `text-blk-probe`: `blk_bread` status 0, `sboot.bin[0:32]` MATCH.
- `text-write-probe`: 512-byte `blk_bwrite` + readback + restore on
  `fmp_selftest`, all statuses 0, `match=1`.
- `text-flash-test`: 7-op RAM-op-table engine, 20/20 frames, restored.

Block API units established from LK callers + hardware: `start` in 512-byte
sectors, `count` in **bytes**, `dev` = PIT lun. Details:
`docs/A35_STRATEGY_C_SMP.md` and `docs/A35_PROTOCOL_MAP.md` §8.
