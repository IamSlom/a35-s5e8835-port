# A35 resolver report - `A356EXXUBEZJ2` (October 2026, s5e8835)

Image: `sboot.bin` sha256 `5a84f29aff7b03dfcc46793417c0d107aa71656d6e119fe482a2ea09aa02fe3c`
LK slice `0xf1000`, base `0xf4800000`, end `0xf6000000`,
BSS `0xf4c44000 .. 0xf5087270`.

Continues `yuki493/s5e8835-sboot-probe` (their A35 data point was
`A356EXXSBDZH1`). Same methods, this build.

## Nine-row probe (patched resolver)

| Row | Result | Value / error |
|---|---|---|
| `parallel_download_init` | PASS | `(0xce800000, 0x7e00000, 0x1e00000)` |
| `compressed_download_init` | PASS | `(0x890010000, 0x8000000, 0x2000000)` |
| `compressed output block` | FAIL | `compressed output: []` |
| `Odin setter/reply` | FAIL | `Odin setter: []` |
| `screen printf/cursor` | FAIL | `IndexError` |
| `blk_bread` | PASS | `0xf4847ba0`, vtable slot `0xa8` |
| `blk_bwrite` | PASS | `0xf4847d9c`, vtable slot `0xb0` |
| `em_crypto_sha256` | FAIL | `SHA-256 XREF not found` |
| `blk shift` | FAIL | `block shift` |

Additional row from `resolve.control_fns`:

| `CONTEXT_RESTORE` | `MMU_DISABLE` | `MMU_ENABLE` |
|---|---|---|
| `0xf493c8e0` | `0xf481dba4` | `0xf481db4c` |

## Manual resolution of the failing rows

### `blk shift` -> 9 (block API), 12 (PIT partitions)

The block API takes 512-byte sectors. At the `blk_bread` call sites the count
is built with `lsl #9` and byte offsets are split with `lsr #9`; the histogram
over all call sites is `{9: 19, 10: 1, 13: 1, 14: 1}` - shift 9 is the only
consistent value.

`PIT_SHIFT` is separate: the PIT counts partitions in 4096-byte blocks
(`BOOTLOADER` = 2048 blocks = exactly 8 MiB `sboot.bin`), so a payload converts
`block_start << 3` and passes byte counts.

The resolver's `io_shift()` originally matched only 32-bit `LSR`
(`imms == 31`), which is why the row failed on this build. The local fix
decodes UBFM generally (LSR/LSL, 32/64-bit) and accepts the `pacibsp` entry in
front of the function prologue.

### `compressed output block` -> base `0x89a010000`, block `0x100000`

In the v3 worker (around `0xf48c0e60`):

```
0xf48c0ebc: mov x8, #0x9a010000 ; movk x8, #8, lsl #32   ; output base
0xf48c0ec8: add x0, x8, x22                              ; + cursor
0xf48c0f40/50: mov w9/w23, #0x100000                     ; block size
```

The carried cursor is `[x26, #0x28]` (`ldp x23, x22, [x26, #0x20]` at
`0xf48c0f84`), capped at `0x1e00000` (`0xf48c0e68`).

### `Odin setter/reply` -> no callback; TX trampolines instead

The s5e8825 setter pattern does not exist. What exists:

| Item | Address |
|---|---|
| TX trampoline (every reply) | `0xf4c48fa8` |
| TX trampoline (error reply) | `0xf4c48fb0` |
| Initial values | `0xf480fe9c` / `0xf480febc` |
| Trampoline sites | `0xf480fe4c` / `0xf480fe60` |
| Session object | `0xf4f0031e` |
| `+0x04` mode word | `0xf4f00322` |
| `+0x28` PIT source ptr | `0xf4f00346` |
| `+0x40` reply pointer | `0xf4f0035e` |
| `+0x48` destination pointer | `0xf4f00366` |

The error-reply path sends `x0 = *(0xf4f00366)`, `x1 = 0x400` through
`0xf4c48fb0`; the normal reply sends the 8-byte `[op, ret]` through
`0xf4c48fa8`.

### `screen printf/cursor` -> PAC-built, not needed

The fixed non-PAC prologue matcher cannot find the function starts (same
conclusion as yuki's report). Progress display is cosmetic; the A35 payload
does not use it.

### `em_crypto_sha256` -> K table at `0xf48c79c0`

SHA-256 round-constant table found at file `0xc79c0` (va `0xf48c79c0`),
referenced with `adrp+add` at `0xf4857f4c` / `0xf4857f60`; a second copy sits
at `0xf4993e28`. Not required by the A35 chain.

## What is left

The four still-failing rows are loader-model rows of SVE-2026-3546:

| Row | Status | Reason |
|---|---|---|
| `comp_output` | values resolved (`0x89a010000`, `0x100000`) | the upstream loader uses the *walk* base (`0xc5000000`), not the worker output base; the row cannot be made green without a different loader |
| `send_info` | replaced by the s5e8835 session/trampoline map | no Odin reply callback exists on this LK; the A35 chain hijacks `0xf4c48fa8` instead |
| `screen_fns` | not resolved, not needed | PAC-built; progress display only |
| `sha256_fn` | table/update/compress located | the one-shot wrapper is reached through a crypto descriptor table, not a `bl`; the A35 chain does not use LK's SHA-256 |

The A35 (dlexec-style) chain needs a different set, and all of it is resolved:

| Need | A35 |
|---|---|
| hijack slot | `0xf4c48fa8` |
| reply pointer field | `0xf4f0035e` |
| `CONTEXT_RESTORE` | `0xf493c8e0` |
| `CLEAN_DCACHE` | `0xf481d6e0` |
| `LDP_BR_X2` | `0xf4827a18` |
| `MMU_DISABLE` | `0xf481dba4` |
| staging base | `0xc5000000` |
| `blk_bread` / `blk_bwrite` | `0xf4847ba0` / `0xf4847d9c`, shift 9 |
| `memcpy` | `0xf485c0e8` |
| param save | `0xf485eb14` |
| `mov x0,x8; ldp; br x2` | `0xf4827a14` |
| reset | `0xf48023fc` (`INFORM3 0x1186080c`, `reboot_in_bl 0x11863c00`) |

Still unknown, and not testable without risking the device: the EL3 OTP
selectors and the post-fuse boot acceptance.

## Family position

| | A35 ZJ2 (this) | A35 ZH1 (yuki) | M35 DZE3 |
|---|---|---|---|
| LK slice | `0xf1000` | `0xf1000` | `0xf1000` |
| Base | `0xf4800000` | `0xf4800000` | `0xf4800000` |
| BSS | `0xf4c44000..0xf5087270` | `0xf4c3c000..0xf5079908` | `0xf4c3c000..0xf5079908` |
| PAR / IN buffers | match | match | match |
