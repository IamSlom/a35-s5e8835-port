# A35 LK: `ZJ2` vs `ZK2` - the missing diff

Intended as the diff asked for in item #2 of `yuki493/s5e8835-sboot-probe`
(a later-2026 BL package for an s5e8835 device). Both images are SM-A356E
(`s5e8835`). `ZK2` is a later revision than `ZJ2` (`K` > `J`); its exact SPL is
not embedded in the LK and could not be verified from the image alone.

| | `ZJ2` (build on the device) | `ZK2` (first uploaded package) |
|---|---|---|
| Build | `A356EXXUBEZJ2` | `A356EXXSCEZK2` |
| `sboot.bin` sha256 | `5a84f29a...02fe3c` | `ef6b130b...3ceecd` |
| LK slice | `0xf1000` | `0xf1000` |
| Base / end | `0xf4800000` / `0xf6000000` | same |
| BSS | `0xf4c44000..0xf5087270` | `0xf4c45000..0xf5088270` |

## Resolver probe

Both builds: `parallel_download_init` and `compressed_download_init` PASS with
the identical family buffers `(0xce800000, 0x7e00000, 0x1e00000)` and
`(0x890010000, 0x8000000, 0x2000000)`.

## Code diff

Byte comparison of the LK slices:

- **92 differing ranges, `0xfd3f9` bytes total** (about 1 MB of a 5 MB LK).
- Largest ranges: `0x13f780..0x19246c` (`0x52cec`), `0x0f1000..0x13c980`
  (`0x4b980`), `0x1b0910..0x1caa6c` (`0x1a15c`).
- BSS start and end both moved by `+0x1000`.

This is a full rebuild, not a small security patch.

## String diff

Printable strings (>= 8 chars) in the LK slice: 9933 (ZJ2) vs 9947 (ZK2).

- only in ZJ2: **9**
- only in ZK2: **23**, all Knoxvault/power related, e.g.:
  - `%s: Failed. kv_set_poweroff_regs in knoxvault ret 0x%08llx`
  - `%s: Knoxvault - protection error 0x%08llx`
  - `knoxvault protection failed.`
  - `set_kv_i2c_tzpc_secure(gpio) is failed`
  - `RSA modulus computation failed.`

No string suggests a change to the download protocol or to the SVE-2026-3546
code path.

## TX trampoline hijack still present

The USB TX trampolines (writable function pointers in BSS, the hijack target of
the A35 chain) exist in **both** builds, shifted exactly with the BSS:

| | October ZJ2 | November ZK2 |
|---|---|---|
| TX trampoline A | `0xf4c48fa8` | `0xf4c49fa8` |
| TX trampoline B | `0xf4c48fb0` | `0xf4c49fb0` |
| Sites | `0xf480fe4c` / `0xf480fe60` | same |

So the November build did not remove that vector.

## What this does and does not show

- It does show the `ZK2` rebuild is large and Knoxvault-heavy, and that the
  BSS/trampoline geometry simply moved by `0x1000`.
- It does **not** identify the SVE fix: a function-level (normalized) diff is
  still needed, because a 1 MB byte diff cannot be attributed by range alone.
- It does **not** establish `ZK2`'s security patch level.
- The probe rows `comp_output`, `send_info`, `screen_fns`, `sha256_fn` still
  fail on both builds, so the resolver work is unchanged by this diff.

Only static analysis was done here: no device, no USB, no flash, no fuse.
