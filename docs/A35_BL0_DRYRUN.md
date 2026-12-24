# A35 BL0-acceptance dry run (offline, no hardware risk)

Run `tools/emu_bl0_verify.py`. Answers as much of "will BL0 accept our
re-signed `fld.bin` with KEY2?" as is physically checkable without BL0 ROM.

| Check | Result |
|---|---|
| `fld.bin` geometry (stock vs re-signed) | **PASS** — both `0x400000` bytes, `u32[0]=0x20` → declared `0x4000`, header `+0x08..+0x1f` identical |
| Structural diff over first `0x4000` | **PASS** — 11 differing byte ranges, **0 differences outside `+4` (CRC) and the ST1 signature/cert/HMAC region (`>=0x100`)** |
| CodeSigner v5 signatures (all 9 BL images) | **PASS** — `signer.check` ok, version `A356EXXUBEZJ2` |
| KEY2 HMAC triangle | **PASS** — `HMAC-SHA512(KEY2, st1_pub[:136])[:32] == fld[0x36c8+1812:...]` |
| ARM64 Unicorn BL0-style HMAC check | **PASS** — `payloads.bl0_hmac_check()` executes real ARM64 offset arithmetic (`u32[fld]*512 - 0x938`, footer+1812) over the actual re-signed `fld.bin`, calls an HMAC-SHA512 hook, compares 32 bytes, returns frame `0x1` |

## What this rules out
Every checkable mistake on our side: wrong image size/layout, altered header
fields, broken ST1 signature chain, wrong KEY2 derivation, wrong HMAC offset or
endianness. Our re-signed `fld.bin` is structurally indistinguishable from
stock outside the fields Samsung's signing process legitimately changes.

## What remains unknown
BL0 BootROM is not distributed in OTA images (it lives in SoC ROM / BL1), so
its internal verification order, hardware fuse/rollback policy, and any extra
checks beyond CodeSigner v5 + KEY2 HMAC cannot be observed offline. Only the
one-way test on an expendable device can answer that; `emu_bl0_verify.py`
never touches hardware.
