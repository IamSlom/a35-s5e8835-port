# A35 `tzar.img` (TEE archive) decode — 2026-12-24

## Format

`firmware/bl_zj2/tzar.img` (5,767,952 bytes = `0x580310`) is **not encrypted**.
It is a Samsung TZAR container with LZ4 legacy-frame compression:

| Offset | Field | Value |
|---|---|---|
| `+0x00` | u32 uncompressed size | `0x006e240b` (7,218,187 bytes) |
| `+0x04` | u32 (close to compressed size) | `0x003221e6` |
| `+0x08` | u32 LZ4 legacy magic | `0x184c2102` |
| `+0x0c` | u32 LZ4 block size | `0x003221de` |
| `+0x10` | LZ4 block | decodes to exactly `0x6e240b` bytes |
| `+0x3221ee` .. end | signature / metadata | ~2.48 MiB |

Decode with `tools/tzar_decode.py` (uses `lz4.block.decompress` with
`uncompressed_size=0x6e240b`). The same archive is the payload of
`firmware/zk2/tzar.img.lz4` (outer LZ4 frame decompresses to `0x580310` bytes).

## Contents

The 7,218,187-byte decoded archive contains **33 AArch64 ET_DYN ELF objects**
(`e_machine=0xb7`, `e_type=3`), i.e. the GPD/Trustonic TEE OS and trusted
applications (`/lib32/tuill.so`, libc/openssl strings, `GPD.TEE`,
`gpd.tee.seapi.*`, `SECUREOS VERSION`, `cannot check FUSE device`).

## Why this does NOT answer the KEY2 eFuse ABI

- `FUSE` strings in TZAR are **Linux `/dev/fuse`** (used for Anti-Rollback:
  `"cannot check FUSE device, ret=%d; assuming AntiRB active"`), not Samsung
  eFuse.
- `KEY2` strings are OpenSSL **`EVP_PKEY2PKCS8`**, not Samsung KEY2.
- `OTP` / `0x16` / `0x17` do not appear as fuse selectors in the decoded image.
- `tzar.img` is signed with **ST2 (`ree` key)** and is the REE-loaded TEE
  archive; the KEY2 eFuse SMC (`x0=0xc2001014`, `w1=0x16/0x17`) is handled in
  **EL3 / BL1 / secure boot ROM**, which is not present as decoded code in
  `tzar.img` (`tzsw.img` and `ldfw.img` are the other LUN-4 secure images and
  have high-entropy/obfuscated payloads).

So decoding TZAR is useful context on the secure world, but it does not provide
the EL3 eFuse control flow needed to determine whether `0x16`/`0x17` are safe
to invoke on A35 silicon. The M35 audit's prohibition stands: no hardware
invocation of `0x16`/`0x17`, even with invalid CRC.
