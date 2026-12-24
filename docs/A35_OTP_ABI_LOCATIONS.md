# A35 (`s5e8835`) OTP SMC locations — static evidence (2026-12-24)

Exhaustive search of A35 LK (`firmware/sboot.bin`, 1,850,368 decoded
instructions in `disasm.pkl`), all BL images under `firmware/bl_zj2/`, the M35
research repo, the SVE-2026-3546 checkout, and public issues.

## 1. The OTP SMC conduit is present in A35 LK

A35 LK builds **`x0 = 0xC2001014`** (`SMC_OTP_CONTROL`) with
`mov w0,#0x1014; movk w0,#0xc200,lsl#16` at **58 sites** in text, e.g.:

| Item | A35 runtime address |
|---|---|
| Raw `smc #0` wrapper | `0xf48181d4` (`pacibsp; smc #0; autibsp; ret`) |
| First `0xc2001014` builders | `0xf4818bc0`, `0xf4818c6c`, `0xf4818d2c`, … `0xf481b17c` |
| `OTP_SW_BLOCK` wrapper (`0x1003`) | `0xf48193d0`, logs `[OTP] OTP_SW_BLOCK enable start` (`0xf4976f32`), called from `0xf4824794` |
| read selector `0x100` | `0xf48197b8` |
| read selector `0x101` | `0xf481999c` |
| read selector `0x112` | `0xf4819b00` |
| read selector `0x113` | `0xf481a998` |
| highest low-range selector `0x15` | `0xf481a8e8` |

Full A35 LK selector set: `1..0x15`, `0x100..0x113`, `0x1003`, plus `0x1f`,
`0x11d`, `0xf0000`. Argument convention: `x0=0xC2001014`, `x1=selector`,
`x2=argument`, `x3=0`.

This matches the M35 LK selector set (`KEY2_FUSE_ANALYSIS.md` §1) exactly in
the OTP range, so `0x16` (`OTP_WRITE_KEY2`) and `0x17` (`OTP_USE_KEY2`) are
indeed the next OTP operations on A35. `otp_data` is the 192-byte struct
(`key[128]` with 32-byte KEY2, `key_len=32`, `crc32(key)`, zero padding).

## 2. Important A35 difference from M35

- M35: direct SMC `0xC2001014, 0x113` returned `x0=0x1000` ("rejected")
  because `OTP_SW_BLOCK` was enabled at runtime.
- A35: our read-only `live_identity_payload` called `0x101`, `0x112`, `0x113`
  on hardware and got `0/0/0` (unfused baseline) — **not rejected**.

So A35's read selectors are not blocked the same way as M35's, which means
A35's OTP control behaviour cannot be assumed identical to M35's for `0x16`/
`0x17` either.

## 3. Where the fuse handler code is NOT

| Image | Result |
|---|---|
| `tzar.img` | LZ4 legacy frame decoded (`A35_TZAR_RE.md`): 33 AArch64 TEE ELFs, `/dev/fuse` + `EVP_PKEY2PKCS8` false positives; no eFuse ABI |
| `tzsw.img` | plaintext `Bien`/`teegris` header, body entropy 7.9979 (encrypted) |
| `ldfw.img` | plaintext `CryptoManagerV60` header, body entropy 7.9658 (encrypted) |
| `ssp.img` | entropy 7.9974 (encrypted) |
| `sboot.bin` pre-LK (`0..0xf1000`) | 23 `smc #0` sites with `x0=-0xe6/-0xe7/-0xe8/-0xed` etc., no `0xc2001014` literal |
| `harx.bin` | 18 `smc #0` sites, all `0x8200xxxx` (H-Arx EL2 calls) |
| `uh.bin` | 1 `smc #0` at `0x1b4a0`, dynamic `x0` (EL2) |
| `dtp.bin`, `fld.bin`, `keystorage.bin` | no OTP SMC / no `0xc2001014` |

The EL3 eFuse handler itself lives in **EL3 ROM / BL1 secure area**, which is
not distributed in the OTA images. Public sources confirm no published A35
confirmation of `0x16`/`0x17`: SVE-2026-3546 lists `s5e8835` as fusible, issue
#27 asks whether the selectors are identical on another SoC, issue #8 has no
s5e8835 fuse tester, and issue #20 documents a permanent brick from a
mismatched key/flash bundle.

## 4. Consequence

We **do** know the A35 OTP SMC locations and selector numbering from static LK
evidence (above). We still do **not** know EL3's `0x16`/`0x17` validation
order, error semantics, or charge-pump trigger point — M35's audit
(`M35_PAYLOAD_FUSEFLASH_AUDIT.md` lines 142–143) prohibits even invalid-CRC
probing on hardware for that reason. The A35-ABI fuse+flash test is opt-in on a sacrificial device; the working
phone; only a sacrificial device could answer it.
