# A35 `fld.bin` = plaintext BL1 (ARM64), not BL0 ROM

Contrary to `docs/A35_SECURE_IMAGES_RE.md`, `firmware/bl_zj2/fld.bin`
(4 MiB) is **not encrypted**. Only `0x0..0x2600` and the last 4 KiB signature
footer `0x3ff000..0x3fffff` are non-zero; `0x0..0x2600` is **executable ARM64
BL1 code** with a helper vtable and literal pools.

## Load address and layout

- `0x0` = header (`u32[0]=0x20` → declared 0x4000), `0x4` = header CRC.
- Literal pool `0xE0..0x108`: `0x02024660`, `0x02024684`, `0x02020128`
  → **BL1 virtual base = `0x02020000`** (file offset `f` → VA `0x02020000+f`).
- `0x0028..0x009C`: early setup, `br x4` → `0x02020138`.
- `0x0100..0x2600`: main BL1 code, using `blr x8` calls through a helper
  vtable at `0x020200A4`/`0x0202002C`/`0x020200C` and MMIO
  (`0x11860990`, `0x12821500`, `0x1296F000`, `0x1191090`, `0x11962020`).

## Confirmed strings/xrefs (VA `0x0202xxxx`)

| string | xref |
|---|---|
| `"BL1:ver "` (`0x2022602`) | `0x202248c` |
| `"Ready to rx EPBL"` (`0x202260b`) | `0x2020f4c` |
| `"EPBL rx done"` (`0x202261c`) | `0x2020f9c` |
| `"EPBL Header fail"` (`0x2022629`) | `0x2020fd4`, `0x2020fec` |
| `"EPBL rx fail"` (`0x202263a`) | `0x2020fd4`, `0x2020fd4`, `0x2020fd4` |
| `"EPBL Header pass"` (`0x2022647`) | `0x2020fbc` |

- `0x2020f38`: EPBL USB receive function; calls `0x2021504` and branches to
  "EPBL Header pass" on `w0==0`, "EPBL Header fail" otherwise.
- `0x2021504`: header geometry check (`w19 >= 3`, block count vs rx size).
- **Zero `smc` instructions** in `fld.bin`: BL1 runs at EL3 and accesses OTP /
  crypto via MMIO and `blr x8` helpers, not SMC.

## BootROM dispatcher at `0x020200A4` (key finding)

`0x020200A4` is **never written** in `fld.bin` — it is initialized by BL0
BootROM before BL1 starts. BL1 calls `(*(u32*)0x020200A4)(id)` to obtain
BootROM API functions:

| `w0` (id) | call site | what it returns / does |
|---|---|---|
| `2` | `0x20215b4`, `0x2021644` | crypto/hash function; called as `(dst, src, len, 2)` |
| `3` | `0x2021b84`, `0x20216f4` | BootROM verify/utility function |
| `4` | `0x2022488` | printf (`"BL1:ver "` at `0x202248c`) |
| `5` | `0x20202e4` | init, called with `(1, 1)` |
| `7` | `0x20216f4` | **EPBL signature/cert verifier**: `0x20216cc` computes `x21 = rx_ctx + (size - 0x200)` (the 0x200-byte signature footer), calls id `7`, then `blr x0` |

`0x2020f38` = EPBL USB receive; `0x2021504` = header geometry check →
"EPBL Header pass" (`0x2020fbc`) / "EPBL Header fail" (`0x2020fec`).
`0x2021db4` is a BootROM-style signature/cert parser (`0x5001`/`0x5002`
error codes, `cmp w9, #0x11`, `cmp w11, #0x200`).

## Consequence for the bank-2 question

BL1 delegates signature verification **and key-bank selection** to BL0
BootROM through `[0x020200A4]` (especially id `7`). All implementations of
those APIs live in **BL0 ROM**, which is still absent from every OTA image.
So `fld.bin` gives us the exact BL0↔BL1 ABI boundary, but cannot by itself
reveal whether BL0 consults bank 1 or bank 2 after `0x17` sets USE2. A BL0
dump (EUB/Houston) or an irreversible hardware test is still required.

## Silicon-like Unicorn chain (`tools/emu_silicon_chain.py`)

Executes real ARM64 BL1 (`fld.bin` 0x2600 B at `0x02020000` with the mocked
BL0 dispatcher installed at `[0x020200a4]`), real `payloads.fuse_smc_sequence()`
(`0x16`→`0x17`→`0x101` against mocked two-bank EL3), and real
`payloads.bl0_hmac_check()` over a freshly ST1-re-signed `fld.bin`.

**BL0 key derivation (CORRECTED — documented by Frédéric Basse, Exynos iROM
emulation, `fredericb.info/2018/03/emulating-exynos-4210-bootrom-in-qemu.html`):**
the HMAC key is **not** stored in ROM and does **not** need to be known in
advance. BL0 recovers it at runtime from the OTP fuse and the image itself:

```
signedData = fld.bin ST1 footer HMAC = HMAC-SHA512(hmac.bin, st1_pub[:136])[:32]
Key        = signedData XOR OTP_key                  (= hmac.bin)
verify     = HMAC-SHA512(Key, st1_pub[:136])[:32] == signedData
```

Verified numerically on both our fresh `keys-test` and upstream's demo keys:
`derived_key == hmac.bin` and `HMAC(derived_key, pub) == signedData`.
`emu_silicon_chain.py` now models this and gives:

| scenario | BL0 verdict (model) |
|---|---|
| demo keys fused + demo keys signed | **BOOT ACCEPTED** |
| fresh keys fused + fresh keys signed | **BOOT ACCEPTED** |
| demo fused + fresh signed (mismatch) | **REJECTED → BRICK** (SVE issue #20) |

So **fresh keys are fine**; our earlier "BL0 only knows the demo HMAC key"
hypothesis was **wrong**. The M35 brick was not caused by key freshness — the
likely causes are a fuse/image keyset mismatch or the unknown post-fuse
BL0/EL3 policy. `OTP_KEY2_CRC = 0x8C53BDC3` from upstream `loader/payload.c`
independently confirms our `otp_data` CRC32 formula.

## Samsung's actual burning path (where the OTP code lives)

Samsung does **not** burn KEY2 from raw silicon logic alone: the SoC contains
BL0 mask ROM **and** one-way eFuses, and factory/LK provisioning calls
`SMC 0xc2001014` into the loaded EL3 secure monitor. We disassembled that
exact LK path in `make_security_decisions` (`0xf488a9d0`): `0x100` check →
`0x1` program → `0x2` enable → `0x101` read (live `0x101=1`).

Search of the plaintext code we have:

| image | SMCs found | OTP `0xc2001014`? |
|---|---|---|
| `sboot.bin` pre-LK (`0x0..0xf1000`) | 23 SIP SMCs (`x0=-0xe6..-0xf4`) | **no** |
| `harx.bin` (plaintext H-Arx EL2/EL3 plug-in) | 18 SMCs incl. `0xc200101d` (`w1=7`, 0xC0 buffer @ `0x34d0`), `0xc2001027` (@ `0x82f0`), plus MMIO range-map calls via `bl 0xd388` to `0xc2000000`/`0x82000000` | **no `0xc2001014`** |
| `fld.bin` (BL1) | 0 (delegates via `[0x020200a4]`) | **no** |

So the `0xc2001014` OTP SMC handler lives in the **encrypted `tzsw.img`**
(`Bien`/`teegris`, entropy 7.9979) and/or BL0 mask ROM — not in any plaintext
image we have. The `0xc200101d` key-access SMC in `harx.bin` is a notable
lead for reading EL3-held key material, but its behaviour from EL1 is unknown
and must not be probed blindly on hardware.
