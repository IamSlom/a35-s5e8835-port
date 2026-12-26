# A35 LUN-4 secure images — offline RE survey (2026-12-24)

Run `tools/secure_img_info.py` for the numbers below. All work is offline and
read-only; no device access, no OTP/flash writes.

| Image | Size | Structure | Payload entropy | Contents |
|---|---|---|---|---|
| `tzar.img` | `0x580310` | Samsung TZAR + LZ4 legacy frame (`0x184c2102` @ +8, usize `0x6e240b` @ +0) | decodes to 7,218,187 B | **33 AArch64 ET_DYN ELFs** — GPD/Trustonic TEE OS + TAs. No eFuse ABI (`FUSE` = `/dev/fuse`, `KEY2` = `EVP_PKEY2PKCS8`). See `A35_TZAR_RE.md`. |
| `tzsw.img` | `0x200000` | Plaintext header `Bien` / `teegris` / build `2025-04-24 15:33:55.715405`, `0x2283`, `0x1000`, `0xb650`; nonzero regions `0x0..0xb7000`, `0x17f000..0x182000`, `0x1ff000..0x200000` (4 KiB trailing signature) | **7.9979** (`0x1000..0xb7000`) | Encrypted payload (TZSW / secure-monitor-related), no readable code or OTP selectors |
| `ldfw.img` | `0x800000` | Plaintext header magic `0x10adab1e`, size `0x5c000`, offsets `0x100278/0x100260/0x100230/0x100248`, string `CryptoManagerV60` + `exynos8835 root 2026-08-12 03:04 KST clang version 13.0`; sparse nonzero regions, 4 KiB trailing signature at `0x7ff000` | **7.9658** (`0x1000..0x28000`) | Encrypted loadable firmware (CryptoManager), no readable code |
| `ssp.img` | `0xbc000` | Header `0x2f0`, `0x91f8a94a`, then uniform random-looking bytes | **7.9974** (whole file) | Opaque encrypted blob |

`sboot.bin` pre-LK region (`0x0..0xf1000`): 23 `smc #0` instructions with
Samsung SIP-style IDs (`x0 = -0xe6`, `-0xe7`, `-0xe8`, `-0xed`, ...), one
incidental `"OTP"` substring in a register-bitfield string table
(`GRP30PEND`/`HOTPLG_O`/...), **no `0xc2001014` fuse SMC literal and no
KEY2 string**.

## Conclusion

Only `tzar.img` was decompressible from the OTA, and it is the REE-signed TEE
OS archive (ST2 `ree` key), not the EL3 eFuse handler. `tzsw.img`, `ldfw.img`
and `ssp.img` are high-entropy encrypted payloads (7.97–7.999) whose decryption
keys and load addresses live in BL1/EL3 ROM/secure hardware, not in the OTA.
The KEY2 eFuse SMC (`x0=0xc2001014`, `w1=0x16/0x17`) therefore cannot be
reverse engineered from the available firmware images.

This confirms the earlier safety conclusion: the OTP write ABI cannot be
validated offline, and `0x16`/`0x17` must never be invoked on the working
phone (M35 audit: no invalid-CRC probing, no hardware write invocations).

## 2026-12-26 correction — two important PLAINTEXT images were missed

A full entropy/string sweep of all 12 BL images (`firmware/bl_zj2/`) found:

| Image | Reality |
|---|---|
| `fld.bin` | **Plaintext ARM64 BL1** (`0x0..0x2600`, base `0x02020000`), strings `BL1:ver `, `Ready to rx EPBL`, `FLD`/`fld.bin`. See `A35_BL1_RE.md`. |
| `harx.bin` | **Plaintext ARM64 BL31 / H-Arx EL3 plug-in** (~116 KiB, `Exynos_H-Arx`): `bl31_platform_setup`, `exynos_hvc_svc`, `exynos_subsystem_verify_fw`, `SMC_CM_SECURE_BOOT`, `SMC_CM_SSS_HASH`, `NON_SECURE_CHIP`, `SECURE_TEST_KEY`. It is a secure-OS / subsystem-FW verifier plug-in, **not** the OTP eFuse SMC handler. |
| `uh.bin` | Plaintext ST2 REE (Rust, `harx_rlp`, `uH_*` symbols). |
| `keystorage.bin`, `vbmeta.img`, `dtp.bin`, `tzar.img` | Partially plaintext (AVB keys / TEE ELFs). |
| `tzsw.img`, `ldfw.img`, `ssp.img`, `up_param.bin` | Still high-entropy encrypted/compressed. |

**HMAC key search:** neither the upstream demo `hmac.bin` (`eba3575f...`),
nor our fresh `keys-test/hmac.bin` (`c90c22b3...`), nor the demo `fuse_key`
(`43c88ab6...`) appears anywhere in any of the 12 BL images. A 32-byte
high-entropy window scan over `harx.bin` found only ARM64 prologue/epilogue
byte patterns, no embedded key blob. So **no BL0 HMAC key is exposed by the
OTA**; BL0 BootROM and the encrypted `tzsw.img` EL3 monitor remain unreadable.
