# Docs index

| Document | What it covers |
|---|---|
| [A35_PROTOCOL_MAP.md](A35_PROTOCOL_MAP.md) | Odin protocol, session object, TX trampolines, write primitive, the EL1 chain, LK helpers, OTP ABI observations |
| [A35_SIGNING_PORT.md](A35_SIGNING_PORT.md) | `s5e8835` signing profile, validation against stock BL, per-image structure, A35-specific findings, `android-resigner` config, re-signed artifacts |
| [A35_RESOLVER_ZJ2.md](A35_RESOLVER_ZJ2.md) | Nine-row resolver report for `A356EXXUBEZJ2`, manual resolutions, what is left and why |
| [A35_ZJ2_vs_ZK2.md](A35_ZJ2_vs_ZK2.md) | LK diff between the two A35 builds: ~1 MB changed, BSS +0x1000, Knoxvault strings, hijack vector still present |
| [A35_INCIDENT_1.md](A35_INCIDENT_1.md) | First exploit session: EL1 execution evidence and the `UL_KEYS` interrupted-download state |
| [A35_INCIDENT_2.md](A35_INCIDENT_2.md) | MMU-off block I/O hangs the UFS ring; resolved by the MMU-on text stage-2 (§6) |
| [A35_TZAR_RE.md](A35_TZAR_RE.md) | Decoding `tzar.img` (LZ4 legacy frame, 33 AArch64 TEE ELFs) and why it does not expose the EL3 eFuse ABI |
| [A35_SECURE_IMAGES_RE.md](A35_SECURE_IMAGES_RE.md) | Survey of all LUN-4 secure images (`tzar`/`tzsw`/`ldfw`/`ssp`): headers, entropy, encrypted bodies, no EL3 eFuse code in the OTA |
| [A35_OTP_ABI_LOCATIONS.md](A35_OTP_ABI_LOCATIONS.md) | **Exact A35 LK OTP SMC locations** (`0xC2001014`, 58 builders, selector table, `OTP_SW_BLOCK` wrapper) and where the EL3 handler is not |
| [A35_OTP_READ_FINGERPRINT.md](A35_OTP_READ_FINGERPRINT.md) | Static classification of 18 zero-argument read selectors + safe read-only OTP fingerprint tooling (`otp-fingerprint`) |
| [A35_SECLOG_DIAGNOSTICS.md](A35_SECLOG_DIAGNOSTICS.md) | Root-only `[SECLOG]` secure-world log channel for sacrificial diagnostics |
| [A35_EUB_SOFTWARE_SWITCH.md](A35_EUB_SOFTWARE_SWITCH.md) | Software "Switch to EUB" from Odin mode on SM-A356E (no teardown) + BootROM dump path |
| [A35_ODIN_INFO.md](A35_ODIN_INFO.md) | Safe read-only info available in Odin/Download Mode + LK's factory KEY2 provisioning path |
| [A35_OTHER_EXPLOITS.md](A35_OTHER_EXPLOITS.md) | Other Samsung-confirmed bootloader bugs affecting our Oct-2026 build (incl. CVE-2026-21204 secure boot bypass) |
| [A35_BOOTLOADER_UNLOCK.md](A35_BOOTLOADER_UNLOCK.md) | Why OEM unlock is compiled out, anti-rollback, Dec-2026 `ROM_SEC_BOOT_KEY2` discovery, `otp-key2-probe` |
| [A35_M35_BRICK_ANALYSIS.md](A35_M35_BRICK_ANALYSIS.md) | Deep dive into the M35 `0x16`/`0x17` brick, upstream issues #18/#20/#24/#25, Basse's BL0 key derivation |
| [A35_OTP_CONTROLLER_WIKI.md](A35_OTP_CONTROLLER_WIKI.md) | Halal-beef's Exynos OTP MMIO controller (`0x10000100`, EL3-only/LDFW), OpenExyBootchain bank confirmation |
| [A35_KEY2_ABI.md](A35_KEY2_ABI.md) | **Authoritative A35 KEY2 ABI from LK's `[OTP]` strings**: selectors `0x1`/`0x2`/`0x100`/`0x101`, 0xa0-byte struct; M35's `0x16`/`0x17` disproved |
| [A35_BL0_DRYRUN.md](A35_BL0_DRYRUN.md) | Offline BL0-acceptance dry run: structural diff + CodeSigner v5 + ARM64 Unicorn KEY2 HMAC check on re-signed `fld.bin` (PASS) |
| [A35_VIRTUAL_SESSION.md](A35_VIRTUAL_SESSION.md) | Integrated virtual A35 Download-Mode session on Unicorn: real LK chain + A35 KEY2 ABI + 12-image UFS flash + BL0 HMAC check |
| [A35_STRATEGY_C_SMP.md](A35_STRATEGY_C_SMP.md) | **Main execution doc:** LK MMU map, PXN cave failure, text stage-2 route, verified block read/write/flash engine, live preflight + full-image staging, text-resident SMP wrapper, Unicorn tests |
| [KEY2_STATUS.md](KEY2_STATUS.md) | Done/left tables, hardware results, issue-tracker lessons, OTP read baseline, fuse payload self-test, irreducible unknowns, safety gates |
| [FUSE_PATH_DESIGN.md](FUSE_PATH_DESIGN.md) | Fuse-path design: OTP ABI evidence, Strategy C (now hardware-proven), phased sequence with gates, open questions, go/no-go |
| [ODIN_RECOVERY.md](ODIN_RECOVERY.md) | Stock-flash recovery runbook (`HOME_CSC` keeps data, plain `CSC` wipes) |
| [WINDOWS_TRANSPORT.md](WINDOWS_TRANSPORT.md) | COM-port / libusb / driver notes for talking to the phone from Windows |

Reference material collected from other researchers lives in `yuki/`
(`yuki493/s5e8835-sboot-probe`) and in the `m356b-key2-research` checkout one
directory up.
