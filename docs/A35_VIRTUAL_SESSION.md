# Virtual A35 Download-Mode session (Unicorn full-chain harness)

`tools/emu_a35_session.py` runs the entire A35 fuse+flash chain in one
deterministic, traceable Unicorn instance — no hardware, no OTP writes, no fuse.

## Environment

| Component | Implementation |
|---|---|
| LK code | **Real LK slice** `firmware/sboot.bin[0xf1000:]` mapped at `0xf4800000` (RW in emulator) |
| Execution chain | **Real LK** `CONTEXT_RESTORE (0xf493c8e0)` → `CLEAN_DCACHE` → `LDP_BR_X2` → `MMU_DISABLE`, then our `a35_fuse_flash_writer`, then `MMU_ENABLE` → text-resident MMU-on `stage2_flash_engine` |
| A35 KEY2 ABI | Mocked EL3 implementing `docs/A35_KEY2_ABI.md`: `0x1` program (0xa0-byte `otp_data`), `0x2` enable, `0x100` check, `0x101` read use-key, plus the 18 hardware-fingerprinted read selectors |
| UFS storage | Simulated dev-aware storage (lun 0/1/4) preloaded with stock BL partition images; `blk_bread`/`blk_bwrite` hooks |
| Helpers stubbed | TX (`0xf480fe9c`), HMAC hook, `memset`/`memcpy`/`dprintf`, `clean_range`, block I/O, SMC→NOP, `MMU_ENABLE` SCTLR flip (flat Unicorn memory has no page tables) |
| Bundle / op table | Real 38.7 MiB re-signed BL bundle + 416 B 12-image op table from `flash_images.build_plan()` |

## What it verifies in one run
1. Real LK context-restore chain and our payload execute end-to-end.
2. A35 `0x1` → `0x2` fuse SMCs with the exact 0xa0-byte `otp_data`; mocked EL3 validates key, `key_len=0x20`, CRC32, zero padding.
3. Real MMU-on flash engine writes all 12 re-signed BL images into simulated UFS storage; **every image verified byte-for-byte** at its dev/lun and PIT sector.
4. Real LK `ROM_SECURE_BOOT_KEY` / `USE_ROM_SEC_BOOT_KEY` functions (`0xf4819478`, `0xf481966c`, `0xf48198c8`) run in the same environment and their constructed 0xa0 structs are compared byte-for-byte with our `otp_data`.
5. ARM64 `payloads.bl0_hmac_check()` verifies the KEY2 HMAC footer of the re-signed `fld.bin` at `0x36c8+1812`.

`--trace` prints stage transitions, SMC arguments, and block activity; `--fault bad_crc`
and `--fault write_err` inject negative cases to confirm fail-closed behaviour.

## Boundary
Like every emulator here, EL3/BL1 ROM is not available to load, so mocked EL3 cannot
answer BL0's internal verification order or charge-pump behaviour. This harness gives
full visibility into *our* side and LK's side of the chain, freely and repeatably,
with zero risk to the phone.
