# M35 hard brick + upstream issues — deep dive (2026-12-26)

Goal: understand why the one real `0x16`/`0x17` attempt on a sibling
`s5e8835` (Galaxy M35, `M356BXXU8DZE3`) hard-bricked, and what our A35
tooling actually eliminates.

## 1. What happened on M35 (`m356b-key2-research-master/docs/M35_FUSE_ATTEMPT_1.md`)

- Fresh keyset generated (`generate_fresh_keys.py`), `0x16` programKEY2 +
  `0x17` enable + re-signed BL flash in one LOKE session, `sboot.bin` LAST.
- Detailed staging/payload defects were found and fixed before Attempt 4:
  missing stack frame, unaligned 64-bit status store (`0xE0003014` alignment
  fault), `otp_data` folded into the `ctx+payload` blob. `--selftest` and
  `--selftest-large` (invalid table) confirmed payload execution, preflight,
  status mailbox (`0xE0002000`/`0xE0003000` survive warm reset), and
  `blk_bwrite` correctness.
- **Attempt 4:** full staging (46 chunks), payload armed and ran (reset
  signature), then device **never re-enumerated**. After power cycle: no
  power, no USB, no Download Mode. Status mailbox unreadable (no LOKE).
- `otp_data` size used: **192 bytes (`0xC0`)**, `key_len=0x20` at `0x80`,
  `crc32(key)` at `0x84`.

## 2. Upstream public outcomes (`Gabriel2392/SVE-2026-3546`)

| issue | device | outcome | lesson |
|---|---|---|---|
| #18 | SM-S908B (s5e9925) | fuse+flash worked; `DOWNLOAD FAILED DETECTED: UL_KEYS`, resolved by flashing re-signed BL/PIT | device boots with custom keys; UL_KEYS is recoverable |
| **#20** | SM-S908B (s5e9925) | **hard brick** (no power/USB) | fused KEY2 = `43c88ab6…` (demo `loader/payload.c`) but flashed `bundle.bin` signed with different keys (`key_idx=0x259c90be`); neither KEY1 nor KEY2 verifies |
| #24 | SM-A336e (s5e8825) | fused successfully; `UL_KEYS` cleared by re-signed BL; now permanently on own keys | "still locked bootloader, but accepts any firmware signed with your own keys" — custom ROM / GSI path open, stock rejected forever |
| #25 | SM-A256E (s5e8825) | KEY2 fused, re-signed stock boots fine; AOSP GSI bootloops with `init_user0_failed` | GSI problem is super/AP re-signing, not secure boot |

## 3. Key derivation correction (Frédéric Basse, Exynos iROM emulation)

`fredericb.info/2018/03/emulating-exynos-4210-bootrom-in-qemu.html`:
BL0 does **not** store the HMAC key in ROM; it derives it at runtime:

```
signedData = ST1 footer HMAC in fld.bin = HMAC-SHA512(hmac.bin, st1_pub[:136])[:32]
Key        = signedData XOR OTP_key                    (= hmac.bin)
verify     = HMAC-SHA512(Key, st1_pub[:136])[:32] == signedData
```

Verified numerically on both our fresh `keys-test` and upstream demo keys
(`emu_silicon_chain.py`). **Fresh keys are fine.** Our earlier "BL0 only
knows the demo HMAC key" hypothesis was wrong.

## 4. Ranked hypotheses for the M35 brick

1. **Keyset mismatch between OTP and flashed `fld.bin`** (issue #20 mechanism):
   if the `0x16` key and the re-signed `fld.bin` ST1 footer HMAC came from
   different keysets, BL0's derived `Key` is wrong → reject → dead.
   **Our A35 preflight eliminates this:** `flash_images.py` checks
   `fld[foot+1812:foot+1844] == HMAC(keys.hmac_key, st1_pub[:136])[:32]`
   AND `otp_data.checksum == crc32(key2.fuse_key(keys_path))`, so OTP key
   and image are guaranteed consistent.
2. **Flash incomplete / wrong order**: `0x17` enable happens before all
   re-signed images land, or `sboot.bin` isn't last, or staging corruption →
   no valid custom-key chain on UFS. Our `flash_images.py --selftest` and
   `--preflight` validate the exact table/order/FNV before arming.
3. **`otp_data` struct size difference**: M35 used `0xC0`; upstream's
   successful `loader/payload.c` `struct otp_data` is `0xA0`
   (`key[128] + key_len + checksum + reserved[3]`, aligned 64). Our A35
   `otp_data` is **`0xA0`**, matching upstream, and live `0x114` CHECK with
   our exact struct returned `0x30214` (NOT_FUSED).
4. **s5e8835-specific post-fuse policy (unresolved)**: e.g. bank 2 not
   consulted by BL0, `0x17` disabling Download Mode, or extra EL3 checks.
   Cannot be resolved offline without BL0/EL3 ROM.

## 5. What remains

Cross-consistency (1), staging (2), and struct size (3) are all verified on
our side with both `keys-test` and `keys-demo`. The single remaining
irreducible unknown is **#4**: what A35's BL0/EL3 actually does after bank 2
is programmed/enabled. No OTA contains BL0 ROM; `tzsw.img` (EL3 monitor) is
encrypted; `0x0` faults at EL1. Everything further is irreversible hardware.
