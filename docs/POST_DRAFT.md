# Post draft — XDA thread or Gabriel2392/SVE-2026-3546 issue #22

---

## A35 (`s5e8835`) KEY2 research: bank 1 vs bank 2 (hardware-verified read-only)

I have been working on a standalone research port for the Galaxy A35 5G
(`SM-A356E`, Exynos 1380, `A356EXXUBEZJ2`, SW REV B):
https://github.com/IamSlom/a35-s5e8835-port

The important correction from my earlier assumptions: **A35 has two OTP secure-boot
key banks, and we were initially aiming at the wrong one.**

- **Bank 1** (`0x1` program / `0x2` enable / `0x100` check / `0x101` read USE)
  is Samsung's. Live `0x101 = 1` on this retail unit, and LK's
  `make_security_decisions` (`0xf488a9d0`) auto-provisions it when
  `MODEL_ID == 0x1d8`. That bank cannot be reused.
- **Bank 2** (`0x16` program / `0x17` enable / `0x114` check / `0x115` read USE)
  is **blank and unfused** on the same phone. Live read-only results:
  - `0x114` (CHECK) with our exact `0xA0`-byte `otp_data` →
    `0x30214` (`RV_OTP_CHECK_KEY_NOT_FUSED`)
  - `0x115` (USE bank 2) = `0`, `0x116` (BAN bank 2) = `0`
  - full read sweep `0x100..0x11F` shows `0x116` is the last implemented selector

The bank-2 naming and command IDs are confirmed by two independent public
sources: Samsung's Dec-2026 BL `A356EXXSDEZL1` adds
`BAN_ROM_SEC_BOOT_KEY2` (`0x18`/`0x116`), and `xcracker000/CVE-2024-56426`
publishes the full key1/key2 selector table. Upstream `loader/payload.c`
`struct otp_data` is `0xA0` bytes with `key_len=0x20` at `+0x80` and
`crc32(key)` at `+0x84`, matching ours.

BL0 key derivation is also documented (Frédéric Basse's Exynos iROM emulation):
`Key = signedData XOR OTP_key`, so freshly generated keysets work — a
fuse/image keyset mismatch is what bricks (upstream issue #20), not key
freshness. Our `sign_bl.py --check` and `flash_images.py --preflight` enforce
that cross-consistency.

What the repo contains (fully standalone, no `SVE-2026-3546-master` dependency):
- `tools/keygen.py` + `tools/key2.py` (derived fuse value, not raw `hmac.bin`)
- `signer/` + `tools/sign_bl.py` (CodeSigner v5 + AVB BL/PIT signing; verified
  `"ok": true` on all 12 images with freshly generated keys)
- `tools/a35_exec.py` + read-only OTP/EL1 diagnostics
  (`otp-fingerprint`, `otp-read-sweep`, `otp-key2-probe`, `otp-key2-check`,
  `unlock-state`, `bl0-info`, `sip-key-probe`)
- offline BL1/BL0 Unicorn models (`emu_bl0_verify.py`,
  `emu_bl0_chain_audit.py`, `emu_silicon_chain.py`, `emu_a35_fuse_matrix.py`)

What is still unknown: BL0's internal bank-2 policy after `0x16`/`0x17`.
The OTP controller is EL3-only and managed in LDFW (`tzsw.img`/`ldfw.img`,
encrypted), and there is no public `s5e8835` BootROM dump or Houston payload.
The one real `0x16`/`0x17` attempt on this SoC (M35, `s5e8835`) hard-bricked
(`bitiza/m356b-key2-research`). Our `--flash` CLI is **not** wired to bank 2
yet and must not be run on a working phone.

OEM unlock via the Samsung toggle is compiled out on One UI 8/9
(`androidboot.other.locked=1` hardcoded, `get_oem_unlock_val` has zero callers,
`PERSISTENT` flag = 0, downgrade blocked by SW REV). Notes and full evidence
are in `docs/`.
