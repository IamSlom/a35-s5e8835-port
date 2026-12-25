# A35 signing port - `s5e8835` support in this repo

The standalone A35 signing tool is now `tools/sign_bl.py`, with the forked
CodeSigner/AVB implementation and `s5e8835.json` profile in `signer/` — no
separate SVE checkout is needed. Generate keys with `tools/keygen.py` and run:

```powershell
python tools\sign_bl.py --keys keys-local work\BL_stock.tar.md5 firmware\csc\A35X_EUR_OPEN.pit
python tools\sign_bl.py --check work\BL_stock_RESIGNED.tar.md5 --keys keys-local
```

The notes below record how the `s5e8835` profile was originally derived and
validated against stock firmware.

Reference firmware: `A356EXXUBEZJ2` (SM-A356E, Exynos 1380)
Validated result: `signer.py check` on the stock BL -> `"ok": true`

---

## 1. Signing profile

Added `s5e8835` to `SOCS` in `signer/layout.py` and created
`SVE-2026-3546-master/s5e8835.json`.

Validation output (abridged):

```json
{
  "soc": "s5e8835",
  "version": "A356EXXUBEZJ2",
  "images": {
    "sboot.bin": {
      "mode": "CodeSigner v5 ST2 REE",
      "version": 5, "type": 4, "key": "ree",
      "rollback": 11, "key_index": "e826f89e",
      "avb": "SHA256_RSA4096"
    }
  },
  "ok": true
}
```

All images verify against the stock keys extracted from `fld.bin`:
`dtp.bin, fld.bin, harx.bin, keystorage.bin, ldfw.img, sboot.bin, ssp.img,
tzar.img, tzsw.img, uh.bin, up_param.bin, vbmeta.img`.

## 2. Per-image structure (measured from the BL package)

| Image | Size | Signed record end | Notes |
|---|---|---|---|
| `fld.bin` | `0x400000` | ST1 `0x4000`, ST2 `0x4330` | ST1 header size `0x4000` |
| `sboot.bin` | `0x800000` | `0x5d1330` | one whole-image ST2 record |
| `harx.bin` | `0x300000` | `0x200310` | |
| `keystorage.bin` | `0x80000` | `0x4310` | SLSI key table, version `0x40` |
| `ldfw.img` | `0x800000` | `0x138310` | |
| `tzsw.img` | `0x200000` | `0x180310` | |
| `tzar.img` | `0x580310` | `0x580310` | whole image |
| `uh.bin` | `0x47da8` | `0x47da8` | whole image |
| `up_param.bin` | `0x2ebb10` | - | unsigned |
| `dtp.bin` | `0x200000` | `0x200000` | whole image, no version string |
| `ssp.img` | `0xbc000` | - | preserved |
| `vbmeta.img` | `0x2790` | `0x2790` | top-level vbmeta |

AVB-wrapped: `fld, harx, keystorage, ldfw, sboot, tzsw` (same set as s5e8825).

## 3. A35-specific findings

1. **Every signed record uses the REE key** (`kind = 1`), including `ldfw`,
   `tzsw` and `keystorage` - on s5e8825 those were TEE parts.
2. **`sboot.bin` is signed as one image**: the only real `SignerVer03` record
   is at `0x5d1020` (the one at `0x25c5e2` is certificate text). The part
   boundaries are structural only (needed to resolve `lk.bin` for patches).
3. **Keystorage alias keys**: 10 slots, and 8 partition names
   (`vbmeta, bootloader, ldfw, tzsw, keystorage, fld, harx, recovery`) share
   one AVB key index (`904192776`). Both parsers rejected duplicate indexes:
   - `android-resigner/src/resign/templates.rs` (`keystorage()`) - index set
     removed, names still unique.
   - `signer/cs.py` (`provision_fw_key()`) - same relaxation.
4. **D2 screen patch not applicable**: the reboot-screen heuristic does not
   match the A35 call graph. `patches.d2()` now returns `None` instead of
   raising, and `sign_bl.py` calls it with `strict=False` for `s5e8835`
   (`D2: absent`).

## 4. android-resigner

- Wrote `android-resigner/config/s5e8835.json` (same shape as s5e8825, plus
  `init_boot.img`, A35 archive list and dependencies).
- Extended the `Soc` enum in `src/resign/mod.rs`
  (`S5e8835`, parse/`as_str`, error text).
- Built successfully with Rust 1.100.1 (GNU toolchain + MinGW at `C:\mingw64`).
- Validated against the real AP/CP/CSC: `AP_RESIGNED.tar.md5` was produced
  (`a35-port/work/`), with `super, boot, init_boot, vendor_boot, dtbo,
  recovery, modem, omr, prism, optics, vbmeta_system, vbmeta` all CodeSigned
  and the BL `vbmeta.img` updated.
- One more A35-specific rule was required: the super image contains a
  `system_dlkm` logical partition, which s5e8825 does not have. Added
  `system_dlkm.img` (hashtree, optional) plus its dependency entries.

## 5. Re-signed BL (test artifact)

`sign_bl.py --soc s5e8835 BL_A356EXXUBEZJ2_...tar.md5 A35X_EUR_OPEN.pit`
produced:

- `a35-port/firmware/BL_A356EXXUBEZJ2_..._RESIGNED.tar.md5`
- `a35-port/firmware/csc/A35X_EUR_OPEN_RESIGNED.pit`

using the repository's bundled test keys.

> **Do not flash this.** A BL signed with non-stock keys only boots after the
> KEY2 fuse is written, and flashing it on an unfused device bricks the boot
> chain. For real work generate a fresh key set and keep it offline.

## 6. AP member list (`A356EXXUBEZJ2`)

```
boot.img.lz4          init_boot.img.lz4     vendor_boot.img.lz4
dtbo.img.lz4          recovery.img.lz4      super.img.lz4
userdata.img.lz4      misc.bin.lz4          vbmeta.img.lz4
vbmeta_system.img.lz4 meta-data/fota.zip
```

## 7. Reproduce

```powershell
python SVE-2026-3546-master\signer\signer.py check <BL tar.md5> --soc s5e8835
python SVE-2026-3546-master\sign_bl.py --soc s5e8835 <BL tar.md5> <PIT>
android-resigner.exe --soc s5e8835 AP CP CSC --bl BL_RESIGNED.tar.md5
```
