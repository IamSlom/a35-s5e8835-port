# android-resigner — A35 (`s5e8835`) AP/CP/CSC image signer

Our standalone Rust re-signer for Samsung AP/CP/CSC packages on the Galaxy A35
5G (`s5e8835`, build `A356EXXUBEZJ2`). Forked into this repo so the entire key
and signing chain lives in `a35-port`: `tools/keygen.py`, `tools/sign_bl.py`,
`signer/`, and `android-resigner/`. No separate upstream checkout is needed.

It reads keys from the directory you generated with `tools/keygen.py` (via
`--keys`, or `S5E8835_KEYS` / `EXYNOS_KEYS`) — there are no bundled keys.

## Build

Requires Rust (GNU toolchain) and MinGW-w64 on Windows:

```powershell
cargo +stable-x86_64-pc-windows-gnu build --release --manifest-path android-resigner\Cargo.toml
# binary: android-resigner\target\release\android-resigner.exe
```

## Re-sign full firmware (AP + CP + CSC + BL)

Generate your key set and re-sign the BL first:

```powershell
python tools\keygen.py keys-local
python tools\sign_bl.py --keys keys-local work\BL_stock.tar.md5 firmware\csc\A35X_EUR_OPEN.pit
```

Then re-sign AP/CP/CSC with the **same** key set:

```powershell
android-resigner\target\release\android-resigner.exe --soc s5e8835 `
    odin\AP_A356EXXUBEZJ2_*.tar.md5 `
    odin\CP_A356EXXUBEZJ2_*.tar.md5 `
    odin\CSC_OJM_A356EOJMBEZJ2_*.tar.md5 `
    --bl work\BL_stock_RESIGNED.tar.md5 --keys keys-local `
    -o work\AP_RESIGNED.tar.md5 --force
```

Outputs:
- `work\AP_RESIGNED.tar.md5` — all AP images CodeSigned with your keys
- `work\BL_stock_RESIGNED.tar.md5` — `vbmeta.img` updated by the signer

**Do not flash these on an unfused phone.** After the KEY2 fuse, flash the
matching re-signed BL + AP + CP + CSC with `brokkr-flash` (Odin3 does not
detect this phone; see `docs/WINDOWS_TRANSPORT.md`). Stock firmware is refused
once KEY2 is yours.

## Other commands

```powershell
# update a single image in an already re-signed AP
android-resigner\target\release\android-resigner.exe --soc s5e8835 update-ap `
    --base work\AP_RESIGNED.tar.md5 --bl work\BL_stock_RESIGNED.tar.md5 `
    --keys keys-local --image boot=boot.img

# sign one image from a re-signed AP
android-resigner\target\release\android-resigner.exe --soc s5e8835 sign-image `
    --from work\AP_RESIGNED.tar.md5 --name boot.img --keys keys-local `
    boot.img boot-signed.img

# rebuild vbmeta for replacement images
android-resigner\target\release\android-resigner.exe --soc s5e8835 build-vbmeta `
    --from work\AP_RESIGNED.tar.md5 --keys keys-local `
    --image boot=boot.img -o work\vbmeta_out
```

All commands accept `--keys <dir>` or `S5E8835_KEYS` / `EXYNOS_KEYS`; without
one they fail closed asking for `tools/keygen.py <dir>`.
