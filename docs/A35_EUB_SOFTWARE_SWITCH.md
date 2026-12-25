# Entering EUB on SM-A356E without opening the back cover

Earlier we assumed EUB required disassembling the phone and shorting a PCB test
point. That is **not true for SM-A356E**: commercial servicing tools have a
software **"Switch to EUB" / "Change to EUB mode"** procedure that switches the
phone from Odin Download Mode (`04e8:685d`) into BootROM EUB (`04e8:1234`).

## Evidence

- ChimeraTool release notes / device-forum updates list **Samsung Galaxy A35 5G
  (SM-A356E, SM-A356W)** under *"It's no longer required to disassemble your
  Samsung Exynos devices to put them into EUB mode: we've added Switch to EUB
  procedure (available from ODIN mode)"*.
- Chimera help: <https://chimeratool.com/en/docs/eub-mode-without-test-point> —
  connect in Modem/ADB/Download mode, press **"Switch to EUB"**; the tool first
  puts the phone into Download mode and then switches it to EUB. If the current
  firmware is not compatible, flash stock firmware of the same or higher bit
  and retry (the docs mention waiting ~30 minutes).
- Equivalent features exist in Sigma Plus, Z3X SamsTool, and Octoplus
  ("Switch EUB / Reboot to EUB, no disassembly, no test point").

## Why this matters for our research

EUB is the Exynos BootROM USB loader. With EUB reachable in software, the
**BL0/EL3 ROM dump path is open without tearing down the phone**:

1. Switch the phone to EUB from Odin Download Mode with a "Switch to EUB" tool
   (verify `04e8:1234` appears on USB).
2. Use the public BootROM exploit **`halal-beef/houston-pub`** (CVE-2024-56426,
   ACE in BootROM context via unchecked length in USB Control Request handler)
   or `VDavid003/exynos-usbdl`, plus a read-only BootROM dump payload
   (`Exynos9810_dump_bootrom.bin` / `Exynos850_dump_bootrom.bin` as templates):
   `houston.py -p <dump_payload> -d -o bootrom.bin`.
3. Load the dumped BL0/EL3 ROM into Unicorn and simulate our `fuse_key` +
   re-signed `fld.bin` against the real ROM code — removing the two remaining
   unknowns (EL3 `0x1`/`0x2` validation/charge-pump order and BL0 acceptance)
   **without fusing or spending a device**.

## Caveats

- "Switch to EUB" is a paid commercial feature and may need credits/token and
  a compatible firmware/security patch level.
- `s5e8835` is on Houston's "probably vulnerable" list (sibling `s5e8825` is
  listed), not yet in the tested-supported table; a payload port may be needed.
- EUB enforces the active KEY2 once fused, so it is a **diagnostic/dump** path,
  not a way to bypass a bad fuse. Do not use it to write OTP or flash.
- No public `s5e8835.bootrom.bin` exists yet (`Zenofex/SoC-BootROMs` tops out
  at Exynos 990); dumping it ourselves would be new research.

## Free alternative: UH-to-BOOTLOADER EUB trigger (no paid tool)

`Creeeeger/CVE-2024-56426` (`exynos990` branch) documents a **free, public**
way to force EUB without Chimera or test points: replace the `sboot.bin`
written to the **BOOTLOADER** slot with the decompressed **`uh.bin`** (H-Arx
EL2 image). On next boot the boot chain fails and falls into EUB (`04e8:1234`).
The same trick is reported on Exynos 9610 (A50) on XDA ("entered the exynos
port through a bridge through the file uh.bin - sboot.bin").

Evidence it may work on A35:
- `firmware/sboot.bin` contains the string `[H-Arx] Do not load H-Arx for
  USB_BOOT case` — A35 LK knows a `USB_BOOT` case tied to H-Arx/`uh.bin`.
- Our `firmware/bl_zj2/uh.bin` (`0x47da8` bytes) verifies as a valid stock
  ST2 REE image (`rb=11`, `key_index=e826f89e`), so it is Samsung-signed and
  structurally consistent with the BL package.
- Our MMU-on `blk_bwrite` (`a35_exec.py text-flash-test` / `flash_images.py`)
  can write `uh.bin` to BOOTLOADER (lun 0, sector `0x14000`) directly,
  bypassing LK's Odin `Check_signinfo()` filename check that blocks the Heimdall
  method on some Exynos 990 models.

**Sacrificial device only:** this overwrites the BOOTLOADER partition. If A35's
BL0/BL1 does not treat `uh.bin` in that slot as `USB_BOOT`, the phone will not
boot or enter Download Mode and there is no software recovery. Do **not** try
this on the only working phone. Once in EUB, run `houston.py -e` / `exynos-usbdl`
(CVE-2024-56426, free) with a BootROM dump payload.

Related: `docs/A35_SECLOG_DIAGNOSTICS.md`, `docs/A35_VIRTUAL_SESSION.md`,
`docs/A35_SECURE_IMAGES_RE.md`, `docs/A35_KEY2_ABI.md`.
