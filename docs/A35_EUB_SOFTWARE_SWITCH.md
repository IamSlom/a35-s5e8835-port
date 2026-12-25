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

Related: `docs/A35_SECLOG_DIAGNOSTICS.md`, `docs/A35_VIRTUAL_SESSION.md`,
`docs/A35_SECURE_IMAGES_RE.md`, `docs/A35_KEY2_ABI.md`.
