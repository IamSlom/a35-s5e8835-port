#!/usr/bin/env python3
"""A35 Unicorn self-test: text-resident SMP getter wrapper + install payload.

Emulates payloads.text_smp_install_payload(wrapper, verify_stage2) with
stubbed MMU_ENABLE gadget and USB TX.  Checks:
  * wrapper + MMU-on verifier copied into LK text (0xf493c980 / 0xf493ca00),
  * [0xf4f00690] patched to the text wrapper,
  * wrapper's marker written, getter result w0 == 0x1234,
  * 7 TX frames: "SMPTEXT!", marker, SCTLR, DAIF, CurrentEL, w0, slot.
"""
import pathlib
import struct
import sys

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1,
)

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import payloads  # noqa: E402

TX_FN = 0xF480FE9C
MMU_ENABLE = 0xF481DB4C
MARKER = 0xF4F00400
SLOT = payloads.SMP_GETTER_SLOT
MAGIC = int.from_bytes(b"SMPTEXT!", "little")


def main():
    wrapper = payloads.smp_text_wrapper_code()
    stage2 = payloads.smp_text_verify_stage2()
    payload = payloads.text_smp_install_payload(wrapper, stage2)
    print(f"wrapper={len(wrapper)}B stage2={len(stage2)}B "
          f"payload={len(payload)}B")

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(0xC5000000, payload)
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_map(0xF4800000, 0x200000)
    mu.mem_map(0xF4F00000, 0x100000)      # marker + SMP callback slot
    RET = bytes.fromhex("c0035fd6")
    mu.mem_write(MMU_ENABLE, RET)
    mu.mem_write(TX_FN, RET)
    mu.mem_write(SLOT, struct.pack("<Q", 0xF4864B4C))
    mu.mem_write(MARKER, bytes(0x20))

    frames = []

    def hook(uc, address, size, user_data):
        if address == TX_FN:
            n = uc.reg_read(UC_ARM64_REG_X1)
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            frames.append(int.from_bytes(bytes(uc.mem_read(ptr, n)), "little"))
            if len(frames) == 7:
                uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    try:
        mu.emu_start(0xC5000000, 0xDEAD, count=2_000_000)
    except Exception as exc:  # noqa: BLE001
        print(f"emulation stopped: {type(exc).__name__}: {exc}")

    w_bytes = bytes(mu.mem_read(payloads.SMP_TEXT_DEST, len(wrapper)))
    s_bytes = bytes(mu.mem_read(payloads.SMP_TEXT_VERIFY_ADDR, len(stage2)))
    slot = struct.unpack("<Q", bytes(mu.mem_read(SLOT, 8)))[0]
    marker, _pad, sctlr, daif, currentel = struct.unpack(
        "<IIQQQ", bytes(mu.mem_read(MARKER, 0x20)))
    print(f"text wrapper {'OK' if w_bytes == wrapper else 'MISMATCH'} "
          f"verifier {'OK' if s_bytes == stage2 else 'MISMATCH'} "
          f"slot={slot:#x} marker={marker:#010x} "
          f"sctlr={sctlr:#x} daif={daif:#x} currentel={currentel:#x}")
    for i, frame in enumerate(frames):
        print(f"  frame {i}: {frame:#018x}"
              + (f"  {frame.to_bytes(8, 'little')!r}" if i == 0 else ""))

    ok = (w_bytes == wrapper and s_bytes == stage2
          and slot == payloads.SMP_TEXT_DEST
          and wrapper.startswith(payloads.BTI_JC)
          and wrapper[len(payloads.BTI_JC):].startswith(payloads.PACIBSP)
          and wrapper.endswith(payloads.AUTIBSP + payloads.RET)
          and marker == 0x1337C0DE and len(frames) == 7
          and frames[0] == MAGIC and frames[1] == marker
          and frames[2] == sctlr and frames[3] == daif
          and frames[4] == currentel and frames[5] == 0x1234
          and frames[6] == payloads.SMP_TEXT_DEST)
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
