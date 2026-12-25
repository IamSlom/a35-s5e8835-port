#!/usr/bin/env python3
"""Maximum Unicorn analysis of the item-3 irreversible unknown (`0x16`/`0x17`).

Two parts:
  A. ABI self-consistency: emulate payloads.fuse_smc_sequence() with the real
     otp_data and verify x0/w1/x2/x3 and the 192-byte otp_data layout.
  B. Exhaustive mocked-EL3 response hypotheses: run the same payload under
     each plausible EL3 behaviour and evaluate our host fail-closed gate
     (flash only if SMC returns == (0, 0, 1)).  Shows which unknowns our gate
     catches and which remain irreducible without spending a device.

EL3 code itself is NOT available offline: tzar.img is encrypted (entropy 6.99),
tzsw.img entropy 7.82, and A35 LK has no 0xc2001014 literal.  So real silicon
behaviour cannot be derived from these files; this tests our side and gates.
"""
import pathlib
import struct
import sys
import zlib

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_W0, UC_ARM64_REG_W1,
    UC_ARM64_REG_X0, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_PC,
)

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import fuse_client as F  # noqa: E402
import payloads  # noqa: E402

SMC = payloads.LIVE_ID_SMC
OTP = 0xE0002000
STATUS = 0xE0003000
SMC_ENC = bytes.fromhex("030000d4")
NOP_ENC = bytes.fromhex("000080d2")


def run_hypothesis(otp_data, model):
    """Emulate fuse_smc_sequence under a mocked EL3 `model(sel, state, data)`.

    Returns (smc_log, returns, state) where state includes key_written, fused,
    otp_mutated.
    """
    code = payloads.fuse_smc_sequence()
    patched = bytearray(code)
    offs = []
    off = 0
    while True:
        i = patched.find(SMC_ENC, off)
        if i < 0:
            break
        offs.append(0xC5000000 + i)
        patched[i:i + 4] = NOP_ENC
        off = i + 4

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(0xC5000000, bytes(patched))
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_write(OTP, otp_data)
    state = {"key_written": False, "fused": False, "otp_mutated": False}
    log = []

    def hook(uc, address, size, user_data):
        if address not in offs:
            return
        sel = uc.reg_read(UC_ARM64_REG_W1)
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        x3 = uc.reg_read(UC_ARM64_REG_X3)
        data = bytes(uc.mem_read(x2, 192)) if x2 == OTP else b""
        log.append((x0, sel, x2, x3))
        ret = model(sel, state, data)
        uc.reg_write(UC_ARM64_REG_X0, ret & 0xFFFFFFFF)
        uc.reg_write(UC_ARM64_REG_PC, address + 4)

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    mu.emu_start(0xC5000000, 0xC5000000 + len(code) - 4, count=10000)
    returns = struct.unpack("<QQQ", bytes(mu.mem_read(STATUS, 24)))
    return log, returns, state


def main():
    import key2
    key = key2.fuse_key(ROOT / "keys-test")
    otp = F.otp_data(True, ROOT / "keys-test" / "hmac.bin")

    # --- Part A: our side of the ABI ---
    def model_ideal(sel, st, data):
        if sel == 0x16:
            st["key_written"] = data[:32] == key
            st["otp_mutated"] = True
            return 0
        if sel == 0x17:
            st["fused"] = st["key_written"]
            return 0 if st["fused"] else 0xFFFFFFFF
        if sel in (0x101, 0x112, 0x113):
            return 1 if st["fused"] else 0
        return 0xFFFFFFFF

    log, ret, st = run_hypothesis(otp, model_ideal)
    abi_ok = (len(log) == 3
              and all(x0 == SMC and x3 == 0 for x0, _s, _x2, x3 in log)
              and [s for _x0, s, _x2, _x3 in log] == [0x16, 0x17, 0x101]
              and log[0][2] == OTP and log[1][2] == 0 and log[2][2] == 0
              and ret == (0, 0, 1) and st["fused"] and st["key_written"])
    print(f"{'PASS' if abi_ok else 'FAIL'}  part A: SMC ABI + otp_data layout "
          f"(x0={SMC:#x}, 0x16 x2={OTP:#x}, returns={[hex(v) for v in ret]})")
    if not abi_ok:
        return 1

    # --- Part B: EL3 response hypotheses ---
    def h_silent_noop(sel, st, data):
        return 0  # returns success but ignores 0x16/0x17; 0x101 reads 0

    def h_reject16(sel, st, data):
        return 0xFFFFFFFF if sel == 0x16 else (0 if sel == 0x17 else 0)

    def h_reject17(sel, st, data):
        if sel == 0x16:
            st["key_written"] = True
            st["otp_mutated"] = True
            return 0
        if sel == 0x17:
            return 0xFFFFFFFF
        return 0

    def h_write_but_fail(sel, st, data):
        if sel == 0x16:
            st["key_written"] = True
            st["otp_mutated"] = True
            return 0xFFFFFFFF  # OTP mutated despite error return
        return 0

    def h_polarity_inverted(sel, st, data):
        if sel == 0x16:
            st["key_written"] = True
            st["otp_mutated"] = True
            return 0
        if sel == 0x17:
            st["fused"] = True
            return 0
        return 0 if st["fused"] else 1  # 0x101 reads 0 when fused

    hypotheses = [
        ("H1 ideal (accept+enable)", model_ideal, True),
        ("H2 silent no-op", h_silent_noop, False),
        ("H3 reject 0x16", h_reject16, False),
        ("H4 reject 0x17", h_reject17, False),
        ("H5 write but return -1", h_write_but_fail, False),
        ("H6 inverted 0x101 polarity", h_polarity_inverted, False),
    ]
    print("\nPart B: mocked EL3 response hypotheses "
          "(host gate: flash only if returns == (0,0,1))")
    all_ok = True
    for name, model, want_flash in hypotheses:
        _l, returns, state = run_hypothesis(otp, model)
        flash = returns == (0, 0, 1)
        ok = flash == want_flash
        all_ok &= ok
        print(f"  {'PASS' if ok else 'FAIL'}  {name:<28} "
              f"returns={[hex(v) for v in returns]} "
              f"gate_flash={flash} otp_mutated={state['otp_mutated']}")
    print("\nIRREDUCIBLE UNKNOWNS (Unicorn cannot resolve; EL3 image is "
          "encrypted/unavailable):")
    print("  - H5: OTP may be mutated even when SMC returns an error -> "
          "non-zero return is not proof of 'nothing happened'.")
    print("  - M35 precedent: 0x16/0x17 may return 0 yet brick on reboot "
          "(BL0 chain rejected); no post-fuse recovery path known.")
    print("  - H6: readback polarity / selector semantics uncharacterised.")
    print("  => The fuse must NEVER be attempted on the working phone.")
    print("\nPASS - ABI verified and all mocked-EL3 hypotheses fail closed"
          if all_ok else "\nFAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
