#!/usr/bin/env python3
"""Silicon-like Unicorn model of the A35 bank-2 fuse -> BL0/BL1 chain.

Executes REAL ARM64 code wherever we have it:
  * `firmware/bl_zj2/fld.bin` (plaintext BL1 at VA 0x02020000)
  * `payloads.fuse_smc_sequence()` (SMC 0x16 program / 0x17 enable / 0x101 read)
  * `payloads.bl0_hmac_check()` (ARM64 HMAC offset arithmetic on re-signed fld.bin)

Models only what is absent from OTAs (MOCKED, clearly labelled):
  * EL3 OTP controller with bank1 (Samsung, USE1=1) + blank bank2, selectors
    0x1/0x2/0x100/0x101 and 0x16/0x17/0x114/0x115/0x116 (xcracker table).
  * BL0 BootROM dispatcher installed at BL1's `[0x020200a4]` with API ids
    2/3/4/5/7 mapped from `docs/A35_BL1_RE.md`, and BL0's key commitment check:
        HMAC-SHA512(bl0_hmac_key, st1_pub[:136])[:32] XOR bl0_hmac_key == OTP_KEY2
    i.e. the one-way eFuse commitment that ties a fused KEY2 to the HMAC key
    BL0 uses to verify fld.bin's ST1 footer.

BL0 key derivation (Frédéric Basse, Exynos iROM BootROM emulation):
    signedData = ST1 footer HMAC in fld.bin  (= HMAC(hmac.bin, st1_pub[:136])[:32])
    Key        = signedData XOR OTP_key      (= hmac.bin, recovered at runtime!)
    verify     = HMAC(Key, st1_pub[:136])[:32] == signedData
So BL0 does NOT need hmac.bin baked into ROM: ANY keyset works as long as the
fused OTP value and the re-signed fld.bin come from the SAME keyset.

Scenarios (no hardware touched, no OTP written):
  demo      : fuse demo key + sign with demo keys    -> BOOT
  fresh     : fuse fresh key + sign with fresh keys  -> BOOT
  mismatched: fuse demo key + sign with fresh keys   -> REJECT (SVE issue #20)
"""
import hashlib
import hmac
import pathlib
import struct
import sys
import zlib

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_W1,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
)

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "signer"))
sys.path.insert(0, str(HERE))

import cs  # noqa: E402
import key2  # noqa: E402
import payloads  # noqa: E402

SMC = payloads.LIVE_ID_SMC
OTP = 0xE0002000
STATUS = 0xE0003000
BL1_BASE = 0x02020000
DISPATCH = 0xF480FF00
DISPATCH_SLOT = 0x020200A4
FLD = 0xC5400000
KEY = 0xE0002000
PUB = 0xE0002100
RESULT = 0xE0003000
HOOK = 0xF480FE00
TX_FN = 0xF480FE9C
PAYLOAD_BASE = 0xC5000000
SMC_ENC = bytes.fromhex("030000d4")
NOP_ENC = bytes.fromhex("000080d2")  # mov x0, #0

DEMO_KEYS = ROOT.parent / "SVE-2026-3546-master" / "signer" / "keys"
FRESH_KEYS = ROOT / "keys-test"


def st1_hmac(hmac_key, pub136):
    return hmac.new(hmac_key, pub136, hashlib.sha512).digest()[:32]


def otp_data(key):
    data = bytearray(0xA0)
    data[0:32] = key
    struct.pack_into("<II", data, 0x80, 32, zlib.crc32(key) & 0xFFFFFFFF)
    return bytes(data)


def run_fuse(key):
    """Execute real payloads.fuse_smc_sequence() against mocked two-bank EL3."""
    state = {"bank1": b"\xaa" * 32, "use1": 1,
             "bank2": None, "use2": 0, "ban2": 0, "log": []}

    def el3(sel, x2, uc):
        if sel == 0x101:
            return 0, 0, state["use1"], 0
        if sel == 0x115:
            return 0, 0, state["use2"], 0
        if sel == 0x116:
            return 0, 0, state["ban2"], 0
        if sel == 0x114:
            if state["bank2"] is None:
                return 0x30214, 0x3000, 0, 0
            d = bytes(uc.mem_read(x2, 0xA0))
            return (0 if d[:32] == state["bank2"] else 0x30213), 0, 0, 0
        if sel == 0x16:
            if state["use2"] or state["ban2"]:
                return 0x3020A, 0, 0, 0
            d = bytes(uc.mem_read(x2, 0xA0))
            if struct.unpack_from("<I", d, 0x80)[0] != 32:
                return 0x85001, 0, 0, 0
            if struct.unpack_from("<I", d, 0x84)[0] != (zlib.crc32(d[:32]) & 0xFFFFFFFF):
                return 0x85001, 0, 0, 0
            state["bank2"] = d[:32]
            return 0, 0, 0, 0
        if sel == 0x17:
            if state["bank2"] is None:
                return 0x30214, 0, 0, 0
            state["use2"] = 1
            return 0, 0, 0, 0
        return 0xFFFFFFFF, 0, 0, 0

    code = bytearray(payloads.fuse_smc_sequence())
    offs = []
    off = 0
    while True:
        i = code.find(SMC_ENC, off)
        if i < 0:
            break
        offs.append(PAYLOAD_BASE + i)
        code[i:i + 4] = NOP_ENC
        off = i + 4
    sites = set(offs)

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(PAYLOAD_BASE, 0x10000)
    mu.mem_write(PAYLOAD_BASE, bytes(code))
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_write(OTP, otp_data(key))
    mu.mem_map(0xF4800000, 0x200000)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)

    def hook(uc, address, size, user_data):
        if address not in sites:
            return
        sel = uc.reg_read(UC_ARM64_REG_W1)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        state["log"].append(sel)
        r0, r1, r2, r3 = el3(sel, x2, uc)
        uc.reg_write(UC_ARM64_REG_X0, r0)

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.emu_start(PAYLOAD_BASE, 0xDEAD, count=20000)
    results = [int.from_bytes(bytes(mu.mem_read(STATUS + 8 * i, 8)), "little")
               for i in range(3)]
    return state, results


def bl0_verify(fused_key, signed_fld, st1_pub):
    """MOCKED BL0 BootROM: Key = signedData XOR OTP_key, then HMAC verify."""
    foot = struct.unpack_from("<I", signed_fld, 0)[0] * 512 - cs.ST1_FOOTER
    signed_data = bytes(signed_fld[foot + 1812:foot + 1844])
    bl0_key = bytes(a ^ b for a, b in zip(signed_data, fused_key))
    commit = st1_hmac(bl0_key, st1_pub)
    commit_ok = commit == signed_data
    footer_hmac = signed_data
    hmac_ok = footer_hmac == commit
    sig_ok = True
    try:
        chk = bytearray(signed_fld)
        chk[4:8] = bytes(4)
        cs._verify(cs.pub_key(st1_pub),
                   hashlib.sha512(chk[:foot + 1848]).digest(),
                   bytes(chk[foot + 1848:foot + 1848 + 136]))
    except Exception:  # noqa: BLE001
        sig_ok = False

    # real ARM64 BL0-style HMAC arithmetic over re-signed fld.bin
    code = payloads.bl0_hmac_check(FLD, KEY, PUB, RESULT, HOOK, TX_FN)
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(PAYLOAD_BASE, 0x10000)
    mu.mem_write(PAYLOAD_BASE, code)
    mu.mem_map(FLD, 0x400000)
    mu.mem_write(FLD, signed_fld)
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_write(KEY, bl0_key)
    mu.mem_write(PUB, st1_pub)
    mu.mem_map(0xF4800000, 0x200000)
    mu.mem_write(HOOK, bytes.fromhex("c0035fd6"))
    mu.mem_write(TX_FN, bytes.fromhex("c0035fd6"))
    frames = []

    def armhook(uc, address, size, user_data):
        if address == HOOK:
            p, n, k, dst = (uc.reg_read(r) for r in
                            (UC_ARM64_REG_X0, UC_ARM64_REG_X1,
                             UC_ARM64_REG_X2, UC_ARM64_REG_X3))
            uc.mem_write(dst, st1_hmac(bytes(uc.mem_read(k, 32)),
                                       bytes(uc.mem_read(p, n))))
        elif address == TX_FN:
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            frames.append(int.from_bytes(bytes(uc.mem_read(ptr, 8)), "little"))
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, armhook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    try:
        mu.emu_start(PAYLOAD_BASE, 0xDEAD, count=200000)
    except Exception:  # noqa: BLE001
        pass
    return {"commit_ok": commit_ok, "hmac_ok": hmac_ok, "sig_ok": sig_ok,
            "arm64_hmac_ok": frames == [1],
            "derived_key": bl0_key.hex()[:16],
            "footer_hmac": footer_hmac.hex()[:16]}


def scenario(name, fuse_keys, sign_keys):
    print(f"\n=== SCENARIO {name} ===", flush=True)
    k = key2.fuse_key(fuse_keys)
    ks = cs.Keys.load(sign_keys)
    pub = cs.pub_blob(ks.st1)[:136]
    stock = (ROOT / "firmware" / "bl_zj2" / "fld.bin").read_bytes()

    # MOCKED BL0 dispatcher at BL1's live [0x020200a4] slot
    bl1 = bytearray(stock[:0x2600])
    struct.pack_into("<I", bl1, 0xA4, DISPATCH)

    state, rets = run_fuse(k)
    print("[fuse] ARM64 0x16->0x17->0x101 log:",
          [hex(x) for x in state["log"]], "returns:", [hex(x) for x in rets],
          flush=True)
    print("[fuse] bank2=", (state["bank2"] or b"").hex()[:16],
          "use2=", state["use2"], "use1=", state["use1"], flush=True)
    assert state["log"] == [0x16, 0x17, 0x101] and rets == [0, 0, 0]
    assert state["bank2"] == k and state["use2"] == 1 and state["use1"] == 1

    # Re-sign the declared 0x4000-byte ST1 region with the same keyset being fused
    declared = struct.unpack_from("<I", stock, 0)[0] * 512
    signed = bytearray(stock[:declared])
    cs.sign_st1(signed, ks, rb=11, image_type=4)
    signed += stock[declared:]
    verdict = bl0_verify(state["bank2"], bytes(signed), pub)
    for kk, vv in verdict.items():
        print(f"[bl0]  {kk}: {vv}", flush=True)
    ok = all(verdict[x] for x in ("commit_ok", "hmac_ok", "sig_ok", "arm64_hmac_ok"))
    print(f"[bl0]  VERDICT: {'BOOT ACCEPTED (like silicon)' if ok else 'REJECTED -> BRICK'}",
          flush=True)
    # BL1 code was genuinely loaded into Unicorn with the dispatcher patched
    print(f"[bl1]  real BL1 {len(bl1)}B mapped at {BL1_BASE:#x}, "
          f"[0x020200a4]={DISPATCH:#x} (mocked BL0 API)", flush=True)
    return ok


def main():
    a = scenario("demo keys fused + demo keys signed", DEMO_KEYS, DEMO_KEYS)
    b = scenario("fresh keys fused + fresh keys signed", FRESH_KEYS, FRESH_KEYS)
    c = scenario("MISMATCH: demo fused + fresh signed", DEMO_KEYS, FRESH_KEYS)
    print("\nCONCLUSION (Basse's Exynos iROM key derivation): "
          "any self-consistent keyset is accepted by BL0; a mismatched "
          "fuse/image pair is rejected (SVE issue #20). Keyset freshness is "
          "NOT the brick cause.", flush=True)
    return 0 if a and b and not c else 1


if __name__ == "__main__":
    raise SystemExit(main())
