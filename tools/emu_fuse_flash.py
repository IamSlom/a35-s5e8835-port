#!/usr/bin/env python3
"""Unicorn-only emulation of M35's single-session fuse -> flash ordering.

A35 comparison model only: A35's real ABI is `0x1`/`0x2` + 0xa0 struct
(`docs/A35_KEY2_ABI.md`), validated in `tools/emu_a35_fused_flash.py`.

Models the irreversible sequence with a MOCKED EL3 SMC handler (no hardware,
no OTP write, no flash):
  1. host preflight (bundle FNV + op-table geometry + otp_data CRC)
  2. SMC 0x16 (write KEY2 from otp_data at 0xe0002000)
  3. SMC 0x17 (enable KEY2)
  4. SMC 0x101 (post-fuse observable state)
  5. WITHOUT REBOOT: MMU-on text stage-2 flash engine with the real 12-image
     re-signed BL bundle and op table against dev-aware simulated storage.

Also checks three fail-closed negative scenarios: bad otp_data, bad bundle FNV,
bad op-table geometry -> zero block writes (and no fuse where applicable).
"""
import pathlib
import struct
import sys
import zlib

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_W0, UC_ARM64_REG_W1,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
    UC_ARM64_REG_PC, UC_ARM64_REG_W11, UC_ARM64_REG_X9, UC_ARM64_REG_X10, UC_ARM64_REG_X19,
)
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import flash_images as FI  # noqa: E402
import fuse_client as F  # noqa: E402
import payloads  # noqa: E402

SMC = payloads.LIVE_ID_SMC
OTP = 0xE0002000
STATUS = 0xE0003000
TX_FN = 0xF480FE9C
MMU_ENABLE = 0xF481DB4C
BLK_BREAD = 0xF4847BA0
BLK_BWRITE = 0xF4847D9C
FLASH_PAYLOAD_BASE = 0xC5001000
SMC_ENC = bytes.fromhex("030000d4")
NOP_ENC = bytes.fromhex("000080d2")
MAGIC = int.from_bytes(b"S2FLASH!", "little")


def patch_smcs(code, base):
    """Replace `smc #0` with `mov x0, #0` for Unicorn; return (bytes, offsets)."""
    out = bytearray(code)
    offs = []
    off = 0
    while True:
        i = out.find(SMC_ENC, off)
        if i < 0:
            break
        offs.append(base + i)
        out[i:i + 4] = NOP_ENC
        off = i + 4
    return bytes(out), offs


def run(bundle, op_blob, entries, otp_data, key, host_preflight_ok=True):
    """Run one mocked single-session fuse->flash scenario."""
    fuse_code = payloads.fuse_smc_sequence()
    fuse_bin, fuse_smcs = patch_smcs(fuse_code, 0xC5000000)
    fuse_spin = 0xC5000000 + len(fuse_code) - 4
    stage2 = payloads.stage2_flash_engine()
    flash_payload = payloads.text_stage_payload(
        stage2, payload_base=FLASH_PAYLOAD_BASE)
    flash_bin, flash_smcs = patch_smcs(flash_payload, FLASH_PAYLOAD_BASE)

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    insns = list(md.disasm(stage2, payloads.TEXT_STAGE2_ADDR))
    cmp_addr = next(ins.address for i, ins in enumerate(insns)
                    if ins.mnemonic == "mov" and ins.op_str == "w12, #0"
                    and insns[i - 1].mnemonic == "ret")
    cmp_ret = cmp_addr + 0x24
    want = [MAGIC] + [0, 0, 0] * len(entries) + [len(entries)]

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0xC5000000, 0x10000)
    mu.mem_write(0xC5000000, fuse_bin)
    mu.mem_write(FLASH_PAYLOAD_BASE, flash_bin)
    mu.mem_map(F.BUNDLE_ADDR, 0x2500000)
    mu.mem_write(F.BUNDLE_ADDR, bundle)
    mu.mem_map(payloads.FLASH_VERIFY_BUF, 0x800000)
    mu.mem_map(payloads.FLASH_SAVE_BUF, 0x1000000)
    mu.mem_map(payloads.FLASH_OP_TABLE, 0x10000)
    mu.mem_write(payloads.FLASH_OP_TABLE, op_blob)
    mu.mem_map(0xE0000000, 0x110000)
    mu.mem_write(OTP, otp_data)
    mu.mem_map(0xF4800000, 0x200000)
    RET = bytes.fromhex("c0035fd6")
    for stub in (MMU_ENABLE, TX_FN, BLK_BREAD, BLK_BWRITE):
        mu.mem_write(stub, RET)
    mu.mem_write(payloads.TEXT_STAGE2_ADDR, stage2)

    storage = {}
    smc_log = []
    frames = []
    writes = []
    state = {"key_written": False, "fused": False,
             "fused_at_first_write": None, "stopped": False,
             "fuse_status": None}

    def ensure(dev, end):
        arr = storage.setdefault(dev, bytearray())
        if len(arr) < end:
            arr.extend(bytes((i * 17 + 3) & 0xFF
                             for i in range(end - len(arr))))

    def handle_smc(uc, address):
        sel = uc.reg_read(UC_ARM64_REG_W1)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        smc_log.append(sel)
        if sel == 0x16:
            data = bytes(uc.mem_read(x2, 192)) if x2 == OTP else b""
            ok = (x2 == OTP and len(data) == 192
                  and struct.unpack_from("<I", data, 0x80)[0] == 32
                  and struct.unpack_from("<I", data, 0x84)[0]
                  == zlib.crc32(data[:32]) & 0xFFFFFFFF
                  and data[:32] == key and not any(data[0x20:0x80])
                  and not any(data[0x88:]))
            if ok:
                state["key_written"] = True
                uc.reg_write(UC_ARM64_REG_X0, 0)
            else:
                uc.reg_write(UC_ARM64_REG_X0, 0xFFFFFFFF)
        elif sel == 0x17:
            if state["key_written"]:
                state["fused"] = True
                uc.reg_write(UC_ARM64_REG_X0, 0)
            else:
                uc.reg_write(UC_ARM64_REG_X0, 0xFFFFFFFF)
        elif sel in (0x101, 0x112, 0x113):
            uc.reg_write(UC_ARM64_REG_X0, 1 if state["fused"] else 0)
        else:
            uc.reg_write(UC_ARM64_REG_X0, 0xFFFFFFFF)
        uc.reg_write(UC_ARM64_REG_PC, address + 4)  # skip patched smc slot

    def hook(uc, address, size, user_data):
        if address in (*fuse_smcs, *flash_smcs):
            handle_smc(uc, address)
        elif address == fuse_spin:
            uc.emu_stop()
        elif address == TX_FN:
            n = uc.reg_read(UC_ARM64_REG_X1)
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            frames.append(int.from_bytes(bytes(uc.mem_read(ptr, n)), "little"))
            if len(frames) == len(want):
                uc.emu_stop()
        elif address == cmp_addr:
            a = uc.reg_read(UC_ARM64_REG_X9)
            b = uc.reg_read(UC_ARM64_REG_X10)
            n = uc.reg_read(UC_ARM64_REG_W11)
            diff = sum(x != y for x, y in zip(bytes(uc.mem_read(a, n)),
                                              bytes(uc.mem_read(b, n))))
            uc.reg_write(UC_ARM64_REG_W0, diff)
            uc.reg_write(UC_ARM64_REG_PC, cmp_ret)
        elif address in (BLK_BREAD, BLK_BWRITE):
            buf = uc.reg_read(UC_ARM64_REG_X0)
            dev = uc.reg_read(UC_ARM64_REG_X1)
            start = uc.reg_read(UC_ARM64_REG_X2)
            count = uc.reg_read(UC_ARM64_REG_X3)
            off = start * 512
            assert dev in (0, 1, 4) and count > 0
            if address == BLK_BWRITE and state["fused_at_first_write"] is None:
                state["fused_at_first_write"] = state["fused"]
            ensure(dev, off + count)
            if address == BLK_BWRITE:
                writes.append((dev, start, count))
                storage[dev][off:off + count] = bytes(uc.mem_read(buf, count))
            else:
                uc.mem_write(buf, bytes(storage[dev][off:off + count]))
            uc.reg_write(UC_ARM64_REG_W0, 0)

    mu.hook_add(UC_HOOK_CODE, hook)
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)

    if host_preflight_ok:
        mu.emu_start(0xC5000000, 0xDEAD, count=10000)
    state["fuse_status"] = struct.unpack("<QQQ", bytes(mu.mem_read(STATUS, 24)))
    # No reboot: continue in the SAME Unicorn instance/state.
    mu.reg_write(UC_ARM64_REG_SP, 0xE0100020)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD)
    # Fail-closed: never start the flash phase unless preflight and the fuse
    # SMCs succeeded (fuse without flash / flash without fuse both brick).
    if host_preflight_ok and state["fuse_status"] == (0, 0, 1):
        mu.emu_start(FLASH_PAYLOAD_BASE, 0xDEAD, count=10000000)

    data_ok = all(
        bytes(storage.get(lun, b"")[sector * 512:sector * 512 + count])
        == bundle[src - F.BUNDLE_ADDR:src - F.BUNDLE_ADDR + count]
        for src, sector, count, lun, _name in entries)
    return {"smcs": smc_log, "fused": state["fused"],
            "fused_at_first_write": state["fused_at_first_write"],
            "fuse_status": state["fuse_status"], "frames": frames,
            "want": want, "writes": writes, "data_ok": data_ok,
            "text_ok": bytes(mu.mem_read(payloads.TEXT_STAGE2_ADDR,
                                         len(stage2))) == stage2}


def main():
    bundle, op_blob, entries, checks, version = FI.build_plan(
        ROOT / "work" / "BL_stock_RESIGNED.tar.md5",
        ROOT / "firmware" / "csc" / "A35X_EUR_OPEN.pit",
        ROOT / "keys-test")
    assert all(ok for _n, ok in checks), "offline plan failed"
    import key2
    key = key2.fuse_key(ROOT / "keys-test")
    otp = F.otp_data(True, ROOT / "keys-test" / "hmac.bin")

    print("\n=== positive: fuse 0x16 -> 0x17 -> 0x101 -> flash (no reboot) ===")
    r = run(bundle, op_blob, entries, otp, key)
    print(f"smcs={[hex(s) for s in r['smcs']]} fuse_status="
          f"{[hex(v) for v in r['fuse_status']]} fused={r['fused']} "
          f"fused_at_first_write={r['fused_at_first_write']} "
          f"writes={len(r['writes'])} frames={len(r['frames'])}/{len(r['want'])} "
          f"data={'OK' if r['data_ok'] else 'MISMATCH'}")
    print("  checks:", "smcs", r["smcs"] == [0x16, 0x17, 0x101],
          "status", r["fuse_status"] == (0, 0, 1),
          "fused", r["fused"] and r["fused_at_first_write"] is True,
          "writes", len(r["writes"]) == len(entries),
          "frames", r["frames"] == r["want"],
          "data", r["data_ok"], "text", r["text_ok"])
    ok = (r["smcs"] == [0x16, 0x17, 0x101]
          and r["fuse_status"] == (0, 0, 1)
          and r["fused"] and r["fused_at_first_write"] is True
          and len(r["writes"]) == len(entries)
          and r["frames"] == r["want"] and r["data_ok"] and r["text_ok"])
    print("PASS - single-session ordering verified" if ok else "FAIL")
    if not ok:
        return 1

    print("\n=== negative 1: corrupted otp_data -> fuse rejected, no flash ===")
    bad_otp = bytearray(otp)
    bad_otp[0] ^= 1  # CRC no longer matches key
    n1 = run(bundle, op_blob, entries, bytes(bad_otp), key)
    ok1 = (not n1["fused"] and not n1["writes"]
           and n1["smcs"] == [0x16, 0x17, 0x101])
    print(f"smcs={[hex(s) for s in n1['smcs']]} fused={n1['fused']} "
          f"writes={len(n1['writes'])} "
          f"{'PASS' if ok1 else 'FAIL'}")

    print("\n=== negative 2: bundle FNV mismatch -> preflight abort, no SMC ===")
    bad_bundle = bytearray(bundle)
    bad_bundle[-1] ^= 1
    n2 = run(bytes(bad_bundle), op_blob, entries, otp, key,
             host_preflight_ok=False)
    ok2 = not n2["smcs"] and not n2["fused"] and not n2["writes"]
    print(f"smcs={n2['smcs']} fused={n2['fused']} "
          f"writes={len(n2['writes'])} {'PASS' if ok2 else 'FAIL'}")

    print("\n=== negative 3: bad op-table geometry -> preflight abort ===")
    bad_ops = bytearray(op_blob)
    struct.pack_into("<I", bad_ops, 8, 0xFFFFFFFF)  # impossible byte count
    n3 = run(bundle, bytes(bad_ops), entries, otp, key,
             host_preflight_ok=False)
    ok3 = not n3["smcs"] and not n3["fused"] and not n3["writes"]
    print(f"smcs={n3['smcs']} fused={n3['fused']} "
          f"writes={len(n3['writes'])} {'PASS' if ok3 else 'FAIL'}")

    all_ok = ok and ok1 and ok2 and ok3
    print("\nPASS - item 5 single-session ordering + fail-closed (Unicorn only)"
          if all_ok else "\nFAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
