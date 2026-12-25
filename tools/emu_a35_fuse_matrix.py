#!/usr/bin/env python3
"""Run the full virtual A35 fuse+flash fault matrix (Unicorn, no hardware).

Drives tools/emu_a35_session.py through the positive path and every negative
case so a tester can see in one command that the chain is fail-closed:

  positive             complete 0x1/0x2 fuse + 12-image MMU-on flash + BL0 HMAC
  bad_crc              corrupt otp_data CRC -> sel 0x1 rejects, zero writes
  smc1_reject          valid struct, EL3 rejects sel 0x1 -> zero writes
  smc2_reject          sel 0x1 ok, EL3 rejects sel 0x2 -> zero writes
  smc1_nonzero_fused   EL3 returns error on 0x1 BUT KEY2 was burned -> payload
                       still halts with zero writes (documents the real hazard)
  write_err            blk_bwrite error on image 4 -> S2ABORT!, no further writes
  write_err_last       blk_bwrite error on image 12 -> S2ABORT! after fuse
  readback_mismatch    corrupted readback on image 6 -> S2ABORT!
  bl0_hmac_fail        corrupted fld.bin footer HMAC -> BL0 check returns 0
"""
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
CASES = (
    ("positive", ()),
    ("bad_crc", ("--fault", "bad_crc")),
    ("smc1_reject", ("--fault", "smc1_reject")),
    ("smc2_reject", ("--fault", "smc2_reject")),
    ("smc1_nonzero_fused", ("--fault", "smc1_nonzero_fused")),
    ("write_err", ("--fault", "write_err")),
    ("write_err_last", ("--fault", "write_err_last")),
    ("readback_mismatch", ("--fault", "readback_mismatch")),
    ("bl0_hmac_fail", ("--fault", "bl0_hmac_fail")),
)


def main():
    all_ok = True
    for name, args in CASES:
        r = subprocess.run([sys.executable, str(HERE / "emu_a35_session.py"), *args],
                           capture_output=True, text=True)
        out = (r.stdout + r.stderr).strip().splitlines()
        summary = next((l for l in reversed(out)
                        if l.startswith(("virtual A35 session:", "PASS", "FAIL"))), "")
        ok = r.returncode == 0 and "PASS" in out[-1]
        all_ok &= ok
        print(f"{'PASS' if ok else 'FAIL'}  {name:<20} {summary}")
    print("PASS - full virtual A35 fuse+flash matrix" if all_ok
          else "FAIL - virtual A35 fuse+flash matrix")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
