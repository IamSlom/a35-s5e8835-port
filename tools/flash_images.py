#!/usr/bin/env python3
"""Item 2 + 4 runner: preflight and full IMAGE STAGING verification.

Modes:
  --preflight --port COMx       live OTP baseline + LK version (read-only)
                                + live PIT + offline BL checks; fail closed.
  --stage-verify --port COMx    offline plan checks + live PIT + stage the
                                MMU-on verifier, the complete re-signed BL
                                bundle (38.7 MiB) and the generated op table
                                into RAM, then verify FNV32 of both in RAM via
                                a READ-ONLY MMU-on stage-2.
                                NO blk_bwrite, NO OTP write, NO fuse.
  --flash [--irreversible --confirm FUSE-A35 --port COMx]
                              A35 KEY2 fuse (0x1/0x2) + MMU-on flash in one
                              session; opt-in confirmation required.

Staging layout (ascending, no overlaps):
  0xc5000000  payloads.text_stage_payload(stage2_stage_verify)
  0xc5300000  F.BUNDLE_ADDR: re-signed BL bundle
  0xc8000000  payloads.FLASH_OP_TABLE: generated op table
  0xe0000000  context frame / 0xe0100000 stack / 0xf4f0035e reply pointer
"""
import argparse
import hashlib
import hmac
import pathlib
import struct
import sys
import zlib

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "signer"))
sys.path.insert(0, str(HERE))

import a35_exec as A  # noqa: E402
import cs  # noqa: E402
import fuse_client as F  # noqa: E402
import payloads  # noqa: E402
import signer  # noqa: E402
from layout import get  # noqa: E402

MAX_BUNDLE = 0x4000000
MAGIC = int.from_bytes(b"S2STGOK!", "little")
SMC_ENC = bytes.fromhex("030000d4")     # smc #0
MOVN_X0 = bytes.fromhex("00008092")     # movn x0, #0 -> x0 = -1 (error)


def build_plan(bl, pit_path, keys_path, live_session=None):
    """Return (bundle, op_blob, entries, checks, version); fail closed."""
    checks = []

    def record(name, ok, detail=""):
        checks.append((name, ok))
        print(f"{'PASS' if ok else 'FAIL'}  {name:<24} {detail}", flush=True)
        return ok

    keys = cs.Keys.load(keys_path)
    layout = get("s5e8835")
    layout, images = signer.load_stock(bl, "s5e8835")
    info = signer.check(images, layout, keys)
    version = info.get("version")
    record("signatures", bool(info.get("ok")), f"version {version}")

    fld = images[layout.key_image]
    foot = cs._u32(fld, 0) * 512 - cs.ST1_FOOTER
    want = hmac.new(keys.hmac_key, cs.pub_blob(keys.st1)[:136],
                    hashlib.sha512).digest()[:32]
    record("HMAC triangle", bytes(fld[foot + 1812:foot + 1844]) == want)

    import key2
    key = key2.fuse_key(keys_path)
    otp = F.otp_data(True, keys_path / "hmac.bin")
    record("otp_data", len(key) == 32
           and struct.unpack_from("<I", otp, 0x80)[0] == 32
           and struct.unpack_from("<I", otp, 0x84)[0] == zlib.crc32(key) & 0xFFFFFFFF
           and not any(otp[0x20:0x80]) and not any(otp[0x88:]))

    local_pit = F.parse_pit(pit_path.read_bytes())
    if live_session is not None:
        live_pit = F.parse_pit(live_session.pit)
        missing = [n for n in local_pit if n not in live_pit
                   or (local_pit[n]["start"], local_pit[n]["blocks"],
                       local_pit[n]["lun"]) != (live_pit[n]["start"],
                                                live_pit[n]["blocks"],
                                                live_pit[n]["lun"])]
        record("live PIT", not missing,
               "mismatch: " + ",".join(missing) if missing
               else f"{len(local_pit)} partitions")

    bl_images = F.load_bl(bl)
    wanted = [n for n in bl_images
              if any(p["flash"] == n for p in local_pit.values())]
    bundle, entries = F.build_bundle(bl_images, local_pit, wanted)
    record("bundle size", 0 < len(bundle) <= MAX_BUNDLE,
           f"{len(bundle):#x} / {MAX_BUNDLE:#x}")
    ops = []
    geom_ok = True
    for src, sector, count, lun, name in entries:
        part = local_pit[F.part_name(local_pit, name)]
        inside = (part["start"] * 8 <= sector
                  and (sector - part["start"] * 8) * 512 + count
                  <= part["blocks"] * 0x1000)
        ok = count > 0 and inside and lun in (0, 1, 4)
        geom_ok &= ok
        print(f"  {'OK ' if ok else 'BAD'} {name:<16} src={src:#010x} "
              f"sector={sector:#x} count={count:#x} dev={lun}", flush=True)
        ops.append(struct.pack("<QIIQII", sector, count, 1, src, lun, 0))
    op_blob = b"".join(ops) + struct.pack("<QIIQII", 0, 0, 0, 0, 0, 0)
    record("op table geometry", geom_ok and len(entries) > 0,
           f"{len(entries)} entries, {len(op_blob):#x} bytes")
    return bundle, op_blob, entries, checks, version


def parse_live_frames(frames, expected_version):
    """Parse 6 live-identity frames; return (ok, version, otp_selectors).

    Fail closed on missing frames, bad magic, non-zero OTP read selectors,
    or a build-version string different from `expected_version`.
    """
    values = [int.from_bytes(f, "little") if isinstance(f, (bytes, bytearray))
              else f for f in frames]
    if len(values) != 6 or values[0] != payloads.LIVE_ID_MAGIC:
        return False, None, None
    ver = (b"".join(v.to_bytes(8, "little") for v in values[4:6])
           .split(b"\0", 1)[0].decode("ascii", "replace"))
    otp = values[1:4]
    return (all(v == 0 for v in otp) and ver == expected_version), ver, otp


def live_identity(session, bl):
    """Read-only OTP baseline + LK version check; returns True/False."""
    code = payloads.live_identity_payload()
    reply = session.boot_payload(code)
    frames = []
    if reply and reply[:4] != b"\x66\x00\x00\x00":
        frames.append(reply)
    frames = A._poll_frames(session, 6, tag="[id]", frames=frames)
    _layout, images = signer.load_stock(bl, "s5e8835")
    expected = signer.check(images, get("s5e8835"),
                            cs.Keys.load(ROOT / "keys-test")).get("version")
    ok, ver, otp = parse_live_frames(frames, expected)
    print(f"{'PASS' if ok else 'FAIL'}  live identity         "
          f"version={ver!r} (expect {expected!r}) "
          f"otp={[hex(v) for v in otp] if otp else None}", flush=True)
    return ok


def stage_verify(session, bundle, op_blob):
    """Stage bundle + op table + read-only FNV32 verifier; check RAM hashes."""
    session.enter_compressed()  # reset decompressor cursor to OUT_BASE
    stage2 = payloads.stage2_stage_verify(
        F.BUNDLE_ADDR, len(bundle), payloads.FLASH_OP_TABLE, len(op_blob))
    payload = payloads.text_stage_payload(stage2)
    ctx = session.build_context(A.MMU_DISABLE, A.LDP_BR_X2, A.LDP_BR_X2,
                                A.STACK_ADDR, A.CLEAN_DCACHE,
                                A.SPSR_EL1H_MASKED)
    stack = struct.pack("<QQ", 0, A.OUT_BASE) + bytes(0x10)
    blobs = [(A.OUT_BASE, payload),
             (F.BUNDLE_ADDR, bundle),
             (payloads.FLASH_OP_TABLE, op_blob),
             (A.CTX_ADDR, ctx),
             (A.STACK_ADDR, stack),
             (A.REPLY_PTR, struct.pack("<Q", A.CTX_ADDR)[:6])]
    print(f"[stg] staging {len(blobs)} blobs, {len(bundle):#x} B bundle ...",
          flush=True)
    F.stage(session, blobs)
    session.reset_cursor()
    print(f"[stg] arm {A.TX_TRAMPOLINE:#x} <- {A.CONTEXT_RESTORE:#x}",
          flush=True)
    frames = []
    try:
        reply = session.write_mem(
            0, A.TX_TRAMPOLINE,
            struct.pack("<Q", A.CONTEXT_RESTORE), raw=True)
        print(f"[stg] arm reply {reply.hex(' ')}", flush=True)
        if reply[:4] != b"\x66\x00\x00\x00":
            frames.append(reply)
    except Exception as exc:
        print(f"[stg] arm transport ended: {type(exc).__name__}: {exc}",
              flush=True)
        return False
    frames = A._poll_frames(session, 5, tag="[stg]", frames=frames)
    values = [int.from_bytes(f, "little") for f in frames]
    want = [MAGIC, F.fnv32(bundle), F.fnv32(op_blob),
            len(bundle), len(op_blob)]
    for i, (got, exp) in enumerate(zip(values, want)):
        print(f"[stg] frame {i}: {got:#018x} "
              f"{'OK' if got == exp else f'WANT {exp:#018x} FAIL'}",
              flush=True)
    ok = values == want
    print(f"[stg] {'PASS - full BL bundle + op table staged in RAM (read-only)' if ok else 'FAIL'}"
          f" ({len(values)}/5 frames)", flush=True)
    return ok


def fuse_and_flash(session, bundle, op_blob, otp_data, entries,
                   observable=False, bank2=False):
    """Single-session A35 KEY2 fuse + MMU-on flash engine.

    bank2=False: bank 1 (0x1/0x2) — Samsung's fused key, dead end on retail.
    bank2=True:  bank 2 (0x16/0x17) — blank customer bank, with an in-payload
                 read-only guard (0x114/0x115/0x116) that aborts before the
                 first write SMC unless the bank is still NOT_FUSED/USE=0/BAN=0.
    opt-in path: requires --irreversible plus the matching --confirm token.
    With observable=True (sacrificial-device diagnostics), the payload writes
    progress/status to 0xE0003000 and warm-resets into Download Mode instead
    of spinning, so the host can read the mailbox, OTP state and partitions.
    """
    stage2 = payloads.stage2_flash_engine(observable=observable)
    payload = payloads.a35_fuse_flash_writer(stage2, otp=0xE0002000,
                                             observable=observable,
                                             bank2=bank2)
    ctx = session.build_context(A.MMU_DISABLE, A.LDP_BR_X2, A.LDP_BR_X2,
                                A.STACK_ADDR, A.CLEAN_DCACHE,
                                A.SPSR_EL1H_MASKED)
    stack = struct.pack("<QQ", 0, A.OUT_BASE) + bytes(0x10)
    blobs = [(A.OUT_BASE, payload),
             (F.BUNDLE_ADDR, bundle),
             (payloads.FLASH_OP_TABLE, op_blob),
             (0xE0002000, otp_data),
             (A.CTX_ADDR, ctx),
             (A.STACK_ADDR, stack),
             (A.REPLY_PTR, struct.pack("<Q", A.CTX_ADDR)[:6])]
    nframes = 2 + 1 + 3 * len(entries) + 1
    want = [0, 0, int.from_bytes(b"S2FLASH!", "little")]
    want += [0] * (3 * len(entries)) + [len(entries)]
    print(f"[fuse] staging A35 fuse+flash payload, "
          f"{len(bundle):#x} B bundle, {len(entries)} ops, {nframes} frames",
          flush=True)
    session.enter_compressed()
    F.stage(session, blobs)
    session.reset_cursor()
    print(f"[fuse] arm {A.TX_TRAMPOLINE:#x} <- {A.CONTEXT_RESTORE:#x}",
          flush=True)
    frames = []
    try:
        reply = session.write_mem(
            0, A.TX_TRAMPOLINE,
            struct.pack("<Q", A.CONTEXT_RESTORE), raw=True)
        print(f"[fuse] arm reply {reply.hex(' ')}", flush=True)
        if reply[:4] != b"\x66\x00\x00\x00":
            frames.append(reply)
    except Exception as exc:
        print(f"[fuse] arm transport ended: {type(exc).__name__}: {exc}",
              flush=True)
        return False
    frames = A._poll_frames(session, nframes, tag="[fuse]", frames=frames)
    values = [int.from_bytes(f, "little") for f in frames]
    p, e = (0x16, 0x17) if bank2 else (0x1, 0x2)
    print(f"[fuse] smc_0x{p:x}={values[0]:#x} smc_0x{e:x}={values[1]:#x} "
          f"frames={len(values)}/{nframes}", flush=True)
    ok = values == want
    print(f"[fuse] {'PASS - A35 bank2 fuse + flash completed' if bank2 and ok else 'PASS - A35 bank1 fuse + flash completed' if ok else 'FAIL'}"
          f" ({len(values)}/{nframes} frames)", flush=True)
    return ok


def selftest(session, bundle, op_blob, otp_data, entries, observable=False,
             bank2=False):
    """Hardware self-test of the exact fuse payload with TWO independent gates.

    The staged payload is byte-for-byte a35_fuse_flash_writer(), except both
    `smc #0` instructions are replaced with `movn x0, #0` (error return) so NO
    SMC is ever issued on hardware. otp_data's CRC32 is also corrupted. The
    payload must stream one 0xFFFFFFFF status frame and halt with zero block
    writes. Safe on the working phone; reboot afterwards.

    With observable=True, the halt is replaced by a mailbox write (0xDEAD) and
    INFORM3 + reboot_in_bl warm reset, validating the --observable diagnostic
    path on real hardware without any SMC or flash.
    """
    stage2 = payloads.stage2_flash_engine()
    payload = payloads.a35_fuse_flash_writer(stage2, otp=0xE0002000,
                                             bank2=bank2)
    expected_smcs = 5 if bank2 else 2
    if payload.count(SMC_ENC) != expected_smcs:
        print("SELFTEST FAIL - unexpected SMC pattern in fuse writer",
              flush=True)
        return False
    if bank2:
        # The three read-only guard SMCs (0x114/0x115/0x116) would abort before
        # the fuse SMC once patched to an error return. Replace only the first
        # guard SMC with a 4-byte branch to the first fuse SMC, then disable
        # both fuse SMCs with movn x0,#0. No SMC is ever issued on hardware.
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
        offs = [insn.address for insn in
                Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(payload, 0)
                if insn.mnemonic == "smc"]
        if len(offs) != 5:
            print("SELFTEST FAIL - bank2 SMC offsets", flush=True)
            return False
        delta = (offs[3] - offs[0]) // 4
        branch = (0x14000000 | (delta & 0x03FFFFFF)).to_bytes(4, "little")
        payload = (payload[:offs[0]] + branch
                   + payload[offs[0] + 4:offs[3]]
                   + MOVN_X0 + payload[offs[3] + 4:offs[4]]
                   + MOVN_X0 + payload[offs[4] + 4:])
    else:
        payload = payload.replace(SMC_ENC, MOVN_X0)
    if observable:
        tail = payloads.asm(f"""
        {payloads._imm64('x9', payloads.STATUS_ADDR)}
        movz w10, #0xdead
        str w10, [x9]
        dc civac, x9
        dsb sy
        {payloads.REBOOT_TO_DOWNLOAD}
        """)
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        halt_off = None
        for insn in md.disasm(payload, 0):
            if insn.mnemonic == "b" and insn.op_str == f"#0x{insn.address:x}":
                halt_off = insn.address
                break
        if halt_off is None or len(tail) + halt_off > 0x400:
            print("SELFTEST FAIL - no usable halt site for observable tail",
                  flush=True)
            return False
        payload = (payload[:halt_off] + tail
                   + bytes(0x400 - halt_off - len(tail)) + payload[0x400:])
    bad_otp = bytearray(otp_data)
    bad_otp[0x84] ^= 1
    ctx = session.build_context(A.MMU_DISABLE, A.LDP_BR_X2, A.LDP_BR_X2,
                                A.STACK_ADDR, A.CLEAN_DCACHE,
                                A.SPSR_EL1H_MASKED)
    stack = struct.pack("<QQ", 0, A.OUT_BASE) + bytes(0x10)
    blobs = [(A.OUT_BASE, payload),
             (F.BUNDLE_ADDR, bundle),
             (payloads.FLASH_OP_TABLE, op_blob),
             (A.CTX_ADDR, ctx),
             (0xE0002000, bytes(bad_otp)),
             (A.STACK_ADDR, stack),
             (A.REPLY_PTR, struct.pack("<Q", A.CTX_ADDR)[:6])]
    print(f"[selftest] exact bank{'2' if bank2 else '1'} fuse writer, "
          f"{expected_smcs} SMCs disabled (movn x0,#0), "
          f"otp_data CRC corrupted, {len(bundle):#x} B bundle, "
          f"{len(entries)} ops, 1 frame", flush=True)
    session.enter_compressed()
    F.stage(session, blobs)
    session.reset_cursor()
    print(f"[selftest] arm {A.TX_TRAMPOLINE:#x} <- {A.CONTEXT_RESTORE:#x}",
          flush=True)
    frames = []
    try:
        reply = session.write_mem(
            0, A.TX_TRAMPOLINE,
            struct.pack("<Q", A.CONTEXT_RESTORE), raw=True)
        print(f"[selftest] arm reply {reply.hex(' ')}", flush=True)
        if reply[:4] != b"\x66\x00\x00\x00":
            frames.append(reply)
    except Exception as exc:
        print(f"[selftest] arm transport ended: {type(exc).__name__}: {exc}",
              flush=True)
        return False
    frames = A._poll_frames(session, 1, tag="[selftest]", frames=frames)
    values = [f if isinstance(f, int) else int.from_bytes(f, "little")
              for f in frames]
    ok = len(values) == 1 and (values[0] & 0xFFFFFFFF) == 0xFFFFFFFF
    print(f"[selftest] smc_0x1_disabled={values[0]:#x} "
          if values else "[selftest] no frame ", end="", flush=True)
    if ok and observable:
        print("SELFTEST OK - no SMC issued, no flash, no fuse; "
              "warm reset into Download Mode requested; next session run "
              "a35_exec.py read 0xe0003000 0x20 (expect 0xdead)" , flush=True)
    else:
        print("SELFTEST OK - no SMC issued, no flash, no fuse; "
              "reboot into Download Mode" if ok else "SELFTEST FAIL", flush=True)
    return ok


def bank2_blank_check(session, otp_data):
    """Read-only check that bank 2 is still blank: 0x114/0x115/0x116."""
    sels = [(0x114, 0xE0002000), 0x115, 0x116]
    code = payloads.otp_read_payload(sels)
    nframes = 1 + 4 * len(sels)
    try:
        reply = session.boot_payload(code, extra=[(0xE0002000, otp_data)])
    except Exception as exc:  # noqa: BLE001
        print(f"[bank2] staging failed: {type(exc).__name__}: {exc}",
              flush=True)
        return False
    frames = []
    if reply and reply[:4] != b"\x66\x00\x00\x00":
        frames.append(reply)
    frames = A._poll_frames(session, nframes, tag="[bank2]", frames=frames)
    values = [int.from_bytes(f, "little") for f in frames]
    if len(values) != nframes or values[0] != int.from_bytes(b"OTPFPRNT", "little"):
        print(f"[bank2] FAIL - got {len(values)}/{nframes} frames", flush=True)
        return False
    r = [values[1 + 4 * i:5 + 4 * i] for i in range(len(sels))]
    ok = (r[0][0] == 0x30214 and r[1][2] == 0 and r[2][2] == 0)
    print(f"[bank2] 0x114 CHECK={r[0][0]:#x} (want 0x30214), "
          f"0x115 USE={r[1][2]:#x}, 0x116 BAN={r[2][2]:#x} "
          f"-> {'BLANK' if ok else 'NOT BLANK - DO NOT FUSE'}", flush=True)
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bl", type=pathlib.Path,
                    default=ROOT / "work" / "BL_stock_RESIGNED.tar.md5")
    ap.add_argument("--pit", type=pathlib.Path,
                    default=ROOT / "firmware" / "csc" / "A35X_EUR_OPEN.pit")
    ap.add_argument("--keys", type=pathlib.Path, default=ROOT / "keys-test")
    ap.add_argument("--port", help="COM port for live preflight / staging")
    ap.add_argument("--preflight", action="store_true",
                    help="live identity + PIT + offline BL checks (read-only)")
    ap.add_argument("--stage-verify", action="store_true",
                    help="stage full bundle + op table and verify FNV32 in RAM")
    ap.add_argument("--selftest", action="store_true",
                    help="stage the exact fuse payload with SMCs disabled and "
                         "a bad otp_data CRC (no fuse, no flash); needs --port")
    ap.add_argument("--flash", action="store_true",
                    help="A35 KEY2 fuse + MMU-on flash in one session; requires "
                         "--irreversible and --confirm (FUSE-A35-BANK2 for --bank2)")
    ap.add_argument("--bank2", action="store_true",
                    help="target the blank bank-2 OTP selectors 0x16/0x17 "
                         "(with read-only 0x114/0x115/0x116 guard); "
                         "without it, bank 1 (0x1/0x2) is Samsung's fused key")
    ap.add_argument("--irreversible", action="store_true",
                    help="opt in to the one-way KEY2 fuse")
    ap.add_argument("--confirm", default="",
                    help="confirmation token FUSE-A35-BANK2 (--bank2) or FUSE-A35")
    ap.add_argument("--resume", action="store_true",
                    help="attach to a live LOKE session without handshake")
    ap.add_argument("--observable", action="store_true",
                    help="with --flash: write status to 0xe0003000 and "
                         "re-enter Download Mode instead of spinning; "
                         "sacrificial-device diagnostics")
    args = ap.parse_args()

    if args.flash and args.selftest:
        print("FAIL: --flash and --selftest are mutually exclusive", flush=True)
        return 2
    if args.observable and not (args.flash or args.selftest):
        print("FAIL: --observable requires --flash or --selftest", flush=True)
        return 2
    want_confirm = "FUSE-A35-BANK2" if args.bank2 else "FUSE-A35"
    if args.flash:
        missing = [x for x, ok in (
            ("--irreversible", args.irreversible),
            (f"--confirm {want_confirm}", args.confirm == want_confirm),
            ("--port", bool(args.port)),
        ) if not ok]
        if missing:
            print("opt-in required for --flash: " + ", ".join(missing),
                  flush=True)
            return 2
    elif not (args.preflight or args.stage_verify or args.selftest):
        args.preflight = True

    session = None
    if args.port:
        if args.resume:
            session = A.Session.__new__(A.Session)
            session.d = A.SerialDev(args.port)
            session.trace = False
            session.scratch = (8, 0x64)
            session.invoke = session.scratch
            session.pit = b""
            session.read_pit()
        else:
            session = A.Session(args.port)
            session.handshake()

    if args.preflight:
        if not session:
            print("FAIL: --preflight needs --port for live identity",
                  flush=True)
            return 1
        ok = live_identity(session, args.bl)
        _b, _o, _e, checks, _v = build_plan(args.bl, args.pit, args.keys,
                                            session)
        ok &= all(c for _n, c in checks)
        if args.bank2:
            otp = F.otp_data(True, args.keys / "hmac.bin")
            ok &= bank2_blank_check(session, otp)
        print("PREFLIGHT OK - fail-closed gates pass, nothing written"
              if ok else "PREFLIGHT FAIL CLOSED", flush=True)
        return 0 if ok else 1

    bundle, op_blob, entries, checks, version = build_plan(
        args.bl, args.pit, args.keys, session)
    failed = [n for n, ok in checks if not ok]
    if failed:
        print("FAIL CLOSED: " + ", ".join(failed), flush=True)
        return 1
    print(f"PLAN OK - version={version} bundle={len(bundle):#x} "
          f"fnv={F.fnv32(bundle):#010x} ops={len(op_blob):#x} "
          f"fnv={F.fnv32(op_blob):#010x}", flush=True)
    if not session:
        print("NOTE: --stage-verify / --selftest needs --port", flush=True)
        return 1
    if args.flash:
        otp = F.otp_data(True, args.keys / "hmac.bin")
        if args.observable:
            print("[fuse] observable mode: status mailbox 0xe0003000, "
                  "warm reset into Download Mode after completion/abort",
                  flush=True)
        if args.bank2:
            print("[fuse] BANK 2 (0x16/0x17) with in-payload blank guard; "
                  "sacrificial device only", flush=True)
        return 0 if fuse_and_flash(session, bundle, op_blob, otp, entries,
                                   observable=args.observable,
                                   bank2=args.bank2) else 1
    if args.selftest:
        otp = F.otp_data(True, args.keys / "hmac.bin")
        return 0 if selftest(session, bundle, op_blob, otp, entries,
                             observable=args.observable,
                             bank2=args.bank2) else 1
    return 0 if stage_verify(session, bundle, op_blob) else 1


if __name__ == "__main__":
    raise SystemExit(main())
