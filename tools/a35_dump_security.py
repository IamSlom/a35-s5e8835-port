#!/usr/bin/env python3
"""Read-only EL1 dump of A35 security-decision BSS + PARAM flags.

Streams 7 x 8-byte frames over LK's proven USB TX and then spins:
  0xf4caa620..0xf4caa638  make_security_decisions BSS flags
  0xf4caaf50..0xf4caaf60  use-key flag (set after 0x2 enable + 0x101 read)
  0xf4c7d8c4              PARAM items 4/5 (download-failure flag)

No OTP write, no SMC, no flash. Uses the proven single-process arm-and-stream
pattern so frames sent on the arming reply are not lost. Payload ends in
`b spin`, so reboot into Download Mode afterwards. One handshake per boot.
"""
import argparse
import struct

import a35_exec as A  # noqa: E402
import fuse_client as F  # noqa: E402
import payloads as P  # noqa: E402

REGIONS = [
    ("decision flags 0xf4caa620", 0xF4CAA620, 4),
    ("use-key flag   0xf4caaf50", 0xF4CAAF50, 2),
    ("PARAM items4/5 0xf4c7d8c4", 0xF4C7D8C4, 1),
]
NFRAMES = sum(n for _n, _a, n in REGIONS)


def build():
    src = """
    movz x21, #0xfe9c
    movk x21, #0xf480, lsl #16
"""
    for idx, (_name, addr, n) in enumerate(REGIONS):
        lbl = f"region_{idx}"
        src += f"""    movz x19, #{addr & 0xFFFF:#x}
    movk x19, #{(addr >> 16) & 0xFFFF:#x}, lsl #16
    mov w20, #{n}
{lbl}:
    ldr x13, [x19]
    str x13, [sp]
    mov x0, sp
    mov w1, #8
    blr x21
    add x19, x19, #8
    subs w20, w20, #1
    b.ne {lbl}
"""
    src += "spin:\n    b spin\n"
    return P.asm(src)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True)
    a = ap.parse_args()
    code = build()
    print(f"[secinfo] read-only EL1 dump payload {len(code)} B", flush=True)
    s = A.Session(a.port)
    s.handshake()

    ctx = s.build_context(A.MMU_DISABLE, A.LDP_BR_X2, A.LDP_BR_X2,
                          A.STACK_ADDR, A.CLEAN_DCACHE, A.SPSR_EL1H_MASKED)
    stack = struct.pack("<QQ", 0, A.OUT_BASE) + bytes(0x10)
    s.enter_compressed()
    F.stage(s, [(A.OUT_BASE, code), (A.CTX_ADDR, ctx),
                            (A.STACK_ADDR, stack),
                            (A.REPLY_PTR, struct.pack("<Q", A.CTX_ADDR)[:6])])
    s.reset_cursor()
    print(f"[secinfo] arm {A.TX_TRAMPOLINE:#x} <- {A.CONTEXT_RESTORE:#x}",
          flush=True)
    frames = []
    reply = s.write_mem(0, A.TX_TRAMPOLINE,
                        struct.pack("<Q", A.CONTEXT_RESTORE), raw=True)
    print(f"[secinfo] arm reply {reply.hex(' ')}", flush=True)
    if reply[:4] != b"\x66\x00\x00\x00":
        frames.append(reply)
    # Read from the SAME open serial handle: SerialDev.inp() reconfigures COM
    # timeout on every read (transient "Cannot configure port" on usbser), and
    # closing/reopening would discard payload frames already in the RX buffer.
    import time
    raw = s.d.port
    raw.timeout = 3
    attempts = 0
    while len(frames) < NFRAMES:
        if not frames:
            if attempts:
                time.sleep(0.5)
            raw.write(A.pkt(102, 0))
            attempts += 1
            if attempts > 20:
                break
        f = raw.read(8)
        if len(f) != 8:
            print(f"[secinfo] read stopped after {len(frames)}/{NFRAMES} frames",
                  flush=True)
            break
        if not frames and f[:4] == b"\x66\x00\x00\x00":
            print(f"[secinfo] normal reply first ({attempts})", flush=True)
            continue
        frames.append(f)
    raw.close()
    k = 0
    for name, _addr, n in REGIONS:
        got = min(n, max(0, len(frames) - k))
        if got:
            print(f"{name}: " + " ".join(
                f"{int.from_bytes(frames[k + j], 'little'):#018x}"
                for j in range(got)) +
                (f"  (missing {n - got})" if got < n else ""))
        k += n
    if len(frames) != NFRAMES:
        print(f"[secinfo] FAIL - got {len(frames)}/{NFRAMES} frames", flush=True)
        return 1
    print("[secinfo] done - phone is spinning; reboot into Download Mode")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
