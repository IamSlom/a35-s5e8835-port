# Windows transport notes - getting pyusb to the A35 in Download Mode

Host: Windows, Python 3.12. Phone: `04e8:685d` in Download Mode.

## Short version

The reliable route found here is the **USB serial (usbser) COM port**, not
libusb:

1. Device Manager -> the phone's modem/data interface -> Update driver ->
   Browse -> Let me pick -> **USB Serial Device**.
2. A `COMx` port appears (`USB Serial Device (COMx)`).
3. Open it at 115200 8N1 and speak the Odin protocol (`ODIN` -> `LOKE`).

pyserial is enough: `pip install pyserial`.

## Why libusb is awkward here

- `pyusb` can enumerate the phone (with a libusb backend, e.g. the DLL from
  `pip install libusb-package`), but `claim_interface(1)` fails with
  `[Errno 2] Entity not found` while Samsung's CDC driver owns the interface.
- libusb on Windows only claims devices bound to WinUSB/libusbK/libusb0.
- **Zadig** can replace the driver with WinUSB, but Windows re-ranks Samsung's
  signed driver back on re-enumeration, so the replacement may not stick.
- Installing a custom WinUSB INF with `pnputil` is blocked ("third-party INF
  does not contain digital signature information").

## Driver restore (when Odin is needed again)

The Samsung driver stack is restored by:

```
pnputil /remove-device "USB\VID_04E8&PID_685D&..."
pnputil /scan-devices
```

or in Device Manager: uninstall the phone device, unplug/replug. Windows
reinstalls the Samsung driver from its driver store (`oem82.inf` = ssudbus etc.).

## Notes and pitfalls

- The COM number changes with the USB port/instance (`COM3`, `COM4`, ...).
  Always re-detect it.
- One LOKE session per Download Mode boot. After a session the only way to get
  another is a physical reboot into Download Mode.
- Replies can desynchronise after a payload hijack: the payload's own USB TX
  bytes stay queued and are read as the reply to the next command. Drain or
  reconnect.
- A payload that spins leaves the USB endpoint hung (`OSError 22` on next
  open). Reboot the phone.
- Odin's "not detecting" on this host was traced to the Samsung modem devnode
  being in error (`problem 19`) - Odin needs a Samsung serial port, and the
  inbox `usbser` COM port is not accepted by it.
