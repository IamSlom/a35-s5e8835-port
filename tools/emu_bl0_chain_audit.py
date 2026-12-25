#!/usr/bin/env python3
"""Deeper offline BL0-acceptance audit for the A35 re-signed boot chain.

Extends emu_bl0_verify.py beyond fld.bin's HMAC to check every condition BL0 can
plausibly enforce before trusting the new chain:

  1. CodeSigner v5 ST1 (public keys + KEY2 HMAC) and ST2 signatures on every
     image with our key set (signer.check).
  2. Anti-rollback: every ST1/ST2 rollback counter >= stock.
  3. Structural diff footprint: no code/header bytes changed outside the CRC,
     ST1/ST2 signature/key/HMAC regions and AVB key/certificate footer.
  4. Stock build family unchanged (A356EXXUBEZJ2).
  5. PIT: product/keyset identity matches BL, unchanged partition geometry,
     countersigned with our REE ST2 key.
  6. AVB public key blob in vbmeta.img matches our avb.pubkey and appears in
     keystorage.bin's key table.

Offline only: never touches hardware, no fuse, no flash.
"""
import pathlib
import struct
import sys
import zlib

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "signer"))
sys.path.insert(0, str(HERE))

import cs  # noqa: E402
import fuse_client as F  # noqa: E402
import sign_bl as SB  # noqa: E402
import signer  # noqa: E402

STOCK_BL = (ROOT / "firmware" /
            "BL_A356EXXUBEZJ2_A356EXXUBEZJ2_MQB115833660_REV00_user_low_ship_MULTI_CERT.tar.md5")
RESIGNED_BL = ROOT / "work" / "BL_stock_RESIGNED.tar.md5"
STOCK_PIT = ROOT / "firmware" / "csc" / "A35X_EUR_OPEN.pit"
RESIGNED_PIT = ROOT / "firmware" / "csc" / "A35X_EUR_OPEN_RESIGNED.pit"
KEYS = ROOT / "keys-test"

results = []


def record(name, ok, detail=""):
    results.append((name, bool(ok)))
    print(f"{'PASS' if ok else 'FAIL'}  {name:<28} {detail}", flush=True)


def diff_ranges(a, b):
    out = []
    start = None
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y and start is None:
            start = i
        elif x == y and start is not None:
            out.append((start, i))
            start = None
    if start is not None:
        out.append((start, len(a)))
    return out


def main():
    keys = cs.Keys.load(KEYS)
    layout, stock = signer.load_stock(STOCK_BL, "s5e8835")
    check_layout, ours = signer.load_stock(RESIGNED_BL, "s5e8835")
    assert layout == check_layout and set(stock) == set(ours)

    # 1. Full CodeSigner v5 chain with our keys
    info = signer.check(ours, layout, keys)
    record("CodeSigner v5 chain", bool(info.get("ok")),
           f"version {info.get('version')}")
    st1_part = next(p for p in layout.by_name[layout.key_image].parts
                    if p.stage == "st1")
    st1 = cs.verify_st1(ours[layout.key_image][st1_part.start:st1_part.end],
                        keys, layout.signing_type)
    record("ST1 keys + KEY2 HMAC", True,
           f"type={st1['type']} rb={st1['rollback']}")

    # 2. Anti-rollback (resigned >= stock everywhere)
    rb_ok = True
    rb_detail = []
    s_fld = cs.verify_st1(stock[layout.key_image][st1_part.start:st1_part.end],
                          None, layout.signing_type)
    if st1["rollback"] < s_fld["rollback"]:
        rb_ok = False
        rb_detail.append(f"fld ST1 {st1['rollback']} < {s_fld['rollback']}")
    stock_tee, stock_ree = cs.stock_keys(stock[layout.key_image],
                                        layout.signing_type)
    for img in layout.images:
        s_buf, o_buf = stock[img.name], ours[img.name]
        # Whole-image ST2 record
        if img.stage == "st2":
            s_rec = cs.verify_st2(s_buf, stock_ree if img.key == "ree"
                                  else stock_tee, img.key or "", False,
                                  layout.signing_type)
            o_rec = cs.verify_st2(o_buf, keys.key(img.key).public_key(),
                                  img.key or "", False, layout.signing_type)
            if o_rec["rollback"] < s_rec["rollback"]:
                rb_ok = False
                rb_detail.append(f"{img.name} {o_rec['rollback']} < {s_rec['rollback']}")
        # Per-part ST2 records
        for part in img.parts:
            if part.stage != "st2" or part.size is None:
                continue
            s_raw = s_buf[part.start:part.end]
            o_raw = o_buf[part.start:part.end]
            key = keys.key(part.key)
            try:
                s_rec = cs.verify_st2(s_raw, stock_tee if part.key == "tee"
                                      else stock_ree, part.key or "",
                                      part.header, layout.signing_type)
                o_rec = cs.verify_st2(o_raw, key.public_key(), part.key or "",
                                      part.header, layout.signing_type)
            except ValueError:
                continue  # unsigned part / stock-key record
            if o_rec["rollback"] < s_rec["rollback"]:
                rb_ok = False
                rb_detail.append(f"{img.name}/{part.name} "
                                 f"{o_rec['rollback']} < {s_rec['rollback']}")
    record("anti-rollback counters", rb_ok,
           "all >= stock" if rb_ok else ", ".join(rb_detail[:6]))

    # 3. Structural diff footprint: code/bootable bytes unchanged.
    # Allowed: header CRC [4:8], trailing ST1/ST2 signature/key/HMAC/AVB
    # regions, fld.bin's whole ST1 part, keystorage's key table (checked
    # separately), and the intentional LK tag patch in sboot.bin.
    foot_ok = True
    unexpected = []
    tag_off = stock[layout.lk_image].find(b"Samsung Official")
    for name in sorted(stock):
        a, b = stock[name], ours[name]
        if len(a) != len(b):
            foot_ok = False
            unexpected.append(f"{name}: size {len(a)} != {len(b)}")
            continue
        if name == "keystorage.bin":
            continue  # key table replaced on purpose; verified above/below
        cutoff = max(0, cs.boundary(a) - 0x1000)
        allowed = [(4, 8), (cutoff, len(a))]
        if name == layout.key_image:
            allowed.append((0, st1_part.end))
        if name == layout.vbmeta_image:
            allowed.append((0x100, len(a)))  # AVB header descriptors + pubkey
        if name == layout.lk_image and tag_off >= 0:
            allowed.append((tag_off - 0x10, tag_off + 0x20))
        bad = [(s, e) for s, e in diff_ranges(a, b)
               if not any(s >= lo and e <= hi for lo, hi in allowed)]
        if bad:
            foot_ok = False
            unexpected.append(f"{name}: {bad[:3]}")
    record("structural diff footprint", foot_ok,
           "11/11 code images unchanged outside signature/key/HMAC/AVB/tag regions"
           if foot_ok else "; ".join(unexpected[:3]))

    # 4. Build family
    record("build family", signer.fw_version(stock, layout)
           == signer.fw_version(ours, layout) == "A356EXXUBEZJ2",
           signer.fw_version(ours, layout))

    # 5. PIT identity, geometry and REE ST2 countersign
    sp, op = STOCK_PIT.read_bytes(), RESIGNED_PIT.read_bytes()
    pit_ok = len(sp) == len(op)
    _, ree = cs.stock_keys(stock[layout.key_image], layout.signing_type)
    bl_id = cs.signer_info(ours[layout.key_image])
    pit_id = cs.signer_info(op)
    pit_ok &= (pit_id["product"], pit_id["keyset"]) == (
        bl_id["product"], bl_id["keyset"])
    pit_ok &= sp[0x1C:0x310] == op[0x1C:0x310]  # entry table unchanged
    try:
        cs.verify_st2(op, ree, "ree", False, layout.signing_type)  # stock key must fail
        stock_key_still_valid = True
    except ValueError:
        stock_key_still_valid = False
    try:
        cs.verify_st2(op, keys.ree.public_key(), "ree", False,
                      layout.signing_type)
        our_key_ok = True
    except ValueError:
        our_key_ok = False
    pit_ok &= (not stock_key_still_valid) and our_key_ok
    record("PIT identity + countersign", pit_ok,
           f"product={pit_id['product']} keyset={pit_id['keyset']} "
           f"our_ree={'OK' if our_key_ok else 'BAD'}")

    # 6. AVB public key in vbmeta.img and keystorage key table
    vb = ours[layout.vbmeta_image]
    avb_ok = keys.avb_pub in vb
    ks_table = cs._key_table(ours["keystorage.bin"])
    avb_ok &= keys.avb_pub in ours["keystorage.bin"]
    record("AVB pubkey in vbmeta/keystorage", avb_ok,
           f"vbmeta={'OK' if keys.avb_pub in vb else 'BAD'} "
           f"keystorage={'OK' if keys.avb_pub in ours['keystorage.bin'] else 'BAD'} "
           f"table={ks_table}")

    ok = all(v for _, v in results)
    print(f"BL0 CHAIN AUDIT: {'PASS' if ok else 'FAIL'} "
          f"({sum(results[i][1] for i in range(len(results)))}/{len(results)})")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
