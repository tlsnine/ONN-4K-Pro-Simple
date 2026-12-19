#!/usr/bin/env python3
"""Decode Android APS2 packed REL relocations for the V1.1 systemcontrol lib
and resolve BpHwSystemControl vtable slots."""
import struct
import subprocess
import sys
import re
import os

LIB = os.environ.get(
    "SYSTEMCONTROL_LIB",
    "trees/vendor/lib/vendor.amlogic.hardware.systemcontrol@1.1.so",
)
VT_SYM = "_ZTVN6vendor7amlogic8hardware13systemcontrol4V1_117BpHwSystemControlE"
REL_DYN_OFF = 0x2BB38
REL_DYN_SIZE = 0xF58


def sleb(data, pos):
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            break
    if b & 0x40 and shift < 64:
        result |= -(1 << shift)
    return result, pos


def load_segments():
    """Return [(vaddr, file_off, filesz)] for PT_LOAD segments."""
    out = subprocess.run(["readelf", "-lW", LIB], capture_output=True, text=True).stdout
    segs = []
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 6 and p[0] == "LOAD":
            off = int(p[1], 16)
            vaddr = int(p[2], 16)
            filesz = int(p[4], 16)
            segs.append((vaddr, off, filesz))
    return segs


def vaddr_word(vaddr, loads):
    for v, o, sz in loads:
        if v <= vaddr < v + sz:
            return struct.unpack_from("<I", raw_data, o + (vaddr - v))[0]
    raise ValueError(f"vaddr 0x{vaddr:x} not in any PT_LOAD")


raw_data = b""


def main():
    global raw_data
    raw = open(LIB, "rb").read()
    raw_data = raw
    loads = load_segments()
    blob = raw[REL_DYN_OFF:REL_DYN_OFF + REL_DYN_SIZE]
    assert blob[:4] == b"APS2", blob[:4]
    pos = 4
    reloc_count, pos = sleb(blob, pos)
    print("reloc_count:", reloc_count)
    # The shipped stream carries one extra SLEB128 byte (0x00) between the
    # relocation count and the first group header; skipping it consumes the
    # .rel.dyn section exactly (verified: pos == section size).
    pos += 1
    relocs = []
    cur_off = 0
    cur_add = 0
    remaining = reloc_count
    while remaining > 0:
        group_size, pos = sleb(blob, pos)
        group_flags, pos = sleb(blob, pos)
        grouped_info = bool(group_flags & 1)
        grouped_off = bool(group_flags & 2)
        grouped_add = bool(group_flags & 4)
        has_add = bool(group_flags & 8)
        g_info = g_off = g_add = 0
        if grouped_off:
            g_off, pos = sleb(blob, pos)
        if grouped_info:
            g_info, pos = sleb(blob, pos)
        if has_add and grouped_add:
            g_add, pos = sleb(blob, pos)
        for _ in range(group_size):
            if grouped_off:
                cur_off += g_off
            else:
                d, pos = sleb(blob, pos)
                cur_off += d
            if grouped_info:
                info = g_info
            else:
                info, pos = sleb(blob, pos)
            addend = 0
            if has_add:
                if grouped_add:
                    cur_add += g_add
                    addend = cur_add
                else:
                    d, pos = sleb(blob, pos)
                    cur_add += d
                    addend = cur_add
            relocs.append((cur_off & 0xFFFFFFFF, info, addend))
        remaining -= group_size
    print("decoded:", len(relocs), "pos:", pos, "of", len(blob))

    # symbols
    syms = {}
    nm = subprocess.run(["nm", "-D", "--defined-only", LIB],
                        capture_output=True, text=True).stdout
    for line in nm.splitlines():
        p = line.split()
        if len(p) >= 3:
            syms[int(p[0], 16)] = p[2]
    symtab = subprocess.run(["nm", LIB], capture_output=True, text=True).stdout
    for line in symtab.splitlines():
        p = line.split()
        if len(p) >= 3:
            try:
                syms.setdefault(int(p[0], 16), p[2])
            except ValueError:
                pass

    # vtable address/size
    vt_addr = vt_size = None
    rd = subprocess.run(["readelf", "-sW", LIB], capture_output=True, text=True).stdout
    for line in rd.splitlines():
        if VT_SYM in line:
            p = line.split()
            vt_addr = int(p[1], 16)
            vt_size = int(p[2])
            break
    print("vtable:", hex(vt_addr), vt_size)

    # Dynamic symbol table by index (r_info >> 8).
    dyn = {}
    ds = subprocess.run(["readelf", "-sW", "--dyn-syms", LIB],
                        capture_output=True, text=True).stdout
    for line in ds.splitlines():
        m = re.match(r"\s*(\d+):\s+([0-9a-f]+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$", line)
        if m:
            dyn[int(m.group(1))] = (int(m.group(2), 16), m.group(8).strip())

    # resolve entries in the vtable range
    rel_by_off = {o: (i, a) for (o, i, a) in relocs}
    print("slot  r_offset  type  symidx  value      symbol")
    for off in range(vt_addr, vt_addr + vt_size, 4):
        if off in rel_by_off:
            info, addend = rel_by_off[off]
            rtype = info & 0xFF
            rsym = info >> 8
            dval, dname = dyn.get(rsym, (0, ""))
            if rtype == 2 and dname:
                val, name = dval, dname
            else:
                val = addend if addend else vaddr_word(off, loads)
                name = syms.get(val, "")
            slot = (off - vt_addr) // 4
            print(f"{slot:4d}  0x{off:06x}  {rtype:3d}  {rsym:5d}  0x{val:08x} {name}")

    print("\n=== selected interface methods in the vtable ===")
    wanted = ("sysSSMReadNTypes", "sysSSMWriteNTypes", "writeSysfsBin",
              "writeSysfs", "getBootEnv", "setBootEnv")
    for off in range(vt_addr, vt_addr + vt_size, 4):
        if off not in rel_by_off:
            continue
        info, addend = rel_by_off[off]
        rtype = info & 0xFF
        rsym = info >> 8
        dval, dname = dyn.get(rsym, (0, ""))
        if rtype != 2 or not dname:
            continue
        if any(w in dname for w in wanted) and "BpHwSystemControl" in dname and "V1_117Bp" in dname:
            slot = (off - vt_addr) // 4
            print(f"symbol-slot={slot:3d} runtime-slot={slot - 3:3d} val=0x{dval:06x} {dname}")


if __name__ == "__main__":
    main()