#!/usr/bin/env python3
"""Verify the C++ stage-5/6 payload builder against the analyst reference.

Compiles tools/stage5_builder_test.cpp (pure host C++, includes
src/stage5_payload.h) and compares its output with
reference/stage5_rop_design.build_payload(base, canary, mode=<mode>) for
several (base, canary) pairs in both modes:
  read  -> func=2 TA_AVB_CMD_READ_LOCK_STATE  (VALUE_OUTPUT, a=~0)
  write -> func=3 TA_AVB_CMD_WRITE_LOCK_STATE (VALUE_INPUT,  a=0)
and with reference/stage5_payload_layout.txt for the layout's sample values
(base=0x0a080000, canary=0x57acf51e, read mode; the write payload differs only
in the INVOKE func/attr/a fields). If Unicorn is importable, it also emulates
the write-mode payload and checks the INVOKE args and tee_result bytes.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)


def main():
    ref_dir = os.path.join(ROOT, "reference")
    sys.path.insert(0, ref_dir)
    import stage5_rop_design as ref  # noqa: E402

    test_bin = os.path.join("build", "stage5_builder_test")
    os.makedirs("build", exist_ok=True)
    subprocess.run(
        ["clang++", "-std=c++17", "-O2", "-Wall", "-Wextra",
         "tools/stage5_builder_test.cpp", "-o", test_bin],
        check=True,
    )

    cases = [
        (0x0A080000, 0x57ACF51E),   # layout file sample
        (0x10000000, 0xEED7F7BD),   # Unicorn sample
        (0x7F123000, 0x12345678),
        (0xB6A00000, 0xDEADBEEF),
    ]
    ok = True
    for mode in ("read", "write"):
        for base, canary in cases:
            got_hex = subprocess.run(
                [test_bin, hex(base), hex(canary), mode],
                check=True, capture_output=True, text=True,
            ).stdout.strip()
            got = bytes.fromhex(got_hex)
            want = ref.build_payload(base, canary, mode=mode)
            same = (got == want) and (len(got) == 2536)
            print(f"mode={mode:5s} base={base:#010x} canary={canary:#010x} "
                  f"cpp_len={len(got)} ref_len={len(want)} match={same}")
            ok = ok and same

    # Layout-file parity for the sample values.
    lay = []
    with open(os.path.join("reference", "stage5_payload_layout.txt")) as fh:
        for line in fh:
            m = re.match(r"0x([0-9a-fA-F]+):\s+0x([0-9a-fA-F]+)", line.strip())
            if m:
                lay.append((int(m.group(1), 16), int(m.group(2), 16)))
    want_layout = ref.build_payload(0x0A080000, 0x57ACF51E, mode="read")
    words = [int.from_bytes(want_layout[i:i + 4], "little")
             for i in range(0, len(want_layout), 4)]
    layout_ok = (len(lay) == 634 and len(words) == 634 and
                 all(off == i * 4 and val == words[i] for i, (off, val) in enumerate(lay)))
    print(f"layout file entries={len(lay)} words={len(words)} "
          f"layout_match={layout_ok}")
    ok = ok and layout_ok

    # Unicorn emulation: write-mode chain + read-mode lock_state=1 readback.
    try:
        import unicorn  # noqa: F401
        have_unicorn = True
    except ImportError:
        have_unicorn = False
        print("unicorn not installed; skipping emulation")
    if have_unicorn:
        _, log_w, _ = ref.emulate(0x10000000, 0xEED7F7BD, lock_state=1, mode="write")
        inv_w = [e for e in log_w["ioctl"] if e["req"] == ref.TEE_IOC_INVOKE][-1]
        data_w = log_w["write"][-1][3]
        w_ok = (inv_w["func"] == 3 and inv_w["attr"] == 1 and inv_w["a0"] == 0 and
                inv_w["session"] == 0x1234 and data_w == b"\x00\x00\x00\x00" and
                log_w["fault"][0] == 0x41414140 and not log_w["stack_chk_fail"])
        print(f"emulate write: func={inv_w['func']} attr={inv_w['attr']} "
              f"a0={inv_w['a0']} session={inv_w['session']:#x} "
              f"tee_result={data_w.hex()} fault_pc={log_w['fault'][0]:#x} "
              f"match={w_ok}")
        _, log_r, _ = ref.emulate(0x10000000, 0xEED7F7BD, lock_state=1, mode="read")
        inv_r = [e for e in log_r["ioctl"] if e["req"] == ref.TEE_IOC_INVOKE][-1]
        data_r = log_r["write"][-1][3]
        r_ok = (inv_r["func"] == 2 and inv_r["attr"] == 2 and
                data_r == b"\x01\x00\x00\x00" and
                log_r["fault"][0] == 0x41414140 and not log_r["stack_chk_fail"])
        print(f"emulate read : func={inv_r['func']} attr={inv_r['attr']} "
              f"tee_result={data_r.hex()} fault_pc={log_r['fault'][0]:#x} "
              f"match={r_ok}")
        ok = ok and w_ok and r_ok

    print("STAGE5 PAYLOAD PARITY:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())