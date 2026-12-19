#!/usr/bin/env python3
"""Extract the Magisk boot-patching tooling from an official Magisk APK."""
import re
import sys
import zipfile
from pathlib import Path

REQUIRED = ("busybox", "magisk", "magiskinit", "magiskboot", "init-ld",
            "boot_patch.sh", "util_functions.sh")
OPTIONAL = ("stub.apk", "magiskpolicy")


def extract(apk_path: Path, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(apk_path) as z:
        for name in z.namelist():
            dest = None
            if name.startswith("lib/armeabi-v7a/lib") and name.endswith(".so"):
                dest = name.rsplit("/", 1)[1][3:-3]
            elif name.startswith("assets/") and (
                name.endswith(".sh") or name == "assets/stub.apk"
            ):
                dest = name.split("/", 1)[1]
            if dest is not None and re.fullmatch(r"[A-Za-z0-9_.-]+", dest):
                (out_dir / dest).write_bytes(z.read(name))
    missing = [n for n in REQUIRED if not (out_dir / n).is_file()]
    if missing:
        raise SystemExit(f"missing required files: {missing}")
    print(f"extracted to {out_dir}: "
          f"{', '.join(sorted(p.name for p in out_dir.iterdir()))}")


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: extract_magisk_tools.py <Magisk-*.apk> <out-dir>")
    extract(Path(sys.argv[1]), Path(sys.argv[2]))


if __name__ == "__main__":
    main()