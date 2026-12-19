#!/usr/bin/env python3
"""Extract the subset of NDK r27c host tools used for reference.

The full NDK zip at ../../poc_f01/toolchain/ndk.zip stores its contents under
an `android-ndk-r27c/` prefix and has the complete
toolchains/llvm/prebuilt/linux-x86_64/bin directory (clang, lld, llvm-*).

Note: those binaries are x86-64 ELF executables. The container host is arm64
and has no /lib64/ld-linux-x86-64.so.2, so they cannot be executed here. The
actual build uses the host-native Debian clang/lld (arm64) with the NDK r27c
sysroot and clang-18 resource directory (see ../build.sh).
"""
import os
import stat
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZIP = os.path.join(ROOT, "..", "poc_f01", "toolchain", "ndk.zip")
PREFIX = "android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin/"
OUT = os.path.join(ROOT, "toolchain", "ndk", "bin")
WANT = {
    "clang-18", "clang", "clang++",
    "armv7a-linux-androideabi34-clang", "armv7a-linux-androideabi34-clang++",
    "lld", "ld.lld",
    "llvm-ar", "llvm-nm", "llvm-objcopy", "llvm-objdump", "llvm-readobj",
    "llvm-readelf",
}


def main():
    os.makedirs(OUT, exist_ok=True)
    with zipfile.ZipFile(ZIP) as z:
        for info in z.infolist():
            if not info.filename.startswith(PREFIX):
                continue
            name = info.filename[len(PREFIX):]
            if name not in WANT:
                continue
            data = z.read(info)
            dest = os.path.join(OUT, name)
            if stat.S_ISLNK(info.external_attr >> 16):
                if os.path.lexists(dest):
                    os.remove(dest)
                os.symlink(data.decode(), dest)
                print("symlink", name, "->", data.decode())
            else:
                with open(dest, "wb") as f:
                    f.write(data)
                mode = (info.external_attr >> 16) & 0o777
                os.chmod(dest, mode if mode else 0o755)
                print("file", name, len(data))


if __name__ == "__main__":
    sys.exit(main())