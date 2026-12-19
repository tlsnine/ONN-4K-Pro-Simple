#!/usr/bin/env bash
# Build a self-contained double-click app for the current OS.
#
#   packaging/build.sh            # builds for the host OS (macOS or Linux)
#   packaging/build.sh macos      # explicit target (must match host)
#   packaging/build.sh linux
#
# Requirements: Python 3 with PyInstaller, curl, unzip. No Python is needed on
# the machine that runs the resulting app.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

HOST_RAW="$(uname -s)"
case "$HOST_RAW" in
  Darwin) HOST="macos" ;;
  Linux)  HOST="linux" ;;
  *) echo "ERROR: unsupported build host '$HOST_RAW' (macOS and Linux only)" >&2; exit 1 ;;
esac

TARGET_RAW="${1:-$HOST}"
case "$TARGET_RAW" in
  macos|darwin|Darwin) TARGET="macos" ;;
  linux|Linux)         TARGET="linux" ;;
  *) echo "ERROR: unknown target '$TARGET_RAW' (macos or linux)" >&2; exit 1 ;;
esac
if [ "$TARGET" != "$HOST" ]; then
  echo "ERROR: cross-building is not supported — build $TARGET on a $TARGET machine/runner" >&2
  exit 1
fi

PYTHON="${PYTHON:-python3}"
if ! "$PYTHON" -c "import PyInstaller" >/dev/null 2>&1; then
  echo "ERROR: PyInstaller is not installed for $PYTHON" >&2
  echo "       Install it with: $PYTHON -m pip install pyinstaller" >&2
  exit 1
fi

BUILD="$ROOT/build"
WORK="$BUILD/pyinstaller-$TARGET"
PT="$BUILD/platform-tools-$TARGET"
OUT="$BUILD/release"
ICON_PNG="$BUILD/icon.png"
ARCH="$(uname -m)"
rm -rf "$WORK"
mkdir -p "$WORK" "$OUT"

echo "[*] staging platform-tools"
bash "$ROOT/packaging/fetch-platform-tools.sh" "$PT" "$TARGET"

echo "[*] generating icon"
"$PYTHON" "$ROOT/packaging/make_icon.py" "$ICON_PNG"

ADD_DATA=(
  --add-data "$ROOT/oneclick.sh:."
  --add-data "$ROOT/dist:dist"
  --add-data "$PT:platform-tools"
)
mkdir -p "$WORK/spec"

if [ "$TARGET" = "macos" ]; then
  echo "[*] building macOS .app"
  ICON_ARGS=()
  if command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1; then
    ICONSET="$BUILD/icon.iconset"
    rm -rf "$ICONSET"; mkdir -p "$ICONSET"
    sips -z 16 16     "$ICON_PNG" --out "$ICONSET/icon_16x16.png" >/dev/null
    sips -z 32 32     "$ICON_PNG" --out "$ICONSET/icon_16x16@2x.png" >/dev/null
    sips -z 32 32     "$ICON_PNG" --out "$ICONSET/icon_32x32.png" >/dev/null
    sips -z 64 64     "$ICON_PNG" --out "$ICONSET/icon_32x32@2x.png" >/dev/null
    sips -z 128 128   "$ICON_PNG" --out "$ICONSET/icon_128x128.png" >/dev/null
    sips -z 256 256   "$ICON_PNG" --out "$ICONSET/icon_128x128@2x.png" >/dev/null
    sips -z 256 256   "$ICON_PNG" --out "$ICONSET/icon_256x256.png" >/dev/null
    sips -z 512 512   "$ICON_PNG" --out "$ICONSET/icon_256x256@2x.png" >/dev/null
    sips -z 512 512   "$ICON_PNG" --out "$ICONSET/icon_512x512.png" >/dev/null
    sips -z 1024 1024 "$ICON_PNG" --out "$ICONSET/icon_512x512@2x.png" >/dev/null
    iconutil -c icns "$ICONSET" -o "$BUILD/icon.icns"
    ICON_ARGS=(--icon "$BUILD/icon.icns")
  fi

  "$PYTHON" -m PyInstaller \
    --noconfirm --clean --windowed \
    --name "ONN 4K Pro" \
    --osx-bundle-identifier com.tlsnine.onn4kpro.ui \
    --distpath "$WORK/dist" --workpath "$WORK/work" --specpath "$WORK/spec" \
    "${ICON_ARGS[@]}" "${ADD_DATA[@]}" "$ROOT/ui.py"

  APP="$WORK/dist/ONN 4K Pro.app"
  [ -d "$APP" ] || { echo "ERROR: expected app bundle missing: $APP" >&2; exit 1; }

  echo "[*] ad-hoc signing (unsigned build — see packaging/README.md for Gatekeeper)"
  codesign --force --deep --sign - "$APP"
  codesign --verify --deep --strict "$APP"

  ZIP="$OUT/ONN-4K-Pro-macOS-${ARCH}.zip"
  rm -f "$ZIP"
  ditto -c -k --sequesterRsrc --keepParent "$APP" "$ZIP"
  echo "[+] $ZIP"

elif [ "$TARGET" = "linux" ]; then
  echo "[*] building Linux bundle"
  "$PYTHON" -m PyInstaller \
    --noconfirm --clean \
    --name "onn-4k-pro-ui" \
    --distpath "$WORK/dist" --workpath "$WORK/work" --specpath "$WORK/spec" \
    "${ADD_DATA[@]}" "$ROOT/ui.py"

  APP_DIR="$BUILD/AppDir"
  rm -rf "$APP_DIR"; mkdir -p "$APP_DIR"
  cp -R "$WORK/dist/onn-4k-pro-ui/." "$APP_DIR/"
  cp "$ICON_PNG" "$APP_DIR/onn-4k-pro.png"
  cp "$ICON_PNG" "$APP_DIR/.DirIcon"
  cat > "$APP_DIR/AppRun" <<'APPRUN'
#!/bin/sh
HERE="${APPDIR:-$(cd "$(dirname "$0")" && pwd)}"
exec "$HERE/onn-4k-pro-ui" "$@"
APPRUN
  chmod +x "$APP_DIR/AppRun" "$APP_DIR/onn-4k-pro-ui"
  cat > "$APP_DIR/onn-4k-pro.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=ONN 4K Pro Unlock + Root
Comment=Local guided UI for the onn 4K Pro unlock + root tool
Exec=onn-4k-pro-ui
Icon=onn-4k-pro
Terminal=false
Categories=Utility;
DESKTOP

  TARBALL="$OUT/ONN-4K-Pro-Linux-${ARCH}.tar.gz"
  rm -f "$TARBALL"
  tar -C "$APP_DIR" -czf "$TARBALL" .
  echo "[+] $TARBALL"

  if [ "$ARCH" = "x86_64" ]; then
    APPIMAGE_TOOL="${APPIMAGETOOL:-$BUILD/appimagetool}"
    if [ ! -x "$APPIMAGE_TOOL" ]; then
      echo "[*] downloading appimagetool"
      curl -fL --retry 3 --connect-timeout 20 -o "$APPIMAGE_TOOL" \
        "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage"
      chmod +x "$APPIMAGE_TOOL"
    fi
    APPIMAGE="$OUT/ONN-4K-Pro-Linux-${ARCH}.AppImage"
    rm -f "$APPIMAGE"
    ARCH="$ARCH" "$APPIMAGE_TOOL" --appimage-extract-and-run "$APP_DIR" "$APPIMAGE" >/dev/null
    echo "[+] $APPIMAGE"
  else
    echo "[!] skipping AppImage on $ARCH (appimagetool x86_64 only); use the tar.gz"
  fi
else
  echo "ERROR: unhandled target $TARGET" >&2
  exit 1
fi

echo "[*] done — artifacts in $OUT"
