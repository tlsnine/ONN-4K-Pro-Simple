#!/usr/bin/env bash
# Download minimal Android platform-tools (adb + fastboot only).
#
# Usage: packaging/fetch-platform-tools.sh [dest-dir] [darwin|linux]
#   (default dest-dir: ./platform-tools in the current directory)
#
# Pinned to platform-tools 37.0.3 with SHA-256 verification. Only the files the
# UI needs (adb, fastboot, runtime libs, NOTICE) are copied into <dest-dir>;
# oneclick.sh and ui.py pick up ./platform-tools automatically.
set -euo pipefail

DEST="${1:-$PWD/platform-tools}"
OS_RAW="${2:-$(uname -s)}"
case "$OS_RAW" in
  Darwin|darwin|macos) OS="darwin" ;;
  Linux|linux)         OS="linux" ;;
  *) echo "ERROR: unsupported OS '$OS_RAW' (macOS and Linux only)" >&2; exit 1 ;;
esac

PT_VERSION="37.0.3"
case "$OS" in
  darwin)
    URL_DEFAULT="https://dl.google.com/android/repository/platform-tools_r${PT_VERSION}-darwin.zip"
    SHA_DEFAULT="df21339b9371fef9b19264404338dc686f59a88a1dce634b963da344909001d6" ;;
  linux)
    URL_DEFAULT="https://dl.google.com/android/repository/platform-tools_r${PT_VERSION}-linux.zip"
    SHA_DEFAULT="214548146cadb2ca3508143d8a1d4be4c59de5bb837253e3ede89ed74cf450d1" ;;
esac
URL="${PLATFORM_TOOLS_URL:-$URL_DEFAULT}"
SHA="${PLATFORM_TOOLS_SHA256:-$SHA_DEFAULT}"

if [ -x "$DEST/adb" ] && [ -x "$DEST/fastboot" ] && [ -f "$DEST/NOTICE.txt" ] && [ -d "$DEST/lib64" ]; then
  echo "[*] platform-tools already staged at $DEST"
  exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
ZIP="$TMP/platform-tools.zip"
echo "[*] downloading platform-tools $PT_VERSION ($OS)"
curl -fL --retry 3 --connect-timeout 20 -o "$ZIP" "$URL"

if [ -n "$SHA" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    echo "$SHA  $ZIP" | sha256sum -c - >/dev/null
  elif command -v shasum >/dev/null 2>&1; then
    echo "$SHA  $ZIP" | shasum -a 256 -c - >/dev/null
  else
    echo "ERROR: neither sha256sum nor shasum available for checksum verification" >&2
    exit 1
  fi
  echo "[*] checksum verified"
fi

unzip -q "$ZIP" -d "$TMP/x"
SRC="$TMP/x/platform-tools"
[ -x "$SRC/adb" ] && [ -x "$SRC/fastboot" ] || { echo "ERROR: unexpected platform-tools archive layout" >&2; exit 1; }

rm -rf "$DEST"
mkdir -p "$DEST/lib64"
cp "$SRC/adb" "$SRC/fastboot" "$SRC/NOTICE.txt" "$DEST/"
cp "$SRC/source.properties" "$DEST/" 2>/dev/null || true
cp -R "$SRC/lib64/." "$DEST/lib64/"
chmod +x "$DEST/adb" "$DEST/fastboot"
echo "[*] staged adb + fastboot + lib64 + NOTICE.txt in $DEST"
