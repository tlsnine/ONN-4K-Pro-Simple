#!/usr/bin/env bash
# Package the SSM PoC native libraries into signed, installable APKs.
#
# Reuses the already-built classes.dex from the proven F-01 APK:
#   class  com.f01.poc.MainActivity (zero permissions)
#   loads  System.loadLibrary("f01poc")  -> the chosen libssmpoc-*.so is
#          placed in the APK as lib/armeabi-v7a/libf01poc.so
#   calls  native runPoc() -> Java_com_f01_poc_MainActivity_runPoc
#
# Each variant gets its own package name so several builds can be installed
# side by side:
#   build/ssmpoc-info-sdk34.apk              com.ssmpoc.info
#   build/ssmpoc-leak-sdk34.apk              com.ssmpoc.leak        (SAFE)
#   build/ssmpoc-overflow-canary-sdk34.apk   com.ssmpoc.overflow.canary
#   build/ssmpoc-overflow-lr-sdk34.apk       com.ssmpoc.overflow.lr
#   build/ssmpoc-rop-sdk34.apk               com.ssmpoc.rop
#   build/ssmpoc-visual-sdk34.apk            com.ssmpoc.visual (stage-3 ROP + on-screen UI)
#   build/ssmpoc-probe-sdk34.apk             com.ssmpoc.probe (stage-4 tee/block probe + visual UI)
#   build/ssmpoc-tee-sdk34.apk               com.ssmpoc.tee (stage-5 /dev/tee0 AVB TA READ_LOCK_STATE; f01 dex)
#   build/ssmpoc-teewrite-sdk34.apk          com.ssmpoc.teewrite (stage-6 AVB TA WRITE_LOCK_STATE; locked/green unit only)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

P1="${P1:-$ROOT/../poc_f01}"
ANDROID_JAR="$P1/toolchain/androidjar/android-34/android.jar"
ABI=armeabi-v7a

KEYSTORE="$ROOT/apk/debug.keystore"
R8_JAR="${R8_JAR:-/tmp/r8.jar}"
VISUAL_SRC="$ROOT/apk/visual/java/com/f01/poc/MainActivity.java"
VISUAL_OUT="$ROOT/build/apk_visual"
VISUAL_DEX="$VISUAL_OUT/dex/classes.dex"

if [ ! -f "$KEYSTORE" ]; then
  echo "[*] generating debug keystore"
  mkdir -p apk
  keytool -genkeypair -keystore "$KEYSTORE" \
    -storepass android -keypass android -alias androiddebugkey \
    -dname "CN=Android Debug,O=Android,C=US" -keyalg RSA -keysize 2048 \
    -validity 10000 >/dev/null 2>&1
fi

if [ ! -f libs/classes.dex ]; then
  echo "[!] libs/classes.dex missing; run ./build.sh first" >&2
  exit 1
fi

build_visual_dex() {
  echo "[*] building visual MainActivity dex (javac + D8)"
  if [ ! -f "$R8_JAR" ]; then
    echo "[*] downloading R8 8.9.35 to $R8_JAR"
    curl -sL --max-time 180 -o "$R8_JAR" \
      https://dl.google.com/dl/android/maven2/com/android/tools/r8/8.9.35/r8-8.9.35.jar
  fi
  rm -rf "$VISUAL_OUT/classes" "$VISUAL_OUT/dex"
  mkdir -p "$VISUAL_OUT/classes" "$VISUAL_OUT/dex"
  javac -source 8 -target 8 -Xlint:-options -bootclasspath "$ANDROID_JAR" \
    -d "$VISUAL_OUT/classes" "$VISUAL_SRC"
  java -cp "$R8_JAR" com.android.tools.r8.D8 --release --min-api 30 \
    --lib "$ANDROID_JAR" --output "$VISUAL_OUT/dex" \
    "$VISUAL_OUT"/classes/com/f01/poc/*.class
  if [ ! -f "$VISUAL_DEX" ]; then
    echo "[!] visual dex not produced at $VISUAL_DEX" >&2
    exit 1
  fi
}

package_variant() {
  local variant="$1" package="$2" label="$3"
  local so="${4:-build/libssmpoc-${variant}.so}"
  local dex="${5:-libs/classes.dex}"
  local outdir="build/apk/${variant}"
  local stage="${outdir}/stage"

  if [ ! -f "$so" ]; then
    echo "[!] $so missing; run ./build.sh first" >&2
    exit 1
  fi

  echo "[*] packaging variant=$variant package=$package"
  rm -rf "$outdir"
  mkdir -p "$outdir" "$stage/lib/$ABI"

  sed -e "s/__PACKAGE__/${package}/g" -e "s/__LABEL__/${label}/g" \
    "apk/AndroidManifest-template.xml" > "$outdir/AndroidManifest.xml"

  # aapt2 is invoked from the variant directory: some Debian aapt builds only
  # look for ./AndroidManifest.xml.
  ( cd "$outdir" && aapt2 link -o base.apk --manifest AndroidManifest.xml -I "$ANDROID_JAR" )

  cp "$outdir/base.apk" "$stage/base.apk"
  cp "$dex" "$stage/classes.dex"
  cp libs/*.so "$stage/lib/$ABI/"
  cp "$so" "$stage/lib/$ABI/libf01poc.so"

  ( cd "$stage" && zip -q -r base.apk classes.dex "lib/$ABI" )
  zipalign -f 4 "$stage/base.apk" "$stage/aligned.apk"

  local out="build/ssmpoc-${variant}-sdk34.apk"
  apksigner sign --ks "$KEYSTORE" --ks-pass pass:android --key-pass pass:android \
    --out "$out" "$stage/aligned.apk"

  echo "    -> $out"
  apksigner verify --verbose --print-certs "$out" | head -12
}

package_variant info            com.ssmpoc.info            "SSM PoC info sdk34"
package_variant leak            com.ssmpoc.leak            "SSM PoC leak sdk34"
package_variant overflow-canary com.ssmpoc.overflow.canary "SSM PoC overflow canary"
package_variant overflow-lr     com.ssmpoc.overflow.lr     "SSM PoC overflow LR"
package_variant rop             com.ssmpoc.rop             "SSM PoC stage3 ROP"

build_visual_dex
package_variant visual com.ssmpoc.visual "SSM ROP visual" \
  "build/libssmpoc-rop.so" "$VISUAL_DEX"
package_variant probe com.ssmpoc.probe "SSM PoC stage4 probe" \
  "build/libssmpoc-probe.so" "$VISUAL_DEX"
package_variant tee com.ssmpoc.tee "SSM PoC stage5 TEE"
package_variant teewrite com.ssmpoc.teewrite "SSM PoC stage6 TEE write"

echo
echo "=== signed APKs ==="
ls -la build/ssmpoc-*-sdk34.apk
echo
sha256sum build/ssmpoc-*-sdk34.apk build/libssmpoc-*.so > build/SHA256SUMS
cat build/SHA256SUMS