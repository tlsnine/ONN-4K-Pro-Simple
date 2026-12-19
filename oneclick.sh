#!/usr/bin/env bash
# One-click unlock + Magisk root for the 2026 onn 4K Pro (jarvis2, build 15016191).
#
# Uses the prebuilt bundle in ./dist — nothing to build.
#
# Usage:
#   ./oneclick.sh [--net IP:PORT] [--serial SERIAL] [--variant 31.1|30.7]
#                 [--disable-stock-launcher]
#                 [auto|status|unlock|root|launcher|launcher-disable-stock|launcher-restore|ota-disable|ota-enable|ota-status]
#
#   auto                 default — unlock if still locked, then root if not rooted yet
#   status               read-only: print device state
#   unlock               stage-6 AVB lock write + reboot/factory-reset + verify
#   root                 fastboot flash Magisk-patched init_boot + Magisk setup + verify
#   launcher             download + install the latest Sva Launcher release, set as Home
#   launcher-disable-stock  disable the stock Google launcher (Sva must be Home)
#   launcher-restore     re-enable the stock Google launcher and make it Home again
#   ota-disable          disable automatic system updates (ota_disable_automatic_update=1)
#   ota-enable           re-enable automatic system updates (setting 0)
#   ota-status           read the automatic system-update setting
#
#   --disable-stock-launcher  with 'launcher': also disable the stock Google launcher
#   --force-root              run the root flash even if root is already present
#   --disable-ota             with auto/root: also disable automatic system updates
#
set -euo pipefail
cd "$(dirname "$0")"

DIST="$PWD/dist"
# Use a local minimal platform-tools/ folder (see packaging/fetch-platform-tools.sh)
# when present; explicit ADB/FASTBOOT env vars always win.
if [ -z "${ADB:-}" ] && [ -x "$PWD/platform-tools/adb" ]; then ADB="$PWD/platform-tools/adb"; fi
if [ -z "${FASTBOOT:-}" ] && [ -x "$PWD/platform-tools/fastboot" ]; then FASTBOOT="$PWD/platform-tools/fastboot"; fi
ADB="${ADB:-adb}"
FASTBOOT="${FASTBOOT:-fastboot}"
VARIANT="31.1"
SERIAL="${ANDROID_SERIAL:-}"
NET=""
CMD="auto"
DISABLE_STOCK_LAUNCHER=0
FORCE_ROOT=0
DISABLE_OTA=0
OTA_KEY="ota_disable_automatic_update"
SVA_PKG="com.sva.launcher"
SVA_REPO="${SVA_LAUNCHER_REPO:-clay-36/Sva-launcher}"
SVA_APK=""
SVA_TAG=""
CL_TMP=""
cleanup_tmp() { [ -n "$CL_TMP" ] && rm -rf "$CL_TMP" || true; }
trap cleanup_tmp EXIT

usage() {
  cat <<'EOF'
Usage:
  ./oneclick.sh [--net IP:PORT] [--serial SERIAL] [--variant 31.1|30.7]
                [--disable-stock-launcher] [--force-root] [--disable-ota]
                [auto|status|unlock|root|launcher|launcher-disable-stock|launcher-restore|ota-disable|ota-enable|ota-status]

  auto                    default — unlock if still locked, then root if not rooted yet
  status                  read-only: print device state
  unlock                  stage-6 AVB lock write + reboot/factory-reset + verify
  root                    fastboot flash Magisk-patched init_boot + Magisk setup + verify
  launcher                download + install the latest Sva Launcher release, set as Home
  launcher-disable-stock  disable the stock Google launcher (Sva must be Home)
  launcher-restore        re-enable the stock Google launcher and make it Home again
  ota-disable             disable automatic system updates (manual updates stay available)
  ota-enable              re-enable automatic system updates
  ota-status              read the automatic system-update setting

  --disable-stock-launcher  with 'launcher': also disable the stock Google launcher
  --force-root              run the root flash even if root is already present
  --disable-ota             with auto/root: also disable automatic system updates
EOF
  exit 1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --net) NET="${2:?}"; shift 2 ;;
    --serial|-s) SERIAL="${2:?}"; shift 2 ;;
    --variant) VARIANT="${2:?}"; shift 2 ;;
    --disable-stock-launcher) DISABLE_STOCK_LAUNCHER=1; shift ;;
    --force-root) FORCE_ROOT=1; shift ;;
    --disable-ota) DISABLE_OTA=1; shift ;;
    status|unlock|root|auto|launcher|launcher-disable-stock|launcher-restore|ota-disable|ota-enable|ota-status) CMD="$1"; shift ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
# Cooperative cancellation, opt-in via ONECLICK_CANCEL_FILE (used by ui.py).
# The file is only checked between steps and inside wait loops; it never
# interrupts an in-flight adb/fastboot command or the fastboot flash section.
CANCEL_FILE="${ONECLICK_CANCEL_FILE:-}"
UI_MODE="${ONECLICK_UI:-0}"
ui_marker() { [ "$UI_MODE" = "1" ] && say "$@" || true; }
cancel_requested() { [ -n "$CANCEL_FILE" ] && [ -e "$CANCEL_FILE" ]; }
cancel_die() { say "CANCELLED: ${1:-requested}"; exit 130; }
check_cancel() { if cancel_requested; then cancel_die "${1:-cancelled}"; fi; }
critical_begin() { ui_marker "@@ONECLICK:critical=begin"; }
critical_end() { ui_marker "@@ONECLICK:critical=end"; }
ask() {
  printf '%s' "$1"
  if [ -n "$CANCEL_FILE" ]; then
    local rc
    while true; do
      check_cancel "cancelled at interactive prompt"
      rc=0
      IFS= read -r -t 1 _ || rc=$?
      if [ "$rc" -eq 0 ]; then return 0; fi
      # Timeout (bash 5: >128) or EOF (bash 3.2: 1) — keep waiting; only
      # actual input (rc 0) or the cancel file ends the wait.
      sleep 0.2
    done
  fi
  read -r _ || true
}
with_timeout() {  # seconds command...
  local secs="$1"; shift
  "$@" &
  local pid=$!
  ( sleep "$secs"; kill -TERM "$pid" 2>/dev/null ) &
  local watcher=$!
  local rc=0
  wait "$pid" || rc=$?
  kill "$watcher" 2>/dev/null || true
  wait "$watcher" 2>/dev/null || true
  return "$rc"
}

command -v "$ADB" >/dev/null 2>&1 || die "adb not found — install Android platform-tools"
[ -d "$DIST" ] || die "dist/ not found next to $0"

adb_()  { "$ADB" -s "$SERIAL" "$@"; }
prop()  { adb_ shell getprop "$1" 2>/dev/null | tr -d '\r' || true; }
dev_state() { "$ADB" devices 2>/dev/null | awk -v s="$SERIAL" '$1==s {print $2; exit}' || true; }
pick_device() { "$ADB" devices 2>/dev/null | awk 'NR>1 && $2=="device" {print $1; exit}' || true; }

if [ -n "$NET" ]; then
  conn_out=$(with_timeout 15 "$ADB" connect "$NET" 2>&1) || true
  case "$conn_out" in
    *"connected to"*) say "adb: $conn_out" ;;
    *) die "could not connect to $NET: ${conn_out:-timeout}" ;;
  esac
  SERIAL="${SERIAL:-$NET}"
fi
if [ -z "$SERIAL" ]; then
  SERIAL=$(pick_device)
fi
[ -n "$SERIAL" ] || die "no adb device found — connect USB, or use --net IP:5555 (network debugging)"

say "target: $SERIAL"
if [ "$CMD" != "status" ]; then
  say "NOTICE: proof-of-concept research tool for your own device — unlock erases all data, may brick the TV, voids warranty, and may break OTA/DRM. No warranty (MIT for original code); see DISCLAIMER.md."
fi

status_cmd() {
  say "state:             $(dev_state)"
  say "product:           $(prop ro.product.device)"
  say "fingerprint:       $(prop ro.build.fingerprint)"
  say "serial:            $(prop ro.serialno)"
  say "slot:              $(prop ro.boot.slot_suffix)"
  say "bootloader:        $(prop ro.bootloader)"
  say "flash.locked:      $(prop ro.boot.flash.locked)"
  say "verifiedbootstate: $(prop ro.boot.verifiedbootstate)"
  say "vbmeta.state:      $(prop ro.boot.vbmeta.device_state)"
  say "selinux:           $(adb_ shell getenforce 2>/dev/null | tr -d '\r' || true)"
  say "root:              $(adb_ shell 'su -c id 2>/dev/null || /debug_ramdisk/su -c id 2>/dev/null' 2>/dev/null | head -1 | tr -d '\r' || true)"
  say "ota.setting:       $(ota_get_raw)"
}

check_build() {
  local fp; fp="$(prop ro.build.fingerprint)"
  case "$fp" in
    *15016191*|*15640252*) ;;
    *) die "unsupported build fingerprint: $fp (tested: 15016191 / 15640252)" ;;
  esac
}

# If connected over --net and that transport is gone (e.g. factory reset
# cleared network debugging), retry it, then switch to a USB adb device.
refresh_serial() {
  [ -n "$NET" ] || return 0
  local st; st="$(dev_state)"
  case "$st" in
    ""|offline)
      with_timeout 10 "$ADB" connect "$NET" >/dev/null 2>&1 || true
      st="$(dev_state)" ;;
  esac
  case "$st" in
    ""|offline)
      local alt; alt="$(pick_device)"
      if [ -n "$alt" ] && [ "$alt" != "$NET" ] && [ "$alt" != "$SERIAL" ]; then
        say "network adb $NET is unavailable — using USB device $alt"
        SERIAL="$alt"
      fi ;;
  esac
}

# Wait until adb reports 'device' and boot_completed=1 (or timeout).
# Handles the post-reset 'unauthorized' state by prompting for the RSA dialog.
wait_boot() {
  local timeout="${1:-600}" start; start=$(date +%s)
  local warned=0
  while [ $(( $(date +%s) - start )) -lt "$timeout" ]; do
    check_cancel "cancelled while waiting for the device to boot"
    refresh_serial
    case "$(dev_state)" in
      device)
        if [ "$(prop sys.boot_completed)" = "1" ]; then return 0; fi ;;
      unauthorized)
        if [ "$warned" = 0 ]; then
          say "*** ADB says 'unauthorized' — accept the 'Allow USB debugging' prompt on the TV ***"
          warned=1
        fi ;;
    esac
    sleep 2
  done
  return 1
}

wait_logcat() {  # pattern, timeout
  local pattern="$1" timeout="${2:-60}" start; start=$(date +%s)
  while [ $(( $(date +%s) - start )) -lt "$timeout" ]; do
    check_cancel "cancelled while waiting for $pattern"
    if adb_ logcat -d -s SSMPOC:I 2>/dev/null | grep -qE "$pattern"; then return 0; fi
    sleep 1
  done
  return 1
}

is_unlocked() {
  local locked vb vbmeta
  locked="$(prop ro.boot.flash.locked)"
  vb="$(prop ro.boot.verifiedbootstate)"
  vbmeta="$(prop ro.boot.vbmeta.device_state)"
  [ "$locked" = "0" ] || [ "$vb" = "orange" ] || [ "$vbmeta" = "unlocked" ]
}

unlock_cmd() {
  check_build
  local locked; locked="$(prop ro.boot.flash.locked)"
  if is_unlocked; then
    say "Already unlocked (ro.boot.flash.locked=${locked:-?}, verifiedbootstate=$(prop ro.boot.verifiedbootstate)) — skipping unlock."
    return 0
  fi
  [ "$locked" = "1" ] || die "unexpected ro.boot.flash.locked=$locked"
  check_cancel "before unlock"

  say "1/3  Installing stage-6 WRITE_LOCK_STATE payload…"
  "$ADB" -s "$SERIAL" install -r "$DIST/ssmpoc-teewrite-sdk34.apk" >/dev/null
  adb_ shell am force-stop com.ssmpoc.teewrite >/dev/null 2>&1 || true
  adb_ logcat -c
  adb_ shell am start -n com.ssmpoc.teewrite/com.f01.poc.MainActivity >/dev/null
  wait_logcat 'SSM_RESULT stage=6' 90 || die "stage-6 run did not report (check: adb logcat -s SSMPOC:I)"
  adb_ logcat -d -s SSMPOC:I | grep 'SSM_RESULT stage=6' | tail -1
  check_cancel "after stage-6; run unlock again to verify/continue"

  say "2/3  Verifying lock state with stage-5 READ_LOCK_STATE…"
  "$ADB" -s "$SERIAL" install -r "$DIST/ssmpoc-tee-sdk34.apk" >/dev/null
  adb_ shell am force-stop com.ssmpoc.tee >/dev/null 2>&1 || true
  adb_ logcat -c
  adb_ shell am start -n com.ssmpoc.tee/com.f01.poc.MainActivity >/dev/null
  wait_logcat 'SSM_RESULT stage=5' 90 || die "stage-5 verification did not report"
  local v; v=$(adb_ logcat -d -s SSMPOC:I | grep 'SSM_RESULT stage=5' | tail -1)
  say "     $v"
  echo "$v" | grep -q 'state=0' || die "lock state did not become 0 — aborting before reboot"

  say "     Cleaning up test packages…"
  "$ADB" uninstall com.ssmpoc.teewrite >/dev/null 2>&1 || true
  "$ADB" uninstall com.ssmpoc.tee >/dev/null 2>&1 || true

  say ""
  say "3/3  Unlock written (lock state 1 -> 0). Reboot now."
  say "     On next boot Android shows: \"Can't load Android system — factory data reset\"."
  say "     Choose FACTORY DATA RESET on the TV, wait for the wipe, then finish setup."
  check_cancel "before unlock reboot"
  ask "Press Enter to reboot the device… "
  check_cancel "before unlock reboot"
  adb_ reboot
  say "Waiting for the device to return (accept the ADB prompt again if asked)…"
  wait_boot 900 || die "device did not come back to Android in time"
  local st; st="$(prop ro.boot.verifiedbootstate)"
  say "verifiedbootstate: $st"
  if [ "$st" = "orange" ]; then
    say "UNLOCK CONFIRMED — device is orange/unlocked."
  else
    say "WARNING: verifiedbootstate is '$st' (expected orange)."
  fi
}

is_rooted() {
  adb_ shell 'su -c id 2>/dev/null || /debug_ramdisk/su -c id 2>/dev/null' 2>/dev/null | grep -q 'uid=0'
}

root_cmd() {
  check_build
  is_unlocked || die "device is not unlocked yet — run the unlock step first"
  if [ "$FORCE_ROOT" != "1" ] && is_rooted; then
    say "Root already present — skipping root (use --force-root to reflash)."
    return 0
  fi
  local img="$DIST/new-boot-$VARIANT.img"
  [ -f "$img" ] || die "image not found: $img (try --variant 31.1 or 30.7)"
  local magisk_apk="${MAGISK_APK:-$DIST/Magisk-v$VARIANT.apk}"
  [ -f "$magisk_apk" ] || die "Magisk $VARIANT app not found: $magisk_apk — only Magisk-v31.1.apk is bundled; put Magisk-v$VARIANT.apk in dist/ or set MAGISK_APK=path (or use --variant 31.1)"
  command -v "$FASTBOOT" >/dev/null 2>&1 || die "fastboot not found — install Android platform-tools"
  check_cancel "before root"

  # Critical section: from the reboot into fastboot through fastboot reboot.
  # Cancel is ignored here so a flash can never be interrupted midway.
  critical_begin
  say "1/3  Rebooting to fastboot (USB cable required)…"
  adb_ reboot fastboot
  local out="" i
  for i in $(seq 1 60); do
    out=$("$FASTBOOT" devices 2>/dev/null | awk 'NF>=2 && $2=="fastboot" {print $1; exit}')
    [ -n "$out" ] && break
    sleep 1
  done
  [ -n "$out" ] || die "fastboot device not found — is the USB cable connected?"
  local fserial="$out"
  say "     fastboot device: $fserial"
  local slot
  slot=$("$FASTBOOT" -s "$fserial" getvar current-slot 2>&1 | sed -n 's/.*current-slot: *//p' | head -1 | tr -d '\r')
  [ "$slot" = "a" ] || die "unexpected current-slot '$slot' (this bundle targets slot _a)"

  say "2/3  Flashing $img to init_boot_$slot…"
  "$FASTBOOT" -s "$fserial" flash "init_boot_$slot" "$img"
  "$FASTBOOT" -s "$fserial" reboot
  critical_end
  check_cancel "cancelled after flash; device is rebooting — run root again later"
  say "Waiting for Android to boot…"
  wait_boot 300 || die "device did not boot after flash"
  check_cancel "before Magisk app install"

  say "3/3  Installing the Magisk app ($(basename "$magisk_apk"))…"
  adb_ install -r "$magisk_apk" >/dev/null || say "WARNING: Magisk app install failed — install it manually on the TV"
  say ""
  say "On the TV: open the Magisk app, accept the superuser prompt for Shell,"
  say "and finish its 'additional setup' (it may ask for a reboot)."
  check_cancel "before Magisk setup confirmation"
  ask "Press Enter after Magisk setup is complete… "
  check_cancel "before Magisk reboot"
  adb_ reboot >/dev/null 2>&1 || true
  wait_boot 300 || die "device did not come back after Magisk reboot"
  local id
  id=$(adb_ shell 'su -c id 2>/dev/null || /debug_ramdisk/su -c id 2>/dev/null' 2>/dev/null | head -1 | tr -d '\r')
  if echo "$id" | grep -q 'uid=0'; then
    say "ROOT CONFIRMED: $id"
  else
    die "root check failed: '$id' — open Magisk on the TV and allow Shell, then run: $0 root"
  fi
}

# ---- Optional: Sva Launcher (latest GitHub release) + stock launcher toggle ----

file_sha256() {  # path -> hex sha256 (empty if no tool)
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  fi
}

stock_launcher_pkg() {  # prints installed stock Google launcher package (if any)
  local pkgs p
  pkgs=$(adb_ shell pm list packages 2>/dev/null | tr -d '\r' || true)
  for p in com.google.android.apps.tv.launcherx com.google.android.tvlauncher; do
    if printf '%s\n' "$pkgs" | grep -qx "package:$p"; then
      printf '%s\n' "$p"
      return 0
    fi
  done
  return 0
}

stock_launcher_disabled() {  # package -> 0 if disabled for user 0
  adb_ shell pm list packages -d 2>/dev/null | tr -d '\r' | grep -qx "package:$1"
}

sva_installed() {
  adb_ shell pm list packages 2>/dev/null | tr -d '\r' | grep -qx "package:$SVA_PKG"
}

verify_sva_home() {
  local holders activity
  holders=$(adb_ shell cmd role get-role-holders android.app.role.HOME --user 0 2>/dev/null | tr -d '\r' || true)
  case "$holders" in *"$SVA_PKG"*) return 0 ;; esac
  activity=$(adb_ shell cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.HOME 2>/dev/null | tr -d '\r' | tail -1 || true)
  case "$activity" in *"$SVA_PKG"*) return 0 ;; esac
  return 1
}

set_sva_home() {
  say "Setting Sva Launcher as the Home app…"
  adb_ shell cmd role add-role-holder --user 0 android.app.role.HOME "$SVA_PKG" >/dev/null 2>&1 || true
  if ! verify_sva_home; then
    adb_ shell cmd package set-home-activity --user 0 "$SVA_PKG/.MainActivity" >/dev/null 2>&1 || true
  fi
  if ! verify_sva_home && adb_ shell 'su -c id' 2>/dev/null | grep -q 'uid=0'; then
    adb_ shell "su -c 'cmd role add-role-holder --user 0 android.app.role.HOME $SVA_PKG'" >/dev/null 2>&1 || true
    adb_ shell "su -c 'cmd package set-home-activity --user 0 $SVA_PKG/.MainActivity'" >/dev/null 2>&1 || true
  fi
  verify_sva_home || die "could not set Sva Launcher as the Home app — open Sva on the TV and pick it as Home, then retry"
  say "   Home app: $SVA_PKG"
}

resolve_sva_apk() {
  if [ -n "${SVA_LAUNCHER_APK:-}" ]; then
    [ -f "$SVA_LAUNCHER_APK" ] || die "SVA_LAUNCHER_APK not found: $SVA_LAUNCHER_APK"
    SVA_APK="$SVA_LAUNCHER_APK"
    SVA_TAG="local"
    say "Using local Sva Launcher APK: $SVA_APK"
    return 0
  fi
  command -v curl >/dev/null 2>&1 || die "curl is required to download Sva Launcher"
  [ -z "$CL_TMP" ] && CL_TMP="$(mktemp -d)"
  local json url tag digest got
  say "Fetching latest Sva Launcher release from GitHub ($SVA_REPO)…"
  json=$(curl -fsSL --retry 3 --connect-timeout 20 -H "Accept: application/vnd.github+json" \
    "https://api.github.com/repos/$SVA_REPO/releases/latest") || die "could not fetch Sva Launcher release info from GitHub"
  tag=$(printf '%s' "$json" | grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/' || true)
  url=$(printf '%s' "$json" | grep -o '"browser_download_url"[[:space:]]*:[[:space:]]*"[^"]*\.apk"' | head -1 | sed 's/.*"\(https[^"]*\)"$/\1/' || true)
  digest=$(printf '%s' "$json" | grep -o '"digest"[[:space:]]*:[[:space:]]*"sha256:[0-9a-f]\{64\}"' | head -1 | sed 's/.*"sha256:\([0-9a-f]*\)".*/\1/' || true)
  [ -n "$tag" ] || die "could not determine the latest Sva Launcher release tag"
  [ -n "$url" ] || die "no APK asset found in Sva Launcher release $tag"
  say "   latest release: $tag"
  check_cancel "before Sva Launcher download"
  SVA_APK="$CL_TMP/SvaLauncher-$tag.apk"
  say "   downloading $url"
  curl -fsSL --retry 3 --connect-timeout 20 -o "$SVA_APK" "$url" || die "Sva Launcher APK download failed"
  if [ -n "$digest" ]; then
    got=$(file_sha256 "$SVA_APK")
    [ -n "$got" ] || die "no sha256 tool (shasum/sha256sum) available to verify the APK"
    [ "$got" = "$digest" ] || die "Sva Launcher APK checksum mismatch (got $got, expected $digest)"
    say "   sha256 verified"
  else
    say "WARNING: release asset has no sha256 digest; skipping checksum verification"
  fi
  SVA_TAG="$tag"
}

disable_stock_launcher() {
  sva_installed || die "Sva Launcher is not installed — run: $0 launcher"
  verify_sva_home || die "Sva Launcher is not the current Home app — run: $0 launcher first"
  local pkg out
  pkg=$(stock_launcher_pkg)
  [ -n "$pkg" ] || die "stock Google launcher package not found on this device"
  if stock_launcher_disabled "$pkg"; then
    say "Stock Google launcher ($pkg) is already disabled."
    return 0
  fi
  say "Disabling stock Google launcher ($pkg)…"
  out=$(adb_ shell pm disable-user --user 0 "$pkg" 2>&1) || true
  [ -n "$out" ] && say "   $out"
  if ! stock_launcher_disabled "$pkg" && adb_ shell 'su -c id' 2>/dev/null | grep -q 'uid=0'; then
    out=$(adb_ shell "su -c 'pm disable-user --user 0 $pkg'" 2>&1) || true
    [ -n "$out" ] && say "   $out"
  fi
  stock_launcher_disabled "$pkg" || die "could not disable $pkg — check Magisk root or Settings → Apps"
  say "Stock Google launcher disabled. Re-enable it anytime with: $0 launcher-restore"
}

launcher_cmd() {  # want_disable_stock (0|1)
  check_build
  check_cancel "before Sva Launcher install"
  resolve_sva_apk
  say "Installing Sva Launcher $SVA_TAG…"
  local out
  if ! out=$("$ADB" -s "$SERIAL" install -r "$SVA_APK" 2>&1); then
    printf '%s\n' "$out"
    die "Sva Launcher install failed — if it mentions UPDATE_INCOMPATIBLE, an existing com.sva.launcher with a different signature is installed; uninstall it first (this clears its settings)"
  fi
  printf '%s\n' "$out" | tail -2
  printf '%s\n' "$out" | grep -q 'Success' || die "Sva Launcher install did not report Success"
  sva_installed || die "Sva Launcher package not present after install"
  check_cancel "before setting Sva as Home"
  set_sva_home
  if [ "${1:-0}" = "1" ]; then
    check_cancel "before disabling stock launcher"
    disable_stock_launcher
  fi
  say "Sva Launcher $SVA_TAG installed and set as Home."
}

launcher_restore_cmd() {
  local pkg out
  pkg=$(stock_launcher_pkg)
  [ -n "$pkg" ] || pkg="com.google.android.apps.tv.launcherx"
  say "Re-enabling stock Google launcher ($pkg)…"
  if stock_launcher_disabled "$pkg"; then
    out=$(adb_ shell pm enable --user 0 "$pkg" 2>&1) || true
    [ -n "$out" ] && say "   $out"
    if stock_launcher_disabled "$pkg"; then
      out=$(adb_ shell pm enable-user --user 0 "$pkg" 2>&1) || true
      [ -n "$out" ] && say "   $out"
    fi
    if stock_launcher_disabled "$pkg" && adb_ shell 'su -c id' 2>/dev/null | grep -q 'uid=0'; then
      out=$(adb_ shell "su -c 'pm enable --user 0 $pkg'" 2>&1) || true
      [ -n "$out" ] && say "   $out"
    fi
    stock_launcher_disabled "$pkg" && die "could not re-enable $pkg"
  else
    say "Stock Google launcher is already enabled."
  fi
  adb_ shell cmd role add-role-holder --user 0 android.app.role.HOME "$pkg" >/dev/null 2>&1 || true
  if adb_ shell cmd role get-role-holders android.app.role.HOME --user 0 2>/dev/null | tr -d '\r' | grep -q "$pkg"; then
    say "Stock Google launcher enabled and set as Home."
  else
    say "Stock Google launcher enabled (switch back on the TV if it is not Home yet)."
  fi
}

ota_get_raw() {
  adb_ shell settings get global "$OTA_KEY" 2>/dev/null | tr -d '\r' | head -1 || true
}

ota_set() {  # value (1|0), label
  local value="$1" label="$2" before after out
  before=$(ota_get_raw)
  case "$before" in
    0|1|null|"") ;;
    *) die "unexpected $OTA_KEY value '$before' — inspect with: adb shell settings get global $OTA_KEY" ;;
  esac
  if [ "$before" = "$value" ]; then
    say "Automatic system updates already ${label} ($OTA_KEY=$value)."
    return 0
  fi
  out=$(adb_ shell settings put global "$OTA_KEY" "$value" 2>&1) || true
  after=$(ota_get_raw)
  if [ "$after" != "$value" ] && is_rooted; then
    out=$(adb_ shell "su -c 'settings put global $OTA_KEY $value'" 2>&1) || true
    after=$(ota_get_raw)
  fi
  [ "$after" = "$value" ] || die "could not set $OTA_KEY=$value (now '${after:-unknown}')${out:+: $out} — a rooted device may be required"
  say "Automatic system updates ${label} ($OTA_KEY=$after). Manual system updates remain available; app updates are a separate setting."
}

ota_status_cmd() {
  local v; v=$(ota_get_raw)
  case "$v" in
    1) say "$OTA_KEY=$v (automatic system updates disabled)" ;;
    0) say "$OTA_KEY=$v (automatic system updates enabled)" ;;
    ""|null) say "$OTA_KEY=${v:-null} (unset/default — automatic scheduling enabled)" ;;
    *) say "$OTA_KEY=$v" ;;
  esac
}

case "$CMD" in
  status) status_cmd ;;
  unlock) unlock_cmd ;;
  root)
    root_cmd
    if [ "$DISABLE_OTA" = "1" ]; then ota_set 1 disabled; fi
    ;;
  auto)
    status_cmd >/dev/null 2>&1 || true
    was_unlocked=0; was_rooted=0
    if is_unlocked; then was_unlocked=1; fi
    if is_rooted; then was_rooted=1; fi
    unlock_cmd
    root_cmd
    if [ "$DISABLE_OTA" = "1" ]; then ota_set 1 disabled; fi
    if [ "$was_unlocked" = "1" ] && [ "$was_rooted" = "1" ] && [ "$FORCE_ROOT" != "1" ] && [ "$DISABLE_OTA" != "1" ]; then
      say "Device is already unlocked and rooted — no changes needed."
    fi
    ;;
  launcher) launcher_cmd "$DISABLE_STOCK_LAUNCHER" ;;
  launcher-disable-stock)
    check_build
    check_cancel "before disabling stock launcher"
    disable_stock_launcher
    ;;
  launcher-restore)
    check_build
    check_cancel "before restoring stock launcher"
    launcher_restore_cmd
    ;;
  ota-disable) ota_set 1 disabled ;;
  ota-enable) ota_set 0 enabled ;;
  ota-status) ota_status_cmd ;;
esac