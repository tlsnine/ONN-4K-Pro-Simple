#!/usr/bin/env bash
# One-click unlock + Magisk root for the 2026 onn 4K Pro (jarvis2, build 15016191).
#
# Uses the prebuilt bundle in ./dist — nothing to build.
#
# Usage:
#   ./oneclick.sh [--net IP:PORT] [--serial SERIAL] [--variant 31.1|30.7] [auto|status|unlock|root]
#
#   auto    default — unlock if still locked, then root if not rooted yet
#   status  read-only: print device state
#   unlock  stage-6 AVB lock write + reboot/factory-reset + verify
#   root    fastboot flash Magisk-patched init_boot + Magisk setup + verify
#
set -euo pipefail
cd "$(dirname "$0")"

DIST="$PWD/dist"
ADB="${ADB:-adb}"
FASTBOOT="${FASTBOOT:-fastboot}"
VARIANT="31.1"
SERIAL="${ANDROID_SERIAL:-}"
NET=""
CMD="auto"

usage() { sed -n '2,13p' "$0"; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --net) NET="${2:?}"; shift 2 ;;
    --serial|-s) SERIAL="${2:?}"; shift 2 ;;
    --variant) VARIANT="${2:?}"; shift 2 ;;
    status|unlock|root|auto) CMD="$1"; shift ;;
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
      # rc > 128 is a read timeout; 1 means EOF (treat as Enter)
      [ "$rc" -le 128 ] && return 0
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

unlock_cmd() {
  check_build
  local locked; locked="$(prop ro.boot.flash.locked)"
  if [ "$locked" = "0" ]; then
    say "Already unlocked (ro.boot.flash.locked=0) — skipping unlock."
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

root_cmd() {
  check_build
  [ "$(prop ro.boot.flash.locked)" = "0" ] || die "device is not unlocked yet — run the unlock step first"
  if adb_ shell 'su -c id 2>/dev/null || /debug_ramdisk/su -c id 2>/dev/null' 2>/dev/null | grep -q 'uid=0'; then
    say "Root already present — skipping root."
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

case "$CMD" in
  status) status_cmd ;;
  unlock) unlock_cmd ;;
  root)   root_cmd ;;
  auto)
    status_cmd >/dev/null 2>&1 || true
    if [ "$(prop ro.boot.flash.locked)" = "1" ]; then unlock_cmd; fi
    root_cmd
    ;;
esac