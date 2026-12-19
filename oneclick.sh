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

usage() { sed -n '2,14p' "$0"; exit 1; }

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
ask() { printf '%s' "$1"; read -r _ || true; }

command -v "$ADB" >/dev/null 2>&1 || die "adb not found — install Android platform-tools"
[ -d "$DIST" ] || die "dist/ not found next to $0"

if [ -n "$NET" ]; then
  "$ADB" connect "$NET" >/dev/null 2>&1 || true
  SERIAL="${SERIAL:-$NET}"
fi
if [ -z "$SERIAL" ]; then
  SERIAL=$("$ADB" devices | awk 'NR>1 && $2=="device" {print $1; exit}')
fi
[ -n "$SERIAL" ] || die "no adb device found — connect USB, or use --net IP:5555 (phone debugging)"

adb_()  { "$ADB" -s "$SERIAL" "$@"; }
prop()  { adb_ shell getprop "$1" 2>/dev/null | tr -d '\r' || true; }
dev_state() { "$ADB" devices 2>/dev/null | awk -v s="$SERIAL" '$1==s {print $2; exit}' || true; }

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

# Wait until adb reports 'device' and boot_completed=1 (or timeout).
# Handles the post-reset 'unauthorized' state by prompting for the RSA dialog.
wait_boot() {
  local timeout="${1:-600}" start; start=$(date +%s)
  local warned=0
  while [ $(( $(date +%s) - start )) -lt "$timeout" ]; do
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

  say "1/3  Installing stage-6 WRITE_LOCK_STATE payload…"
  "$ADB" -s "$SERIAL" install -r "$DIST/ssmpoc-teewrite-sdk34.apk" >/dev/null
  adb_ shell am force-stop com.ssmpoc.teewrite >/dev/null 2>&1 || true
  adb_ logcat -c
  adb_ shell am start -n com.ssmpoc.teewrite/com.f01.poc.MainActivity >/dev/null
  wait_logcat 'SSM_RESULT stage=6' 90 || die "stage-6 run did not report (check: adb logcat -s SSMPOC:I)"
  adb_ logcat -d -s SSMPOC:I | grep 'SSM_RESULT stage=6' | tail -1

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
  ask "Press Enter to reboot the device… "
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
  command -v "$FASTBOOT" >/dev/null 2>&1 || die "fastboot not found — install Android platform-tools"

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
  say "Waiting for Android to boot…"
  wait_boot 300 || die "device did not boot after flash"

  say "3/3  Installing the Magisk app…"
  "$ADB" -s "$SERIAL" install -r "$DIST/Magisk-v31.1.apk" >/dev/null || true
  say ""
  say "On the TV: open the Magisk app, accept the superuser prompt for Shell,"
  say "and finish its 'additional setup' (it may ask for a reboot)."
  ask "Press Enter after Magisk setup is complete… "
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