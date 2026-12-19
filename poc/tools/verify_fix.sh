#!/usr/bin/env bash
# Re-verify that the stage-3 "wrong base" fix is present in the source and in
# the built library/APK that was run on the device (see FIX_VERIFICATION.md).
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

FAIL=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAIL=1; }

EXPECT_LIB="83f9042d066a1ab70248e3a32a27261989c526079baccf530e5be37496653f51"
EXPECT_APK="93ec3d718fb8dad21f70e950f7070c8e9c941e3a1ad79af79501ea503cecdbcc"

# 1. Source fix present: gadget addresses derive from the leaked daemon base.
if grep -q 'const uint32_t daemon_base = static_cast<uint32_t>(pie_est);' src/ssm_client.cpp; then
  pass "source uses daemon_base = pie_est"
else
  fail "source does not contain 'daemon_base = pie_est'"
fi

# 2. The old app-local pattern (bare `base + kOffRop...`) must be gone.
if grep -nE '(^|[^_[:alnum:]])base \+ kOffRop' src/ssm_client.cpp >/dev/null; then
  fail "source still has a bare 'base + kOffRop*' gadget expression"
else
  pass "no bare 'base + kOffRop*' gadget expression remains"
fi

# 3. Rebuilt library and APK match the artifacts that were run.
got_lib=$(sha256sum build/libssmpoc-rop.so | awk '{print $1}')
got_apk=$(sha256sum build/ssmpoc-rop-sdk34.apk | awk '{print $1}')
[ "$got_lib" = "$EXPECT_LIB" ] && pass "libssmpoc-rop.so sha256 matches" \
                                || fail "libssmpoc-rop.so sha256 mismatch ($got_lib)"
[ "$got_apk" = "$EXPECT_APK" ] && pass "ssmpoc-rop-sdk34.apk sha256 matches" \
                                || fail "ssmpoc-rop-sdk34.apk sha256 mismatch ($got_apk)"

# 4. APK's embedded libf01poc.so is the rebuilt library (not a stale copy).
emb=$(python3 - <<'PY'
import zipfile, hashlib
z = zipfile.ZipFile('build/ssmpoc-rop-sdk34.apk')
print(hashlib.sha256(z.read('lib/armeabi-v7a/libf01poc.so')).hexdigest())
PY
)
[ "$emb" = "$EXPECT_LIB" ] && pass "APK embedded lib == build/libssmpoc-rop.so" \
                           || fail "APK embedded lib differs ($emb)"

# 5. Built library carries the new log format that prints both bases.
#    (Use grep -c, not grep -q: with pipefail, an early-exiting grep -q makes
#    strings die on SIGPIPE and turns the pipeline into a false failure.)
if [ "$(strings -a build/libssmpoc-rop.so | grep -c 'SSM_ROP_PAYLOAD daemon_base=0x%08x app_base=0x%08x')" -gt 0 ]; then
  pass "libssmpoc-rop.so contains new 'daemon_base=... app_base=...' log format"
else
  fail "libssmpoc-rop.so lacks the new log format"
fi

# 6. Signed APK still verifies.
if command -v apksigner >/dev/null 2>&1 && apksigner verify --print-certs build/ssmpoc-rop-sdk34.apk >/dev/null 2>&1; then
  pass "apksigner verify OK"
else
  echo "SKIP  apksigner not available or verify failed"
  [ "$(command -v apksigner >/dev/null 2>&1; echo $?)" = 0 ] && FAIL=1 || true
fi

echo
if [ "$FAIL" = 0 ]; then echo "RESULT: ALL CHECKS PASS"; else echo "RESULT: FAILURES PRESENT"; fi
exit "$FAIL"