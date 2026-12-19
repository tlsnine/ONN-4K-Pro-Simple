# Native teardown fix and visual confirmation — verification note

Offline build only. No device was contacted while producing or verifying these
artifacts.

## 1. Problem

After the stage-3 ROP call returned, the native PoC crashed with
`SIGSEGV` inside `android::RefBase::decStrong` at `ssm_run+0x1268` — the
implicit `~sp<ISystemControl>()` destructor of the service handle.

`vendor.amlogic.hardware.systemcontrol@1.1::ISystemControl` is a
locally-declared stand-in (derived from `android::RefBase`) that only exists to
carry the `getService` mangled name. The object returned by the shipped
`libsysctl_v11.so` is a real `BpHwSystemControl`; destroying the stand-in
`sp<T>` calls `m_ptr->decStrong(this)` with a `this` pointer / object layout
that does not match, which faults inside the JNI call. Because the crash
happened in native code around `runPoc()` return, the Activity never got the
report and could not render a result.

## 2. Fix (`src/ssm_client.cpp`)

Every `sp<...>` obtained from `getService` is immediately emptied with
`release()` (declared in `poc_f01/aosp_include/utils/StrongPointer.h`:
returns `m_ptr` and sets `m_ptr = nullptr` without `decStrong`):

* initial handle:
  `sp<...> svc_sp = getService(...); auto* svc_raw = svc_sp.release();`
  — `svc_raw` is used for the null check, `SSM_SERVICE` handle log and
  `resolve_hal(...)`;
* stage-3 reconnect loop: a fresh local `svc2_sp` per iteration, immediately
  `auto* cand_raw = svc2_sp.release();`, `cand_raw` used for the null check and
  `resolve_hal(...)`; the loop no longer holds a persistent `sp` across
  iterations (a move/assignment onto a non-null `sp` would `decStrong` the old
  pointer);
* stage-2 reconnect loop: same pattern.

The one strong reference per handle is intentionally leaked for the lifetime of
this short-lived app process; that keeps the proxy object alive for the
subsequent HIDL calls. No other `sp<>` objects exist in `ssm_client.cpp`.

## 3. Static verification

`tools/verify.sh` (recorded in `evidence/build_verification.txt`) computes the
`decStrong` PLT stub from `.rel.plt` and greps every `bl` to it:

| Build | `libssmpoc-rop.so` sha256 | `decStrong` call sites |
|---|---|---|
| pre-fix (old APK) | `83f9042d066a1ab70248e3a32a27261989c526079baccf530e5be37496653f51` | 4 — `0x355c`, `0x3c78`, `0x3c9c`, `0x47e4` |
| post-fix | `f57ae5e6e595ed5327fcc7280a571354dc2c6d6e918044c362dcf2e194b0b32a` | 3 — `0x35e8`, `0x3c24`, `0x476c` |

All three remaining sites are null-guarded after `release()`:

* `release()` compiles to load + zero-store of the `sp` slot:
  `ldr rX,[sp,#836]; str 0,[sp,#836]` for the initial `svc_sp` (0x2bc4–0x2bcc)
  and `ldr rX,[sp,#96]; str 0,[sp,#96]` for the loop `svc2_sp`
  (0x3520–0x3528).
* The inline destructor checks read the same slots (`ldr r0,[sp,#836]` at
  0x3c14 / `ldr r0,[sp,#96]` at 0x35d8) and branch past `decStrong` because
  the values are 0.
* The third site is inside the out-of-line `sp<ISystemControl>::~sp()` at
  0x4750 (used by exception-unwind cleanup); it also sees the zeroed slots.

Normal-path behavior is unchanged: the raw handle is still used for
`resolve_hal`, `sysSSMReadNTypes`, `sysSSMWriteNTypes`, `writeSysfsBin` and
`readSysfs`.

## 4. Visual confirmation APK

* Source: `apk/visual/java/com/f01/poc/MainActivity.java` — same FQN
  `com.f01.poc.MainActivity` (so the existing JNI symbol
  `Java_com_f01_poc_MainActivity_runPoc` and `libf01poc.so` are unchanged).
* Dex: `javac -source 8 -target 8 -bootclasspath <android-34/android.jar>`
  followed by `D8 8.9.35 --release --min-api 30`; separate from the reused
  F-01 `classes.dex`. Output `build/apk_visual/dex/classes.dex` (4368 B,
  sha256 `12f2e5cf2ae59e313576aea4f39dc1429e48bae4895a3b3464bd38749a04c657`).
* APK: `build/ssmpoc-visual-sdk34.apk`, package `com.ssmpoc.visual`, minSdk 30,
  targetSdk 34, zero permissions, exported launcher
  `com.f01.poc.MainActivity`; same 11 native libs as the other variants, with
  `lib/armeabi-v7a/libf01poc.so` = `build/libssmpoc-rop.so` (stage 3 + teardown
  fix), zipaligned and apksigner v3 signed.
* UI: full-screen black background, single centred TextView, 54sp white,
  `FLAG_KEEP_SCREEN_ON` + `FLAG_FULLSCREEN`; initial text
  `SSM ROP PoC\nrunning...`. A background thread calls `runPoc()` (blocks up to
  ~30 s) and posts the result via `runOnUiThread`; `Log.i("F01POC", report)` is
  still emitted.
  * success (report contains `SSM_ROP_MARKER` AND `ok=1` AND `ROP_PROOF_OK`):
    bright green 54sp `FIX APPLIED SUCCESSFULLY` / `ROP_PROOF_OK` /
    `(SSM_ROP_MARKER ok=1)`;
  * otherwise: red 14sp `FAILED` plus the last 1500 characters of the report.
* Offline checks (`evidence/build_verification.txt`): `apksigner verify`
  passes; `aapt2 dump badging` shows package `com.ssmpoc.visual`, sdk 30 /
  target 34, activity `com.f01.poc.MainActivity`, no `uses-permission`;
  `unzip -l` shows `classes.dex` (4368) + the native libs; embedded
  `classes.dex` matches `build/apk_visual/dex/classes.dex`; embedded
  `libf01poc.so` matches `build/libssmpoc-rop.so`; dex strings include
  `FIX APPLIED SUCCESSFULLY`, `ROP_PROOF_OK`, `SSM_ROP_MARKER`, `FAILED`,
  `SSM ROP PoC`.

## 5. Current artifact hashes (`build/SHA256SUMS`)

```
5a797cae5994a6c0d45f96d73830e8d0a581c4b77020f77f9bc0dd5ffe0157d6  build/ssmpoc-info-sdk34.apk
c32c56405ae20207d912637c4732cc154872f66b77b184f3d2d9fa08c5988b3c  build/ssmpoc-leak-sdk34.apk
58e13e29ecfcc3ba19db2d6ded91a721f015c72eee16b51957a351700cb03e4f  build/ssmpoc-overflow-canary-sdk34.apk
72c63a6ebe1775748719608f2d833584ebe9e307abd25b12dc83037abeab9301  build/ssmpoc-overflow-lr-sdk34.apk
df7abcc7ddf44c94469b099a89c2ef520eaff610dbb92f6d1dc6829b7041a7f2  build/ssmpoc-probe-sdk34.apk
f4398b338dcf63c2691f20ed90f2d0517343afffcc05fd9b2e1ae6be7b4ff5b2  build/ssmpoc-rop-sdk34.apk
1a1f9b4652ab9d6293f2f35f7bc77480fc7d4b080c2b93cca9a5634067f4c0c1  build/ssmpoc-tee-sdk34.apk
dd290183bbde69291cd5c11e54397d711437a472c22e56d65e65e5dcaf0d88f3  build/ssmpoc-teewrite-sdk34.apk
b173bfd015e9f5b7771febb36a2f617d3d8d2f32af487c1228767ef90b571d2f  build/ssmpoc-visual-sdk34.apk
437406a5913d5bce285ac9f07348438e7b16fb9a41fc61bb3c580af2731ab25c  build/libssmpoc-info.so
de2afae64c49b5dc2e486638fe07acfe2ce43ac13e4e6b8dc964e4bef7d9ade3  build/libssmpoc-leak.so
e13d6f8bf3f55ae4fb2bd2268c633c4e88b73a3bbd9599952fe021e3c403f6f8  build/libssmpoc-overflow-canary.so
5cd2f6d2f459f0001618c9badf52bb6bd366ad8b04ea8e3f52d0a977b3592931  build/libssmpoc-overflow-lr.so
fb03a46f9a264d6c71e087fea9b5ee6d79d3607e651989518e4d2f772b3a70ae  build/libssmpoc-probe.so
a905d338225eca4743b859eb2b66815e5d042c86bf47e3accecfcb382fdb13d8  build/libssmpoc-rop.so
f32ef68965d3c6a10c1d7d291cc1d83b6c046db19be814e4d87fcc6894aa53eb  build/libssmpoc-tee.so
071a7d53cabf94cda5e1dc43e26b3d46215a8a977e255b5c8ac21d3951c2963a  build/libssmpoc-teewrite.so
```

These hashes are from the rebuild that added the stage-5 READ and stage-6
WRITE TEE variants; the teardown fix and visual-UI verification above carry
over unchanged.

## 6. Not verified

* No device execution after the fix: the visual Activity has not been launched
  and the teardown fix has not been exercised at runtime.
* Stage-3 ROP success still relies on the device-side behavior described in
  `RUNBOOK.md` §7 (system() spawn, marker creation, daemon crash/restart,
  readSysfs marker readback, 136-byte restore).