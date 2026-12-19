// Host-side harness for the stage-5/6 payload builder (src/stage5_payload.h).
// Prints the 2536-byte payload as lowercase hex so tools/verify_stage5_payload.py
// can compare it with the analyst reference. Optional mode: read (default) or
// write (func=3 WRITE_LOCK_STATE).

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../src/stage5_payload.h"

int main(int argc, char** argv) {
    if (argc != 3 && argc != 4) {
        std::fprintf(stderr, "usage: %s <base-hex> <canary-hex> [read|write]\n", argv[0]);
        return 2;
    }
    const uint32_t base = static_cast<uint32_t>(std::strtoul(argv[1], nullptr, 16));
    const uint32_t canary = static_cast<uint32_t>(std::strtoul(argv[2], nullptr, 16));
    ssm_stage5::Stage5Mode mode = ssm_stage5::kModeReadLockState;
    if (argc == 4) {
        if (std::strcmp(argv[3], "write") == 0) {
            mode = ssm_stage5::kModeWriteLockState;
        } else if (std::strcmp(argv[3], "read") != 0) {
            std::fprintf(stderr, "unknown mode: %s\n", argv[3]);
            return 2;
        }
    }
    uint8_t out[ssm_stage5::kPayloadSize];
    if (!ssm_stage5::stage5_build_payload_mode(base, canary, mode, out)) {
        std::fprintf(stderr, "stage5_build_payload failed\n");
        return 1;
    }
    for (int i = 0; i < ssm_stage5::kPayloadSize; ++i) {
        std::printf("%02x", out[i]);
    }
    std::printf("\n");
    return 0;
}