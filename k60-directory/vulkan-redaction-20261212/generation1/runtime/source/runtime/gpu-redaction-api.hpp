#pragma once
#include <cstdint>

namespace nativeprofile::gpu_redaction {
constexpr uint32_t runtime_protocol = 1;
struct RuntimeResult {
    uint32_t size = sizeof(RuntimeResult), protocol = runtime_protocol;
    int32_t status = 0;
    uint32_t resident = 0, imports = 0, observers = 0, protection_errors = 0;
};
using RuntimeInstall = int (*)(uint32_t, RuntimeResult *);
}
