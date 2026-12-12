#pragma once
#include <atomic>
#include "gpu-string-policy.hpp"

namespace nativeprofile::gpu_redaction {
using GetString = const unsigned char *(*)(unsigned int);
inline std::atomic<bool> requested{false};
inline std::atomic<unsigned> identity_reads{0};

/** Keep valid-context string objects usable by GLES clients while withholding vendor and model identity.
 *  Preserve genuine API versions, provider errors, null results, extensions and rendering capabilities. */
inline const unsigned char *metadata(unsigned int name, const unsigned char *value) {
    if (!value || !requested.load(std::memory_order_acquire)) return value;
    if (name == 0x1f00 || name == 0x1f01 || name == 0x1f02 || name == 0x8b8c) {
        identity_reads.fetch_add(1, std::memory_order_relaxed);
        if (name == 0x1f02 || name == 0x8b8c) return strings::api_version(value, name == 0x8b8c);
        return strings::blank;
    }
    return value;
}
}

#include "gpu-redaction-hooks.hpp"

namespace nativeprofile::gpu_redaction {
struct Result {
    int status = 0;
    bool resident = false;
    unsigned imports = 0;
    unsigned observers = 0;
    unsigned protection_errors = 0;
};

/** Install an explicit per-target metadata policy after specialization.
 *  Any published callback requires its owning image to stay loaded until process exit.
 *  Call once before application threads start; disabling takes effect in a new process. */
inline Result install(bool enabled) {
    Result result;
    if (!enabled) return result;
    requested.store(true, std::memory_order_release);
    native::install();
    result.imports = native::patched.load(std::memory_order_acquire);
    result.observers = native::observers.load(std::memory_order_acquire);
    result.protection_errors = native::protection_errors.load(std::memory_order_acquire);
    result.resident = result.imports != 0 || result.observers != 0;
    result.status = result.resident ? (result.protection_errors ? -2 : 1) : -1;
    if (!result.resident) requested.store(false, std::memory_order_release);
    return result;
}
}
