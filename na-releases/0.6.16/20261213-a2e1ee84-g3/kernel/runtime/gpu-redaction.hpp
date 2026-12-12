#pragma once
#include <atomic>
#include "gpu-string-policy.hpp"
#include "gpu-redaction-api.hpp"

namespace nativeprofile::gpu_redaction {
using GetString = const unsigned char *(*)(unsigned int);
inline std::atomic<bool> requested{false};
inline std::atomic<unsigned> identity_reads{0};
inline RuntimeMetadata captured_metadata{};

/** Copy bounded selected-profile strings before install publishes callbacks; retain no caller-owned pointer. */
inline bool configure_metadata(const RuntimeMetadata &metadata) {
    if (!valid_metadata(metadata)) return false;
    captured_metadata = metadata;
    return true;
}

/** Return explicit captured identity strings or usable empty strings in valid GLES contexts.
 *  Recorded version strings apply only to a matching genuine API version; provider errors and capabilities remain real. */
inline const unsigned char *metadata(unsigned int name, const unsigned char *value) {
    if (!value || !requested.load(std::memory_order_acquire)) return value;
    if (name == 0x1f00 || name == 0x1f01 || name == 0x1f02 || name == 0x8b8c) {
        identity_reads.fetch_add(1, std::memory_order_relaxed);
        if (name == 0x1f00) return reinterpret_cast<const unsigned char *>(captured_metadata.vendor);
        if (name == 0x1f01) return reinterpret_cast<const unsigned char *>(captured_metadata.renderer);
        const bool shader = name == 0x8b8c;
        const auto *actual = strings::api_version(value, shader);
        const char *captured = shader ? captured_metadata.shading_language_version : captured_metadata.version;
        const auto *recorded = strings::api_version(reinterpret_cast<const unsigned char *>(captured), shader);
        if (*captured && *actual && !std::strcmp(reinterpret_cast<const char *>(actual), reinterpret_cast<const char *>(recorded)))
            return reinterpret_cast<const unsigned char *>(captured);
        return actual;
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
