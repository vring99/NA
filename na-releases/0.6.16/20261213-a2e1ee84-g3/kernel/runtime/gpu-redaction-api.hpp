#pragma once
#include <cstddef>
#include <cstdint>

namespace nativeprofile::gpu_redaction {
constexpr uint32_t runtime_protocol = 3;
struct RuntimeMetadata {
    uint32_t size = sizeof(RuntimeMetadata);
    char vendor[256]{}, renderer[256]{}, version[256]{}, shading_language_version[256]{};
};
struct RuntimeResult {
    uint32_t size = sizeof(RuntimeResult), protocol = runtime_protocol;
    int32_t status = 0;
    uint32_t resident = 0, imports = 0, observers = 0, protection_errors = 0;
    uint32_t device_metadata = 0;
};

/** Bound each incoming string and reject control bytes before copying data into a callback owner's lifetime. */
template<std::size_t N> inline bool valid_metadata_text(const char (&text)[N]) {
    for (std::size_t i = 0; i < N; ++i) {
        const auto byte = static_cast<unsigned char>(text[i]);
        if (!byte) return true;
        if (byte < 0x20 || byte == 0x7f) return false;
    }
    return false;
}

/** Require this exact public metadata ABI; empty strings retain the ordinary privacy fallback. */
inline bool valid_metadata(const RuntimeMetadata &metadata) {
    return metadata.size == sizeof(RuntimeMetadata) && valid_metadata_text(metadata.vendor) &&
        valid_metadata_text(metadata.renderer) && valid_metadata_text(metadata.version) &&
        valid_metadata_text(metadata.shading_language_version);
}
using RuntimeInstall = int (*)(uint32_t, int, const RuntimeMetadata *, RuntimeResult *);
}
