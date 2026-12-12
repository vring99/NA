#pragma once
#include <string>

namespace nativeprofile {
/** Validate bounded ARM64 CPU text without requiring the optional legacy Hardware line or rewriting captured bytes. */
inline bool valid_cpu_data(const std::string &bytes) {
    return bytes.size() >= 128 && bytes.size() <= 65536 && bytes.find('\0') == std::string::npos &&
        bytes.find("processor\t: 0") != std::string::npos && bytes.find("CPU architecture: 8") != std::string::npos &&
        bytes.find("CPU implementer\t: 0x") != std::string::npos;
}
} // namespace nativeprofile
