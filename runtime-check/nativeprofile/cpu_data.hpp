#pragma once
#include <string>

namespace nativeprofile {
/** Reject empty, oversized, binary, or incomplete CPU data before any app namespace change. */
inline bool valid_cpu_data(const std::string &bytes) {
    return bytes.size() >= 128 && bytes.size() <= 65536 && bytes.find('\0') == std::string::npos &&
        bytes.find("processor\t: 0") != std::string::npos && bytes.find("CPU architecture: 8") != std::string::npos &&
        bytes.find("CPU implementer\t: 0x") != std::string::npos && bytes.find("Hardware\t:") != std::string::npos;
}
} // namespace nativeprofile
