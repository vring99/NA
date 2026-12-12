#pragma once
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <string>
#include <unistd.h>

namespace nativeprofile {
/** Install-scoped names generated once by customize.sh and stored outside the module tree. */
struct InstallNames {
    bool valid = false;
    std::string install_id;
    std::string generation;
    std::string cpu_module;
    std::string cpu_control;
    std::string cpu_data_prefix;
    std::string namespace_module;
    std::string namespace_device;

    /** Absolute control node path consumed by the CPU publisher. */
    std::string cpu_control_path() const { return "/proc/" + cpu_control; }
    /** Absolute character-device path consumed by the optional namespace verifier. */
    std::string namespace_device_path() const { return "/dev/" + namespace_device; }
};

/** Accept exactly the shapes customize.sh generates; never reinterpret a corrupt line. */
inline bool valid_identity_name(const std::string &value, size_t length) {
    if (value.size() != length || value.empty()) return false;
    const char first = value[0];
    if (!((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9'))) return false;
    for (const char c : value)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) return false;
    return true;
}

/** Read a small regular file without following symlinks; empty means unavailable. */
inline std::string read_identity_file(const char *path) {
    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return {};
    std::string text;
    char buffer[2048];
    for (;;) {
        const ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count < 0) { text.clear(); break; }
        if (count == 0) break;
        if (text.size() + static_cast<size_t>(count) > 8192) { text.clear(); break; }
        text.append(buffer, static_cast<size_t>(count));
    }
    close(fd);
    return text;
}

/** Parse and validate names.env; a single malformed, duplicate or missing field invalidates all. */
inline InstallNames parse_install_names(const std::string &text) {
    InstallNames names;
    unsigned int format_count = 0, id_count = 0, generation_count = 0, module_count = 0;
    unsigned int control_count = 0, prefix_count = 0, ns_module_count = 0, ns_device_count = 0;
    size_t position = 0;
    while (position < text.size()) {
        const auto next = text.find('\n', position);
        const auto line = text.substr(position, next == std::string::npos ? next : next - position);
        position = next == std::string::npos ? text.size() : next + 1;
        if (line.empty()) continue;
        const auto equals = line.find('=');
        if (equals == std::string::npos || equals == 0 || equals + 1 >= line.size()) return InstallNames{};
        const auto key = line.substr(0, equals);
        const auto value = line.substr(equals + 1);
        if (value.find('=') != std::string::npos) return InstallNames{};
        if (key == "format") { if (format_count++ || value != "nativeprofile-identity-v1") return InstallNames{}; }
        else if (key == "install_id") {
            if (id_count++ || value.size() != 32) return InstallNames{};
            for (const char c : value) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return InstallNames{};
            names.install_id = value;
        } else if (key == "generation") {
            if (generation_count++ || value.size() < 3 || value.size() > 64) return InstallNames{};
            for (const char c : value) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == '-')) return InstallNames{};
            names.generation = value;
        } else if (key == "cpu_module") {
            if (module_count++ || !valid_identity_name(value, 15)) return InstallNames{};
            names.cpu_module = value;
        } else if (key == "cpu_control") {
            if (control_count++ || value.size() != 19 || value.compare(15, 4, "_ctl")) return InstallNames{};
            if (!valid_identity_name(value.substr(0, 15), 15)) return InstallNames{};
            names.cpu_control = value;
        } else if (key == "cpu_data_prefix") {
            if (prefix_count++ || !valid_identity_name(value, 10)) return InstallNames{};
            names.cpu_data_prefix = value;
        } else if (key == "namespace_module") {
            if (ns_module_count++ || !valid_identity_name(value, 21)) return InstallNames{};
            names.namespace_module = value;
        } else if (key == "namespace_device") {
            if (ns_device_count++ || !valid_identity_name(value, 21)) return InstallNames{};
            names.namespace_device = value;
        } else return InstallNames{};
    }
    if (format_count != 1 || id_count != 1 || generation_count != 1 || module_count != 1 ||
        control_count != 1 || prefix_count != 1 || ns_module_count != 1 || ns_device_count != 1) return InstallNames{};
    if (names.namespace_device != names.namespace_module) return InstallNames{};
    names.valid = true;
    return names;
}

/** Load the mapping once per process; no authorization decision is cached here, only public names. */
inline const InstallNames &install_names() {
    static InstallNames cached;
    static std::once_flag once;
    std::call_once(once, [] {
        cached = parse_install_names(read_identity_file("/data/nativeprofile-state/identity/names.env"));
    });
    return cached;
}
} // namespace nativeprofile
