#pragma once
#include "cpu_provider_protocol.h"
#include "cpu_data.hpp"
#include <cstdint>
#include <cstdio>
#include <string>
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>

namespace nativeprofile {
/** Accept only the provider's fixed-length lowercase hex basename, never a supplied path or embedded NUL. */
inline bool valid_cpu_node_name(const char *name, size_t length) {
    if (length != NA_CPU_NODE_HEX_LENGTH) return false;
    for (size_t i = 0; i < length; ++i)
        if (!((name[i] >= '0' && name[i] <= '9') || (name[i] >= 'a' && name[i] <= 'f'))) return false;
    return true;
}

/** Discover the current control through Root-only kernel metadata; no mutable local path cache is used. */
inline std::string cpu_provider_control_path(const std::string &module_name = "na_cpu_provider") {
    if (module_name.empty() || module_name.size() > 63) { errno = EINVAL; return {}; }
    for (const char c : module_name)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) { errno = EINVAL; return {}; }
    const auto discovery = "/sys/module/" + module_name + "/parameters/control_name";
    const int source = open(discovery.c_str(), O_RDONLY | O_CLOEXEC);
    if (source < 0) return {};
    char name[NA_CPU_NODE_HEX_LENGTH + 2]{};
    size_t used = 0;
    ssize_t count = 0;
    while (used < sizeof(name)) {
        count = read(source, name + used, sizeof(name) - used);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        used += static_cast<size_t>(count);
    }
    const int error = errno;
    close(source);
    if (count < 0) { errno = error; return {}; }
    if (used != NA_CPU_NODE_HEX_LENGTH + 1 || name[NA_CPU_NODE_HEX_LENGTH] != '\n' ||
        !valid_cpu_node_name(name, NA_CPU_NODE_HEX_LENGTH)) { errno = EPROTO; return {}; }
    return "/proc/" + std::string(name, NA_CPU_NODE_HEX_LENGTH);
}

/** Publish one app-owned CPU snapshot through the provider control node.
 *  The owner identity (pid, uid, creation tick) is sent with the bytes so the kernel can
 *  reject a recycled PID or a different credential set. Receipt IDs are generations, not live-slot indices;
 *  returns only the validated receipt's actual proc path, or empty on refusal. */
inline std::string cpu_provider_publish(int pid, unsigned uid, uint64_t start_ticks, const std::string &bytes,
                                        const std::string &module_name = "na_cpu_provider",
                                        const std::string &data_prefix = NA_CPU_DATA_PREFIX) {
    if (pid <= 1 || !start_ticks || uid < 10000 || !valid_cpu_data(bytes)) { errno = EINVAL; return {}; }
    if (data_prefix.empty() || data_prefix.size() >= 32 || data_prefix.front() < 'a' || data_prefix.front() > 'z') {
        errno = EINVAL; return {};
    }
    for (const char c : data_prefix)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) { errno = EINVAL; return {}; }
    const auto path = cpu_provider_control_path(module_name);
    if (path.empty()) return {};
    const int control = open(path.c_str(), O_RDWR | O_CLOEXEC);
    if (control < 0) return {};
    const na_cpu_publish header{NA_CPU_MAGIC, NA_CPU_VERSION, static_cast<na_cpu_u32>(uid),
                                static_cast<na_cpu_u32>(bytes.size()), static_cast<na_cpu_u32>(pid), 0, start_ticks};
    std::string packet(reinterpret_cast<const char *>(&header), sizeof(header));
    packet.append(bytes);
    size_t offset = 0;
    bool written = true;
    while (offset < packet.size()) {
        const ssize_t count = write(control, packet.data() + offset, packet.size() - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { written = false; break; }
        offset += static_cast<size_t>(count);
    }
    na_cpu_ack reply{};
    std::string published;
    if (written) {
        ssize_t count;
        do { count = read(control, &reply, sizeof(reply)); } while (count < 0 && errno == EINTR);
        if (count == static_cast<ssize_t>(sizeof(reply)) && reply.magic == NA_CPU_MAGIC &&
            reply.version == NA_CPU_VERSION && reply.uid == uid && reply.id &&
            valid_cpu_node_name(reply.name, sizeof(reply.name))) published = "/proc/" + data_prefix + std::string(reply.name, sizeof(reply.name));
        else if (count >= 0) errno = EPROTO;
    }
    const int error = errno;
    close(control);
    errno = error;
    return published;
}
} // namespace nativeprofile
