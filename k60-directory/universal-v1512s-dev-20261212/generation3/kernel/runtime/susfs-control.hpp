#pragma once
#include "../susfs_control_protocol.h"
#include "install_names.hpp"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace nativeprofile::susfs_control {
/** Open and validate the installation channel before entering the restricted mount-worker domain. */
inline int open_channel() {
    const auto *names = install_names::current();
    if (!names) return -EKEYREJECTED;
    const auto path = names->device(install_names::DeviceSusfs);
    const int fd = open(path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -errno;
    struct stat device{};
    if (fstat(fd, &device) || !S_ISCHR(device.st_mode) || device.st_uid || device.st_gid ||
        (device.st_mode & 0077)) {
        close(fd);
        return -EPERM;
    }
    return fd;
}

/** Borrow one verified channel for an ioctl; the caller retains ownership and the kernel rechecks credentials. */
inline int call_channel(int fd, uint32_t operation, int pid = 0, unsigned uid = 0, uint64_t ticks = 0,
                        const std::string &target = {}, const std::string &source = {},
                        np_susfs_control *observed = nullptr) {
    static_assert(sizeof(np_susfs_control) == 600, "Control ABI must match ARM32 and ARM64 kernels");
    if (fd < 0) return fd;
    const auto *names = install_names::current();
    if (!names) return -EKEYREJECTED;
    if (target.size() >= 256 || source.size() >= 256) return -ENAMETOOLONG;
    std::string scope;
    if (!auth::unhex(names->install_id, scope) || scope.size() != 16) return -EINVAL;
    np_susfs_control request{};
    request.version = NP_SUSFS_CONTROL_VERSION;
    request.size = sizeof(request);
    request.operation = operation;
    request.error = 126;
    request.pid = pid;
    request.uid = uid;
    request.scheme = pid ? 3 : 0;
    request.start_ticks = ticks;
    memcpy(request.install_id, scope.data(), scope.size());
    memcpy(request.target, target.c_str(), target.size() + 1);
    memcpy(request.source, source.c_str(), source.size() + 1);
    auto expected = request;
    int result;
    do { result = ioctl(fd, NP_SUSFS_CONTROL_IOCTL, &request); } while (result < 0 && errno == EINTR);
    const int error = errno;
    if (result < 0) return -error;
    expected.error = 0;
    expected.live = request.live;
    expected.allocated = request.allocated;
    expected.readers = request.readers;
    expected.capabilities = NP_SUSFS_CAP_PROCESS_RULES | NP_SUSFS_CAP_INSTALL_SCOPE | NP_SUSFS_CAP_OWNER_REAP;
    if (memcmp(&request, &expected, sizeof(request))) return -EPROTO;
    if (observed) *observed = request;
    return 0;
}

/** Open a short-lived root channel for status and cleanup callers that do not transition domains. */
inline int call(uint32_t operation, int pid = 0, unsigned uid = 0, uint64_t ticks = 0,
                const std::string &target = {}, const std::string &source = {},
                np_susfs_control *observed = nullptr) {
    const int fd = open_channel();
    if (fd < 0) return fd;
    const int result = call_channel(fd, operation, pid, uid, ticks, target, source, observed);
    close(fd);
    return result;
}

/** Register an owner-bound lease; the kernel validates the actual PID object and creation tick. */
inline int add_process(int pid, unsigned uid, uint64_t ticks, const std::string &target, const std::string &source) {
    return call(NP_SUSFS_CONTROL_ADD, pid, uid, ticks, target, source);
}

/** Retire only the current installation; ordinary rules and other installation scopes remain intact. */
inline int clear_install() { return call(NP_SUSFS_CONTROL_CLEAR_INSTALL); }

/** Read actual rule and retained-reference counts through the same authorization checks as mutations. */
inline int query(np_susfs_control &state) { return call(NP_SUSFS_CONTROL_QUERY, 0, 0, 0, {}, {}, &state); }
} // namespace nativeprofile::susfs_control

