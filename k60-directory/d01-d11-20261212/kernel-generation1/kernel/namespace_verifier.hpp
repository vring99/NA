#pragma once
#include "namespace_verifier_protocol.h"
#include <cstdint>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace nativeprofile::namespace_verifier {
/** Attempt an optional fresh kernel verification; false requires the original userspace check.
 *  device_path is install-scoped; the protocol constant is only a compatibility default for probes. */
inline bool exclusive(int namespace_fd, uint64_t inode, int pid, uint32_t uid, uint64_t start_ticks,
                      const std::string &device_path = NA_NAMESPACE_DEVICE) {
    if (namespace_fd < 0 || !inode || pid <= 0 || uid < 10000 || !start_ticks || device_path.empty()) return false;
    const int saved_errno = errno;
    const int fd = open(device_path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    bool accepted = false;
    if (fd >= 0) {
        struct stat device{};
        if (!fstat(fd, &device) && S_ISCHR(device.st_mode) && !device.st_uid && !device.st_gid && !(device.st_mode & 0077)) {
            na_namespace_request request{NA_NAMESPACE_VERSION, pid, uid, namespace_fd, start_ticks, inode, 0, 0};
            auto expected = request;
            expected.exclusive = 1;
            accepted = !ioctl(fd, NA_NAMESPACE_CHECK, &request) && !memcmp(&request, &expected, sizeof(request));
        }
        close(fd);
    }
    errno = saved_errno;
    return accepted;
}
}
