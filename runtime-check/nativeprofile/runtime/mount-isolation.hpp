#pragma once
#include <array>
#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <linux/stat.h>
#include <string>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace nativeprofile::mount_isolation {
enum class Mode { legacy, cpu_sysfs };

/** Retain preflighted mount descriptors until propagation changes finish, including every failure return. */
class MountDescriptors {
    std::array<int, 3> descriptors_{{-1, -1, -1}};
public:
    MountDescriptors() = default;
    MountDescriptors(const MountDescriptors &) = delete;
    MountDescriptors &operator=(const MountDescriptors &) = delete;
    /** Close only this preflight's descriptors while retaining the syscall error for the caller. */
    ~MountDescriptors() {
        const int saved = errno;
        for (int fd : descriptors_) if (fd >= 0) close(fd);
        errno = saved;
    }
    /** Return one owned descriptor slot; indices are the fixed root/dev/sys preflight order. */
    int &operator[](size_t index) { return descriptors_[index]; }
};

/** Require a real directory and an available mount ID; unsupported metadata remains an explicit failure. */
inline bool directory_mount_id(int fd, uint64_t &identity) {
#if defined(SYS_statx) && defined(STATX_MNT_ID)
    struct statx info{};
    if (syscall(SYS_statx, fd, "", AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW,
                STATX_TYPE | STATX_MNT_ID, &info)) return false;
    if ((info.stx_mask & (STATX_TYPE | STATX_MNT_ID)) != (STATX_TYPE | STATX_MNT_ID)) {
        errno = EOPNOTSUPP;
        return false;
    }
    if (!S_ISDIR(info.stx_mode)) { errno = ENOTDIR; return false; }
    identity = info.stx_mnt_id;
    return true;
#else
    (void)fd; (void)identity;
    errno = EOPNOTSUPP;
    return false;
#endif
}

/** Block outward CPU mount propagation while retaining inherited master relationships on both parents.
 *  The optional root is for isolated filesystem fixtures; production uses /dev and /sys.
 *  A preflight failure changes nothing. A later mount failure is reported without a global fallback. */
inline bool privatize_cpu_parents(const std::string &root = {}) {
    MountDescriptors descriptors;
    const std::array<std::string, 3> paths{{root.empty() ? "/" : root, root + "/dev", root + "/sys"}};
    std::array<uint64_t, 3> identities{};
    for (size_t index = 0; index < paths.size(); ++index) {
        descriptors[index] = open(paths[index].c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (descriptors[index] < 0 || !directory_mount_id(descriptors[index], identities[index])) return false;
    }
    // Dedicated parent mounts keep propagation changes inside the staging and publication scope.
    if (identities[1] == identities[0] || identities[2] == identities[0]) { errno = EXDEV; return false; }
    for (size_t index = 1; index < paths.size(); ++index) {
        const auto pinned_path = "/proc/self/fd/" + std::to_string(descriptors[index]);
        if (mount(nullptr, pinned_path.c_str(), nullptr, MS_REC | MS_SLAVE, nullptr)) return false;
    }
    return true;
}
} // namespace nativeprofile::mount_isolation
