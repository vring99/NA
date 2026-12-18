#pragma once
#include "file-view.hpp"
#include "profile.hpp"
#include <vector>

namespace nativeprofile::file_view {
/** Describe either configured bytes or an explicit read denial for one existing sysfs inode. */
struct SysfsIdentity { const char *path; std::string value; bool deny_read = false; };

/** Map configured SoC text only after explicit SYS opt-in, leaving original sysfs files untouched while disabled. */
inline std::vector<SysfsIdentity> sysfs_identity(const Profile &profile) {
    std::vector<SysfsIdentity> result;
    if (!profile.sys_enabled) return result;
    for (const auto &property : profile.properties)
        if (property.first == "ro.soc.manufacturer" && !property.second.empty()) {
            if (!profile.cpu_sysfs_absent_paths.count("/sys/devices/soc0/family"))
                result.push_back({"/sys/devices/soc0/family", property.second + "\n"});
            break;
        }
    return result;
}

/** Add only existing regular sysfs targets before entering the application's namespace; fail the transaction on other errors. */
inline int add_sysfs_identity(Session &session, const Profile &profile) {
    int added = 0;
    for (const auto &entry : sysfs_identity(profile)) {
        const int original = open(entry.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (original < 0) { if (errno == ENOENT) continue; return -1; }
        struct stat info{};
        const bool ok = fstat(original, &info) == 0 && S_ISREG(info.st_mode) &&
            (entry.deny_read ? session.deny_read(original) : session.add_bytes(original, entry.value));
        const int error = errno;
        close(original);
        if (!ok) { errno = error; return -1; }
        ++added;
    }
    return added;
}
} // namespace nativeprofile::file_view
