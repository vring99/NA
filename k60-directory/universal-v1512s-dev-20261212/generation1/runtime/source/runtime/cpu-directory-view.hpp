#pragma once
#include "profile.hpp"
#include "../cpu-directory/client.hpp"

namespace nativeprofile {
/** Translate selected CPU records and explicitly missing leaves into one bounded owner-bound kernel snapshot. */
inline bool prepare_cpu_directory(cpu_directory::Snapshot &snapshot, const Profile &profile,
                                  const std::string &device) {
    std::vector<cpu_directory::Record> records;
    records.reserve(profile.cpu_sysfs.size() + profile.cpu_sysfs_missing.size() + profile.cpu_sysfs_absent_paths.size());
    const bool system_root = !profile.cpu_sysfs_absent_paths.empty();
    const std::string prefix = system_root ? "devices/system/cpu/" : "";
    for (const auto &node : profile.cpu_sysfs)
        records.push_back({prefix + node.path, node.readable ? node.value : std::string(),
            node.readable ? NA_CPU_MODEL_VALUE : NA_CPU_MODEL_DENIED});
    for (const auto &path : profile.cpu_sysfs_missing)
        records.push_back({prefix + path, {}, NA_CPU_MODEL_ABSENT});
    for (const auto &path : profile.cpu_sysfs_absent_paths)
        records.push_back({path.substr(5), {}, NA_CPU_MODEL_ABSENT});
    return snapshot.prepare(device, records, system_root ? "/sys" : "/sys/devices/system/cpu");
}
} // namespace nativeprofile
