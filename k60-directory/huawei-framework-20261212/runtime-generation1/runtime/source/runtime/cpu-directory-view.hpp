#pragma once
#include "profile.hpp"
#include "../cpu-directory/client.hpp"

namespace nativeprofile {
/** Translate every selected CPU state into a detached kernel snapshot without changing profile semantics. */
inline bool prepare_cpu_directory(cpu_directory::Snapshot &snapshot, const Profile &profile,
                                  const std::string &device) {
    std::vector<cpu_directory::Record> records;
    records.reserve(profile.cpu_sysfs.size() + profile.cpu_sysfs_missing.size());
    for (const auto &node : profile.cpu_sysfs)
        records.push_back({node.path, node.readable ? node.value : std::string(),
            node.readable ? NA_CPU_MODEL_VALUE : NA_CPU_MODEL_DENIED});
    for (const auto &path : profile.cpu_sysfs_missing)
        records.push_back({path, {}, NA_CPU_MODEL_ABSENT});
    return snapshot.prepare(device, records);
}
} // namespace nativeprofile
