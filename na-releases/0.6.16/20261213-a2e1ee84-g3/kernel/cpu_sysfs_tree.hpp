#pragma once
#include "profile.hpp"
#include <set>

namespace nativeprofile {
/** Build all independent CPU leaves before publication, so shared hardware policy inodes cannot overwrite one another. */
template<class Operations>
inline bool build_cpu_sysfs_tree(const std::vector<CpuSysfsNode> &nodes, Operations &operations) {
    std::set<std::string> directories;
    for (const auto &node : nodes) {
        if (!cpu_sysfs_path(node.path)) return false;
        size_t slash = 0;
        while ((slash = node.path.find('/', slash)) != std::string::npos) {
            const auto directory = node.path.substr(0, slash++);
            if (directories.insert(directory).second && !operations.directory(directory)) return false;
        }
        if (!operations.file(node.path, node.value, node.readable)) return false;
    }
    return !nodes.empty();
}
} // namespace nativeprofile
