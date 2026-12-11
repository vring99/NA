#pragma once
#include "json.hpp"
#include <string>
#include <vector>

namespace nativeprofile {
struct CpuSysfsNode { std::string path, value; bool readable = true; };

/** Accept bounded CPU topology, frequency and two identification leaves; other paths stay rejected. */
inline bool cpu_sysfs_path(const std::string &path) {
    if (path.size() > 128) return false;
    for (const char *name : {"possible", "present", "online", "offline", "kernel_max"}) if (path == name) return true;
    size_t start;
    bool policy = path.rfind("cpufreq/policy", 0) == 0;
    if (policy) start = 14;
    else if (path.rfind("cpu", 0) == 0) start = 3;
    else return false;
    const size_t digits = start;
    unsigned id = 0;
    while (start < path.size() && path[start] >= '0' && path[start] <= '9') {
        if (id > 25) return false;
        id = id * 10 + path[start++] - '0';
    }
    if (start == digits || id > 255 || (path[digits] == '0' && start - digits > 1) || start >= path.size() || path[start++] != '/') return false;
    const auto leaf = path.substr(start);
    if (!policy) {
        for (const char *name : {"online", "cpu_capacity", "topology/core_id", "topology/physical_package_id", "topology/cluster_id",
             "topology/thread_siblings_list", "topology/core_siblings_list",
             "regs/identification/midr_el1", "regs/identification/revidr_el1"}) if (leaf == name) return true;
        if (leaf.rfind("cpufreq/", 0) != 0) return false;
    }
    const auto frequency = policy ? leaf : leaf.substr(8);
    for (const char *name : {"affected_cpus", "related_cpus", "cpuinfo_cur_freq", "cpuinfo_min_freq", "cpuinfo_max_freq",
         "scaling_cur_freq", "scaling_min_freq", "scaling_max_freq", "scaling_governor", "scaling_driver",
         "scaling_available_frequencies", "scaling_available_governors"}) if (frequency == name) return true;
    return false;
}

/** Validate a literal snapshot: strings are readable bytes, false denies reads, null leaves the node absent. */
inline bool valid_cpu_sysfs(const nlohmann::ordered_json &nodes) {
    if (!nodes.is_object() || nodes.empty() || nodes.size() > 512) return false;
    size_t total = 0;
    for (auto it = nodes.begin(); it != nodes.end(); ++it) {
        if (!cpu_sysfs_path(it.key())) return false;
        if (it->is_null() || (it->is_boolean() && !it->get<bool>())) continue;
        if (!it->is_string()) return false;
        const auto &text = it->get_ref<const std::string &>();
        if (text.size() > 8192 || text.find('\0') != std::string::npos) return false;
        total += text.size();
        if (total > 32768) return false;
    }
    return true;
}
} // namespace nativeprofile
