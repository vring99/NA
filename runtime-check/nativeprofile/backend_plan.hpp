#pragma once
#include "profile.hpp"

namespace nativeprofile {
struct BackendPlan {
    bool cpu = false, file_view = false, cpu_directory = false;
};

/** Load cleanup only for the actual source brand's group; assignment and CPU boot dependencies remain unchanged. */
inline bool backend_plan(const nlohmann::ordered_json &config, BackendPlan &plan,
                         const DeviceIdentity &source = system_device_identity()) {
    plan = {};
    if (!valid_document(config)) return false;
    if (!config["enabled"].get<bool>()) return true;
    for (const auto &target : config["targets"]) {
        if (target.contains("enabled") && !target["enabled"].get<bool>()) continue;
        const auto &profile = config["profiles"][target["profile"].get<std::string>()];
        plan.cpu |= profile_cpu_requested(config, profile, target);
        plan.cpu_directory |= profile_cpu_requested(config, profile, target) &&
            profile.contains("cpu_sysfs") && !profile["cpu_sysfs"].empty();
        if (!model_requested(config)) continue;
        if (profile.contains("properties") && !profile["properties"].empty()) plan.file_view = true;
        if (profile.contains("remove_properties") && !profile["remove_properties"].empty()) plan.file_view = true;
        if (profile.contains("remove_property_keywords") && !profile["remove_property_keywords"].empty()) plan.file_view = true;
        if (const auto *group = source_property_removal_group(config, profile, source))
            if ((group->contains("keywords") && !(*group)["keywords"].empty()) ||
                (group->contains("properties") && !(*group)["properties"].empty())) plan.file_view = true;
        if (profile.contains("device"))
            for (auto field = profile["device"].begin(); field != profile["device"].end(); ++field)
                if (!field->get_ref<const std::string &>().empty())
                    plan.file_view = true;
    }
    plan.file_view |= plan.cpu;
    return true;
}
/** Serialize one versioned model/CPU contract shared by the status tool and parser integration checks. */
inline std::string backend_plan_wire(const BackendPlan &plan) {
    std::string output = "backend_plan=3\ncpu=";
    output += plan.cpu ? '1' : '0';
    output += "\nfile_view=";
    output += plan.file_view ? '1' : '0';
    output += "\ncpu_directory=";
    output += plan.cpu_directory ? '1' : '0';
    output += '\n';
    return output;
}
} // namespace nativeprofile
