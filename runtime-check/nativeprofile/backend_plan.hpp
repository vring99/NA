#pragma once
#include "profile.hpp"

namespace nativeprofile {
struct BackendPlan {
    bool cpu = false, gpu = false, file_view = false;
};

/** Resolve assignment, literal/keyword removal and CPU boot dependencies; retired GPU settings stay inert. */
inline bool backend_plan(const nlohmann::ordered_json &config, BackendPlan &plan) {
    plan = {};
    if (!valid_document(config)) return false;
    if (!config["enabled"].get<bool>()) return true;
    for (const auto &target : config["targets"]) {
        if (target.contains("enabled") && !target["enabled"].get<bool>()) continue;
        const auto &profile = config["profiles"][target["profile"].get<std::string>()];
        plan.cpu |= profile_cpu_requested(config, profile, target);
        if (!model_requested(config)) continue;
        // GPU-only legacy aliases are not Android properties; all other configured identity keys need file-view.
        if (profile.contains("properties") && !profile["properties"].empty()) plan.file_view = true;
        if (profile.contains("remove_properties") && !profile["remove_properties"].empty()) plan.file_view = true;
        if (profile.contains("remove_property_keywords") && !profile["remove_property_keywords"].empty()) plan.file_view = true;
        if (profile.contains("device"))
            for (auto field = profile["device"].begin(); field != profile["device"].end(); ++field)
                if (field.key() != "GPU_MODEL" && field.key() != "GPU_VENDOR" && !field->get_ref<const std::string &>().empty())
                    plan.file_view = true;
    }
    plan.file_view |= plan.cpu;
    return true;
}
} // namespace nativeprofile
