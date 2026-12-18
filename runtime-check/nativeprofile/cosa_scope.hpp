#pragma once
#include "profile.hpp"

namespace nativeprofile::cosa {

using Json = nlohmann::ordered_json;

/** Resolve enabled targets for one Android user. Exact user rules override all-user rules. */
inline bool needs_pause(const Json &document, int user) {
    if (!model_requested(document)) return false;
    const auto groups = document.find("property_removal_groups");
    if (groups == document.end() || !groups->contains("oplus")) return false;
    const auto &aliases = (*groups)["oplus"]["brands"];
    if (aliases.empty()) return false;
    std::map<std::string, const Json *> active;
    for (const auto &target : document["targets"]) {
        if (!target.value("enabled", true)) continue;
        const auto scope = target.find("user");
        const bool exact = scope != target.end() && scope->is_number_integer();
        if (exact && *scope != user) continue;
        const auto &package = target["package"].get_ref<const std::string &>();
        if (exact || !active.count(package)) active[package] = &target;
    }
    for (const auto &entry : active) {
        const auto &profile = document["profiles"][entry.second->at("profile").get_ref<const std::string &>()];
        auto name = configured_property(profile, "ro.product.manufacturer", "MANUFACTURER");
        if (name.empty()) name = configured_property(profile, "ro.product.brand", "BRAND");
        if (!name.empty() && !property_removal_brand_matches(name, aliases)) return true;
    }
    return false;
}
} // namespace nativeprofile::cosa
