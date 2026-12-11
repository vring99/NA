#pragma once
#include <map>
#include <string>
#include "profile.hpp"

namespace nativeprofile::version_sync {

/** Normalize the release syntax accepted by RS, preserving minor and patch rather than using an SDK number. */
inline bool rs_release(const std::string &release, std::string &value) {
    unsigned parts[3] = {};
    size_t cursor = 0, count = 0;
    while (cursor <= release.size()) {
        const auto end = release.find('.', cursor);
        const auto part = release.substr(cursor, end == std::string::npos ? end : end - cursor);
        if (part.empty() || part.size() > 2 || count == 3 || part.find_first_not_of("0123456789") != std::string::npos) return false;
        for (const char digit : part) parts[count] = parts[count] * 10 + digit - '0';
        ++count;
        if (end == std::string::npos) break;
        cursor = end + 1;
    }
    if (!parts[0]) return false;
    value = std::to_string(parts[0]) + "." + std::to_string(parts[1]) + "." + std::to_string(parts[2]);
    return true;
}

/** Export active NA releases by package; reject user-specific conflicts that RS cannot represent. */
inline bool resolve_rs_versions(const nlohmann::ordered_json &document, std::string &rules, std::string &error) {
    rules.clear();
    error.clear();
    if (!valid_document(document)) { error = "invalid_config"; return false; }
    if (!model_requested(document)) return true;
    std::map<std::string, std::string> versions;
    for (const auto &target : document["targets"]) {
        if (target.contains("enabled") && !target["enabled"].get<bool>()) continue;
        const auto &profile = document["profiles"][target["profile"].get<std::string>()];
        const auto release = configured_property(profile, "ro.build.version.release", "ANDROID_VERSION");
        std::string value;
        if (!release.empty() && !rs_release(release, value)) { error = "invalid_android_version"; return false; }
        const auto package = target["package"].get<std::string>();
        const auto previous = versions.find(package);
        if (previous != versions.end() && previous->second != value) {
            error = "conflicting_package_android_versions"; return false;
        }
        versions[package] = value;
    }
    for (const auto &entry : versions) if (!entry.second.empty()) rules += entry.first + "=" + entry.second + "\n";
    if (rules.size() > 65536) { rules.clear(); error = "rs_versions_too_large"; return false; }
    return true;
}
} // namespace nativeprofile::version_sync
