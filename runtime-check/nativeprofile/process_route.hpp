#pragma once
#include "profile.hpp"

namespace nativeprofile {

/** Normalize only a Zygisk-confirmed app-zygote leader; ordinary package suffixes retain their identity. */
inline std::string application_process(const std::string &name, bool child_zygote) {
    if (name.empty() || name.size() > 255 || name.find('\0') != std::string::npos) return {};
    if (!child_zygote) return name;
    constexpr char suffix[] = "_zygote";
    constexpr size_t length = sizeof(suffix) - 1;
    if (name.size() <= length || name.compare(name.size() - length, length, suffix)) return {};
    const auto package = name.substr(0, name.size() - length);
    return identifier(package, true) ? package : std::string();
}

/** Select current configuration for the owner package; never inherit a leader-bound CPU channel across UIDs. */
inline Profile select_process_profile(const std::string &text, const std::string &name, int user, bool child_zygote) {
    const auto process = application_process(name, child_zygote);
    auto result = process.empty() ? Profile{} : select_profile(text, process, user);
    if (child_zygote) {
        result.cpu_file.clear();
        result.cpu_sysfs.clear();
        result.cpu_sysfs_missing.clear();
        if (result.properties.empty()) result.matched = false;
    }
    return result;
}

/** Route one already parsed snapshot with the same package/user and child-zygote CPU boundaries. */
inline Profile select_process_profile_document(const nlohmann::ordered_json &document, const std::string &name,
                                               int user, bool child_zygote,
                                               const std::string &system_version = system_android_version()) {
    const auto process = application_process(name, child_zygote);
    auto result = process.empty() ? Profile{} : select_profile_document(document, process, user, system_version);
    if (child_zygote) {
        result.cpu_file.clear();
        result.cpu_sysfs.clear();
        result.cpu_sysfs_missing.clear();
        if (result.properties.empty()) result.matched = false;
    }
    return result;
}

} // namespace nativeprofile
