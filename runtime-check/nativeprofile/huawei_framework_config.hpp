#pragma once
#include <string>
#include "json.hpp"

namespace nativeprofile {
struct HuaweiFramework {
    bool enabled = false;
    std::string os_brand;
    int emui_sdk = 0;
    int emui_sub_sdk = 0;
};

/** Validate only explicit captured framework metadata; unknown keys and implicit scalar conversions are rejected. */
inline bool valid_huawei_framework(const nlohmann::ordered_json &value) {
    if (!value.is_object() || value.size() != 3 || !value.contains("os_brand") ||
        !value.contains("emui_sdk") || !value.contains("emui_sub_sdk") ||
        !value["os_brand"].is_string() || !value["emui_sdk"].is_number_integer() ||
        !value["emui_sub_sdk"].is_number_integer()) return false;
    const auto &brand = value["os_brand"].get_ref<const std::string &>();
    if (brand.empty() || brand.size() > 32) return false;
    for (unsigned char ch : brand)
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-')) return false;
    return value["emui_sdk"] >= 0 && value["emui_sdk"] <= 1024 &&
        value["emui_sub_sdk"] >= 0 && value["emui_sub_sdk"] <= 1024;
}

/** Resolve an optional profile block without deriving SDK values from a brand or CPU name. */
inline HuaweiFramework huawei_framework_config(const nlohmann::ordered_json &profile) {
    const auto entry = profile.find("huawei_framework");
    if (entry == profile.end() || !valid_huawei_framework(*entry)) return {};
    return {true, (*entry)["os_brand"].get<std::string>(),
        (*entry)["emui_sdk"].get<int>(), (*entry)["emui_sub_sdk"].get<int>()};
}
} // namespace nativeprofile
