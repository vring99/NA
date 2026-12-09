#pragma once
namespace nativeprofile {
inline Profile select_profile_reference(const std::string &text, std::string process, int user,
                              const std::string &system_version = system_android_version()) {
    Profile result;
    const auto document = nlohmann::ordered_json::parse(text, nullptr, false);
    if (!valid_document(document) || !document["enabled"].get<bool>()) return result;
    process.resize(process.find(':') == std::string::npos ? process.size() : process.find(':'));
    int rank = -1;
    const nlohmann::ordered_json *selected = nullptr;
    for (const auto &target : document["targets"]) {
        if (target["package"] != process || (target.contains("enabled") && !target["enabled"].get<bool>())) continue;
        const auto scope = target.find("user");
        int candidate = 0;
        if (scope != target.end() && scope->is_number_integer()) {
            if (*scope != user) continue;
            candidate = 1;
        }
        if (candidate <= rank) continue;
        rank = candidate;
        selected = &target;
    }
    if (!selected) return result;
    result.key = (*selected)["profile"].get<std::string>();
    const auto &configured = document["profiles"][result.key];
    if (!model_requested(document)) return result;
    const std::pair<const char *, const char *> fields[] = {
        {"MODEL", "ro.product.model"}, {"BRAND", "ro.product.brand"}, {"MANUFACTURER", "ro.product.manufacturer"},
        {"DEVICE", "ro.product.device"}, {"BOARD", "ro.product.board"}, {"HARDWARE", "ro.hardware"}, {"PLATFORM", "ro.board.platform"},
        {"PRODUCT", "ro.product.name"}, {"FINGERPRINT", "ro.build.fingerprint"},
        {"VENDOR_BRAND", "ro.product.vendor.brand"}, {"VENDOR_DEVICE", "ro.product.vendor.device"},
        {"VENDOR_MANUFACTURER", "ro.product.vendor.manufacturer"}, {"VENDOR_MODEL", "ro.product.vendor.model"},
        {"VENDOR_NAME", "ro.product.vendor.name"}, {"VENDOR_FINGERPRINT", "ro.vendor.build.fingerprint"},
        {"ODM_BRAND", "ro.product.odm.brand"}, {"ODM_DEVICE", "ro.product.odm.device"},
        {"ODM_MANUFACTURER", "ro.product.odm.manufacturer"}, {"ODM_MODEL", "ro.product.odm.model"},
        {"ODM_NAME", "ro.product.odm.name"}, {"ODM_FINGERPRINT", "ro.odm.build.fingerprint"},
        {"PRODUCT_BRAND", "ro.product.product.brand"}, {"PRODUCT_DEVICE", "ro.product.product.device"},
        {"PRODUCT_MANUFACTURER", "ro.product.product.manufacturer"}, {"PRODUCT_MODEL", "ro.product.product.model"},
        {"PRODUCT_NAME", "ro.product.product.name"}, {"PRODUCT_FINGERPRINT", "ro.product.build.fingerprint"},
        {"SYSTEM_BRAND", "ro.product.system.brand"}, {"SYSTEM_DEVICE", "ro.product.system.device"},
        {"SYSTEM_MANUFACTURER", "ro.product.system.manufacturer"}, {"SYSTEM_MODEL", "ro.product.system.model"},
        {"SYSTEM_NAME", "ro.product.system.name"}, {"SYSTEM_FINGERPRINT", "ro.system.build.fingerprint"},
        {"SYSTEM_EXT_BRAND", "ro.product.system_ext.brand"}, {"SYSTEM_EXT_DEVICE", "ro.product.system_ext.device"},
        {"SYSTEM_EXT_MANUFACTURER", "ro.product.system_ext.manufacturer"}, {"SYSTEM_EXT_MODEL", "ro.product.system_ext.model"},
        {"SYSTEM_EXT_NAME", "ro.product.system_ext.name"}, {"SYSTEM_EXT_FINGERPRINT", "ro.system_ext.build.fingerprint"},
        {"SOC_MANUFACTURER", "ro.soc.manufacturer"}, {"SOC_MODEL", "ro.soc.model"},
        {"TYPE", "ro.build.type"}, {"TAGS", "ro.build.tags"}, {"DISPLAY", "ro.build.display.id"}, {"ID", "ro.build.id"},
        {"BOOTLOADER", "ro.bootloader"}, {"INCREMENTAL", "ro.build.version.incremental"},
        {"SECURITY_PATCH", "ro.build.version.security_patch"}, {"ANDROID_VERSION", "ro.build.version.release"},
        {"CODENAME", "ro.build.version.codename"}
    };
    if (configured.contains("device")) {
        for (const auto &field : fields) {
            auto value = configured["device"].find(field.first);
            // Existing signed catalogs already define SYSTEM identity; explicit empty EXT fields opt out.
            if (value == configured["device"].end() && std::string(field.first).rfind("SYSTEM_EXT_", 0) == 0)
                value = configured["device"].find("SYSTEM_" + std::string(field.first).substr(11));
            if (value == configured["device"].end()) continue;
            if (!value->is_string()) return {};
            auto string = value->get<std::string>();
            if (string.empty()) continue;
            if (is_fingerprint_field(field.first) && !expand_fingerprint(string, system_version)) return {};
            if (string.size() >= 92 || string.find('\0') != std::string::npos) return {};
            result.properties.emplace_back(field.second, string);
        }
    }
    // Retired GPU fields remain inert even in older signed catalogs.
    // Properties-only profiles use the same identity/version defaults; explicit keys are restored last.
    if (!configured.contains("device") && configured.contains("properties")) {
        for (auto field = configured["properties"].begin(); field != configured["properties"].end(); ++field) {
            auto value = field->get<std::string>();
            if (field.key().size() >= 12 && field.key().compare(field.key().size() - 12, 12, ".fingerprint") == 0 &&
                !expand_fingerprint(value, system_version)) return {};
            set_property(result, field.key(), value);
        }
    }
    // New optional read-only values are literal; older runtimes safely ignore this extension.
    if (configured.contains("long_properties"))
        for (auto field = configured["long_properties"].begin(); field != configured["long_properties"].end(); ++field)
            set_property(result, field.key(), field->get<std::string>());
    if (!align_fingerprint(result)) return {};
    align_android_version(result);
    align_platform(result);
    if (configured.contains("device")) inherit_partition_aliases(result, configured["device"]);
    // Literal settings are applied last, including empty values, and override derived identity aliases.
    if (configured.contains("properties")) {
        for (auto field = configured["properties"].begin(); field != configured["properties"].end(); ++field) {
            auto value = field->get<std::string>();
            if (field.key().size() >= 12 && field.key().compare(field.key().size() - 12, 12, ".fingerprint") == 0 &&
                !expand_fingerprint(value, system_version)) return {};
            set_property(result, field.key(), value);
            result.explicit_properties.insert(field.key());
        }
    }
    if (configured.contains("long_properties"))
        for (auto field = configured["long_properties"].begin(); field != configured["long_properties"].end(); ++field) {
            set_property(result, field.key(), field->get<std::string>());
            result.explicit_properties.insert(field.key());
        }
    // Legacy aliases and derived identity keys need the same app-readable route as literal properties.
    // Register them before runtime vendor cleanup appends any removal-only empty values.
    for (const auto &property : result.properties) result.explicit_properties.insert(property.first);
    if (configured.contains("remove_properties")) {
        std::set<std::string> seen;
        for (const auto &pattern : configured["remove_properties"]) {
            const auto &value = pattern.get_ref<const std::string &>();
            if (seen.insert(value).second) result.remove_properties.push_back(value);
        }
    }
    if (profile_cpu_requested(document, configured, *selected)) {
        result.cpu_file = configured["cpu"].get<std::string>();
        if (configured.contains("cpu_sysfs")) {
            for (auto node = configured["cpu_sysfs"].begin(); node != configured["cpu_sysfs"].end(); ++node) {
                if (node->is_null()) { result.cpu_sysfs_missing.insert(node.key()); continue; }
                result.cpu_sysfs.push_back({node.key(), node->is_string() ? node->get<std::string>() : std::string(), node->is_string()});
            }
        }
    }
    result.matched = true;
    return result;
}
inline Profile select_process_profile_reference(const std::string &text, const std::string &name, int user, bool child_zygote) {
    const auto process = application_process(name, child_zygote);
    auto result = process.empty() ? Profile{} : select_profile_reference(text, process, user);
    if (child_zygote) {
        result.cpu_file.clear();
        result.cpu_sysfs.clear();
        result.cpu_sysfs_missing.clear();
        if (result.properties.empty()) result.matched = false;
    }
    return result;
}
}
