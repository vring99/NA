#pragma once
#include <algorithm>
#include <cctype>
#include <map>
#include <optional>
#include <string>
#include <vector>
#include <utility>
#include <set>
#include "json.hpp"
#include "cpu_sysfs_config.hpp"
#include "huawei_framework_config.hpp"
#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif

namespace nativeprofile {
/** Keep the original device identity separate from the selected profile's replacement identity. */
struct DeviceIdentity {
    std::string brand;
    std::string manufacturer;
};

/** Capture original read-only identity once, before any selected application property view is installed. */
inline const DeviceIdentity &system_device_identity() {
    /** Cache the source device rather than reading an application's later replacement values. */
    static const DeviceIdentity identity = [] {
        DeviceIdentity result;
#ifdef __ANDROID__
        char brand[PROP_VALUE_MAX] = {}, manufacturer[PROP_VALUE_MAX] = {};
        __system_property_get("ro.product.brand", brand);
        __system_property_get("ro.product.manufacturer", manufacturer);
        result.brand = brand;
        result.manufacturer = manufacturer;
#endif
        return result;
    }();
    return identity;
}

struct Profile {
    bool matched = false;
    // Explicit startup compatibility applies only to the selected Duck main process.
    bool defer_brand = false;
    bool sys_enabled = false;
    std::string key;
    std::string cpu_file;
    std::vector<CpuSysfsNode> cpu_sysfs;
    std::set<std::string> cpu_sysfs_missing;
    std::set<std::string> cpu_sysfs_absent_paths;
    std::vector<std::pair<std::string, std::string>> properties;
    // Captured Java-only strings remain independent of native property visibility.
    std::vector<std::pair<std::string, std::string>> java_build;
    // Resolved optional identity strings survive omission of absent native nodes without extending the captured schema.
    std::vector<std::pair<std::string, std::string>> java_attestation;
    // Optional captured Java framework metadata is independent of native property and CPU replacement.
    HuaweiFramework huawei_framework;
    // Resolved scheme assignments, including legacy aliases; runtime vendor-cleanup values stay separate.
    std::set<std::string> explicit_properties;
    // Extra scheme-owned removals; literal keys and terminal ".*" prefixes stay outside property assignments.
    std::vector<std::string> remove_properties;
    // Missing retains built-in Nubia keywords; an explicit list replaces them, and [] disables them.
    std::optional<std::vector<std::string>> remove_property_keywords;
    // Grouped rules own vendor cleanup; active groups resolve into the existing removal vectors.
    bool grouped_property_removal = false;
};



/** Request a private property transaction for assignments, literal rules or configured keyword rules. */
inline bool property_view_requested(const Profile &profile) {
    return !profile.properties.empty() || (profile.matched && (!profile.remove_properties.empty() ||
        (profile.remove_property_keywords && !profile.remove_property_keywords->empty())));
}

/** Accept bounded literal UTF-8 keywords, excluding control bytes and surrounding ASCII spaces. */
inline bool property_removal_keyword(const std::string &value) {
    if (value.empty() || value.size() > 128 || value.front() == ' ' || value.back() == ' ') return false;
    for (unsigned char ch : value) if (ch < 0x20 || ch == 0x7f) return false;
    return true;
}

/** Restrict package names and profile paths to literal identifiers. */
inline bool identifier(const std::string &value, bool package = false) {
    if (value.empty() || value.size() > 255) return false;
    for (unsigned char ch : value) {
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
            (ch >= '0' && ch <= '9') || ch == '_' || (package && ch == '.')) continue;
        return false;
    }
    if (!package) return value.size() <= 64;
    if (value.find('.') == std::string::npos) return false;
    bool first = true;
    for (unsigned char ch : value) {
        if (ch == '.') { if (first) return false; first = true; continue; }
        if (first && ch >= '0' && ch <= '9') return false;
        first = false;
    }
    return !first;
}

constexpr const char *kPackageBindingsFile = "packages.conf";
constexpr size_t kPackageBindingsLimit = 65536;

/** Trim only the whitespace permitted around one manually maintained binding field. */
inline std::string binding_field(const std::string &value) {
    const auto first = value.find_first_not_of(" \t\r");
    if (first == std::string::npos) return {};
    return value.substr(first, value.find_last_not_of(" \t\r") - first + 1);
}

/** Parse an entire package=profile-ID file atomically; unknown profiles or duplicate packages reject all entries. */
inline bool parse_package_bindings(const std::string &text, const nlohmann::ordered_json &profiles,
                                   nlohmann::ordered_json &targets) {
    targets = nlohmann::ordered_json::array();
    if (!profiles.is_object() || text.size() > kPackageBindingsLimit || text.find('\0') != std::string::npos) return false;
    nlohmann::ordered_json parsed = nlohmann::ordered_json::array();
    std::set<std::string> seen;
    size_t offset = text.compare(0, 3, "\xef\xbb\xbf") == 0 ? 3 : 0;
    while (offset <= text.size()) {
        const auto end = text.find('\n', offset);
        const auto line = binding_field(text.substr(offset, end == std::string::npos ? std::string::npos : end - offset));
        if (!line.empty() && line.front() != '#') {
            const auto equal = line.find('=');
            if (equal == std::string::npos || line.find('=', equal + 1) != std::string::npos) return false;
            const auto package = binding_field(line.substr(0, equal));
            const auto profile = binding_field(line.substr(equal + 1));
            if (!identifier(package, true) || !identifier(profile) || !profiles.contains(profile) ||
                !profiles[profile].is_object() || !seen.insert(package).second || parsed.size() >= 512) return false;
            parsed.push_back({{"package", package}, {"profile", profile}, {"user", "all"}});
        }
        if (end == std::string::npos) break;
        offset = end + 1;
    }
    targets = std::move(parsed);
    return true;
}

/** Add optional package rules and override only the selected profile for matching built-in targets. */
inline bool merge_package_bindings(nlohmann::ordered_json &config, const nlohmann::ordered_json &manual) {
    if (!manual.is_array() || !config.contains("targets") || !config["targets"].is_array()) return false;
    std::map<std::string, std::string> selected;
    for (const auto &target : manual)
        selected[target["package"].get<std::string>()] = target["profile"].get<std::string>();
    auto merged = config["targets"];
    std::set<std::string> existing;
    for (auto &target : merged) {
        const auto package = target["package"].get<std::string>();
        existing.insert(package);
        const auto found = selected.find(package);
        if (found != selected.end()) target["profile"] = found->second;
    }
    for (const auto &target : manual)
        if (!existing.count(target["package"].get<std::string>())) merged.push_back(target);
    if (merged.size() > 512) return false;
    config["targets"] = std::move(merged);
    return true;
}

/** Keep manual selections out of encrypted edits, preserving original binding profiles and unrelated UI changes. */
inline void strip_package_binding_overlays(nlohmann::ordered_json &edited,
        const nlohmann::ordered_json &stored, const nlohmann::ordered_json &manual) {
    std::set<std::string> packages;
    for (const auto &target : manual) packages.insert(target["package"].get<std::string>());
    auto targets = nlohmann::ordered_json::array();
    for (auto target : edited["targets"]) {
        if (!packages.count(target["package"].get<std::string>())) { targets.push_back(target); continue; }
        for (const auto &original : stored["targets"])
            if (target["package"] == original["package"] && target.value("user", nlohmann::ordered_json("all")) ==
                    original.value("user", nlohmann::ordered_json("all"))) {
                target["profile"] = original["profile"];
                targets.push_back(target);
                break;
            }
    }
    edited["targets"] = std::move(targets);
}

/** Limit explicit Java metadata to captured string fields; field absence and booleans are not string assignments. */
inline bool java_build_field(const std::string &field) {
    return field == "SKU" || field == "ODM_SKU" || field == "HWFINGERPRINT" || field == "FINGERPRINTEX";
}

/** Replace a property while keeping a deterministic order. */
inline void set_property(Profile &profile, const std::string &key, const std::string &value) {
    for (auto &property : profile.properties) {
        if (property.first == key) { property.second = value; return; }
    }
    profile.properties.emplace_back(key, value);
}

/** Pair optional process-local Build strings with their preferred and ordinary identity properties. */
struct AttestationField { const char *property, *fallback, *field; };
inline constexpr AttestationField attestation_fields[] = {
    {"ro.product.manufacturer_for_attestation", "ro.product.manufacturer", "MANUFACTURER_FOR_ATTESTATION"},
    {"ro.product.brand_for_attestation", "ro.product.brand", "BRAND_FOR_ATTESTATION"},
    {"ro.product.device_for_attestation", "ro.product.device", "DEVICE_FOR_ATTESTATION"},
    {"ro.product.model_for_attestation", "ro.product.model", "MODEL_FOR_ATTESTATION"},
    {"ro.product.name_for_attestation", "ro.product.name", "PRODUCT_FOR_ATTESTATION"}
};

/** Recognize only the five optional identity nodes whose absence must never trigger private insertion. */
inline bool attestation_property(const std::string &key) {
    for (const auto &entry : attestation_fields) if (key == entry.property) return true;
    return false;
}

/** Resolve Java targets after literal overrides, retaining them independently of optional native-node visibility. */
inline void align_attestation_fields(Profile &profile) {
    for (const auto &entry : attestation_fields) {
        const std::string *preferred = nullptr, *fallback = nullptr;
        for (const auto &property : profile.properties) {
            if (property.first == entry.property) preferred = &property.second;
            if (property.first == entry.fallback) fallback = &property.second;
        }
        // An empty preferred property uses the selected ordinary value, not the source phone's cached identity.
        if ((!preferred || preferred->empty()) && !fallback) continue;
        const std::string value = preferred && !preferred->empty() ? *preferred : *fallback;
        profile.java_attestation.emplace_back(entry.field, value);
        if (!preferred) set_property(profile, entry.property, value);
    }
}

/** Read literal properties first, including explicit empty values, then fall back to a legacy device alias. */
inline std::string configured_property(const nlohmann::ordered_json &profile, const char *key, const char *legacy) {
    const auto properties = profile.find("properties");
    if (properties != profile.end() && properties->is_object()) {
        const auto value = properties->find(key);
        if (value != properties->end() && value->is_string()) return value->get<std::string>();
    }
    const auto device = profile.find("device");
    if (device != profile.end() && device->is_object()) {
        const auto value = device->find(legacy);
        if (value != device->end() && value->is_string()) return value->get<std::string>();
    }
    return {};
}

/** Apply the selected scheme's feature flag while honoring older explicit global master disables. */
inline bool profile_feature_enabled(const nlohmann::ordered_json &document,
                                    const nlohmann::ordered_json &profile, const char *field) {
    return document.value(field, true) && profile.value(field, true);
}

/** Keep the legacy global master and require the model feature before any profile processing. */
inline bool model_requested(const nlohmann::ordered_json &document) {
    return document.value("enabled", false) && document.value("model_enabled", true);
}

/** Require an explicit SYS opt-in; older catalogs retain cpuinfo and properties without sysfs changes. */
inline bool sys_requested(const nlohmann::ordered_json &document) {
    return model_requested(document) && document.value("sys_enabled", false);
}

/** Use a scheme's SYS default only when the user has not explicitly saved the global switch. */
inline bool sys_requested(const nlohmann::ordered_json &document, const nlohmann::ordered_json &profile) {
    return model_requested(document) && document.value("sys_enabled", profile.value("sys_enabled", false));
}

/** Apply installation choices with CPU subordinate to model, preserving all saved scheme values. */
inline void set_feature_choices(nlohmann::ordered_json &document, bool model, bool cpu) {
    document["enabled"] = model;
    document["model_enabled"] = model;
    document["cpu_enabled"] = model && cpu;
}

/** Require model plus configured CPU data and all scheme/global/app flags; callers validate first. */
inline bool profile_cpu_requested(const nlohmann::ordered_json &document,
                                  const nlohmann::ordered_json &profile,
                                  const nlohmann::ordered_json &target) {
    return model_requested(document) && profile_feature_enabled(document, profile, "cpu_enabled") && target.value("cpu", true) &&
        profile.contains("cpu") && !profile["cpu"].get_ref<const std::string &>().empty();
}


/** Validate a literal Android property name without imposing a vendor or identity allowlist. */
inline bool property_name(const std::string &key) {
    if (key.empty() || key.size() > 1024 || key.front() == '.' || key.back() == '.' || key.find("..") != std::string::npos) return false;
    return key.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-@:") == std::string::npos;
}

/** Accept literal removal keys or one terminal ".*" descendant prefix, without shell/regex expansion. */
inline bool property_removal_pattern(const std::string &pattern) {
    if (pattern.size() > 1024) return false;
    const bool prefix = pattern.size() >= 2 && pattern.compare(pattern.size() - 2, 2, ".*") == 0;
    return property_name(prefix ? pattern.substr(0, pattern.size() - 2) : pattern);
}

/** Validate shared group aliases, keywords and property rules without recognizing any fixed vendor names. */
inline bool valid_property_removal_groups(const nlohmann::ordered_json &groups) {
    if (!groups.is_object() || groups.size() > 16) return false;
    for (auto group = groups.begin(); group != groups.end(); ++group) {
        if (!identifier(group.key()) || !group->is_object() || !group->contains("brands")) return false;
        for (auto field = group->begin(); field != group->end(); ++field) {
            const bool patterns = field.key() == "properties";
            if (field.key() != "brands" && field.key() != "keywords" && !patterns) return false;
            if (!field->is_array() || field->size() > (patterns ? 512U : 64U)) return false;
            for (const auto &value : *field)
                if (!value.is_string() || (patterns ? !property_removal_pattern(value.get_ref<const std::string &>()) :
                    !property_removal_keyword(value.get_ref<const std::string &>()))) return false;
        }
    }
    return true;
}

/** Compare one nonempty identity to configured aliases without allocations or fixed vendor names. */
inline bool property_removal_brand_matches(const std::string &value, const nlohmann::ordered_json &brands) {
    if (value.empty()) return false;
    for (const auto &alias : brands) {
        const auto &name = alias.get_ref<const std::string &>();
        if (name.size() == value.size() &&
            std::equal(name.begin(), name.end(), value.begin(),
            /** Preserve UTF-8 bytes while comparing ASCII letters without case. */
            [](unsigned char actual, unsigned char expected) {
                return (actual >= 'A' && actual <= 'Z' ? actual - 'A' + 'a' : actual) ==
                    (expected >= 'A' && expected <= 'Z' ? expected - 'A' + 'a' : expected);
            })) return true;
    }
    return false;
}

/** Locate only the source device's referenced group, preferring its actual brand over a manufacturer fallback. */
inline const nlohmann::ordered_json *source_property_removal_group(const nlohmann::ordered_json &document,
    const nlohmann::ordered_json &configured, const DeviceIdentity &source) {
    if (!configured.contains("remove_property_groups")) return nullptr;
    for (const auto *identity : {&source.brand, &source.manufacturer}) {
        if (identity->empty()) continue;
        for (const auto &reference : configured["remove_property_groups"]) {
            const auto &group = document["property_removal_groups"][reference.get_ref<const std::string &>()];
            if (property_removal_brand_matches(*identity, group["brands"])) return &group;
        }
    }
    return nullptr;
}

/** Check whether the selected replacement identity belongs to the source device's group. */
inline bool property_removal_group_is_own(const Profile &profile, const nlohmann::ordered_json &brands) {
    for (const auto &property : profile.properties) {
        if (property.first != "ro.product.brand" && property.first != "ro.product.manufacturer") continue;
        if (property_removal_brand_matches(property.second, brands)) return true;
    }
    return false;
}

/** Resolve only the source group once; same-family replacements and unknown source identities add no automatic rules. */
inline void resolve_property_removal_groups(Profile &profile, const nlohmann::ordered_json &document,
    const nlohmann::ordered_json &configured, const DeviceIdentity &source = system_device_identity()) {
    if (!configured.contains("remove_property_groups")) return;
    profile.grouped_property_removal = true;
    if (!profile.remove_property_keywords) profile.remove_property_keywords.emplace();
    const auto *group = source_property_removal_group(document, configured, source);
    if (!group || property_removal_group_is_own(profile, (*group)["brands"])) return;
    std::set<std::string> patterns(profile.remove_properties.begin(), profile.remove_properties.end());
    std::set<std::string> keywords(profile.remove_property_keywords->begin(), profile.remove_property_keywords->end());
    if (group->contains("properties"))
        for (const auto &pattern : (*group)["properties"]) {
            const auto &value = pattern.get_ref<const std::string &>();
            if (patterns.insert(value).second) profile.remove_properties.push_back(value);
        }
    if (group->contains("keywords"))
        for (const auto &keyword : (*group)["keywords"]) {
            const auto &value = keyword.get_ref<const std::string &>();
            if (keywords.insert(value).second) profile.remove_property_keywords->push_back(value);
        }
}

/** Read the system release before profile properties are applied; host callers supply it explicitly. */
inline std::string system_android_version() {
#ifdef __ANDROID__
    char value[PROP_VALUE_MAX] = {};
    __system_property_get("ro.build.version.release", value);
    return value;
#else
    return {};
#endif
}

/** Expand the one supported fingerprint variable literally and enforce Android's property byte limit. */
inline bool expand_fingerprint(std::string &value, const std::string &system_version) {
    const std::string token = "${ANDROID_VERSION}";
    size_t cursor = 0;
    while ((cursor = value.find("${", cursor)) != std::string::npos) {
        if (value.compare(cursor, token.size(), token) != 0 || system_version.empty() ||
            system_version.find_first_not_of("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._-") != std::string::npos) return false;
        value.replace(cursor, token.size(), system_version);
        cursor += system_version.size();
    }
    return value.size() < 92;
}

/** Identify the main and partition-scoped fingerprint fields that need template expansion and validation. */
inline bool is_fingerprint_field(const std::string &field) {
    return field == "FINGERPRINT" || (field.size() > 12 && field.compare(field.size() - 12, 12, "_FINGERPRINT") == 0);
}

/** Validate all fingerprint components and derive identity fields; Android release stays independently configured. */
inline bool align_fingerprint(Profile &profile) {
    std::string fingerprint;
    for (const auto &property : profile.properties) if (property.first == "ro.build.fingerprint") fingerprint = property.second;
    if (fingerprint.empty()) return true;
    const char separators[] = {'/', '/', ':', '/', '/', ':', '/'};
    std::vector<std::string> parts;
    size_t cursor = 0;
    for (char separator : separators) {
        const size_t next = fingerprint.find(separator, cursor);
        if (next == std::string::npos || next == cursor) return false;
        parts.push_back(fingerprint.substr(cursor, next - cursor));
        cursor = next + 1;
    }
    if (cursor >= fingerprint.size()) return false;
    parts.push_back(fingerprint.substr(cursor));
    for (const auto &part : parts) if (part.find_first_of("/:\n\r\t ") != std::string::npos) return false;
    const char *keys[] = {"ro.product.brand", "ro.product.name", "ro.product.device", nullptr, "ro.build.id", "ro.build.version.incremental", "ro.build.type", "ro.build.tags"};
    for (size_t i = 0; i < parts.size(); ++i) if (keys[i]) set_property(profile, keys[i], parts[i]);
    return true;
}

/** Preserve explicit platforms; align older profiles with their configured SoC or hardware, never the device's real platform. */
inline void align_platform(Profile &profile) {
    std::string soc, hardware;
    for (const auto &property : profile.properties) {
        if (property.first == "ro.board.platform") return;
        if (property.first == "ro.soc.model") soc = property.second;
        if (property.first == "ro.hardware") hardware = property.second;
    }
    if (!soc.empty() || !hardware.empty()) set_property(profile, "ro.board.platform", soc.empty() ? hardware : soc);
}

/** Map supported stable Android releases without guessing SDK levels for custom OS labels or future versions. */
inline int android_sdk(const std::string &release) {
    if (release == "8.1" || release == "8.1.0") return 27;
    if (release == "12.1" || release == "12.1.0") return 32;
    const std::pair<const char *, int> versions[] = {
        {"8", 26}, {"9", 28}, {"10", 29}, {"11", 30}, {"12", 31},
        {"13", 33}, {"14", 34}, {"15", 35}, {"16", 36}, {"17", 37}
    };
    for (const auto &version : versions) {
        const std::string major = version.first;
        if (release == major || release == major + ".0" || release == major + ".0.0") return version.second;
    }
    return 0;
}

/** Align public SDK and release aliases only when an explicit supported Android release is configured. */
inline void align_android_version(Profile &profile) {
    std::string release, codename;
    for (const auto &property : profile.properties) {
        if (property.first == "ro.build.version.release") release = property.second;
        if (property.first == "ro.build.version.codename") codename = property.second;
    }
    const int sdk = android_sdk(release);
    if (!sdk) return;
    set_property(profile, "ro.build.version.sdk", std::to_string(sdk));
    // Android 16's Build.parseFullVersion expects a major.minor string, not SDK_INT_FULL's packed integer.
    set_property(profile, "ro.build.version.sdk_full", std::to_string(sdk) + ".0");
    set_property(profile, "ro.build.version.release_or_codename", codename.empty() || codename == "REL" ? release : codename);
    set_property(profile, "ro.build.version.release_or_preview_display", release);
}


/** Validate assignments and prevent identity edits from being attached to device-following profiles. */
inline bool valid_document(const nlohmann::ordered_json &document) {
    if (!document.is_object()) return false;
    const auto schema = document.find("schema"), enabled = document.find("enabled");
    const auto profiles = document.find("profiles"), targets = document.find("targets");
    if (schema == document.end() || !schema->is_number_integer() || *schema != 1 || enabled == document.end() || !enabled->is_boolean() ||
        profiles == document.end() || !profiles->is_object() || targets == document.end() || !targets->is_array()) return false;
    const auto cpu = document.find("cpu_enabled");
    if (cpu != document.end() && !cpu->is_boolean()) return false;
    const auto sys = document.find("sys_enabled");
    if (sys != document.end() && !sys->is_boolean()) return false;
    const auto model = document.find("model_enabled");
    if (model != document.end() && !model->is_boolean()) return false;
    if (profiles->size() > 64 || targets->size() > 512) return false;
    const auto groups = document.find("property_removal_groups");
    if (groups != document.end() && !valid_property_removal_groups(*groups)) return false;
    const std::set<std::string> fields = {"MODEL", "BRAND", "MANUFACTURER", "DEVICE", "BOARD", "HARDWARE", "PLATFORM", "PRODUCT", "FINGERPRINT",
        "SOC_MANUFACTURER", "SOC_MODEL", "TYPE", "TAGS", "DISPLAY", "ID", "BOOTLOADER", "INCREMENTAL", "SECURITY_PATCH", "ANDROID_VERSION", "CODENAME",
        "VENDOR_BRAND", "VENDOR_DEVICE", "VENDOR_MANUFACTURER", "VENDOR_MODEL", "VENDOR_NAME", "VENDOR_FINGERPRINT",
        "ODM_BRAND", "ODM_DEVICE", "ODM_MANUFACTURER", "ODM_MODEL", "ODM_NAME", "ODM_FINGERPRINT",
        "PRODUCT_BRAND", "PRODUCT_DEVICE", "PRODUCT_MANUFACTURER", "PRODUCT_MODEL", "PRODUCT_NAME", "PRODUCT_FINGERPRINT",
        "SYSTEM_BRAND", "SYSTEM_DEVICE", "SYSTEM_MANUFACTURER", "SYSTEM_MODEL", "SYSTEM_NAME", "SYSTEM_FINGERPRINT",
        "SYSTEM_EXT_BRAND", "SYSTEM_EXT_DEVICE", "SYSTEM_EXT_MANUFACTURER", "SYSTEM_EXT_MODEL", "SYSTEM_EXT_NAME", "SYSTEM_EXT_FINGERPRINT"};
    for (auto entry = profiles->begin(); entry != profiles->end(); ++entry) {
        if (!identifier(entry.key()) || !entry->is_object()) return false;
        for (const char *feature : {"cpu_enabled", "sys_enabled", "follow_device"}) {
            const auto flag = entry->find(feature);
            if (flag != entry->end() && !flag->is_boolean()) return false;
        }
        if (entry->value("follow_device", false)) {
            for (const char *field : {"device", "properties", "long_properties", "java_build", "huawei_framework",
                     "remove_properties", "remove_property_keywords", "remove_property_groups", "cpu_sysfs_absent_paths"})
                if (entry->contains(field)) return false;
        }
        const auto label = entry->find("label"), device = entry->find("device"), file = entry->find("cpu");
        if (label != entry->end() && (!label->is_string() || label->get<std::string>().size() > 160)) return false;
        if (file != entry->end() && (!file->is_string() || (!file->get<std::string>().empty() && !identifier(file->get<std::string>())))) return false;
        const auto huawei_framework = entry->find("huawei_framework");
        if (huawei_framework != entry->end() && !valid_huawei_framework(*huawei_framework)) return false;
        const auto java_build = entry->find("java_build");
        if (java_build != entry->end()) {
            if (!java_build->is_object() || java_build->size() > 4) return false;
            for (auto field = java_build->begin(); field != java_build->end(); ++field) {
                if (!java_build_field(field.key()) || !field->is_string()) return false;
                const auto &value = field->get_ref<const std::string &>();
                if (value.size() > 4096 || value.find_first_of(std::string("\0\r\n", 3)) != std::string::npos) return false;
            }
        }
        const auto cpu_sysfs = entry->find("cpu_sysfs");
        if (cpu_sysfs != entry->end() && (!valid_cpu_sysfs(*cpu_sysfs) || file == entry->end() || file->get<std::string>().empty())) return false;
        const auto absent_paths = entry->find("cpu_sysfs_absent_paths");
        if (absent_paths != entry->end() && (!valid_cpu_sysfs_absent_paths(*absent_paths) ||
            cpu_sysfs == entry->end() || file == entry->end() || file->get<std::string>().empty())) return false;
        const auto removals = entry->find("remove_properties");
        if (removals != entry->end()) {
            if (!removals->is_array() || removals->size() > 512) return false;
            for (const auto &pattern : *removals)
                if (!pattern.is_string() || !property_removal_pattern(pattern.get_ref<const std::string &>())) return false;
        }
        const auto keywords = entry->find("remove_property_keywords");
        if (keywords != entry->end()) {
            if (!keywords->is_array() || keywords->size() > 64) return false;
            for (const auto &keyword : *keywords)
                if (!keyword.is_string() || !property_removal_keyword(keyword.get_ref<const std::string &>())) return false;
        }
        const auto references = entry->find("remove_property_groups");
        if (references != entry->end()) {
            if (!references->is_array() || references->size() > 16) return false;
            for (const auto &reference : *references)
                if (!reference.is_string() || !identifier(reference.get_ref<const std::string &>()) ||
                    groups == document.end() || !groups->contains(reference.get_ref<const std::string &>())) return false;
        }
        const auto properties = entry->find("properties");
        if (properties != entry->end()) {
            if (!properties->is_object() || properties->size() > 512) return false;
            for (auto field = properties->begin(); field != properties->end(); ++field) {
                if (!property_name(field.key()) || !field->is_string()) return false;
                auto value = field->get<std::string>();
                if (value.size() >= 92 || value.find_first_of(std::string("\0\r\n", 3)) != std::string::npos) return false;
                if (field.key().size() >= 12 && field.key().compare(field.key().size() - 12, 12, ".fingerprint") == 0 && !value.empty()) {
                    if (!expand_fingerprint(value, "1")) return false;
                    Profile check; check.properties.emplace_back("ro.build.fingerprint", value);
                    if (!align_fingerprint(check)) return false;
                }
            }
        }
        const auto extended = entry->find("long_properties");
        if (extended != entry->end()) {
            if (!extended->is_object() || extended->size() > 64 ||
                (properties != entry->end() && properties->size() + extended->size() > 512)) return false;
            for (auto field = extended->begin(); field != extended->end(); ++field) {
                if (!property_name(field.key()) || field.key().rfind("ro.", 0) != 0 || !field->is_string() ||
                    (properties != entry->end() && properties->contains(field.key()))) return false;
                const auto &value = field->get_ref<const std::string &>();
                if (value.size() > 4096 || value.find_first_of(std::string("\0\r\n", 3)) != std::string::npos ||
                    value.find("${") != std::string::npos) return false;
                if (field.key().size() >= 12 && field.key().compare(field.key().size() - 12, 12, ".fingerprint") == 0 && !value.empty()) {
                    Profile check; check.properties.emplace_back("ro.build.fingerprint", value);
                    if (!align_fingerprint(check)) return false;
                }
            }
        }
        if (device == entry->end()) continue;
        if (!device->is_object()) return false;
        for (auto field = device->begin(); field != device->end(); ++field) {
            if (!fields.count(field.key()) || !field->is_string()) return false;
            auto value = field->get<std::string>();
            if (value.find_first_of(std::string("\0\r\n", 3)) != std::string::npos) return false;
            if (is_fingerprint_field(field.key()) && !expand_fingerprint(value, "1")) return false;
            if (value.size() >= 92) return false;
            if (is_fingerprint_field(field.key()) && !value.empty()) {
                Profile check;
                check.properties.emplace_back("ro.build.fingerprint", value);
                if (!align_fingerprint(check)) return false;
            }
        }
    }
    std::set<std::string> scopes;
    for (const auto &target : *targets) {
        if (!target.is_object()) return false;
        const auto package = target.find("package"), profile = target.find("profile");
        if (package == target.end() || !package->is_string() || !identifier(package->get<std::string>(), true) ||
            profile == target.end() || !profile->is_string() || !identifier(profile->get<std::string>())) return false;
        const auto found = profiles->find(profile->get<std::string>());
        if (found == profiles->end() || !found->is_object()) return false;
        const auto user = target.find("user"), on = target.find("enabled"), cpu_on = target.find("cpu");
        if (user != target.end() && !(user->is_string() && *user == "all") &&
            !(user->is_number_integer() && *user >= 0 && *user <= 21474)) return false;
        if (on != target.end() && !on->is_boolean()) return false;
        if (cpu_on != target.end() && !cpu_on->is_boolean()) return false;
        const auto defer_brand = target.find("defer_brand");
        if (defer_brand != target.end() && !defer_brand->is_boolean()) return false;
        const std::string scope = package->get<std::string>() + "|" + (user == target.end() ? "\"all\"" : user->dump());
        if (!scopes.insert(scope).second) return false;
        const auto device = found->find("device"), file = found->find("cpu");
        if (device != found->end() && !device->is_object()) return false;
        if (file != found->end()) {
            if (!file->is_string()) return false;
            const auto name = file->get<std::string>();
            if (!name.empty() && !identifier(name)) return false;
        }
    }
    return true;
}

/** Identify optional bootimage and DLKM identity aliases, so absent device fields are never mandatory. */
inline bool optional_partition_alias(const std::string &key) {
    for (const char *partition : {"bootimage", "system_dlkm", "vendor_dlkm"})
        if (key.rfind(std::string("ro.product.") + partition + ".", 0) == 0 ||
            key == std::string("ro.") + partition + ".build.fingerprint") return true;
    return false;
}

/** Reuse configured partition identities for optional aliases; explicit empty source fields opt out. */
inline void inherit_partition_aliases(Profile &profile, const nlohmann::ordered_json &device) {
    const std::pair<const char *, const char *> partitions[] = {
        {"bootimage", "vendor"}, {"system_dlkm", "system"}, {"vendor_dlkm", "vendor"}
    };
    const std::pair<const char *, const char *> fields[] = {
        {"BRAND", "brand"}, {"DEVICE", "device"}, {"MANUFACTURER", "manufacturer"},
        {"MODEL", "model"}, {"NAME", "name"}, {"FINGERPRINT", "fingerprint"}
    };
    for (const auto &partition : partitions) for (const auto &field : fields) {
        std::string configured = partition.second;
        std::transform(configured.begin(), configured.end(), configured.begin(), [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
        const auto explicit_value = device.find(configured + "_" + field.first);
        if (explicit_value != device.end() && explicit_value->is_string() && explicit_value->get_ref<const std::string &>().empty()) continue;
        const bool fingerprint = std::string(field.first) == "FINGERPRINT";
        const std::string source = fingerprint ? std::string("ro.") + partition.second + ".build.fingerprint" :
            std::string("ro.product.") + partition.second + "." + field.second;
        const std::string fallback = fingerprint ? "ro.build.fingerprint" : std::string("ro.product.") + field.second;
        std::string value;
        for (const auto &property : profile.properties) if (property.first == source) { value = property.second; break; }
        if (value.empty()) for (const auto &property : profile.properties) if (property.first == fallback) { value = property.second; break; }
        if (!value.empty()) set_property(profile, fingerprint ? std::string("ro.") + partition.first + ".build.fingerprint" :
            std::string("ro.product.") + partition.first + "." + field.second, value);
    }
}

/** Resolve CPU/SYS per scheme before identity work; explicit global SYS choices override scheme defaults. */
inline Profile select_profile_document(const nlohmann::ordered_json &document, std::string process, int user,
    const std::string &system_version = system_android_version(), const DeviceIdentity &source = system_device_identity()) {
    Profile result;
    if (!valid_document(document) || !document["enabled"].get<bool>()) return result;
    const bool defer_brand_process = process == "com.eltavine.duckdetector";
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
    result.sys_enabled = sys_requested(document, configured);
    if (profile_cpu_requested(document, configured, *selected)) {
        result.cpu_file = configured["cpu"].get<std::string>();
        if (result.sys_enabled && configured.contains("cpu_sysfs")) {
            for (auto node = configured["cpu_sysfs"].begin(); node != configured["cpu_sysfs"].end(); ++node) {
                if (node->is_null()) { result.cpu_sysfs_missing.insert(node.key()); continue; }
                result.cpu_sysfs.push_back({node.key(), node->is_string() ? node->get<std::string>() : std::string(), node->is_string()});
            }
            if (configured.contains("cpu_sysfs_absent_paths")) {
                for (const auto &path : configured["cpu_sysfs_absent_paths"]) {
                    const auto &value = path.get_ref<const std::string &>();
                    result.cpu_sysfs_absent_paths.insert(value);
                }
            }
        }
    }
    if (configured.value("follow_device", false)) {
        result.matched = !result.cpu_file.empty();
        return result;
    }
    result.huawei_framework = huawei_framework_config(configured);
    result.defer_brand = defer_brand_process && selected->value("defer_brand", false);
    if (configured.contains("java_build"))
        for (auto field = configured["java_build"].begin(); field != configured["java_build"].end(); ++field)
            result.java_build.emplace_back(field.key(), field->get<std::string>());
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
    // Properties-only profiles use the same identity/version defaults; explicit keys are restored last.
    if (!configured.contains("device") && configured.contains("properties")) {
        for (auto field = configured["properties"].begin(); field != configured["properties"].end(); ++field) {
            auto value = field->get<std::string>();
            if (field.key().size() >= 12 && field.key().compare(field.key().size() - 12, 12, ".fingerprint") == 0 &&
                !expand_fingerprint(value, system_version)) return {};
            // This is the first property pass for a properties-only scheme; JSON keys are already unique.
            result.properties.emplace_back(field.key(), std::move(value));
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
    std::map<std::string, size_t> literal_positions;
    for (size_t index = 0; index < result.properties.size(); ++index)
        literal_positions.emplace(result.properties[index].first, index);
    /** Preserve the vector's original order while avoiding a full linear search for every literal override. */
    const auto set_literal = [&](const std::string &key, const std::string &value) {
        const auto position = literal_positions.emplace(key, result.properties.size());
        if (position.second) result.properties.emplace_back(key, value);
        else result.properties[position.first->second].second = value;
    };
    if (configured.contains("properties")) {
        for (auto field = configured["properties"].begin(); field != configured["properties"].end(); ++field) {
            auto value = field->get<std::string>();
            if (field.key().size() >= 12 && field.key().compare(field.key().size() - 12, 12, ".fingerprint") == 0 &&
                !expand_fingerprint(value, system_version)) return {};
            set_literal(field.key(), value);
            result.explicit_properties.insert(field.key());
        }
    }
    if (configured.contains("long_properties"))
        for (auto field = configured["long_properties"].begin(); field != configured["long_properties"].end(); ++field) {
            set_literal(field.key(), field->get<std::string>());
            result.explicit_properties.insert(field.key());
        }
    align_attestation_fields(result);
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
    if (configured.contains("remove_property_keywords")) {
        result.remove_property_keywords.emplace();
        std::set<std::string> seen;
        for (const auto &keyword : configured["remove_property_keywords"]) {
            const auto &value = keyword.get_ref<const std::string &>();
            if (seen.insert(value).second) result.remove_property_keywords->push_back(value);
        }
    }
    resolve_property_removal_groups(result, document, configured, source);
    result.matched = true;
    return result;
}

/** Retain the text entry point while forwarding the cached original device identity separately from replacement values. */
inline Profile select_profile(const std::string &text, std::string process, int user,
    const std::string &system_version = system_android_version(), const DeviceIdentity &source = system_device_identity()) {
    const auto document = nlohmann::ordered_json::parse(text, nullptr, false);
    return select_profile_document(document, std::move(process), user, system_version, source);
}
} // namespace nativeprofile
