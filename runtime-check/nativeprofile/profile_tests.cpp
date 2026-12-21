#include <cstdio>
#include "profile.hpp"

/** Check a selected property and report its value when a platform source remains inconsistent. */
int expect_property(const nativeprofile::Profile &profile, const char *key, const char *expected) {
    for (const auto &property : profile.properties) {
        if (property.first != key) continue;
        if (property.second == expected) return 0;
        printf("FAIL %s expected=%s actual=%s\n", key, expected, property.second.c_str());
        return 1;
    }
    printf("FAIL %s expected=%s actual=<missing>\n", key, expected);
    return 1;
}

/** Ensure omitted version settings leave the system property outside the spoofed property set. */
int expect_absent(const nativeprofile::Profile &profile, const char *key) {
    for (const auto &property : profile.properties) {
        if (property.first != key) continue;
        printf("FAIL %s expected=<unchanged> actual=%s\n", key, property.second.c_str());
        return 1;
    }
    return 0;
}

/** Regress explicit, omitted, and cleared Android versions independently of either fingerprint format. */
int independent_android_version(const std::string &text) {
    int errors = 0;
    for (const char *fingerprint : {
        "HUAWEI/a/a:15/id/1:user/release-keys",
        "HUAWEI/SCA-AL00/SCA-AL00:OpenHarmony-6.1.1.125/OHOS.6.1.1.125/6.1.1.125:user/release-keys"
    }) {
        auto document = nlohmann::ordered_json::parse(text);
        auto &device = document["profiles"]["owner"]["device"];
        device["FINGERPRINT"] = fingerprint;
        for (const char *version : {"14", "15", "OpenHarmony-6.1.1.125"}) {
            device["ANDROID_VERSION"] = version;
            auto profile = nativeprofile::select_profile(document.dump(), "dev.demo.app:worker", 0);
            if (!profile.matched) ++errors;
            errors += expect_property(profile, "ro.build.version.release", version);
            errors += expect_property(profile, "ro.build.fingerprint", fingerprint);
            errors += expect_property(profile, "ro.product.model", "A");
            errors += expect_property(profile, "ro.product.brand", "HUAWEI");
            if (std::string(version) == "14") errors += expect_property(profile, "ro.build.version.sdk", "34");
            else if (std::string(version) == "15") errors += expect_property(profile, "ro.build.version.sdk", "35");
            else errors += expect_absent(profile, "ro.build.version.sdk");
        }
        device.erase("ANDROID_VERSION");
        errors += expect_absent(nativeprofile::select_profile(document.dump(), "dev.demo.app", 0), "ro.build.version.release");
        device["ANDROID_VERSION"] = "";
        errors += expect_absent(nativeprofile::select_profile(document.dump(), "dev.demo.app", 0), "ro.build.version.release");
        device["ANDROID_VERSION"] = "14";
        device.erase("FINGERPRINT");
        errors += expect_property(nativeprofile::select_profile(document.dump(), "dev.demo.app", 0), "ro.build.version.release", "14");
        errors += expect_absent(nativeprofile::select_profile(document.dump(), "dev.demo.app", 10), "ro.build.version.release");
    }
    return errors;
}

/** Resolve system-version templates per selection while preserving source, explicit release and user boundaries. */
int fingerprint_system_version(const std::string &text) {
    auto document = nlohmann::ordered_json::parse(text);
    auto &device = document["profiles"]["owner"]["device"];
    device["FINGERPRINT"] = "HUAWEI/SCA-AL00/SCA-AL00:${ANDROID_VERSION}/OHOS.6.1.1.125/6.1.1.125:user/release-keys";
    device["ANDROID_VERSION"] = "14";
    const auto original = document.dump();
    int errors = 0;
    for (const auto &example : std::vector<std::pair<std::string, std::string>>{
        {"15", "HUAWEI/SCA-AL00/SCA-AL00:15/OHOS.6.1.1.125/6.1.1.125:user/release-keys"},
        {"16", "HUAWEI/SCA-AL00/SCA-AL00:16/OHOS.6.1.1.125/6.1.1.125:user/release-keys"},
        {"8.1.0", "HUAWEI/SCA-AL00/SCA-AL00:8.1.0/OHOS.6.1.1.125/6.1.1.125:user/release-keys"}
    }) {
        const auto profile = nativeprofile::select_profile(original, "dev.demo.app:worker", 0, example.first);
        if (!profile.matched) ++errors;
        errors += expect_property(profile, "ro.build.fingerprint", example.second.c_str());
        errors += expect_property(profile, "ro.build.version.release", "14");
        errors += expect_property(profile, "ro.build.version.sdk", "34");
    }
    if (document.dump() != original) ++errors;
    device["ANDROID_VERSION"] = "";
    errors += expect_absent(nativeprofile::select_profile(document.dump(), "dev.demo.app", 0, "16"), "ro.build.version.release");
    errors += expect_absent(nativeprofile::select_profile(original, "dev.demo.app", 10, "16"), "ro.build.fingerprint");
    for (const auto &invalid : std::vector<std::string>{"", "16/extra", "16:test", "16\n", "${ANDROID_VERSION}", std::string(40, '1')}) {
        if (nativeprofile::select_profile(original, "dev.demo.app", 0, invalid).matched) {
            printf("FAIL unusable system version was applied\n"); ++errors;
        }
    }
    device["FINGERPRINT"] = "HUAWEI/SCA-AL00/SCA-AL00:${ANDROID_VERSION}/" + std::string(43, 'i') + "/1:user/release-keys";
    if (!nativeprofile::valid_document(document) || !nativeprofile::select_profile(document.dump(), "dev.demo.app", 0, "16").matched ||
        nativeprofile::select_profile(document.dump(), "dev.demo.app", 0, "8.1.0").matched) {
        printf("FAIL fingerprint length must be checked after expansion\n"); ++errors;
    }
    device["FINGERPRINT"] = "HUAWEI/a/a:15/id/1:user/release-keys";
    if (!nativeprofile::select_profile(document.dump(), "dev.demo.app", 0, "").matched) ++errors;
    return errors;
}

/** Match explicit stable Android releases across public version aliases; unknown/empty values keep the real SDK. */
int android_sdk_alignment(const std::string &text) {
    auto document = nlohmann::ordered_json::parse(text);
    auto &device = document["profiles"]["owner"]["device"];
    int errors = 0;
    for (const auto &example : std::vector<std::pair<std::string, std::string>>{
        {"8", "26"}, {"8.0.0", "26"}, {"8.1", "27"}, {"8.1.0", "27"},
        {"9", "28"}, {"10", "29"}, {"11", "30"}, {"12", "31"}, {"12.1", "32"},
        {"13", "33"}, {"14", "34"}, {"15", "35"}, {"15.0.0", "35"}, {"16", "36"},
        {"17", "37"}, {"17.0", "37"}, {"17.0.0", "37"}
    }) {
        device["ANDROID_VERSION"] = example.first;
        const auto profile = nativeprofile::select_profile(document.dump(), "dev.demo.app", 0, "16");
        errors += expect_property(profile, "ro.build.version.sdk", example.second.c_str());
        errors += expect_property(profile, "ro.build.version.sdk_full", (example.second + ".0").c_str());
        errors += expect_property(profile, "ro.build.version.release_or_codename", example.first.c_str());
        errors += expect_property(profile, "ro.build.version.release_or_preview_display", example.first.c_str());
        errors += expect_absent(profile, "ro.product.first_api_level");
        errors += expect_absent(profile, "ro.vendor.build.version.sdk");
        errors += expect_absent(nativeprofile::select_profile(document.dump(), "dev.demo.app", 10, "16"), "ro.build.version.sdk");
        if (nativeprofile::select_profile(document.dump(), "dev.other.app", 0, "16").matched) ++errors;
    }
    for (const char *version : {"", "OpenHarmony-6.1.1.125", "18", "15preview", "15.1", "999999999999999999999"}) {
        device["ANDROID_VERSION"] = version;
        const auto profile = nativeprofile::select_profile(document.dump(), "dev.demo.app", 0, "16");
        if (!profile.matched) ++errors;
        for (const char *key : {"ro.build.version.sdk", "ro.build.version.sdk_full", "ro.build.version.release_or_codename", "ro.build.version.release_or_preview_display"})
            errors += expect_absent(profile, key);
    }
    device.erase("ANDROID_VERSION");
    errors += expect_absent(nativeprofile::select_profile(document.dump(), "dev.demo.app", 0, "16"), "ro.build.version.sdk");
    return errors;
}

/** Ensure partition-scoped product and build properties are carried into a selected profile. */
int partition_property_mapping(const std::string &text) {
    auto document = nlohmann::ordered_json::parse(text);
    auto &device = document["profiles"]["owner"]["device"];
    device["VENDOR_BRAND"] = "VENDOR_BRAND";
    device["VENDOR_DEVICE"] = "VENDOR_DEVICE";
    device["VENDOR_MANUFACTURER"] = "VENDOR_MANUFACTURER";
    device["VENDOR_MODEL"] = "VENDOR_MODEL";
    device["VENDOR_NAME"] = "VENDOR_NAME";
    device["VENDOR_FINGERPRINT"] = "vendor/a/a:16/id/1:user/release-keys";
    device["ODM_BRAND"] = "ODM_BRAND";
    device["ODM_DEVICE"] = "ODM_DEVICE";
    device["ODM_MANUFACTURER"] = "ODM_MANUFACTURER";
    device["ODM_MODEL"] = "ODM_MODEL";
    device["ODM_NAME"] = "ODM_NAME";
    device["ODM_FINGERPRINT"] = "odm/a/a:16/id/1:user/release-keys";
    device["PRODUCT_BRAND"] = "PRODUCT_BRAND";
    device["PRODUCT_DEVICE"] = "PRODUCT_DEVICE";
    device["PRODUCT_MANUFACTURER"] = "PRODUCT_MANUFACTURER";
    device["PRODUCT_MODEL"] = "PRODUCT_MODEL";
    device["PRODUCT_NAME"] = "PRODUCT_NAME";
    device["PRODUCT_FINGERPRINT"] = "product/a/a:16/id/1:user/release-keys";
    device["SYSTEM_BRAND"] = "SYSTEM_BRAND";
    device["SYSTEM_DEVICE"] = "SYSTEM_DEVICE";
    device["SYSTEM_MANUFACTURER"] = "SYSTEM_MANUFACTURER";
    device["SYSTEM_MODEL"] = "SYSTEM_MODEL";
    device["SYSTEM_NAME"] = "SYSTEM_NAME";
    device["SYSTEM_FINGERPRINT"] = "system/a/a:16/id/1:user/release-keys";
    const auto profile = nativeprofile::select_profile(document.dump(), "dev.demo.app", 0, "16");
    if (!profile.matched) return 1;
    int errors = 0;
    for (const auto &expected : std::vector<std::pair<const char *, const char *>>{
        {"ro.product.vendor.brand", "VENDOR_BRAND"}, {"ro.product.vendor.device", "VENDOR_DEVICE"},
        {"ro.product.vendor.manufacturer", "VENDOR_MANUFACTURER"}, {"ro.product.vendor.model", "VENDOR_MODEL"},
        {"ro.product.vendor.name", "VENDOR_NAME"}, {"ro.vendor.build.fingerprint", "vendor/a/a:16/id/1:user/release-keys"},
        {"ro.product.odm.brand", "ODM_BRAND"}, {"ro.product.odm.device", "ODM_DEVICE"},
        {"ro.product.odm.manufacturer", "ODM_MANUFACTURER"}, {"ro.product.odm.model", "ODM_MODEL"},
        {"ro.product.odm.name", "ODM_NAME"}, {"ro.odm.build.fingerprint", "odm/a/a:16/id/1:user/release-keys"},
        {"ro.product.product.brand", "PRODUCT_BRAND"}, {"ro.product.product.device", "PRODUCT_DEVICE"},
        {"ro.product.product.manufacturer", "PRODUCT_MANUFACTURER"}, {"ro.product.product.model", "PRODUCT_MODEL"},
        {"ro.product.product.name", "PRODUCT_NAME"}, {"ro.product.build.fingerprint", "product/a/a:16/id/1:user/release-keys"},
        {"ro.product.system.brand", "SYSTEM_BRAND"}, {"ro.product.system.device", "SYSTEM_DEVICE"},
        {"ro.product.system.manufacturer", "SYSTEM_MANUFACTURER"}, {"ro.product.system.model", "SYSTEM_MODEL"},
        {"ro.product.system.name", "SYSTEM_NAME"}, {"ro.system.build.fingerprint", "system/a/a:16/id/1:user/release-keys"}
    }) errors += expect_property(profile, expected.first, expected.second);
    return errors;
}

/** Catch omitted system_ext inheritance, rejected explicit fields, and unintended empty-value fallback. */
int system_ext_mapping(const std::string &text) {
    auto document = nlohmann::ordered_json::parse(text);
    auto &device = document["profiles"]["owner"]["device"];
    device["SYSTEM_BRAND"] = "HUAWEI";
    device["SYSTEM_DEVICE"] = "system_device";
    device["SYSTEM_MANUFACTURER"] = "system_maker";
    device["SYSTEM_MODEL"] = "system_model";
    device["SYSTEM_NAME"] = "system_name";
    device["SYSTEM_FINGERPRINT"] = "HUAWEI/a/a:${ANDROID_VERSION}/id/1:user/release-keys";
    const auto before = document.dump();
    const auto inherited = nativeprofile::select_profile(before, "dev.demo.app", 0, "16");
    int errors = 0;
    for (const auto &entry : std::vector<std::pair<const char *, const char *>>{
        {"ro.product.system_ext.brand", "HUAWEI"}, {"ro.product.system_ext.device", "system_device"},
        {"ro.product.system_ext.manufacturer", "system_maker"}, {"ro.product.system_ext.model", "system_model"},
        {"ro.product.system_ext.name", "system_name"}, {"ro.system_ext.build.fingerprint", "HUAWEI/a/a:16/id/1:user/release-keys"}
    }) errors += expect_property(inherited, entry.first, entry.second);
    if (!inherited.matched || document.dump() != before) ++errors;
    device["SYSTEM_EXT_BRAND"] = "HONOR";
    device["SYSTEM_EXT_FINGERPRINT"] = "HONOR/a/a:${ANDROID_VERSION}/id/2:user/release-keys";
    const auto explicit_profile = nativeprofile::select_profile(document.dump(), "dev.demo.app", 0, "15");
    errors += expect_property(explicit_profile, "ro.product.system_ext.brand", "HONOR");
    errors += expect_property(explicit_profile, "ro.system_ext.build.fingerprint", "HONOR/a/a:15/id/2:user/release-keys");
    device["SYSTEM_EXT_BRAND"] = "";
    errors += expect_absent(nativeprofile::select_profile(document.dump(), "dev.demo.app", 0, "16"), "ro.product.system_ext.brand");
    errors += expect_absent(nativeprofile::select_profile(document.dump(), "dev.demo.app", 10, "16"), "ro.product.system_ext.brand");
    device["SYSTEM_EXT_BRAND"] = 7;
    if (nativeprofile::valid_document(document)) ++errors;
    return errors;
}

/** Exercise properties-only identity defaults, literal precedence, legacy fallback. */
int canonical_properties() {
    auto document = nlohmann::ordered_json::parse(R"({"schema":1,"enabled":true,"profiles":{"test":{"cpu":"kirin_9030s","properties":{"ro.product.model":"SCA-AL00","ro.build.fingerprint":"huawei/SCA-AL00/SCA-AL00:${ANDROID_VERSION}/id/1:user/release-keys","ro.build.version.release":"15","ro.soc.model":"Kirin 9030S","ro.product.marketname":"HUAWEI Pura 90 Pro Max"}}},"targets":[{"package":"dev.test.app","profile":"test","user":"all"}]})");
    const auto saved = document.dump();
    auto profile = nativeprofile::select_profile(saved, "dev.test.app:worker", 0, "16");
    int errors = !profile.matched || profile.cpu_file != "kirin_9030s";
    errors += expect_property(profile, "ro.product.brand", "huawei");
    errors += expect_property(profile, "ro.build.fingerprint", "huawei/SCA-AL00/SCA-AL00:16/id/1:user/release-keys");
    errors += expect_property(profile, "ro.build.version.release", "15");
    errors += expect_property(profile, "ro.build.version.sdk", "35");
    errors += expect_property(profile, "ro.board.platform", "Kirin 9030S");
    errors += expect_property(profile, "ro.product.marketname", "HUAWEI Pura 90 Pro Max");
    if (document.dump() != saved) ++errors;
    auto &configured = document["profiles"]["test"];
    configured["properties"]["ro.product.brand"] = "explicit";
    configured["properties"]["ro.build.version.sdk"] = "custom";
    configured["properties"]["ro.product.manufacturer"] = "";
    profile = nativeprofile::select_profile(document.dump(), "dev.test.app", 0, "16");
    errors += expect_property(profile, "ro.product.brand", "explicit");
    errors += expect_property(profile, "ro.build.version.sdk", "custom");
    errors += expect_property(profile, "ro.product.manufacturer", "");
    configured["device"] = {{"MODEL", "legacy"}};
    if (nativeprofile::configured_property(configured, "ro.product.model", "MODEL") != "SCA-AL00") ++errors;
    configured["properties"]["ro.product.model"] = "";
    if (!nativeprofile::configured_property(configured, "ro.product.model", "MODEL").empty()) ++errors;
    configured["properties"].erase("ro.product.model");
    if (nativeprofile::configured_property(configured, "ro.product.model", "MODEL") != "legacy") ++errors;
    profile = nativeprofile::select_profile(document.dump(), "dev.test.app", 0, "16");
    return errors;
}

/** Resolve all five optional identity properties after literal overrides without changing CPU-only profiles. */
int build_attestation_alignment() {
    auto document = nlohmann::ordered_json::parse(R"({"schema":1,"enabled":true,"profiles":{"owner":{"device":{"MODEL":"target-model","BRAND":"target-brand","MANUFACTURER":"target-maker","DEVICE":"target-device","PRODUCT":"target-product"}}},"targets":[{"package":"dev.demo.app","profile":"owner"}]})");
    int errors = 0;
    const std::pair<const char *, const char *> expected[] = {
        {"ro.product.model_for_attestation", "target-model"},
        {"ro.product.brand_for_attestation", "target-brand"},
        {"ro.product.manufacturer_for_attestation", "target-maker"},
        {"ro.product.device_for_attestation", "target-device"},
        {"ro.product.name_for_attestation", "target-product"}
    };
    auto profile = nativeprofile::select_profile_document(document, "dev.demo.app", 0);
    if (!profile.matched || profile.java_attestation.size() != 5 || !profile.java_build.empty()) ++errors;
    for (const auto &entry : expected) errors += expect_property(profile, entry.first, entry.second);
    document["profiles"]["owner"]["properties"] = {
        {"ro.product.manufacturer", "literal-maker"}, {"ro.product.model_for_attestation", "explicit-model"},
        {"ro.product.brand_for_attestation", ""}
    };
    profile = nativeprofile::select_profile_document(document, "dev.demo.app", 0);
    errors += expect_property(profile, "ro.product.manufacturer_for_attestation", "literal-maker");
    errors += expect_property(profile, "ro.product.model_for_attestation", "explicit-model");
    errors += expect_property(profile, "ro.product.brand_for_attestation", "");
    if (nativeprofile::select_profile_document(document, "dev.other.app", 0).matched) ++errors;
    document["profiles"]["owner"] = {{"follow_device", true}, {"cpu", "kirin_9030s"}};
    profile = nativeprofile::select_profile_document(document, "dev.demo.app", 0);
    if (!profile.matched || !profile.properties.empty() || !profile.java_build.empty() || !profile.java_attestation.empty() ||
        profile.cpu_file != "kirin_9030s") ++errors;
    return errors;
}

/** Run selector boundary and identity regressions against production profile parsing. */
int main() {
    const std::string text = R"({"schema":1,"enabled":true,"profiles":{"owner":{"device":{"MODEL":"A","FINGERPRINT":"HUAWEI/a/a:15/id/1:user/release-keys"},"cpu":"kirin_9030s"},"clone":{"device":{"MODEL":"B"}}},"targets":[{"package":"dev.demo.app","profile":"owner","user":"all"},{"package":"dev.demo.app","profile":"clone","user":10}]})";
    int errors = independent_android_version(text) + fingerprint_system_version(text) + android_sdk_alignment(text) + partition_property_mapping(text) + system_ext_mapping(text) + canonical_properties() + build_attestation_alignment();
    auto owner = nativeprofile::select_profile(text, "dev.demo.app:worker", 0);
    auto clone = nativeprofile::select_profile(text, "dev.demo.app:worker", 10);
    if (!owner.matched || owner.key != "owner" || owner.cpu_file != "kirin_9030s") ++errors;
    if (!clone.matched || clone.key != "clone" || clone.cpu_file != "") ++errors;
    if (nativeprofile::select_profile(text, "dev.demo.app.extra", 0).matched) ++errors;
    if (nativeprofile::select_profile("{bad", "dev.demo.app", 0).matched) ++errors;
    auto changed = nlohmann::ordered_json::parse(text);
    changed["profiles"]["owner"]["device"]["MODEL"] = "Updated";
    auto update = nativeprofile::select_profile(changed.dump(), "dev.demo.app", 0);
    if (!update.matched || update.properties[0].second != "Updated") ++errors;
    changed["targets"][0]["cpu"] = false;
    if (!nativeprofile::select_profile(changed.dump(), "dev.demo.app", 0).cpu_file.empty()) ++errors;
    changed["targets"][0]["cpu"] = true;
    changed["cpu_enabled"] = false;
    if (!nativeprofile::select_profile(changed.dump(), "dev.demo.app", 0).cpu_file.empty()) ++errors;
    changed["enabled"] = false;
    if (nativeprofile::select_profile(changed.dump(), "dev.demo.app", 0).matched) ++errors;
    changed = nlohmann::ordered_json::parse(text);
    changed["targets"].push_back(changed["targets"][0]);
    if (nativeprofile::valid_document(changed)) ++errors;
    changed = nlohmann::ordered_json::parse(text);
    changed["profiles"]["unused"] = {{"device", {{"MODEL", 12}}}};
    if (nativeprofile::valid_document(changed)) ++errors;
    if (nativeprofile::identifier("dev..app", true) || nativeprofile::identifier("dev.2app", true) ||
        nativeprofile::identifier("dev/app", true) || nativeprofile::identifier("../cpu")) ++errors;
    changed = nlohmann::ordered_json::parse(text);
    changed["profiles"]["owner"]["cpu"] = "../foreign";
    if (nativeprofile::select_profile(changed.dump(), "dev.demo.app", 0).matched) ++errors;
    changed = nlohmann::ordered_json::parse(text);
    changed["targets"][0]["user"] = "bad";
    if (nativeprofile::select_profile(changed.dump(), "dev.demo.app", 0).matched) ++errors;
    changed = nlohmann::ordered_json::parse(text);
    changed["profiles"]["owner"]["device"]["FINGERPRINT"] = "malformed";
    if (nativeprofile::select_profile(changed.dump(), "dev.demo.app", 0).matched) ++errors;
    changed["profiles"]["owner"]["device"]["FINGERPRINT"] = "HUAWEI/a/a:${UNKNOWN}/id/1:user/release-keys";
    if (nativeprofile::valid_document(changed)) { printf("FAIL unknown fingerprint variable accepted\n"); ++errors; }
    changed = nlohmann::ordered_json::parse(text);
    changed["targets"] = nlohmann::ordered_json::array();
    if (nativeprofile::select_profile(changed.dump(), "dev.demo.app", 0).matched) ++errors;
    changed = nlohmann::ordered_json::parse(text);
    changed["profiles"]["owner"]["device"]["SOC_MODEL"] = "Kirin 9030S";
    changed["profiles"]["owner"]["device"]["SOC_MANUFACTURER"] = "HiSilicon";
    auto platform = nativeprofile::select_profile(changed.dump(), "dev.demo.app", 0);
    errors += expect_property(platform, "ro.board.platform", "Kirin 9030S");
    errors += expect_property(platform, "ro.soc.model", "Kirin 9030S");
    errors += expect_property(platform, "ro.soc.manufacturer", "HiSilicon");
    changed["cpu_enabled"] = false;
    platform = nativeprofile::select_profile(changed.dump(), "dev.demo.app", 0);
    errors += expect_property(platform, "ro.board.platform", "Kirin 9030S");
    if (!platform.cpu_file.empty()) ++errors;
    changed["profiles"]["owner"]["device"]["PLATFORM"] = "kirin9030s";
    platform = nativeprofile::select_profile(changed.dump(), "dev.demo.app", 0);
    errors += expect_property(platform, "ro.board.platform", "kirin9030s");
    changed["profiles"]["owner"]["device"]["PLATFORM"] = "";
    changed["profiles"]["owner"]["device"].erase("SOC_MODEL");
    changed["profiles"]["owner"]["device"]["HARDWARE"] = "Kirin 9030S";
    platform = nativeprofile::select_profile(changed.dump(), "dev.demo.app", 0);
    errors += expect_property(platform, "ro.board.platform", "Kirin 9030S");
    if (nativeprofile::select_profile(changed.dump(), "dev.demo.app.extra", 0).matched) ++errors;
    for (const auto &property : clone.properties) if (property.first == "ro.board.platform") ++errors;
    printf("profile boundary failures=%d\n", errors);
    return errors ? 1 : 0;
}
