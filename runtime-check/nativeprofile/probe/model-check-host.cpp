#include <cstdio>
#include <fstream>
#include <map>
#include "vendor_identity.hpp"
#include "android_version_sync.hpp"
#include "backend_plan.hpp"
#include "cosa_scope.hpp"

using Json = nlohmann::ordered_json;

/** Supply root-side display properties without requiring Android property services on the host. */
std::map<std::string, std::string> property_dump() {
    return {{"ro.build.version.release", "16"}, {"ro.product.brand", "OnePlus"}};
}

#include "model-check-under-test.inc"

/** Check the actual built-in profile and ensure it cannot modify a phone's identity or version. */
int local_profile_checks(const char *catalog_path) {
    std::ifstream input(catalog_path);
    Json catalog;
    if (!input || !(input >> catalog)) return 1;
    auto doc = catalog.at("config");
    doc["property_removal_groups"] = catalog.at("property_removal_groups");
    const std::string key = "local_kirin_9030s";
    const auto &scheme = doc.at("profiles").at(key);
    if (!scheme.value("follow_device", false) || !scheme.value("cpu_enabled", false) ||
        scheme.at("cpu") != "kirin_9030s" || !catalog.at("cpu").contains("kirin_9030s")) return 1;
    const bool has_directory_data = scheme.contains("cpu_sysfs") && !scheme["cpu_sysfs"].empty();
    // This fixture checks CPU-only behavior; the current catalog separately opts into SYS by default.
    doc["sys_enabled"] = false;
    doc["targets"] = {{{"profile", key}, {"package", "dev.demo.app"}}};
    const auto original = doc;
    int errors = 0;
    for (const char *brand : {"OnePlus", "Xiaomi", "vivo", "nubia", "HUAWEI"}) {
        const auto p = nativeprofile::select_profile_document(doc, "dev.demo.app", 0, "16", {brand, brand});
        if (!p.matched || p.cpu_file != "kirin_9030s" || nativeprofile::property_view_requested(p) ||
            !p.java_build.empty() || !p.properties.empty() || p.huawei_framework.enabled || p.defer_brand ||
            p.grouped_property_removal || !p.cpu_sysfs.empty() || !p.cpu_sysfs_missing.empty() ||
            !p.cpu_sysfs_absent_paths.empty() || nativeprofile::vendor_policy(p) != nativeprofile::VendorPolicy::unchanged ||
            nativeprofile::xiaomi_policy(p) != nativeprofile::XiaomiPolicy::unchanged ||
            nativeprofile::vivo_policy(p) != nativeprofile::VivoPolicy::unchanged ||
            nativeprofile::nubia_policy(p) != nativeprofile::NubiaPolicy::unchanged) ++errors;
    }
    std::string version, rules, error;
    nativeprofile::BackendPlan plan;
    const auto status = model_check(doc, Json::object());
    if (status.at("state") != "follow_device" || !status.at("fingerprint_mismatches").empty() ||
        !resolve_omk_version(doc, version, error) || version != "auto" ||
        !nativeprofile::version_sync::resolve_rs_versions(doc, rules, error) || !rules.empty() ||
        nativeprofile::cosa::needs_pause(doc, 0) || !nativeprofile::backend_plan(doc, plan) ||
        !plan.cpu || plan.cpu_directory != has_directory_data || doc != original) ++errors;
    for (int mode = 0; mode < 7; ++mode) {
        auto off = doc;
        if (mode == 0) off["enabled"] = false;
        if (mode == 1) off["cpu_enabled"] = false;
        if (mode == 2) off["profiles"][key]["cpu_enabled"] = false;
        if (mode == 3) off["targets"][0]["cpu"] = false;
        if (mode == 4) off["model_enabled"] = false;
        if (mode == 5) off["targets"][0]["enabled"] = false;
        if (mode == 6) {
            off["profiles"][key]["cpu"] = "";
            off["profiles"][key].erase("cpu_sysfs");
            off["profiles"][key].erase("cpu_sysfs_absent_paths");
        }
        if (nativeprofile::select_profile_document(off, "dev.demo.app", 0).matched ||
            !nativeprofile::backend_plan(off, plan) || plan.cpu || plan.file_view || plan.cpu_directory) ++errors;
    }
    for (const char *field : {"device", "properties", "long_properties", "java_build", "huawei_framework",
            "remove_properties", "remove_property_keywords", "remove_property_groups", "cpu_sysfs_absent_paths"}) {
        auto conflicting = doc;
        conflicting["profiles"][key][field] = Json::object();
        if (nativeprofile::valid_document(conflicting)) ++errors;
    }
    auto conflicting = doc;
    conflicting["profiles"][key]["follow_device"] = "true";
    if (nativeprofile::valid_document(conflicting)) ++errors;
    doc["profiles"]["custom"] = {{"properties", {{"ro.product.model", "Other"}}}};
    doc["targets"].push_back({{"profile", "custom"}, {"package", "dev.demo.other"}});
    const auto mixed = model_check(doc, Json::object());
    if (mixed["profile"] != "custom" || mixed["state"] != "warning") ++errors;
    std::printf("local-device catalog failures=%d\n", errors);
    return errors;
}

/** Exercise both configuration formats, the local-device catalog, OMK and identity mismatch reporting. */
int main(int argc, char **argv) {
    auto document = Json::parse(R"({"schema":1,"enabled":true,"profiles":{"huawei":{"device":{"BRAND":"HUAWEI","MANUFACTURER":"HUAWEI","MODEL":"SCA-AL00","ANDROID_VERSION":"15","FINGERPRINT":"HUAWEI/SCA-AL00/SCA-AL00:OpenHarmony-6.1.1.125/OHOS.6.1.1.125/6.1.1.125:user/release-keys"}}},"targets":[{"package":"dev.demo.app","profile":"huawei","user":"all"}]})");
    Json runtime = {{"apps", Json::array()}};
    int errors = argc == 2 ? local_profile_checks(argv[1]) : 0;
    auto result = model_check(document, runtime);
    if (result["state"] != "not_checked" || !result["fingerprint_mismatches"].empty() || result["build"]["ANDROID_VERSION"] != "15") {
        printf("FAIL independent Android version: %s\n", result.dump().c_str());
        ++errors;
    }
    runtime["apps"].push_back({{"profile", "huawei"}, {"startup", {{"property_verified", true}, {"vendor_policy", 1}, {"vivo_policy", 1}}}});
    if (model_check(document, runtime)["state"] != "pass") ++errors;
    auto &device = document["profiles"]["huawei"]["device"];
    device["FINGERPRINT"] = "HUAWEI/SCA-AL00/SCA-AL00:${ANDROID_VERSION}/OHOS.6.1.1.125/6.1.1.125:user/release-keys";
    result = model_check(document, runtime);
    if (result["state"] != "pass" || result["build"]["FINGERPRINT"] != "HUAWEI/SCA-AL00/SCA-AL00:16/OHOS.6.1.1.125/6.1.1.125:user/release-keys" ||
        result["build"]["ANDROID_VERSION"] != "15") {
        printf("FAIL fingerprint must use system 16 independently of configured Android 15: %s\n", result.dump().c_str());
        ++errors;
    }
    if (device["FINGERPRINT"] != "HUAWEI/SCA-AL00/SCA-AL00:${ANDROID_VERSION}/OHOS.6.1.1.125/6.1.1.125:user/release-keys") ++errors;
    device.erase("ANDROID_VERSION");
    if (model_check(document, runtime)["state"] != "pass") ++errors;
    device["BRAND"] = "WrongBrand";
    result = model_check(document, runtime);
    if (result["state"] != "warning" || result["fingerprint_mismatches"].size() != 1 || result["fingerprint_mismatches"][0]["field"] != "BRAND") ++errors;
    device["FINGERPRINT"] = "malformed";
    if (model_check(document, runtime)["message"] != "配置无效，暂不能进行机型交叉检测。") ++errors;
    auto canonical = Json::parse(R"({"schema":1,"enabled":true,"profiles":{"huawei":{"properties":{"ro.product.brand":"huawei","ro.product.manufacturer":"huawei","ro.product.model":"SCA-AL00","ro.build.version.release":"15","ro.build.fingerprint":"huawei/SCA-AL00/SCA-AL00:OpenHarmony-6.1.1.125/OHOS.6.1.1.125/6.1.1.125:user/release-keys"}}},"targets":[{"package":"dev.demo.app","profile":"huawei","user":"all"}]})");
    const auto before = canonical.dump();
    result = model_check(canonical, runtime);
    if (result["state"] != "pass" || result["build"]["BRAND"] != "huawei" || result["build"]["ANDROID_VERSION"] != "15" || canonical.dump() != before) ++errors;
    std::string version, error;
    if (!resolve_omk_version(canonical, version, error) || version != "15" || !error.empty()) ++errors;
    auto cpu_only = canonical;
    cpu_only["model_enabled"] = false;
    cpu_only["cpu_enabled"] = true;
    if (model_check(cpu_only, runtime)["state"] != "disabled" ||
        !resolve_omk_version(cpu_only, version, error) || version != "auto") ++errors;
    canonical["profiles"]["huawei"]["device"] = {{"BRAND", "obsolete"}, {"ANDROID_VERSION", "14"}};
    if (model_check(canonical, runtime)["state"] != "pass" || !resolve_omk_version(canonical, version, error) || version != "15") ++errors;
    canonical["profiles"]["huawei"]["properties"]["ro.build.version.release"] = "";
    if (!resolve_omk_version(canonical, version, error) || version != "auto") ++errors;
    canonical["profiles"]["huawei"]["properties"]["ro.product.brand"] = "WrongBrand";
    if (model_check(canonical, runtime)["state"] != "warning") ++errors;
    canonical["profiles"]["huawei"]["properties"]["ro.build.version.release"] = "invalid";
    if (resolve_omk_version(canonical, version, error) || error != "invalid_android_version") ++errors;
    canonical["profiles"]["huawei"]["properties"]["ro.build.version.release"] = "15";
    canonical["profiles"]["other"] = {{"properties", {{"ro.build.version.release", "16"}}}};
    canonical["targets"].push_back({{"package", "dev.other.app"}, {"profile", "other"}});
    if (resolve_omk_version(canonical, version, error) || error != "conflicting_android_versions") ++errors;
    printf("model check failures=%d\n", errors);
    return errors ? 1 : 0;
}
