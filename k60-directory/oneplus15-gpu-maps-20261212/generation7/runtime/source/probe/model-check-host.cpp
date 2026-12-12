#include <cstdio>
#include <map>
#include "vendor_identity.hpp"

using Json = nlohmann::ordered_json;

/** Supply root-side display properties without requiring Android property services on the host. */
std::map<std::string, std::string> property_dump() {
    return {{"ro.build.version.release", "16"}, {"ro.product.brand", "OnePlus"}};
}

#include "model-check-under-test.inc"

/** Exercise both configuration formats, independent releases, OMK lookup and real identity mismatch reporting. */
int main() {
    auto document = Json::parse(R"({"schema":1,"enabled":true,"profiles":{"huawei":{"device":{"BRAND":"HUAWEI","MANUFACTURER":"HUAWEI","MODEL":"SCA-AL00","ANDROID_VERSION":"15","FINGERPRINT":"HUAWEI/SCA-AL00/SCA-AL00:OpenHarmony-6.1.1.125/OHOS.6.1.1.125/6.1.1.125:user/release-keys"}}},"targets":[{"package":"dev.demo.app","profile":"huawei","user":"all"}]})");
    Json runtime = {{"apps", Json::array()}};
    int errors = 0;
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
