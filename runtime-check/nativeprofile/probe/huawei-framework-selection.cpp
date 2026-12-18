#include <cstdio>
#include "runtime/huawei-framework.hpp"

/** Cover production metadata validation, model/target revocation and ordinary/isolated UID scope without emulating ART. */
int main() {
    using Json = nlohmann::ordered_json;
    unsigned checks = 0, failures = 0;
    /** Count each independent selection or rejection result. */
    const auto check = [&](bool condition, const char *message) {
        ++checks;
        std::printf("%s %s\n", condition ? "PASS" : "FAIL", message);
        if (!condition) ++failures;
    };
    auto document = Json::parse(R"({
        "schema":1,"enabled":true,"cpu_enabled":false,"sys_enabled":false,
        "profiles":{"huawei":{"properties":{"ro.product.brand":"HUAWEI","ro.product.manufacturer":"HUAWEI"}}},
        "targets":[{"package":"io.nativeprofile.hwframeworkfixture","profile":"huawei","user":0}]
    })");
    /** Select through the same production gate used by the runtime. */
    const auto select = [&](const Json &config, const char *process = "io.nativeprofile.hwframeworkfixture", int user = 0) {
        return nativeprofile::select_profile_document(config, process, user, "15", {"Redmi", "Xiaomi"});
    };
    check(select(document).matched && !select(document).huawei_framework.enabled,
          "legacy profiles do not acquire vendor classes from a brand string");
    const Json metadata = {{"os_brand", "harmony"}, {"emui_sdk", 31}, {"emui_sub_sdk", 15}};
    document["profiles"]["huawei"]["huawei_framework"] = metadata;
    const auto before = document.dump();
    const auto profile = select(document);
    check(profile.matched && profile.huawei_framework.enabled &&
          profile.huawei_framework.os_brand == "harmony" && profile.huawei_framework.emui_sdk == 31 &&
          profile.huawei_framework.emui_sub_sdk == 15, "captured framework values pass unchanged through production selection");
    check(document.dump() == before, "selection leaves the signed configuration unchanged");
    check(select(document, "io.nativeprofile.hwframeworkfixture:isolated").huawei_framework.enabled,
          "selected package subprocesses receive the same explicit metadata");
    check(!select(document, "io.nativeprofile.hwframeworkfixture.extra").huawei_framework.enabled,
          "similar unselected package remains unchanged");
    check(!select(document, "io.nativeprofile.hwframeworkfixture", 10).huawei_framework.enabled,
          "unselected Android user remains unchanged");
    for (const auto flag : {"enabled", "model_enabled"}) {
        auto changed = document;
        changed[flag] = false;
        check(!select(changed).huawei_framework.enabled, "global/model disable revokes framework compatibility");
    }
    auto changed = document;
    changed["targets"][0]["enabled"] = false;
    check(!select(changed).huawei_framework.enabled, "target disable revokes framework compatibility");
    for (const Json &invalid : std::vector<Json>{
             nullptr, true, "harmony", Json::array(), Json::object(),
             {{"os_brand", "harmony"}, {"emui_sdk", "31"}, {"emui_sub_sdk", 15}},
             {{"os_brand", "harmony"}, {"emui_sdk", true}, {"emui_sub_sdk", 15}},
             {{"os_brand", "harmony"}, {"emui_sdk", -1}, {"emui_sub_sdk", 15}},
             {{"os_brand", "harmony"}, {"emui_sdk", 31}, {"emui_sub_sdk", 1025}},
             {{"os_brand", "harmony\n"}, {"emui_sdk", 31}, {"emui_sub_sdk", 15}},
             {{"os_brand", ""}, {"emui_sdk", 31}, {"emui_sub_sdk", 15}},
             {{"os_brand", "harmony"}, {"emui_sdk", 31}, {"emui_sub_sdk", 15}, {"unexpected", 1}}
         }) {
        auto broken = document;
        broken["profiles"]["huawei"]["huawei_framework"] = invalid;
        check(!nativeprofile::valid_document(broken), "malformed or unbounded framework metadata is rejected");
    }
    using nativeprofile::huawei_framework::requested;
    for (unsigned uid : {10000u, 10255u, 90000u, 99000u, 110255u, 199000u})
        check(requested(profile, false, uid, uid), "real ordinary and isolated application UIDs are permitted");
    for (unsigned uid : {0u, 1000u, 9999u, 100000u})
        check(!requested(profile, false, uid, uid), "root/system identities are excluded");
    check(!requested(profile, true, 10255, 10255), "child Zygote itself is excluded");
    check(!requested(profile, false, 10255, 0), "elevated effective identity is excluded");
    check(!requested(nativeprofile::Profile{}, false, 10255, 10255), "unmatched caller remains unchanged");
    std::printf("framework selection checks=%u failures=%u\n", checks, failures);
    return failures ? 1 : 0;
}
