#include <cstdio>
#include "runtime/deferred-brand.hpp"

unsigned checks = 0, failures = 0;

/** Report actual production selector and UID policy results without emulating Android lifecycle callbacks. */
void check(bool condition, const char *name) {
    ++checks;
    if (!condition) { ++failures; std::fprintf(stderr, "FAIL %s\n", name); }
}

/** Cover default-off behavior, exact process/user scope, malformed flags and ordinary-app-only execution. */
int main() {
    using Json = nlohmann::ordered_json;
    using nativeprofile::select_profile_document;
    auto document = Json::parse(R"({
        "schema":1,"enabled":true,"cpu_enabled":false,"sys_enabled":false,
        "profiles":{"huawei":{"properties":{"ro.product.brand":"HUAWEI","ro.product.manufacturer":"HUAWEI"}}},
        "targets":[{"package":"com.eltavine.duckdetector","profile":"huawei","user":0}]
    })");
    const nativeprofile::DeviceIdentity source{"Redmi", "Xiaomi"};
    auto select = [&](const Json &config, const char *process = "com.eltavine.duckdetector", int user = 0) {
        return select_profile_document(config, process, user, "15", source);
    };
    check(select(document).matched && !select(document).defer_brand, "legacy targets remain immediate");
    document["targets"][0]["defer_brand"] = true;
    const auto before = document.dump();
    const auto profile = select(document);
    check(profile.matched && profile.defer_brand && profile.cpu_file.empty(), "explicit CPU-off target enables startup compatibility");
    check(document.dump() == before, "selection leaves the saved configuration unchanged");
    check(!select(document, "com.eltavine.duckdetector:service").defer_brand, "secondary process stays immediate");
    check(!select(document, "com.eltavine.duckdetector.extra").defer_brand, "similar package does not match");
    check(!select(document, "com.eltavine.duckdetector", 10).defer_brand, "unselected Android user is excluded");
    auto other = document;
    other["targets"][0]["package"] = "io.nativeprofile.other";
    check(select(other, "io.nativeprofile.other").matched &&
        !select(other, "io.nativeprofile.other").defer_brand, "another selected app cannot opt into the Duck-specific path");
    for (const auto flag : {"enabled", "model_enabled"}) {
        auto disabled = document;
        disabled[flag] = false;
        check(!select(disabled).defer_brand, "global or model disable revokes startup compatibility");
    }
    auto disabled = document;
    disabled["targets"][0]["enabled"] = false;
    check(!select(disabled).defer_brand, "target disable revokes startup compatibility");
    disabled = document;
    disabled["targets"][0]["defer_brand"] = false;
    check(select(disabled).matched && !select(disabled).defer_brand, "explicit false restores immediate behavior");
    for (const auto &invalid : std::vector<Json>{nullptr, 1, "true", Json::array(), Json::object()}) {
        auto broken = document;
        broken["targets"][0]["defer_brand"] = invalid;
        check(!nativeprofile::valid_document(broken), "nonboolean compatibility flag is rejected");
    }
    using nativeprofile::deferred_brand::requested;
    check(requested(profile, false, 10000, 10000) && requested(profile, false, 110268, 110268),
        "ordinary app UIDs in each Android user are permitted");
    check(!requested(profile, true, 10268, 10268), "child Zygote is excluded");
    for (unsigned uid : {0u, 1000u, 9999u, 90000u, 99000u, 100000u, 199000u})
        check(!requested(profile, false, uid, uid), "root, system and isolated identities are excluded");
    check(!requested(profile, false, 10268, 0), "elevated effective UID is excluded");
    check(!requested(nativeprofile::Profile{}, false, 10268, 10268), "unmatched caller is excluded");
    std::printf("Deferred brand selection checks=%u failures=%u\n", checks, failures);
    return failures ? 1 : 0;
}
