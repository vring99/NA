#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include "android_version_sync.hpp"

using Json = nlohmann::ordered_json;

/** Stop at a failed observable synchronization contract. */
void require(bool result, const char *name) {
    if (!result) { fprintf(stderr, "FAIL %s\n", name); std::exit(1); }
    printf("PASS %s\n", name);
}

/** Exercise production version export across both schemas and catalogs with optional shared removal groups. */
int main(int argc, char **argv) {
    auto document = Json::parse(R"({"schema":1,"enabled":true,"cpu_enabled":false,
        "profiles":{"legacy":{"device":{"ANDROID_VERSION":"15"}},
                    "literal":{"properties":{"ro.build.version.release":"8.1"}}},
        "targets":[{"package":"com.example.one","profile":"legacy"},
                   {"package":"com.example.two","profile":"literal"}]})");
    std::string rules, error, value;
    require(nativeprofile::version_sync::resolve_rs_versions(document, rules, error) &&
        rules == "com.example.one=15.0.0\ncom.example.two=8.1.0\n", "both profile formats and per-package full versions");
    for (const auto &entry : std::vector<std::pair<std::string, std::string>>{
        {"17", "17.0.0"}, {"15.1", "15.1.0"}, {"08.01.02", "8.1.2"}, {"99.99.99", "99.99.99"}})
        require(nativeprofile::version_sync::rs_release(entry.first, value) && value == entry.second, "RS-compatible release normalization");
    for (const char *invalid : {"", "0", "-1", "100", "17.100.0", "17.0.100", "17.0.0.1", "17..0", "17beta", "170000", "17\n"})
        require(!nativeprofile::version_sync::rs_release(invalid, value), "reject invalid versions and encoded values");
    auto changed = document;
    changed["profiles"]["legacy"]["properties"] = {{"ro.build.version.release", "16.0.1"}};
    require(nativeprofile::version_sync::resolve_rs_versions(changed, rules, error) &&
        rules.find("com.example.one=16.0.1\n") == 0, "literal settings override legacy aliases");
    changed["profiles"]["legacy"]["properties"]["ro.build.version.release"] = "";
    require(nativeprofile::version_sync::resolve_rs_versions(changed, rules, error) &&
        rules == "com.example.two=8.1.0\n", "explicit empty release removes only the NA-owned override");
    changed = document; changed["enabled"] = false;
    require(nativeprofile::version_sync::resolve_rs_versions(changed, rules, error) && rules.empty(), "disabled NA exports an empty policy");
    changed = document; changed["targets"][1]["enabled"] = false;
    require(nativeprofile::version_sync::resolve_rs_versions(changed, rules, error) &&
        rules == "com.example.one=15.0.0\n", "disabled targets are excluded independently of CPU settings");
    changed = document; changed["targets"][1]["package"] = "com.example.one"; changed["targets"][1]["user"] = 10;
    require(!nativeprofile::version_sync::resolve_rs_versions(changed, rules, error) && rules.empty() &&
        error == "conflicting_package_android_versions", "conflicting Android users never produce a partial RS policy");
    changed["profiles"]["literal"]["properties"]["ro.build.version.release"] = "15.0.0";
    require(nativeprofile::version_sync::resolve_rs_versions(changed, rules, error) &&
        rules == "com.example.one=15.0.0\n", "equivalent releases across Android users collapse to one package");
    changed["profiles"]["literal"]["properties"]["ro.build.version.release"] = "";
    require(!nativeprofile::version_sync::resolve_rs_versions(changed, rules, error), "fixed versus default across users is rejected");
    changed = document; changed["profiles"]["legacy"]["device"]["ANDROID_VERSION"] = "OpenHarmony";
    require(!nativeprofile::version_sync::resolve_rs_versions(changed, rules, error) && rules.empty(), "custom OS labels cannot overwrite RS settings");
    require(!nativeprofile::version_sync::resolve_rs_versions(Json::parse("{", nullptr, false), rules, error), "malformed configuration fails safely");
    if (argc == 2) {
        std::ifstream input(argv[1]);
        const auto catalog = Json::parse(std::string(std::istreambuf_iterator<char>(input), {}));
        auto configured = catalog["config"];
        if (catalog.contains("property_removal_groups"))
            configured["property_removal_groups"] = catalog["property_removal_groups"];
        std::string huawei;
        for (auto profile = configured["profiles"].begin(); profile != configured["profiles"].end(); ++profile)
            if (nativeprofile::configured_property(*profile, "ro.product.brand", "BRAND") == "HUAWEI" &&
                profile.key() == "huawei_aln_an00_maple_android14" &&
                nativeprofile::configured_property(*profile, "ro.build.version.release", "ANDROID_VERSION") == "14")
                huawei = profile.key();
        require(!huawei.empty(), "restored Huawei 9020 uses Android 14 in the server catalog");
        for (auto &target : configured["targets"]) target["profile"] = huawei;
        require(nativeprofile::version_sync::resolve_rs_versions(configured, rules, error) &&
            rules.find("com.liuzh.deviceinfo=14.0.0\n") != std::string::npos &&
            rules.find("com.tencent.tmgp.dfm=14.0.0\n") != std::string::npos, "restored Huawei 9020 exports Android release 14 independently of SDK 34");
    }
}
