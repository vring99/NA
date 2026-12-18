#include <cstdio>
#include <fstream>
#include <iterator>
#include "profile.hpp"

unsigned checks = 0, failures = 0;

/** Keep every selection, source and malformed-input failure visible in the fixture result. */
void check(bool condition, const char *name) {
    ++checks;
    if (!condition) { ++failures; std::fprintf(stderr, "FAIL %s\n", name); }
}

/** Exercise actual catalog parsing without modifying saved profiles or copying Java data into native properties. */
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    std::ifstream stream(argv[1], std::ios::binary);
    const std::string text{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
    auto payload = nlohmann::ordered_json::parse(text);
    auto document = payload["config"];
    // InstallConfig carries the shared sibling catalog into the device configuration before sealing.
    if (payload.contains("property_removal_groups")) document["property_removal_groups"] = payload["property_removal_groups"];
    document["enabled"] = document["model_enabled"] = true;
    const char *key = "huawei_bra_al00_mate60_android12";
    document["targets"].push_back({{"package", "io.nativeprofile.identityfixture"}, {"profile", key}, {"user", 0}, {"cpu", false}});
    const auto before = document.dump();
    check(nativeprofile::valid_document(document), "actual server catalog is valid after its normal group carry");
    auto selected = nativeprofile::select_profile_document(document, "io.nativeprofile.identityfixture:worker", 0, "15");
    check(selected.matched && selected.java_build.size() == 4, "captured Java strings resolve for the selected target");
    check(document.dump() == before, "selection retains original saved bytes");
    std::map<std::string, std::string> java(selected.java_build.begin(), selected.java_build.end());
    std::map<std::string, std::string> properties(selected.properties.begin(), selected.properties.end());
    check(java["SKU"] == "unknown" && java["ODM_SKU"] == "BRA-AL00", "Java SKU fields retain captured values");
    check(!properties.count("ro.boot.hardware.sku"), "Java SKU does not invent an absent native property");
    check(properties["ro.boot.hardware"] == "kirin9000s" && properties["ro.baseband"] == "unknown",
          "hardware and baseband still come through the production selector");
    check(!properties.count("ro.hardware.vulkan"), "the catalog leaves the Vulkan driver unchanged");
    check(selected.cpu_file.empty() && !selected.java_build.empty(), "CPU off does not disable Java identity");
    check(nativeprofile::select_profile_document(document, "io.nativeprofile.other", 0, "15").java_build.empty(),
        "unselected package retains its Java fields");
    check(nativeprofile::select_profile_document(document, "io.nativeprofile.identityfixture", 10, "15").java_build.empty(),
        "unselected Android user retains its Java fields");
    auto disabled = document;
    disabled["model_enabled"] = false;
    check(nativeprofile::select_profile_document(disabled, "io.nativeprofile.identityfixture", 0, "15").java_build.empty(),
        "model off disables Java-only overrides");
    disabled = document;
    disabled["targets"].back()["enabled"] = false;
    check(nativeprofile::select_profile_document(disabled, "io.nativeprofile.identityfixture", 0, "15").java_build.empty(),
        "disabled target retains Java fields");
    for (auto invalid : std::vector<nlohmann::ordered_json>{nullptr, false, nlohmann::ordered_json::array(),
        {{"IS_MIUI", false}}, {{"SKU", 1}}, {{"SKU", std::string("a\0b", 3)}},
        {{"SKU", "a\nb"}}, {{"SKU", std::string(4097, 'x')}}}) {
        auto broken = document;
        broken["profiles"][key]["java_build"] = invalid;
        check(!nativeprofile::valid_document(broken), "invalid Java fields rejected by the native schema");
    }
    std::printf("Java identity selection checks=%u failures=%u\n", checks, failures);
    return failures ? 1 : 0;
}
