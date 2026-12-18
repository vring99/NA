#include <cstdio>
#include <fstream>
#include <sstream>
#include "vendor_identity.hpp"
#include "property_area.hpp"
#include "property_context.hpp"
namespace fixture {
#include "property-area-fixture.inc"
}

/** Exercise configured assignments and source-only cleanup after carrying shared groups into the device config. */
int main(int argc, char **argv) {
    if (argc != 5) return 2;
    std::ifstream input(argv[1]), expected_input(argv[2]);
    nlohmann::ordered_json payload, expected;
    input >> payload; expected_input >> expected;
    auto document = payload["config"];
    if (payload.contains("property_removal_groups"))
        document["property_removal_groups"] = payload["property_removal_groups"];
    document["cpu_enabled"] = true;
    auto &scheme = document["profiles"]["oppo_pad4_pro_coloros"];
    scheme["properties"] = expected;
    document["targets"] = {{{"package", "dev.test.app"}, {"profile", "oppo_pad4_pro_coloros"}, {"user", 0}, {"cpu", true}}};
    document["cpu_enabled"] = true;
    const nativeprofile::DeviceIdentity source{"OnePlus", "OPPO"};
    auto profile = nativeprofile::select_profile(document.dump(), "dev.test.app:worker", 0, "", source);
    if (!profile.matched) { printf("FAIL full property catalog rejected\n"); return 1; }
    unsigned failures = !profile.cpu_file.empty();
    for (auto field = expected.begin(); field != expected.end(); ++field) {
        bool matched = false;
        for (const auto &property : profile.properties)
            if (property.first == field.key()) matched = property.second == field->get<std::string>();
        if (!matched) { printf("FAIL configured property omitted: %s\n", field.key().c_str()); ++failures; }
    }
    // A configured cross-brand key, even an explicit empty value, must survive the generic cleanup.
    scheme["device"]["BRAND"] = "HUAWEI";
    scheme["device"]["MANUFACTURER"] = "HUAWEI";
    scheme["device"].erase("FINGERPRINT");
    scheme["properties"] = {{"ro.vendor.oplus.market.name", "configured"}, {"ro.vivo.os.version", ""},
        {"ro.miui.ui.version.name", "configured"}, {"ro.nubia.version", "configured"}};
    profile = nativeprofile::select_profile(document.dump(), "dev.test.app", 0, "", source);
    const nativeprofile::VendorRemovalPolicy policy(profile);
    for (const auto &property : profile.properties) {
        failures += nativeprofile::remove_vendor_property(profile, property.first, "original");
        failures += policy.removes(property.first, "original");
    }
    nativeprofile::add_vendor_identity_overrides(profile, nativeprofile::oplus_identity_mask);
    nativeprofile::add_vivo_identity_overrides(profile, nativeprofile::vivo_identity_mask);
    for (const auto &property : profile.properties)
        if (property.first == "ro.vendor.oplus.market.name") failures += property.second != "configured";
    failures += !policy.removes("ro.vendor.oplus.unconfigured", "original");
    failures += policy.removes("ro.vivo.unconfigured", "original");
    failures += policy.removes("ro.miui.unconfigured", "original");
    failures += policy.removes("ro.nubia.unconfigured", "original");
    // A fresh policy resumes the source group's removal rather than retaining an old assignment exception.
    auto other = profile; other.explicit_properties.clear();
    const nativeprofile::VendorRemovalPolicy other_policy(other);
    failures += !other_policy.removes("ro.vendor.oplus.market.name", "original");
    failures += nativeprofile::select_profile(document.dump(), "dev.test.app", 10).matched;
    failures += nativeprofile::select_profile(document.dump(), "dev.test.other", 0).matched;
    for (const char *key : {"bad/key", "bad..key", ".bad", "bad.", "bad key"}) {
        auto invalid = document; invalid["profiles"]["oppo_pad4_pro_coloros"]["properties"] = {{key, "value"}};
        failures += nativeprofile::valid_document(invalid);
    }
    for (const auto &value : {nlohmann::ordered_json(42), nlohmann::ordered_json(std::string(92, 'x')),
                              nlohmann::ordered_json("line\nbreak"), nlohmann::ordered_json(std::string("bad\0value", 9))}) {
        auto invalid = document; invalid["profiles"]["oppo_pad4_pro_coloros"]["properties"] = {{"ro.any.vendor.key", value}};
        failures += nativeprofile::valid_document(invalid);
    }
    // Read-only and ABI properties receive the same treatment as every other configured key.
    fixture::Fixture area; area.bytes.resize(128 * 1024); area.add("ro.product.model", "original");
    for (auto field = expected.begin(); field != expected.end(); ++field) {
        if (field.key() == "ro.product.model") continue;
        if (!nativeprofile::property_area::insert(area.bytes.data(), area.bytes.size(), field.key(), field->get<std::string>())) ++failures;
    }
    std::vector<nativeprofile::property_area::Entry> entries;
    failures += !nativeprofile::property_area::inspect(area.bytes.data(), area.bytes.size(), entries);
    for (auto field = expected.begin(); field != expected.end(); ++field) {
        if (field.key() == "ro.product.model") continue;
        failures += !fixture::find(area.bytes, field.key());
        const auto found = std::find_if(entries.begin(), entries.end(), [&](const auto &entry) { return entry.name == field.key(); });
        failures += found == entries.end() || std::string(area.bytes.c_str() + found->record + 4) != field->get<std::string>();
    }
    const auto saved = area.bytes;
    failures += nativeprofile::property_area::insert(area.bytes.data(), area.bytes.size(), "ro.product.model", "duplicate");
    failures += area.bytes != saved;
    auto full = area.bytes;
    fixture::word(full, 0, static_cast<uint32_t>(full.size() - 128));
    const auto before_failure = full;
    failures += nativeprofile::property_area::insert(full.data(), full.size(), "ro.new.no_capacity", "value");
    failures += full != before_failure;
    failures += !nativeprofile::property_area::remove(area.bytes, {});
    failures += !nativeprofile::property_area::inspect(area.bytes.data(), area.bytes.size(), entries, true);
    std::ifstream context_input(argv[3], std::ios::binary), cases_input(argv[4]);
    std::stringstream bytes; bytes << context_input.rdbuf();
    nlohmann::ordered_json cases; cases_input >> cases;
    for (auto item = cases.begin(); item != cases.end(); ++item) {
        const auto blob = bytes.str(); nativeprofile::property_context::Reader reader(blob);
        if (reader.context(item.key()) != item->get<std::string>()) { printf("FAIL context %s\n", item.key().c_str()); ++failures; }
    }
    const auto blob = bytes.str();
    for (size_t length = 0; length < blob.size(); ++length) {
        const auto truncated = blob.substr(0, length); nativeprofile::property_context::Reader reader(truncated);
        failures += !reader.context("ro.product.model").empty();
    }
    for (size_t offset = 12; offset <= 20; offset += 4) {
        auto corrupt = blob; const uint32_t bad = 0xfffffffcu; memcpy(corrupt.data() + offset, &bad, 4);
        nativeprofile::property_context::Reader reader(corrupt);
        if (offset != 16) failures += !reader.context("ro.product.model").empty();
    }
    document["enabled"] = false;
    failures += nativeprofile::select_profile(document.dump(), "dev.test.app", 0).matched;
    printf("configured property failures=%u imported=%zu CPU passthrough=%d\n", failures, expected.size(), scheme["cpu"] == "");
    return failures ? 1 : 0;
}
