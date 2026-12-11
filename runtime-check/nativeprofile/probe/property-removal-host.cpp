#include <cstdio>
#include <fstream>
#include <sstream>
#include "vendor_identity.hpp"

using Json = nlohmann::ordered_json;
static unsigned checks = 0, failures = 0;

/** Report contract failures without deriving expected outcomes from the production matcher. */
static void check(bool condition, const char *message) {
    ++checks;
    if (!condition) { ++failures; std::printf("FAIL %s\n", message); }
}

/** Build a minimal valid scheme document that reaches the real package/user selector. */
static Json document() {
    return {{"schema", 1}, {"enabled", true}, {"profiles", {{"huawei", {
        {"properties", {{"ro.product.brand", "HUAWEI"}, {"ro.product.manufacturer", "HUAWEI"}}}}}}},
        {"targets", {{{"package", "dev.test.app"}, {"profile", "huawei"}, {"user", 0}}}}};
}

/** Assert parity between live traversal and prepared-view validation using independent expected keys. */
static void removal(const nativeprofile::Profile &profile, const char *key, bool expected) {
    const nativeprofile::VendorRemovalPolicy policy(profile);
    check(nativeprofile::remove_vendor_property(profile, key, "source") == expected, key);
    check(policy.removes(key, "source") == expected, key);
}

/** Exercise selection, literal/keyword policies, explicit precedence, validation and rollback isolation. */
int main(int argc, char **argv) {
    auto config = document();
    auto &scheme = config["profiles"]["huawei"];
    scheme["remove_properties"] = {"ro.build.version.opporom", "ro.build.version.oplusrom", "ro.build.version.oplusrom.*"};
    auto profile = nativeprofile::select_profile(config.dump(), "dev.test.app:worker", 0);
    check(profile.matched, "configured removal profile selected");
    removal(profile, "ro.build.version.opporom", true);
    removal(profile, "ro.build.version.oplusrom", true);
    removal(profile, "ro.build.version.oplusrom.display", true);
    removal(profile, "ro.build.version.oplusrom.extra.version", true);
    removal(profile, "ro.build.version.oplusrom2", false);
    removal(profile, "ro.build.version.oplusrom_extra.display", false);
    removal(profile, "ro.build.version.release", false);
    removal(profile, "ro.vendor.oplus.market.name", true);
    check(!nativeprofile::select_profile(config.dump(), "dev.test.other", 0).matched, "package scope retained");
    check(!nativeprofile::select_profile(config.dump(), "dev.test.app", 10).matched, "user scope retained");

    scheme["properties"]["ro.build.version.opporom"] = "configured";
    scheme["properties"]["ro.build.version.oplusrom.display"] = "";
    profile = nativeprofile::select_profile(config.dump(), "dev.test.app", 0);
    removal(profile, "ro.build.version.opporom", false);
    removal(profile, "ro.build.version.oplusrom.display", false);
    removal(profile, "ro.build.version.oplusrom.unconfigured", true);
    const nativeprofile::VendorRemovalPolicy saved_policy(profile);
    auto original = profile; original.matched = false; original.explicit_properties.clear();
    removal(original, "ro.build.version.oplusrom.unconfigured", false);
    removal(original, "ro.vendor.oplus.market.name", false);

    scheme.erase("remove_properties");
    auto legacy = nativeprofile::select_profile(config.dump(), "dev.test.app", 0);
    removal(legacy, "ro.build.version.oplusrom.unconfigured", false);
    removal(legacy, "ro.vendor.oplus.market.name", true);
    check(saved_policy.removes("ro.build.version.oplusrom.unconfigured"), "saved traversal retains its own rules");
    scheme["remove_properties"] = Json::array();
    removal(nativeprofile::select_profile(config.dump(), "dev.test.app", 0), "ro.build.version.oplusrom.unconfigured", false);

    scheme["properties"]["ro.product.brand"] = "OPPO";
    scheme["properties"]["ro.product.manufacturer"] = "OPPO";
    auto oppo = nativeprofile::select_profile(config.dump(), "dev.test.app", 0);
    removal(oppo, "ro.build.version.oplusrom.unconfigured", false);
    removal(oppo, "ro.vendor.oplus.market.name", false);
    scheme["remove_properties"] = {"ro.example.*"};
    profile = nativeprofile::select_profile(config.dump(), "dev.test.app", 0);
    removal(profile, "ro.example", false);
    removal(profile, "ro.example.child", true);
    removal(profile, "ro.examples.child", false);
    scheme["remove_properties"] = {"ro.example"};
    profile = nativeprofile::select_profile(config.dump(), "dev.test.app", 0);
    removal(profile, "ro.example", true);
    removal(profile, "ro.example.child", false);

    for (const auto &invalid : {Json("ro.example"), Json::object(), Json(nullptr), Json(7),
            Json::array({7}), Json::array({nullptr}), Json::array({true}), Json::array({Json::object()})}) {
        auto candidate = config; candidate["profiles"]["huawei"]["remove_properties"] = invalid;
        check(!nativeprofile::valid_document(candidate), "invalid removal container/member rejected");
    }
    for (const auto &invalid : {std::string(""), std::string("*"), std::string("ro.*.field"),
            std::string("ro.prop*"), std::string("ro.**"), std::string(".ro.key"), std::string("ro..key"),
            std::string("ro.key."), std::string("ro/key"), std::string("ro.key?"), std::string("ro key"),
            std::string("ro.\nkey"), std::string("ro.\0key", 7), std::string(1025, 'a')}) {
        auto candidate = config; candidate["profiles"]["huawei"]["remove_properties"] = {invalid};
        check(!nativeprofile::valid_document(candidate), "malformed removal pattern rejected");
    }
    scheme["remove_properties"] = Json::array();
    for (unsigned i = 0; i < 512; ++i) scheme["remove_properties"].push_back("ro.example");
    check(nativeprofile::valid_document(config), "512 bounded removal entries accepted");
    scheme["remove_properties"].push_back("ro.extra");
    check(!nativeprofile::valid_document(config), "513 removal entries rejected");

    auto keyword_config = document();
    auto &keyword_scheme = keyword_config["profiles"]["huawei"];
    keyword_scheme["remove_property_keywords"] = {"NuBiA", "red magic", "红魔", "NuBiA"};
    keyword_scheme["properties"]["ro.nubia.keep"] = "";
    auto keyword_profile = nativeprofile::select_profile(keyword_config.dump(), "dev.test.app", 0);
    check(keyword_profile.remove_property_keywords && keyword_profile.remove_property_keywords->size() == 3,
        "configured keywords retain presence and deduplicate identical entries");
    removal(keyword_profile, "init.svc.nubiahealthd", true);
    removal(keyword_profile, "log.tag.NUBIADevice", true);
    removal(keyword_profile, "ro.nubia.keep", false);
    removal(keyword_profile, "ro.zte.other", false);
    const nativeprofile::VendorRemovalPolicy keyword_policy(keyword_profile);
    for (const auto &value : {"phone RED MAGIC", "my 红魔 phone", "NuBiA"}) {
        check(nativeprofile::remove_vendor_property(keyword_profile, "ro.example.name", value), "configured value keyword removes");
        check(keyword_policy.removes("ro.example.name", value), "cached value keyword removes");
    }
    check(!keyword_policy.removes("ro.example.name", "red_magic"), "keyword spacing is literal");
    keyword_scheme["remove_property_keywords"] = Json::array();
    keyword_profile = nativeprofile::select_profile(keyword_config.dump(), "dev.test.app", 0);
    check(keyword_profile.remove_property_keywords && keyword_profile.remove_property_keywords->empty(),
        "empty keyword list remains distinct from missing list");
    removal(keyword_profile, "ro.nubia.other", false);
    removal(keyword_profile, "ro.vendor.oplus.name", true);
    keyword_scheme.erase("remove_property_keywords");
    removal(nativeprofile::select_profile(keyword_config.dump(), "dev.test.app", 0), "ro.nubia.other", true);
    check(keyword_policy.removes("init.svc.nubiahealthd"), "saved keyword policy owns independent rules");
    keyword_scheme["remove_property_keywords"] = {"custombrand"};
    keyword_profile = nativeprofile::select_profile(keyword_config.dump(), "dev.test.app", 0);
    removal(keyword_profile, "init.svc.CustomBrandDaemon", true);
    removal(keyword_profile, "ro.nubia.other", false);
    auto keyword_rollback = keyword_profile; keyword_rollback.matched = false;
    removal(keyword_rollback, "init.svc.CustomBrandDaemon", false);
    auto keyword_disabled = keyword_config; keyword_disabled["model_enabled"] = false;
    check(!nativeprofile::select_profile(keyword_disabled.dump(), "dev.test.app", 0).remove_property_keywords,
        "model disable does not select keyword rules");
    check(!nativeprofile::select_profile(keyword_config.dump(), "dev.test.other", 0).remove_property_keywords,
        "unmatched app receives no keyword rules");
    for (const auto &invalid : {Json("nubia"), Json::object(), Json(nullptr), Json(7),
            Json::array({7}), Json::array({nullptr}), Json::array({true}), Json::array({Json::object()})}) {
        auto candidate = keyword_config; candidate["profiles"]["huawei"]["remove_property_keywords"] = invalid;
        check(!nativeprofile::valid_document(candidate), "invalid keyword container/member rejected");
    }
    for (const auto &invalid : {std::string(""), std::string(" nubia"), std::string("nubia "),
            std::string("\tnubia"), std::string("nu\nbia"), std::string("nu\0bia", 6),
            std::string("nu\x7f" "bia"), std::string(129, 'a')}) {
        auto candidate = keyword_config; candidate["profiles"]["huawei"]["remove_property_keywords"] = {invalid};
        check(!nativeprofile::valid_document(candidate), "malformed keyword rejected");
    }
    keyword_scheme["remove_property_keywords"] = Json::array();
    for (unsigned i = 0; i < 64; ++i) keyword_scheme["remove_property_keywords"].push_back(std::string(128, 'a'));
    check(nativeprofile::valid_document(keyword_config), "64 keywords of 128 bytes accepted");
    keyword_scheme["remove_property_keywords"].push_back("extra");
    check(!nativeprofile::valid_document(keyword_config), "65 keywords rejected");

    if (argc == 2) {
        std::ifstream input(argv[1]); Json catalog; input >> catalog;
        check(nativeprofile::valid_document(catalog["config"]), "complete server catalog accepted");
        for (const auto &key : {"huawei_bra_al00_mate60_android12", "huawei_vyg_al00_meta80_android16_9030s"}) {
            auto doc = catalog["config"];
            doc["targets"] = {{{"package", "dev.test.app"}, {"profile", key}, {"user", 0}}};
            auto selected = nativeprofile::select_profile(doc.dump(), "dev.test.app", 0, "15");
            check(selected.matched, key);
            removal(selected, "ro.build.version.oplusrom.display", true);
            removal(selected, "ro.build.version.opporom", true);
        }
    }
    std::printf("property-removal: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
