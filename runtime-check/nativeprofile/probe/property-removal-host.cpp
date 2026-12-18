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

/** Cross each original brand with every replacement, requiring only the source group's rules to run. */
static void vendor_keyword_exclusions() {
    struct Family {
        std::vector<const char *> brands, keywords, keys, values;
    };
    const std::vector<Family> families = {
        {{"OPPO", "OnePlus", "realme", "一加"},
            {"oppo", "oplus", "oneplus", "realme", "一加", "真我"},
            {"persist.sys.OnePlus.service", "ro.build.version.opporom", "ro.oplus.feature", "ro.realme.feature"},
            {"OPPO phone", "ONEPLUS phone", "一加", "真我"}},
        {{"vivo", "iQOO"},
            {"ViVo", "IqOo"},
            {"persist.sys.VIVO.daemon", "log.tag.IqOoDaemon"},
            {"vivo phone", "iQOO 15T"}},
        {{"Xiaomi", "Redmi", "POCO", "小米"},
            {"xiaomi", "redmi", "poco", "miui", "hyperos", "ro.mi.os.", "小米", "红米"},
            {"persist.sys.miui_feature", "ro.build.hyperos.version", "ro.mi.os.name", "log.tag.XiaoMiService", "ro.POCO.flag"},
            {"Redmi K60", "小米", "红米"}},
        {{"nubia", "ZTE", "REDMAGIC", "红魔"},
            {"nubia", "zte", "redmagic", "red magic", "red_magic", "red-magic", "mifavor", "mfv_", "红魔", "努比亚", "中兴"},
            {"init.svc.nubiahealthd", "log.tag.ZTEDevice", "ro.REDMAGIC.feature", "persist.sys.mfv_feature", "ro.mifavor.version"},
            {"RED MAGIC", "red_magic", "red-magic", "红魔", "努比亚", "中兴"}}
    };
    for (size_t original = 0; original < families.size(); ++original) {
        for (const char *source_brand : families[original].brands) {
            for (size_t replacement = 0; replacement <= families.size(); ++replacement) {
                const char *brand = replacement < families.size() ? families[replacement].brands.front() : "HUAWEI";
                const nativeprofile::DeviceIdentity source{source_brand, source_brand};
                auto config = document();
                config["property_removal_groups"] = Json::object();
                auto &scheme = config["profiles"]["huawei"];
                scheme["properties"]["ro.product.brand"] = brand;
                scheme["properties"]["ro.product.manufacturer"] = brand;
                scheme["properties"]["ro.vivo.keep"] = "";
                scheme["remove_property_keywords"] = {"custombrand"};
                scheme["remove_property_groups"] = Json::array();
                for (size_t family = 0; family < families.size(); ++family) {
                    const auto name = "family_" + std::to_string(family);
                    config["property_removal_groups"][name] = {
                        {"brands", families[family].brands}, {"keywords", families[family].keywords}};
                    scheme["remove_property_groups"].push_back(name);
                }
                const auto profile = nativeprofile::select_profile(config.dump(), "dev.test.app", 0, "", source);
                const nativeprofile::VendorRemovalPolicy policy(profile);
                check(profile.matched, "source/replacement fixture reaches the real selector");
                check(profile.remove_property_keywords && profile.remove_property_keywords->size() ==
                    1 + (original == replacement ? 0 : families[original].keywords.size()),
                    "resolved keyword list contains standalone rules and at most the source group");
                for (size_t candidate = 0; candidate < families.size(); ++candidate) {
                    const bool expected = candidate == original && replacement != original;
                    for (const char *key : families[candidate].keys) removal(profile, key, expected);
                    for (const char *value : families[candidate].values) {
                        check(nativeprofile::remove_vendor_property(profile, "ro.example.name", value) == expected,
                            "direct policy only tests original-brand keywords");
                        check(policy.removes("ro.example.name", value) == expected,
                            "cached policy only tests original-brand keywords");
                    }
                }
                removal(profile, "ro.vivo.keep", false);
                removal(profile, "log.tag.CustomBrandDaemon", true);
                const auto unrelated = (original + 1) % families.size();
                const char *original_value = families[original].values.front();
                check(nativeprofile::remove_vendor_property(profile, families[unrelated].keys.front(), original_value) ==
                    (replacement != original), "an original-brand value is checked even under an unrelated key");
                check(policy.removes(families[unrelated].keys.front(), original_value) == (replacement != original),
                    "cached policy checks original-brand values without enabling another group");
                auto rollback = profile; rollback.matched = false;
                removal(rollback, families[original].keys.front(), false);
                scheme["remove_properties"] = {families[unrelated].keys.front()};
                removal(nativeprofile::select_profile(config.dump(), "dev.test.app", 0, "", source),
                    families[unrelated].keys.front(), true);
            }
        }
    }
    auto identity_free = document();
    identity_free["profiles"]["huawei"]["properties"] = Json::object();
    identity_free["profiles"]["huawei"]["remove_property_keywords"] = {"vivo", "iqoo"};
    const auto selected = nativeprofile::select_profile(identity_free.dump(), "dev.test.app", 0);
    removal(selected, "ro.vivo.feature", true);
    removal(selected, "ro.iqoo.feature", true);
}

/** Prove source identity, fallback, whole-group exclusion and aliases are driven entirely by configuration. */
static void configurable_removal_groups() {
    auto config = document();
    config["property_removal_groups"] = Json::object();
    auto &scheme = config["profiles"]["huawei"];
    scheme["properties"] = {{"ro.product.brand", "acme"}, {"ro.product.manufacturer", "Unlisted Manufacturer"}};
    scheme["remove_property_groups"] = {"arbitrary_17"};
    config["property_removal_groups"]["arbitrary_17"] = {
        {"brands", {"AcMe"}}, {"keywords", {"mystery_vendor", "vivo"}},
        {"properties", {"ro.custom.hidden", "ro.custom.branch.*"}}};
    const nativeprofile::DeviceIdentity source{"Other", "Other"};
    /** Keep the original device fixed while editing group declarations and replacement values. */
    const auto select = [&] { return nativeprofile::select_profile(config.dump(), "dev.test.app", 0, "", source); };
    auto own = nativeprofile::select_profile(config.dump(), "dev.test.app", 0, "", {"AcMe", "Other"});
    check(own.matched && own.grouped_property_removal && own.remove_properties.empty() &&
        own.remove_property_keywords && own.remove_property_keywords->empty(), "own arbitrary group contributes no rules");
    removal(own, "ro.custom.hidden", false);
    removal(own, "ro.custom.branch.child", false);
    removal(own, "log.tag.Mystery_VendorDaemon", false);
    removal(own, "ro.vivo.feature", false);
    removal(own, "ro.oplus.feature", false);
    removal(own, "ro.nubia.feature", false);
    removal(own, "ro.miui.feature", false);
    const nativeprofile::VendorRemovalPolicy saved(own);
    config["property_removal_groups"]["arbitrary_17"]["brands"] = {"Other"};
    auto foreign = select();
    removal(foreign, "ro.custom.hidden", true);
    removal(foreign, "ro.custom.branch.child", true);
    removal(foreign, "ro.custom.branch", false);
    removal(foreign, "log.tag.Mystery_VendorDaemon", true);
    removal(foreign, "ro.vivo.feature", true);
    check(!saved.removes("ro.custom.hidden"), "previous traversal owns rules independently of group edits");
    scheme["properties"]["ro.custom.hidden"] = "";
    removal(select(), "ro.custom.hidden", false);
    scheme["properties"].erase("ro.custom.hidden");
    config["property_removal_groups"]["arbitrary_17"]["brands"] = {"Unlisted Manufacturer"};
    removal(nativeprofile::select_profile(config.dump(), "dev.test.app", 0, "", {"Unlisted Manufacturer", ""}),
        "ro.custom.hidden", false);
    config["property_removal_groups"]["arbitrary_17"]["brands"] = {"ac"};
    removal(select(), "ro.custom.hidden", false);
    config["property_removal_groups"]["arbitrary_17"]["brands"] = Json::array();
    removal(select(), "ro.custom.hidden", false);
    config["property_removal_groups"]["arbitrary_17"]["brands"] = {"Other"};
    removal(nativeprofile::select_profile(config.dump(), "dev.test.app", 0, "", {}), "ro.custom.hidden", false);
    removal(nativeprofile::select_profile(config.dump(), "dev.test.app", 0, "", {"Unknown", "Other"}),
        "ro.custom.hidden", true);
    removal(nativeprofile::select_profile(config.dump(), "dev.test.app", 0, "", {"", "Other"}),
        "ro.custom.hidden", true);
    scheme["remove_property_groups"] = {"arbitrary_17", "arbitrary_17"};
    foreign = select();
    check(foreign.remove_properties.size() == 2 && foreign.remove_property_keywords->size() == 2,
        "repeated group references resolve each literal rule only once");
    scheme["remove_property_groups"] = Json::array();
    auto empty = select();
    removal(empty, "ro.vivo.feature", false);
    scheme["remove_property_keywords"] = {"vivo"};
    removal(select(), "ro.vivo.feature", true);
    scheme.erase("remove_property_keywords");
    scheme["remove_property_groups"] = {"arbitrary_17"};
    config["property_removal_groups"]["second"] = {
        {"brands", {"Manufacturer"}}, {"keywords", {"unrelated_vendor"}}};
    scheme["remove_property_groups"].push_back("second");
    const auto preferred = nativeprofile::select_profile(config.dump(), "dev.test.app", 0, "", {"Other", "Manufacturer"});
    removal(preferred, "ro.custom.hidden", true);
    removal(preferred, "log.tag.unrelated_vendor", false);
    scheme["remove_property_groups"] = {"second"};
    removal(select(), "ro.custom.hidden", false);
    scheme["remove_property_groups"] = {"arbitrary_17"};
    auto disabled = config; disabled["model_enabled"] = false;
    check(!nativeprofile::select_profile(disabled.dump(), "dev.test.app", 0).grouped_property_removal,
        "model disable does not select any grouped rules");
    check(!nativeprofile::select_profile(config.dump(), "dev.test.other", 0).grouped_property_removal,
        "unmatched packages do not select grouped rules");
    for (const auto &invalid : {Json(nullptr), Json::array(), Json("groups"), Json(7),
            Json{{"bad-name", {{"brands", {"acme"}}}}}, Json{{"group", Json::array()}},
            Json{{"group", {{"keywords", {"vivo"}}}}},
            Json{{"group", {{"brands", {"acme"}}, {"keywordz", {"vivo"}}}}},
            Json{{"group", {{"brands", {""}}}}}, Json{{"group", {{"brands", {7}}}}},
            Json{{"group", {{"brands", {" acme"}}}}},
            Json{{"group", {{"brands", Json::array()}, {"properties", {"ro.*.bad"}}}}},
            Json{{"group", {{"brands", Json::array()}, {"keywords", {"bad\nword"}}}}}}) {
        auto candidate = config; candidate["property_removal_groups"] = invalid;
        check(!nativeprofile::valid_document(candidate), "malformed group catalog rejected");
    }
    for (const auto &invalid : {Json(nullptr), Json::object(), Json("arbitrary_17"), Json(7),
            Json::array({7}), Json::array({"missing"}), Json::array({"bad-name"})}) {
        auto candidate = config; candidate["profiles"]["huawei"]["remove_property_groups"] = invalid;
        check(!nativeprofile::valid_document(candidate), "invalid or unresolved group reference rejected");
    }
    auto no_catalog = config; no_catalog.erase("property_removal_groups");
    check(!nativeprofile::valid_document(no_catalog), "referenced groups require their catalog");
    auto bounded = document();
    bounded["profiles"]["huawei"]["remove_property_groups"] = Json::array();
    bounded["property_removal_groups"] = Json::object();
    for (unsigned i = 0; i < 16; ++i) {
        const auto name = "group_" + std::to_string(i);
        bounded["property_removal_groups"][name] = {{"brands", Json::array()}, {"keywords", Json::array()}};
        bounded["profiles"]["huawei"]["remove_property_groups"].push_back(name);
    }
    check(nativeprofile::valid_document(bounded), "sixteen declared and referenced groups accepted");
    bounded["property_removal_groups"]["extra"] = {{"brands", Json::array()}};
    check(!nativeprofile::valid_document(bounded), "seventeen groups rejected");
    bounded["property_removal_groups"].erase("extra");
    bounded["profiles"]["huawei"]["remove_property_groups"].push_back("group_0");
    check(!nativeprofile::valid_document(bounded), "seventeen references rejected");
}

/** Exercise source-only selection, explicit precedence, validation and rollback isolation. */
int main(int argc, char **argv) {
    vendor_keyword_exclusions();
    configurable_removal_groups();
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
        if (catalog.contains("property_removal_groups"))
            catalog["config"]["property_removal_groups"] = catalog["property_removal_groups"];
        check(nativeprofile::valid_document(catalog["config"]), "complete server catalog accepted");
        for (const auto &key : {"vivo_v2564a_iqoo15t_kirin9000s_android17", "xiaomi_m367fc_pad9_pro_max_android17"}) {
            auto doc = catalog["config"];
            doc["targets"] = {{{"package", "dev.test.app"}, {"profile", key}, {"user", 0}}};
            auto selected = nativeprofile::select_profile(doc.dump(), "dev.test.app", 0, "15", {"OnePlus", "OPPO"});
            check(selected.matched, key);
            removal(selected, "ro.build.version.oplusrom.display", true);
            removal(selected, "ro.build.version.opporom", true);
        }
        for (const auto &entry : catalog["config"]["profiles"].items()) {
            auto doc = catalog["config"];
            doc["targets"] = {{{"package", "dev.test.app"}, {"profile", entry.key()}, {"user", 0}}};
            const bool vivo = entry.key() == "vivo_v2564a_iqoo15t_kirin9000s_android17";
            const bool oplus = entry.key() == "oppo_pad4_pro_coloros";
            const bool xiaomi = entry.key() == "xiaomi_m367fc_pad9_pro_max_android17";
            for (const char *brand : {"OnePlus", "iQOO", "Redmi", "REDMAGIC", "Unknown"}) {
                const auto selected = nativeprofile::select_profile(doc.dump(), "dev.test.app", 0, "15", {brand, brand});
                const nativeprofile::VendorRemovalPolicy policy(selected);
                if (entry.value().value("follow_device", false)) {
                    check(selected.matched && !nativeprofile::property_view_requested(selected) &&
                        !selected.grouped_property_removal, "device-following catalog profile keeps the source identity");
                    removal(selected, "log.tag.OnePlusKeywordProbe", false);
                    removal(selected, "log.tag.VivoKeywordProbe", false);
                    continue;
                }
                const bool clear_oplus = std::string(brand) == "OnePlus" && !oplus;
                const bool clear_vivo = std::string(brand) == "iQOO" && !vivo;
                check(selected.matched, "active catalog selects every source/replacement pair");
                check(selected.grouped_property_removal && entry.value()["remove_property_groups"].size() == 4 &&
                    catalog["property_removal_groups"]["vivo"]["keywords"] == Json::array({"vivo", "iqoo"}),
                    "active catalog keeps configurable shared declarations");
                removal(selected, "log.tag.VivoKeywordProbe", clear_vivo);
                removal(selected, "log.tag.IqOoKeywordProbe", clear_vivo);
                removal(selected, "log.tag.OnePlusKeywordProbe", clear_oplus);
                removal(selected, "log.tag.MiuiKeywordProbe", std::string(brand) == "Redmi" && !xiaomi);
                removal(selected, "log.tag.NubiaKeywordProbe", std::string(brand) == "REDMAGIC");
                removal(selected, "ro.build.version.oplusrom.display", clear_oplus);
                for (const auto &value : {"vivo phone", "iQOO 15T"}) {
                    check(nativeprofile::remove_vendor_property(selected, "ro.example.name", value) == clear_vivo,
                        "catalog direct policy only removes source Vivo family values");
                    check(policy.removes("ro.example.name", value) == clear_vivo,
                        "catalog cached policy only removes source Vivo family values");
                }
            }
        }
    }
    std::printf("property-removal: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
