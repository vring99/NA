#include <cstdio>
#include <fstream>
#include "vendor_identity.hpp"

namespace {
int checks = 0, failures = 0;

/** Record behavior without reading or printing a phone's private properties. */
void check(bool passed, const char *name) {
    ++checks;
    failures += !passed;
    std::printf("%s %s\n", passed ? "PASS" : "FAIL", name);
}

/** Find an expected profile value without inventing absent property aliases. */
std::string value(const nativeprofile::Profile &profile, const std::string &key) {
    for (const auto &entry : profile.properties) if (entry.first == key) return entry.second;
    return {};
}

/** Return an explicitly targeted profile; CPU data and configuration schema use the existing contract. */
nlohmann::ordered_json document() {
    return nlohmann::ordered_json::parse(R"({"schema":1,"enabled":true,"profiles":{"test":{"device":{"BRAND":"HUAWEI","MANUFACTURER":"HUAWEI","MODEL":"Test Model","PRODUCT":"test","DEVICE":"test","FINGERPRINT":"HUAWEI/test/test:15/id/1:user/release-keys","VENDOR_BRAND":"VendorBrand","VENDOR_MODEL":"VendorModel","VENDOR_FINGERPRINT":"Vendor/test/test:15/id/2:user/release-keys","SYSTEM_BRAND":"SystemBrand","SYSTEM_MODEL":"SystemModel","SYSTEM_FINGERPRINT":"System/test/test:15/id/3:user/release-keys"},"cpu":"test_cpu"}},"targets":[{"package":"dev.test.app","profile":"test"}]})");
}

/** Replay independently filtered manufacturer properties against every real selectable scheme. */
void replay_captures(int argc, char **argv) {
    if (argc < 3) { check(false, "capture_replay_requires_catalog_and_capture"); return; }
    nlohmann::ordered_json payload;
    std::ifstream catalog(argv[1]);
    catalog >> payload;
    for (int index = 2; index < argc; ++index) {
        nlohmann::ordered_json capture;
        std::ifstream input(argv[index]);
        input >> capture;
        if (!capture.is_object() || !capture.contains("properties") || !capture["properties"].is_object() ||
            capture["properties"].empty()) { check(false, "capture_properties_missing"); continue; }
        for (auto scheme = payload["config"]["profiles"].begin(); scheme != payload["config"]["profiles"].end(); ++scheme) {
            auto config = payload["config"];
            config["targets"] = {{{"package", "dev.test.app"}, {"profile", scheme.key()}, {"user", 0}}};
            const auto profile = nativeprofile::select_profile(config.dump(), "dev.test.app", 0, "17");
            check(profile.matched, "captured_properties_use_production_profile_selection");
            const nativeprofile::VendorRemovalPolicy policy(profile);
            size_t removed = 0, retained = 0, missed = 0;
            for (auto field = capture["properties"].begin(); field != capture["properties"].end(); ++field) {
                if (!field->is_string()) { check(false, "capture_value_is_not_a_string"); continue; }
                const bool expected = !profile.explicit_properties.count(field.key()) &&
                    nativeprofile::nubia_policy(profile) == nativeprofile::NubiaPolicy::clear_nubia_identity;
                const auto source = field->get<std::string>();
                const bool direct = nativeprofile::remove_vendor_property(profile, field.key(), source);
                const bool planned = policy.removes(field.key(), source);
                checks += 2;
                failures += direct != expected;
                failures += planned != expected;
                if (direct != expected || planned != expected) {
                    if (missed < 12) std::printf("FAIL captured property %s\n", field.key().c_str());
                    ++missed;
                }
                if (expected) ++removed; else ++retained;
            }
            std::printf("CAPTURE device=%s profile=%s fields=%zu removed=%zu selected_kept=%zu missed=%zu\n",
                capture.value("device", std::string("unknown")).c_str(), scheme.key().c_str(),
                capture["properties"].size(), removed, retained, missed);
        }
    }
}
}

/** Cover manufacturer keywords, explicit scheme precedence and optional capture replay without modifying devices. */
int main(int argc, char **argv) {
    auto config = document();
    const auto original = config.dump();
    auto profile = nativeprofile::select_profile(original, "dev.test.app", 0, "15");
    check(profile.matched && profile.cpu_file == "test_cpu", "existing_target_and_cpu_contract");
    const char *foreign[] = {
        "ro.nubia.rom.name", "ro.vendor.zte.audio.hifitype", "persist.sys.nubia.light_with_sound",
        "ro.vendor.feature.zte_feature_red_magic", "ro.vendor.feature.feature_nubia_sensor_use_sensitivity_adjust",
        "ro.vendor.feature.feature_redmagic_audio_low_perf_mode", "ro.vendor.feature.feature_zte_tiktap_mode",
        "ro.vendor.feature.sns_zte_motion_ps_enable", "ro.vendor.feature.use_zte_apex_installer",
        "ro.vendor.feature.nubia.exif.module", "ro.vendor.product.ztemodel", "ro.vendor.product.ztename",
        "ro.build.MiFavor_version", "ro.vendor.mifavor.custom", "ro.vendor.feature.mfv_feature_ui",
        "init.svc.nubiahealthd", "init.svc.ztecmd", "log.tag.ZteDeviceIdentify",
        "persist.sys.NUBIA_feature", "ro.custom.Red-Magic.feature",
        "ro.nubiaish.test", "ro.ztex.test", "ro.vendor.feature.ztex_flag"
    };
    for (const auto *key : foreign) check(nativeprofile::remove_vendor_property(profile, key), key);
    for (const auto *key : {"ro.product.brand", "ro.vendor.feature.camera_physical_count", "persist.sys.timezone"})
        check(!nativeprofile::remove_vendor_property(profile, key), "property_without_vendor_keyword_survives");
    const std::pair<const char *, const char *> branded_values[] = {
        {"ro.vendor.feature.brand.internal", "RedMagic"}, {"ro.vendor.feature.camera_series_info", "ZteRedMagic8s"},
        {"ro.vendor.feature.def_color_name", "ZTE_NIGHT_VIOLET"},
        {"ro.vendor.feature.streaming.ua.prof", "https://example.zte.com.cn/device.xml"},
        {"ro.vendor.config.ringtone_2", "2Red_Magic_Mile.ogg"}, {"ro.build.user", "zte"},
        {"ro.com.google.clientidbase", "android-zte"}, {"ro.hardware.consumerir", "zte"},
        {"ro.security.signature_key", "nubia_security"},
        {"persist.sys.wallpaper", "nubia"}, {"persist.sys.color_name", "ZTE_NIGHT_VIOLET"},
        {"persist.sys.usb.menu", "miFavor"}, {"oem_trusted_authority", "com.zte.camera.SpecialTypesProvider"}
    };
    for (const auto &entry : branded_values) {
        check(nativeprofile::remove_vendor_property(profile, entry.first, entry.second), "manufacturer_keyword_in_source_value_is_selected");
        check(!nativeprofile::remove_vendor_property(profile, entry.first, "OtherBrand"), "same_generic_key_with_unrelated_value_survives");
        check(!nativeprofile::remove_vendor_property(profile, entry.first, ""), "missing_generic_value_is_not_assumed_to_be_nubia");
    }
    auto explicit_config = config;
    explicit_config["profiles"]["test"]["properties"] = {{"init.svc.nubiahealthd", "running"},
        {"persist.sys.wallpaper", "nubia"}, {"log.tag.ZteDeviceIdentify", ""}};
    const auto explicit_profile = nativeprofile::select_profile(explicit_config.dump(), "dev.test.app", 0, "15");
    const nativeprofile::VendorRemovalPolicy explicit_policy(explicit_profile);
    for (const auto *key : {"init.svc.nubiahealthd", "persist.sys.wallpaper", "log.tag.ZteDeviceIdentify"}) {
        check(!nativeprofile::remove_vendor_property(explicit_profile, key, "nubia"), "selected_scheme_assignment_wins_over_keyword");
        check(!explicit_policy.removes(key, "nubia"), "planned_removal_preserves_selected_scheme_assignment");
    }
    check(value(explicit_profile, "log.tag.ZteDeviceIdentify").empty(), "explicit_empty_keyword_value_is_preserved");
    for (const auto *brand : {"nubia", "ZTE", "RedMagic", "Red Magic", "红魔", "努比亚", "中兴"}) {
        nativeprofile::set_property(profile, "ro.product.brand", brand);
        nativeprofile::set_property(profile, "ro.product.manufacturer", brand);
        for (const auto *key : foreign) check(!nativeprofile::remove_vendor_property(profile, key), "same_family_property_survives");
        for (const auto &entry : branded_values) check(!nativeprofile::remove_vendor_property(profile, entry.first, entry.second), "same_family_branded_value_survives");
    }
    profile = {};
    profile.matched = true;
    for (const auto *key : foreign) check(!nativeprofile::remove_vendor_property(profile, key), "identity_free_profile_is_unchanged");
    profile = nativeprofile::select_profile(original, "dev.other.app", 0, "15");
    for (const auto *key : foreign) check(!nativeprofile::remove_vendor_property(profile, key), "untargeted_profile_is_unchanged");
    profile = nativeprofile::select_profile(original, "dev.test.app", 0, "15");
    check(value(profile, "ro.product.bootimage.brand") == "VendorBrand", "bootimage_inherits_vendor_brand");
    check(value(profile, "ro.product.vendor_dlkm.model") == "VendorModel", "vendor_dlkm_inherits_vendor_model");
    check(value(profile, "ro.product.system_dlkm.brand") == "SystemBrand", "system_dlkm_inherits_system_brand");
    check(value(profile, "ro.bootimage.build.fingerprint") == "Vendor/test/test:15/id/2:user/release-keys", "bootimage_inherits_vendor_fingerprint");
    check(value(profile, "ro.system_dlkm.build.fingerprint") == "System/test/test:15/id/3:user/release-keys", "system_dlkm_inherits_system_fingerprint");
    check(value(profile, "ro.vendor_dlkm.build.fingerprint") == "Vendor/test/test:15/id/2:user/release-keys", "vendor_dlkm_inherits_vendor_fingerprint");
    check(config.dump() == original, "selection_does_not_rewrite_input_config");
    auto &device = config["profiles"]["test"]["device"];
    device.erase("VENDOR_BRAND");
    device.erase("SYSTEM_MODEL");
    profile = nativeprofile::select_profile(config.dump(), "dev.test.app", 0, "15");
    check(value(profile, "ro.product.bootimage.brand") == "HUAWEI", "missing_vendor_field_inherits_main_identity");
    check(value(profile, "ro.product.system_dlkm.model") == "Test Model", "missing_system_field_inherits_main_identity");
    device["VENDOR_BRAND"] = "";
    device["SYSTEM_FINGERPRINT"] = "";
    profile = nativeprofile::select_profile(config.dump(), "dev.test.app", 0, "15");
    check(value(profile, "ro.product.bootimage.brand").empty(), "explicit_empty_vendor_field_opts_out");
    check(value(profile, "ro.system_dlkm.build.fingerprint").empty(), "explicit_empty_system_fingerprint_opts_out");
    config["enabled"] = false;
    check(!nativeprofile::select_profile(config.dump(), "dev.test.app", 0, "15").matched, "disabled_config_has_no_brand_profile");
    if (argc > 1) replay_captures(argc, argv);
    std::printf("RESULT checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
