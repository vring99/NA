#include <cstdio>
#include "vendor_identity.hpp"

/** Compare both production selection paths for cross-brand, same-family and unmatched profiles. */
int main() {
    using namespace nativeprofile;
    const std::vector<std::pair<std::string, std::string>> removed = {
        {"ro.miui.ui.version.name", "V816"}, {"ro.vendor.miui.region", "CN"},
        {"init.svc.vendor.xiaomi.cit.wifi", "running"}, {"persist.sys.miui_resolution", "1080,2400,420"},
        {"ro.mi.os.version.name", "OS3"}, {"ro.product.mod_device", "mondrian"},
        {"ro.product.marketname", "Redmi K60"}, {"ro.product.vendor.marketname", "Redmi K60"},
        {"ro.com.google.clientidbase.ms", "android-xiaomi"}, {"ro.fota.oem", "Xiaomi"},
        {"ro.gfx.driver.0", "com.xiaomi.ugd"}, {"persist.sys.device_name", "Redmi K60"},
        {"bpf.hyperos_progs_loaded", "1"}, {"ro.config.miui_activity_embedding_enable", "true"}
    };
    const std::vector<std::pair<std::string, std::string>> retained = {
        {"ro.product.model", "23013RK75C"}, {"ro.miuiish.test", "1"}, {"ro.xiaomish.test", "1"},
        {"ro.product.marketname", "Other Phone"}, {"ro.com.google.clientidbase", "android-google"},
        {"persist.sys.wallpaper", "Xiaomi"}, {"ro.hardware", "qcom"}, {"ro.build.flavor", "missi-user"}
    };
    int checks = 0, failures = 0;
    for (const auto *brand : {"HUAWEI", "Xiaomi", "Redmi", "POCO", "小米", "红米", ""}) {
        for (bool matched : {false, true}) {
            Profile p; p.matched = matched;
            set_property(p, "ro.product.brand", brand);
            const VendorRemovalPolicy policy(p);
            for (const auto &entry : removed) {
                const bool expected = matched && std::string(brand) == "HUAWEI";
                ++checks;
                if (remove_vendor_property(p, entry.first, entry.second) != expected ||
                    policy.removes(entry.first, entry.second) != expected) ++failures;
            }
            for (const auto &entry : retained) {
                ++checks;
                if (remove_vendor_property(p, entry.first, entry.second) || policy.removes(entry.first, entry.second)) ++failures;
            }
        }
    }
    Profile p; p.matched = true;
    set_property(p, "ro.product.brand", "HUAWEI");
    set_property(p, "ro.product.manufacturer", "Xiaomi");
    ++checks;
    if (VendorRemovalPolicy(p).removes("ro.miui.ui.version.name", "V816")) ++failures;
    printf("xiaomi_policy_checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
