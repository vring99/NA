#pragma once
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <string_view>
#include "profile.hpp"

namespace nativeprofile {
enum class VendorPolicy { unchanged = 0, clear_oplus_identity = 1, preserve_oplus_identity = 2 };
inline constexpr const char *oplus_identity_keys[] = {
    "ro.vendor.oplus.regionmark", "ro.vendor.oplus.market.enname",
    "ro.vendor.oplus.market.name", "ro.product.oppo_model"
};
inline constexpr uint32_t oplus_identity_mask = (1U << 4) - 1;
enum class VivoPolicy { unchanged = 0, clear_vivo_identity = 1, preserve_vivo_identity = 2 };
inline constexpr const char *vivo_identity_keys[] = {
    "persist.sys.identifierid.supported", "persist.sys.identifierid",
    "ro.vivo.os.version", "ro.vivo.os.build.display.id"
};
inline constexpr uint32_t vivo_identity_mask = (1U << 4) - 1;

enum class NubiaPolicy { unchanged = 0, clear_nubia_identity = 1, preserve_nubia_identity = 2 };
enum class XiaomiPolicy { unchanged = 0, clear_xiaomi_identity = 1, preserve_xiaomi_identity = 2 };

/** Recognize Xiaomi family brands, including international and Chinese aliases. */
inline bool xiaomi_identity_name(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    for (const char *name : {"xiaomi", "redmi", "poco", "小米", "红米"})
        if (value.find(name) != std::string::npos) return true;
    return false;
}

/** Preserve same-family and identity-free profiles; only matched cross-brand profiles remove Xiaomi keys. */
inline XiaomiPolicy xiaomi_policy(const Profile &profile) {
    if (!profile.matched) return XiaomiPolicy::unchanged;
    bool identity = false, xiaomi = false;
    for (const auto &property : profile.properties) {
        if (property.first == "ro.product.brand" || property.first == "ro.product.manufacturer")
            identity = identity || !property.second.empty();
        if (property.first == "ro.product.brand" || property.first == "ro.product.manufacturer" || property.first == "ro.product.model")
            xiaomi = xiaomi || xiaomi_identity_name(property.second);
    }
    if (!identity) return XiaomiPolicy::unchanged;
    return xiaomi ? XiaomiPolicy::preserve_xiaomi_identity : XiaomiPolicy::clear_xiaomi_identity;
}

/** Identify only optional vendor identity keys; standard model/fingerprint fields are always required. */
inline bool optional_identity_property(const std::string &key) {
    for (const char *candidate : oplus_identity_keys) if (key == candidate) return true;
    for (const char *candidate : vivo_identity_keys) if (key == candidate) return true;
    return false;
}

/** Recognize OPLUS identity names without treating unrelated numeric feature properties as identity. */
inline bool oplus_identity_name(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    for (const char *name : {"oppo", "oneplus", "oplus", "realme", "真我", "一加"})
        if (value.find(name) != std::string::npos) return true;
    return false;
}

/** Recognize Vivo and iQOO identity names without treating generic properties as vendor identity. */
inline bool vivo_identity_name(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    for (const char *name : {"vivo", "iqoo"})
        if (value.find(name) != std::string::npos) return true;
    return false;
}

/** Recognize Nubia, ZTE and RedMagic aliases used by this device family. */
inline bool nubia_identity_name(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    for (const char *name : {"nubia", "zte", "redmagic", "red magic", "red_magic", "红魔", "努比亚", "中兴"})
        if (value.find(name) != std::string::npos) return true;
    return false;
}

/** Change vendor identity only when a matched profile explicitly configures a brand or manufacturer. */
inline VendorPolicy vendor_policy(const Profile &profile) {
    if (!profile.matched) return VendorPolicy::unchanged;
    bool identity = false, oplus = false;
    for (const auto &property : profile.properties) {
        if (property.first == "ro.product.brand" || property.first == "ro.product.manufacturer")
            identity = identity || !property.second.empty();
        if (property.first == "ro.product.brand" || property.first == "ro.product.manufacturer" || property.first == "ro.product.model")
            oplus = oplus || oplus_identity_name(property.second);
    }
    if (!identity) return VendorPolicy::unchanged;
    return oplus ? VendorPolicy::preserve_oplus_identity : VendorPolicy::clear_oplus_identity;
}

/** Decide whether a matched profile should clear or retain Vivo identity properties. */
inline VivoPolicy vivo_policy(const Profile &profile) {
    if (!profile.matched) return VivoPolicy::unchanged;
    bool identity = false, vivo = false;
    for (const auto &property : profile.properties) {
        if (property.first == "ro.product.brand" || property.first == "ro.product.manufacturer")
            identity = identity || !property.second.empty();
        if (property.first == "ro.product.brand" || property.first == "ro.product.manufacturer" || property.first == "ro.product.model")
            vivo = vivo || vivo_identity_name(property.second);
    }
    if (!identity) return VivoPolicy::unchanged;
    return vivo ? VivoPolicy::preserve_vivo_identity : VivoPolicy::clear_vivo_identity;
}

/** Keep same-family properties and leave unmatched or identity-free profiles unchanged. */
inline NubiaPolicy nubia_policy(const Profile &profile) {
    if (!profile.matched) return NubiaPolicy::unchanged;
    bool identity = false, nubia = false;
    for (const auto &property : profile.properties) {
        if (property.first == "ro.product.brand" || property.first == "ro.product.manufacturer")
            identity = identity || !property.second.empty();
        if (property.first == "ro.product.brand" || property.first == "ro.product.manufacturer" || property.first == "ro.product.model")
            nubia = nubia || nubia_identity_name(property.second);
    }
    if (!identity) return NubiaPolicy::unchanged;
    return nubia ? NubiaPolicy::preserve_nubia_identity : NubiaPolicy::clear_nubia_identity;
}

/** Match an entire property-name component, preserving similarly spelled unrelated namespaces. */
inline bool property_component(std::string_view key, std::string_view component) {
    size_t offset = 0;
    while ((offset = key.find(component, offset)) != std::string::npos) {
        const size_t end = offset + component.size();
        if ((!offset || key[offset - 1] == '.') && (end == key.size() || key[end] == '.')) return true;
        ++offset;
    }
    return false;
}

/** Match explicit Nubia namespaces and bounded feature prefixes, without matching similar words. */
inline bool nubia_property_name(std::string_view key) {
    for (const char *component : {"nubia", "zte", "redmagic", "red_magic", "mifavor"})
        if (property_component(key, component)) return true;
    for (const char *prefix : {"ro.vendor.feature.zte_", "ro.vendor.feature.nubia_", "ro.vendor.feature.redmagic_",
                               "ro.vendor.feature.red_magic_", "ro.vendor.feature.mfv_", "ro.vendor.feature.feature_nubia_",
                               "ro.vendor.feature.feature_redmagic_", "ro.vendor.feature.feature_zte_", "ro.vendor.feature.sns_zte_",
                               "ro.vendor.feature.use_zte_", "ro.vendor.product.zte_"})
        if (key.rfind(prefix, 0) == 0) return true;
    return key == "ro.vendor.product.ztemodel" || key == "ro.vendor.product.ztename" || key == "ro.build.MiFavor_version";
}

/** Generic identity keys are vendor-specific only when their source value names this family. */
inline bool nubia_identity_value(std::string_view key, std::string_view value) {
    for (const char *name : {"ro.vendor.feature.brand.internal", "ro.vendor.feature.camera_series_info",
                             "ro.vendor.feature.def_color_name", "ro.vendor.feature.streaming.ua.prof",
                             "ro.vendor.config.ringtone_2", "ro.build.user", "ro.com.google.clientidbase",
                             "ro.hardware.consumerir", "ro.security.signature_key"})
        if (key == name) return nubia_identity_name(std::string(value));
    return false;
}

/** Match bounded Xiaomi namespaces and observed MIUI feature names without matching unrelated words. */
inline bool xiaomi_property_name(std::string_view key) {
    for (const char *component : {"xiaomi", "redmi", "poco", "miui", "hyperos", "miuibooster"})
        if (property_component(key, component)) return true;
    for (const char *prefix : {"persist.sys.miui_", "ro.config.miui_", "persist.sys.stability.miui_",
                               "persist.device_config.netd_native.trust_miui_", "ro.mi.os."})
        if (key.rfind(prefix, 0) == 0) return true;
    return key == "persist.sys.enable_miui_booster" || key == "bpf.hyperos_progs_loaded" ||
        key == "sys.miui_bpf_ready" || key == "ro.product.mod_device" ||
        key == "ro.vendor.audio.soundtrigger.xiaomievent";
}

/** Remove branded values only on known identity fields, preserving unbranded or unrelated settings. */
inline bool xiaomi_identity_value(std::string_view key, std::string_view value) {
    if (key == "ro.com.google.clientidbase" || key.rfind("ro.com.google.clientidbase.", 0) == 0 ||
        key == "ro.product.marketname" || key == "ro.product.odm.marketname" || key == "ro.product.vendor.marketname" ||
        key == "persist.sys.device_name" || key == "persist.private.device_name" || key == "vendor.usb.product_string" ||
        key == "ro.fota.oem" || key == "ro.hardware.camera" || key == "ro.gfx.driver.0")
        return xiaomi_identity_name(std::string(value));
    return false;
}

/** Match scheme removal rules on exact keys or dot-delimited descendants, without wildcard backtracking. */
inline bool configured_property_removal(const std::vector<std::string> &patterns, std::string_view key) {
    for (std::string_view pattern : patterns) {
        if (pattern.size() >= 2 && pattern.substr(pattern.size() - 2) == ".*") {
            const auto prefix = pattern.substr(0, pattern.size() - 1);
            if (key.size() > prefix.size() && key.compare(0, prefix.size(), prefix) == 0) return true;
        } else if (key == pattern) return true;
    }
    return false;
}

/** Apply scheme removals then compatible vendor defaults, retaining every explicit assignment and rollback. */
inline bool remove_vendor_property(const Profile &profile, const std::string &key, const std::string &value = {}) {
    if (!profile.matched || profile.explicit_properties.count(key)) return false;
    if (configured_property_removal(profile.remove_properties, key)) return true;
    const bool oplus = property_component(key, "oplus") || property_component(key, "oppo") || key == "ro.product.oppo_model";
    const bool vivo = property_component(key, "vivo") || key == "persist.sys.identifierid" || key.rfind("persist.sys.identifierid.", 0) == 0;
    return (oplus && vendor_policy(profile) == VendorPolicy::clear_oplus_identity) ||
        (vivo && vivo_policy(profile) == VivoPolicy::clear_vivo_identity) ||
        ((nubia_property_name(key) || nubia_identity_value(key, value)) && nubia_policy(profile) == NubiaPolicy::clear_nubia_identity) ||
        ((xiaomi_property_name(key) || xiaomi_identity_value(key, value)) && xiaomi_policy(profile) == XiaomiPolicy::clear_xiaomi_identity);
}

/** Derive immutable profile decisions once for one complete live-property traversal. */
struct VendorRemovalPolicy {
    const bool matched;
    const VendorPolicy oplus;
    const VivoPolicy vivo;
    const NubiaPolicy nubia;
    const XiaomiPolicy xiaomi;
    std::set<std::string, std::less<>> configured;
    const std::vector<std::string> removals;

    /** Snapshot this profile's assignments, removal rules and legacy decisions for exactly one traversal. */
    explicit VendorRemovalPolicy(const Profile &profile)
        : matched(profile.matched), oplus(vendor_policy(profile)), vivo(vivo_policy(profile)), nubia(nubia_policy(profile)),
          xiaomi(xiaomi_policy(profile)), removals(profile.remove_properties) {
        configured.insert(profile.explicit_properties.begin(), profile.explicit_properties.end());
    }

    /** Preserve explicit values and unmatched restoration views before scheme and cached legacy removals. */
    bool removes(std::string_view key, std::string_view value = {}) const {
        if (!matched || configured.find(key) != configured.end()) return false;
        if (configured_property_removal(removals, key)) return true;
        return (oplus == VendorPolicy::clear_oplus_identity &&
                (property_component(key, "oplus") || property_component(key, "oppo") || key == "ro.product.oppo_model")) ||
            (vivo == VivoPolicy::clear_vivo_identity &&
                (property_component(key, "vivo") || key == "persist.sys.identifierid" || key.rfind("persist.sys.identifierid.", 0) == 0)) ||
            (nubia == NubiaPolicy::clear_nubia_identity &&
                (nubia_property_name(key) || nubia_identity_value(key, value))) ||
            (xiaomi == XiaomiPolicy::clear_xiaomi_identity &&
                (xiaomi_property_name(key) || xiaomi_identity_value(key, value)));
    }
};

/** Clear existing OPLUS identity aliases only if the selected scheme has not explicitly configured them. */
inline void add_vendor_identity_overrides(Profile &profile, uint32_t present_mask) {
    if (vendor_policy(profile) != VendorPolicy::clear_oplus_identity) return;
    for (size_t index = 0; index < 4; ++index)
        if ((present_mask & (1U << index)) && std::none_of(profile.properties.begin(), profile.properties.end(),
                [&](const auto &property) { return property.first == oplus_identity_keys[index]; }))
            set_property(profile, oplus_identity_keys[index], "");
}

/** Clear existing Vivo identity aliases only if the selected scheme has not explicitly configured them. */
inline void add_vivo_identity_overrides(Profile &profile, uint32_t present_mask) {
    if (vivo_policy(profile) != VivoPolicy::clear_vivo_identity) return;
    for (size_t index = 0; index < 4; ++index)
        if ((present_mask & (1U << index)) && std::none_of(profile.properties.begin(), profile.properties.end(),
                [&](const auto &property) { return property.first == vivo_identity_keys[index]; }))
            set_property(profile, vivo_identity_keys[index], "");
}
}
