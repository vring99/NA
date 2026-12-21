#pragma once
#include <climits>
#include <cstdint>
#include <limits>
#include "profile.hpp"

namespace nativeprofile::build_identity {
struct Result { unsigned applied = 0, unavailable = 0, failed = 0; };

/** Resolve an explicitly configured value without deriving hardware capabilities from a model name. */
inline const std::string *configured(const Profile &profile, const char *key) {
    for (const auto &entry : profile.properties) if (entry.first == key) return &entry.second;
    return nullptr;
}

/** Parse a nonnegative bounded decimal without errno changes, locale rules or integer overflow. */
inline bool decimal(const std::string &text, uint64_t maximum, uint64_t &value) {
    if (text.empty()) return false;
    uint64_t parsed = 0;
    for (unsigned char ch : text) {
        if (ch < '0' || ch > '9') return false;
        const unsigned digit = static_cast<unsigned>(ch - '0');
        if (parsed > maximum / 10 || (parsed == maximum / 10 && digit > maximum % 10)) return false;
        parsed = parsed * 10 + digit;
    }
    value = parsed;
    return true;
}

/** Validate a complete ordered metadata list before allocating or publishing a Java object. */
inline bool list(const std::string &text, std::vector<std::string> &values, size_t maximum = 256) {
    values.clear();
    if (text.empty()) return true;
    size_t start = 0;
    while (start < text.size()) {
        const auto end = text.find(',', start);
        const auto item = text.substr(start, end == std::string::npos ? end : end - start);
        if (item.empty() || item.size() > 64 || values.size() >= maximum) return false;
        for (unsigned char ch : item)
            if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-')) return false;
        values.push_back(item);
        if (end == std::string::npos) return true;
        start = end + 1;
        if (start == text.size()) return false;
    }
    return true;
}

/** Count successful writes separately from unavailable fields and rejected JNI operations. */
template<class Env>
inline void finished(Env *env, Result &result) {
    if (env->ExceptionCheck()) { env->ExceptionClear(); ++result.failed; }
    else ++result.applied;
}

/** Write an explicit captured string only to an existing field; missing fields remain separately reported. */
template<class Env>
inline void string_value(Env *env, const char *class_name, const char *field, const std::string &value, Result &result) {
    auto cls = env->FindClass(class_name);
    if (!cls) { env->ExceptionClear(); ++result.unavailable; return; }
    auto id = env->GetStaticFieldID(cls, field, "Ljava/lang/String;");
    if (!id) { env->ExceptionClear(); ++result.unavailable; env->DeleteLocalRef(cls); return; }
    auto text = env->NewStringUTF(value.c_str());
    if (!text) { env->ExceptionClear(); ++result.failed; env->DeleteLocalRef(cls); return; }
    env->SetStaticObjectField(cls, id, text);
    finished(env, result);
    env->DeleteLocalRef(text);
    env->DeleteLocalRef(cls);
}

/** Synchronize one property-backed optional string without deriving values for omitted source properties. */
template<class Env>
inline void string(Env *env, const Profile &profile, const char *class_name, const char *key, const char *field, Result &result) {
    const auto *value = configured(profile, key);
    if (value) string_value(env, class_name, field, *value, result);
}

/** Set one existing optional numeric field after validating its exact input and target range. */
template<class Env>
inline void number(Env *env, const Profile &profile, const char *class_name, const char *key, const char *field,
                   bool milliseconds, Result &result) {
    const auto *value = configured(profile, key);
    if (!value) return;
    uint64_t parsed = 0;
    const uint64_t limit = milliseconds ? static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) / 1000 : INT_MAX;
    if (!decimal(*value, limit, parsed)) { ++result.failed; return; }
    auto cls = env->FindClass(class_name);
    if (!cls) { env->ExceptionClear(); ++result.unavailable; return; }
    auto id = env->GetStaticFieldID(cls, field, milliseconds ? "J" : "I");
    if (!id) { env->ExceptionClear(); ++result.unavailable; env->DeleteLocalRef(cls); return; }
    if (milliseconds) env->SetStaticLongField(cls, id, static_cast<long long>(parsed * 1000));
    else env->SetStaticIntField(cls, id, static_cast<int>(parsed));
    finished(env, result);
    env->DeleteLocalRef(cls);
}

/** Publish a complete ABI array; malformed or partially allocated arrays never replace the original field. */
template<class Env>
inline void array(Env *env, const Profile &profile, const char *key, const char *field, Result &result) {
    const auto *value = configured(profile, key);
    if (!value) return;
    std::vector<std::string> values;
    if (!list(*value, values, 16)) { ++result.failed; return; }
    auto cls = env->FindClass("android/os/Build");
    if (!cls) { env->ExceptionClear(); ++result.unavailable; return; }
    auto id = env->GetStaticFieldID(cls, field, "[Ljava/lang/String;");
    if (!id) { env->ExceptionClear(); ++result.unavailable; env->DeleteLocalRef(cls); return; }
    auto strings = env->FindClass("java/lang/String");
    if (!strings) { env->ExceptionClear(); ++result.failed; env->DeleteLocalRef(cls); return; }
    auto array = env->NewObjectArray(static_cast<int>(values.size()), strings, nullptr);
    bool complete = array != nullptr && !env->ExceptionCheck();
    for (size_t index = 0; complete && index < values.size(); ++index) {
        auto text = env->NewStringUTF(values[index].c_str());
        if (!text || env->ExceptionCheck()) complete = false;
        else {
            env->SetObjectArrayElement(array, static_cast<int>(index), text);
            complete = !env->ExceptionCheck();
        }
        if (text) env->DeleteLocalRef(text);
    }
    if (complete) { env->SetStaticObjectField(cls, id, array); finished(env, result); }
    else { env->ExceptionClear(); ++result.failed; }
    if (array) env->DeleteLocalRef(array);
    env->DeleteLocalRef(strings);
    env->DeleteLocalRef(cls);
}

/** Replace an existing codename set only after every configured name has been added successfully. */
template<class Env>
inline void codenames(Env *env, const Profile &profile, Result &result) {
    const auto *value = configured(profile, "ro.build.version.known_codenames");
    if (!value) return;
    std::vector<std::string> values;
    if (!list(*value, values)) { ++result.failed; return; }
    auto cls = env->FindClass("android/os/Build$VERSION");
    if (!cls) { env->ExceptionClear(); ++result.unavailable; return; }
    auto id = env->GetStaticFieldID(cls, "KNOWN_CODENAMES", "Ljava/util/Set;");
    if (!id) { env->ExceptionClear(); ++result.unavailable; env->DeleteLocalRef(cls); return; }
    auto set_class = env->FindClass("android/util/ArraySet");
    if (!set_class) { env->ExceptionClear(); ++result.failed; env->DeleteLocalRef(cls); return; }
    auto constructor = env->GetMethodID(set_class, "<init>", "()V");
    auto add = constructor ? env->GetMethodID(set_class, "add", "(Ljava/lang/Object;)Z") : nullptr;
    auto set = add ? env->NewObject(set_class, constructor) : nullptr;
    bool complete = set != nullptr && !env->ExceptionCheck();
    for (const auto &value : values) {
        if (!complete) break;
        auto text = env->NewStringUTF(value.c_str());
        if (!text || env->ExceptionCheck()) complete = false;
        else { env->CallBooleanMethod(set, add, text); complete = !env->ExceptionCheck(); }
        if (text) env->DeleteLocalRef(text);
    }
    if (complete) { env->SetStaticObjectField(cls, id, set); finished(env, result); }
    else { env->ExceptionClear(); ++result.failed; }
    if (set) env->DeleteLocalRef(set);
    env->DeleteLocalRef(set_class);
    env->DeleteLocalRef(cls);
}

/** Align selected metadata after property verification; an armed brand writer owns both deferred identity pairs. */
template<class Env>
inline Result apply(Env *env, const Profile &profile, bool brand_deferred = false) {
    Result result;
    const std::pair<const char *, const char *> build[] = {
        {"ro.build.host", "HOST"}, {"ro.build.user", "USER"}, {"ro.boot.hardware.sku", "SKU"},
        {"ro.boot.product.hardware.sku", "ODM_SKU"}, {"ro.product.cpu.abi", "CPU_ABI"}, {"ro.product.cpu.abi2", "CPU_ABI2"}
    };
    for (const auto &entry : build) string(env, profile, "android/os/Build", entry.first, entry.second, result);
    string(env, profile, "android/os/Build$VERSION", "ro.build.version.base_os", "BASE_OS", result);
    string(env, profile, "android/os/Build$VERSION", "ro.build.version.preview_sdk_fingerprint", "PREVIEW_SDK_FINGERPRINT", result);
    number(env, profile, "android/os/Build", "ro.build.date.utc", "TIME", true, result);
    number(env, profile, "android/os/Build$VERSION", "ro.product.first_api_level", "FIRST_SDK_INT", false, result);
    number(env, profile, "android/os/Build$VERSION", "ro.product.first_api_level", "DEVICE_INITIAL_SDK_INT", false, result);
    number(env, profile, "android/os/Build$VERSION", "ro.build.version.min_supported_target_sdk", "MIN_SUPPORTED_TARGET_SDK_INT", false, result);
    number(env, profile, "android/os/Build$VERSION", "ro.build.version.preview_sdk", "PREVIEW_SDK_INT", false, result);
    number(env, profile, "android/os/Build$VERSION", "ro.odm.build.media_performance_class", "MEDIA_PERFORMANCE_CLASS", false, result);
    string(env, profile, "android/os/Build", "ro.huawei.build.fingerprint", "FINGERPRINTEX", result);
    array(env, profile, "ro.product.cpu.abilist", "SUPPORTED_ABIS", result);
    array(env, profile, "ro.product.cpu.abilist32", "SUPPORTED_32_BIT_ABIS", result);
    array(env, profile, "ro.product.cpu.abilist64", "SUPPORTED_64_BIT_ABIS", result);
    codenames(env, profile, result);
    for (const auto &field : profile.java_build)
        string_value(env, "android/os/Build", field.first.c_str(), field.second, result);
    for (const auto &field : profile.java_attestation) {
        if (brand_deferred && (field.first == "BRAND_FOR_ATTESTATION" || field.first == "MANUFACTURER_FOR_ATTESTATION")) continue;
        string_value(env, "android/os/Build", field.first.c_str(), field.second, result);
    }
    return result;
}
} // namespace nativeprofile::build_identity
