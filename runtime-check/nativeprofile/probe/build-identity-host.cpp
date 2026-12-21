#include <cstdio>
#include <memory>
#include <set>
#include "profile.hpp"

struct Ref {
    std::string type, text;
    std::vector<std::string> values;
};
struct Field {
    std::string signature, text;
    long long number = 0;
    std::vector<std::string> values;
};
using jint = int;
using jlong = long long;
using jclass = Ref *;
using jfieldID = Field *;
using jstring = Ref *;
using jobjectArray = Ref *;
using jmethodID = const char *;

/** Model JNI field writes and reference/exception handling, rather than emulating ART or hardware. */
struct IdentityEnv {
    std::map<std::string, Field> fields;
    std::vector<std::unique_ptr<Ref>> objects;
    int references = 0;
    bool pending = false, build_present = true, fail_allocation = false;
    std::string rejected_field;

    /** Allocate a tracked local reference, optionally simulating an allocation failure. */
    Ref *reference(const std::string &type, const std::string &text = {}) {
        if (fail_allocation) { fail_allocation = false; pending = true; return nullptr; }
        objects.emplace_back(new Ref{type, text, {}});
        ++references;
        return objects.back().get();
    }
    /** Resolve only classes used by the production metadata and SDK synchronizers. */
    jclass FindClass(const char *name) {
        if ((!build_present && std::string(name) == "android/os/Build") ||
            (std::string(name) != "android/os/Build" && std::string(name) != "android/os/Build$VERSION" &&
             std::string(name) != "java/lang/String" && std::string(name) != "android/util/ArraySet")) {
            pending = true;
            return nullptr;
        }
        return reference("class", name);
    }
    /** Resolve actual fixture fields with the requested JNI signature and preserve optional lookup errors. */
    jfieldID GetStaticFieldID(jclass cls, const char *name, const char *signature) {
        const auto key = cls->text + "." + name;
        auto it = fields.find(key);
        if (pending || it == fields.end() || it->second.signature != signature) { pending = true; return nullptr; }
        return &it->second;
    }
    /** Return only the constructor/add methods required to construct an Android codename set. */
    jmethodID GetMethodID(jclass, const char *name, const char *) { return name; }
    /** Return a tracked string with JNI-like allocation behavior. */
    jstring NewStringUTF(const char *value) { return reference("string", value); }
    /** Create a fresh Java string array without modifying any field until publication succeeds. */
    jobjectArray NewObjectArray(jint count, jclass, Ref *) {
        auto result = reference("array");
        if (result) result->values.resize(static_cast<size_t>(count));
        return result;
    }
    /** Populate one array element using its actual string content. */
    void SetObjectArrayElement(jobjectArray array, jint index, jstring value) { array->values.at(index) = value->text; }
    /** Create a tracked set for KNOWN_CODENAMES. */
    Ref *NewObject(jclass, jmethodID) { return reference("set"); }
    /** Add one element while preserving set semantics for duplicate codenames. */
    bool CallBooleanMethod(Ref *set, jmethodID, jstring value) {
        if (std::find(set->values.begin(), set->values.end(), value->text) == set->values.end()) set->values.push_back(value->text);
        return true;
    }
    /** Publish strings, arrays or sets only when the simulated field write is accepted. */
    void SetStaticObjectField(jclass, jfieldID field, Ref *value) {
        if (!rejected_field.empty() && field->text == rejected_field) { pending = true; return; }
        if (value->type == "string") field->text = value->text;
        else field->values = value->values;
    }
    /** Assign only the integer field selected by the production synchronizer. */
    void SetStaticIntField(jclass, jfieldID field, jint value) { field->number = value; }
    /** Assign the actual long Build.TIME field. */
    void SetStaticLongField(jclass, jfieldID field, jlong value) { field->number = value; }
    /** Return a fresh tracked array for the existing SDK-cache offset calculation. */
    Ref *GetStaticObjectField(jclass, jfieldID field) {
        auto value = reference("array");
        if (value) value->values = field->values;
        return value;
    }
    /** Read the array length used by the real SDK synchronizer. */
    jint GetArrayLength(Ref *array) { return static_cast<jint>(array->values.size()); }
    /** Release every local reference on success and error paths. */
    void DeleteLocalRef(Ref *) { --references; }
    /** Surface pending JNI errors to the production implementation. */
    bool ExceptionCheck() { return pending; }
    /** Clear an optional lookup/write error before the next independent field. */
    void ExceptionClear() { pending = false; }
};

#if __has_include("build_identity.hpp")
#include "build_identity.hpp"
#endif

std::set<std::string> visible_properties;
/** Model native lookup without creating absent property records in the host fixture. */
const char *__system_property_find(const char *key) {
    return visible_properties.count(key) ? key : nullptr;
}
#include "build-optional-properties-under-test.inc"

struct IdentityFixture {
    IdentityEnv *env_;
    nativeprofile::Profile profile_;
    bool brand_deferred_ = false;
    #include "build-identity-under-test.inc"
};

/** Initialize the observed OnePlus cache values, separately from the configured Huawei properties. */
IdentityEnv oneplus_cache() {
    IdentityEnv env;
    const std::string build = "android/os/Build.", version = "android/os/Build$VERSION.";
    for (const char *name : {"MODEL", "BRAND", "MANUFACTURER", "DEVICE", "BOARD", "HARDWARE", "PRODUCT", "FINGERPRINT",
                             "SOC_MANUFACTURER", "SOC_MODEL", "TYPE", "TAGS", "DISPLAY", "ID", "BOOTLOADER", "HOST", "USER", "ODM_SKU", "SKU", "CPU_ABI", "CPU_ABI2",
                             "MANUFACTURER_FOR_ATTESTATION", "BRAND_FOR_ATTESTATION", "DEVICE_FOR_ATTESTATION", "MODEL_FOR_ATTESTATION", "PRODUCT_FOR_ATTESTATION"})
        env.fields.emplace(build + name, Field{"Ljava/lang/String;", "oneplus", 0, {}});
    env.fields.at(build + "HOST").text = "kvm-slave-build-s-system-14711625";
    env.fields.at(build + "USER").text = "root";
    env.fields.at(build + "ODM_SKU").text = "23";
    env.fields.emplace(build + "TIME", Field{"J", {}, 1793215540000LL, {}});
    for (const char *name : {"SUPPORTED_ABIS", "SUPPORTED_32_BIT_ABIS", "SUPPORTED_64_BIT_ABIS"})
        env.fields.emplace(build + name, Field{"[Ljava/lang/String;", {}, 0, std::string(name) == "SUPPORTED_32_BIT_ABIS" ? std::vector<std::string>{} : std::vector<std::string>{"arm64-v8a"}});
    for (const char *name : {"RELEASE", "INCREMENTAL", "SECURITY_PATCH", "CODENAME", "SDK", "RELEASE_OR_CODENAME", "RELEASE_OR_PREVIEW_DISPLAY", "BASE_OS", "PREVIEW_SDK_FINGERPRINT"})
        env.fields.emplace(version + name, Field{"Ljava/lang/String;", "oneplus", 0, {}});
    for (const char *name : {"SDK_INT", "SDK_INT_FULL", "RESOURCES_SDK_INT", "RESOURCES_SDK_INT_FULL", "DEVICE_INITIAL_SDK_INT", "MIN_SUPPORTED_TARGET_SDK_INT", "MEDIA_PERFORMANCE_CLASS", "PREVIEW_SDK_INT"})
        env.fields.emplace(version + name, Field{"I", {}, 35, {}});
    env.fields.emplace(version + "ACTIVE_CODENAMES", Field{"[Ljava/lang/String;", {}, 0, {}});
    env.fields.emplace(version + "KNOWN_CODENAMES", Field{"Ljava/util/Set;", {}, 0, {"Baklava", "CANARY", "CinnamonBun"}});
    return env;
}

/** Report independent cache assertions without changing the collected reference values. */
void identity_check(bool condition, const char *name, int &failures) {
    printf("%s: %s\n", condition ? "PASS" : "FAIL", name);
    if (!condition) ++failures;
}

/** Replay metadata mismatches and optional startup deferral through the production setters. */
int main() {
    int failures = 0;
    auto env = oneplus_cache();
    IdentityFixture fixture{&env, {}};
    const std::pair<const char *, const char *> properties[] = {
        {"ro.build.host", "huawei-reference-build"}, {"ro.build.user", "test"}, {"ro.build.date.utc", "1791620443"},
        {"ro.boot.product.hardware.sku", "VYG-AL00"}, {"ro.product.cpu.abilist", "arm64-v8a,armeabi-v7a,armeabi"},
        {"ro.product.cpu.abilist32", "armeabi-v7a,armeabi"}, {"ro.product.cpu.abilist64", "arm64-v8a"}
    };
    for (const auto &entry : properties) nativeprofile::set_property(fixture.profile_, entry.first, entry.second);
    fixture.apply();
    const std::string prefix = "android/os/Build.";
    identity_check(env.fields.at(prefix + "HOST").text == "huawei-reference-build", "Build.HOST agrees with its configured property", failures);
    identity_check(env.fields.at(prefix + "USER").text == "test", "Build.USER agrees with its configured property", failures);
    identity_check(env.fields.at(prefix + "TIME").number == 1791620443000LL, "Build.TIME uses seconds-to-milliseconds without truncation", failures);
    identity_check(env.fields.at(prefix + "ODM_SKU").text == "VYG-AL00", "Build.ODM_SKU agrees with its configured property", failures);
    identity_check(env.fields.at(prefix + "SUPPORTED_ABIS").values == std::vector<std::string>{"arm64-v8a", "armeabi-v7a", "armeabi"}, "Build.SUPPORTED_ABIS preserves configured ABI order", failures);
    identity_check(env.fields.at(prefix + "SUPPORTED_32_BIT_ABIS").values == std::vector<std::string>{"armeabi-v7a", "armeabi"}, "Build.SUPPORTED_32_BIT_ABIS agrees with the configured list", failures);
    identity_check(!env.pending && env.references == 0, "metadata synchronization releases JNI references and errors", failures);
    {
        auto empty_env = oneplus_cache();
        IdentityFixture empty{&empty_env, {}};
        empty.apply();
        identity_check(empty_env.fields.at(prefix + "HOST").text == "kvm-slave-build-s-system-14711625" &&
                       empty_env.fields.at(prefix + "TIME").number == 1793215540000LL &&
                       empty_env.fields.at("android/os/Build$VERSION.DEVICE_INITIAL_SDK_INT").number == 35 &&
                       empty_env.fields.at("android/os/Build$VERSION.MIN_SUPPORTED_TARGET_SDK_INT").number == 35 &&
                       !empty_env.pending && empty_env.references == 0,
                       "unconfigured fields preserve the original cache", failures);
    }
    {
        auto invalid_env = oneplus_cache();
        IdentityFixture invalid{&invalid_env, {}};
        nativeprofile::set_property(invalid.profile_, "ro.build.date.utc", "9223372036854775807");
        nativeprofile::set_property(invalid.profile_, "ro.product.cpu.abilist", "arm64-v8a,,armeabi");
        nativeprofile::set_property(invalid.profile_, "ro.product.first_api_level", "2147483648");
        nativeprofile::set_property(invalid.profile_, "ro.build.version.min_supported_target_sdk", "23x");
        invalid.apply();
        identity_check(invalid_env.fields.at(prefix + "TIME").number == 1793215540000LL &&
                       invalid_env.fields.at(prefix + "SUPPORTED_ABIS").values == std::vector<std::string>{"arm64-v8a"} &&
                       invalid_env.fields.at("android/os/Build$VERSION.DEVICE_INITIAL_SDK_INT").number == 35 &&
                       invalid_env.fields.at("android/os/Build$VERSION.MIN_SUPPORTED_TARGET_SDK_INT").number == 35 &&
                       !invalid_env.pending && invalid_env.references == 0, "malformed metadata and overflowing numbers never publish partial values", failures);
    }
    {
        auto metadata_env = oneplus_cache();
        metadata_env.fields.emplace("android/os/Build$VERSION.FIRST_SDK_INT", Field{"I", {}, 35, {}});
        metadata_env.fields.at("android/os/Build$VERSION.DEVICE_INITIAL_SDK_INT").number = 33;
        metadata_env.fields.at("android/os/Build$VERSION.MIN_SUPPORTED_TARGET_SDK_INT").number = 28;
        IdentityFixture metadata{&metadata_env, {}};
        nativeprofile::set_property(metadata.profile_, "ro.product.first_api_level", "31");
        nativeprofile::set_property(metadata.profile_, "ro.build.version.min_supported_target_sdk", "23");
        nativeprofile::set_property(metadata.profile_, "ro.odm.build.media_performance_class", "0");
        nativeprofile::set_property(metadata.profile_, "ro.build.version.known_codenames", "Base,Baklava");
        metadata.apply();
        identity_check(metadata_env.fields.at("android/os/Build$VERSION.FIRST_SDK_INT").number == 31 &&
            metadata_env.fields.at("android/os/Build$VERSION.MEDIA_PERFORMANCE_CLASS").number == 0,
            "explicit optional version metadata agrees with the reference", failures);
        identity_check(metadata_env.fields.at("android/os/Build$VERSION.DEVICE_INITIAL_SDK_INT").number == 31 &&
            metadata_env.fields.at("android/os/Build$VERSION.MIN_SUPPORTED_TARGET_SDK_INT").number == 23,
            "existing initial and minimum target SDK caches match their explicitly configured native properties", failures);
        identity_check(metadata_env.fields.at("android/os/Build$VERSION.KNOWN_CODENAMES").values == std::vector<std::string>{"Base", "Baklava"} &&
            !metadata_env.pending && metadata_env.references == 0,
            "complete codename list replaces future codenames using Android ArraySet", failures);
        auto unavailable_env = oneplus_cache();
        IdentityFixture unavailable{&unavailable_env, {}};
        nativeprofile::set_property(unavailable.profile_, "ro.product.first_api_level", "31");
        nativeprofile::set_property(unavailable.profile_, "ro.huawei.build.fingerprint", "reference-fingerprint");
        unavailable.apply();
        identity_check(!unavailable_env.pending && unavailable_env.references == 0 && !unavailable_env.fields.count("android/os/Build.FINGERPRINTEX"),
            "missing vendor/core fields remain unavailable without fabricated definitions", failures);
    }
    {
        auto captured_env = oneplus_cache();
        nativeprofile::Profile captured;
        captured.java_build = {{"SKU", "unknown"}, {"ODM_SKU", "BRA-AL00"},
            {"HWFINGERPRINT", "captured-huawei-build"}, {"FINGERPRINTEX", "captured-huawei-fingerprint"}};
        const auto before = captured.properties;
        const auto result = nativeprofile::build_identity::apply(&captured_env, captured);
        identity_check(captured_env.fields.at(prefix + "SKU").text == "unknown" &&
            captured_env.fields.at(prefix + "ODM_SKU").text == "BRA-AL00",
            "Java-only captured SKU values replace existing caches without native properties", failures);
        identity_check(result.applied == 2 && result.unavailable == 2 && result.failed == 0 &&
            captured.properties == before && !captured_env.pending && captured_env.references == 0,
            "missing Huawei fields are counted as unavailable rather than treated as fixed", failures);
        for (const char *name : {"HWFINGERPRINT", "FINGERPRINTEX"})
            captured_env.fields.emplace(prefix + name, Field{"Ljava/lang/String;", "old", 0, {}});
        const auto existing = nativeprofile::build_identity::apply(&captured_env, captured);
        identity_check(existing.applied == 4 && existing.unavailable == 0 &&
            captured_env.fields.at(prefix + "HWFINGERPRINT").text == "captured-huawei-build" &&
            captured_env.fields.at(prefix + "FINGERPRINTEX").text == "captured-huawei-fingerprint" &&
            !captured_env.pending && captured_env.references == 0,
            "all four strings use captured values when the actual fields exist", failures);
    }
    {
        auto startup_env = oneplus_cache();
        IdentityFixture startup{&startup_env, {}};
        nativeprofile::set_property(startup.profile_, "ro.product.brand", "HUAWEI");
        nativeprofile::set_property(startup.profile_, "ro.product.manufacturer", "HUAWEI");
        nativeprofile::set_property(startup.profile_, "ro.product.model", "BRA-AL00");
        startup.brand_deferred_ = true;
        startup.apply();
        identity_check(startup_env.fields.at(prefix + "BRAND").text == "oneplus" &&
            startup_env.fields.at(prefix + "MANUFACTURER").text == "oneplus" &&
            startup_env.fields.at(prefix + "MODEL").text == "BRA-AL00",
            "armed startup defers only the two brand fields", failures);
        startup.brand_deferred_ = false;
        startup.apply();
        identity_check(startup_env.fields.at(prefix + "BRAND").text == "HUAWEI" &&
            startup_env.fields.at(prefix + "MANUFACTURER").text == "HUAWEI" &&
            !startup_env.pending && startup_env.references == 0,
            "disabled or failed deferral retains the normal immediate writer", failures);
    }
    {
        auto document = nlohmann::ordered_json::parse(R"({"schema":1,"enabled":true,"profiles":{"test":{"device":{"MODEL":"model","BRAND":"brand","MANUFACTURER":"maker","DEVICE":"device","PRODUCT":"product"}}},"targets":[{"package":"dev.identity.test","profile":"test"}]})");
        auto selected = nativeprofile::select_profile_document(document, "dev.identity.test", 0);
        auto rejected_env = oneplus_cache();
        IdentityFixture rejected{&rejected_env, selected};
        rejected.apply(false);
        identity_check(rejected_env.fields.at(prefix + "MODEL").text == "oneplus" &&
            rejected_env.fields.at(prefix + "MODEL_FOR_ATTESTATION").text == "oneplus" &&
            !rejected_env.pending && rejected_env.references == 0,
            "a rejected property transaction never publishes the selected ordinary or optional Java identity", failures);
        auto aligned_env = oneplus_cache();
        IdentityFixture aligned{&aligned_env, selected};
        aligned.apply();
        const std::pair<const char *, const char *> values[] = {
            {"MANUFACTURER", "maker"}, {"BRAND", "brand"}, {"DEVICE", "device"}, {"MODEL", "model"}, {"PRODUCT", "product"}
        };
        for (const auto &value : values)
            identity_check(aligned_env.fields.at(prefix + value.first).text == value.second &&
                aligned_env.fields.at(prefix + value.first + "_FOR_ATTESTATION").text == value.second,
                "ordinary and optional Build strings inherit the same selected identity", failures);
        document["profiles"]["test"]["properties"] = {
            {"ro.product.model_for_attestation", "explicit-model"}, {"ro.product.brand_for_attestation", ""}
        };
        aligned.profile_ = nativeprofile::select_profile_document(document, "dev.identity.test", 0);
        aligned.apply();
        identity_check(aligned_env.fields.at(prefix + "MODEL_FOR_ATTESTATION").text == "explicit-model" &&
            aligned_env.fields.at(prefix + "MODEL").text == "model" &&
            aligned_env.fields.at(prefix + "BRAND_FOR_ATTESTATION").text == "brand",
            "explicit optional values win and empty optional properties fall back to the ordinary identity", failures);
        const auto java_before = aligned.profile_.java_attestation;
        visible_properties = {"ro.product.model_for_attestation"};
        omit_unavailable_version_aliases(aligned.profile_);
        bool only_existing = true;
        for (const auto &property : aligned.profile_.properties)
            if (nativeprofile::attestation_property(property.first) && !visible_properties.count(property.first)) only_existing = false;
        aligned.apply();
        identity_check(only_existing && aligned.profile_.java_attestation == java_before &&
            !aligned.profile_.explicit_properties.count("ro.product.brand_for_attestation") &&
            aligned_env.fields.at(prefix + "MANUFACTURER_FOR_ATTESTATION").text == "maker" &&
            aligned_env.fields.at(prefix + "MODEL_FOR_ATTESTATION").text == "explicit-model",
            "absent optional nodes are removed before native transactions without losing Java targets or explicit values", failures);
        document["profiles"]["test"] = {{"properties", {{"ro.product.model_for_attestation", "java-only-model"}}}};
        auto java_only_env = oneplus_cache();
        IdentityFixture java_only{&java_only_env, nativeprofile::select_profile_document(document, "dev.identity.test", 0)};
        visible_properties.clear();
        omit_unavailable_version_aliases(java_only.profile_);
        java_only.apply();
        identity_check(java_only.profile_.properties.empty() && !java_only.profile_.java_attestation.empty() &&
            java_only_env.fields.at(prefix + "MODEL_FOR_ATTESTATION").text == "java-only-model" &&
            !java_only_env.pending && java_only_env.references == 0,
            "an explicit Java target survives even when no matching native property exists", failures);
        auto old_env = oneplus_cache();
        for (const auto &value : values) old_env.fields.erase(prefix + value.first + "_FOR_ATTESTATION");
        const auto optional = nativeprofile::build_identity::apply(&old_env, selected);
        identity_check(optional.unavailable == 5 && optional.failed == 0 && !old_env.pending && old_env.references == 0,
            "older Android skips five absent fields without JNI errors or failed writes", failures);
        auto deferred_env = oneplus_cache();
        IdentityFixture deferred{&deferred_env, selected};
        deferred.brand_deferred_ = true;
        deferred.apply();
        identity_check(deferred_env.fields.at(prefix + "BRAND_FOR_ATTESTATION").text == "oneplus" &&
            deferred_env.fields.at(prefix + "MANUFACTURER_FOR_ATTESTATION").text == "oneplus" &&
            deferred_env.fields.at(prefix + "MODEL_FOR_ATTESTATION").text == "model",
            "armed brand deferral includes its optional pair but not the other three fields", failures);
        deferred.brand_deferred_ = false;
        deferred.apply();
        identity_check(deferred_env.fields.at(prefix + "BRAND_FOR_ATTESTATION").text == "brand" &&
            deferred_env.fields.at(prefix + "MANUFACTURER_FOR_ATTESTATION").text == "maker" &&
            !deferred_env.pending && deferred_env.references == 0,
            "disabled or failed brand deferral writes both optional fields immediately", failures);
    }
    printf("build identity failures=%d\n", failures);
    return failures ? 1 : 0;
}
