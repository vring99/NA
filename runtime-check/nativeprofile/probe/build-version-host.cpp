#include <cstdio>
#include <map>
#include <set>
#include "profile.hpp"

using jint = int;
using jclass = const char *;
using jfieldID = const char *;
using jstring = const char *;
using jobjectArray = const std::vector<std::string> *;

/** Model field availability and JNI exceptions only; this fixture does not emulate Android ART. */
struct FakeEnv {
    std::map<std::string, jint> integers{{"SDK_INT", 36}, {"SDK_INT_FULL", 3600000}, {"DEVICE_INITIAL_SDK_INT", 33},
        {"RESOURCES_SDK_INT", 37}, {"RESOURCES_SDK_INT_FULL", 3700000}};
    std::map<std::string, std::string> strings{{"RELEASE", "16"}, {"SDK", "36"}, {"RELEASE_OR_CODENAME", "16"}, {"RELEASE_OR_PREVIEW_DISPLAY", "16"}};
    bool class_present = true, pending_exception = false;
    bool active_codenames_present = true;
    std::vector<std::string> active_codenames;
    std::string fail_field;
    int references = 0, lookups = 0;
    /** Resolve the Build version class or simulate an unavailable class with a pending exception. */
    jclass FindClass(const char *name) {
        ++lookups;
        if (!class_present || std::string(name) != "android/os/Build$VERSION") { pending_exception = true; return nullptr; }
        ++references;
        return name;
    }
    /** Resolve only a field with the requested JNI signature, as on old Android without SDK_INT_FULL. */
    jfieldID GetStaticFieldID(jclass, const char *name, const char *signature) {
        const bool found = std::string(signature) == "I" ? integers.count(name) != 0 :
            std::string(signature) == "[Ljava/lang/String;" ? active_codenames_present && std::string(name) == "ACTIVE_CODENAMES" :
            std::string(signature) == "Ljava/lang/String;" && strings.count(name) != 0;
        if (pending_exception || !found) { pending_exception = true; return nullptr; }
        return name;
    }
    /** Record integer writes or simulate a rejected field update. */
    void SetStaticIntField(jclass, jfieldID field, jint value) {
        if (fail_field == field) { pending_exception = true; return; }
        integers.at(field) = value;
    }
    /** Expose the process's cached active codenames using the same local-reference lifetime as JNI. */
    jobjectArray GetStaticObjectField(jclass, jfieldID) { ++references; return &active_codenames; }
    /** Return the preview offset used by Android's resource SDK calculation. */
    jint GetArrayLength(jobjectArray names) { return static_cast<jint>(names->size()); }
    /** Retain a fixture string until the production setter releases its local reference. */
    jstring NewStringUTF(const char *value) { ++references; return value; }
    /** Record string values assigned through the real production field mapping. */
    void SetStaticObjectField(jclass, jfieldID field, jstring value) { strings.at(field) = value; }
    /** Balance class/string references retained at the JNI boundary. */
    void DeleteLocalRef(const char *) { --references; }
    /** Release the optional active-codename array reference. */
    void DeleteLocalRef(jobjectArray) { --references; }
    /** Report whether a simulated lookup or update has left an exception pending. */
    bool ExceptionCheck() { return pending_exception; }
    /** Allow later fields to proceed after an unavailable optional field. */
    void ExceptionClear() { pending_exception = false; }
};

struct VersionFixture {
    FakeEnv *env_;
    nativeprofile::Profile profile_;
    #include "build-version-under-test.inc"
};

/** Count failures while retaining evidence for each JNI boundary case. */
void check(bool condition, const char *name, int &failures) {
    printf("%s: %s\n", condition ? "PASS" : "FAIL", name);
    if (!condition) ++failures;
}

/** Exercise Android 15-to-17 profiles, stale resource caches and optional-field failures through the production setters. */
int main() {
    int failures = 0;
    for (const auto &example : std::vector<std::pair<std::string, jint>>{{"8.1", 27}, {"12.1", 32}, {"14", 34}, {"15", 35}, {"16", 36}, {"17", 37}, {"17.0.0", 37}}) {
        FakeEnv env;
        VersionFixture fixture{&env, {}};
        if (example.second == 37) {
            for (const char *field : {"SDK_INT", "SDK_INT_FULL", "RESOURCES_SDK_INT", "RESOURCES_SDK_INT_FULL"})
                env.integers.at(field) = std::string(field).find("FULL") == std::string::npos ? 35 : 3500000;
            nativeprofile::set_property(fixture.profile_, "ro.build.version.sdk", "37");
        }
        nativeprofile::set_property(fixture.profile_, "ro.build.version.release", example.first);
        nativeprofile::align_android_version(fixture.profile_);
        fixture.apply();
        check(env.integers.at("SDK_INT") == example.second && env.integers.at("SDK_INT_FULL") == example.second * 100000 &&
              env.strings.at("SDK") == std::to_string(example.second) && env.strings.at("RELEASE") == example.first &&
              env.strings.at("RELEASE_OR_CODENAME") == example.first && env.strings.at("RELEASE_OR_PREVIEW_DISPLAY") == example.first,
              "public Java version strings and integers agree", failures);
        check(env.integers.at("RESOURCES_SDK_INT") == example.second &&
              env.integers.at("RESOURCES_SDK_INT_FULL") == example.second * 100000,
              "resource SDK caches agree with the configured stable Android version", failures);
        check(env.integers.at("DEVICE_INITIAL_SDK_INT") == 33 && !env.pending_exception && env.references == 0,
              "device initial SDK stays unchanged and JNI references are released", failures);
    }
    for (int scenario = 0; scenario < 3; ++scenario) {
        FakeEnv env;
        VersionFixture fixture{&env, {}};
        nativeprofile::set_property(fixture.profile_, "ro.build.version.release", "15");
        nativeprofile::align_android_version(fixture.profile_);
        if (scenario == 0) {
            env.integers.erase("SDK_INT_FULL");
            env.integers.erase("RESOURCES_SDK_INT_FULL");
            env.strings.erase("RELEASE_OR_CODENAME");
            env.strings.erase("RELEASE_OR_PREVIEW_DISPLAY");
        } else if (scenario == 1) env.class_present = false;
        else env.fail_field = "SDK_INT_FULL";
        fixture.apply();
        check(env.integers.at("SDK_INT") == (scenario == 1 ? 36 : 35) && !env.pending_exception && env.references == 0,
              "absent old fields and JNI errors do not leave pending exceptions or local references", failures);
    }
    for (const auto &example : std::vector<std::pair<std::string, jint>>{{"36", 35}, {"31", 31}}) {
        const auto document = nlohmann::ordered_json{
            {"schema", 1}, {"enabled", true},
            {"profiles", {{"test", {{"properties", {
                {"ro.product.model", "OPD2409"}, {"ro.build.version.release", "16"},
                {"ro.build.version.sdk", example.first}, {"ro.build.version.sdk_full", example.first + ".0"}
            }}}}}},
            {"targets", {{{"package", "dev.test.app"}, {"profile", "test"}}}}
        };
        FakeEnv env;
        env.integers.at("SDK_INT") = 35;
        env.integers.at("RESOURCES_SDK_INT") = 35;
        VersionFixture fixture{&env, nativeprofile::select_profile_document(document, "dev.test.app", 0, "15")};
        fixture.apply();
        check(fixture.profile_.matched && env.integers.at("SDK_INT") == example.second &&
              env.integers.at("SDK_INT_FULL") == example.second * 100000 &&
              env.integers.at("RESOURCES_SDK_INT") == example.second &&
              env.integers.at("RESOURCES_SDK_INT_FULL") == example.second * 100000 &&
              env.strings.at("SDK") == std::to_string(example.second) && env.strings.at("RELEASE") == "16" &&
              !env.pending_exception && env.references == 0,
              "real Android 15 keeps public and resource API gates consistent with the effective native SDK", failures);
    }
    for (int active = 0; active <= 2; ++active) {
        FakeEnv env;
        env.active_codenames.resize(active, "Preview");
        VersionFixture fixture{&env, {}};
        nativeprofile::set_property(fixture.profile_, "ro.build.version.release", "16");
        nativeprofile::align_android_version(fixture.profile_);
        fixture.apply();
        check(env.integers.at("SDK_INT") == 36 && env.integers.at("SDK_INT_FULL") == 3600000 &&
              env.integers.at("RESOURCES_SDK_INT") == 36 + active &&
              env.integers.at("RESOURCES_SDK_INT_FULL") == 3600000 + active * 100000 &&
              !env.pending_exception && env.references == 0, "resource SDK values retain Android preview offsets", failures);
    }
    {
        FakeEnv env;
        env.active_codenames_present = false;
        VersionFixture fixture{&env, {}};
        nativeprofile::set_property(fixture.profile_, "ro.build.version.release", "16");
        nativeprofile::align_android_version(fixture.profile_);
        fixture.apply();
        check(env.integers.at("RESOURCES_SDK_INT") == 36 && env.integers.at("RESOURCES_SDK_INT_FULL") == 3600000 &&
              !env.pending_exception && env.references == 0, "missing optional active-codename array keeps stable SDK fallback", failures);
    }
    for (const char *version : {"", "OpenHarmony-6.1.1.125", "18", "15preview"}) {
        FakeEnv env;
        VersionFixture fixture{&env, {}};
        if (*version) nativeprofile::set_property(fixture.profile_, "ro.build.version.release", version);
        fixture.set_build_sdk();
        check(env.integers.at("SDK_INT") == 36 && env.integers.at("SDK_INT_FULL") == 3600000 && env.lookups == 0,
              "omitted or custom Android release leaves Java SDK integers untouched", failures);
    }
    printf("build version failures=%d\n", failures);
    return failures ? 1 : 0;
}
