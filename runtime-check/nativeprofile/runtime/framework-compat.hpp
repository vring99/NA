#pragma once
#include <array>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <jni.h>
#include <string>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <unistd.h>
#include "auth.hpp"
#include "profile.hpp"
#include "third_party/jvmti/jvmti.h"

namespace nativeprofile::framework_compat {
constexpr const char *kProtocol = "nativeprofile.framework.notifications.v1";
constexpr const char *kOwners[] = {"android/app/NotificationManager", "android/app/Notification$Builder"};
constexpr const char *kFiles[] = {"NotificationManager.dex", "NotificationBuilder.dex"};

struct Definitions {
    std::array<std::string, 2> bytes;
    std::string agent_sha256;
    int state = 0;
    bool requested = false;
};

/** Cache the real API before any application property view changes the selected identity. */
inline int original_sdk() {
    static const int sdk = [] {
        char value[PROP_VALUE_MAX]{};
        __system_property_get("ro.build.version.sdk", value);
        return android_sdk_number(value);
    }();
    return sdk;
}

/** Read only the fixed kernel boot identifier; procfs reports a zero file size for this input. */
inline std::string boot_id() {
    char value[80]{};
    const int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    const auto size = read(fd, value, sizeof(value) - 1);
    close(fd);
    if (size <= 0) return {};
    std::string result(value, static_cast<size_t>(size));
    while (!result.empty() && (result.back() == '\n' || result.back() == '\r')) result.pop_back();
    return result;
}

/** Require a root-owned private directory before consuming generated framework definitions. */
inline bool private_directory(const std::string &path) {
    struct stat value{};
    return !lstat(path.c_str(), &value) && S_ISDIR(value.st_mode) && value.st_uid == 0 &&
        !(value.st_mode & 0077);
}

/** Load private boot-validated definitions and the expected public agent digest for affected targets. */
inline Definitions prepare(const Profile &profile, bool child_zygote, jint &runtime_flags) {
    Definitions result;
    if (!profile.matched || child_zygote || original_sdk() != 35 || profile_android_sdk(profile) < 36) return result;
    result.requested = true;
    result.state = -10;
    const std::string state = auth::kStateDirectory, directory = state + "/framework-notifications";
    if (!private_directory(state) || !private_directory(directory)) return result;
    const auto manifest = nlohmann::ordered_json::parse(auth::read_regular(directory + "/manifest.json", 8192), nullptr, false);
    if (!manifest.is_object() || !manifest.contains("protocol") || !manifest["protocol"].is_string() ||
        manifest["protocol"].get<std::string>() != kProtocol ||
        !manifest.contains("definitions") || !manifest["definitions"].is_object() ||
        !manifest.contains("source_sha256") || !manifest["source_sha256"].is_string() ||
        !manifest.contains("compiler_sha256") || !manifest["compiler_sha256"].is_string()) return result;
    if (!manifest.contains("added_methods") || !manifest["added_methods"].is_number_integer()) return result;
    const auto added = manifest["added_methods"].get<int>();
    if (added < 0 || added > 3) return result;
    if (!added) return {};
    const auto source = manifest["source_sha256"].get<std::string>();
    const auto compiler = manifest["compiler_sha256"].get<std::string>();
    const auto boot = boot_id();
    if (source.size() != 64 || compiler.size() != 64 || boot.empty() ||
        auth::read_regular(directory + "/ready.boot", 512) != boot + "\n" + source + "\n" + compiler + "\n") return result;
    for (size_t i = 0; i < result.bytes.size(); ++i) {
        if (!manifest["definitions"].contains(kFiles[i]) || !manifest["definitions"][kFiles[i]].is_string()) return result;
        auto bytes = auth::read_regular(directory + "/" + kFiles[i], 2 * 1024 * 1024);
        if (bytes.size() < 112 || std::memcmp(bytes.data(), "dex\n", 4) ||
            auth::sha256(bytes) != manifest["definitions"][kFiles[i]].get<std::string>()) return result;
        result.bytes[i] = std::move(bytes);
    }
#if defined(__aarch64__)
    constexpr const char *abi = "arm64";
#else
    constexpr const char *abi = "armv7";
#endif
    const auto agents = nlohmann::ordered_json::parse(
        auth::read_regular(directory + "/agents.json", 512), nullptr, false);
    if (!agents.is_object() || !agents.contains(abi) || !agents[abi].is_string()) {
        result.state = -12;
        return result;
    }
    result.agent_sha256 = agents[abi].get<std::string>();
    if (result.agent_sha256.size() != 64 || result.agent_sha256.find_first_not_of("0123456789abcdef") != std::string::npos) {
        result.state = -13;
        return result;
    }
    // The official attachment entry requires debugging permission; Java debugging also promotes JNI IDs.
    runtime_flags |= (1 << 8) | (1 << 0);
    result.state = 1;
    return result;
}

/** Open immutable public code with the app's own permissions and verify the exact descriptor before loading. */
inline int open_agent(const Definitions &definitions) {
    constexpr const char *directory = "/data/nativeprofile-framework";
    struct stat parent{};
    if (lstat(directory, &parent) || !S_ISDIR(parent.st_mode) || parent.st_uid != 0 ||
        (parent.st_mode & 0022)) return -1;
#if defined(__aarch64__)
    const auto path = std::string(directory) + "/agent-arm64-" + definitions.agent_sha256 + ".so";
#else
    const auto path = std::string(directory) + "/agent-armv7-" + definitions.agent_sha256 + ".so";
#endif
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    struct stat file{};
    if (fd < 0) return -1;
    if (fstat(fd, &file) || !S_ISREG(file.st_mode) || file.st_uid != 0 || (file.st_mode & 0022) ||
        file.st_size < 4 || file.st_size > 256 * 1024) { close(fd); return -1; }
    std::string bytes(static_cast<size_t>(file.st_size), '\0');
    if (pread(fd, bytes.data(), bytes.size(), 0) != static_cast<ssize_t>(bytes.size()) ||
        std::memcmp(bytes.data(), "\177ELF", 4) || auth::sha256(bytes) != definitions.agent_sha256) {
        close(fd);
        return -1;
    }
    return fd;
}

/** Release metadata allocated by the official extension query without retaining temporary description pointers. */
inline void release_extensions(jvmtiEnv *environment, jint count, jvmtiExtensionFunctionInfo *extensions) {
    for (jint i = 0; i < count; ++i) {
        auto &extension = extensions[i];
        for (jint p = 0; p < extension.param_count; ++p)
            environment->Deallocate(reinterpret_cast<unsigned char *>(extension.params[p].name));
        environment->Deallocate(reinterpret_cast<unsigned char *>(extension.params));
        environment->Deallocate(reinterpret_cast<unsigned char *>(extension.errors));
        environment->Deallocate(reinterpret_cast<unsigned char *>(extension.id));
        environment->Deallocate(reinterpret_cast<unsigned char *>(extension.short_description));
    }
    environment->Deallocate(reinterpret_cast<unsigned char *>(extensions));
}

/** Let Android own plugin initialization and agent lifetime through its normal attachment entry. */
inline jvmtiEnv *environment(JNIEnv *env, const Definitions &definitions, int &failure) {
    failure = -200;
    JavaVM *vm = nullptr;
    if (env->GetJavaVM(&vm) != JNI_OK || !vm) return nullptr;
    jvmtiEnv *result = nullptr;
    if (vm->GetEnv(reinterpret_cast<void **>(&result), JVMTI_VERSION_1_2) == JNI_OK) return result;
    failure = -204;
    const int agent_fd = open_agent(definitions);
    if (agent_fd < 0) return nullptr;
    failure = -201;
    jclass debug = env->FindClass("android/os/Debug");
    if (!debug) { env->ExceptionClear(); close(agent_fd); return nullptr; }
    const auto attach = env->GetStaticMethodID(debug, "attachJvmtiAgent",
        "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V");
    if (!attach) { env->ExceptionClear(); env->DeleteLocalRef(debug); close(agent_fd); return nullptr; }
    const auto descriptor_path = "/proc/self/fd/" + std::to_string(agent_fd);
    jstring path = env->NewStringUTF(descriptor_path.c_str());
    if (!path) { env->ExceptionClear(); env->DeleteLocalRef(debug); close(agent_fd); return nullptr; }
    env->CallStaticVoidMethod(debug, attach, path, static_cast<jobject>(nullptr), static_cast<jobject>(nullptr));
    close(agent_fd);
    env->DeleteLocalRef(path);
    env->DeleteLocalRef(debug);
    failure = -202;
    if (env->ExceptionCheck()) { env->ExceptionClear(); return nullptr; }
    failure = -203;
    return vm->GetEnv(reinterpret_cast<void **>(&result), JVMTI_VERSION_1_2) == JNI_OK ? result : nullptr;
}

/** Add only the prepared missing APIs within this process; leave configured version metadata untouched. */
inline int apply(JNIEnv *env, Definitions &definitions) {
    if (!definitions.requested) return 0;
    if (definitions.state != 1) return definitions.state;
    if (env->ExceptionCheck()) return -11;
    int failure = -20;
    jvmtiEnv *ti = environment(env, definitions, failure);
    if (!ti) return failure;
    jvmtiCapabilities capabilities{};
    capabilities.can_redefine_classes = 1;
    auto error = ti->AddCapabilities(&capabilities);
    if (error != JVMTI_ERROR_NONE) { ti->DisposeEnvironment(); return -1000 - error; }
    jint count = 0;
    jvmtiExtensionFunctionInfo *extensions = nullptr;
    error = ti->GetExtensionFunctions(&count, &extensions);
    if (error != JVMTI_ERROR_NONE) { ti->DisposeEnvironment(); return -1000 - error; }
    using Redefine = jvmtiError (*)(jvmtiEnv *, jint, const jvmtiClassDefinition *);
    Redefine redefine = nullptr;
    for (jint i = 0; i < count; ++i)
        if (!std::strcmp(extensions[i].id, "com.android.art.class.structurally_redefine_classes"))
            redefine = reinterpret_cast<Redefine>(extensions[i].func);
    release_extensions(ti, count, extensions);
    if (!redefine) { ti->DisposeEnvironment(); return -21; }
    jvmtiClassDefinition classes[2]{};
    for (size_t i = 0; i < 2; ++i) {
        classes[i].klass = env->FindClass(kOwners[i]);
        if (!classes[i].klass) {
            env->ExceptionClear();
            for (size_t j = 0; j < i; ++j) env->DeleteLocalRef(classes[j].klass);
            ti->DisposeEnvironment();
            return -22;
        }
        classes[i].class_byte_count = static_cast<jint>(definitions.bytes[i].size());
        classes[i].class_bytes = reinterpret_cast<const unsigned char *>(definitions.bytes[i].data());
    }
    error = redefine(ti, 2, classes);
    for (auto &definition : classes) env->DeleteLocalRef(definition.klass);
    ti->DisposeEnvironment();
    if (env->ExceptionCheck()) { env->ExceptionClear(); return -23; }
    return error == JVMTI_ERROR_NONE ? 1 : -1000 - error;
}
} // namespace nativeprofile::framework_compat
