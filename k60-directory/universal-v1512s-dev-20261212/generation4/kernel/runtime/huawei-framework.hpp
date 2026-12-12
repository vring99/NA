#pragma once
#include "profile.hpp"

namespace nativeprofile::huawei_framework {
struct Result {
    int status = 0;
    unsigned created = 0;
    unsigned existing = 0;
    unsigned verified = 0;
    unsigned bridged = 0;
};

/** Apply explicit framework metadata only to a selected real application process after specialization. */
inline bool requested(const Profile &profile, bool child_zygote, unsigned uid, unsigned euid) {
    return profile.matched && profile.huawei_framework.enabled && !child_zygote && uid == euid &&
        uid % 100000 >= 10000 && !profile.huawei_framework.os_brand.empty();
}
} // namespace nativeprofile::huawei_framework

#ifdef __ANDROID__
#include <android/log.h>
#include <jni.h>
#include <unistd.h>
#include "huawei-framework-dex.hpp"

namespace nativeprofile::huawei_framework {

/** Define missing captured classes in the observed boot loader and bridge their exact identities into app lookup. */
inline Result install(JNIEnv *env, const Profile &profile, bool child_zygote) {
    Result result;
    if (!requested(profile, child_zygote, getuid(), geteuid())) return result;
    if (env->ExceptionCheck()) { result.status = -1; return result; }
    if (env->PushLocalFrame(96) < 0) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        result.status = -2;
        return result;
    }
    int stage = 3;
    jobject attached_loader = nullptr;
    jfieldID attached_field = nullptr;
    jobject previous_parent = nullptr;
    do {
        const char *names[] = {"com.huawei.system.BuildEx", "com.huawei.android.os.BuildEx",
            "com.huawei.android.os.BuildEx$VERSION"};
        auto class_class = env->FindClass("java/lang/Class");
        if (!class_class || env->ExceptionCheck()) break;
        auto missing_class = env->FindClass("java/lang/ClassNotFoundException");
        if (!missing_class || env->ExceptionCheck()) break;
        auto for_name = env->GetStaticMethodID(class_class, "forName",
            "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;");
        if (!for_name || env->ExceptionCheck()) break;
        auto get_loader = env->GetMethodID(class_class, "getClassLoader", "()Ljava/lang/ClassLoader;");
        if (!get_loader || env->ExceptionCheck()) break;
        auto boot_loader = env->CallObjectMethod(class_class, get_loader);
        if (env->ExceptionCheck()) break;
        auto loader_class = env->FindClass("java/lang/ClassLoader");
        if (!loader_class || env->ExceptionCheck()) break;
        auto system_method = env->GetStaticMethodID(loader_class, "getSystemClassLoader", "()Ljava/lang/ClassLoader;");
        if (!system_method || env->ExceptionCheck()) break;
        auto system_loader = env->CallStaticObjectMethod(loader_class, system_method);
        if (!system_loader || env->ExceptionCheck()) break;
        auto parent_field = env->GetFieldID(loader_class, "parent", "Ljava/lang/ClassLoader;");
        if (!parent_field || env->ExceptionCheck()) break;
        auto parent_method = env->GetMethodID(loader_class, "getParent", "()Ljava/lang/ClassLoader;");
        if (!parent_method || env->ExceptionCheck()) break;
        auto parent = env->CallObjectMethod(system_loader, parent_method);
        if (env->ExceptionCheck()) break;
        attached_loader = system_loader;
        attached_field = parent_field;
        previous_parent = parent;
        jstring java_names[3] = {};
        for (unsigned index = 0; index < 3; ++index) {
            java_names[index] = env->NewStringUTF(names[index]);
            if (!java_names[index] || env->ExceptionCheck()) break;
            auto found = env->CallStaticObjectMethod(class_class, for_name, java_names[index], JNI_FALSE, system_loader);
            if (env->ExceptionCheck()) {
                auto error = env->ExceptionOccurred();
                env->ExceptionClear();
                if (!env->IsInstanceOf(error, missing_class)) { stage = 4; break; }
                env->DeleteLocalRef(error);
            } else if (found) {
                result.existing |= 1U << index;
                env->DeleteLocalRef(found);
            }
        }
        if (stage == 4 || env->ExceptionCheck() || !java_names[2]) break;
        // Preserve native or partially present vendor frameworks instead of mixing class implementations.
        if (result.existing) { result.status = 2; break; }
        stage = 5;
        auto dex_class = env->FindClass("dalvik/system/DexFile");
        if (!dex_class || env->ExceptionCheck()) break;
        auto buffer_class = env->FindClass("java/nio/ByteBuffer");
        if (!buffer_class || env->ExceptionCheck()) break;
        auto constructor = env->GetMethodID(dex_class, "<init>",
            "([Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;[Ldalvik/system/DexPathList$Element;)V");
        if (!constructor || env->ExceptionCheck()) break;
        auto load = env->GetMethodID(dex_class, "loadClass",
            "(Ljava/lang/String;Ljava/lang/ClassLoader;)Ljava/lang/Class;");
        if (!load || env->ExceptionCheck()) break;
        auto wrap = env->GetStaticMethodID(buffer_class, "wrap", "([B)Ljava/nio/ByteBuffer;");
        if (!wrap || env->ExceptionCheck()) break;
        stage = 6;
        auto bytes = env->NewByteArray(static_cast<jsize>(sizeof(dex)));
        if (!bytes || env->ExceptionCheck()) break;
        env->SetByteArrayRegion(bytes, 0, static_cast<jsize>(sizeof(dex)), reinterpret_cast<const jbyte *>(dex));
        if (env->ExceptionCheck()) break;
        auto buffer = env->CallStaticObjectMethod(buffer_class, wrap, bytes);
        if (!buffer || env->ExceptionCheck()) break;
        auto buffers = env->NewObjectArray(1, buffer_class, buffer);
        if (!buffers || env->ExceptionCheck()) break;
        // Android exposes a BootClassLoader object; use that observed identity for both definition and lookup.
        auto file = env->NewObject(dex_class, constructor, buffers, boot_loader, nullptr);
        if (!file || env->ExceptionCheck()) break;
        stage = 7;
        jclass classes[3] = {};
        for (unsigned index = 0; index < 3; ++index) {
            classes[index] = static_cast<jclass>(env->CallObjectMethod(file, load, java_names[index], boot_loader));
            if (!classes[index] || env->ExceptionCheck()) break;
            result.created |= 1U << index;
        }
        if (result.created != 7 || env->ExceptionCheck()) break;
        stage = 11;
        auto bridge_name = env->NewStringUTF("io.nativeprofile.framework.CapturedClasses");
        if (!bridge_name || env->ExceptionCheck()) break;
        auto bridge_class = static_cast<jclass>(env->CallObjectMethod(file, load, bridge_name, boot_loader));
        if (!bridge_class || env->ExceptionCheck()) break;
        auto bridge_constructor = env->GetMethodID(bridge_class, "<init>",
            "(Ljava/lang/ClassLoader;[Ljava/lang/Class;)V");
        if (!bridge_constructor || env->ExceptionCheck()) break;
        auto retained = env->NewObjectArray(3, class_class, nullptr);
        if (!retained || env->ExceptionCheck()) break;
        for (unsigned index = 0; index < 3; ++index) env->SetObjectArrayElement(retained, index, classes[index]);
        if (env->ExceptionCheck()) break;
        auto bridge = env->NewObject(bridge_class, bridge_constructor, parent, retained);
        if (!bridge || env->ExceptionCheck()) break;
        // ApplicationLoaders uses getSystemClassLoader().getParent() as the actual application default.
        env->SetObjectField(system_loader, parent_field, bridge);
        if (env->ExceptionCheck()) break;
        result.bridged = 1;
        auto application_parent = env->CallObjectMethod(system_loader, parent_method);
        if (env->ExceptionCheck() || !env->IsSameObject(application_parent, bridge)) break;
        auto path_loader_class = env->FindClass("dalvik/system/PathClassLoader");
        if (!path_loader_class || env->ExceptionCheck()) break;
        auto path_constructor = env->GetMethodID(path_loader_class, "<init>",
            "(Ljava/lang/String;Ljava/lang/ClassLoader;)V");
        if (!path_constructor || env->ExceptionCheck()) break;
        auto empty_path = env->NewStringUTF("");
        if (!empty_path || env->ExceptionCheck()) break;
        auto application_probe = env->NewObject(path_loader_class, path_constructor, empty_path, application_parent);
        if (!application_probe || env->ExceptionCheck()) break;
        stage = 8;
        auto brand_field = env->GetStaticFieldID(classes[0], "brand", "Ljava/lang/String;");
        if (!brand_field || env->ExceptionCheck()) break;
        auto sdk_field = env->GetStaticFieldID(classes[2], "EMUI_SDK_INT", "I");
        if (!sdk_field || env->ExceptionCheck()) break;
        auto sub_sdk_field = env->GetStaticFieldID(classes[2], "EMUI_SUB_SDK_INT", "I");
        if (!sub_sdk_field || env->ExceptionCheck()) break;
        auto brand = env->NewStringUTF(profile.huawei_framework.os_brand.c_str());
        if (!brand || env->ExceptionCheck()) break;
        env->SetStaticObjectField(classes[0], brand_field, brand);
        if (env->ExceptionCheck()) break;
        env->SetStaticIntField(classes[2], sdk_field, profile.huawei_framework.emui_sdk);
        if (env->ExceptionCheck()) break;
        env->SetStaticIntField(classes[2], sub_sdk_field, profile.huawei_framework.emui_sub_sdk);
        if (env->ExceptionCheck()) break;
        stage = 9;
        for (unsigned index = 0; index < 3; ++index) {
            auto found = env->CallStaticObjectMethod(class_class, for_name, java_names[index], JNI_FALSE, system_loader);
            if (!found || env->ExceptionCheck() || !env->IsSameObject(found, classes[index])) break;
            auto boot_found = env->CallStaticObjectMethod(class_class, for_name, java_names[index], JNI_FALSE, boot_loader);
            if (!boot_found || env->ExceptionCheck() || !env->IsSameObject(boot_found, classes[index])) break;
            auto app_found = env->CallStaticObjectMethod(class_class, for_name, java_names[index], JNI_FALSE, application_probe);
            if (!app_found || env->ExceptionCheck() || !env->IsSameObject(app_found, classes[index])) break;
            auto loader = env->CallObjectMethod(found, get_loader);
            if (env->ExceptionCheck() || !env->IsSameObject(loader, boot_loader)) break;
            result.verified |= 1U << index;
        }
        if (result.verified != 7 || env->ExceptionCheck()) break;
        stage = 10;
        auto os_brand = env->GetStaticMethodID(classes[0], "getOsBrand", "()Ljava/lang/String;");
        if (!os_brand || env->ExceptionCheck()) break;
        auto udid = env->GetStaticMethodID(classes[1], "getUDID", "()Ljava/lang/String;");
        if (!udid || env->ExceptionCheck()) break;
        auto security = env->FindClass("java/lang/SecurityException");
        if (!security || env->ExceptionCheck()) break;
        auto observed_brand = static_cast<jstring>(env->CallStaticObjectMethod(classes[0], os_brand));
        if (!observed_brand || env->ExceptionCheck()) break;
        const char *observed = env->GetStringUTFChars(observed_brand, nullptr);
        if (!observed || env->ExceptionCheck()) break;
        const bool brand_matches = profile.huawei_framework.os_brand == observed;
        env->ReleaseStringUTFChars(observed_brand, observed);
        if (!brand_matches || env->GetStaticIntField(classes[2], sdk_field) != profile.huawei_framework.emui_sdk ||
            env->GetStaticIntField(classes[2], sub_sdk_field) != profile.huawei_framework.emui_sub_sdk ||
            env->ExceptionCheck()) break;
        env->CallStaticObjectMethod(classes[1], udid);
        if (!env->ExceptionCheck()) break;
        auto denied = env->ExceptionOccurred();
        env->ExceptionClear();
        if (!env->IsInstanceOf(denied, security)) break;
        result.status = 1;
    } while (false);
    if (env->ExceptionCheck()) {
        auto failure = env->ExceptionOccurred();
        env->ExceptionClear();
        auto failure_class = env->GetObjectClass(failure);
        auto throwable_class = env->FindClass("java/lang/Throwable");
        if (failure_class && throwable_class && !env->ExceptionCheck()) {
            auto describe = env->GetMethodID(throwable_class, "toString", "()Ljava/lang/String;");
            if (describe && !env->ExceptionCheck()) {
                auto text = static_cast<jstring>(env->CallObjectMethod(failure, describe));
                if (text && !env->ExceptionCheck()) {
                    const char *message = env->GetStringUTFChars(text, nullptr);
                    if (message) {
                        __android_log_print(ANDROID_LOG_WARN, "NATIVEPROFILE", "huawei_framework failure stage=%d detail=%.384s", stage, message);
                        env->ReleaseStringUTFChars(text, message);
                    }
                }
            }
        }
        if (env->ExceptionCheck()) env->ExceptionClear();
    }
    if (result.status != 1 && result.bridged && attached_loader && attached_field) {
        env->SetObjectField(attached_loader, attached_field, previous_parent);
        if (env->ExceptionCheck()) env->ExceptionClear();
        else result.bridged = 0;
    }
    if (!result.status) result.status = -stage;
    env->PopLocalFrame(nullptr);
    return result;
}
} // namespace nativeprofile::huawei_framework
#endif
