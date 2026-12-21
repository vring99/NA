#pragma once
#include "profile.hpp"

namespace nativeprofile::deferred_brand {

/** Limit this opt-in compatibility path to the configured ordinary Duck main process and its own application UID. */
inline bool requested(const Profile &profile, bool child_zygote, unsigned uid, unsigned euid) {
    return profile.matched && profile.defer_brand && !child_zygote && uid == euid &&
        uid % 100000 >= 10000 && uid % 100000 < 90000;
}
} // namespace nativeprofile::deferred_brand

#ifdef __ANDROID__
#include <cstring>
#include <jni.h>
#include <unistd.h>
#include "deferred-brand-dex.hpp"

namespace nativeprofile::deferred_brand {

/** Pass ordinary and optional brand targets to Java-owned code without retaining native callbacks or buffers. */
inline bool install(JNIEnv *env, const Profile &profile, bool child_zygote) {
    if (!requested(profile, child_zygote, getuid(), geteuid())) return false;
    const char *brand = nullptr, *manufacturer = nullptr;
    for (const auto &property : profile.properties) {
        if (property.first == "ro.product.brand") brand = property.second.c_str();
        if (property.first == "ro.product.manufacturer") manufacturer = property.second.c_str();
    }
    const char *attestation_brand = brand, *attestation_manufacturer = manufacturer;
    for (const auto &field : profile.java_attestation) {
        if (field.first == "BRAND_FOR_ATTESTATION") attestation_brand = field.second.c_str();
        if (field.first == "MANUFACTURER_FOR_ATTESTATION") attestation_manufacturer = field.second.c_str();
    }
    if (!brand || !manufacturer || !*brand || !*manufacturer || strlen(brand) > 256 ||
        strlen(manufacturer) > 256 || !attestation_brand || !attestation_manufacturer ||
        strlen(attestation_brand) > 256 || strlen(attestation_manufacturer) > 256) return false;
    jbyteArray bytes = nullptr;
    jclass buffer_class = nullptr, parent_class = nullptr, loader_class = nullptr, helper = nullptr;
    jobject buffer = nullptr, parent = nullptr, loader = nullptr;
    jstring name = nullptr, process = nullptr, brand_text = nullptr, manufacturer_text = nullptr;
    jstring attestation_brand_text = nullptr, attestation_manufacturer_text = nullptr;
    bool started = false;
    do {
        bytes = env->NewByteArray(static_cast<jsize>(sizeof(dex)));
        if (!bytes || env->ExceptionCheck()) break;
        env->SetByteArrayRegion(bytes, 0, static_cast<jsize>(sizeof(dex)), reinterpret_cast<const jbyte *>(dex));
        buffer_class = env->FindClass("java/nio/ByteBuffer");
        if (!buffer_class || env->ExceptionCheck()) break;
        auto wrap = env->GetStaticMethodID(buffer_class, "wrap", "([B)Ljava/nio/ByteBuffer;");
        if (!wrap || env->ExceptionCheck()) break;
        buffer = env->CallStaticObjectMethod(buffer_class, wrap, bytes);
        if (!buffer || env->ExceptionCheck()) break;
        parent_class = env->FindClass("java/lang/ClassLoader");
        if (!parent_class || env->ExceptionCheck()) break;
        auto get_parent = env->GetStaticMethodID(parent_class, "getSystemClassLoader", "()Ljava/lang/ClassLoader;");
        if (!get_parent || env->ExceptionCheck()) break;
        parent = env->CallStaticObjectMethod(parent_class, get_parent);
        if (env->ExceptionCheck()) break;
        loader_class = env->FindClass("dalvik/system/InMemoryDexClassLoader");
        if (!loader_class || env->ExceptionCheck()) break;
        auto constructor = env->GetMethodID(loader_class, "<init>", "(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V");
        if (!constructor || env->ExceptionCheck()) break;
        loader = env->NewObject(loader_class, constructor, buffer, parent);
        if (!loader || env->ExceptionCheck()) break;
        auto load = env->GetMethodID(parent_class, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
        if (!load || env->ExceptionCheck()) break;
        name = env->NewStringUTF("io.nativeprofile.startup.DeferredBrand");
        if (!name || env->ExceptionCheck()) break;
        helper = static_cast<jclass>(env->CallObjectMethod(loader, load, name));
        if (!helper || env->ExceptionCheck()) break;
        auto start = env->GetStaticMethodID(helper, "start", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Z");
        if (!start || env->ExceptionCheck()) break;
        process = env->NewStringUTF("com.eltavine.duckdetector");
        brand_text = env->NewStringUTF(brand);
        manufacturer_text = env->NewStringUTF(manufacturer);
        attestation_brand_text = env->NewStringUTF(attestation_brand);
        attestation_manufacturer_text = env->NewStringUTF(attestation_manufacturer);
        if (!process || !brand_text || !manufacturer_text || !attestation_brand_text ||
            !attestation_manufacturer_text || env->ExceptionCheck()) break;
        started = env->CallStaticBooleanMethod(helper, start, process, brand_text, manufacturer_text,
            attestation_brand_text, attestation_manufacturer_text) &&
            !env->ExceptionCheck();
    } while (false);
    if (env->ExceptionCheck()) env->ExceptionClear();
    for (jobject reference : {static_cast<jobject>(bytes), static_cast<jobject>(buffer_class),
            static_cast<jobject>(parent_class), static_cast<jobject>(loader_class), static_cast<jobject>(helper),
            buffer, parent, loader, static_cast<jobject>(name), static_cast<jobject>(process),
            static_cast<jobject>(brand_text), static_cast<jobject>(manufacturer_text),
            static_cast<jobject>(attestation_brand_text), static_cast<jobject>(attestation_manufacturer_text)})
        if (reference) env->DeleteLocalRef(reference);
    return started;
}
} // namespace nativeprofile::deferred_brand
#endif
