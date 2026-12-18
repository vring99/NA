#include <jni.h>
#include <unistd.h>
#include <fcntl.h>
#include <string>

/** Quote observed UTF-8 and control characters without rewriting metadata values. */
static std::string quote(const std::string &value) {
    static const char hex[] = "0123456789abcdef";
    std::string result = "\"";
    for (unsigned char byte : value) {
        if (byte == '"' || byte == '\\') { result += '\\'; result += byte; }
        else if (byte < 32) { result += "\\u00"; result += hex[byte >> 4]; result += hex[byte & 15]; }
        else result += byte;
    }
    return result + '"';
}

/** Copy a Java string and release its JNI storage immediately. */
static std::string text(JNIEnv *env, jstring value) {
    if (!value) return {};
    const char *bytes = env->GetStringUTFChars(value, nullptr);
    if (!bytes) return {};
    std::string result = bytes;
    env->ReleaseStringUTFChars(value, bytes);
    return result;
}

/** Retain the real JNI exception type and message instead of synthesizing a success. */
static std::string failure(JNIEnv *env) {
    auto error = env->ExceptionOccurred();
    env->ExceptionClear();
    if (!error) return "{\"state\":\"unsupported\",\"detail\":\"null JNI result\"}";
    auto security = env->FindClass("java/lang/SecurityException");
    const bool denied = security && env->IsInstanceOf(error, security);
    auto type = env->GetObjectClass(error);
    auto clazz = env->FindClass("java/lang/Class");
    auto name_id = env->GetMethodID(clazz, "getName", "()Ljava/lang/String;");
    auto message_id = env->GetMethodID(type, "getMessage", "()Ljava/lang/String;");
    auto name = static_cast<jstring>(env->CallObjectMethod(type, name_id));
    auto message = static_cast<jstring>(env->CallObjectMethod(error, message_id));
    std::string result = "{\"state\":" + quote(denied ? "denied" : "unsupported") +
        ",\"exception\":" + quote(text(env, name)) + ",\"detail\":" + quote(text(env, message)) + "}";
    if (env->ExceptionCheck()) env->ExceptionClear();
    return result;
}

/** Execute one actual framework method or static-int lookup without installing compatibility code. */
static std::string query(JNIEnv *env, const char *class_name, const char *member, bool integer) {
    if (env->PushLocalFrame(16) < 0) return failure(env);
    std::string result;
    auto cls = env->FindClass(class_name);
    if (!cls || env->ExceptionCheck()) result = failure(env);
    else if (integer) {
        auto field = env->GetStaticFieldID(cls, member, "I");
        if (!field || env->ExceptionCheck()) result = failure(env);
        else result = "{\"state\":\"ok\",\"value\":" + std::to_string(env->GetStaticIntField(cls, field)) + "}";
    } else {
        auto method = env->GetStaticMethodID(cls, member, "()Ljava/lang/String;");
        if (!method || env->ExceptionCheck()) result = failure(env);
        else {
            auto value = static_cast<jstring>(env->CallStaticObjectMethod(cls, method));
            if (env->ExceptionCheck()) result = failure(env);
            else result = value ? "{\"state\":\"ok\",\"value\":" + quote(text(env, value)) + "}" :
                "{\"state\":\"null\",\"value\":null}";
        }
    }
    env->PopLocalFrame(nullptr);
    return result;
}

/** Record this actual process's SELinux label using its own normal proc permissions. */
static std::string context() {
    int file = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (file < 0) return {};
    char buffer[512] = {};
    ssize_t count = read(file, buffer, sizeof(buffer) - 1);
    close(file);
    return count > 0 ? std::string(buffer, size_t(count)) : std::string();
}

/** Observe actual process identity, framework methods and existing SDK caches without changing runtime state. */
extern "C" JNIEXPORT jstring JNICALL
Java_io_nativeprofile_hwframeworkfixture_FrameworkProbe_nativeMeasurements(JNIEnv *env, jclass) {
    std::string result = "{\"native_uid\":" + std::to_string(getuid()) +
        ",\"native_euid\":" + std::to_string(geteuid()) + ",\"native_pid\":" + std::to_string(getpid()) +
        ",\"pointer_bytes\":" + std::to_string(sizeof(void *)) + ",\"selinux\":" + quote(context()) +
        ",\"jni\":{\"getOsBrand\":" + query(env, "com/huawei/system/BuildEx", "getOsBrand", false) +
        ",\"EMUI_SDK_INT\":" + query(env, "com/huawei/android/os/BuildEx$VERSION", "EMUI_SDK_INT", true) +
        ",\"EMUI_SUB_SDK_INT\":" + query(env, "com/huawei/android/os/BuildEx$VERSION", "EMUI_SUB_SDK_INT", true) +
        ",\"getUDID\":" + query(env, "com/huawei/android/os/BuildEx", "getUDID", false) + "}" +
        ",\"version_caches_jni\":{\"DEVICE_INITIAL_SDK_INT\":" +
        query(env, "android/os/Build$VERSION", "DEVICE_INITIAL_SDK_INT", true) +
        ",\"MIN_SUPPORTED_TARGET_SDK_INT\":" +
        query(env, "android/os/Build$VERSION", "MIN_SUPPORTED_TARGET_SDK_INT", true) + "}}";
    return env->NewStringUTF(result.c_str());
}
