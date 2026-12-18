#include <jni.h>
#include "collector.hpp"

/** Run the collector inside the requesting app thread; return data without privilege helpers. */
extern "C" JNIEXPORT jstring JNICALL Java_io_nativeprofile_nodevisibility_MainActivity_nativeCollect(JNIEnv *env, jclass) {
    std::string json = nodevisibility::collect().dump(-1, ' ', true, nodevisibility::Json::error_handler_t::replace);
    return env->NewStringUTF(json.c_str());
}
