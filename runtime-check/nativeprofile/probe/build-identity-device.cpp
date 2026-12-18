#include <jni.h>
#include <fstream>
#include "build_identity.hpp"
/** Apply the same production metadata helper within this probe VM using a real selected profile. */
extern "C" JNIEXPORT jstring JNICALL Java_io_nativeprofile_probe_MetadataAcceptance_apply(JNIEnv *env,jclass,jstring filename) {
    const char *path=env->GetStringUTFChars(filename,nullptr);
    std::ifstream input(path); env->ReleaseStringUTFChars(filename,path);
    nlohmann::ordered_json payload;input>>payload;
    auto config=payload["config"];
    config["targets"]=nlohmann::ordered_json::array({{{"package","test.metadata.snapshot"},{"profile","huawei_vyg_al00_meta80_android16"},{"user",0}}});
    const auto profile=nativeprofile::select_profile(config.dump(),"test.metadata.snapshot",0,"17");
    if(!profile.matched) return env->NewStringUTF("{\"failed\":1}");
    const auto result=nativeprofile::build_identity::apply(env,profile);
    nlohmann::ordered_json output={{"applied",result.applied},{"unavailable",result.unavailable},{"failed",result.failed}};
    return env->NewStringUTF(output.dump().c_str());
}
