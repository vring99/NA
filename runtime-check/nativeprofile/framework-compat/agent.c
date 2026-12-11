#include <jni.h>

/** Let the platform initialize JVMTI; this agent registers no callbacks and changes no classes itself. */
JNIEXPORT jint JNICALL Agent_OnAttach(JavaVM *vm, char *options, void *reserved) {
    (void)vm;
    (void)options;
    (void)reserved;
    return JNI_OK;
}
