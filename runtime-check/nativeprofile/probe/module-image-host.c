#include "../module_image.h"
#if defined(_WIN32)
#define NP_EXPORT __declspec(dllexport)
#else
#define NP_EXPORT __attribute__((visibility("default")))
#endif
/** Expose the production metadata transformation to a host test without loading any kernel module. */
NP_EXPORT int np_test_rename(unsigned char *image, unsigned long long length, const char *name)
{
    return np_image_rename_module(image, length, name);
}
/** Check the exact production import classification without mutating the module image. */
NP_EXPORT int np_test_versioned(const unsigned char *image, unsigned long long length, const char *name)
{
    return np_image_versioned_import(image, length, name);
}
