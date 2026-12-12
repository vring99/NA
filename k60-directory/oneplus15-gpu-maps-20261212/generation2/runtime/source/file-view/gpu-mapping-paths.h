/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NA_GPU_MAPPING_PATHS_H
#define NA_GPU_MAPPING_PATHS_H
#ifdef __KERNEL__
#include <linux/string.h>
#else
#include <string.h>
#endif

/* Only these driver/device identities can opt into pathname withholding. */
static const char *const na_gpu_mapping_paths[] = {
    "/vendor/lib64/egl/libEGL_adreno.so",
    "/vendor/lib64/egl/libGLESv1_CM_adreno.so",
    "/vendor/lib64/egl/libGLESv2_adreno.so",
    "/vendor/lib64/hw/vulkan.adreno.so",
    "/vendor/lib64/libadreno_utils.so",
    "/vendor/lib64/libadreno_app_profiles.so",
    "/vendor/lib/egl/libEGL_adreno.so",
    "/vendor/lib/egl/libGLESv1_CM_adreno.so",
    "/vendor/lib/egl/libGLESv2_adreno.so",
    "/vendor/lib/hw/vulkan.adreno.so",
    "/vendor/lib/libadreno_utils.so",
    "/vendor/lib/libadreno_app_profiles.so",
    "/dev/kgsl-3d0",
};

/** Accept exact GPU driver/device paths; never accept an arbitrary library or a substring. */
static inline int na_gpu_mapping_path_allowed(const char *path)
{
    unsigned int i;
    if (!path)
        return 0;
    for (i = 0; i < sizeof(na_gpu_mapping_paths) / sizeof(na_gpu_mapping_paths[0]); ++i)
        if (!strcmp(path, na_gpu_mapping_paths[i]))
            return 1;
    return 0;
}
#endif
