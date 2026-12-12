/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "gpu-mapping-paths.h"
#include "gpu-maps-format.h"
#include "gpu-device-metadata.h"

static unsigned int checks;

/** Fail immediately with the violated field-preservation contract. */
static void check(int condition, const char *name)
{
    ++checks;
    if (!condition) {
        fprintf(stderr, "FAIL %s\n", name);
        exit(1);
    }
}

/** Verify canonical own-process/current-thread aliases while rejecting unrelated or malformed proc directories. */
static void owners(void)
{
    const char *invalid[] = {NULL, "", "0", "07359", "-7359", "+7359", "self", "thread-self",
        "7359x", "7359/../7000", "2147483648", "999999999999999999999999"};
    unsigned int i;
    check(na_gpu_maps_pid_owned("7359", 7359, 7400), "own_process");
    check(na_gpu_maps_pid_owned("7400", 7359, 7400), "current_thread");
    check(!na_gpu_maps_pid_owned("7401", 7359, 7400), "other_task");
    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
        check(!na_gpu_maps_pid_owned(invalid[i], 7359, 7400), "invalid_proc_directory");
}

/** Exercise the actual shared pathname function with every allowed inode spelling and invalid near match. */
static void paths(void)
{
    unsigned int i;
    char candidate[512];
    for (i = 0; i < sizeof(na_gpu_mapping_paths) / sizeof(na_gpu_mapping_paths[0]); ++i) {
        const char *path = na_gpu_mapping_paths[i];
        check(na_gpu_mapping_path_allowed(path), "exact_driver_or_device");
        snprintf(candidate, sizeof(candidate), "%s.extra", path);
        check(!na_gpu_mapping_path_allowed(candidate), "suffix_not_driver");
        snprintf(candidate, sizeof(candidate), "/data/local/tmp%s", path);
        check(!na_gpu_mapping_path_allowed(candidate), "untrusted_prefix_not_driver");
    }
    check(!na_gpu_mapping_path_allowed(NULL), "null_path");
    check(!na_gpu_mapping_path_allowed(""), "empty_path");
    check(!na_gpu_mapping_path_allowed("/system/lib64/libGLESv2.so"), "system_dispatcher_not_driver");
    check(!na_gpu_mapping_path_allowed("/vendor/lib64/libc.so"), "unrelated_vendor_library");
    check(!na_gpu_mapping_path_allowed("/data/app/adreno.so"), "application_library_not_driver");
}

/** Verify complete-field withholding without changing the preceding VMA fields or following records. */
static void successful_fields(void)
{
    unsigned int i;
    const char *prefix = "12340000-12341000 r-xp 00001000 08:01 12345     ";
    const size_t before = strlen(prefix);
    char buffer[1024];
    for (i = 0; i < sizeof(na_gpu_mapping_paths) / sizeof(na_gpu_mapping_paths[0]); ++i) {
        size_t count;
        const char *path = na_gpu_mapping_paths[i];
        memset(buffer, 0x5a, sizeof(buffer));
        memcpy(buffer, prefix, before);
        memcpy(buffer + before, path, strlen(path));
        count = before + strlen(path);
        check(na_gpu_maps_withhold(buffer, sizeof(buffer), &count, before, (long)strlen(path)),
              "whole_path_withheld");
        check(count == before, "original_vma_prefix_length");
        check(!memcmp(buffer, prefix, before), "addresses_permissions_offset_device_inode_preserved");
        check(buffer[count] == '\0', "pathname_is_unavailable");
        memcpy(buffer + count, "\nnext original record\n", 22);
        check(!memcmp(buffer + before, "\nnext original record\n", 22), "next_record_preserved");
    }
}

/** Preserve failed formatting, overflow retries and malformed callback observations without writing memory. */
static void rejected_fields(void)
{
    char buffer[32], snapshot[32];
    size_t count, before;
    long result;
    unsigned int mode;
    for (mode = 0; mode < 7; ++mode) {
        memset(buffer, 'X', sizeof(buffer));
        memcpy(snapshot, buffer, sizeof(buffer));
        before = 4;
        count = 12;
        result = 8;
        switch (mode) {
        case 0: result = -1; break;
        case 1: result = -36; break;
        case 2: count = sizeof(buffer); break;
        case 3: before = sizeof(buffer); break;
        case 4: count = before - 1; break;
        case 5: result = 9; break;
        case 6: result = 0; break;
        }
        {
            const size_t original = count;
            check(!na_gpu_maps_withhold(buffer, sizeof(buffer), &count, before, result),
                  "invalid_or_overflow_untouched");
            check(count == original && !memcmp(buffer, snapshot, sizeof(buffer)),
                  "rejected_format_has_no_side_effect");
        }
    }
    count = 12;
    check(!na_gpu_maps_withhold(NULL, sizeof(buffer), &count, 4, 8), "null_buffer");
    check(!na_gpu_maps_withhold(buffer, sizeof(buffer), NULL, 4, 8), "null_count");
}

/** Protect real GPU open, fstat, ioctl and mapping calls on both ABIs while selecting pathname metadata only. */
static void device_queries(void)
{
    const int native_io[] = {29, 56, 57, 63, 64, 80, 222, 437, -1};
    const int compat_io[] = {3, 4, 5, 6, 54, 90, 108, 197, 322, 437, -1};
    unsigned int i;
    check(na_gpu_device_query(79, 0, 0, 0) == NA_GPU_QUERY_STAT, "native_path_stat");
    check(na_gpu_device_query(291, 0, 0, 0) == NA_GPU_QUERY_STAT, "native_statx");
    check(na_gpu_device_query(48, 0, 0, 0) == NA_GPU_QUERY_ACCESS, "native_access");
    check(na_gpu_device_query(439, 0, 0, 0) == NA_GPU_QUERY_ACCESS, "native_access2");
    check(na_gpu_device_query(327, 1, 0, 0) == NA_GPU_QUERY_STAT, "compat_path_stat");
    check(na_gpu_device_query(397, 1, 0, 0) == NA_GPU_QUERY_STAT, "compat_statx");
    check(na_gpu_device_query(195, 1, 0, 0) == NA_GPU_QUERY_STAT, "compat_stat64");
    check(na_gpu_device_query(196, 1, 0, 0) == NA_GPU_QUERY_STAT, "compat_lstat64");
    check(na_gpu_device_query(33, 1, 0, 0) == NA_GPU_QUERY_ACCESS, "compat_access");
    check(na_gpu_device_query(334, 1, 0, 0) == NA_GPU_QUERY_ACCESS, "compat_accessat");
    check(na_gpu_device_query(439, 1, 0, 0) == NA_GPU_QUERY_ACCESS, "compat_access2");
    check(!na_gpu_device_query(79, 0, 0, 0x1000), "native_empty_path_descriptor_kept");
    check(!na_gpu_device_query(291, 0, 0x1000, 0), "native_statx_descriptor_kept");
    check(!na_gpu_device_query(327, 1, 0, 0x1000), "compat_empty_path_descriptor_kept");
    check(!na_gpu_device_query(397, 1, 0x1000, 0), "compat_statx_descriptor_kept");
    check(!na_gpu_device_query(439, 0, 0, 0x1000), "native_descriptor_access_kept");
    check(!na_gpu_device_query(439, 1, 0, 0x1000), "compat_descriptor_access_kept");
    for (i = 0; i < sizeof(native_io) / sizeof(native_io[0]); ++i)
        check(!na_gpu_device_query(native_io[i], 0, 0, 0), "native_driver_io_kept");
    for (i = 0; i < sizeof(compat_io) / sizeof(compat_io[0]); ++i)
        check(!na_gpu_device_query(compat_io[i], 1, 0, 0), "compat_driver_io_kept");
    check(!na_gpu_device_query(48, 1, 0, 0), "native_number_not_compat_access");
    check(!na_gpu_device_query(334, 0, 0, 0), "compat_number_not_native_access");
}

/** Run the production helper contracts; actual ART/module acceptance remains a separate device check. */
int main(void)
{
    paths();
    owners();
    successful_fields();
    rejected_fields();
    device_queries();
    printf("PASS %u GPU maps field contracts\n", checks);
    return 0;
}
