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

/** Preserve a real file reference and every numeric VMA field while withholding the driver identity. */
static void successful_fields(void)
{
    unsigned int i;
    const char *prefix = "12340000-12341000 r-xp 00001000 08:01 12345     ";
    const char *reference = "/proc/self/map_files/12340000-12341000";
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
              "driver_identity_withheld");
        check(count > before && buffer[before] == '/', "file_backed_mapping_keeps_file_reference");
        check(count == before + strlen(reference), "reference_length_accounted");
        check(!memcmp(buffer, prefix, before), "addresses_permissions_offset_device_inode_preserved");
        check(!strcmp(buffer + before, reference), "reference_names_the_actual_mapping");
        memcpy(buffer + count, "\nnext original record\n", 22);
        check(!memcmp(buffer + count, "\nnext original record\n", 22), "next_record_preserved");
    }
}

/** Exercise actual recorded driver headers, both address widths and a later smaps record. */
static void file_reference_headers(void)
{
    const struct {
        const char *prefix;
        const char *range;
    } rows[] = {
        {"715b877000-715b93b000 r-xp 00038000 fe:1b 11412793                       ", "715b877000-715b93b000"},
        {"71a3c48000-71a3f61000 r-xp 00124000 fe:1b 12500096                       ", "71a3c48000-71a3f61000"},
        {"71a5aa8000-71a5d46000 r-xp 00128000 fe:1b 13272704                       ", "71a5aa8000-71a5d46000"},
        {"71a8ed9000-71a8ef8000 r-xp 00014000 fe:1b 12330434                       ", "71a8ed9000-71a8ef8000"},
        {"71a8f0c000-71a8f11000 r-xp 00008000 fe:1b 12330430                       ", "71a8f0c000-71a8f11000"},
        {"71a8fa5000-71a8fb7000 r-xp 00008000 fe:1b 11412813                       ", "71a8fa5000-71a8fb7000"},
        {"00008000-00009000 r--p 00000000 08:01 12 ", "8000-9000"},
        {"00000000-00001000 rw-s 00000000 08:01 12 ", "0-1000"},
        {"ffffffffff000000-fffffffffffff000 r-xp 0 fe:1b 12 ", "ffffffffff000000-fffffffffffff000"},
        {"Size:                  4 kB\nVmFlags: rd ex mr mw me\n0000a000-0000b000 r-xp 0 fe:1b 12 ", "a000-b000"},
    };
    const char *path = "/vendor/lib64/egl/libEGL_adreno.so";
    char buffer[1024], reference[128], snapshot[1024];
    unsigned int i;
    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); ++i) {
        const size_t before = strlen(rows[i].prefix);
        size_t count = before + strlen(path), stable_count;
        memcpy(buffer, rows[i].prefix, before);
        memcpy(buffer + before, path, strlen(path) + 1);
        snprintf(reference, sizeof(reference), "/proc/self/map_files/%s", rows[i].range);
        check(na_gpu_maps_withhold(buffer, sizeof(buffer), &count, before, (long)strlen(path)),
              "real_header_reference_applied");
        check(count == before + strlen(reference) && !strcmp(buffer + before, reference),
              "canonical_reference_matches_vma_bounds");
        check(!memcmp(buffer, rows[i].prefix, before), "smaps_and_numeric_prefix_untouched");
        stable_count = count;
        memcpy(snapshot, buffer, count + 1);
        check(na_gpu_maps_withhold(buffer, sizeof(buffer), &count, before, (long)(count - before)),
              "nested_sequence_formatter_accepted");
        check(count == stable_count && !memcmp(buffer, snapshot, count + 1),
              "nested_sequence_formatter_is_idempotent");
    }
}

/** Preserve native retry semantics if a real mapping reference needs more sequence buffer space. */
static void reference_capacity(void)
{
    const char *prefix = "00008000-00009000 r-xp 0 fe:1b 12 ";
    const char *path = "/dev/kgsl-3d0";
    const char *reference = "/proc/self/map_files/8000-9000";
    const size_t before = strlen(prefix), required = before + strlen(reference);
    char buffer[256], snapshot[256];
    size_t count, size;
    unsigned int extra;
    for (extra = 0; extra < 2; ++extra) {
        memset(buffer, 0x5a, sizeof(buffer));
        memcpy(buffer, prefix, before);
        memcpy(buffer + before, path, strlen(path) + 1);
        memcpy(snapshot, buffer, sizeof(buffer));
        count = before + strlen(path);
        size = required + extra;
        check(na_gpu_maps_withhold(buffer, size, &count, before, (long)strlen(path)),
              "bounded_reference_handled");
        if (!extra) {
            check(count == size, "insufficient_sequence_space_requests_retry");
            check(!memcmp(buffer, snapshot, sizeof(buffer)), "overflow_does_not_publish_a_partial_path");
        } else {
            check(count == required && !strcmp(buffer + before, reference), "exact_reference_capacity");
            check(buffer[size] == snapshot[size], "reference_write_stays_inside_buffer");
        }
    }
}

/** Reject malformed or incomplete VMA headers without inventing a mapping reference. */
static void rejected_headers(void)
{
    const char *invalid[] = {
        "", "not a maps header ", "1234 r-xp 0 fe:1b 12 ", "1234- r-xp 0 fe:1b 12 ",
        "1234-1234 r-xp 0 fe:1b 12 ", "2345-1234 r-xp 0 fe:1b 12 ",
        "10000000000000000-20000000000000000 r-xp 0 fe:1b 12 ",
        "1234-2345x r-xp 0 fe:1b 12 ", "1234-2345 ", "1234-2345 rwxz 0 fe:1b 12 ",
    };
    const char *path = "/dev/kgsl-3d0";
    char buffer[256], snapshot[256];
    unsigned int i;
    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        const size_t before = strlen(invalid[i]);
        size_t count = before + strlen(path);
        const size_t original = count;
        memset(buffer, 0x5a, sizeof(buffer));
        memcpy(buffer, invalid[i], before);
        memcpy(buffer + before, path, strlen(path) + 1);
        memcpy(snapshot, buffer, sizeof(buffer));
        check(!na_gpu_maps_withhold(buffer, sizeof(buffer), &count, before, (long)strlen(path)),
              "invalid_header_rejected");
        check(count == original && !memcmp(buffer, snapshot, sizeof(buffer)),
              "invalid_header_has_no_side_effect");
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
    file_reference_headers();
    reference_capacity();
    rejected_headers();
    rejected_fields();
    device_queries();
    printf("PASS %u GPU maps field contracts\n", checks);
    return 0;
}
