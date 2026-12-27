/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NA_CPU_DIRECTORY_MODEL_H
#define NA_CPU_DIRECTORY_MODEL_H

#ifdef __KERNEL__
#include <linux/types.h>
typedef s64 na_cpu_offset;
#else
#include <stddef.h>
#include <stdint.h>
typedef int64_t na_cpu_offset;
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define NA_CPU_DIRECTORY_MAX_RECORDS 512U
#define NA_CPU_DIRECTORY_MAX_PATH 128U
#define NA_CPU_DIRECTORY_MAX_VALUE 65536U
#define NA_CPU_DIRECTORY_MAX_BYTES 262144U
#define NA_CPU_DIRECTORY_EXTERNAL_PATHS 8U

enum na_cpu_directory_kind {
    NA_CPU_DIRECTORY_SOURCE = 0,
    NA_CPU_DIRECTORY_DIRECTORY = 1,
    NA_CPU_DIRECTORY_VALUE = 2,
    NA_CPU_DIRECTORY_DENIED = 3,
    NA_CPU_DIRECTORY_ABSENT = 4
};

struct na_cpu_directory_record {
    const char *path;
    const void *bytes;
    size_t length;
    enum na_cpu_directory_kind kind;
};

struct na_cpu_directory_view {
    const char *path;
    const void *bytes;
    size_t length;
    unsigned int identity;
    enum na_cpu_directory_kind kind;
};

struct na_cpu_directory_tree;

/** Return one fixed external missing-leaf name relative to /sys, or NULL after the catalog ends. */
const char *na_cpu_directory_external_path(unsigned int index);

/** Return non-zero when the immutable tree contains VINTF manifest records routed to /vendor/etc/vintf. */
int na_cpu_directory_is_vintf(const struct na_cpu_directory_tree *tree);

/** Copy validated CPU records into an immutable path tree; inputs must already be trusted memory, never user pointers. */
int na_cpu_directory_build(const struct na_cpu_directory_record *records, size_t count,
                          struct na_cpu_directory_tree **output);

/** Copy a committed tree for an independently owned reader; closing or replacing the source transaction cannot invalidate it. */
int na_cpu_directory_clone(const struct na_cpu_directory_tree *source,
                          struct na_cpu_directory_tree **output);

/** Release the tree after its caller has released all readers; views borrow the tree's immutable memory. */
void na_cpu_directory_free(struct na_cpu_directory_tree *tree);

/** Classify a CPU-relative path; SOURCE explicitly delegates to the caller's permission-checked original source. */
int na_cpu_directory_lookup(const struct na_cpu_directory_tree *tree, const char *path,
                           struct na_cpu_directory_view *output);

/** Return a stable positive model identity; no identity is claimed to be an original sysfs inode or mount ID. */
int na_cpu_directory_get(const struct na_cpu_directory_tree *tree, unsigned int identity,
                        struct na_cpu_directory_view *output);

/** Enumerate configured immediate children only; the adapter must separately merge allowed original-source entries. */
int na_cpu_directory_children(const struct na_cpu_directory_tree *tree, const char *path,
                             unsigned int *identities, size_t capacity, size_t *needed);

/** Copy a literal range into trusted memory; source forwarding returns EOPNOTSUPP and requires the adapter's access checks. */
int na_cpu_directory_read(const struct na_cpu_directory_tree *tree, const char *path,
                         na_cpu_offset offset, void *buffer, size_t capacity, size_t *copied);

#ifdef __cplusplus
}
#endif
#endif
