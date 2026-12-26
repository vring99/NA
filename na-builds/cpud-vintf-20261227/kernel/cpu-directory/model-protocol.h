/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NA_CPU_DIRECTORY_MODEL_PROTOCOL_H
#define NA_CPU_DIRECTORY_MODEL_PROTOCOL_H
#include <linux/ioctl.h>
#include <linux/types.h>

#define NA_CPU_MODEL_VERSION 1U
#define NA_CPU_MODEL_VALUE 2U
#define NA_CPU_MODEL_DENIED 3U
#define NA_CPU_MODEL_ABSENT 4U
#define NA_CPU_MODEL_MAX_PATH 128U
#define NA_CPU_MODEL_MAX_VALUE 65536U
#define NA_CPU_MODEL_MAX_CHILDREN 2049U

/* Pointer fields always carry unsigned 64-bit addresses on both Android client ABIs. */
struct na_cpu_model_record {
    __u32 version, kind, path_length, length;
    __u64 path_address, data_address;
    __u32 reserved[2];
};
struct na_cpu_model_query {
    __u32 version, path_length;
    __u64 path_address;
    __u32 kind, identity, length, reserved;
};
struct na_cpu_model_read {
    __u32 version, path_length;
    __u64 path_address;
    __s64 offset;
    __u64 data_address;
    __u32 capacity, copied, reserved[2];
};
struct na_cpu_model_entry {
    __u32 identity, kind, length, reserved;
    char path[NA_CPU_MODEL_MAX_PATH + 1U];
    __u8 padding[3];
};
struct na_cpu_model_list {
    __u32 version, path_length;
    __u64 path_address, entries_address;
    __u32 capacity, needed, reserved[2];
};
struct na_cpu_model_status {
    __u32 version, active_records, staged_records, staging;
    __u64 generation;
    __u32 staged_bytes;
    __s32 staging_error;
};
struct na_cpu_model_attach_tree {
    __u32 version;
    __s32 root_fd;
    __u32 reserved[2];
};
struct na_cpu_model_source_tree {
    __u32 version;
    __s32 root_fd, source_fd;
    __u32 reserved;
};
struct na_cpu_model_features {
    __u32 version, flags, reserved[2];
};
struct na_cpu_model_route {
    __u32 version, pid, uid;
    __s32 target_root_fd, namespace_fd, root_fd;
    __u64 start_ticks;
    __u32 reserved[2];
};
#define NA_CPU_MODEL_FEATURE_OPEN_TREE 1U
#define NA_CPU_MODEL_FEATURE_SOURCE_TREE 2U
#define NA_CPU_MODEL_FEATURE_PATH_ROUTE 4U
#define NA_CPU_MODEL_FEATURE_SYSTEM_PATHS 8U
#define NA_CPU_MODEL_FEATURE_MRS_EMU 16U
#define NA_CPU_MODEL_FEATURE_VINTF_ROUTE 32U

/* This independent device does not bind a PID or route a system path. */
#define NA_CPU_MODEL_BEGIN _IO(0xBD, 0x01)
#define NA_CPU_MODEL_ADD _IOW(0xBD, 0x02, struct na_cpu_model_record)
#define NA_CPU_MODEL_COMMIT _IO(0xBD, 0x03)
#define NA_CPU_MODEL_ABORT _IO(0xBD, 0x04)
#define NA_CPU_MODEL_CLEAR _IO(0xBD, 0x05)
#define NA_CPU_MODEL_QUERY _IOWR(0xBD, 0x06, struct na_cpu_model_query)
#define NA_CPU_MODEL_READ _IOWR(0xBD, 0x07, struct na_cpu_model_read)
#define NA_CPU_MODEL_LIST _IOWR(0xBD, 0x08, struct na_cpu_model_list)
#define NA_CPU_MODEL_STATUS _IOR(0xBD, 0x09, struct na_cpu_model_status)
/* Return an ordinary CLOEXEC directory FD to a copied, configured-only read-only snapshot. */
#define NA_CPU_MODEL_OPEN_TREE _IO(0xBD, 0x0A)
/* Initialize one empty filesystem created by the normal mount API with its real mount labels. */
#define NA_CPU_MODEL_ATTACH_TREE _IOW(0xBD, 0x0B, struct na_cpu_model_attach_tree)
/* Attach a live sysfs source directory; file access uses the actual caller, never the control's root credentials. */
#define NA_CPU_MODEL_ATTACH_SOURCE_TREE _IOW(0xBD, 0x0C, struct na_cpu_model_source_tree)
/* Report real available APIs, including kernels that support only normally mounted snapshot attachment. */
#define NA_CPU_MODEL_FEATURES _IOR(0xBD, 0x0D, struct na_cpu_model_features)
/* Root binds only an existing target-owned tree FD; closing this control retires new-open routing. */
#define NA_CPU_MODEL_ROUTE _IOW(0xBD, 0x0E, struct na_cpu_model_route)
#define NA_CPU_MODEL_UNROUTE _IO(0xBD, 0x0F)
#endif
