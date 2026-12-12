/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NA_FILE_VIEW_PROTOCOL_H
#define NA_FILE_VIEW_PROTOCOL_H
#include <linux/types.h>
#include <linux/ioctl.h>

#define NA_FILE_VIEW_VERSION 1
#define NA_FILE_VIEW_MAX_RULES 1024

struct na_file_view_target {
    __u32 version;
    __s32 pid;
    __u32 uid;
    __s32 namespace_fd;
    __u64 start_ticks;
    __u64 namespace_inode;
    __u32 reserved[2];
};

struct na_file_view_rule {
    __u32 version;
    __s32 original_fd;
    __s32 replacement_fd;
    __u32 reserved;
};

struct na_file_view_status {
    __u32 version;
    __u32 active;
    __u32 rules;
    __u32 reserved;
    __u64 missed_opens;
    __u64 failed_opens;
};

#define NA_FILE_VIEW_BIND _IOW(0xB8, 0x10, struct na_file_view_target)
#define NA_FILE_VIEW_ADD _IOW(0xB8, 0x11, struct na_file_view_rule)
#define NA_FILE_VIEW_COMMIT _IO(0xB8, 0x12)
#define NA_FILE_VIEW_CLEAR _IO(0xB8, 0x13)
#define NA_FILE_VIEW_STATUS _IOR(0xB8, 0x14, struct na_file_view_status)
/* Sysfs-only read denial: original_fd identifies the inode, replacement_fd=-1, reserved=0.
 * A separate command keeps v1 replacement messages compatible; older backends return ENOTTY. */
#define NA_FILE_VIEW_DENY_READ _IOW(0xB8, 0x15, struct na_file_view_rule)
/* Pin a live identity without publishing or certifying exclusivity. COMMIT still checks
 * exclusive namespace ownership; legacy BIND retains its original eager check.
 * Older backends return ENOTTY so clients can use the unchanged BIND protocol. */
#define NA_FILE_VIEW_STAGE _IOW(0xB8, 0x16, struct na_file_view_target)
/* Explicit procfs stream support retains the original cpuinfo file identity.
 * length is the validated immutable provider payload size, not the zero proc inode size.
 * Older backends return ENOTTY; existing ADD and DENY_READ keep their original restrictions. */
struct na_file_view_proc_stream {
    __u32 version;
    __s32 original_fd;
    __s32 replacement_fd;
    __u32 length;
};
#define NA_FILE_VIEW_ADD_PROC_STREAM _IOW(0xB8, 0x17, struct na_file_view_proc_stream)
/* Additive same-inode path view: O_PATH descriptors pin both genuinely existing paths.
 * Original file operations, VMAs, addresses and bytes remain unchanged. */
struct na_file_view_path_alias {
    __u32 version;
    __s32 original_fd;
    __s32 alias_fd;
    __u32 reserved;
};
struct na_file_view_features { __u32 version, flags, reserved[2]; };
/* Existing CPU files may share a resolved inode through symlinked cpufreq directories.
 * This additive rule selects the requested CPU-relative path before the normal open.
 * It preserves original access checks and supports an explicitly empty replacement.
 * The capability does not provide missing nodes or a complete CPU directory backend. */
#define NA_FILE_VIEW_CPU_PATH_MAX 128U
#define NA_FILE_VIEW_CPU_PATH_DENY_READ 1U
struct na_file_view_cpu_path {
    __u32 version;
    __s32 original_fd, replacement_fd;
    __u32 flags;
    char relative[NA_FILE_VIEW_CPU_PATH_MAX + 1U];
    __u8 reserved[3];
};
struct na_file_view_path_status {
    __u32 version, active, aliases, reserved;
    __u64 substitutions, missed;
};
#define NA_FILE_VIEW_FEATURE_PATH_ALIAS 1U
#define NA_FILE_VIEW_FEATURE_CPU_PATH_READ 2U
#define NA_FILE_VIEW_FEATURE_PROC_STREAM 4U
/* Only GPU driver/device pathname fields in the owner's textual maps/smaps view. */
#define NA_FILE_VIEW_FEATURE_GPU_MAPS 8U
/* Pathname metadata privacy for an allowlisted GPU character device; actual driver I/O is preserved. */
#define NA_FILE_VIEW_FEATURE_GPU_DEVICE_METADATA 16U
/* Metadata remains unarmed until the app installs its genuine-driver call guards. */
#define NA_FILE_VIEW_FEATURE_GPU_DRIVER_CONTROL 32U
#define NA_FILE_VIEW_FEATURES _IOR(0xB8, 0x18, struct na_file_view_features)
#define NA_FILE_VIEW_ADD_PATH_ALIAS _IOW(0xB8, 0x19, struct na_file_view_path_alias)
#define NA_FILE_VIEW_PATH_STATUS _IOR(0xB8, 0x1a, struct na_file_view_path_status)
#define NA_FILE_VIEW_ADD_CPU_PATH _IOW(0xB8, 0x1b, struct na_file_view_cpu_path)
/* original_fd pins an allowlisted GPU inode; replacement_fd=-1 and reserved=0.
 * Actual mappings, memory, file access and non-owner observations remain genuine. */
#define NA_FILE_VIEW_REDACT_GPU_MAPPING _IOW(0xB8, 0x1c, struct na_file_view_rule)
/* Also return ENOENT for successful pathname stat/access queries of the pinned GPU character device.
 * Normal open, descriptor attributes, ioctl and mappings retain their original behavior.
 * This is not a complete device-directory view; old backends return ENOTTY. */
#define NA_FILE_VIEW_REDACT_GPU_DEVICE_METADATA _IOW(0xB8, 0x1d, struct na_file_view_rule)
/* Root obtains a separate anonymous descriptor exposing only these owner-scoped operations.
 * No application receives the privileged transaction descriptor. */
#define NA_FILE_VIEW_GPU_DRIVER_CONTROL _IO(0xB8, 0x1e)
#define NA_GPU_DRIVER_ENABLE _IO(0xB9, 0x01)
#define NA_GPU_DRIVER_DISABLE _IO(0xB9, 0x02)
#define NA_GPU_DRIVER_ENTER _IO(0xB9, 0x03)
#define NA_GPU_DRIVER_LEAVE _IO(0xB9, 0x04)
#endif
