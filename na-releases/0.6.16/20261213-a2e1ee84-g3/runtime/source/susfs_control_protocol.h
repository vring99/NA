/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NATIVEPROFILE_SUSFS_CONTROL_PROTOCOL_H
#define NATIVEPROFILE_SUSFS_CONTROL_PROTOCOL_H
#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
typedef __u32 np_ctl_u32;
typedef __s32 np_ctl_s32;
typedef __u64 np_ctl_u64;
typedef __u8 np_ctl_u8;
#else
#include <stdint.h>
typedef uint32_t np_ctl_u32;
typedef int32_t np_ctl_s32;
typedef uint64_t np_ctl_u64;
typedef uint8_t np_ctl_u8;
#endif

#define NP_SUSFS_CONTROL_VERSION 1U
#define NP_SUSFS_CONTROL_QUERY 0U
#define NP_SUSFS_CONTROL_ADD 1U
#define NP_SUSFS_CONTROL_DELETE 2U
#define NP_SUSFS_CONTROL_CLEAR_INSTALL 3U
#define NP_SUSFS_CAP_PROCESS_RULES 1U
#define NP_SUSFS_CAP_INSTALL_SCOPE 2U
#define NP_SUSFS_CAP_OWNER_REAP 4U

/* Fixed-width, pointer-free payload shared by ARM64 and the ARM32 compat ioctl. */
struct np_susfs_control {
    np_ctl_u32 version, size, operation, flags;
    np_ctl_s32 error, pid;
    np_ctl_u32 uid, scheme;
    np_ctl_u64 start_ticks;
    np_ctl_u8 install_id[16];
    char target[256], source[256];
    np_ctl_u32 live, allocated, readers, capabilities;
    np_ctl_u64 reserved[2];
} __attribute__((aligned(8)));

#define NP_SUSFS_CONTROL_IOCTL 0xc2584e53U
#endif

