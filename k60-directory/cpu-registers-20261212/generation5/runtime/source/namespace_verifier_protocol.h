/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NA_NAMESPACE_VERIFIER_PROTOCOL_H
#define NA_NAMESPACE_VERIFIER_PROTOCOL_H

#include <linux/types.h>
#include <linux/ioctl.h>

#define NA_NAMESPACE_VERSION 1
#define NA_NAMESPACE_DEVICE "/dev/na_namespace_verifier"

/* No pointers or ABI-dependent longs; every call rechecks the complete live identity. */
struct na_namespace_request {
    __u32 version;
    __s32 pid;
    __u32 uid;
    __s32 namespace_fd;
    __u64 start_ticks;
    __u64 namespace_inode;
    __u32 exclusive;
    __u32 reserved;
};

#define NA_NAMESPACE_CHECK _IOWR(0xb7, 1, struct na_namespace_request)

#endif
