#ifndef NATIVEPROFILE_CPU_PROVIDER_PROTOCOL_H
#define NATIVEPROFILE_CPU_PROVIDER_PROTOCOL_H
#ifdef __KERNEL__
#include <linux/types.h>
typedef __u32 na_cpu_u32;
typedef __u64 na_cpu_u64;
#else
#include <stdint.h>
typedef uint32_t na_cpu_u32;
typedef uint64_t na_cpu_u64;
#endif

#define NA_CPU_MAGIC 0x4e414350U
#define NA_CPU_VERSION 2U
#define NA_CPU_MAX_BYTES 65536U
/* Simultaneously live channel limit, independent of monotonic receipt generation IDs. */
#define NA_CPU_MAX_CHANNELS 512U
#define NA_CPU_NODE_HEX_LENGTH 32U
/* Legacy probe default only. Production supplies the authenticated installation prefix explicitly. */
#define NA_CPU_DATA_PREFIX "meminfo_"
#define NA_CPU_DISCOVERY "/sys/module/na_cpu_provider/parameters/control_name"

/* Fixed-width, little-endian ARM/ARM64 wire layout; one header followed by length bytes. */
struct na_cpu_publish {
    na_cpu_u32 magic, version, uid, length, pid, reserved;
    na_cpu_u64 start_ticks;
};

/* Receipt id is a nonzero generation, not an array index; v2 wire layout is unchanged. */
struct na_cpu_ack {
    na_cpu_u32 magic, version, id, uid;
    /* Exactly 32 lowercase hex suffix bytes; production takes the prefix from installation configuration. */
    char name[NA_CPU_NODE_HEX_LENGTH];
};
#endif
