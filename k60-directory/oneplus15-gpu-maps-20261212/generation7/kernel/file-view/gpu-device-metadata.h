/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NA_GPU_DEVICE_METADATA_H
#define NA_GPU_DEVICE_METADATA_H

#define NA_GPU_QUERY_NONE 0
#define NA_GPU_QUERY_STAT 1
#define NA_GPU_QUERY_ACCESS 2

/** Classify pathname metadata calls from the ARM64/ARM EABI tables, excluding live descriptor and driver I/O. */
static inline int na_gpu_device_query(int number, int compat,
                                     unsigned long argument2, unsigned long argument3)
{
    if (!compat) {
        switch (number) {
        case 79:  /* newfstatat */
            return (argument3 & 0x1000UL) ? NA_GPU_QUERY_NONE : NA_GPU_QUERY_STAT;
        case 291: /* statx */
            return (argument2 & 0x1000UL) ? NA_GPU_QUERY_NONE : NA_GPU_QUERY_STAT;
        case 48:  /* faccessat */
            return NA_GPU_QUERY_ACCESS;
        case 439: /* faccessat2; AT_EMPTY_PATH addresses a retained descriptor */
            return (argument3 & 0x1000UL) ? NA_GPU_QUERY_NONE : NA_GPU_QUERY_ACCESS;
        default:
            return NA_GPU_QUERY_NONE;
        }
    }
    switch (number) {
    case 106: /* stat */
    case 107: /* lstat */
    case 195: /* stat64 */
    case 196: /* lstat64 */
        return NA_GPU_QUERY_STAT;
    case 327: /* fstatat64 */
        return (argument3 & 0x1000UL) ? NA_GPU_QUERY_NONE : NA_GPU_QUERY_STAT;
    case 397: /* statx */
        return (argument2 & 0x1000UL) ? NA_GPU_QUERY_NONE : NA_GPU_QUERY_STAT;
    case 33:  /* access */
    case 334: /* faccessat */
        return NA_GPU_QUERY_ACCESS;
    case 439: /* faccessat2 */
        return (argument3 & 0x1000UL) ? NA_GPU_QUERY_NONE : NA_GPU_QUERY_ACCESS;
    default:
        return NA_GPU_QUERY_NONE;
    }
}
#endif
