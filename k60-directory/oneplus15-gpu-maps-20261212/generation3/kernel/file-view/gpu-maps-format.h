/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NA_GPU_MAPS_FORMAT_H
#define NA_GPU_MAPS_FORMAT_H
#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stddef.h>
#endif

/** Accept only the canonical numeric process or current-thread directory, excluding other tasks and overflow. */
static inline int na_gpu_maps_pid_owned(const char *name, int group, int thread)
{
    unsigned int value = 0, digit;
    if (!name || name[0] < '1' || name[0] > '9')
        return 0;
    while (*name) {
        if (*name < '0' || *name > '9')
            return 0;
        digit = (unsigned int)(*name++ - '0');
        if (value > (2147483647U - digit) / 10U)
            return 0;
        value = value * 10U + digit;
    }
    return (group > 0 && value == (unsigned int)group) ||
        (thread > 0 && value == (unsigned int)thread);
}

/** Withhold one complete successfully appended pathname; preserve errors and seq overflow retries. */
static inline int na_gpu_maps_withhold(char *buffer, size_t size, size_t *count,
                                      size_t before, long result)
{
    if (result < 0 || !buffer || !count || before >= size || *count < before || *count >= size ||
        (unsigned long)result != *count - before)
        return 0;
    *count = before;
    buffer[before] = '\0';
    return 1;
}
#endif
