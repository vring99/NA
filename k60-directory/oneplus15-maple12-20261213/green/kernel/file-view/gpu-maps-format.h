/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NA_GPU_MAPS_FORMAT_H
#define NA_GPU_MAPS_FORMAT_H
#ifdef __KERNEL__
#include <linux/string.h>
#include <linux/types.h>
#else
#include <stddef.h>
#include <string.h>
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

/** Retain a genuine map_files reference instead of presenting a file-backed VMA as anonymous.
 * A handled buffer shortage sets count to size so seq_file retries the complete record.
 */
static inline int na_gpu_maps_withhold(char *buffer, size_t size, size_t *count,
                                      size_t before, long result)
{
    static const char prefix[] = "/proc/self/map_files/";
    unsigned long long address[2] = {0, 0};
    size_t begin[2], length[2], position = before, total, cursor;
    char reference[sizeof(prefix) + 16 + 1 + 16];
    unsigned int part, digit;
    if (result < 0 || !buffer || !count || before >= size || *count < before || *count >= size ||
        (unsigned long)result != *count - before)
        return 0;
    while (position && buffer[position - 1] != '\n')
        --position;
    for (part = 0; part < 2; ++part) {
        begin[part] = position;
        while (position < before) {
            const unsigned char value = (unsigned char)buffer[position];
            if (value >= '0' && value <= '9')
                digit = value - '0';
            else if (value >= 'a' && value <= 'f')
                digit = value - 'a' + 10;
            else
                break;
            if (position - begin[part] >= 16)
                return 0;
            address[part] = (address[part] << 4) | digit;
            ++position;
        }
        length[part] = position - begin[part];
        if (!length[part] || position >= before || buffer[position] != (part ? ' ' : '-'))
            return 0;
        ++position;
        /* map_files names use unpadded addresses, unlike 32-bit maps headers. */
        while (length[part] > 1 && buffer[begin[part]] == '0') {
            ++begin[part];
            --length[part];
        }
    }
    if (address[1] <= address[0] || before - position < 5 ||
        (buffer[position] != 'r' && buffer[position] != '-') ||
        (buffer[position + 1] != 'w' && buffer[position + 1] != '-') ||
        (buffer[position + 2] != 'x' && buffer[position + 2] != '-') ||
        (buffer[position + 3] != 'p' && buffer[position + 3] != 's') ||
        buffer[position + 4] != ' ')
        return 0;
    total = sizeof(prefix) - 1 + length[0] + 1 + length[1];
    if (total >= size - before) {
        *count = size;
        return 1;
    }
    cursor = sizeof(prefix) - 1;
    memcpy(reference, prefix, cursor);
    memcpy(reference + cursor, buffer + begin[0], length[0]);
    cursor += length[0];
    reference[cursor++] = '-';
    memcpy(reference + cursor, buffer + begin[1], length[1]);
    reference[total] = '\0';
    memcpy(buffer + before, reference, total + 1);
    *count = before + total;
    return 1;
}
#endif
