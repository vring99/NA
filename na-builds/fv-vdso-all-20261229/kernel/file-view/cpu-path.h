/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NA_FILE_VIEW_CPU_PATH_H
#define NA_FILE_VIEW_CPU_PATH_H

#define NA_CPU_PATH_ROOT "/sys/devices/system/cpu"
#define NA_CPU_PATH_LIMIT 128U

/** Normalize an existing CPU directory's relative name without allowing traversal above the CPU root. */
static inline int na_cpu_path_append(const char *base, const char *name, char output[NA_CPU_PATH_LIMIT + 1U])
{
    size_t length = 0, at = 0;
    const char *parts[2] = {base, name};
    unsigned int part;
    output[0] = 0;
    if (!base || !name)
        return 0;
    for (part = 0; part < 2; ++part) {
        const char *input = parts[part];
        at = 0;
        while (input[at]) {
            size_t begin, count;
            while (input[at] == '/') ++at;
            begin = at;
            while (input[at] && input[at] != '/') ++at;
            count = at - begin;
            if (!count || (count == 1U && input[begin] == '.')) continue;
            if (count == 2U && input[begin] == '.' && input[begin + 1U] == '.') {
                if (!length) return 0;
                while (length && output[length - 1U] != '/') --length;
                if (length) --length;
                output[length] = 0;
                continue;
            }
            if (count > NA_CPU_PATH_LIMIT - length || (length && count == NA_CPU_PATH_LIMIT - length)) return 0;
            if (length) output[length++] = '/';
            memcpy(output + length, input + begin, count);
            length += count;
            output[length] = 0;
        }
    }
    return 1;
}

/** Recognize a CPU-root absolute path; all other absolute paths retain the existing backend behavior. */
static inline int na_cpu_path_absolute(const char *name, char output[NA_CPU_PATH_LIMIT + 1U])
{
    const size_t root_length = sizeof(NA_CPU_PATH_ROOT) - 1U;
    if (!name || strncmp(name, NA_CPU_PATH_ROOT, root_length) ||
        (name[root_length] && name[root_length] != '/')) return 0;
    return na_cpu_path_append("", name + root_length, output);
}

/** Reject ambiguous or non-canonical control records rather than silently registering another path. */
static inline int na_cpu_path_record(const char *name)
{
    char normalized[NA_CPU_PATH_LIMIT + 1U];
    size_t length;
    if (!name) return 0;
    length = strnlen(name, NA_CPU_PATH_LIMIT + 1U);
    if (!length || length > NA_CPU_PATH_LIMIT || name[0] == '/') return 0;
    return na_cpu_path_append("", name, normalized) && !strcmp(name, normalized);
}

#endif
