/* SPDX-License-Identifier: GPL-2.0-only */
#include "model.h"
#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#else
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#endif

/* The bounded /sys scope adds three shared components before the existing CPU records. */
#define NA_CPU_DIRECTORY_MAX_NODES (1U + 7U * NA_CPU_DIRECTORY_MAX_RECORDS)
#define NA_CPU_DIRECTORY_NO_PARENT (~0U)

struct na_cpu_directory_entry {
    char path[NA_CPU_DIRECTORY_MAX_PATH + 1U];
    void *bytes;
    size_t length;
    unsigned int parent;
    enum na_cpu_directory_kind kind;
};

struct na_cpu_directory_tree {
    struct na_cpu_directory_entry *entries;
    size_t count;
};

/** Allocate zeroed construction storage in the caller's ordinary sleepable allocation context. */
static void *na_cpu_allocate(size_t bytes)
{
#ifdef __KERNEL__
    return kvzalloc(bytes, GFP_KERNEL);
#else
    return calloc(1, bytes);
#endif
}

/** Release storage from the matching allocator without modifying any source filesystem. */
static void na_cpu_release(void *value)
{
#ifdef __KERNEL__
    kvfree(value);
#else
    free(value);
#endif
}

/** Accept bounded relative components; a caller cannot select a path outside its CPU source root. */
static int na_cpu_relative(const char *path)
{
    size_t index, begin = 0, length;
    if (!path)
        return 0;
    length = strnlen(path, NA_CPU_DIRECTORY_MAX_PATH + 1U);
    if (length > NA_CPU_DIRECTORY_MAX_PATH)
        return 0;
    if (!length)
        return 1;
    for (index = 0; index <= length; ++index) {
        unsigned char value = (unsigned char)path[index];
        if (value == '/' || !value) {
            size_t component = index - begin;
            if (!component || (component == 1U && path[begin] == '.') ||
                (component == 2U && path[begin] == '.' && path[begin + 1U] == '.'))
                return 0;
            begin = index + 1U;
        } else if (!((value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
                     (value >= '0' && value <= '9') || value == '_' || value == '-' || value == '.' || value == '@')) {
            return 0;
        }
    }
    return 1;
}

/** Expose the fixed missing-leaf catalog to the source adapter without admitting configurable arbitrary paths. */
const char *na_cpu_directory_external_path(unsigned int index)
{
    static const char *const allowed[] = {
        "devices/soc0/soc_id", "devices/soc0/family",
        "devices/soc0/machine", "devices/soc0/revision",
        "devices/system/soc/soc0/soc_id", "devices/system/soc/soc0/family",
        "devices/system/soc/soc0/machine", "devices/system/soc/soc0/revision",
    };
    return index < sizeof(allowed) / sizeof(allowed[0]) ? allowed[index] : NULL;
}

/** Admit only captured external missing leaves relative to the fixed /sys source root. */
static int na_cpu_external_absent_path(const char *path)
{
    unsigned int index;
    for (index = 0; index < NA_CPU_DIRECTORY_EXTERNAL_PATHS; ++index)
        if (!strcmp(path, na_cpu_directory_external_path(index)))
            return 1;
    return 0;
}

/** 判定路径是否为受允许的 VINTF 只读清单或片段（manifest.xml 或 manifest/<name>.xml）。 */
static int na_vintf_record_path(const char *path)
{
    size_t len;
    const char *leaf;
    if (!na_cpu_relative(path) || !path[0])
        return 0;
    if (!strcmp(path, "manifest.xml"))
        return 1;
    if (strncmp(path, "manifest/", 9U) != 0)
        return 0;
    leaf = path + 9U;
    if (!leaf[0] || strchr(leaf, '/'))
        return 0;
    len = strlen(leaf);
    return len > 4U && strcmp(leaf + len - 4U, ".xml") == 0;
}

/** 判定不可变目录树是否为 VINTF 视图树（路由前缀为 /vendor/etc/vintf）。 */
int na_cpu_directory_is_vintf(const struct na_cpu_directory_tree *tree)
{
    size_t index;
    if (!tree || tree->count < 2U)
        return 0;
    for (index = 1U; index < tree->count; ++index) {
        if (tree->entries[index].kind == NA_CPU_DIRECTORY_VALUE)
            return na_vintf_record_path(tree->entries[index].path);
    }
    return 0;
}

/** Match the CPU snapshot grammar in both roots, including the three per-core identification files. */
static int na_cpu_record_path(const char *path)
{
    static const char *const roots[] = {"possible", "present", "online", "offline", "kernel_max"};
    static const char *const topology[] = {
        "online", "cpu_capacity", "topology/core_id", "topology/physical_package_id",
        "topology/cluster_id", "topology/thread_siblings_list", "topology/core_siblings_list",
        "regs/identification/midr_el1", "regs/identification/revidr_el1", "regs/identification/smidr_el1"
    };
    static const char *const frequencies[] = {
        "affected_cpus", "related_cpus", "cpuinfo_cur_freq", "cpuinfo_min_freq", "cpuinfo_max_freq",
        "scaling_cur_freq", "scaling_min_freq", "scaling_max_freq", "scaling_governor", "scaling_driver",
        "scaling_available_frequencies", "scaling_available_governors"
    };
    size_t index, position, digits;
    unsigned int number = 0;
    int policy;
    const char *leaf;
    if (!na_cpu_relative(path) || !path[0])
        return 0;
    if (na_cpu_external_absent_path(path))
        return 1;
    if (!strncmp(path, "devices/system/cpu/", 19U))
        path += 19U;
    for (index = 0; index < sizeof(roots) / sizeof(roots[0]); ++index)
        if (!strcmp(path, roots[index]))
            return 1;
    policy = !strncmp(path, "cpufreq/policy", 14U);
    if (policy)
        position = 14U;
    else if (!strncmp(path, "cpu", 3U))
        position = 3U;
    else
        return 0;
    digits = position;
    while (path[position] >= '0' && path[position] <= '9') {
        if (number > 25U)
            return 0;
        number = number * 10U + (unsigned int)(path[position++] - '0');
    }
    if (position == digits || number > 255U || (path[digits] == '0' && position - digits > 1U) ||
        path[position] != '/')
        return 0;
    leaf = path + position + 1U;
    if (!policy) {
        for (index = 0; index < sizeof(topology) / sizeof(topology[0]); ++index)
            if (!strcmp(leaf, topology[index]))
                return 1;
        if (strncmp(leaf, "cpufreq/", 8U))
            return 0;
        leaf += 8U;
    }
    for (index = 0; index < sizeof(frequencies) / sizeof(frequencies[0]); ++index)
        if (!strcmp(leaf, frequencies[index]))
            return 1;
    return 0;
}

/** Find a construction entry without relying on a source inode or a filesystem path lookup. */
static struct na_cpu_directory_entry *na_cpu_find_mutable(struct na_cpu_directory_tree *tree, const char *path)
{
    size_t index;
    for (index = 0; index < tree->count; ++index)
        if (!strcmp(tree->entries[index].path, path))
            return &tree->entries[index];
    return NULL;
}

/** Add an implicit directory, rejecting an incompatible existing leaf. */
static int na_cpu_directory_add(struct na_cpu_directory_tree *tree, const char *path)
{
    struct na_cpu_directory_entry *entry = na_cpu_find_mutable(tree, path);
    if (entry)
        return entry->kind == NA_CPU_DIRECTORY_DIRECTORY ? 0 : -ENOTDIR;
    if (tree->count == NA_CPU_DIRECTORY_MAX_NODES)
        return -E2BIG;
    entry = &tree->entries[tree->count++];
    memcpy(entry->path, path, strlen(path) + 1U);
    entry->kind = NA_CPU_DIRECTORY_DIRECTORY;
    entry->parent = NA_CPU_DIRECTORY_NO_PARENT;
    return 0;
}

/** Sort in place with kernel-safe local names; no callback or extra allocation is required. */
static void na_cpu_sort(struct na_cpu_directory_tree *tree)
{
    size_t gap, index, cursor;
    for (gap = tree->count / 2U; gap; gap /= 2U) {
        for (index = gap; index < tree->count; ++index) {
            struct na_cpu_directory_entry entry = tree->entries[index];
            cursor = index;
            while (cursor >= gap && strcmp(tree->entries[cursor - gap].path, entry.path) > 0) {
                tree->entries[cursor] = tree->entries[cursor - gap];
                cursor -= gap;
            }
            tree->entries[cursor] = entry;
        }
    }
}

/** Find an immutable path by binary search after construction has published the sorted tree. */
static const struct na_cpu_directory_entry *na_cpu_find(const struct na_cpu_directory_tree *tree, const char *path)
{
    size_t begin = 0, end = tree->count;
    while (begin < end) {
        size_t middle = begin + (end - begin) / 2U;
        int order = strcmp(tree->entries[middle].path, path);
        if (!order)
            return &tree->entries[middle];
        if (order < 0)
            begin = middle + 1U;
        else
            end = middle;
    }
    return NULL;
}

/** Classify a numbered CPU/policy group with the same strict digit-only rule as the current filesystem. */
static int na_cpu_numbered(const char *name, const char *prefix)
{
    size_t position = strlen(prefix), length = strlen(name);
    if (length <= position || memcmp(name, prefix, position))
        return 0;
    while (name[position]) {
        if (name[position] < '0' || name[position] > '9')
            return 0;
        ++position;
    }
    return 1;
}

/** Retain absence and numeric CPU-group semantics under either fixed source root. */
static int na_cpu_path_state(const struct na_cpu_directory_tree *tree, const char *path)
{
    char prefix[NA_CPU_DIRECTORY_MAX_PATH + 1U] = {0};
    size_t position, length = strlen(path);
    for (position = 0; position <= length; ++position) {
        const struct na_cpu_directory_entry *entry;
        const char *name, *cpu_path;
        if (path[position] && path[position] != '/')
            continue;
        memcpy(prefix, path, position);
        prefix[position] = 0;
        entry = na_cpu_find(tree, prefix);
        if (entry && entry->kind == NA_CPU_DIRECTORY_ABSENT)
            return 1;
        if (entry && path[position] == '/' && entry->kind != NA_CPU_DIRECTORY_DIRECTORY)
            return -ENOTDIR;
        if (entry)
            continue;
        cpu_path = !strncmp(prefix, "devices/system/cpu/", 19U) ? prefix + 19U : prefix;
        name = strrchr(cpu_path, '/');
        if ((!name && na_cpu_numbered(cpu_path, "cpu")) ||
            (name && (size_t)(name - cpu_path) == 7U && !strncmp(cpu_path, "cpufreq/", 8U) &&
             na_cpu_numbered(name + 1U, "policy")))
            return 1;
    }
    return 0;
}

/** Borrow one immutable entry without exposing any identity from the original sysfs filesystem. */
static void na_cpu_view(const struct na_cpu_directory_tree *tree, const struct na_cpu_directory_entry *entry,
                        struct na_cpu_directory_view *output)
{
    memset(output, 0, sizeof(*output));
    output->path = entry->path;
    output->kind = entry->kind;
    if (entry->kind == NA_CPU_DIRECTORY_ABSENT)
        return;
    output->identity = (unsigned int)(entry - tree->entries) + 1U;
    output->length = entry->length;
    output->bytes = entry->bytes;
}

/** Copy bounded records and materialize parents for values and fixed external absences before freezing identities. */
int na_cpu_directory_build(const struct na_cpu_directory_record *records, size_t count,
                          struct na_cpu_directory_tree **output)
{
    struct na_cpu_directory_tree *tree;
    size_t index, total = 0;
    int result;
    if (!output)
        return -EINVAL;
    *output = NULL;
    if (!records || !count || count > NA_CPU_DIRECTORY_MAX_RECORDS)
        return -EINVAL;
    tree = na_cpu_allocate(sizeof(*tree));
    if (!tree)
        return -ENOMEM;
    tree->entries = na_cpu_allocate(NA_CPU_DIRECTORY_MAX_NODES * sizeof(*tree->entries));
    if (!tree->entries) {
        na_cpu_release(tree);
        return -ENOMEM;
    }
    result = na_cpu_directory_add(tree, "");
    if (result)
        goto fail;
    for (index = 0; index < count; ++index) {
        const struct na_cpu_directory_record *input = &records[index];
        struct na_cpu_directory_entry *entry;
        char parent[NA_CPU_DIRECTORY_MAX_PATH + 1U];
        size_t position;
        int is_vintf = na_vintf_record_path(input->path);
        int first_is_vintf = na_vintf_record_path(records[0].path);
        if (is_vintf != first_is_vintf) {
            result = -EINVAL;
            goto fail;
        }
        if ((!is_vintf && !na_cpu_record_path(input->path)) ||
            (is_vintf && input->kind != NA_CPU_DIRECTORY_VALUE) ||
            (input->kind != NA_CPU_DIRECTORY_VALUE && input->kind != NA_CPU_DIRECTORY_DENIED &&
             input->kind != NA_CPU_DIRECTORY_ABSENT) ||
            (!is_vintf && na_cpu_external_absent_path(input->path) && input->kind != NA_CPU_DIRECTORY_ABSENT)) {
            result = -EINVAL;
            goto fail;
        }
        if ((input->kind != NA_CPU_DIRECTORY_VALUE && (input->length || input->bytes)) ||
            input->length > NA_CPU_DIRECTORY_MAX_VALUE ||
            (input->length && (!input->bytes || memchr(input->bytes, 0, input->length)))) {
            result = -EINVAL;
            goto fail;
        }
        if (input->length > NA_CPU_DIRECTORY_MAX_BYTES - total) {
            result = -E2BIG;
            goto fail;
        }
        total += input->length;
        if (na_cpu_find_mutable(tree, input->path)) {
            result = -EEXIST;
            goto fail;
        }
        if (input->kind != NA_CPU_DIRECTORY_ABSENT || na_cpu_external_absent_path(input->path)) {
            for (position = 0; input->path[position]; ++position) {
                if (input->path[position] != '/')
                    continue;
                memcpy(parent, input->path, position);
                parent[position] = 0;
                result = na_cpu_directory_add(tree, parent);
                if (result)
                    goto fail;
            }
        }
        if (tree->count == NA_CPU_DIRECTORY_MAX_NODES) {
            result = -E2BIG;
            goto fail;
        }
        entry = &tree->entries[tree->count++];
        memcpy(entry->path, input->path, strlen(input->path) + 1U);
        entry->kind = input->kind;
        entry->parent = NA_CPU_DIRECTORY_NO_PARENT;
        entry->length = input->length;
        if (input->length) {
            entry->bytes = na_cpu_allocate(input->length);
            if (!entry->bytes) {
                result = -ENOMEM;
                goto fail;
            }
            memcpy(entry->bytes, input->bytes, input->length);
        }
    }
    na_cpu_sort(tree);
    for (index = 1; index < tree->count; ++index) {
        struct na_cpu_directory_entry *entry = &tree->entries[index];
        const struct na_cpu_directory_entry *found;
        char parent[NA_CPU_DIRECTORY_MAX_PATH + 1U];
        const char *slash = strrchr(entry->path, '/');
        size_t length = slash ? (size_t)(slash - entry->path) : 0;
        memcpy(parent, entry->path, length);
        parent[length] = 0;
        found = na_cpu_find(tree, parent);
        if (found && found->kind == NA_CPU_DIRECTORY_DIRECTORY)
            entry->parent = (unsigned int)(found - tree->entries);
        else if (entry->kind != NA_CPU_DIRECTORY_ABSENT) {
            result = -ENOTDIR;
            goto fail;
        }
    }
    *output = tree;
    return 0;
fail:
    na_cpu_directory_free(tree);
    return result;
}

/** Preserve sorted identities and parent links while copying every owned value into an independent immutable generation. */
int na_cpu_directory_clone(const struct na_cpu_directory_tree *source,
                          struct na_cpu_directory_tree **output)
{
    struct na_cpu_directory_tree *copy;
    size_t index;
    if (!output)
        return -EINVAL;
    *output = NULL;
    if (!source || !source->count || source->count > NA_CPU_DIRECTORY_MAX_NODES)
        return -EINVAL;
    copy = na_cpu_allocate(sizeof(*copy));
    if (!copy)
        return -ENOMEM;
    copy->entries = na_cpu_allocate(source->count * sizeof(*copy->entries));
    if (!copy->entries) {
        na_cpu_release(copy);
        return -ENOMEM;
    }
    copy->count = source->count;
    for (index = 0; index < source->count; ++index) {
        copy->entries[index] = source->entries[index];
        copy->entries[index].bytes = NULL;
        if (source->entries[index].length) {
            copy->entries[index].bytes = na_cpu_allocate(source->entries[index].length);
            if (!copy->entries[index].bytes) {
                na_cpu_directory_free(copy);
                return -ENOMEM;
            }
            memcpy(copy->entries[index].bytes, source->entries[index].bytes, source->entries[index].length);
        }
    }
    *output = copy;
    return 0;
}

/** Release all copied values and model storage; original CPU files and namespace state are never accessed. */
void na_cpu_directory_free(struct na_cpu_directory_tree *tree)
{
    size_t index;
    if (!tree)
        return;
    for (index = 0; index < tree->count; ++index)
        na_cpu_release(tree->entries[index].bytes);
    na_cpu_release(tree->entries);
    na_cpu_release(tree);
}

/** Resolve a complete CPU-relative path and distinguish literal, directory, denied, absent and original-source states. */
int na_cpu_directory_lookup(const struct na_cpu_directory_tree *tree, const char *path,
                           struct na_cpu_directory_view *output)
{
    const struct na_cpu_directory_entry *entry;
    int state;
    if (!output)
        return -EINVAL;
    memset(output, 0, sizeof(*output));
    if (!tree || !na_cpu_relative(path))
        return -EINVAL;
    state = na_cpu_path_state(tree, path);
    if (state < 0)
        return state;
    if (state) {
        output->kind = NA_CPU_DIRECTORY_ABSENT;
        return 0;
    }
    entry = na_cpu_find(tree, path);
    if (entry)
        na_cpu_view(tree, entry, output);
    return 0;
}

/** Resolve only a currently existing model identity, including directories and explicit read-denied nodes. */
int na_cpu_directory_get(const struct na_cpu_directory_tree *tree, unsigned int identity,
                        struct na_cpu_directory_view *output)
{
    if (!output)
        return -EINVAL;
    memset(output, 0, sizeof(*output));
    if (!tree || !identity || identity > tree->count)
        return -ENOENT;
    if (tree->entries[identity - 1U].kind == NA_CPU_DIRECTORY_ABSENT)
        return -ENOENT;
    na_cpu_view(tree, &tree->entries[identity - 1U], output);
    return 0;
}

/** Enumerate the immutable configured children atomically; capacity failure returns no partial identity list. */
int na_cpu_directory_children(const struct na_cpu_directory_tree *tree, const char *path,
                             unsigned int *identities, size_t capacity, size_t *needed)
{
    struct na_cpu_directory_view directory;
    size_t index, count = 0;
    int result;
    if (!needed)
        return -EINVAL;
    *needed = 0;
    result = na_cpu_directory_lookup(tree, path, &directory);
    if (result)
        return result;
    if (directory.kind == NA_CPU_DIRECTORY_SOURCE)
        return -EOPNOTSUPP;
    if (directory.kind == NA_CPU_DIRECTORY_ABSENT)
        return -ENOENT;
    if (directory.kind != NA_CPU_DIRECTORY_DIRECTORY)
        return -ENOTDIR;
    for (index = 1; index < tree->count; ++index)
        if (tree->entries[index].parent == directory.identity - 1U &&
            tree->entries[index].kind != NA_CPU_DIRECTORY_ABSENT)
            ++count;
    *needed = count;
    if (!identities && !capacity)
        return 0;
    if (capacity < count)
        return -ENOSPC;
    if (count && !identities)
        return -EINVAL;
    count = 0;
    for (index = 1; index < tree->count; ++index)
        if (tree->entries[index].parent == directory.identity - 1U &&
            tree->entries[index].kind != NA_CPU_DIRECTORY_ABSENT)
            identities[count++] = (unsigned int)index + 1U;
    return 0;
}

/** Read a configured immutable range with exact errno semantics and a separate original-source delegation result. */
int na_cpu_directory_read(const struct na_cpu_directory_tree *tree, const char *path,
                         na_cpu_offset offset, void *buffer, size_t capacity, size_t *copied)
{
    struct na_cpu_directory_view view;
    size_t start, length;
    int result;
    if (!copied)
        return -EINVAL;
    *copied = 0;
    if (offset < 0 || (capacity && !buffer))
        return -EINVAL;
    result = na_cpu_directory_lookup(tree, path, &view);
    if (result)
        return result;
    if (view.kind == NA_CPU_DIRECTORY_SOURCE)
        return -EOPNOTSUPP;
    if (view.kind == NA_CPU_DIRECTORY_ABSENT)
        return -ENOENT;
    if (view.kind == NA_CPU_DIRECTORY_DENIED)
        return -EACCES;
    if (view.kind == NA_CPU_DIRECTORY_DIRECTORY)
        return -EISDIR;
    if ((unsigned long long)offset >= (unsigned long long)view.length)
        return 0;
    start = (size_t)offset;
    length = view.length - start;
    if (length > capacity)
        length = capacity;
    if (length)
        memcpy(buffer, (const char *)view.bytes + start, length);
    *copied = length;
    return 0;
}
