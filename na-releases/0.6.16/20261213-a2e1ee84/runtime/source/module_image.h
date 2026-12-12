/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NATIVEPROFILE_MODULE_IMAGE_H
#define NATIVEPROFILE_MODULE_IMAGE_H

/** Read a checked little-endian ELF field without alignment assumptions or libc dependencies. */
static inline unsigned long long np_image_number(const unsigned char *p, unsigned int bytes)
{
    unsigned long long value = 0;
    while (bytes) value = (value << 8) | p[--bytes];
    return value;
}

/** Compare a bounded byte range; callers establish bounds before invoking this helper. */
static inline int np_image_equal(const unsigned char *a, const unsigned char *b, unsigned long long length)
{
    unsigned long long i;
    for (i = 0; i < length; ++i) if (a[i] != b[i]) return 0;
    return 1;
}

/** Locate exactly one named ELF64 ARM64 relocatable section with overflow-safe bounds. */
static inline int np_image_section(const unsigned char *image, unsigned long long size,
                                  const char *wanted, unsigned long long *offset, unsigned long long *length)
{
    unsigned long long shoff, strings, string_size, i, wanted_length = 0;
    unsigned int count, index;
    int found = 0;
    if (!image || size < 64 || image[0] != 127 || image[1] != 'E' || image[2] != 'L' || image[3] != 'F' ||
        image[4] != 2 || image[5] != 1 || np_image_number(image + 16, 2) != 1 ||
        np_image_number(image + 18, 2) != 183 || np_image_number(image + 58, 2) != 64)
        return -1;
    shoff = np_image_number(image + 40, 8);
    count = (unsigned int)np_image_number(image + 60, 2);
    index = (unsigned int)np_image_number(image + 62, 2);
    if (!count || index >= count || shoff > size || (unsigned long long)count * 64 > size - shoff) return -1;
    strings = np_image_number(image + shoff + (unsigned long long)index * 64 + 24, 8);
    string_size = np_image_number(image + shoff + (unsigned long long)index * 64 + 32, 8);
    if (strings > size || string_size > size - strings) return -1;
    while (wanted[wanted_length]) ++wanted_length;
    for (i = 0; i < count; ++i) {
        const unsigned char *section = image + shoff + i * 64;
        unsigned long long name = np_image_number(section, 4), start, bytes;
        if (name >= string_size || wanted_length + 1 > string_size - name ||
            !np_image_equal(image + strings + name, (const unsigned char *)wanted, wanted_length + 1)) continue;
        start = np_image_number(section + 24, 8);
        bytes = np_image_number(section + 32, 8);
        if (start > size || bytes > size - start || found) return -1;
        *offset = start;
        *length = bytes;
        found = 1;
    }
    return found ? 0 : -1;
}

/** Identify imports with CRC records so the specialized loader leaves their resolution to the kernel. */
static inline int np_image_versioned_import(const unsigned char *image, unsigned long long size, const char *name)
{
    unsigned long long offset, length, at, name_length = 0;
    int table_found = 0;
    while (name[name_length] && name_length < 256) ++name_length;
    if (!name_length || name_length == 256) return -1;
    if (!np_image_section(image, size, "__versions", &offset, &length)) {
        table_found = 1;
        if (!length || length % 64) return -1;
        for (at = 0; at < length; at += 64)
            if (name_length < 56 && np_image_equal(image + offset + at + 8,
                (const unsigned char *)name, name_length + 1)) return 1;
    }
    if (!np_image_section(image, size, "__version_ext_names", &offset, &length)) {
        at = 0;
        while (at < length) {
            unsigned long long end = at;
            while (end < length && image[offset + end]) ++end;
            if (end == length) return -1;
            if (end - at == name_length && np_image_equal(image + offset + at,
                (const unsigned char *)name, name_length)) return 1;
            at = end + 1;
        }
        return 0;
    }
    return table_found ? 0 : -1;
}

/** Rename only the equal-length module metadata fields; signatures, CRCs and vermagic are never edited.
 * Return -3 for a kernel-signed image, whose authenticated bytes must not be transformed. */
static inline int np_image_rename_module(unsigned char *image, unsigned long long size, const char *name)
{
    static const unsigned char signature[] = "~Module signature appended~\n";
    unsigned long long modinfo, modinfo_size, module, module_size, at = 0, new_length = 0;
    unsigned long long name_at = 0, old_length = 0, module_at = 0, i;
    unsigned int found_name = 0, found_module = 0;
    if (!name) return -2;
    while (new_length < 64 && name[new_length]) {
        const char c = name[new_length];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return -2;
        ++new_length;
    }
    if (!new_length || new_length == 64 || name[0] < 'a' || name[0] > 'z') return -2;
    if (size >= sizeof(signature) - 1 &&
        np_image_equal(image + size - (sizeof(signature) - 1), signature, sizeof(signature) - 1)) return -3;
    if (np_image_section(image, size, ".modinfo", &modinfo, &modinfo_size) ||
        np_image_section(image, size, ".gnu.linkonce.this_module", &module, &module_size)) return -1;
    while (at < modinfo_size) {
        unsigned long long bytes = 0;
        while (bytes < modinfo_size - at && image[modinfo + at + bytes]) ++bytes;
        if (bytes == modinfo_size - at) return -1;
        if (bytes > 5 && np_image_equal(image + modinfo + at, (const unsigned char *)"name=", 5)) {
            if (found_name++) return -1;
            name_at = modinfo + at + 5;
            old_length = bytes - 5;
        }
        at += bytes + 1;
    }
    if (found_name != 1 || old_length != new_length || old_length + 1 > module_size) return -4;
    if (modinfo < module + module_size && module < modinfo + modinfo_size) return -1;
    for (i = 0; i <= module_size - (old_length + 1); ++i) {
        if (np_image_equal(image + module + i, image + name_at, old_length + 1)) {
            if (found_module++) return -1;
            module_at = module + i;
        }
    }
    if (found_module != 1) return -4;
    for (i = 0; i < new_length; ++i) {
        image[name_at + i] = (unsigned char)name[i];
        image[module_at + i] = (unsigned char)name[i];
    }
    return 0;
}
#endif

