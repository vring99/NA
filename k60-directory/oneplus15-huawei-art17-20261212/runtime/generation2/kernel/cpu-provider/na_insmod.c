/*
 * na_insmod: load the NA CPU provider with the running kernel's real vermagic.
 *
 * Replace the placeholder vermagic in a private copy; symbol CRCs stay intact.
 * The release string is only a candidate hint, not proof of the actual ABI.
 * Exit ENOEXEC (8) only when format/version checks reject every attempted magic;
 * callers may then try another authenticated KO from the same kernel family.
 */
#define _GNU_SOURCE
#include "../module_image.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define NA_MAX_MODULE (16U * 1024U * 1024U)
#define NA_MAX_VERMAGIC 256U
#define NA_VERMAGIC_KEY "vermagic="
#define NA_TEMP_TEMPLATE "/data/local/tmp/.na-insmod-XXXXXX"

/** Read one whole file into a bounded heap buffer; returns NULL on any error. */
static unsigned char *read_file(const char *path, size_t *length) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat info;
    if (fstat(fd, &info) || info.st_size <= 0 || (unsigned long long)info.st_size > NA_MAX_MODULE) {
        close(fd);
        return NULL;
    }
    const size_t size = (size_t)info.st_size;
    unsigned char *buffer = malloc(size);
    if (!buffer) {
        close(fd);
        return NULL;
    }
    size_t done = 0;
    while (done < size) {
        ssize_t count = read(fd, buffer + done, size - done);
        if (count <= 0) {
            free(buffer);
            close(fd);
            return NULL;
        }
        done += (size_t)count;
    }
    close(fd);
    *length = size;
    return buffer;
}

/** Read a little-endian u64 field from the buffer without assuming host alignment. */
static int read_u64(const unsigned char *base, size_t size, size_t offset, unsigned long long *value) {
    if (offset + 8 > size) return -1;
    unsigned long long result = 0;
    for (int index = 7; index >= 0; --index) result = (result << 8) | base[offset + (size_t)index];
    *value = result;
    return 0;
}

/** Read a little-endian u16 field from the buffer. */
static int read_u16(const unsigned char *base, size_t size, size_t offset, unsigned int *value) {
    if (offset + 2 > size) return -1;
    *value = (unsigned int)base[offset] | ((unsigned int)base[offset + 1] << 8);
    return 0;
}

/** Read a little-endian u32 field from the buffer. */
static int read_u32(const unsigned char *base, size_t size, size_t offset, unsigned int *value) {
    if (offset + 4 > size) return -1;
    *value = (unsigned int)base[offset] | ((unsigned int)base[offset + 1] << 8) |
        ((unsigned int)base[offset + 2] << 16) | ((unsigned int)base[offset + 3] << 24);
    return 0;
}

/** Locate the .modinfo section of a relocatable ELF64 module. */
static int find_modinfo(const unsigned char *image, size_t size, size_t *offset, size_t *length) {
    if (size < 64 || memcmp(image, "\177ELF", 4) != 0 || image[4] != 2 || image[5] != 1) return -1;
    unsigned long long shoff = 0;
    unsigned int shentsize = 0, shnum = 0, shstrndx = 0;
    if (read_u64(image, size, 40, &shoff) || read_u16(image, size, 58, &shentsize) ||
        read_u16(image, size, 60, &shnum) || read_u16(image, size, 62, &shstrndx)) return -1;
    if (shentsize != 64 || !shnum || shstrndx >= shnum || shoff + (unsigned long long)shnum * 64 > size) return -1;
    unsigned long long str_off = 0, str_size = 0;
    if (read_u64(image, size, (size_t)shoff + (size_t)shstrndx * 64 + 24, &str_off) ||
        read_u64(image, size, (size_t)shoff + (size_t)shstrndx * 64 + 32, &str_size)) return -1;
    if (str_off + str_size > size) return -1;
    for (unsigned int index = 0; index < shnum; ++index) {
        const size_t base = (size_t)shoff + (size_t)index * 64;
        unsigned int name_offset = 0;
        unsigned long long section_offset = 0, section_size = 0;
        if (read_u32(image, size, base, &name_offset) ||
            read_u64(image, size, base + 24, &section_offset) ||
            read_u64(image, size, base + 32, &section_size)) return -1;
        if ((unsigned long long)name_offset >= str_size) continue;
        const char *name = (const char *)(image + str_off + name_offset);
        const size_t remaining = (size_t)(str_size - name_offset);
        if (strnlen(name, remaining) >= remaining) continue;
        if (strcmp(name, ".modinfo") != 0) continue;
        if (section_offset + section_size > size) return -1;
        *offset = (size_t)section_offset;
        *length = (size_t)section_size;
        return 0;
    }
    return -1;
}

/** Extract the vermagic value from a module image's .modinfo section. */
static int module_vermagic(const unsigned char *image, size_t size, char *out, size_t out_size) {
    size_t offset = 0, length = 0;
    if (find_modinfo(image, size, &offset, &length)) return -1;
    const char *data = (const char *)(image + offset);
    size_t at = 0;
    while (at < length) {
        const char *entry = data + at;
        const size_t entry_size = strnlen(entry, length - at);
        if (entry_size >= length - at) break;
        if (strncmp(entry, NA_VERMAGIC_KEY, strlen(NA_VERMAGIC_KEY)) == 0) {
            const char *value = entry + strlen(NA_VERMAGIC_KEY);
            const size_t value_size = strnlen(value, entry_size);
            if (!value_size || value_size >= out_size) return -1;
            memcpy(out, value, value_size);
            out[value_size] = '\0';
            return 0;
        }
        at += entry_size + 1;
    }
    return -1;
}

/** Take the release string the running kernel reports through /proc/sys/kernel/osrelease. */
static int release_from_kernel(char *out, size_t out_size) {
    FILE *file = fopen("/proc/sys/kernel/osrelease", "re");
    if (!file) return -1;
    int status = -1;
    if (fgets(out, (int)out_size, file)) {
        char *end = out + strlen(out);
        while (end > out && (end[-1] == '\n' || end[-1] == '\r')) --end;
        *end = '\0';
        status = end > out ? 0 : -1;
    }
    fclose(file);
    return status;
}

/** Sample a loaded module's vermagic, which is what a vendor loader had accepted. */
static int sample_vermagic(char *out, size_t out_size) {
    static const char *const directories[] = {
        "/vendor_dlkm/lib/modules", "/vendor/lib/modules", "/system/lib/modules", "/odm/lib/modules",
    };
    static const char *const names[] = {"camera.ko", "cfg80211.ko", "mac80211.ko", "msm_drm.ko"};
    char path[256];
    for (size_t index = 0; index < sizeof(names) / sizeof(names[0]); ++index) {
        for (size_t directory = 0; directory < sizeof(directories) / sizeof(directories[0]); ++directory) {
            if (snprintf(path, sizeof(path), "%s/%s", directories[directory], names[index]) >= (int)sizeof(path)) continue;
            size_t length = 0;
            unsigned char *image = read_file(path, &length);
            if (!image) continue;
            const int status = module_vermagic(image, length, out, out_size);
            free(image);
            if (!status) return 0;
        }
    }
    return -1;
}

/** Build candidate vermagic strings: the kernel's own release first, then a sampled one.
 *  The kernel compares VERMAGIC_STRING, so several flag combinations are tried in order. */
static int collect_candidates(char list[][NA_MAX_VERMAGIC], int capacity) {
    char release[NA_MAX_VERMAGIC];
    int count = 0;
    if (!release_from_kernel(release, sizeof(release))) {
        static const char *const flags[] = {
            " SMP preempt mod_unload modversions aarch64",
            " SMP mod_unload modversions aarch64",
            " SMP preempt mod_unload modversions",
        };
        for (size_t index = 0; index < sizeof(flags) / sizeof(flags[0]) && count < capacity; ++index) {
            const int written = snprintf(list[count], NA_MAX_VERMAGIC, "%s%s", release, flags[index]);
            if (written >= 0 && (size_t)written < NA_MAX_VERMAGIC) ++count;
        }
    }
    if (count < capacity) {
        char sampled[NA_MAX_VERMAGIC];
        if (!sample_vermagic(sampled, sizeof(sampled))) {
            int duplicate = 0;
            for (int index = 0; index < count; ++index) if (strcmp(list[index], sampled) == 0) duplicate = 1;
            if (!duplicate) snprintf(list[count++], NA_MAX_VERMAGIC, "%s", sampled);
        }
    }
    return count;
}

/** Replace the module's placeholder vermagic in place; the new value must fit the old field. */
static int rewrite_vermagic(unsigned char *image, size_t size, const char *vermagic) {
    size_t offset = 0, length = 0;
    if (find_modinfo(image, size, &offset, &length)) return -1;
    unsigned char *data = image + offset;
    size_t at = 0;
    while (at < length) {
        unsigned char *entry = data + at;
        const size_t entry_size = strnlen((const char *)entry, length - at);
        if (entry_size >= length - at) break;
        if (memcmp(entry, NA_VERMAGIC_KEY, strlen(NA_VERMAGIC_KEY)) == 0) {
            const size_t total = strlen(NA_VERMAGIC_KEY) + strlen(vermagic);
            if (total > entry_size) return -1;
            memset(entry, 0, entry_size);
            memcpy(entry, NA_VERMAGIC_KEY, strlen(NA_VERMAGIC_KEY));
            memcpy(entry + strlen(NA_VERMAGIC_KEY), vermagic, strlen(vermagic));
            return 0;
        }
        at += entry_size + 1;
    }
    return -1;
}

/** Hand a private image and explicit parameters to the normal kernel loader, preserving its errno.
 * The kernel needs a read-only descriptor, so staging is reopened after writing. */
static int load_image(const unsigned char *image, size_t size, const char *parameters) {
    char path[] = NA_TEMP_TEMPLATE;
    int fd = mkstemp(path);
    if (fd < 0) {
        printf("na_insmod: tempfile error=%d\n", errno);
        return 1;
    }
    size_t done = 0;
    while (done < size) {
        const ssize_t count = write(fd, image + done, size - done);
        if (count <= 0) {
            printf("na_insmod: write error=%d\n", errno);
            close(fd);
            unlink(path);
            return 1;
        }
        done += (size_t)count;
    }
    close(fd);
    if (chmod(path, 0600)) {
        printf("na_insmod: chmod error=%d\n", errno);
        unlink(path);
        return 1;
    }
    const int reader = open(path, O_RDONLY | O_CLOEXEC);
    if (reader < 0) {
        printf("na_insmod: reopen error=%d\n", errno);
        unlink(path);
        return 1;
    }
    const long status = syscall(SYS_finit_module, reader, parameters, 0);
    const int saved = errno;
    close(reader);
    unlink(path);
    if (status != 0) {
        printf("na_insmod: finit_module error=%d\n", saved);
        return saved > 0 && saved < 256 ? saved : 1;
    }
    return 0;
}

/** Load one authenticated module; named mode edits only registration metadata and preserves vermagic.
 * Legacy callers retain their previous behavior. -n validates without invoking a kernel load. */
int main(int argc, char **argv) {
    int dry_run = 0;
    const char *module_path = NULL;
    const char *module_name = NULL;
    const char *parameters = "";
    for (int index = 1; index < argc; ++index) {
        if (strcmp(argv[index], "-n") == 0) dry_run = 1;
        else if (strcmp(argv[index], "--module-name") == 0 && index + 1 < argc && !module_name)
            module_name = argv[++index];
        else if (strcmp(argv[index], "--params") == 0 && index + 1 < argc)
            parameters = argv[++index];
        else if (!module_path) module_path = argv[index];
        else {
            printf("na_insmod: usage: na_insmod [-n] [--module-name NAME] [--params VALUES] <module.ko>\n");
            return 2;
        }
    }
    if (!module_path) {
        printf("na_insmod: usage: na_insmod [-n] [--module-name NAME] [--params VALUES] <module.ko>\n");
        return 2;
    }
    size_t size = 0;
    unsigned char *original = read_file(module_path, &size);
    if (!original) {
        printf("na_insmod: cannot read %s error=%d\n", module_path, errno);
        return 2;
    }
    if (strnlen(parameters, 4096) >= 4096 || strchr(parameters, '\n') || strchr(parameters, '\r')) {
        free(original);
        return 2;
    }
    if (module_name) {
        const int renamed = np_image_rename_module(original, size, module_name);
        if (renamed) {
            printf("na_insmod: module metadata refused error=%d\n", renamed);
            free(original);
            return 4;
        }
        /* Installation naming preserves the original vermagic and uses normal kernel ABI checks. */
        const int result = dry_run ? 0 : load_image(original, size, parameters);
        free(original);
        if (dry_run) puts("na_insmod: named image validated; original ABI metadata preserved");
        return result;
    }
    char candidates[8][NA_MAX_VERMAGIC];
    const int count = collect_candidates(candidates, 8);
    if (count <= 0) {
        printf("na_insmod: kernel vermagic unknown\n");
        free(original);
        return 3;
    }
    if (dry_run) {
        printf("na_insmod: dry-run candidates=%d\n", count);
        for (int index = 0; index < count; ++index) printf("na_insmod:   [%d] '%s'\n", index, candidates[index]);
    }
    int status = 1;
    for (int index = 0; index < count; ++index) {
        unsigned char *image = malloc(size);
        if (!image) {
            status = 1;
            break;
        }
        memcpy(image, original, size);
        if (rewrite_vermagic(image, size, candidates[index])) {
            printf("na_insmod: vermagic field too small for '%s'\n", candidates[index]);
            free(image);
            continue;
        }
        if (dry_run) {
            char after[NA_MAX_VERMAGIC];
            const int readable = module_vermagic(image, size, after, sizeof(after)) == 0;
            printf("na_insmod:   after='%s'\n", readable ? after : "<unreadable>");
            free(image);
            status = readable ? 0 : 5;
            continue;
        }
        const int result = load_image(image, size, parameters);
        free(image);
        if (result == 0) {
            printf("na_insmod: loaded vermagic=%s\n", candidates[index]);
            status = 0;
            break;
        }
        status = result;
        /* Other errors are not evidence of an ABI mismatch; stop without retrying them. */
        if (result != ENOEXEC) break;
    }
    free(original);
    return status;
}
