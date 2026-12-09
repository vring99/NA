/* SPDX-License-Identifier: GPL-2.0-only */
#define _XOPEN_SOURCE 700
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#ifndef NA_CPU_AUDIT_ROOT
#define NA_CPU_AUDIT_ROOT "/sys/devices/system/cpu"
#endif
#define NA_AUDIT_PATH_LIMIT 512
#define NA_AUDIT_RECORD_LIMIT 1024

/** Emit a bounded metadata string as JSON, including control characters and quotes. */
static void json_string(const char *value)
{
    const unsigned char *cursor = (const unsigned char *)value;
    putchar('"');
    for (; *cursor; ++cursor) {
        if (*cursor == '"' || *cursor == '\\') {
            putchar('\\');
            putchar(*cursor);
        } else if (*cursor < 32) {
            printf("\\u%04x", *cursor);
        } else {
            putchar(*cursor);
        }
    }
    putchar('"');
}

/** Accept relative CPU node names only; reject absolute paths, empty segments and dot traversal. */
static int valid_relative_path(const char *value)
{
    const unsigned char *cursor = (const unsigned char *)value;
    if (!*cursor || *cursor == '/') return 0;
    for (; *cursor; ++cursor) {
        if ((*cursor >= 'a' && *cursor <= 'z') || (*cursor >= 'A' && *cursor <= 'Z') ||
            (*cursor >= '0' && *cursor <= '9') || *cursor == '_' || *cursor == '-') continue;
        if (*cursor != '/' || !cursor[1] || cursor[1] == '/') return 0;
    }
    return 1;
}

/** Capture each syscall's own errno; missing and denied nodes remain distinct observations. */
static void inspect_path(const char *relative)
{
    char absolute[sizeof(NA_CPU_AUDIT_ROOT) + NA_AUDIT_PATH_LIMIT + 1];
    struct stat entry = {0}, target = {0};
    int entry_error, target_error, resolved_error;
    char *resolved;
    (void)snprintf(absolute, sizeof(absolute), "%s/%s", NA_CPU_AUDIT_ROOT, relative);
    errno = 0;
    entry_error = lstat(absolute, &entry) == 0 ? 0 : errno;
    errno = 0;
    target_error = stat(absolute, &target) == 0 ? 0 : errno;
    errno = 0;
    resolved = realpath(absolute, NULL);
    resolved_error = resolved ? 0 : errno;
    printf("{\"path\":");
    json_string(relative);
    printf(",\"lstat_errno\":%d,\"stat_errno\":%d,\"realpath_errno\":%d,"
           "\"device\":%llu,\"inode\":%llu,\"size\":%lld,\"mode\":%u,\"regular\":%s,\"realpath\":",
           entry_error, target_error, resolved_error,
           (unsigned long long)target.st_dev, (unsigned long long)target.st_ino,
           (long long)target.st_size, (unsigned int)target.st_mode,
           !target_error && S_ISREG(target.st_mode) ? "true" : "false");
    if (resolved) json_string(resolved); else fputs("null", stdout);
    fputs("}\n", stdout);
    free(resolved);
}

/** Read at most 1024 validated CPU paths from stdin and emit observations without opening nodes for reading. */
int main(void)
{
    char relative[NA_AUDIT_PATH_LIMIT + 2];
    struct statfs filesystem = {0};
    unsigned int count = 0;
    int filesystem_error;
    errno = 0;
    filesystem_error = statfs(NA_CPU_AUDIT_ROOT, &filesystem) == 0 ? 0 : errno;
    printf("{\"kind\":\"header\",\"uid\":%u,\"gid\":%u,\"statfs_errno\":%d,\"fs_type\":%llu}\n",
           (unsigned int)getuid(), (unsigned int)getgid(), filesystem_error,
           (unsigned long long)filesystem.f_type);
    while (fgets(relative, sizeof(relative), stdin)) {
        size_t length = strlen(relative);
        if (length && relative[length - 1] == '\n') relative[--length] = '\0';
        if (length && relative[length - 1] == '\r') relative[--length] = '\0';
        if (++count > NA_AUDIT_RECORD_LIMIT || length > NA_AUDIT_PATH_LIMIT || !valid_relative_path(relative)) {
            fputs("Invalid or excessive CPU path input\n", stderr);
            return 2;
        }
        inspect_path(relative);
    }
    if (ferror(stdin) || !count || fflush(stdout) || ferror(stdout)) return 3;
    return 0;
}
