#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static bool no_extents, interrupt_read, interrupt_write, short_write, fail_write;
static size_t bytes_written;

/** Exercise the real filesystem while simulating a kernel without extent discovery. */
static off_t observed_lseek(int fd, off_t offset, int whence) {
    if (no_extents && (whence == SEEK_DATA || whence == SEEK_HOLE)) { errno = EINVAL; return -1; }
    return ::lseek(fd, offset, whence);
}
/** Interrupt one real pread without changing any source bytes. */
static ssize_t observed_pread(int fd, void *data, size_t size, off_t offset) {
    if (interrupt_read) { interrupt_read = false; errno = EINTR; return -1; }
    return ::pread(fd, data, size, offset);
}
/** Simulate interrupted/short/failed writes, recording only actual bytes transferred. */
static ssize_t observed_pwrite(int fd, const void *data, size_t size, off_t offset) {
    if (fail_write) { errno = ENOSPC; return -1; }
    if (interrupt_write) { interrupt_write = false; errno = EINTR; return -1; }
    if (short_write && size > 7) { short_write = false; size = 7; }
    const ssize_t result = ::pwrite(fd, data, size, offset);
    if (result > 0) bytes_written += result;
    return result;
}

#define lseek observed_lseek
#define pread observed_pread
#define pwrite observed_pwrite
#ifdef NA_LEGACY_COPY_TEST
#include "file-copy-legacy.inc"
#else
#include "file_copy.hpp"
#endif
#undef pwrite
#undef pread
#undef lseek

/** Allocate an anonymous test file, never using production paths or configuration. */
static int temporary_file() { return static_cast<int>(syscall(SYS_memfd_create, "na-copy-test", 1)); }
/** Compare every byte and the exact file length independently of extent discovery. */
static bool equals(int fd, const std::vector<char> &expected) {
    struct stat info{};
    if (fstat(fd, &info) || info.st_size != static_cast<off_t>(expected.size())) return false;
    std::vector<char> actual(expected.size());
    return ::pread(fd, actual.data(), actual.size(), 0) == static_cast<ssize_t>(actual.size()) && actual == expected;
}
/** Verify dense, sparse and error paths against real anonymous files on Android. */
int main() {
    int failures = 0;
    const auto check = [&](bool passed, const char *label) {
        printf("%s %s\n", passed ? "PASS" : "FAIL", label); if (!passed) ++failures;
    };
    const auto run = [&](const std::vector<char> &data, bool sparse) {
        const int source = temporary_file(), target = temporary_file();
        if (source < 0 || target < 0) _exit(2);
        ftruncate(source, data.size());
        if (sparse) {
            for (size_t index = 0; index < data.size(); ++index)
                if (data[index]) ::pwrite(source, &data[index], 1, index);
        } else ::pwrite(source, data.data(), data.size(), 0);
        bytes_written = 0;
        const bool copied = nativeprofile::copy_file_exact(source, target, data.size());
        const bool same = copied && equals(target, data);
        struct stat target_info{};
        fstat(target, &target_info);
        if (sparse && data.size() >= 1024 * 1024 && !no_extents)
            check(target_info.st_blocks * 512 < static_cast<off_t>(data.size() / 4), "sparse holes stay unallocated instead of expanding the file");
        close(source); close(target);
        return same;
    };
    std::vector<char> sparse(1024 * 1024 + 37);
    sparse[0] = 'A'; sparse[4095] = 'B'; sparse[4096] = 'C'; sparse[70001] = 'D'; sparse.back() = 'E';
    check(run(sparse, true), "sparse copy retains all bytes including page boundaries and final byte");
    std::vector<char> dense(65536 + 19);
    for (size_t index = 0; index < dense.size(); ++index) dense[index] = static_cast<char>(index * 31);
    check(run(dense, false), "dense copy retains content across buffer boundaries");
    check(run(std::vector<char>(1024 * 1024), true), "entirely sparse input retains its zero bytes and length");
    check(run({}, false), "empty file remains empty");
    no_extents = true;
    check(run(sparse, true), "unsupported extent queries fall back without changing bytes");
    interrupt_read = interrupt_write = short_write = true;
    check(run(dense, false) && !interrupt_read && !interrupt_write && !short_write,
          "interrupted and partial I/O is retried until complete");
    no_extents = false;
    const int source = temporary_file(), target = temporary_file();
    ::pwrite(source, "original", 8, 0);
    check(!nativeprofile::copy_file_exact(source, target, 9), "short source is not accepted as zero-filled success");
    ::lseek(source, 0, SEEK_SET);
    fail_write = true;
    check(!nativeprofile::copy_file_exact(source, target, 8), "failed output write cannot report success");
    fail_write = false;
    ::lseek(source, 0, SEEK_SET);
    check(!nativeprofile::copy_file_exact(source, source, 8) && equals(source, {'o','r','i','g','i','n','a','l'}),
          "self-copy is rejected without truncating the source");
    check(!nativeprofile::copy_file_exact(-1, target, 8), "invalid source is rejected");
    close(source); close(target);
    printf("file_copy_failures=%d\n", failures);
    return failures ? 1 : 0;
}
