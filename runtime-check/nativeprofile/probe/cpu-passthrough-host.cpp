#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include "cpu_sysfs_tree.hpp"

namespace {
struct Fixture {
    int entries = 0, delivered = 0, interrupts = 0, interrupt_calls = 0;
    int binds = 0, publications = 0, detaches = 0, directory_removals = 0;
    bool io_error = false, interrupt_forever = false;
} fixture;

/** Open only the simulated original directory; no host CPU tree is touched. */
DIR *test_opendir(const char *) { return reinterpret_cast<DIR *>(1); }

/** Model complete reads, interrupted reads and an I/O error after already delivered entries. */
struct dirent *test_readdir(DIR *) {
    if (fixture.interrupt_forever || fixture.interrupt_calls < fixture.interrupts) {
        ++fixture.interrupt_calls;
        errno = EINTR;
        return nullptr;
    }
    if (fixture.delivered < fixture.entries) {
        static struct dirent entry{};
        std::snprintf(entry.d_name, sizeof(entry.d_name), "unconfigured_%d", fixture.delivered++);
        return &entry;
    }
    if (fixture.io_error) errno = EIO;
    // EOF intentionally leaves errno alone, as a real directory API may do.
    return nullptr;
}

/** Complete the simulated directory lifetime without introducing another failure. */
int test_closedir(DIR *) { return 0; }

/** Model an existing original leaf and leave stale errno to test EOF handling. */
int test_lstat(const char *, struct stat *info) {
    *info = {};
    info->st_mode = S_IFREG | 0444;
    errno = EBUSY;
    return 0;
}

/** Confirm only the directory type required after the real publication decision. */
int test_stat(const char *, struct stat *info) {
    *info = {};
    info->st_mode = S_IFDIR | 0755;
    return 0;
}

/** Record every passthrough bind and final publication from the actual production class. */
int test_mount(const char *, const char *, const char *, unsigned long flags, const void *) {
    if (flags & MS_BIND) ++fixture.binds;
    if (flags & MS_MOVE) ++fixture.publications;
    return 0;
}

/** Record rollback of the temporary tree, including any already attached passthrough leaves. */
int test_umount2(const char *, int flags) {
    if (flags != MNT_DETACH) return -1;
    ++fixture.detaches;
    return 0;
}

/** Model successful private staging-directory creation. */
int test_mkdir(const char *, mode_t) { return 0; }

/** Record removal of the staging directory after either completion or failure. */
int test_rmdir(const char *) { ++fixture.directory_removals; return 0; }

/** Model the existing SELinux label operation without changing host labels. */
int test_setxattr(const char *, const char *, const void *, size_t, int) { return 0; }

/** Return a private fake descriptor for files created inside the simulated tree. */
int test_open(const char *, int, ...) { return 91; }

/** Model a complete write of a configured reference value. */
ssize_t test_write(int, const void *, size_t size) { return static_cast<ssize_t>(size); }

/** Model the requested readable or denied mode on a configured reference file. */
int test_fchmod(int, mode_t) { return 0; }

/** Keep fake descriptors away from the host descriptor table. */
int test_close(int) { return 0; }

/** Supply no symlink cases in this enumeration regression fixture. */
ssize_t test_readlink(const char *, char *, size_t) { errno = EINVAL; return -1; }
}

#define opendir test_opendir
#define readdir test_readdir
#define closedir test_closedir
#define lstat test_lstat
#define stat(...) test_stat(__VA_ARGS__)
#define mount test_mount
#define umount2 test_umount2
#define mkdir test_mkdir
#define rmdir test_rmdir
#define setxattr test_setxattr
#define open test_open
#define write test_write
#define fchmod test_fchmod
#define close test_close
#define readlink test_readlink
#include "runtime/cpu-sysfs-view.hpp"
#undef opendir
#undef readdir
#undef closedir
#undef lstat
#undef stat
#undef mount
#undef umount2
#undef mkdir
#undef rmdir
#undef setxattr
#undef open
#undef write
#undef fchmod
#undef close
#undef readlink

namespace {
int checks = 0, failures = 0;

/** Preserve every failed contract so partial enumeration is never counted as a successful publish. */
void check(bool condition, const char *label) {
    ++checks;
    if (!condition) { ++failures; std::fprintf(stderr, "FAIL %s\n", label); }
}

/** Execute the real begin/build/publish/accept chain with only syscall boundaries controlled. */
void run_case(const char *label, int entries, int interrupts, bool io_error,
              bool interrupt_forever, bool expected_success, int expected_errno) {
    fixture = {};
    fixture.entries = entries;
    fixture.interrupts = interrupts;
    fixture.io_error = io_error;
    fixture.interrupt_forever = interrupt_forever;
    nativeprofile::Profile profile;
    profile.cpu_sysfs.push_back({"online", "0-7\n", true});
    bool result = false;
    int failure_errno = 0;
    errno = 0;
    {
        nativeprofile::CpuSysfsView tree(profile, 12345);
        result = tree.begin() && nativeprofile::build_cpu_sysfs_tree(profile.cpu_sysfs, tree) && tree.publish();
        failure_errno = errno;
        if (result) tree.accept();
    }
    check(result == expected_success, label);
    check(fixture.directory_removals == 1, "every staging directory is reclaimed");
    if (expected_success) {
        check(fixture.binds == entries, "complete enumeration retains every original leaf");
        check(fixture.publications == 1 && fixture.detaches == 0, "only a complete accepted tree remains published");
    } else {
        check(fixture.publications == 0, "failed enumeration never reaches publication");
        check(fixture.detaches == 1, "failed enumeration detaches the entire temporary tree");
        check(failure_errno == expected_errno, "enumeration error survives cleanup");
    }
}
}

/** Cover empty/complete scans, stale errno, partial I/O failure, interruption and the existing entry bound. */
int main() {
    run_case("empty original directory succeeds", 0, 0, false, false, true, 0);
    run_case("complete scan ignores stale errno from successful leaf operations", 2, 0, false, false, true, 0);
    run_case("initial enumeration I/O failure rejects the tree", 0, 0, true, false, false, EIO);
    run_case("partial enumeration I/O failure rejects the tree", 2, 0, true, false, false, EIO);
    run_case("one interrupted read resumes enumeration", 2, 1, false, false, true, 0);
    run_case("persistent interruption is bounded and rejected", 0, 0, false, true, false, EINTR);
    run_case("existing directory entry limit remains enforced", 1025, 0, false, false, false, E2BIG);
    if (failures) return 1;
    std::printf("PASS %d real CPU passthrough transaction checks\n", checks);
    return 0;
}
