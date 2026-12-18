#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <map>
#include <sched.h>
#include <set>
#include <string>
#include <vector>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include "profile.hpp"
#include "property_area.hpp"
#include "file_copy.hpp"
#include "startup_wait.hpp"

namespace area_fixture {
#include "property-area-fixture.inc"
}
struct NamespaceRequest { int pid = getpid(); unsigned property_reload = 1; };
struct SharedStatus {
    int property_result = 0, property_verified = 1, property_areas = 0, property_failure_stage = 0;
    char property_failure_area[256]{}, property_failure_key[256]{};
};
struct Edit { std::string key, value; bool remove = false; };
static std::string fixture_target, fixture_prefix, fixture_area;
static bool fail_stage_mount, fail_move, fail_detach, fail_source_open;
static unsigned unlink_calls;
static dev_t scratch_device;
constexpr const char *kTag = "property-cleanup-test";
constexpr int ANDROID_LOG_WARN = 5;

/** Keep synthetic property values unchanged; this test checks resource lifetime, not identity rewriting. */
static bool write_property(char *, size_t, const Edit &) { return true; }
/** Show production cleanup diagnostics without requiring logd. */
static int __android_log_print(int, const char *, const char *format, ...) {
    va_list args; va_start(args, format); vfprintf(stderr, format, args); va_end(args);
    fputc('\n', stderr); return 0;
}
/** Inject mount failures while all successful operations use the real kernel mount implementation. */
static int observed_mount(const char *source, const char *target, const char *type,
                          unsigned long flags, const void *data) {
    if ((fail_move && (flags & MS_MOVE)) || (fail_stage_mount && type && !strcmp(type, "tmpfs"))) {
        errno = EACCES; return -1;
    }
    return ::mount(source, target, type, flags, data);
}
/** Reject detach without touching the mounted files when explicitly requested by a failure case. */
static int observed_umount2(const char *path, int flags) {
    if (fail_detach) { errno = EBUSY; return -1; }
    return ::umount2(path, flags);
}
/** Fail the first source read only after the staging tmpfs has been created. */
static int observed_open(const char *path, int flags, mode_t mode = 0) {
    if (fail_source_open && fixture_area == path) { errno = EACCES; return -1; }
    return ::open(path, flags, mode);
}
/** Observe destructive operations against the real disposable filesystem. */
static int observed_unlink(const char *path) { ++unlink_calls; return ::unlink(path); }
/** Identify timestamp failures without replacing the production timestamp operation. */
static int observed_futimens(int fd, const timespec *times) {
    const int result = ::futimens(fd, times);
    if (result) fprintf(stderr, "futimens failed errno=%d\n", errno);
    return result;
}
/** Identify label failures without replacing the production label operation. */
static int observed_fsetxattr(int fd, const char *key, const void *value, size_t size, int flags) {
    const int result = ::fsetxattr(fd, key, value, size, flags);
    if (result) fprintf(stderr, "fsetxattr failed errno=%d\n", errno);
    return result;
}

#define NP_DEBUG_LOG(...) do {} while (0)
#define mount observed_mount
#define umount2 observed_umount2
#define open observed_open
#define unlink observed_unlink
#define futimens observed_futimens
#define fsetxattr observed_fsetxattr
#include "property-cleanup-under-test.inc"
#undef fsetxattr
#undef futimens
#undef unlink
#undef open
#undef umount2
#undef mount

/** Distinguish each fresh tmpfs from the containing scratch filesystem, without relying on mountinfo filters. */
static bool attached(const std::string &path) {
    struct stat info{};
    return !stat(path.c_str(), &info) && info.st_dev != scratch_device;
}
/** Test path existence without following an unexpected replacement symlink. */
static bool exists(const std::string &path) { struct stat info{}; return !lstat(path.c_str(), &info); }
/** Write bounded fixture bytes and make the source read-only as the production transaction requires. */
static void put_file(const std::string &path, const std::string &bytes) {
    const int fd = ::open(path.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0 || ::write(fd, bytes.data(), bytes.size()) != static_cast<ssize_t>(bytes.size()) || fchmod(fd, 0444)) {
        perror("fixture file"); exit(20);
    }
    close(fd);
}
/** Own only this case's paths; teardown never enumerates or touches production directories. */
struct Case {
    std::string target, staging, original;
    ino_t original_inode;
    nativeprofile::Profile profile;
    SharedStatus status;
    /** Populate a synthetic source directory and reset the syscall fault switches. */
    Case(const std::string &root, const std::string &name) {
        fail_stage_mount = fail_move = fail_detach = fail_source_open = false; unlink_calls = 0;
        target = fixture_target = root + "/source-" + name;
        fixture_prefix = root + "/stage-" + name + "-";
        staging = fixture_prefix + std::to_string(getpid()) + "_" + std::to_string(getpid());
        if (mkdir(target.c_str(), 0755)) { perror("fixture mkdir"); exit(21); }
        constexpr char label[] = "u:object_r:system_file:s0";
        if (setxattr(target.c_str(), "security.selinux", label, sizeof(label), 0)) { perror("fixture label"); exit(22); }
        area_fixture::Fixture area; area.add("ro.test.cleanup", "source"); original = area.bytes;
        fixture_area = target + "/area";
        put_file(fixture_area, original); put_file(target + "/properties_serial", "serial");
        struct stat info{}; if (stat(fixture_area.c_str(), &info)) exit(23); original_inode = info.st_ino;
        profile.properties = {{"ro.test.cleanup", "source"}};
    }
    /** Execute the complete extracted production transaction with its real setup and state transitions. */
    int run() {
        const std::map<std::string, std::vector<Edit>> edits = {{fixture_area, {{"ro.test.cleanup", "source"}}}};
        const int result = initialize_properties(NamespaceRequest{}, profile, edits, &status);
        if (result != 2) printf("transaction_result=%d errno=%d\n", result, errno);
        return result;
    }
    /** Confirm rollback exposed the original inode and exact original bytes. */
    bool original_intact() const {
        struct stat info{};
        if (stat(fixture_area.c_str(), &info) || info.st_ino != original_inode) return false;
        const int fd = ::open(fixture_area.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return false;
        std::string bytes(original.size(), '\0'); const ssize_t count = ::read(fd, bytes.data(), bytes.size());
        close(fd); return count == static_cast<ssize_t>(bytes.size()) && bytes == original;
    }
    /** Detach only mounts on this case's exact paths, then remove the known fixture files. */
    ~Case() {
        if (attached(staging)) ::umount2(staging.c_str(), MNT_DETACH);
        if (attached(target)) ::umount2(target.c_str(), MNT_DETACH);
        ::rmdir(staging.c_str());
        ::unlink((target + "/area").c_str()); ::unlink((target + "/properties_serial").c_str());
        ::rmdir(target.c_str());
    }
};

/** Verify success, rollback and collisions on scratch mounts, optionally using the installed worker domain. */
int main(int argc, char **argv) {
    setbuf(stdout, nullptr);
    if (argc != 2 || (strcmp(argv[1], "root") && strcmp(argv[1], "worker"))) return 29;
    if (getuid() || unshare(CLONE_NEWNS) || ::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) {
        perror("private namespace precondition"); return 24;
    }
    char directory[] = "/dev/na-property-cleanup-test-XXXXXX";
    if (!mkdtemp(directory) || ::mount("tmpfs", directory, "tmpfs", 0, "mode=0700")) {
        perror("scratch filesystem"); return 25;
    }
    struct stat info{}; if (stat(directory, &info)) return 26; scratch_device = info.st_dev;
    printf("scratch_directory=%s\n", directory);
    if (!strcmp(argv[1], "worker")) {
        constexpr char context[] = "u:r:nativeprofile_mount:s0";
        const int fd = ::open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
        const bool changed = fd >= 0 && ::write(fd, context, sizeof(context) - 1) == sizeof(context) - 1;
        if (fd >= 0) close(fd);
        if (!changed) { perror("worker domain transition"); return 30; }
        char actual[128]{};
        const int current = ::open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
        const ssize_t count = current < 0 ? -1 : ::read(current, actual, sizeof(actual) - 1);
        if (current >= 0) close(current);
        if (count < static_cast<ssize_t>(sizeof(context) - 1) || memcmp(actual, context, sizeof(context) - 1)) {
            fprintf(stderr, "worker context verification count=%zd errno=%d\n", count, errno); return 31;
        }
    }
    printf("cleanup_test_domain=%s\n", argv[1]);
    int failures = 0, checks = 0;
    const auto check = [&](bool ok, const char *name) {
        printf("%s %s\n", ok ? "PASS" : "FAIL", name); ++checks; failures += !ok;
    };
    {
        Case test(directory, "commit");
        check(test.run() == 2, "verified transaction commits");
        check(!exists(test.staging), "commit removes the empty staging mountpoint");
        check(attached(test.target) && exists(test.target + "/area"), "commit preserves the active target mount and its files");
        ::umount2(test.target.c_str(), MNT_DETACH);
        check(test.original_intact(), "commit never modifies the original files");
    }
    {
        Case test(directory, "read-failure"); fail_source_open = true;
        check(test.run() == -53 && !exists(test.staging) && !attached(test.target) && test.original_intact(),
              "failure after tmpfs creation releases staging mount and directory");
    }
    {
        Case test(directory, "move-failure"); fail_move = true;
        check(test.run() == -63 && !exists(test.staging) && !attached(test.target) && test.original_intact(),
              "move failure releases the populated staging tmpfs");
    }
    {
        Case test(directory, "rejected"); test.status.property_verified = -1;
        check(test.run() == -60 && !exists(test.staging) && !attached(test.target) && test.original_intact(),
              "verification rejection restores the original view and removes staging");
    }
    {
        Case test(directory, "collision"); if (mkdir(test.staging.c_str(), 0700)) return 27;
        check(test.run() == -51 && exists(test.staging) && test.original_intact(),
              "mkdir collision preserves the pre-existing directory");
    }
    {
        Case test(directory, "mount-failure"); fail_stage_mount = true;
        check(test.run() == -51 && !exists(test.staging) && test.original_intact(),
              "tmpfs mount failure removes only the newly created directory");
    }
    {
        Case test(directory, "stage-busy"); fail_move = fail_detach = true;
        check(test.run() == -63 && attached(test.staging) && exists(test.staging + "/area") && !unlink_calls,
              "failed staging detach leaves mounted files intact");
    }
    {
        Case test(directory, "target-busy"); test.status.property_verified = -1; fail_detach = true;
        check(test.run() == -65 && attached(test.target) && exists(test.target + "/area") && !unlink_calls,
              "failed target detach leaves mounted files intact");
    }
    {
        Case test(directory, "repeated"); bool clean = true;
        for (int iteration = 0; iteration < 32; ++iteration) {
            const int result = test.run();
            clean = clean && result == 2 && !exists(test.staging) && attached(test.target);
            if (attached(test.target)) ::umount2(test.target.c_str(), MNT_DETACH);
            if (!clean) break;
        }
        check(clean && test.original_intact(), "32 consecutive commits do not accumulate staging directories");
    }
    if (::umount2(directory, MNT_DETACH) || ::rmdir(directory)) { perror("scratch cleanup"); return 28; }
    printf("property_cleanup checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
