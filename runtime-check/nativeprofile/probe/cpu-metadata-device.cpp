#include <cstdio>
#include <cstring>
#include <string>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cctype>
#include <cstdlib>
#include <sched.h>

/** Hold a regular-file alias in an isolated mount namespace; LKM kstat does not follow final symlinks. */
class InodeAlias {
    std::string directory_, path_;
    bool mounted_ = false;
public:
    /** Bind only a pinned test descriptor, validating that a no-follow lookup reaches its real inode. */
    bool create(int fd) {
        if (unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return false;
        char directory[] = "/data/local/tmp/na-cpu-meta-XXXXXX";
        if (!mkdtemp(directory)) return false;
        directory_ = directory;
        path_ = directory_ + "/inode";
        int target = open(path_.c_str(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
        if (target < 0) return false;
        close(target);
        const auto source = "/proc/self/fd/" + std::to_string(fd);
        if (mount(source.c_str(), path_.c_str(), nullptr, MS_BIND, nullptr)) return false;
        mounted_ = true;
        struct stat original{}, link{}, alias{};
        if (fstat(fd, &original) || lstat(source.c_str(), &link) || lstat(path_.c_str(), &alias)) return false;
        const bool matches = S_ISREG(alias.st_mode) && original.st_ino == alias.st_ino && original.st_dev == alias.st_dev;
        printf("inode_alias_match=%d fd_ino=%llu fd_dev=%llu symlink_ino=%llu symlink_dev=%llu alias_ino=%llu alias_dev=%llu\n",
            matches, static_cast<unsigned long long>(original.st_ino), static_cast<unsigned long long>(original.st_dev),
            static_cast<unsigned long long>(link.st_ino), static_cast<unsigned long long>(link.st_dev),
            static_cast<unsigned long long>(alias.st_ino), static_cast<unsigned long long>(alias.st_dev));
        return matches;
    }
    /** Return the test-owned path used for exact rule deletion. */
    const std::string &path() const { return path_; }
    /** Release the private mount only after its rule has been removed by the caller. */
    ~InodeAlias() {
        if (mounted_ && umount2(path_.c_str(), MNT_DETACH)) {
            printf("private_alias_unmount_failed errno=%d path=%s\n", errno, path_.c_str());
            return;
        }
        if (!path_.empty()) unlink(path_.c_str());
        if (!directory_.empty()) rmdir(directory_.c_str());
    }
};

/** Accept only literal numeric process/FD arguments, with no shell or arbitrary-path interpretation. */
bool digits(const char *value) {
    if (!value || !*value || strlen(value) > 10) return false;
    for (const char *at = value; *at; ++at) if (!std::isdigit(static_cast<unsigned char>(*at))) return false;
    return true;
}

/** Modify only this probe's exact temporary rule using the LKM's reversible per-path interface. */
bool command(const std::string &text) {
    int fd = open("/proc/susfs_kstat", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const auto count = write(fd, text.data(), text.size());
    const int error = errno; close(fd); errno = error;
    return count == static_cast<ssize_t>(text.size());
}

/** Read the rule table only to confirm this probe's own path was actually removed. */
bool removed(const std::string &path) {
    int fd = open("/proc/susfs_kstat", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    std::string text; char buffer[4096]; ssize_t n;
    while ((n = read(fd, buffer, sizeof(buffer))) > 0 && text.size() < 65536) text.append(buffer, n);
    close(fd);
    return n == 0 && text.find(path) == std::string::npos;
}

/** Check native fstat and CPU-like content under an application UID; this is not an ART/Zygisk acceptance test. */
bool app_read(int fd, long long expected) {
    const pid_t child = fork();
    if (child == 0) {
        if (setresgid(10409, 10409, 10409) || setresuid(10409, 10409, 10409)) _exit(2);
        struct stat value{}; char contents[3235];
        const bool ok = fstat(fd, &value) == 0 && value.st_size == expected &&
            pread(fd, contents, sizeof(contents), 0) == sizeof(contents) &&
            std::string(contents, sizeof(contents)) == std::string(3235, 'x');
        printf("app_uid=%d size=%lld expected=%lld content_ok=%d\n", getuid(), static_cast<long long>(value.st_size), expected, ok);
        fflush(stdout); _exit(ok ? 0 : 1);
    }
    int status = 0;
    return child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/** Temporarily exercise only the detector's sealed CPU memfd, pinned under a new probe-owned alias for automatic rollback. */
int observe_detector(const char *pid, const char *descriptor) {
    if (!digits(pid) || !digits(descriptor)) return 5;
    const auto base = std::string("/proc/") + pid;
    char name[256]{};
    int command_line = open((base + "/cmdline").c_str(), O_RDONLY | O_CLOEXEC);
    if (command_line < 0) return 5;
    const auto count = read(command_line, name, sizeof(name) - 1); close(command_line);
    if (count <= 0 || strcmp(name, "com.liuzh.deviceinfo")) return 5;
    const auto target = base + "/fd/" + descriptor;
    char link[256]{};
    if (readlink(target.c_str(), link, sizeof(link) - 1) <= 0 || strcmp(link, "/memfd:nativeprofile-cpu (deleted)")) return 5;
    const int fd = open(target.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 5;
    const int seals = fcntl(fd, F_GET_SEALS);
    struct stat before{};
    if (seals < 0 || (seals & F_SEAL_WRITE) == 0 || fstat(fd, &before) || before.st_size <= 0 || before.st_size > 65536) { close(fd); return 5; }
    InodeAlias alias;
    if (!alias.create(fd)) { printf("alias_failed errno=%d\n", errno); close(fd); return 5; }
    const auto path = alias.path();
    if (!removed(path)) { close(fd); return 5; }
    const bool added = command("add_sus_kstat_statically " + path + " default default default 0 default default default default default default default default\n");
    printf("detector_probe_ready=%d seconds=40 original_size=%lld rule=%s errno=%d\n", added,
        static_cast<long long>(before.st_size), path.c_str(), errno);
    if (added) sleep(40);
    bool cleaned = false;
    for (int attempt = 0; attempt < 3 && !cleaned; ++attempt) cleaned = command("del " + path + "\n") && removed(path);
    printf("detector_probe_cleanup=%d\n", cleaned);
    if (!cleaned) { printf("cleanup_failed_holding_inode pid=%d\n", getpid()); for (;;) pause(); }
    close(fd);
    return added ? 0 : 1;
}

/** Verify size-only kstat correction and deletion on a disposable sealed memfd, leaving installed modules untouched. */
int main(int argc, char **argv) {
    setbuf(stdout, nullptr);
    if (geteuid() != 0 || access("/sys/module/susfs_guard_lkm", F_OK)) return 2;
    if (argc == 3) return observe_detector(argv[1], argv[2]);
    if (argc != 1) return 2;
    int fd = syscall(SYS_memfd_create, "na-metadata-probe", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    const std::string bytes(3235, 'x');
    if (fd < 0 || write(fd, bytes.data(), bytes.size()) != static_cast<ssize_t>(bytes.size()) ||
        fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL)) return 3;
    InodeAlias alias;
    if (!alias.create(fd)) { printf("alias_failed errno=%d\n", errno); close(fd); return 4; }
    const std::string path = alias.path();
    if (!removed(path) || !app_read(fd, 3235)) { close(fd); return 4; }
    const bool added = command("add_sus_kstat_statically " + path + " default default default 0 default default default default default default default default\n");
    printf("add=%d errno=%d\n", added, errno);
    const bool corrected = added && app_read(fd, 0);
    struct stat root{};
    const bool root_unchanged = fstat(fd, &root) == 0 && root.st_size == 3235;
    bool cleaned = false;
    for (int attempt = 0; attempt < 3 && !cleaned; ++attempt) cleaned = command("del " + path + "\n") && removed(path);
    printf("corrected=%d root_unchanged=%d cleanup=%d\n", corrected, root_unchanged, cleaned);
    // Do not release/reuse an inode while an unremoved test rule still references it.
    if (!cleaned) { printf("cleanup_failed_holding_inode pid=%d\n", getpid()); for (;;) pause(); }
    const bool restored = app_read(fd, 3235);
    close(fd);
    return corrected && root_unchanged && restored ? 0 : 1;
}
