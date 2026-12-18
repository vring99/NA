#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <sched.h>
#include <string>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/** Remove only this probe's empty alias after its private bind mount is detached. */
struct ScratchAlias {
    std::string directory, path;
    bool mounted = false;
    ~ScratchAlias() {
        if (mounted && umount2(path.c_str(), MNT_DETACH)) return;
        if (!path.empty()) unlink(path.c_str());
        if (!directory.empty()) rmdir(directory.c_str());
    }
};

/** Test a no-follow temporary mount on an FD link in a disposable namespace, without SUSFS rule changes. */
int main() {
    setbuf(stdout, nullptr);
    if (geteuid() || unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return 2;
    ScratchAlias scratch;
    char directory[] = "/data/local/tmp/na-alias-test-XXXXXX";
    if (!mkdtemp(directory)) return 5;
    scratch.directory = directory;
    scratch.path = scratch.directory;
    if (mount("tmpfs", scratch.path.c_str(), "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=0700")) return 5;
    scratch.mounted = true;
    const std::string backing = scratch.directory + "/cpuinfo";
    int fd = open(backing.c_str(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    const std::string data(3235, 'x');
    if (fd < 0 || write(fd, data.data(), data.size()) != static_cast<ssize_t>(data.size())) return 3;
    const std::string alias = "/proc/" + std::to_string(getpid()) + "/fd/" + std::to_string(fd);
    struct stat original{}, before{}, after{}, restored{};
    if (fstat(fd, &original) || lstat(alias.c_str(), &before) || !S_ISLNK(before.st_mode)) return 4;
    int tree = syscall(SYS_open_tree, AT_FDCWD, backing.c_str(), 1U | O_CLOEXEC);
    if (tree < 0) { printf("open_tree_error=%d\n", errno); return 5; }
    int moved = syscall(SYS_move_mount, tree, "", AT_FDCWD, alias.c_str(), 0x4U);
    const int error = errno;
    close(tree);
    if (moved) { printf("move_mount_error=%d\n", error); return 6; }
    const bool same = !lstat(alias.c_str(), &after) && S_ISREG(after.st_mode) && after.st_ino == original.st_ino && after.st_dev == original.st_dev;
    printf("regular_alias=%d before_ino=%llu after_ino=%llu real_ino=%llu size=%lld\n", same,
        static_cast<unsigned long long>(before.st_ino), static_cast<unsigned long long>(after.st_ino),
        static_cast<unsigned long long>(original.st_ino), static_cast<long long>(after.st_size));
    int detached = umount2(alias.c_str(), MNT_DETACH | UMOUNT_NOFOLLOW);
    const bool link_restored = !detached && !lstat(alias.c_str(), &restored) && S_ISLNK(restored.st_mode) && restored.st_ino == before.st_ino;
    std::string actual(data.size(), '\0');
    const bool intact = pread(fd, actual.data(), actual.size(), 0) == static_cast<ssize_t>(data.size()) && actual == data;
    printf("alias_restored=%d content_intact=%d detach_errno=%d\n", link_restored, intact, detached ? errno : 0);
    close(fd);
    return same && link_restored && intact ? 0 : 7;
}
