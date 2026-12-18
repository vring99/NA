#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <unistd.h>

/** Read all immutable CPU bytes without relying on stat size, which is intentionally procfs zero. */
static std::string bytes(int fd) {
    std::string result;
    char buffer[4096];
    ssize_t count;
    while ((count = read(fd, buffer, sizeof(buffer))) > 0 && result.size() <= 65536) result.append(buffer, count);
    return count < 0 || result.size() > 65536 ? std::string() : result;
}

/** Stress native proc callbacks as the configured UID, with complete payload and metadata checks on every read. */
static int reader(uid_t uid, const std::string &expected) {
    if (setresgid(uid, uid, uid) || setresuid(uid, uid, uid)) return 2;
    for (int attempt = 0; attempt < 100; ++attempt) {
        const int fd = open("/proc/cpuinfo_na_probe", O_RDONLY | O_CLOEXEC);
        struct stat st{};
        struct statfs fs{};
        const bool pass = fd >= 0 && !fstat(fd, &st) && !fstatfs(fd, &fs) && st.st_size == 0 &&
                          fs.f_type == 0x9fa0 && bytes(fd) == expected && lseek(fd, 0, SEEK_SET) == 0 && bytes(fd) == expected;
        if (fd >= 0) close(fd);
        if (!pass) return 3;
    }
    return 0;
}

/** Verify eight concurrent readers and denial after passing an already-open descriptor to an unrelated UID. */
int main(int argc, char **argv) {
    setbuf(stdout, nullptr);
    if (argc != 3 || geteuid()) return 2;
    char *end = nullptr;
    const long uid = strtol(argv[2], &end, 10);
    if (!end || *end || uid < 10000 || uid > 2000000000) return 2;
    const int source = open(argv[1], O_RDONLY | O_CLOEXEC);
    if (source < 0) return 3;
    const auto expected = bytes(source);
    close(source);
    if (expected.size() < 128) return 3;
    pid_t children[8]{};
    for (auto &pid : children) {
        pid = fork();
        if (!pid) _exit(reader(uid, expected));
    }
    int passed = 0;
    for (const auto pid : children) {
        int status = 0;
        if (pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status)) ++passed;
    }
    printf("concurrent_readers=%d/8 reads=1600\n", passed);
    const int held = open("/proc/cpuinfo_na_probe", O_RDONLY | O_CLOEXEC);
    if (held < 0) return 4;
    char first;
    if (read(held, &first, 1) != 1 || first != expected[0]) return 4;
    const pid_t child = fork();
    if (!child) {
        if (setresgid(10000, 10000, 10000) || setresuid(10000, 10000, 10000)) _exit(2);
        char buffer[8];
        const auto count = read(held, buffer, sizeof(buffer));
        _exit(count == -1 && errno == EACCES ? 0 : 1);
    }
    close(held);
    int status = 0;
    const bool denied = child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status);
    printf("passed_fd_denied=%d\n", denied);
    return passed == 8 && denied ? 0 : 5;
}
