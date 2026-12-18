#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sched.h>
#include <string>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t stop_requested;
struct Result { int ready, error, restored; };

/** Request normal cleanup when the root controller disappears or the experiment is interrupted. */
static void stop_probe(int) { stop_requested = 1; }

/** Read matching real/effective/filesystem app credentials before selecting a UID-specific experimental node. */
static unsigned int app_uid(pid_t target) {
    const auto path = "/proc/" + std::to_string(target) + "/status";
    FILE *file = fopen(path.c_str(), "re");
    if (!file) return 0;
    char line[256];
    unsigned int real = 0, effective = 0, saved = 0, filesystem = 0;
    while (fgets(line, sizeof(line), file))
        if (sscanf(line, "Uid: %u %u %u %u", &real, &effective, &saved, &filesystem) == 4) break;
    fclose(file);
    return real >= 10000 && real == effective && real == saved && real == filesystem ? real : 0;
}

/** Refuse shared namespaces, including zygote/system namespaces and unrelated application processes. */
static bool exclusive(pid_t target, ino_t inode) {
    DIR *directory = opendir("/proc");
    if (!directory) return false;
    bool safe = true;
    while (const auto *entry = readdir(directory)) {
        char *end = nullptr;
        const long candidate = strtol(entry->d_name, &end, 10);
        if (!end || *end || candidate <= 0 || candidate == target) continue;
        const auto path = "/proc/" + std::to_string(candidate) + "/ns/mnt";
        struct stat st{};
        if (!stat(path.c_str(), &st) && st.st_ino == inode) { safe = false; break; }
    }
    closedir(directory);
    return safe;
}

/** Use the installed SUSFS ABI without modifying any mount, keeping exact aliases for rollback. */
static bool redirect_cpu(const std::string &target, const std::string &source) {
    struct Request { char target[256], source[256]; int scheme, error; } request{};
    if (target.size() >= sizeof(request.target) || source.size() >= sizeof(request.source)) return false;
    memcpy(request.target, target.c_str(), target.size() + 1);
    memcpy(request.source, source.c_str(), source.size() + 1);
    request.scheme = 3;
    request.error = 126;
    syscall(SYS_reboot, 0xDEADBEEFUL, 0xFAFAFAFAUL, 0x555c0UL, &request);
    return request.error == 0;
}

/** Temporarily retarget only the detector's existing rule; retain both inodes until reboot because delete is unsupported. */
static int redirect_experiment(int namespace_fd, pid_t target, int original_fd,
                               const std::string &source_node, Result *result) {
    signal(SIGTERM, stop_probe);
    signal(SIGHUP, stop_probe);
    signal(SIGINT, stop_probe);
    if (setns(namespace_fd, CLONE_NEWNS)) return 2;
    const auto base = "/proc/" + std::to_string(target);
    const auto cpu = base + "/root/proc/cpuinfo";
    const auto source = base + "/root/proc/" + source_node;
    const auto original = base + "/fd/" + std::to_string(original_fd);
    int target_pin = open(cpu.c_str(), O_PATH | O_CLOEXEC);
    int source_pin = open(source.c_str(), O_PATH | O_CLOEXEC);
    int original_pin = open(original.c_str(), O_RDONLY | O_CLOEXEC);
    struct stat from{}, to{};
    if (target_pin < 0 || source_pin < 0 || original_pin < 0 || fstat(original_pin, &from) ||
        !S_ISREG(from.st_mode) || from.st_size < 128 || from.st_size > 65536 ||
        fstat(target_pin, &to) || from.st_dev == to.st_dev) return 3;
    if (!redirect_cpu(cpu, source)) return 4;
    __atomic_store_n(&result->ready, 1, __ATOMIC_RELEASE);
    for (int elapsed = 0; elapsed < 90 && !stop_requested; ++elapsed) sleep(1);
    result->restored = redirect_cpu(cpu, original);
    __atomic_store_n(&result->ready, 2, __ATOMIC_RELEASE);
    // Preserve rule key lifetimes even after restoration; this test explicitly requires a reboot for cleanup.
    for (;;) pause();
}

/** Bind only the public fixture in the detector's private namespace and automatically undo it within 60 seconds. */
static int exercise(int namespace_fd, Result *result) {
    signal(SIGTERM, stop_probe);
    signal(SIGHUP, stop_probe);
    signal(SIGINT, stop_probe);
    const pid_t parent = getppid();
    if (prctl(PR_SET_PDEATHSIG, SIGTERM) || getppid() != parent || parent == 1 ||
        setns(namespace_fd, CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_PRIVATE | MS_REC, nullptr)) return 2;
    const int attr = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
    constexpr char domain[] = "u:r:nativeprofile_mount:s0";
    const bool changed = attr >= 0 && write(attr, domain, sizeof(domain) - 1) == sizeof(domain) - 1;
    if (attr >= 0) close(attr);
    if (!changed) return 3;
    if (mount("/proc/cpuinfo_na_probe", "/proc/cpuinfo", nullptr, MS_BIND, nullptr)) {
        result->error = errno;
        return 4;
    }
    __atomic_store_n(&result->ready, 1, __ATOMIC_RELEASE);
    for (int elapsed = 0; elapsed < 60 && !stop_requested; ++elapsed) sleep(1);
    result->restored = umount2("/proc/cpuinfo", MNT_DETACH) == 0;
    if (!result->restored) result->error = errno;
    return result->restored ? 0 : 5;
}

/** Target only the test APK; redirect mode restores its route but requires reboot to clear pinned SUSFS records. */
int main(int argc, char **argv) {
    setbuf(stdout, nullptr);
    const bool redirected = (argc == 4 || argc == 5) && !strcmp(argv[2], "--redirect");
    if (geteuid() || (argc != 2 && !redirected)) return 2;
    char *end = nullptr;
    const long number = strtol(argv[1], &end, 10);
    if (!end || *end || number <= 1 || number > 2147483647) return 2;
    long original_fd = -1;
    if (redirected) {
        original_fd = strtol(argv[3], &end, 10);
        if (!end || *end || original_fd < 0 || original_fd > 1048575) return 2;
    }
    const auto base = "/proc/" + std::to_string(number);
    char name[256]{};
    int fd = open((base + "/cmdline").c_str(), O_RDONLY | O_CLOEXEC);
    const ssize_t length = fd >= 0 ? read(fd, name, sizeof(name) - 1) : -1;
    if (fd >= 0) close(fd);
    if (length <= 0 || strcmp(name, "com.liuzh.deviceinfo")) return 3;
    std::string source_node = "cpuinfo_na_probe";
    if (argc == 5) {
        const auto uid = app_uid(number);
        source_node = "cpuinfo_na_channel_" + std::to_string(uid);
        if (!uid || source_node != argv[4]) return 3;
    }
    fd = open((base + "/ns/mnt").c_str(), O_RDONLY | O_CLOEXEC);
    struct stat target{}, original{};
    if (fd < 0 || fstat(fd, &target) || stat("/proc/self/ns/mnt", &original) ||
        target.st_ino == original.st_ino || !exclusive(number, target.st_ino)) return 4;
    auto *result = static_cast<Result *>(mmap(nullptr, sizeof(Result), PROT_READ | PROT_WRITE,
                                            MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (result == MAP_FAILED) return 5;
    const pid_t child = fork();
    if (!child) _exit(redirected ? redirect_experiment(fd, number, original_fd, source_node, result) : exercise(fd, result));
    close(fd);
    if (child < 0) return 6;
    int status = 0;
    for (int attempt = 0; attempt < 500; ++attempt) {
        if (__atomic_load_n(&result->ready, __ATOMIC_ACQUIRE)) break;
        if (waitpid(child, &status, WNOHANG) == child) {
            printf("fixture_bind_failed result=%d errno=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1, result->error);
            return 7;
        }
        usleep(10000);
    }
    if (!result->ready) { kill(child, SIGTERM); waitpid(child, &status, 0); return 8; }
    printf("fixture_ready pid=%ld duration_seconds=%d namespace=%lu mode=%s\n", number,
           redirected ? 90 : 60, (unsigned long)target.st_ino, redirected ? "redirect" : "bind");
    if (redirected) {
        while (__atomic_load_n(&result->ready, __ATOMIC_ACQUIRE) != 2) sleep(1);
        printf("redirect_restored=%d hold_pid=%d cleanup=REBOOT_REQUIRED\n", result->restored, child);
        return result->restored ? 0 : 10;
    }
    const auto waited = waitpid(child, &status, 0);
    printf("fixture_cleanup restored=%d errno=%d\n", result->restored, result->error);
    return waited == child && WIFEXITED(status) && !WEXITSTATUS(status) && result->restored ? 0 : 9;
}
