#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

struct ReadResult { int open_error, read_error, count; };
struct WorkerResult { int transition_error, transition_count; ReadResult files[3]; };

/** Inspect one bounded metadata read, preserving open and read errors separately. */
ReadResult inspect(const char *path, char *out, size_t size) {
    ReadResult result{};
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { result.open_error = errno; result.count = -1; return result; }
    result.count = static_cast<int>(read(fd, out, size - 1));
    result.read_error = result.count < 0 ? errno : 0;
    if (result.count >= 0) out[result.count] = 0;
    close(fd);
    return result;
}

/** Check the module worker's access to the live self-owned detector, without changing any policy. */
int main(int argc, char **argv) {
    if (argc != 2 || geteuid() != 0) return 2;
    char *end = nullptr;
    const long pid = std::strtol(argv[1], &end, 10);
    if (!end || *end || pid <= 0 || pid > 2147483647) return 2;
    char path[128], bytes[4096]{};
    std::snprintf(path, sizeof(path), "/proc/%ld/cmdline", pid);
    const auto command = inspect(path, bytes, sizeof(bytes));
    if (command.open_error || command.read_error || std::strcmp(bytes, "io.nativeprofile.detector")) return 3;
    const char *suffixes[]{"stat", "status", "attr/current"};
    ReadResult before[3]{};
    for (size_t i = 0; i < 3; ++i) {
        std::snprintf(path, sizeof(path), "/proc/%ld/%s", pid, suffixes[i]);
        before[i] = inspect(path, bytes, sizeof(bytes));
    }
    auto *result = static_cast<WorkerResult *>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE,
                                                   MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (result == MAP_FAILED) return 4;
    std::memset(result, 0, 4096);
    const pid_t child = fork();
    if (child == 0) {
        constexpr char context[] = "u:r:nativeprofile_mount:s0";
        const int fd = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
        if (fd < 0) { result->transition_error = errno; _exit(5); }
        result->transition_count = static_cast<int>(write(fd, context, sizeof(context) - 1));
        result->transition_error = result->transition_count < 0 ? errno : 0;
        close(fd);
        for (size_t i = 0; i < 3; ++i) {
            std::snprintf(path, sizeof(path), "/proc/%ld/%s", pid, suffixes[i]);
            result->files[i] = inspect(path, bytes, sizeof(bytes));
        }
        _exit(0);
    }
    if (child < 0) { munmap(result, 4096); return 6; }
    int status = 0;
    while (waitpid(child, &status, 0) < 0) if (errno != EINTR) { munmap(result, 4096); return 7; }
    bool valid = WIFEXITED(status) && WEXITSTATUS(status) == 0 && !result->transition_error &&
        result->transition_count == static_cast<int>(std::strlen("u:r:nativeprofile_mount:s0"));
    std::printf("target_detector=%ld transition_count=%d transition_errno=%d policy_changes=0\n",
                pid, result->transition_count, result->transition_error);
    for (size_t i = 0; i < 3; ++i) {
        const auto &restricted = result->files[i];
        std::printf("metadata=%s before_open_errno=%d before_read_errno=%d before_bytes=%d worker_open_errno=%d worker_read_errno=%d worker_bytes=%d\n",
            suffixes[i], before[i].open_error, before[i].read_error, before[i].count,
            restricted.open_error, restricted.read_error, restricted.count);
        valid = valid && !restricted.open_error && !restricted.read_error && restricted.count > 0;
    }
    munmap(result, 4096);
    return valid ? 0 : 1;
}
