#include "../namespace_verifier_protocol.h"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <string>
#include <dirent.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "namespace-scan-process.inc"
#include "namespace-scan-baseline.inc"

/** Measure real elapsed time without modifying any clock or target. */
static uint64_t now_us() {
    timespec value{};
    clock_gettime(CLOCK_MONOTONIC, &value);
    return static_cast<uint64_t>(value.tv_sec) * 1000000ULL + value.tv_nsec / 1000;
}

/** Reopen the device for each request, matching the eventual production caller rather than caching a verdict. */
static bool kernel_check(na_namespace_request request, int &error) {
    int fd = open(NA_NAMESPACE_DEVICE, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) { error = errno; return false; }
    int result = ioctl(fd, NA_NAMESPACE_CHECK, &request);
    error = result ? errno : 0;
    close(fd);
    return !result && request.exclusive == 1;
}

/** Compare the actual installed-source scan and read-only kernel verdict; only the probe's CPU affinity changes. */
int main(int argc, char **argv) {
    if (argc != 4 || geteuid() != 0) return 64;
    const int pid = atoi(argv[1]), count = atoi(argv[2]), cpu = atoi(argv[3]);
    if (pid <= 0 || count < 1 || count > 50 || cpu < 0 || cpu >= CPU_SETSIZE) return 64;
    cpu_set_t affinity;
    CPU_ZERO(&affinity); CPU_SET(cpu, &affinity);
    if (sched_setaffinity(0, sizeof(affinity), &affinity)) return 65;
    auto package = process_package(pid);
    const auto start = process_start_time(pid);
    const int uid = process_uid(pid);
    const auto path = "/proc/" + std::to_string(pid) + "/ns/mnt";
    int ns = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    struct stat info{};
    if (ns < 0 || fstat(ns, &info) || package.empty() || !start || uid < 10000) return 66;
    na_namespace_request request{NA_NAMESPACE_VERSION, pid, static_cast<uint32_t>(uid), ns, start, info.st_ino, 0, 0};
    for (int index = 0; index < count; ++index) {
        bool verdict[2]{};
        uint64_t elapsed[2]{};
        int error = 0;
        for (int position = 0; position < 2; ++position) {
            const int mode = (index + position) % 2;
            const auto begin = now_us();
            verdict[mode] = mode == 0 ? namespace_is_exclusive_baseline(info.st_ino, pid, package) : kernel_check(request, error);
            elapsed[mode] = now_us() - begin;
        }
        printf("sample=%d cpu=%d scan_us=%llu kernel_us=%llu scan_exclusive=%d kernel_exclusive=%d errno=%d\n",
               index, sched_getcpu(), (unsigned long long)elapsed[0], (unsigned long long)elapsed[1], verdict[0], verdict[1], error);
        if (error || (verdict[1] && !verdict[0]) || process_start_time(pid) != start) return 67;
    }
    close(ns);
    return 0;
}
