#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sched.h>
#include <time.h>
#include <unistd.h>
#include "namespace-scan-process.inc"
#include "namespace-scan-baseline.inc"
#include "namespace-scan-under-test.inc"

/** Read monotonic microseconds for comparative scans; this probe changes no process or mount state. */
static uint64_t now_us() {
    timespec value{};
    if (clock_gettime(CLOCK_MONOTONIC, &value)) return 0;
    return static_cast<uint64_t>(value.tv_sec) * 1000000ULL + value.tv_nsec / 1000;
}

/** Exclude scheduler wait from the measured scan's actual CPU consumption. */
static uint64_t cpu_us() {
    timespec value{};
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &value)) return 0;
    return static_cast<uint64_t>(value.tv_sec) * 1000000ULL + value.tv_nsec / 1000;
}

/** Check canonical namespace links against stat on stable link snapshots before trusting the fast prefilter. */
static bool audit_links() {
    DIR *directory = opendir("/proc");
    if (!directory) return false;
    size_t checked = 0, mismatches = 0, unavailable = 0;
    while (auto *entry = readdir(directory)) {
        if (entry->d_name[0] < '1' || entry->d_name[0] > '9') continue;
        char *end = nullptr;
        const auto pid = strtol(entry->d_name, &end, 10);
        if (!end || *end || pid > INT32_MAX) continue;
        char path[64], before[64], after[64], expected[64];
        snprintf(path, sizeof(path), "/proc/%ld/ns/mnt", pid);
        const auto first = readlink(path, before, sizeof(before));
        struct stat info{};
        if (first <= 0 || first >= sizeof(before) || stat(path, &info)) { ++unavailable; continue; }
        const auto second = readlink(path, after, sizeof(after));
        if (first != second || memcmp(before, after, first)) { ++unavailable; continue; }
        const int length = snprintf(expected, sizeof(expected), "mnt:[%llu]", (unsigned long long)info.st_ino);
        ++checked;
        if (length != first || memcmp(before, expected, first)) ++mismatches;
    }
    closedir(directory);
    printf("link_audit checked=%zu mismatches=%zu unavailable_or_changed=%zu\n", checked, mismatches, unavailable);
    return checked > 0 && mismatches == 0;
}

/** Compare old and new production scans on the same live target; alternate order to reduce warmup bias. */
int main(int argc, char **argv) {
    if ((argc != 3 && argc != 4) || geteuid() != 0) return 64;
    char *end = nullptr;
    const auto pid = strtol(argv[1], &end, 10);
    if (!end || *end || pid <= 0 || pid > INT32_MAX) return 64;
    const auto count = strtol(argv[2], &end, 10);
    if (!end || *end || count < 1 || count > 30) return 64;
    if (argc == 4) {
        const auto cpu = strtol(argv[3], &end, 10);
        if (!end || *end || cpu < 0 || cpu >= CPU_SETSIZE) return 64;
        cpu_set_t affinity;
        CPU_ZERO(&affinity);
        CPU_SET(cpu, &affinity);
        if (sched_setaffinity(0, sizeof(affinity), &affinity)) { perror("probe_affinity_unavailable"); return 69; }
        printf("probe_only_affinity_cpu=%ld\n", cpu);
    }
    const auto start = process_start_time(pid);
    const auto package = process_package(pid);
    struct stat target{};
    const auto ns = "/proc/" + std::to_string(pid) + "/ns/mnt";
    if (!start || package.empty() || stat(ns.c_str(), &target)) return 65;
    if (!audit_links()) return 66;
    puts("diagnostic=namespace-scan-link-prefilter-v1 mutation=none unit=microseconds");
    for (int index = 0; index < count; ++index) {
        uint64_t elapsed[2]{}, consumed[2]{};
        bool decision[2]{};
        for (int position = 0; position < 2; ++position) {
            const int mode = (position + index) % 2;
            const auto begin = now_us();
            const auto cpu_begin = cpu_us();
            decision[mode] = mode == 0 ? namespace_is_exclusive_baseline(target.st_ino, pid, package)
                                       : namespace_is_exclusive(target.st_ino, pid, package);
            elapsed[mode] = now_us() - begin;
            consumed[mode] = cpu_us() - cpu_begin;
        }
        if (process_start_time(pid) != start) return 67;
        printf("sample=%d baseline_us=%llu optimized_us=%llu baseline_cpu_us=%llu optimized_cpu_us=%llu cpu=%d same_decision=%d exclusive=%d\n", index,
               (unsigned long long)elapsed[0], (unsigned long long)elapsed[1],
               (unsigned long long)consumed[0], (unsigned long long)consumed[1], sched_getcpu(), decision[0] == decision[1], decision[1]);
        if (decision[0] != decision[1]) return 68;
    }
    return 0;
}
