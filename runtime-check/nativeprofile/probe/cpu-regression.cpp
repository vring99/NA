#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <sched.h>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "runtime/cpu-sysfs-view.hpp"
#include "runtime/mount-isolation.hpp"

/** Read a diagnostic file without changing the original CPU or application configuration. */
static std::string read_text(const char *path) {
    std::ifstream input(path);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

/** Measure only this root probe's real monotonic clock, independently of application metadata. */
static uint64_t clock_us() {
    struct timespec now{};
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &now)) return 0;
    return uint64_t(now.tv_sec) * 1000000 + uint64_t(now.tv_nsec) / 1000;
}

/** Count actual CPU-root and descendant mountpoints by their mountinfo field. */
static size_t cpu_mounts() {
    std::ifstream input("/proc/self/mountinfo");
    std::string line, word;
    size_t count = 0;
    while (std::getline(input, line)) {
        std::istringstream fields(line);
        for (int field = 0; field < 5; ++field) if (!(fields >> word)) return SIZE_MAX;
        if (word == "/sys/devices/system/cpu" || word.rfind("/sys/devices/system/cpu/", 0) == 0) ++count;
    }
    return count;
}

/** Exercise the real CPU tree in a fresh namespace; the control omits only the new in-memory CPU extension. */
static int sample(const nlohmann::ordered_json &config, const char *package, bool extension, int iteration) {
    struct stat before{}, after{};
    if (stat("/proc/self/ns/mnt", &before) || unshare(CLONE_NEWNS) ||
        stat("/proc/self/ns/mnt", &after) || before.st_ino == after.st_ino) return 10;
    auto document = config;
    if (!extension) {
        for (auto profile = document["profiles"].begin(); profile != document["profiles"].end(); ++profile)
            profile->erase("cpu_sysfs");
    }
    const auto encoded = document.dump();
    uint64_t parse_total = 0;
    nativeprofile::Profile profile;
    constexpr int parse_iterations = 30;
    for (int index = 0; index < parse_iterations; ++index) {
        const auto start = clock_us();
        profile = nativeprofile::select_profile(encoded, package, 0, "17");
        parse_total += clock_us() - start;
        if (!profile.matched) return 11;
    }
    const auto original = read_text("/sys/devices/system/cpu/cpu7/cpufreq/cpuinfo_max_freq");
    const auto mounts_before = cpu_mounts();
    if (original.empty() || mounts_before == SIZE_MAX) return 12;
    uint64_t isolate_us = 0, begin_us = 0, build_us = 0, publish_us = 0, cleanup_us = 0;
    size_t published = mounts_before;
    if (extension) {
        if (profile.cpu_sysfs.empty()) return 13;
        auto start = clock_us();
        if (!nativeprofile::mount_isolation::privatize_cpu_parents()) return 14;
        isolate_us = clock_us() - start;
        start = clock_us();
        {
            nativeprofile::CpuSysfsView tree(profile, getpid());
            if (!tree.begin()) return 15;
            begin_us = clock_us() - start;
            start = clock_us();
            if (!nativeprofile::build_cpu_sysfs_tree(profile.cpu_sysfs, tree)) return 16;
            build_us = clock_us() - start;
            start = clock_us();
            if (!tree.publish()) return 17;
            publish_us = clock_us() - start;
            published = cpu_mounts();
            // Do not accept the tree: destruction must restore this test namespace before it exits.
            start = clock_us();
        }
        cleanup_us = clock_us() - start;
    }
    const bool restored = cpu_mounts() == mounts_before &&
        read_text("/sys/devices/system/cpu/cpu7/cpufreq/cpuinfo_max_freq") == original;
    size_t readable = 0, denied = 0;
    for (const auto &node : profile.cpu_sysfs) node.readable ? ++readable : ++denied;
    printf("{\"case\":\"%s\",\"iteration\":%d,\"config_bytes\":%zu,\"parse_iterations\":%d,"
           "\"parse_total_us\":%llu,\"readable\":%zu,\"denied\":%zu,\"missing\":%zu,"
           "\"isolate_us\":%llu,\"begin_us\":%llu,\"build_us\":%llu,\"publish_us\":%llu,"
           "\"cleanup_us\":%llu,\"cpu_mounts_before\":%zu,\"cpu_mounts_published\":%zu,"
           "\"namespace_changed\":true,\"rollback_restored\":%s}\n",
           extension ? "cpu_sysfs" : "pre_extension_control", iteration, encoded.size(), parse_iterations,
           static_cast<unsigned long long>(parse_total), readable, denied, profile.cpu_sysfs_missing.size(),
           static_cast<unsigned long long>(isolate_us), static_cast<unsigned long long>(begin_us),
           static_cast<unsigned long long>(build_us), static_cast<unsigned long long>(publish_us),
           static_cast<unsigned long long>(cleanup_us), mounts_before, published, restored ? "true" : "false");
    return restored ? 0 : 18;
}

/** Compare the owning implementation and an in-memory control without changing any live app namespace. */
int main(int argc, char **argv) {
    if (argc == 2 && std::string(argv[1]) == "--describe") {
        puts("CPU source regression probe: real tree, fresh child namespaces, no detector changes, no config writes");
        return 0;
    }
    if (argc != 3 || getuid() != 0) return 2;
    auto payload = nlohmann::ordered_json::parse(read_text(argv[1]), nullptr, false);
    if (payload.is_discarded() || !payload.contains("config") || !payload["config"].is_object()) return 3;
    const auto &config = payload["config"];
    struct stat original_namespace{}, final_namespace{};
    struct statfs filesystem{};
    if (stat("/proc/self/ns/mnt", &original_namespace) ||
        statfs("/sys/devices/system/cpu", &filesystem) || filesystem.f_type != 0x62656572) return 4;
    const auto original_mounts = read_text("/proc/self/mountinfo");
    const auto original_cpu = read_text("/sys/devices/system/cpu/cpu7/cpufreq/cpuinfo_max_freq");
    for (int iteration = 0; iteration < 4; ++iteration) {
        for (int order = 0; order < 2; ++order) {
            fflush(nullptr);
            const pid_t child = fork();
            if (child < 0) return 5;
            if (!child) {
                const int result = sample(config, argv[2], (iteration + order) % 2 != 0, iteration);
                if (result) fprintf(stderr, "CPU regression sample failed phase=%d errno=%d\n", result, errno);
                fflush(nullptr);
                _exit(result);
            }
            int status = 0;
            if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 6;
        }
    }
    const bool namespace_preserved = !stat("/proc/self/ns/mnt", &final_namespace) &&
        original_namespace.st_ino == final_namespace.st_ino;
    const bool mounts_preserved = original_mounts == read_text("/proc/self/mountinfo");
    const bool cpu_preserved = original_cpu == read_text("/sys/devices/system/cpu/cpu7/cpufreq/cpuinfo_max_freq");
    printf("{\"parent_namespace_preserved\":%s,\"parent_mountinfo_preserved\":%s,\"original_cpu_preserved\":%s}\n",
           namespace_preserved ? "true" : "false", mounts_preserved ? "true" : "false", cpu_preserved ? "true" : "false");
    return namespace_preserved && mounts_preserved && cpu_preserved ? 0 : 7;
}
