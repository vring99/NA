// Read-only diagnostic: does not change properties, mounts, module state or another process.
#include "property_area.hpp"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <map>
#include <set>
#include <string>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/** Monotonic observation time, never an input to the application being observed. */
static uint64_t now_ms() {
    timespec stamp{};
    if (clock_gettime(CLOCK_MONOTONIC, &stamp)) return 0;
    return uint64_t(stamp.tv_sec) * 1000 + stamp.tv_nsec / 1000000;
}

/** Read only a bounded file; a partial/error read is not accepted as a complete snapshot. */
static bool read_bounded(const std::string &path, size_t limit, std::string &bytes) {
    bytes.clear();
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    char block[4096];
    for (;;) {
        const ssize_t size = read(fd, block, sizeof(block));
        if (size < 0 && errno == EINTR) continue;
        if (size < 0 || (size > 0 && bytes.size() + size > limit)) { close(fd); bytes.clear(); return false; }
        if (!size) break;
        bytes.append(block, size);
    }
    close(fd);
    return true;
}

/** Match the exact package, colon child, or Android's package-named app-zygote leader only. */
static bool target_name(const std::string &name, const std::string &package) {
    return name == package || name == package + "_zygote" ||
           (name.size() > package.size() && name.compare(0, package.size(), package) == 0 && name[package.size()] == ':');
}

/** Use proc start ticks to reject a PID reused while reading its property view. */
static std::string start_ticks(int pid) {
    std::string stat;
    if (!read_bounded("/proc/" + std::to_string(pid) + "/stat", 8192, stat)) return {};
    size_t cursor = stat.rfind(')');
    if (cursor == std::string::npos) return {};
    cursor += 2;
    for (int field = 3; field < 22; ++field) {
        cursor = stat.find(' ', cursor);
        if (cursor == std::string::npos) return {};
        ++cursor;
    }
    return stat.substr(cursor, stat.find(' ', cursor) - cursor);
}

/** Read only the model from a validated stable property area; never emit other properties. */
static std::string model_value(const std::string &area) {
    std::string first, second;
    if (!read_bounded(area, 1024 * 1024, first) || !read_bounded(area, 1024 * 1024, second)) return "unreadable";
    if (first != second) return "unstable";
    std::vector<nativeprofile::property_area::Entry> entries;
    if (!nativeprofile::property_area::inspect(first.data(), first.size(), entries)) return "invalid_area";
    for (const auto &entry : entries) {
        if (entry.name != "ro.product.model") continue;
        const uint32_t serial = nativeprofile::property_area::word(first.data(), entry.record);
        if (serial & (1U << 16)) return "long_value";
        const char *value = first.data() + entry.record + 4;
        std::string result(value, strnlen(value, 92));
        for (char &ch : result) if (ch < 32 || ch == '\t') ch = '?';
        return result;
    }
    return "missing";
}

/** Observe namespace metadata and model only; no ptrace, setns, writes, signals or target handles survive. */
static std::string observe(int pid, const std::string &name) {
    const auto base = "/proc/" + std::to_string(pid);
    const auto before = start_ticks(pid);
    if (before.empty()) return {};
    struct stat directory{}, area{};
    const auto props = base + "/root/dev/__properties__";
    const auto build = props + "/u:object_r:build_prop:s0";
    if (stat(props.c_str(), &directory) || stat(build.c_str(), &area)) return {};
    const auto model = model_value(build);
    std::string status;
    if (!read_bounded(base + "/status", 16384, status)) return {};
    int ppid = -1, uid = -1;
    const auto parent_at = status.find("PPid:\t"), uid_at = status.find("Uid:\t");
    if (parent_at != std::string::npos) ppid = atoi(status.c_str() + parent_at + 6);
    if (uid_at != std::string::npos) uid = atoi(status.c_str() + uid_at + 5);
    if (start_ticks(pid) != before) return {};
    char metadata[256];
    snprintf(metadata, sizeof(metadata), "pid=%d ppid=%d uid=%d ticks=%s dir_dev=%llu dir_ino=%llu area_dev=%llu area_ino=%llu",
             pid, ppid, uid, before.c_str(), (unsigned long long)directory.st_dev,
             (unsigned long long)directory.st_ino, (unsigned long long)area.st_dev, (unsigned long long)area.st_ino);
    return std::string(metadata) + " model=" + model + " name=" + name;
}

/** Verify the observer cannot confuse a similarly named app with the selected package. */
static bool self_test() {
    const std::string package = "com.example.app";
    return target_name(package, package) && target_name(package + ":worker", package) &&
           target_name(package + "_zygote", package) && !target_name(package + "2", package) &&
           !target_name(package + ".other", package) && !target_name(package + "_zygote2", package) &&
           !target_name("", package);
}

/** Bounded observer; its output is coverage evidence, not a measurement of target startup performance. */
int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--self-test")) {
        const bool ok = self_test();
        puts(ok ? "coverage_observer_self_test=pass" : "coverage_observer_self_test=fail");
        return ok ? 0 : 1;
    }
    if (argc != 3 || geteuid() != 0) return 64;
    const std::string package = argv[1];
    if (package.empty() || package.size() > 255 || package.find('.') == std::string::npos ||
        package.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._") != std::string::npos) return 64;
    char *end = nullptr;
    const long duration = strtol(argv[2], &end, 10);
    if (!end || *end || duration < 1 || duration > 30) return 64;
    setvbuf(stdout, nullptr, _IOLBF, 0);
    puts("diagnostic=na-startup-coverage-v1 mutation=none evidence=filesystem-view-only");
    puts(observe(getpid(), "observer-baseline").c_str());
    const auto deadline = now_ms() + uint64_t(duration) * 1000;
    std::map<int, std::string> last;
    while (now_ms() < deadline) {
        DIR *proc = opendir("/proc");
        if (!proc) return 65;
        while (auto *entry = readdir(proc)) {
            const int pid = atoi(entry->d_name);
            if (pid <= 0) continue;
            std::string bytes;
            if (!read_bounded("/proc/" + std::to_string(pid) + "/cmdline", 8192, bytes)) continue;
            const std::string name(bytes.c_str());
            if (!target_name(name, package)) continue;
            auto observation = observe(pid, name);
            if (!observation.empty() && last[pid] != observation) {
                puts(observation.c_str());
                last[pid] = std::move(observation);
            }
        }
        closedir(proc);
        usleep(15000);
    }
    printf("observed_processes=%zu\n", last.size());
    return last.empty() ? 2 : 0;
}
