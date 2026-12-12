#pragma once
#include "susfs.hpp"
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace nativeprofile::rules {
constexpr const char *kStateDirectory = "/data/nativeprofile-state";
constexpr const char *kRulesDirectory = "/data/nativeprofile-state/rules";
constexpr const char *kModuleDirectory = "/data/adb/modules/native_profile";
constexpr const char *kReaperLock = "/data/nativeprofile-state/rules/.reaper";
constexpr const char *kBootIdFile = "/data/nativeprofile-state/rules/boot_id";

struct RuleRecord {
    std::string name, target, source;
    int32_t pid = 0;
    uint32_t uid = 0;
    uint64_t start = 0;
};

/** Append a bounded diagnostic line; failures never affect rule handling. */
inline void log_line(const char *format, ...) {
    char line[512];
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(line, sizeof(line), format, arguments);
    va_end(arguments);
    static const char *const path = "/data/nativeprofile-state/logs/rules.log";
    struct stat info{};
    if (!stat(path, &info) && info.st_size > 256 * 1024) rename(path, "/data/nativeprofile-state/logs/rules.log.1");
    const int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd >= 0) {
        dprintf(fd, "%lld %s\n", static_cast<long long>(time(nullptr)), line);
        close(fd);
    }
}

/** Read the kernel start tick so a recycled PID is never mistaken for the recorded owner. */
inline uint64_t process_start(int32_t pid) {
    if (pid <= 1) return 0;
    char path[64], line[2048] = {};
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    const ssize_t count = read(fd, line, sizeof(line) - 1);
    close(fd);
    if (count <= 0) return 0;
    char *cursor = strrchr(line, ')');
    if (!cursor) return 0;
    ++cursor;
    for (int field = 3; field <= 22; ++field) {
        while (*cursor == ' ') ++cursor;
        if (!*cursor) return 0;
        if (field == 22) {
            char *end = nullptr;
            const auto tick = strtoull(cursor, &end, 10);
            return end != cursor ? tick : 0;
        }
        while (*cursor && *cursor != ' ') ++cursor;
    }
    return 0;
}

/** Create the private rules directory with root-only ownership. */
inline bool ensure_directory() {
    if (mkdir(kRulesDirectory, 0700) && errno != EEXIST) return false;
    struct stat info{};
    return lstat(kRulesDirectory, &info) == 0 && S_ISDIR(info.st_mode) && !info.st_uid && !(info.st_mode & 0077);
}

/** Remove one journal file after its kernel rule has been retired. */
inline bool remove_record(const std::string &name) {
    if (name.empty() || name[0] == '.' || name.find('/') != std::string::npos) return false;
    return unlink((std::string(kRulesDirectory) + "/" + name).c_str()) == 0 || errno == ENOENT;
}

/** Persist one rule before it can become unreachable: target, source and owner identity.
 *  The caller deletes the kernel rule and fails the transaction when this cannot be written. */
inline bool record_rule(const std::string &target, const std::string &source, int32_t pid, uint32_t uid, uint64_t start) {
    if (!ensure_directory() || target.empty() || target.size() >= 256 || source.empty() || source.size() >= 256 ||
        pid <= 1 || uid < 10000 || !start) return false;
    char name[96];
    snprintf(name, sizeof(name), "%d_%llu", pid, static_cast<unsigned long long>(start));
    const std::string final_path = std::string(kRulesDirectory) + "/" + name;
    char temporary[128];
    snprintf(temporary, sizeof(temporary), "%s/.tmp.%d.%lld", kRulesDirectory, getpid(), static_cast<long long>(time(nullptr)));
    const int fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
        log_line("record_open_failed pid=%d errno=%d", pid, errno);
        return false;
    }
    char content[768];
    const int length = snprintf(content, sizeof(content), "target=%s\nsource=%s\npid=%d\nuid=%u\nstart=%llu\n",
        target.c_str(), source.c_str(), pid, uid, static_cast<unsigned long long>(start));
    bool written = length > 0 && length < static_cast<int>(sizeof(content));
    if (written && write(fd, content, static_cast<size_t>(length)) != length) written = false;
    if (written && fsync(fd)) written = false;
    close(fd);
    if (!written) {
        unlink(temporary);
        log_line("record_write_failed pid=%d errno=%d", pid, errno);
        return false;
    }
    if (rename(temporary, final_path.c_str())) {
        unlink(temporary);
        log_line("record_rename_failed pid=%d errno=%d", pid, errno);
        return false;
    }
    return true;
}

/** Parse one journal file; malformed records are rejected instead of guessed. */
inline bool parse_record(const std::string &name, RuleRecord &record) {
    const std::string path = std::string(kRulesDirectory) + "/" + name;
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    std::string text;
    char buffer[1024];
    for (;;) {
        const ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count < 0) { text.clear(); break; }
        if (count == 0) break;
        if (text.size() + static_cast<size_t>(count) > 2048) { text.clear(); break; }
        text.append(buffer, static_cast<size_t>(count));
    }
    close(fd);
    unsigned int counts[5] = {};
    size_t position = 0;
    while (position < text.size()) {
        const auto next = text.find('\n', position);
        const auto line = text.substr(position, next == std::string::npos ? next : next - position);
        position = next == std::string::npos ? text.size() : next + 1;
        if (line.empty()) continue;
        const auto equals = line.find('=');
        if (equals == std::string::npos) return false;
        const auto key = line.substr(0, equals), value = line.substr(equals + 1);
        if (key == "target") { if (counts[0]++) return false; record.target = value; }
        else if (key == "source") { if (counts[1]++) return false; record.source = value; }
        else if (key == "pid") { if (counts[2]++) return false; record.pid = static_cast<int32_t>(strtol(value.c_str(), nullptr, 10)); }
        else if (key == "uid") { if (counts[3]++) return false; record.uid = static_cast<uint32_t>(strtoul(value.c_str(), nullptr, 10)); }
        else if (key == "start") { if (counts[4]++) return false; record.start = strtoull(value.c_str(), nullptr, 10); }
        else return false;
    }
    if (counts[0] != 1 || counts[1] != 1 || counts[2] != 1 || counts[3] != 1 || counts[4] != 1) return false;
    if (record.target.size() >= 256 || record.source.size() >= 256 || record.pid <= 1 || record.uid < 10000 || !record.start) return false;
    record.name = name;
    return true;
}

/** List journal records; unreadable or malformed names are skipped and logged. */
inline std::vector<RuleRecord> list_rules() {
    std::vector<RuleRecord> records;
    DIR *directory = opendir(kRulesDirectory);
    if (!directory) return records;
    while (auto *entry = readdir(directory)) {
        if (entry->d_name[0] == '.') continue;
        if (!strcmp(entry->d_name, "boot_id")) continue;
        RuleRecord record;
        if (parse_record(entry->d_name, record)) records.push_back(record);
        else log_line("record_invalid name=%s", entry->d_name);
    }
    closedir(directory);
    return records;
}

/** Read the current boot id; a changed value means last boot's kernel table is gone. */
inline std::string boot_id() {
    const int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    char buffer[64] = {};
    const ssize_t count = read(fd, buffer, sizeof(buffer) - 1);
    close(fd);
    if (count <= 0) return {};
    std::string value(buffer, static_cast<size_t>(count));
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r')) value.pop_back();
    return value;
}

/** Delete every journal file except the lock and boot marker. */
inline void remove_all_records() {
    DIR *directory = opendir(kRulesDirectory);
    if (!directory) return;
    while (auto *entry = readdir(directory)) {
        if (entry->d_name[0] == '.' || !strcmp(entry->d_name, "boot_id")) continue;
        unlink((std::string(kRulesDirectory) + "/" + entry->d_name).c_str());
    }
    closedir(directory);
}

/** Remove a rule through the held control descriptor; a missing rule is not a failure.
 *  If the upstream LKM exposes no proc node, a future extended supercall is tried once and a
 *  126 sentinel marks recycling unavailable for this boot. */
inline bool retire(const RuleRecord &record, bool &unsupported, int control) {
    if (unsupported) return false;
    const int result = control >= 0
        ? nativeprofile::remove_redirect_fd(control, record.target)
        : nativeprofile::redirect_supercall(nativeprofile::kSusfsDelOpenRedirect, record.target.c_str(), 0);
    if (result == 126 || result == -ENOTSUP || result == -EOPNOTSUPP) {
        unsupported = true;
        log_line("recycle_unavailable target=%s err=%d", record.target.c_str(), result);
        return false;
    }
    if (result && result != -ENOENT) {
        log_line("recycle_failed target=%s err=%d", record.target.c_str(), result);
        return false;
    }
    remove_record(record.name);
    log_line("recycled pid=%d start=%llu result=%d", record.pid, static_cast<unsigned long long>(record.start), result);
    return true;
}

/** Clear every rule and report whether the kernel accepted the command. */
inline int clear_all(int control) {
    return control >= 0
        ? nativeprofile::clear_redirects_fd(control)
        : nativeprofile::redirect_supercall(nativeprofile::kSusfsClearOpenRedirect, nullptr, 0);
}

/** Hide the complete upstream /proc/susfs_* set from ordinary callers. The reaper has already
 *  opened the one descriptor it needs; hiding the path afterwards does not close that handle. */
inline void hide_susfs_proc_nodes() {
    static const char *const nodes[] = {
        "/proc/susfs_kstat", "/proc/susfs_open_redirect", "/proc/susfs_enable_log",
        "/proc/susfs_avc_spoof", "/proc/susfs_hide_modules", "/proc/susfs_hide_mounts",
        "/proc/susfs_path", "/proc/susfs_opath",
    };
    unsigned int hidden = 0, failed = 0;
    for (const char *node : nodes) {
        const int result = nativeprofile::add_sus_path(node);
        // The LKM already self-hides its own nodes from every non-root caller; an EEXIST here
        // means that protection is already present, not that hiding failed.
        if (!result || result == -EEXIST || result == -ENOENT) ++hidden;
        else if (result != 126 && result != -ENOTSUP && result != -EOPNOTSUPP) {
            ++failed;
            log_line("proc_hide_failed path=%s err=%d", node, result);
        }
    }
    log_line("proc_hide_done hidden=%u failed=%u total=%zu", hidden, failed, sizeof(nodes) / sizeof(nodes[0]));
}

/** Verify a recorded PID still runs this exact reaper mode, not an unrelated recycled PID. */
inline bool is_running_reaper(int32_t pid) {
    if (pid <= 1 || !process_start(pid)) return false;
    char path[64], buffer[256] = {};
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    const ssize_t count = read(fd, buffer, sizeof(buffer) - 1);
    close(fd);
    if (count <= 0) return false;
    for (ssize_t index = 0; index < count; ++index) if (buffer[index] == '\0') buffer[index] = ' ';
    return strstr(buffer, "--rule-reaper") != nullptr;
}

/** Acquire the single reaper lock; only a live process in the same mode keeps it. */
inline bool acquire_lock(std::string &token) {
    char pid[32];
    snprintf(pid, sizeof(pid), "%ld", static_cast<long>(getpid()));
    const int fd = open(kReaperLock, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (errno != EEXIST) return false;
        const int reader = open(kReaperLock, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (reader < 0) return false;
        char existing[32] = {};
        const ssize_t count = read(reader, existing, sizeof(existing) - 1);
        close(reader);
        if (count > 0) {
            existing[count] = '\0';
            const long other = strtol(existing, nullptr, 10);
            if (other > 1 && is_running_reaper(static_cast<int32_t>(other))) return false;
        }
        unlink(kReaperLock);
        return acquire_lock(token);
    }
    if (write(fd, pid, strlen(pid)) != static_cast<ssize_t>(strlen(pid))) {
        close(fd);
        unlink(kReaperLock);
        return false;
    }
    close(fd);
    token = pid;
    return true;
}

/** Boot-once cleanup and the steady-state owner-exit scan; returns only when disabled or removed. */
inline int run_reaper() {
    if (geteuid() != 0) return 3;
    if (!ensure_directory()) return 3;
    mkdir("/data/nativeprofile-state/logs", 0700);
    std::string token;
    if (!acquire_lock(token)) return 0;
    // Open the management descriptor first, then hide the whole /proc/susfs_* set. The descriptor
    // is root-only and every write is rechecked by the kernel handler; hiding the path does not
    // invalidate an already-open file description.
    const int control = nativeprofile::open_redirect_control();
    const int control_errno = errno;
    // Hide even when the descriptor open failed: the nodes may exist while a policy denies this
    // particular open. A built-in implementation without any proc node skips the extra rules.
    if (control >= 0 || access("/proc/susfs_open_redirect", F_OK) == 0) hide_susfs_proc_nodes();
    if (control < 0) log_line("redirect_control_unavailable errno=%d", control_errno);
    const std::string current_boot = boot_id();
    std::string previous_boot;
    const int boot_fd = open(kBootIdFile, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (boot_fd >= 0) {
        char buffer[64] = {};
        const ssize_t count = read(boot_fd, buffer, sizeof(buffer) - 1);
        close(boot_fd);
        if (count > 0) previous_boot.assign(buffer, static_cast<size_t>(count));
    }
    if (!current_boot.empty() && current_boot != previous_boot) {
        const int cleared = clear_all(control);
        if (cleared == 126 || cleared == -ENOTSUP || cleared == -EOPNOTSUPP)
            log_line("clear_unavailable err=%d", cleared);
        else if (cleared)
            log_line("clear_failed err=%d", cleared);
        remove_all_records();
        const int writer = open(kBootIdFile, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (writer >= 0) {
            if (write(writer, current_boot.c_str(), current_boot.size()) != static_cast<ssize_t>(current_boot.size()))
                log_line("boot_id_write_failed");
            close(writer);
        }
        log_line("boot_started id=%s", current_boot.c_str());
    }
    log_line("reaper_started pid=%ld", static_cast<long>(getpid()));
    bool unsupported = false;
    for (;;) {
        if (access((std::string(kModuleDirectory) + "/remove").c_str(), F_OK) == 0 ||
            access((std::string(kModuleDirectory) + "/disable").c_str(), F_OK) == 0) {
            if (!unsupported) {
                const int cleared = clear_all(control);
                if (!cleared || cleared == -ENOENT) remove_all_records();
                else log_line("disable_clear_failed err=%d", cleared);
            }
            log_line("reaper_stopped disabled");
            break;
        }
        if (access((std::string(kRulesDirectory) + "/.clear").c_str(), F_OK) == 0) {
            const int cleared = clear_all(control);
            remove_all_records();
            unlink((std::string(kRulesDirectory) + "/.clear").c_str());
            log_line("clear_requested result=%d", cleared);
        }
        for (const auto &record : list_rules()) {
            const uint64_t current = process_start(record.pid);
            if (current && current == record.start) continue;
            char proc_path[64];
            snprintf(proc_path, sizeof(proc_path), "/proc/%d", record.pid);
            if (!current && access(proc_path, F_OK) == 0) {
                // The process still exists but its start tick could not be read; deleting now
                // could cut off a live app. Keep the journal and retry on the next pass.
                log_line("recycle_unreadable pid=%d errno=%d", record.pid, errno);
                continue;
            }
            retire(record, unsupported, control);
        }
        struct timespec delay {3, 0};
        nanosleep(&delay, nullptr);
    }
    if (control >= 0) close(control);
    unlink(kReaperLock);
    return 0;
}
} // namespace nativeprofile::rules
