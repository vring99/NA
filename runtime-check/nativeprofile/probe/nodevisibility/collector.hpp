#pragma once
#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <fcntl.h>
#include <linux/stat.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/vfs.h>
#include <unistd.h>
#include "../../json.hpp"

namespace nodevisibility {
using Json = nlohmann::ordered_json;
constexpr size_t kTextLimit = 2 * 1024 * 1024;
constexpr size_t kDirectoryLimit = 8192;
constexpr size_t kMatchLimit = 128;
constexpr size_t kDynamicLimit = 32;

/** Own one descriptor, including early returns; never transfer it outside this process. */
struct Descriptor {
    int value;
    explicit Descriptor(int fd) : value(fd) {}
    ~Descriptor() { if (value >= 0) close(value); }
    Descriptor(const Descriptor &) = delete;
    Descriptor &operator=(const Descriptor &) = delete;
};

/** Preserve each syscall's return value and errno without treating a denial as absence. */
inline Json observation(const char *operation, long result, int error) {
    return {{"operation", operation}, {"result", result}, {"errno", error},
            {"error", error ? strerror(error) : ""}};
}

struct TextRead { std::string value; int error = 0; bool opened = false; bool truncated = false; };

/** Read at most limit bytes plus one overflow byte; all callers use selected proc/sysfs paths. */
inline TextRead read_text(const char *path, size_t limit) {
    TextRead out;
    Descriptor fd(static_cast<int>(syscall(SYS_openat, AT_FDCWD, path,
                                            O_RDONLY | O_CLOEXEC | O_NONBLOCK, 0)));
    if (fd.value < 0) { out.error = errno; return out; }
    out.opened = true;
    char bytes[4096];
    for (;;) {
        size_t wanted = std::min(sizeof(bytes), limit - out.value.size() + 1);
        ssize_t count = syscall(SYS_read, fd.value, bytes, wanted);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) { out.error = errno; return out; }
        if (!count) return out;
        size_t retained = std::min(static_cast<size_t>(count), limit - out.value.size());
        out.value.append(bytes, retained);
        if (retained != static_cast<size_t>(count)) { out.truncated = true; return out; }
    }
}

/** Represent failed, partial, empty and complete text reads separately. */
inline Json text_status(const TextRead &text, bool include_value = false) {
    Json out = {{"opened", text.opened}, {"bytes", text.value.size()}, {"errno", text.error},
                {"error", text.error ? strerror(text.error) : ""}, {"truncated", text.truncated},
                {"complete", text.opened && !text.error && !text.truncated}};
    if (include_value) out["value"] = text.value;
    return out;
}

/** Collect real app credentials; never request root or change any UID/domain. */
inline Json identity() {
    Json out = {{"pid", getpid()}, {"uid", getuid()}, {"euid", geteuid()}, {"gid", getgid()}};
    out["selinux"] = text_status(read_text("/proc/self/attr/current", 256), true);
    TextRead status = read_text("/proc/self/status", 32768);
    out["status_read"] = text_status(status);
    for (const char *field : {"Uid", "Gid", "CapEff", "Seccomp"}) {
        std::string needle = std::string(field) + ":";
        size_t at = status.value.find(needle);
        if (at == std::string::npos) continue;
        size_t end = status.value.find('\n', at);
        out[field] = status.value.substr(at + needle.size(), end - at - needle.size());
    }
    struct utsname info{};
    if (uname(&info) == 0) { out["kernel_release"] = info.release; out["architecture"] = info.machine; }
    return out;
}

/** This is an explicitly disclosed name filter, not a stock-firmware or tampering classifier. */
inline bool name_matches(const std::string &name) {
    return name.rfind("susfs", 0) == 0 || name.rfind("meminfo_", 0) == 0 ||
           name == "na_file_view" || name == "na_cpu_provider" || name == "na_namespace_verifier";
}

struct LinuxDirent64 { uint64_t ino; int64_t offset; unsigned short length; unsigned char type; char name[]; };

/** Decode only bounded, NUL-terminated directory records; malformed input remains an error. */
inline bool consume_dirents(const char *buffer, size_t length, const std::string &path,
                             size_t &seen, std::vector<std::string> &matches, bool &limited, int &error) {
    constexpr size_t name_offset = offsetof(LinuxDirent64, name);
    size_t offset = 0;
    while (offset < length) {
        if (length - offset <= name_offset) { error = EIO; return false; }
        unsigned short record_length = 0;
        memcpy(&record_length, buffer + offset + offsetof(LinuxDirent64, length), sizeof(record_length));
        if (record_length <= name_offset || record_length > length - offset) { error = EIO; return false; }
        const char *name = buffer + offset + name_offset;
        const char *end = static_cast<const char *>(memchr(name, 0, record_length - name_offset));
        if (!end) { error = EIO; return false; }
        if (seen >= kDirectoryLimit) { limited = true; return false; }
        ++seen;
        std::string leaf(name, end);
        if (leaf.find('/') != std::string::npos) { error = EIO; return false; }
        if (name_matches(leaf)) {
            if (matches.size() >= kMatchLimit) { limited = true; return false; }
            matches.push_back(path + "/" + leaf);
        }
        offset += record_length;
    }
    return true;
}

/** Enumerate one directory in the current app namespace; retain the disclosed filter and bounds. */
inline Json enumerate(const char *path) {
    Json out = {{"path", path}, {"method", "raw getdents64"}, {"entry_limit", kDirectoryLimit},
                {"match_limit", kMatchLimit}, {"filter", "susfs*, meminfo_*, na_file_view, na_cpu_provider, na_namespace_verifier"}};
    Descriptor fd(static_cast<int>(syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0)));
    size_t seen = 0;
    std::vector<std::string> matches;
    int error = fd.value < 0 ? errno : 0;
    bool limited = false;
    if (fd.value >= 0) {
        alignas(8) char bytes[8192];
        for (;;) {
            long count = syscall(SYS_getdents64, fd.value, bytes, sizeof(bytes));
            if (count < 0 && errno == EINTR) continue;
            if (count < 0) { error = errno; break; }
            if (!count) break;
            if (!consume_dirents(bytes, static_cast<size_t>(count), path, seen, matches, limited, error)) break;
        }
    }
    out["opened"] = fd.value >= 0;
    out["entries"] = seen;
    out["matches"] = matches;
    out["errno"] = error;
    out["error"] = error ? strerror(error) : "";
    out["truncated"] = limited;
    out["complete"] = fd.value >= 0 && !error && !limited;
    return out;
}

/** Add file ownership as metadata; these UID/GID fields are not the probe's credentials. */
inline void stat_fields(Json &out, const struct stat &st) {
    char mode[24]; snprintf(mode, sizeof(mode), "%o", st.st_mode & 07777);
    out["file_mode"] = mode;
    out["file_uid"] = st.st_uid; out["file_gid"] = st.st_gid;
    out["inode"] = st.st_ino; out["size"] = st.st_size;
}

/** Preserve filesystem type without claiming that a normal filesystem identifier is an anomaly. */
inline void fs_fields(Json &out, const struct statfs &fs) {
    char type[32]; snprintf(type, sizeof(type), "0x%lx", static_cast<unsigned long>(fs.f_type));
    out["fs_type"] = type;
}

/** Probe selected metadata/read APIs, never writable opens, ioctls, or content opens on device nodes. */
inline Json check_path(const std::string &path, const char *group, const char *origin, bool read_content) {
    // ordered_json moves child values when adding keys; initialize all siblings before borrowing the array.
    Json out = {{"path", path}, {"group", group}, {"origin", origin},
                {"content_read", read_content ? "byte_count_only" : "not_requested"}, {"operations", Json::array()}};
    Json &ops = out["operations"];
    struct stat st{};
    errno = 0; int result = lstat(path.c_str(), &st); int error = errno;
    Json op = observation("lstat", result, error); if (!result) stat_fields(op, st); ops.push_back(op);
    errno = 0; result = syscall(SYS_newfstatat, AT_FDCWD, path.c_str(), &st, AT_SYMLINK_NOFOLLOW); error = errno;
    op = observation("newfstatat", result, error); if (!result) stat_fields(op, st); ops.push_back(op);
    struct statx sx{};
    errno = 0; result = syscall(SYS_statx, AT_FDCWD, path.c_str(), AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT,
                                 STATX_BASIC_STATS, &sx); error = errno;
    op = observation("statx", result, error);
    if (!result) { op["mask"] = sx.stx_mask; op["inode"] = sx.stx_ino; op["size"] = sx.stx_size; }
    ops.push_back(op);
    struct statfs fs{};
    errno = 0; result = syscall(SYS_statfs, path.c_str(), &fs); error = errno;
    op = observation("statfs", result, error); if (!result) fs_fields(op, fs); ops.push_back(op);
    const int modes[] = {F_OK, R_OK, W_OK};
    const char *labels[] = {"F_OK", "R_OK", "W_OK"};
    for (size_t i = 0; i < 3; ++i) {
        errno = 0; result = access(path.c_str(), modes[i]); error = errno;
        ops.push_back(observation((std::string("access_") + labels[i]).c_str(), result, error));
        errno = 0; result = syscall(SYS_faccessat, AT_FDCWD, path.c_str(), modes[i]); error = errno;
        ops.push_back(observation((std::string("faccessat_") + labels[i]).c_str(), result, error));
    }
    if (read_content) {
        errno = 0;
        Descriptor fd(static_cast<int>(syscall(SYS_openat, AT_FDCWD, path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK, 0)));
        error = errno;
        op = observation("openat_O_RDONLY", fd.value, error); op["success"] = fd.value >= 0; ops.push_back(op);
        if (fd.value >= 0) {
            char sample[64]; errno = 0;
            long count = syscall(SYS_read, fd.value, sample, sizeof(sample)); error = errno;
            op = observation("read", count, error); op["content_retained"] = false; op["byte_limit"] = sizeof(sample); ops.push_back(op);
        }
    }
    errno = 0;
    Descriptor fd(static_cast<int>(syscall(SYS_openat, AT_FDCWD, path.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW, 0)));
    error = errno;
    op = observation("openat_O_PATH", fd.value, error); op["success"] = fd.value >= 0; ops.push_back(op);
    if (fd.value < 0) return out;
    errno = 0; result = fstat(fd.value, &st); error = errno;
    op = observation("fstat_O_PATH", result, error); if (!result) stat_fields(op, st); ops.push_back(op);
    errno = 0; result = syscall(SYS_fstatfs, fd.value, &fs); error = errno;
    op = observation("fstatfs_O_PATH", result, error); if (!result) fs_fields(op, fs); ops.push_back(op);
    char fdpath[80], link[2048];
    snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", fd.value);
    errno = 0;
    long count = syscall(SYS_readlinkat, AT_FDCWD, fdpath, link, sizeof(link)); error = errno;
    op = observation("readlink_self_fd", count, error);
    if (count >= 0) { op["target"] = std::string(link, static_cast<size_t>(count)); op["truncated"] = static_cast<size_t>(count) == sizeof(link); }
    ops.push_back(op);
    snprintf(fdpath, sizeof(fdpath), "/proc/self/fdinfo/%d", fd.value);
    TextRead info = read_text(fdpath, 2048);
    op = text_status(info, true); op["operation"] = "read_self_fdinfo"; ops.push_back(op);
    return out;
}

/** Count explicitly listed markers only; do not publish kernel symbols or unrelated map paths. */
inline Json scan_text(const char *path) {
    TextRead text = read_text(path, kTextLimit);
    Json out = text_status(text);
    out["path"] = path; out["byte_limit"] = kTextLimit; out["markers"] = Json::object();
    for (const char *needle : {"susfs_guard_lkm", "na_file_view", "na_cpu_provider", "na_namespace_verifier",
                              "/data/adb/modules/native_profile", ".na_props_", ".na_sys_", "meminfo_", "/proc/susfs"}) {
        size_t start = 0, count = 0;
        while ((start = text.value.find(needle, start)) != std::string::npos) { ++count; start += strlen(needle); }
        out["markers"][needle] = count;
    }
    return out;
}

/** Collect the previous 25 fixed paths plus bounded, freshly enumerated CPU-node metadata. */
inline Json collect() {
    Json report = {{"schema", 1}, {"collector", "node-visibility-1.0.0"},
        {"scope", "ordinary_app_read_only"}, {"attribution", "not_assessed"},
        {"method_note", "Preset paths and prefix filters are disclosed prior knowledge, not a blind stock-firmware comparison."},
        {"identity", identity()}, {"directories", Json::array()}, {"paths", Json::array()}, {"text_checks", Json::array()}};
    std::vector<std::string> dynamic;
    for (const char *dir : {"/proc", "/sys/module", "/sys/class/misc", "/sys/devices/virtual/misc", "/dev"}) {
        Json entry = enumerate(dir);
        if (!strcmp(dir, "/proc")) for (const auto &match : entry["matches"]) {
            std::string path = match.get<std::string>();
            if (path.rfind("/proc/meminfo_", 0) == 0) dynamic.push_back(path);
        }
        report["directories"].push_back(entry);
    }
    for (const char *name : {"susfs_open_redirect", "susfs_path", "susfs_hide_mounts", "susfs_hide_modules",
                             "susfs_kstat", "susfs_avc_spoof", "susfs_enable_log", "susfs_opath"})
        report["paths"].push_back(check_path(std::string("/proc/") + name, "SUSFS", "preset", true));
    report["paths"].push_back(check_path("/proc/na_visibility_absent_20261106", "comparison", "preset", true));
    for (const char *path : {"/sys/module/susfs_guard_lkm", "/sys/module/na_file_view", "/sys/module/na_cpu_provider",
                             "/sys/module/na_namespace_verifier", "/sys/module/na_visibility_absent_20261106",
                             "/dev/na_file_view", "/dev/na_namespace_verifier", "/sys/class/misc/na_file_view",
                             "/sys/devices/virtual/misc/na_file_view"}) {
        const char *group = strstr(path, "absent_") ? "comparison" : strstr(path, "susfs") ? "SUSFS" : "NA";
        report["paths"].push_back(check_path(path, group, "preset", false));
    }
    for (const char *path : {"/sys/module/susfs_guard_lkm/version", "/sys/module/susfs_guard_lkm/initstate",
                             "/sys/module/susfs_guard_lkm/parameters/expose_proc", "/sys/module/na_cpu_provider/version",
                             "/sys/module/na_file_view/version", "/proc/self/root/proc/susfs_open_redirect", "/proc/version"}) {
        const char *group = !strcmp(path, "/proc/version") ? "comparison" : strstr(path, "susfs") ? "SUSFS" : "NA";
        report["paths"].push_back(check_path(path, group, "preset", true));
    }
    report["dynamic_paths"] = {{"discovered", dynamic.size()}, {"limit", kDynamicLimit},
                                {"truncated", dynamic.size() > kDynamicLimit}};
    for (size_t i = 0; i < std::min(dynamic.size(), kDynamicLimit); ++i)
        report["paths"].push_back(check_path(dynamic[i], "enumerated", "directory_enumeration", false));
    for (const char *path : {"/proc/modules", "/proc/kallsyms", "/proc/self/mountinfo", "/proc/self/mounts", "/proc/self/maps"})
        report["text_checks"].push_back(scan_text(path));
    return report;
}
} // namespace nodevisibility
