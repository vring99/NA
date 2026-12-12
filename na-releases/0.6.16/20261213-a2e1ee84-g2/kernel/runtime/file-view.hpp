#pragma once
#include "../file-view/na_file_view_protocol.h"
#include <cerrno>
#include <cstdint>
#include <cstring>
#include "../file-view/cpu-path.h"
#include <fcntl.h>
#include <string>
#include <mutex>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace nativeprofile::file_view {
/** Query a verified root-only installation device for the original-inode CPU stream capability, without creating a rule. */
inline bool proc_stream_available(const std::string &device) {
    if (device.empty() || device.find('\0') != std::string::npos) return false;
    const int control = open(device.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (control < 0) return false;
    struct stat info{};
    na_file_view_features features{};
    const bool available = !fstat(control, &info) && S_ISCHR(info.st_mode) && !info.st_uid &&
        !info.st_gid && !(info.st_mode & 0077) && !ioctl(control, NA_FILE_VIEW_FEATURES, &features) &&
        features.version == NA_FILE_VIEW_VERSION && !features.reserved[0] && !features.reserved[1] &&
        (features.flags & NA_FILE_VIEW_FEATURE_PROC_STREAM);
    const int error = errno;
    close(control); errno = error;
    return available;
}

/** Acquire the exact leader task's namespace FD through pidfs or its canonical task path.
 *  Keep permission failures intact and avoid eagerly instantiating unrelated process-level proc observation nodes. */
inline int open_mount_namespace(int pid) {
    if (pid <= 0) { errno = EINVAL; return -1; }
#if defined(SYS_pidfd_open)
    const int task = static_cast<int>(syscall(SYS_pidfd_open, pid, 0));
    if (task >= 0) {
        // Linux 6.12 PIDFD_GET_MNT_NAMESPACE; older NDK headers do not yet expose the name.
        const int space = ioctl(task, _IO(0xFF, 3), 0UL);
        const int error = errno;
        close(task);
        if (space >= 0) {
            if (fcntl(space, F_SETFD, FD_CLOEXEC) == 0) return space;
            const int setup_error = errno;
            close(space); errno = setup_error; return -1;
        }
        if (error != ENOTTY && error != EOPNOTSUPP && error != ENOSYS) { errno = error; return -1; }
    } else if (errno != ENOSYS) return -1;
#endif
    const std::string leader = std::to_string(pid);
    const std::string path = "/proc/" + leader + "/task/" + leader + "/ns/mnt";
    return open(path.c_str(), O_RDONLY | O_CLOEXEC);
}

/** Own one privileged transaction; closing it retires routing before the kernel releases pinned data. */
class Session {
    int control_ = -1;
    int namespace_ = -1;
    unsigned rules_ = 0;
    unsigned aliases_ = 0;
    na_file_view_target target_{};
public:
    Session() = default;
    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;
    /** Transfer ownership without leaving two userspace objects responsible for the same control FD. */
    Session(Session &&other) noexcept : control_(std::exchange(other.control_, -1)),
        namespace_(std::exchange(other.namespace_, -1)), rules_(std::exchange(other.rules_, 0)),
        aliases_(std::exchange(other.aliases_, 0)),
        target_(std::exchange(other.target_, {})) {}
    /** Revoke the old transaction before taking another transaction's descriptor. */
    Session &operator=(Session &&other) noexcept {
        if (this != &other) {
            reset(); rules_ = std::exchange(other.rules_, 0); target_ = std::exchange(other.target_, {});
            aliases_ = std::exchange(other.aliases_, 0);
            namespace_ = std::exchange(other.namespace_, -1);
            control_ = std::exchange(other.control_, -1);
        }
        return *this;
    }
    /** Retire new opens; already-open files and mappings keep their kernel-owned references. */
    ~Session() { reset(); }
    /** Close only the descriptor this object owns. */
    void reset() {
        if (control_ >= 0) close(control_);
        if (namespace_ >= 0) close(namespace_);
        control_ = namespace_ = -1; rules_ = aliases_ = 0; target_ = {};
    }
    /** Transfer the live descriptor to the trusted companion through SCM_RIGHTS. */
    int release() {
        if (namespace_ >= 0) close(namespace_);
        namespace_ = -1;
        rules_ = aliases_ = 0; target_ = {};
        return std::exchange(control_, -1);
    }
    /** Expose the control only for privileged transfer, never to the application. */
    int descriptor() const { return control_; }
    /** Report staged rule count without changing the kernel transaction. */
    unsigned rules() const { return rules_; }
    /** Pin the exact live target; defer the full ownership scan to commit when the backend supports staging. */
    bool bind(int pid, uint32_t uid, uint64_t ticks, const std::string &device_path = "/dev/na_file_view") {
        if (control_ >= 0) { errno = EBUSY; return false; }
        const int space = open_mount_namespace(pid);
        struct stat info{};
        if (space < 0 || fstat(space, &info)) { if (space >= 0) close(space); return false; }
        const int control = open(device_path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        na_file_view_target target{NA_FILE_VIEW_VERSION, pid, uid, space, ticks,
                                  static_cast<uint64_t>(info.st_ino), {0, 0}};
        int bound = control >= 0 ? ioctl(control, NA_FILE_VIEW_STAGE, &target) : -1;
        if (control >= 0 && bound < 0 && errno == ENOTTY)
            bound = ioctl(control, NA_FILE_VIEW_BIND, &target);
        const bool ok = control >= 0 && bound == 0;
        const int error = errno;
        if (!ok) { close(space); if (control >= 0) close(control); errno = error; return false; }
        control_ = control;
        namespace_ = space;
        target_ = target;
        return true;
    }
    /** Pin a read-only replacement and original file identity in the current unpublished transaction. */
    bool add(int original, int replacement) {
        na_file_view_rule rule{NA_FILE_VIEW_VERSION, original, replacement, 0};
        if (control_ < 0 || ioctl(control_, NA_FILE_VIEW_ADD, &rule)) return false;
        ++rules_;
        return true;
    }
    /** Read a live per-process proc provider without substituting the original cpuinfo path or inode. */
    bool add_proc_stream(int original, int replacement, size_t length) {
        if (!length || length > 2U * 1024U * 1024U) { errno = EINVAL; return false; }
        na_file_view_proc_stream rule{NA_FILE_VIEW_VERSION, original, replacement, static_cast<uint32_t>(length)};
        if (control_ < 0 || ioctl(control_, NA_FILE_VIEW_ADD_PROC_STREAM, &rule)) return false;
        ++rules_;
        return true;
    }
    /** Discover additive path support through the same installation-owned file-view control. */
    bool supports_path_alias() const {
        na_file_view_features features{};
        return control_ >= 0 && ioctl(control_, NA_FILE_VIEW_FEATURES, &features) == 0 &&
            features.version == NA_FILE_VIEW_VERSION && (features.flags & NA_FILE_VIEW_FEATURE_PATH_ALIAS);
    }
    /** Stage only a genuinely existing read-only alias of the exact original inode. */
    bool add_path_alias(int original, int alias) {
        na_file_view_path_alias request{NA_FILE_VIEW_VERSION, original, alias, 0};
        if (control_ < 0 || ioctl(control_, NA_FILE_VIEW_ADD_PATH_ALIAS, &request)) return false;
        ++aliases_;
        return true;
    }
    /** Stage an allowlisted GPU inode's complete maps/smaps pathname withholding, retaining genuine memory and file access. */
    bool redact_gpu_mapping(int original) {
        na_file_view_rule request{NA_FILE_VIEW_VERSION, original, -1, 0};
        if (control_ < 0 || ioctl(control_, NA_FILE_VIEW_REDACT_GPU_MAPPING, &request)) return false;
        ++aliases_;
        return true;
    }
    /** Discover the optional device metadata view without assuming older mapping backends support it. */
    bool supports_gpu_device_metadata() const {
        na_file_view_features features{};
        return control_ >= 0 && ioctl(control_, NA_FILE_VIEW_FEATURES, &features) == 0 &&
            features.version == NA_FILE_VIEW_VERSION &&
            (features.flags & (NA_FILE_VIEW_FEATURE_GPU_DEVICE_METADATA | NA_FILE_VIEW_FEATURE_GPU_DRIVER_CONTROL)) ==
                (NA_FILE_VIEW_FEATURE_GPU_DEVICE_METADATA | NA_FILE_VIEW_FEATURE_GPU_DRIVER_CONTROL);
    }
    /** Mint an owner-scoped driver token; the privileged transaction descriptor stays in the companion. */
    int gpu_driver_control() const {
        return control_ < 0 ? -1 : ioctl(control_, NA_FILE_VIEW_GPU_DRIVER_CONTROL, 0UL);
    }
    /** Withhold one GPU device's pathname metadata and maps label while retaining its genuine driver I/O. */
    bool redact_gpu_device_metadata(int original) {
        na_file_view_rule request{NA_FILE_VIEW_VERSION, original, -1, 0};
        if (control_ < 0 || ioctl(control_, NA_FILE_VIEW_REDACT_GPU_DEVICE_METADATA, &request)) return false;
        ++aliases_;
        return true;
    }
    /** Distinguish path-formatting misses from content-routing health without changing existing v1 status. */
    bool path_healthy(na_file_view_path_status *observed = nullptr) const {
        na_file_view_path_status status{};
        const bool queried = control_ >= 0 && ioctl(control_, NA_FILE_VIEW_PATH_STATUS, &status) == 0;
        if (observed) *observed = status;
        return queried && status.version == NA_FILE_VIEW_VERSION && status.active &&
            status.aliases == aliases_ && !status.missed;
    }
    /** Deny reads of one original sysfs inode in the exact target scope, without a replacement or mount. */
    bool deny_read(int original) {
        na_file_view_rule rule{NA_FILE_VIEW_VERSION, original, -1, 0};
        if (control_ < 0 || ioctl(control_, NA_FILE_VIEW_DENY_READ, &rule)) return false;
        ++rules_;
        return true;
    }
    /** Seal short sysfs data in memory; no plaintext staging pathname or bind mount is created. */
    bool add_bytes(int original, const std::string &bytes) {
        if (bytes.empty()) { errno = EINVAL; return false; }
        const int replacement = static_cast<int>(syscall(SYS_memfd_create, "na-file-view", MFD_CLOEXEC | MFD_ALLOW_SEALING));
        if (replacement < 0) return false;
        size_t done = 0;
        while (done < bytes.size()) {
            const ssize_t count = write(replacement, bytes.data() + done, bytes.size() - done);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) break;
            done += static_cast<size_t>(count);
        }
        const bool ok = done == bytes.size() &&
            fcntl(replacement, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0 &&
            add(original, replacement);
        const int error = errno;
        close(replacement);
        errno = error;
        return ok;
    }
    /** Query only existing CPU path-read support; missing nodes and directory replacement require separate capabilities. */
    bool supports_cpu_path_reads() const {
        na_file_view_features features{};
        return control_ >= 0 && ioctl(control_, NA_FILE_VIEW_FEATURES, &features) == 0 &&
            features.version == NA_FILE_VIEW_VERSION && (features.flags & NA_FILE_VIEW_FEATURE_CPU_PATH_READ);
    }
    /** Stage a canonical existing CPU path without collapsing different spellings of one underlying sysfs inode. */
    bool add_cpu_path(int original, int replacement, const std::string &relative, bool deny = false) {
        if (relative.size() > NA_FILE_VIEW_CPU_PATH_MAX || relative.find('\0') != std::string::npos ||
            !na_cpu_path_record(relative.c_str())) { errno = EINVAL; return false; }
        na_file_view_cpu_path request{};
        request.version = NA_FILE_VIEW_VERSION;
        request.original_fd = original;
        request.replacement_fd = replacement;
        request.flags = deny ? NA_FILE_VIEW_CPU_PATH_DENY_READ : 0;
        std::memcpy(request.relative, relative.c_str(), relative.size() + 1U);
        if (control_ < 0 || ioctl(control_, NA_FILE_VIEW_ADD_CPU_PATH, &request)) return false;
        ++rules_;
        return true;
    }
    /** Seal the exact CPU literal, including zero bytes, before registering an existing path through the additive ABI. */
    bool add_cpu_bytes(int original, const std::string &relative, const std::string &bytes) {
        const int replacement = static_cast<int>(syscall(SYS_memfd_create, "na-cpu-path", MFD_CLOEXEC | MFD_ALLOW_SEALING));
        if (replacement < 0) return false;
        size_t done = 0;
        while (done < bytes.size()) {
            const auto count = write(replacement, bytes.data() + done, bytes.size() - done);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) break;
            done += static_cast<size_t>(count);
        }
        const bool ok = done == bytes.size() &&
            fcntl(replacement, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0 &&
            add_cpu_path(original, replacement, relative);
        const int error = errno;
        close(replacement); errno = error;
        return ok;
    }
    /** Publish the entire exact-scope view with another kernel identity and exclusivity check. */
    bool commit() { return control_ >= 0 && ioctl(control_, NA_FILE_VIEW_COMMIT, 0UL) == 0; }
    /** Require the complete live route and zero observed lost or failed opens for acceptance. */
    bool healthy(na_file_view_status *observed = nullptr) const {
        na_file_view_status status{};
        status.version = NA_FILE_VIEW_VERSION;
        const bool queried = control_ >= 0 && ioctl(control_, NA_FILE_VIEW_STATUS, &status) == 0;
        if (observed) *observed = status;
        return queried && status.active && status.rules == rules_ && !status.missed_opens && !status.failed_opens;
    }
    /** Reuse only this committed transaction's pinned namespace; the kernel rechecks the live owner on each query. */
    int verified_namespace(int pid, uint32_t uid, uint64_t ticks) const {
        if (namespace_ < 0 || pid != target_.pid || uid != target_.uid || ticks != target_.start_ticks) {
            errno = ESTALE; return -1;
        }
        if (!healthy()) { errno = ESTALE; return -1; }
        struct stat info{};
        if (fstat(namespace_, &info) || static_cast<uint64_t>(info.st_ino) != target_.namespace_inode) {
            errno = ESTALE; return -1;
        }
        return fcntl(namespace_, F_DUPFD_CLOEXEC, 0);
    }
};

/** Keep privileged controls in the companion; each new request releases controls whose exact owner has exited. */
class Registry {
    std::mutex mutex_;
    std::vector<int> controls_;
    /** Ask the kernel about its retained task and namespace, avoiding pathname-based PID reuse decisions. */
    static bool active(int control) {
        na_file_view_status status{};
        status.version = NA_FILE_VIEW_VERSION;
        return ioctl(control, NA_FILE_VIEW_STATUS, &status) == 0 && status.active;
    }
    /** Remove inactive transactions while holding the registry lock. */
    void prune_locked() {
        for (auto entry = controls_.begin(); entry != controls_.end();) {
            if (active(*entry)) { ++entry; continue; }
            close(*entry);
            entry = controls_.erase(entry);
        }
    }
public:
    /** Release all remaining controls at companion shutdown. */
    ~Registry() { for (int control : controls_) close(control); }
    /** Retire exited or changed identities without affecting any still-running app's selected profile. */
    void prune() { std::lock_guard<std::mutex> lock(mutex_); prune_locked(); }
    /** Take a worker's SCM_RIGHTS reference only if its owner and committed transaction remain valid. */
    bool retain(int control) {
        if (control < 0) return false;
        std::lock_guard<std::mutex> lock(mutex_);
        prune_locked();
        if (controls_.size() >= 128 || !active(control)) { close(control); return false; }
        controls_.push_back(control);
        return true;
    }
};
} // namespace nativeprofile::file_view
