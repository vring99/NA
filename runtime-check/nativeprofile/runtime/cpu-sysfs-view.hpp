#pragma once
#include "cpu_sysfs_tree.hpp"
#include <atomic>
#include <pthread.h>
#include <sys/mount.h>
#include <sys/xattr.h>
#if defined(__ANDROID__)
#include <android/log.h>
#endif

namespace nativeprofile {
/** Own a single app-namespace CPU snapshot and detach every unpublished or rejected mount. */
class CpuSysfsView {
    std::string staging_;
    std::set<std::string> covered_;
    bool directory_ = false, staged_ = false, published_ = false, accepted_ = false;
    static constexpr const char *target_ = "/sys/devices/system/cpu";
    /** Use the existing app-readable system-file label, without granting the app any new SELinux permission. */
    static bool label(const std::string &path) {
        constexpr char context[] = "u:object_r:system_file:s0";
        return setxattr(path.c_str(), "security.selinux", context, sizeof(context), 0) == 0;
    }
    /** Recognize numeric CPU/policy names so unconfigured hardware groups stay outside the reference view. */
    static bool numbered(const std::string &name, const std::string &prefix) {
        return name.size() > prefix.size() && name.rfind(prefix, 0) == 0 && name.find_first_not_of("0123456789", prefix.size()) == std::string::npos;
    }
    /** Retain original leaves/subtrees; reject incomplete scans and bound interrupted directory reads. */
    bool passthrough(const std::string &relative) {
        const auto source = std::string(target_) + (relative.empty() ? "" : "/" + relative);
        DIR *dir = opendir(source.c_str());
        if (!dir) return errno == ENOENT;
        bool ok = true; size_t count = 0;
        unsigned interrupted_reads = 0;
        for (;;) {
            // Only readdir's own errno distinguishes EOF from a failed or interrupted scan.
            errno = 0;
            auto *entry = readdir(dir);
            if (!entry) {
                if (errno == EINTR && ++interrupted_reads < 8) continue;
                ok = errno == 0;
                break;
            }
            interrupted_reads = 0;
            const std::string name = entry->d_name;
            if (name == "." || name == "..") continue;
            const auto key = relative.empty() ? name : relative + "/" + name;
            if (++count > 1024) { errno = E2BIG; ok = false; break; }
            if (covered_.count(key) || (relative.empty() && numbered(name, "cpu")) ||
                (relative == "cpufreq" && numbered(name, "policy"))) continue;
            const auto original = source + "/" + name, destination = staging_ + "/" + key;
            struct stat info{};
            if (lstat(original.c_str(), &info)) { ok = false; break; }
            if (S_ISLNK(info.st_mode)) {
                char bytes[4096]; const auto length = readlink(original.c_str(), bytes, sizeof(bytes));
                if (length <= 0 || static_cast<size_t>(length) >= sizeof(bytes)) { ok = false; break; }
                const std::string link(bytes, static_cast<size_t>(length));
                if (symlink(link.c_str(), destination.c_str())) { ok = false; break; }
            } else if (S_ISDIR(info.st_mode)) {
                if (mkdir(destination.c_str(), 0755) || mount(original.c_str(), destination.c_str(), nullptr, MS_BIND | MS_REC, nullptr)) { ok = false; break; }
            } else if (S_ISREG(info.st_mode)) {
                const int fd = open(destination.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
                if (fd < 0) { ok = false; break; }
                close(fd);
                if (mount(original.c_str(), destination.c_str(), nullptr, MS_BIND, nullptr)) { ok = false; break; }
            } else { errno = EINVAL; ok = false; break; }
        }
        const int saved = errno; closedir(dir); errno = saved;
        return ok;
    }
public:
    /** Derive a worker-owned mountpoint; the caller has already entered a verified private app namespace. */
    explicit CpuSysfsView(const Profile &profile, int pid) : staging_("/dev/.na_cpu_" + std::to_string(pid) + "_" + std::to_string(getpid())) {
        covered_ = profile.cpu_sysfs_missing;
        for (const auto &node : profile.cpu_sysfs) {
            covered_.insert(node.path);
            size_t slash = 0;
            while ((slash = node.path.find('/', slash)) != std::string::npos) covered_.insert(node.path.substr(0, slash++));
        }
    }
    CpuSysfsView(const CpuSysfsView &) = delete;
    CpuSysfsView &operator=(const CpuSysfsView &) = delete;
    /** Roll back the private tree on any failure; successful app mounts disappear with the namespace. */
    ~CpuSysfsView() {
        const int saved = errno;
        if (staged_) (void)umount2(staging_.c_str(), MNT_DETACH);
        if (published_ && !accepted_) (void)umount2(target_, MNT_DETACH);
        if (directory_) (void)rmdir(staging_.c_str());
        errno = saved;
    }
    /** Create a bounded, non-executable tmpfs before writing any snapshot data. */
    bool begin() {
        if (mkdir(staging_.c_str(), 0700)) return false;
        directory_ = true;
        if (!label(staging_)) return false;
        if (mount("tmpfs", staging_.c_str(), "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=4m,mode=0755")) return false;
        staged_ = true;
        return label(staging_) && passthrough("");
    }
    /** Create only validated relative directories inside this unpublished tree. */
    bool directory(const std::string &relative) {
        const auto path = staging_ + "/" + relative;
        return mkdir(path.c_str(), 0755) == 0 && label(path) && passthrough(relative);
    }
    /** Write literal bytes to a new regular file, then retain the requested ordinary-UID read denial. */
    bool file(const std::string &relative, const std::string &bytes, bool readable) {
        const auto path = staging_ + "/" + relative;
        const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return false;
        size_t done = 0;
        while (done < bytes.size()) {
            const auto count = write(fd, bytes.data() + done, bytes.size() - done);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) break;
            done += static_cast<size_t>(count);
        }
        const bool ok = done == bytes.size() && fchmod(fd, readable ? 0444 : 0000) == 0 && label(path);
        const int saved = errno;
        close(fd); errno = saved;
        return ok;
    }
    /** Retain the published tree only after the app confirms both cpuinfo bytes and every configured sysfs state. */
    void accept() { accepted_ = published_; }
    /** Publish the complete read-only tree in one move; no real CPU sysfs file is opened for writing. */
    bool publish() {
        if (mount(nullptr, staging_.c_str(), nullptr, MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr)) return false;
        if (mount(staging_.c_str(), target_, nullptr, MS_MOVE, nullptr)) return false;
        staged_ = false; published_ = true;
        struct stat info{};
        if (stat(target_, &info) || !S_ISDIR(info.st_mode)) return false;
        return true;
    }
};

/** Record a failed ordinary read without changing its verdict, credentials or original errno. */
inline bool cpu_sysfs_readback_failure(const std::string &path, const char *stage, int error,
                                      size_t expected_bytes, size_t actual_bytes) {
    const int saved = errno;
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_WARN, "NATIVEPROFILE",
        "cpu_sysfs_readback_failed pid=%d path=%s stage=%s errno=%d expected_bytes=%zu actual_bytes=%zu",
        getpid(), path.c_str(), stage, error, expected_bytes, actual_bytes);
#else
    (void)path; (void)stage; (void)error; (void)expected_bytes; (void)actual_bytes;
#endif
    errno = saved;
    return false;
}

/** Verify the application's actual read and denial semantics, including empty files and genuinely absent nodes. */
struct CpuSysfsReadback {
    const Profile &profile;
    const std::string &root;
    std::atomic<size_t> next{0};
    std::atomic<bool> valid{true};

    /** Read one configured node through ordinary application credentials; permission errors retain their meaning. */
    bool verify_node(const CpuSysfsNode &node) const {
        const auto path = root + node.path;
        const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (!node.readable) {
            if (fd >= 0) { close(fd); return cpu_sysfs_readback_failure(path, "expected_denied", 0, 0, 0); }
            return errno == EACCES || errno == EPERM ? true :
                cpu_sysfs_readback_failure(path, "expected_denied", errno, 0, 0);
        }
        if (fd < 0) return cpu_sysfs_readback_failure(path, "open", errno, node.value.size(), 0);
        std::string bytes; char buffer[1024]; bool ok = true; int read_error = 0;
        for (;;) {
            const auto size = read(fd, buffer, sizeof(buffer));
            if (size < 0 && errno == EINTR) continue;
            if (size < 0) { ok = false; read_error = errno; break; }
            if (!size) break;
            bytes.append(buffer, static_cast<size_t>(size));
            if (bytes.size() > 8192) { ok = false; read_error = EFBIG; break; }
        }
        close(fd);
        if (!ok) return cpu_sysfs_readback_failure(path, "read", read_error, node.value.size(), bytes.size());
        return bytes == node.value ? true : cpu_sysfs_readback_failure(path, "bytes", 0, node.value.size(), bytes.size());
    }

    /** Consume distinct immutable records and report any failure before the owning call joins every worker. */
    static void *run(void *context) {
        auto &work = *static_cast<CpuSysfsReadback *>(context);
        while (work.valid.load(std::memory_order_relaxed)) {
            const auto index = work.next.fetch_add(1, std::memory_order_relaxed);
            if (index >= work.profile.cpu_sysfs.size()) break;
            if (!work.verify_node(work.profile.cpu_sysfs[index])) work.valid.store(false, std::memory_order_relaxed);
        }
        return nullptr;
    }
};

/** Verify CPU records and selected external absences with ordinary credentials before accepting the snapshot. */
inline bool verify_cpu_sysfs(const Profile &profile, const std::string &root = "/sys/devices/system/cpu/",
                             unsigned readers = 4, const std::string &sysroot = "/sys/") {
    CpuSysfsReadback work{profile, root};
    const unsigned count = profile.cpu_sysfs.size() < 32 ? 1 : std::min(std::max(readers, 1U), 4U);
    pthread_t threads[3]; unsigned started = 0;
    for (unsigned index = 1; index < count; ++index) {
        if (pthread_create(&threads[started], nullptr, CpuSysfsReadback::run, &work)) break;
        ++started;
    }
    CpuSysfsReadback::run(&work);
    // These joinable handles belong only to this invocation; no reader outlives the referenced profile or root.
    for (unsigned index = 0; index < started; ++index) (void)pthread_join(threads[index], nullptr);
    if (!work.valid.load(std::memory_order_relaxed)) return false;
    for (const auto &relative : profile.cpu_sysfs_missing) {
        struct stat info{};
        const int result = lstat((root + relative).c_str(), &info);
        const int error = result ? errno : 0;
        if (result == 0 || error != ENOENT) return cpu_sysfs_readback_failure(root + relative, "expected_missing", error, 0, 0);
    }
    for (const auto &absolute : profile.cpu_sysfs_absent_paths) {
        if (!cpu_sysfs_absent_path(absolute))
            return cpu_sysfs_readback_failure(absolute, "invalid_missing", EINVAL, 0, 0);
        const auto path = sysroot + absolute.substr(5);
        struct stat info{};
        const int result = lstat(path.c_str(), &info);
        const int error = result ? errno : 0;
        if (result == 0 || error != ENOENT)
            return cpu_sysfs_readback_failure(path, "expected_missing", error, 0, 0);
    }
    return true;
}
} // namespace nativeprofile
