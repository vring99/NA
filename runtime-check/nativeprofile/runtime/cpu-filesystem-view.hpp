#pragma once
#include "cpu-filesystem.hpp"
#include "cpu-source-access.hpp"
#include <cstdlib>
#include <fstream>
#include <linux/magic.h>
#include <sched.h>
#include <signal.h>
#include <sstream>
#include <sys/mount.h>
#include <sys/statfs.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>

namespace nativeprofile {
/** Own one visible read-only CPU filesystem, with worker-failure rollback and an exact app-owner lifetime. */
class CpuFilesystemView {
    const Profile &profile_;
    int pid_;
    uint32_t uid_;
    uint64_t ticks_;
    std::string target_, staging_, context_;
    int connection_ = -1, owner_ = -1, lifecycle_ = -1;
    pid_t server_ = -1;
    bool directory_ = false, mounted_ = false, published_ = false, accepted_ = false;

    /** Confirm the same original task and full Unix UID before opening its pidfd or source tree. */
    bool owner_matches() {
        const auto root = "/proc/" + std::to_string(pid_);
        errno = 0;
        std::ifstream stat_file(root + "/stat");
        if (!stat_file.is_open()) { if (!errno) errno = EIO; return false; }
        std::string stat_line; std::getline(stat_file, stat_line);
        if (stat_file.bad()) { if (!errno) errno = EIO; return false; }
        const auto name_end = stat_line.rfind(')');
        if (name_end == std::string::npos) { errno = ESTALE; return false; }
        std::istringstream fields(stat_line.substr(name_end + 2)); std::string word;
        for (int index = 0; index <= 19; ++index) if (!(fields >> word)) { errno = ESTALE; return false; }
        char *end = nullptr; errno = 0; const auto observed_ticks = std::strtoull(word.c_str(), &end, 10);
        if (errno || !end || *end || observed_ticks != ticks_) { errno = ESTALE; return false; }
        bool found_uid = false;
        errno = 0;
        std::ifstream status(root + "/status");
        if (!status.is_open()) { if (!errno) errno = EIO; return false; }
        while (std::getline(status, word)) if (word.rfind("Uid:", 0) == 0) {
            std::istringstream ids(word.substr(4)); uint32_t value;
            for (int index = 0; index < 4; ++index) if (!(ids >> value) || value != uid_) { errno = ESTALE; return false; }
            found_uid = true; break;
        }
        if (status.bad()) { if (!errno) errno = EIO; return false; }
        if (!found_uid) { errno = ESTALE; return false; }
        errno = 0;
        std::ifstream context(root + "/attr/current"); std::string observed;
        if (!context.is_open()) { if (!errno) errno = EIO; return false; }
        std::getline(context, observed, '\0');
        if (context.bad()) { if (!errno) errno = EIO; return false; }
        while (!observed.empty() && observed.back() == '\n') observed.pop_back();
        if (observed.rfind("u:r:", 0) != 0 || observed.size() > 255 || observed.find('\n') != std::string::npos ||
            (!context_.empty() && context_ != observed)) { errno = ESTALE; return false; }
        context_ = std::move(observed); return true;
    }
    /** Keep only the filesystem's own descriptors in its helper; root control and authentication FDs stay behind. */
    static bool close_unowned(const std::set<int> &retained) {
        DIR *directory = opendir("/proc/self/fd");
        if (!directory) return false;
        const int own = dirfd(directory);
        for (;;) {
            errno = 0; auto *entry = readdir(directory);
            if (!entry) { const bool ok = errno == 0; closedir(directory); return ok; }
            char *end = nullptr; const long value = std::strtol(entry->d_name, &end, 10);
            if (end && !*end && value >= 0 && value != own && !retained.count(static_cast<int>(value))) close(static_cast<int>(value));
        }
    }
    /** Apply the same ordinary app-readable label used by the existing configured CPU nodes. */
    static bool label(const std::string &path) {
        constexpr char value[] = "u:object_r:system_file:s0";
        return setxattr(path.c_str(), "security.selinux", value, sizeof(value), 0) == 0;
    }
public:
    /** Bind the CPU view to a verified process; the optional target is for independent filesystem lab tests. */
    CpuFilesystemView(const Profile &profile, int pid, uint32_t uid, uint64_t ticks,
                      std::string target = "/sys/devices/system/cpu") :
        profile_(profile), pid_(pid), uid_(uid), ticks_(ticks), target_(std::move(target)),
        staging_("/dev/.na_cpu_" + std::to_string(pid) + "_" + std::to_string(getpid())) {}
    CpuFilesystemView(const CpuFilesystemView &) = delete;
    CpuFilesystemView &operator=(const CpuFilesystemView &) = delete;
    /** Withdraw every rejected tree and stop its helper; accepted mounts retain only their exact owner's service. */
    ~CpuFilesystemView() {
        const int error = errno;
        if (!accepted_) {
            if (published_) (void)umount2(target_.c_str(), MNT_DETACH);
            else if (mounted_) (void)umount2(staging_.c_str(), MNT_DETACH);
            if (server_ > 0) {
                (void)kill(server_, SIGTERM);
                while (waitpid(server_, nullptr, 0) < 0 && errno == EINTR) {}
            }
        }
        if (lifecycle_ >= 0) close(lifecycle_);
        if (connection_ >= 0) close(connection_);
        if (owner_ >= 0) close(owner_);
        if (directory_) (void)rmdir(staging_.c_str());
        errno = error;
    }
    /** Start a bounded helper outside the app mount namespace, then mount one normal read-only FUSE tree. */
    bool begin() {
        if (pid_ <= 0 || !ticks_ || profile_.cpu_sysfs.empty() || !owner_matches()) return false;
        if (target_ != "/sys/devices/system/cpu" && (target_.rfind("/data/local/tmp/na-cpu-fs-", 0) != 0 ||
            target_.find("..") != std::string::npos || target_.compare(target_.size() - 5, 5, "/view") != 0)) { errno = EINVAL; return false; }
        const int source = open("/sys/devices/system/cpu", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        struct statfs filesystem{};
        if (source < 0 || fstatfs(source, &filesystem) || filesystem.f_type != SYSFS_MAGIC) {
            const int error = source < 0 ? errno : EXDEV; if (source >= 0) close(source); errno = error; return false;
        }
        connection_ = open("/dev/fuse", O_RDWR | O_CLOEXEC);
#if defined(SYS_pidfd_open)
        owner_ = static_cast<int>(syscall(SYS_pidfd_open, pid_, 0));
#else
        errno = ENOSYS;
#endif
        int ready[2]{-1,-1}, lifecycle[2]{-1,-1};
        if (connection_ < 0 || owner_ < 0 || !owner_matches() || pipe2(ready, O_CLOEXEC) ||
            socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, lifecycle)) {
            const int error = errno; close(source); if (ready[0] >= 0) { close(ready[0]); close(ready[1]); } errno = error; return false;
        }
        server_ = fork();
        if (server_ == 0) {
            const std::set<int> retained{source, connection_, owner_, ready[1], lifecycle[0]};
            int error = close_unowned(retained) && unshare(CLONE_NEWNS) == 0 ? 0 : errno;
            cpu_filesystem::SourceAccess access(source, context_);
            if (!error && !access.ready()) error = EACCES;
            const auto sent = write(ready[1], &error, sizeof(error)); close(ready[1]);
            if (error || sent != static_cast<ssize_t>(sizeof(error))) _exit(51);
            cpu_filesystem::Server server(source, profile_, uid_,
                [&](const std::string &path, cpu_filesystem::SourceOperation operation) { return access.permits(path, operation); });
            _exit(server.run(connection_, owner_, lifecycle[0]));
        }
        const int fork_error = errno;
        close(source); close(ready[1]); close(lifecycle[0]); lifecycle_ = lifecycle[1];
        pollfd signal{ready[0], POLLIN, 0}; int error = 0;
        const bool serving = server_ > 0 && poll(&signal, 1, 3000) == 1 &&
            read(ready[0], &error, sizeof(error)) == static_cast<ssize_t>(sizeof(error)) && error == 0;
        close(ready[0]);
        if (!serving) { errno = server_ < 0 ? fork_error : error ? error : EIO; return false; }
        if (mkdir(staging_.c_str(), 0700)) return false;
        directory_ = true;
        if (!label(staging_)) return false;
        const auto options = "fd=" + std::to_string(connection_) + ",rootmode=40700,user_id=" + std::to_string(uid_) +
            ",group_id=" + std::to_string(uid_) + ",allow_other,default_permissions,max_read=8192,context=u:object_r:system_file:s0,fscontext=u:object_r:fuse:s0";
        if (mount("cpuview", staging_.c_str(), "fuse", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, options.c_str())) return false;
        mounted_ = true;
        // Wake the helper after attachment instead of waiting for its pre-mount polling interval.
        const char activation = 'M';
        if (send(lifecycle_, &activation, 1, MSG_NOSIGNAL) != 1) return false;
        if (statfs(staging_.c_str(), &filesystem) || filesystem.f_type != FUSE_SUPER_MAGIC) { errno = EPROTO; return false; }
        return true;
    }
    /** Move the genuine read-only filesystem to its final app-private target without extra bind mounts. */
    bool publish() {
        if (!mounted_ || published_) { errno = ESTALE; return false; }
        if (!owner_matches()) return false;
        if (mount(staging_.c_str(), target_.c_str(), nullptr, MS_MOVE, nullptr)) return false;
        published_ = true; mounted_ = false; return true;
    }
    /** Release the worker-failure guard only after the application's complete CPU readback succeeds. */
    bool accept() {
        if (!published_ || accepted_) { errno = ESTALE; return false; }
        if (!owner_matches()) return false;
        pollfd alive{owner_, POLLIN, 0};
        if (poll(&alive, 1, 0) != 0) { errno = ESTALE; return false; }
        const char token = 'A';
        if (send(lifecycle_, &token, 1, MSG_NOSIGNAL) != 1) return false;
        close(lifecycle_); lifecycle_ = -1; accepted_ = true; return true;
    }
};
} // namespace nativeprofile
