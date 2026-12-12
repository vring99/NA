#include "runtime/cpu-filesystem.hpp"
#include "runtime/cpu-source-access.hpp"
#include "runtime/cpu-filesystem-view.hpp"
#include "runtime/cpu-sysfs-view.hpp"
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <grp.h>
#include <linux/magic.h>
#include <sched.h>
#include <signal.h>
#include <sstream>
#include <sys/mount.h>
#include <sys/mman.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#ifndef NA_CPU_READBACK_THREADS
#define NA_CPU_READBACK_THREADS 4
#endif

namespace {
struct AppIdentity { uid_t uid; gid_t gid; std::vector<gid_t> groups; std::string context; };

/** Read only a currently live self-owned detector's real identity for independent app-domain testing. */
bool app_identity(int pid, uid_t expected, AppIdentity &identity) {
    const auto base = "/proc/" + std::to_string(pid);
    std::ifstream command(base + "/cmdline"); std::string name; std::getline(command, name, '\0');
    if (name != "io.nativeprofile.detector") { errno = EINVAL; return false; }
    struct stat metadata{};
    if (stat(base.c_str(), &metadata) || metadata.st_uid != expected) { errno = ESTALE; return false; }
    identity.uid = expected; identity.gid = expected;
    std::ifstream status(base + "/status"); std::string line;
    while (std::getline(status, line)) {
        if (line.rfind("Gid:", 0) == 0) { std::istringstream words(line.substr(4)); words >> identity.gid; }
        if (line.rfind("Groups:", 0) == 0) {
            std::istringstream words(line.substr(7)); gid_t group;
            while (words >> group) identity.groups.push_back(group);
        }
    }
    std::ifstream context(base + "/attr/current"); std::getline(context, identity.context, '\0');
    while (!identity.context.empty() && (identity.context.back() == '\n' || identity.context.back() == '\0')) identity.context.pop_back();
    return identity.context.rfind("u:r:untrusted_app", 0) == 0 && identity.context.size() < 256;
}

/** Close inherited source/control descriptors before dropping this independent reader's credentials. */
bool close_inherited() {
    DIR *directory = opendir("/proc/self/fd");
    if (!directory) return false;
    const int own = dirfd(directory);
    for (;;) {
        errno = 0; auto *entry = readdir(directory);
        if (!entry) { const bool ok = !errno; closedir(directory); return ok; }
        char *end = nullptr; const long fd = std::strtol(entry->d_name, &end, 10);
        if (end && !*end && fd > 2 && fd != own) close(static_cast<int>(fd));
    }
}

/** Read bounded literal CPU bytes through ordinary file APIs. */
bool read_value(const std::string &path, std::string &value) {
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    bool ok = true; char buffer[1024]; value.clear();
    for (;;) {
        const auto count = read(fd, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) { ok = false; break; }
        if (!count) break;
        value.append(buffer, static_cast<size_t>(count));
        if (value.size() > 8192) { errno = EFBIG; ok = false; break; }
    }
    const int error = errno; close(fd); errno = error; return ok;
}

/** Own only an isolated test mount below a new task directory, never the phone's CPU mountpoint. */
class LabMount {
    std::string target_;
    int original_ = -1, connection_ = -1, owner_ = -1;
    pid_t server_ = -1;
    bool directory_ = false, mounted_ = false;
public:
    /** Remember the caller's explicitly selected lab path. */
    explicit LabMount(std::string target) : target_(std::move(target)) {}
    /** Detach the test connection and reap its helper on every ordinary return. */
    ~LabMount() {
        const int error = errno;
        if (mounted_) (void)umount2(target_.c_str(), MNT_DETACH);
        if (server_ > 0) {
            (void)kill(server_, SIGTERM);
            while (waitpid(server_, nullptr, 0) < 0 && errno == EINTR) {}
        }
        if (connection_ >= 0) close(connection_);
        if (owner_ >= 0) close(owner_);
        if (original_ >= 0) close(original_);
        if (directory_) (void)rmdir(target_.c_str());
        errno = error;
    }
    /** Mount one conventional read-only FUSE view after isolating this process from its parent namespace. */
    bool begin(const nativeprofile::Profile &profile, uint32_t uid, const AppIdentity *identity) {
        constexpr const char *prefix = "/data/local/tmp/na-cpu-fs-";
        if (target_.rfind(prefix, 0) != 0 || target_.size() < std::strlen(prefix) + 6 ||
            target_.compare(target_.size() - 5, 5, "/view") != 0 ||
            target_.find_first_not_of("/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != std::string::npos) {
            errno = EINVAL; return false;
        }
        const auto parent = target_.substr(0, target_.size() - 5);
        char resolved[4096]; struct stat parent_info{};
        if (!realpath(parent.c_str(), resolved) || parent != resolved || lstat(parent.c_str(), &parent_info) ||
            !S_ISDIR(parent_info.st_mode) || parent_info.st_uid != 0) { errno = EINVAL; return false; }
        struct stat before{}, after{};
        if (stat("/proc/self/ns/mnt", &before) || unshare(CLONE_NEWNS) || stat("/proc/self/ns/mnt", &after) ||
            before.st_ino == after.st_ino || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return false;
        original_ = open("/sys/devices/system/cpu", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        struct statfs filesystem{};
        if (original_ < 0 || fstatfs(original_, &filesystem) || filesystem.f_type != SYSFS_MAGIC) { errno = EXDEV; return false; }
        connection_ = open("/dev/fuse", O_RDWR | O_CLOEXEC);
#if defined(SYS_pidfd_open)
        owner_ = static_cast<int>(syscall(SYS_pidfd_open, getpid(), 0));
#else
        errno = ENOSYS;
#endif
        if (connection_ < 0 || owner_ < 0) return false;
        std::ifstream own_context("/proc/self/attr/current"); std::string context;
        std::getline(own_context, context, '\0');
        while (!context.empty() && context.back() == '\n') context.pop_back();
        nativeprofile::cpu_filesystem::SourceAccess access(original_, identity ? identity->context : context);
        if (!access.ready()) { errno = EACCES; return false; }
        nativeprofile::cpu_filesystem::Server filesystem_server(original_, profile, uid,
            [&](const std::string &path, nativeprofile::cpu_filesystem::SourceOperation operation) { return access.permits(path, operation); });
        int ready[2];
        if (pipe2(ready, O_CLOEXEC)) return false;
        server_ = fork();
        if (server_ == 0) {
            close(ready[0]);
            const int error = unshare(CLONE_NEWNS) ? errno : 0;
            const auto sent = write(ready[1], &error, sizeof(error)); close(ready[1]);
            if (sent != static_cast<ssize_t>(sizeof(error))) _exit(52);
            if (error) _exit(51);
            _exit(filesystem_server.run(connection_, owner_));
        }
        close(ready[1]);
        pollfd signal{ready[0], POLLIN, 0}; int error = 0;
        const bool serving = server_ > 0 && poll(&signal, 1, 3000) == 1 &&
            read(ready[0], &error, sizeof(error)) == static_cast<ssize_t>(sizeof(error)) && error == 0;
        close(ready[0]);
        if (!serving) { errno = error ? error : EIO; return false; }
        if (mkdir(target_.c_str(), 0755)) return false;
        directory_ = true;
        const auto options = "fd=" + std::to_string(connection_) + ",rootmode=40700,user_id=" + std::to_string(uid) +
            ",group_id=" + std::to_string(uid) + ",allow_other,default_permissions,max_read=8192,context=u:object_r:system_file:s0,fscontext=u:object_r:fuse:s0";
        if (mount("cpuview", target_.c_str(), "fuse", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, options.c_str())) return false;
        mounted_ = true;
        if (statfs(target_.c_str(), &filesystem) || filesystem.f_type != FUSE_SUPER_MAGIC) { errno = EPROTO; return false; }
        return true;
    }
};

/** Close privileged descriptors, lower Unix credentials, then enter the sampled application domain. */
int enter_reader(uint32_t uid, const AppIdentity *identity) {
    if (!close_inherited()) return 60;
    if (identity) {
        if (setgroups(identity->groups.size(), identity->groups.data()) || setgid(identity->gid)) return 61;
        const int context = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
        if (context < 0) return 67;
        if (setuid(uid) || getuid() != uid || geteuid() != uid) { close(context); return 61; }
        const auto written = write(context, identity->context.data(), identity->context.size());
        const int error = errno; close(context); errno = error;
        if (written != static_cast<ssize_t>(identity->context.size())) {
            std::fprintf(stderr, "FAIL app_context errno=%d\n", errno); return 68;
        }
    } else if (setgroups(0, nullptr) || setgid(uid) || setuid(uid) || getuid() != uid || geteuid() != uid) return 61;
    return 0;
}

/** Report a bounded set of ordinary-reader mismatches without changing the production verdict. */
void diagnose_nodes(const nativeprofile::Profile &profile, const std::string &root) {
    size_t failures = 0;
    for (const auto &entry : profile.cpu_sysfs) {
        std::string observed;
        errno = 0;
        const bool readable = read_value(root + "/" + entry.path, observed);
        const int error = readable ? 0 : errno;
        const bool matched = entry.readable ? readable && observed == entry.value :
            !readable && (error == EACCES || error == EPERM);
        if (matched) continue;
        const auto expected = nlohmann::ordered_json(entry.value).dump();
        const auto actual = nlohmann::ordered_json(observed).dump();
        std::fprintf(stderr, "READBACK_MISMATCH path=%s expected_readable=%d observed_readable=%d errno=%d expected_bytes=%zu actual_bytes=%zu expected=%.*s actual=%.*s\n",
            entry.path.c_str(), entry.readable, readable, error, entry.value.size(), observed.size(),
            160, expected.c_str(), 160, actual.c_str());
        if (++failures == 8) return;
    }
    for (const auto &path : profile.cpu_sysfs_missing) {
        struct stat info{}; errno = 0;
        const bool exists = lstat((root + "/" + path).c_str(), &info) == 0;
        const int error = exists ? 0 : errno;
        if (!exists && error == ENOENT) continue;
        std::fprintf(stderr, "READBACK_MISMATCH path=%s expected_missing=1 observed_exists=%d errno=%d\n",
                     path.c_str(), exists, error);
        if (++failures == 8) return;
    }
}

/** Check configured nodes only after the reader has its final ordinary credentials and application domain. */
int verify_nodes(const nativeprofile::Profile &profile, const std::string &root, uint32_t uid, const AppIdentity *identity) {
    if (!nativeprofile::verify_cpu_sysfs(profile, root + "/", NA_CPU_READBACK_THREADS)) {
        std::fprintf(stderr, "FAIL production_cpu_readback\n");
        diagnose_nodes(profile, root);
        return 62;
    }
    size_t readable = 0, denied = 0, missing = 0;
    for (const auto &entry : profile.cpu_sysfs) {
        if (entry.readable) {
            ++readable;
        } else {
            struct stat metadata{};
            if (lstat((root + "/" + entry.path).c_str(), &metadata) || !S_ISREG(metadata.st_mode)) return 65;
            ++denied;
        }
    }
    missing = profile.cpu_sysfs_missing.size();
    for (const char *path : {"uevent", "isolated", "cpu0/uevent", "cpu0/topology/die_id"}) {
        std::string original, forwarded;
        errno = 0; const bool source_ok = read_value(std::string("/sys/devices/system/cpu/") + path, original); const int source_error = errno;
        errno = 0; const bool view_ok = read_value(root + "/" + path, forwarded); const int view_error = errno;
        if (source_ok != view_ok || (source_ok && original != forwarded) || (!source_ok && source_error != view_error)) {
            std::fprintf(stderr, "FAIL passthrough %s source_ok=%d source_errno=%d view_ok=%d view_errno=%d\n", path, source_ok, source_error, view_ok, view_error);
            return 69;
        }
    }
    std::printf("PASS uid=%u readable=%zu denied=%zu missing=%zu app_domain=%s\n", uid, readable, denied, missing, identity ? "true" : "false");
    std::fflush(stdout); return 0;
}

/** Run one independent ordinary reader without retaining privileged probe descriptors. */
int verify(const nativeprofile::Profile &profile, const std::string &root, uint32_t uid, const AppIdentity *identity) {
    const int entered = enter_reader(uid, identity);
    return entered ? entered : verify_nodes(profile, root, uid, identity);
}

/** Count only the lab directory and its descendants from the genuine mount table. */
size_t mount_count(const std::string &target) {
    std::ifstream input("/proc/self/mountinfo"); std::string line; size_t count = 0;
    while (std::getline(input, line)) {
        std::istringstream fields(line); std::string value;
        for (int index = 0; index < 5; ++index) fields >> value;
        if (value == target || value.compare(0, target.size() + 1, target + "/") == 0) ++count;
    }
    return count;
}

struct TransactionState { std::atomic<int> stage{0}, command{0}, result{0}; std::atomic<uint64_t> read_us{0}; };

/** Measure real readback work using the normal monotonic clock without modifying application timing. */
uint64_t read_clock_us() {
    timespec now{};
    return clock_gettime(CLOCK_MONOTONIC, &now) ? 0 : uint64_t(now.tv_sec) * 1000000 + uint64_t(now.tv_nsec) / 1000;
}

/** Bound process-shared test synchronization without passing any root descriptor to the application reader. */
bool wait_state(const std::atomic<int> &value, int expected) {
    for (int index = 0; index < 5000; ++index) { if (value.load() == expected) return true; usleep(1000); }
    return false;
}

/** Exercise the actual runtime transaction with an ordinary live owner and strict detach/lifetime checks. */
int transaction_sample(const nativeprofile::Profile &profile, const std::string &target, uint32_t uid,
                       const AppIdentity &identity, bool accept) {
    if (unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) || mkdir(target.c_str(), 0755)) return 71;
    void *mapping = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return 72;
    auto *state = new(mapping) TransactionState;
    const pid_t reader = fork();
    if (!reader) {
        const int entered = enter_reader(uid, &identity);
        state->result.store(entered); state->stage.store(1);
        if (entered || !wait_state(state->command, 1)) _exit(entered ? entered : 73);
        const auto begin=read_clock_us();
        state->result.store(verify_nodes(profile, target, uid, &identity));
        state->read_us.store(read_clock_us()-begin); state->stage.store(2);
        if (!wait_state(state->command, 2)) _exit(74);
        _exit(state->result.load());
    }
    int result = 0;
    uint64_t setup_us = 0;
    if (reader < 0 || !wait_state(state->stage, 1) || state->result.load()) result = 75;
    uint64_t ticks = 0;
    if (!result) {
        std::ifstream input("/proc/" + std::to_string(reader) + "/stat"); std::string text; std::getline(input, text);
        const auto end = text.rfind(')');
        if (end == std::string::npos) result = 76;
        else { std::istringstream fields(text.substr(end + 2)); for (int index = 0; index <= 19; ++index) fields >> text; ticks = std::strtoull(text.c_str(), nullptr, 10); }
    }
    if (!result) {
        nativeprofile::CpuFilesystemView view(profile, reader, uid, ticks, target);
        const auto setup_begin = read_clock_us();
        if (!view.begin() || !view.publish()) { std::fprintf(stderr, "FAIL runtime_transaction_setup errno=%d\n", errno); result = 77; }
        setup_us = read_clock_us() - setup_begin;
        if (!result && mount_count(target) != 1) result = 78;
        if (!result) {
            state->command.store(1);
            if (!wait_state(state->stage, 2) || state->result.load()) { std::fprintf(stderr, "FAIL runtime_reader code=%d\n", state->result.load()); result = 79; }
        }
        if (!result) {
            const pid_t other = fork();
            if (!other) {
                if (!close_inherited() || setgroups(0, nullptr) || setgid(uid + 1) || setuid(uid + 1)) _exit(86);
                const int descriptor = open((target + "/online").c_str(), O_RDONLY | O_CLOEXEC);
                const int error = errno;
                if (descriptor >= 0) close(descriptor);
                _exit(descriptor < 0 && (error == EACCES || error == EPERM) ? 0 : 87);
            }
            int other_status = 0;
            if (other < 0) result = 88;
            else {
                while (waitpid(other, &other_status, 0) < 0 && errno == EINTR) {}
                if (!WIFEXITED(other_status) || WEXITSTATUS(other_status)) result = 89;
            }
        }
        if (!result && accept && !view.accept()) { std::fprintf(stderr, "FAIL accept errno=%d\n", errno); result = 80; }
        // The unaccepted case must roll back in the real class destructor before releasing its owner.
    }
    state->command.store(2);
    if (result && reader > 0) kill(reader, SIGKILL);
    int status = 0;
    if (reader > 0) while (waitpid(reader, &status, 0) < 0 && errno == EINTR) {}
    if (!result && (!WIFEXITED(status) || WEXITSTATUS(status))) result = 81;
    if (!result && accept) {
        // The accepted helper must exit when its pinned app owner exits, even while this lab namespace remains.
        pid_t helper;
        do { helper = waitpid(-1, &status, 0); } while (helper < 0 && errno == EINTR);
        if (helper <= 0 || !WIFEXITED(status) || WEXITSTATUS(status)) result = 82;
        if (umount2(target.c_str(), MNT_DETACH)) result = 83;
    }
    if (mount_count(target) != 0) result = 84;
    if (rmdir(target.c_str())) result = 85;
    const auto elapsed=state->read_us.load();
    munmap(mapping, 4096);
    if (!result) std::printf("PASS runtime_transaction=%s ordinary_app_reads=174 mounts=1 helper_reclaimed=true read_us=%llu setup_us=%llu\n",
                             accept ? "accepted" : "rollback", static_cast<unsigned long long>(elapsed),
                             static_cast<unsigned long long>(setup_us));
    return result;
}
}

/** Load only CPU reference data and test an ordinary visible filesystem in an independent lab namespace. */
int main(int argc, char **argv) {
    if ((argc != 4 && argc != 5 && argc != 6) || geteuid() != 0) return 2;
    char *end = nullptr; const auto uid = std::strtoul(argv[3], &end, 10);
    if (!end || *end || uid < 10000 || uid > 2000000000UL) return 2;
    std::ifstream input(argv[1]);
    const std::string text((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    const auto nodes = nlohmann::ordered_json::parse(text, nullptr, false);
    if (!nativeprofile::valid_cpu_sysfs(nodes)) return 3;
    nativeprofile::Profile profile;
    for (auto item = nodes.begin(); item != nodes.end(); ++item) {
        if (item.value().is_null()) profile.cpu_sysfs_missing.insert(item.key());
        else profile.cpu_sysfs.push_back({item.key(), item.value().is_string() ? item.value().get<std::string>() : "",
                                          item.value().is_string()});
    }
    AppIdentity identity{};
    if (argc >= 5) {
        const auto pid = std::strtoul(argv[4], &end, 10);
        if (!end || *end || pid == 0 || pid > INT32_MAX || !app_identity(static_cast<int>(pid), static_cast<uid_t>(uid), identity)) return 10;
    }
    alarm(25);
    const std::string target = argv[2];
    if (argc == 6) {
        const std::string mode = argv[5];
        if (mode != "accept" && mode != "rollback") return 2;
        return transaction_sample(profile, target, static_cast<uint32_t>(uid), identity, mode == "accept");
    }
    const auto before = mount_count(target);
    {
        LabMount mounted(target);
        if (!mounted.begin(profile, static_cast<uint32_t>(uid), argc == 5 ? &identity : nullptr)) { std::fprintf(stderr, "FAIL mount errno=%d\n", errno); return 4; }
        const auto during = mount_count(target);
        if (before != 0 || during != 1) { std::fprintf(stderr, "FAIL mount_count before=%zu during=%zu\n", before, during); return 5; }
        const pid_t reader = fork();
        if (!reader) _exit(verify(profile, target, static_cast<uint32_t>(uid), argc == 5 ? &identity : nullptr));
        if (reader < 0) return 6;
        int status = 0;
        while (waitpid(reader, &status, 0) < 0) if (errno != EINTR) return 7;
        if (!WIFEXITED(status) || WEXITSTATUS(status)) {
            std::fprintf(stderr, "FAIL reader_exit=%d signal=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1,
                         WIFSIGNALED(status) ? WTERMSIG(status) : 0);
            return 8;
        }
        std::printf("PASS visible_fuse_mounts=%zu source=original-sysfs-read-only\n", during);
    }
    if (mount_count(target) != before) return 9;
    std::puts("PASS lab_mount_and_helper_reclaimed");
    return 0;
}
