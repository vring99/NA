/* SPDX-License-Identifier: GPL-2.0-only */
#define NA_CPU_OPEN_GATE_NO_MAIN
#include "open-gate.cpp"
#include <sys/eventfd.h>
#include <linux/stat.h>
#include <memory>
#include "fixture-child.hpp"

extern "C" long na_cpu_native_syscall(long number, long first, long second, long third, long fourth, long fifth, long sixth);
extern "C" const char na_cpu_native_after_svc[];

// Only this fixture's trusted supervisor uses this explicit native-call entry. It does not disable Android's existing filters.
asm(".text\n"
    ".p2align 2\n"
    ".global na_cpu_native_syscall\n"
    ".type na_cpu_native_syscall,%function\n"
    "na_cpu_native_syscall:\n"
    ".inst 0xd503245f\n"
    "mov x8,x0\nmov x0,x1\nmov x1,x2\nmov x2,x3\nmov x3,x4\nmov x4,x5\nmov x5,x6\n"
    "svc #0\n"
    ".global na_cpu_native_after_svc\n"
    "na_cpu_native_after_svc:\n"
    "ret\n"
    ".size na_cpu_native_syscall,.-na_cpu_native_syscall\n");

namespace {
struct ThreadState {
    const na_cpu_directory_tree *tree;
    const std::map<std::string, int> *literals;
    int directory = -1;
    std::string directory_path;
    int listener = -1, stop = -1, error = 0;
    int first_file_error = 0, first_file_stage = 0;
    unsigned served = 0;
};

/** Prepare a read-only configured tree and source-entry names in a task-owned private temporary directory, without mounting it. */
class PreparedDirectory {
    std::string base_;
    int root_ = -1;
    const na_cpu_directory_tree *tree_;
    gid_t group_;

    /** Assign the existing ordinary-app-readable label and deny ordinary clients all mutations. */
    bool protect(int file, bool directory, bool denied = false) {
        constexpr char label[] = "u:object_r:system_file:s0";
        return !fchown(file, 0, group_) && !fchmod(file, directory ? 0050 : denied ? 0000 : 0040) &&
            !fsetxattr(file, "security.selinux", label, sizeof(label), 0);
    }

    /** Create one model or source-name placeholder, never a device node and never an original CPU write. */
    bool leaf(int parent, const std::string &name, const std::string &relative, mode_t source_mode, const std::string &source_link) {
        na_cpu_directory_view view{};
        if (na_cpu_directory_lookup(tree_, relative.c_str(), &view)) return false;
        if (view.kind == NA_CPU_DIRECTORY_ABSENT) return true;
        const bool directory = view.kind == NA_CPU_DIRECTORY_DIRECTORY ||
            (view.kind == NA_CPU_DIRECTORY_SOURCE && S_ISDIR(source_mode));
        if (view.kind == NA_CPU_DIRECTORY_SOURCE && S_ISLNK(source_mode))
            return !symlinkat(source_link.c_str(), parent, name.c_str());
        if (directory) {
            if (mkdirat(parent, name.c_str(), 0700)) return false;
            const int child = openat(parent, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (child < 0) return false;
            bool ok = view.kind != NA_CPU_DIRECTORY_DIRECTORY || populate(child, relative);
            if (ok) ok = protect(child, true);
            const int error = errno; ::close(child); errno = error; return ok;
        }
        if (view.kind == NA_CPU_DIRECTORY_SOURCE && !S_ISREG(source_mode)) { errno = EOPNOTSUPP; return false; }
        const int file = openat(parent, name.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (file < 0) return false;
        size_t offset = 0;
        while (offset < view.length) {
            const auto count = write(file, static_cast<const char *>(view.bytes) + offset, view.length - offset);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) break;
            offset += static_cast<size_t>(count);
        }
        const bool ok = offset == view.length && protect(file, false, view.kind == NA_CPU_DIRECTORY_DENIED);
        const int error = errno; ::close(file); errno = error; return ok;
    }

    /** Merge model children with original source entry names, retaining strict errors and bounded directory reads. */
    bool populate(int parent, const std::string &relative) {
        size_t needed = 0;
        if (na_cpu_directory_children(tree_, relative.c_str(), nullptr, 0, &needed)) return false;
        std::vector<unsigned> children(needed);
        if (na_cpu_directory_children(tree_, relative.c_str(), children.data(), children.size(), &needed)) return false;
        std::set<std::string> names;
        for (auto id : children) {
            na_cpu_directory_view child{};
            if (na_cpu_directory_get(tree_, id, &child)) return false;
            const std::string path = child.path;
            names.insert(path.substr(path.find_last_of('/') == std::string::npos ? 0 : path.find_last_of('/') + 1));
        }
        const auto source = std::string("/sys/devices/system/cpu") + (relative.empty() ? "" : "/" + relative);
        DIR *directory = opendir(source.c_str());
        if (directory) {
            size_t count = 0; bool ok = true;
            for (;;) {
                errno = 0; auto *entry = readdir(directory);
                if (!entry) { ok = !errno; break; }
                const std::string name = entry->d_name;
                if (name == "." || name == "..") continue;
                if (++count > 1024) { errno = E2BIG; ok = false; break; }
                names.insert(name);
            }
            const int error = errno; closedir(directory); errno = error;
            if (!ok) return false;
        } else if (errno != ENOENT) return false;
        for (const auto &name : names) {
            const auto path = relative.empty() ? name : relative + "/" + name;
            na_cpu_directory_view view{};
            if (na_cpu_directory_lookup(tree_, path.c_str(), &view)) return false;
            if (view.kind == NA_CPU_DIRECTORY_ABSENT) continue;
            struct stat metadata{}; std::string link;
            if (view.kind == NA_CPU_DIRECTORY_SOURCE) {
                const auto file = source + "/" + name;
                if (lstat(file.c_str(), &metadata)) return false;
                if (S_ISLNK(metadata.st_mode)) {
                    char bytes[4096]; const auto size = readlink(file.c_str(), bytes, sizeof(bytes));
                    if (size <= 0 || size >= static_cast<ssize_t>(sizeof(bytes))) return false;
                    link.assign(bytes, static_cast<size_t>(size));
                }
            }
            if (!leaf(parent, name, path, metadata.st_mode, link)) return false;
        }
        return true;
    }

    /** Remove only entries beneath this fixture's retained directory descriptor, refusing to follow any symlink. */
    static bool remove_entries(int parent) {
        // A new open description starts at offset zero even after a previous cleanup attempt.
        const int duplicate = openat(parent, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (duplicate < 0) return false;
        DIR *directory = fdopendir(duplicate);
        if (!directory) { ::close(duplicate); return false; }
        bool ok = true;
        for (;;) {
            errno = 0; auto *entry = readdir(directory);
            if (!entry) { if (errno) ok = false; break; }
            const std::string name = entry->d_name;
            if (name == "." || name == "..") continue;
            struct stat info{};
            if (fstatat(parent, name.c_str(), &info, AT_SYMLINK_NOFOLLOW)) { ok = false; break; }
            if (S_ISDIR(info.st_mode)) {
                const int child = openat(parent, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (child < 0 || !remove_entries(child)) ok = false;
                if (child >= 0) ::close(child);
                if (!ok || unlinkat(parent, name.c_str(), AT_REMOVEDIR)) { ok = false; break; }
            } else if (unlinkat(parent, name.c_str(), 0)) { ok = false; break; }
        }
        const int error = errno; closedir(directory); errno = error; return ok;
    }

public:
    /** Keep the reference model alive until this task-owned prepared tree is destroyed. */
    PreparedDirectory(const na_cpu_directory_tree *tree, gid_t group) : tree_(tree), group_(group) {}
    PreparedDirectory(const PreparedDirectory &) = delete;
    PreparedDirectory &operator=(const PreparedDirectory &) = delete;
    /** Reclaim only this fixture's new tree after its ordinary readers have exited. */
    ~PreparedDirectory() {
        const int saved = errno;
        if (!close()) std::fprintf(stderr, "prepared_directory_cleanup_failed errno=%d\n", errno);
        errno = saved;
    }
    /** Materialize a private immutable directory; this is a bounded snapshot, not a production live directory bridge. */
    bool begin() {
        char name[] = "/data/local/tmp/na-cpu-directory-tree-XXXXXX";
        if (!mkdtemp(name)) return false;
        base_ = name;
        if (mkdir((base_ + "/view").c_str(), 0700)) return false;
        root_ = open((base_ + "/view").c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        return root_ >= 0 && populate(root_, "") && protect(root_, true);
    }
    /** Expose only this immutable tree descriptor to the independent app-identity child. */
    int descriptor() const { return root_; }
    /** Supply the actual prepared path for relative-descriptor recognition, never for mount-table rewriting. */
    std::string path() const { return base_ + "/view"; }
    /** Delete exact owned entries without recursive shell commands or traversal of the original sysfs tree. */
    bool close() {
        if (root_ >= 0) {
            if (!remove_entries(root_)) return false;
            const int result = ::close(root_); root_ = -1;
            if (result) return false;
        }
        if (!base_.empty()) {
            if (rmdir((base_ + "/view").c_str()) && errno != ENOENT) return false;
            if (rmdir(base_.c_str()) && errno != ENOENT) return false;
            base_.clear();
        }
        return true;
    }
};

/** Issue one explicitly native supervisor syscall while preserving libc's ordinary errno convention. */
long thread_native(long number, long first = 0, long second = 0, long third = 0,
                   long fourth = 0, long fifth = 0, long sixth = 0) {
    const auto result = na_cpu_native_syscall(number, first, second, third, fourth, fifth, sixth);
    if (result < 0 && result >= -4095) { errno = static_cast<int>(-result); return -1; }
    return result;
}

/** Filter normal app path calls while retaining a separate explicit native syscall entry for the in-process supervisor. */
int thread_install() {
    const auto address = reinterpret_cast<uintptr_t>(na_cpu_native_after_svc);
    std::vector<sock_filter> instructions{
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, instruction_pointer) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(address >> 32), 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, instruction_pointer)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(address), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr))
    };
    for (const uint32_t call : {SYS_openat, SYS_newfstatat, SYS_statx, SYS_faccessat, SYS_readlinkat}) {
        instructions.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, call, 0, 1));
        instructions.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF));
    }
    instructions.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    sock_fprog program{static_cast<unsigned short>(instructions.size()), instructions.data()};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return -1;
    return static_cast<int>(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &program));
}

/** Synchronize the existing listener chain to this disposable process's existing threads without replacing prior kernel filters. */
int thread_synchronize() {
    sock_filter instruction = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    sock_fprog program{1, &instruction};
    return static_cast<int>(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &program));
}

/** Reopen a root-prepared immutable literal under the application's real permissions, retaining actual O_PATH/read-only semantics. */
[[maybe_unused]] int thread_literal(const ThreadState &state, const na_cpu_directory_view &view, uint32_t flags, int &stage) {
    stage = 1;
    const auto found = state.literals->find(view.path);
    if (found == state.literals->end()) { errno = ENOENT; return -1; }
    stage = 2;
    const auto name = "/proc/self/fd/" + std::to_string(found->second);
    const int reopened = static_cast<int>(thread_native(SYS_openat, AT_FDCWD, reinterpret_cast<long>(name.c_str()),
        (flags & O_CLOEXEC) | (flags & O_PATH ? O_PATH : O_RDONLY)));
    return reopened;
}

/** Answer with a real descriptor already in this process's shared table, closing it if the original syscall was cancelled. */
bool thread_reply(ThreadState &state, const seccomp_notif &request, int file, int error = 0, bool unchanged = false) {
    seccomp_notif_resp response{}; response.id = request.id; response.val = file; response.error = error;
    if (unchanged) { response.val = 0; response.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE; }
    if (!ioctl(state.listener, SECCOMP_IOCTL_NOTIF_SEND, &response)) return true;
    const int observed = errno;
    if (file >= 0 && !unchanged) close(file);
    return observed == ENOENT;
}

/** Resolve a copied canonical CPU path or a descriptor relative to the real prepared directory; unknown paths stay unchanged. */
int thread_path(const ThreadState &state, const seccomp_notif &request, std::string &relative) {
    std::string path;
    const int copied = open_copy_path(request.pid, request.data.args[1], path);
    if (copied) return copied;
    constexpr char root[] = "/sys/devices/system/cpu";
    if (path == root) { relative.clear(); return 1; }
    if (path.rfind(std::string(root) + "/", 0) == 0) { relative = path.substr(sizeof(root)); return 1; }
    if (path.empty() || path.front() == '/') return 0;
    const int descriptor = static_cast<int>(request.data.args[0]);
    const auto location = descriptor == AT_FDCWD ? "/proc/self/cwd" : "/proc/self/fd/" + std::to_string(descriptor);
    char bytes[4096];
    const auto count = thread_native(SYS_readlinkat, AT_FDCWD, reinterpret_cast<long>(location.c_str()),
                                     reinterpret_cast<long>(bytes), sizeof(bytes));
    if (count <= 0 || count == sizeof(bytes)) return 0;
    const std::string directory(bytes, static_cast<size_t>(count));
    for (const auto &prefix : {state.directory_path, std::string(root)}) {
        if (directory == prefix) { relative = path; return 1; }
        if (directory.rfind(prefix + "/", 0) == 0) { relative = directory.substr(prefix.size() + 1) + "/" + path; return 1; }
    }
    return 0;
}

/** Route recognized CPU paths to real read-only model objects or the application's unchanged original source permissions. */
int thread_open(ThreadState &state, const seccomp_notif &request) {
    uint64_t id = request.id;
    if (ioctl(state.listener, SECCOMP_IOCTL_NOTIF_ID_VALID, &id)) return errno == ENOENT ? 0 : 1;
    std::string relative; const int recognized = thread_path(state, request, relative);
    if (recognized < 0) return thread_reply(state, request, -1, recognized) ? 0 : 2;
    if (!recognized) return thread_reply(state, request, -1, 0, true) ? 0 : 3;
    na_cpu_directory_view view{};
    const int found = na_cpu_directory_lookup(state.tree, relative.c_str(), &view);
    if (found) return thread_reply(state, request, -1, found) ? 0 : 4;
    ++state.served;
    if (view.kind == NA_CPU_DIRECTORY_ABSENT) return thread_reply(state, request, -1, -ENOENT) ? 0 : 6;
    const bool source = view.kind == NA_CPU_DIRECTORY_SOURCE;
    const std::string original = "/sys/devices/system/cpu" + (relative.empty() ? "" : "/" + relative);
    const auto location = source ? original : relative.empty() ? "." : relative;
    const int directory = source ? AT_FDCWD : state.directory;
    long native_result;
    if (request.data.nr == SYS_newfstatat || request.data.nr == SYS_statx || request.data.nr == SYS_faccessat ||
        request.data.nr == SYS_readlinkat) {
        native_result = thread_native(request.data.nr, directory, reinterpret_cast<long>(location.c_str()),
                                      request.data.args[2], request.data.args[3], request.data.args[4], request.data.args[5]);
        seccomp_notif_resp response{}; response.id = request.id;
        response.val = native_result; response.error = native_result < 0 ? -errno : 0;
        return !ioctl(state.listener, SECCOMP_IOCTL_NOTIF_SEND, &response) || errno == ENOENT ? 0 : 12;
    }
    const auto flags = static_cast<uint32_t>(request.data.args[2]);
    if (flags & (O_CREAT | O_TRUNC | O_APPEND) || (flags & O_ACCMODE) != O_RDONLY)
        return thread_reply(state, request, -1, -EROFS) ? 0 : 8;
    if ((flags & O_DIRECTORY) && !source && view.kind != NA_CPU_DIRECTORY_DIRECTORY)
        return thread_reply(state, request, -1, -ENOTDIR) ? 0 : 9;
    if (view.kind == NA_CPU_DIRECTORY_DENIED && !(flags & O_PATH))
        return thread_reply(state, request, -1, -EACCES) ? 0 : 10;
    int stage = 6;
    const int file = static_cast<int>(thread_native(SYS_openat, directory, reinterpret_cast<long>(location.c_str()), flags,
                                                   request.data.args[3]));
    if (file < 0 && !state.first_file_error) { state.first_file_error = errno; state.first_file_stage = stage; }
    return thread_reply(state, request, file, file < 0 ? -errno : 0) ? 0 : 11;
}

/** Serve a bounded disposable in-process listener, using an eventfd to end after the client finishes. */
void *thread_service(void *value) {
    auto &state = *static_cast<ThreadState *>(value);
    for (;;) {
        pollfd endpoints[]{{state.listener, POLLIN, 0}, {state.stop, POLLIN, 0}};
        const int ready = poll(endpoints, 2, 3000);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) { state.error = 1; return nullptr; }
        if (endpoints[1].revents) return nullptr;
        if (!(endpoints[0].revents & POLLIN)) { state.error = 2; return nullptr; }
        seccomp_notif request{};
        if (ioctl(state.listener, SECCOMP_IOCTL_NOTIF_RECV, &request)) {
            if (errno == EINTR || errno == ENOENT) continue;
            state.error = 3; return nullptr;
        }
        if (request.flags || (request.data.nr != SYS_openat && request.data.nr != SYS_newfstatat &&
            request.data.nr != SYS_statx && request.data.nr != SYS_faccessat && request.data.nr != SYS_readlinkat)) {
            state.error = 4; return nullptr;
        }
        if (syscall(SYS_tgkill, getpid(), request.pid, 0)) {
            if (!thread_reply(state, request, -1, -EOPNOTSUPP)) { state.error = 5; return nullptr; }
            continue;
        }
        const int result = thread_open(state, request);
        if (result) { state.error = 10 + result; return nullptr; }
    }
}

struct ExistingThread {
    const nlohmann::ordered_json *nodes;
    std::atomic<int> ready{0}, command{0};
    OpenState state{};
};

/** Start before listener installation so TSYNC must actually reach an already-existing ordinary client thread. */
void *thread_existing_client(void *value) {
    auto &client = *static_cast<ExistingThread *>(value);
    client.ready.store(1);
    if (!wait_state(client.command, 1)) { client.state.failures = 1; return nullptr; }
    open_client(*client.nodes, &client.state);
    return nullptr;
}

struct ThreadDirent {
    uint64_t inode;
    int64_t next;
    uint16_t length;
    uint8_t type;
    char name[1];
};

/** Read genuine kernel directory records from the supplied descriptor and reject incomplete or malformed records. */
std::set<std::string> thread_directory_names(int file, OpenState *state) {
    std::set<std::string> names; size_t total = 0;
    for (;;) {
        alignas(uint64_t) char bytes[512];
        const auto count = syscall(SYS_getdents64, file, bytes, sizeof(bytes));
        if (count < 0 && errno == EINTR) continue;
        open_check(state, count >= 0);
        if (count <= 0) break;
        size_t offset = 0;
        while (offset < static_cast<size_t>(count)) {
            if (static_cast<size_t>(count) - offset < offsetof(ThreadDirent, name) + 1) { open_check(state, false); return {}; }
            ThreadDirent entry{}; std::memcpy(&entry, bytes + offset, offsetof(ThreadDirent, name));
            if (entry.length < offsetof(ThreadDirent, name) + 1 || entry.length > static_cast<size_t>(count) - offset) {
                open_check(state, false); return {};
            }
            const auto *name = bytes + offset + offsetof(ThreadDirent, name);
            const size_t room = entry.length - offsetof(ThreadDirent, name);
            const size_t length = strnlen(name, room);
            if (length == room || ++total > 8192) { open_check(state, false); return {}; }
            const std::string value(name, length);
            if (value != "." && value != "..") names.insert(value);
            offset += entry.length;
        }
    }
    return names;
}

/** Exercise real metadata calls, configured/source directory unions and relative opens without changing any expected state. */
void thread_directory_client(const nlohmann::ordered_json &nodes, const na_cpu_directory_tree *tree, OpenState *state,
                             long expected_filesystem) {
    std::set<std::string> directories{""};
    const int root = static_cast<int>(syscall(SYS_openat, AT_FDCWD, "/sys/devices/system/cpu", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0));
    open_check(state, root >= 0);
    if (root < 0) return;
    for (auto it = nodes.begin(); it != nodes.end(); ++it) {
        const auto path = "/sys/devices/system/cpu/" + it.key();
        struct stat metadata{}; errno = 0;
        const auto observed = syscall(SYS_newfstatat, AT_FDCWD, path.c_str(), &metadata, AT_SYMLINK_NOFOLLOW);
        if (it->is_null()) {
            open_check(state, observed < 0 && errno == ENOENT);
        } else {
            open_check(state, !observed && S_ISREG(metadata.st_mode) && metadata.st_size ==
                       static_cast<off_t>(it->is_string() ? it->get_ref<const std::string &>().size() : 0));
            for (size_t slash = it.key().find('/'); slash != std::string::npos; slash = it.key().find('/', slash + 1))
                directories.insert(it.key().substr(0, slash));
        }
        struct statx extended{}; errno = 0;
        const auto extended_result = syscall(SYS_statx, root, it.key().c_str(), AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &extended);
        open_check(state, it->is_null() ? extended_result < 0 && errno == ENOENT :
                   !extended_result && (extended.stx_mask & STATX_TYPE) && S_ISREG(extended.stx_mode));
        errno = 0;
        const auto accessible = syscall(SYS_faccessat, root, it.key().c_str(), R_OK);
        open_check(state, it->is_string() ? !accessible : accessible < 0 && errno == (it->is_null() ? ENOENT : EACCES));
        errno = 0;
        const int relative = static_cast<int>(syscall(SYS_openat, root, it.key().c_str(), O_RDONLY | O_CLOEXEC, 0));
        if (it->is_string()) {
            open_check(state, relative >= 0);
            if (relative >= 0) {
                char buffer[8192]; const auto count = read(relative, buffer, sizeof(buffer));
                const auto expected = it->get<std::string>();
                open_check(state, count == static_cast<ssize_t>(expected.size()) && std::string(buffer, count < 0 ? 0 : count) == expected);
            }
        } else open_check(state, relative < 0 && errno == (it->is_null() ? ENOENT : EACCES));
        if (relative >= 0) close(relative);
    }
    for (const auto &directory : directories) {
        const auto path = "/sys/devices/system/cpu" + (directory.empty() ? "" : "/" + directory);
        const int file = static_cast<int>(syscall(SYS_openat, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0));
        open_check(state, file >= 0);
        if (file < 0) continue;
        const auto actual = thread_directory_names(file, state);
        std::set<std::string> expected;
        size_t needed = 0;
        open_check(state, !na_cpu_directory_children(tree, directory.c_str(), nullptr, 0, &needed));
        std::vector<unsigned> children(needed);
        open_check(state, !na_cpu_directory_children(tree, directory.c_str(), children.data(), children.size(), &needed));
        for (auto id : children) {
            na_cpu_directory_view child{};
            open_check(state, !na_cpu_directory_get(tree, id, &child));
            const std::string name = child.path;
            expected.insert(name.substr(name.find_last_of('/') == std::string::npos ? 0 : name.find_last_of('/') + 1));
        }
        // The explicitly native entry is used only for the independent original-source oracle.
        const int source = static_cast<int>(thread_native(SYS_openat, AT_FDCWD, reinterpret_cast<long>(path.c_str()),
                                                          O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (source >= 0) {
            for (const auto &name : thread_directory_names(source, state)) {
                const auto relative = directory.empty() ? name : directory + "/" + name;
                na_cpu_directory_view view{};
                open_check(state, !na_cpu_directory_lookup(tree, relative.c_str(), &view));
                if (view.kind != NA_CPU_DIRECTORY_ABSENT) expected.insert(name);
            }
            close(source);
        } else open_check(state, errno == ENOENT);
        open_check(state, actual == expected);
        struct statfs filesystem{};
        const auto observed_filesystem = fstatfs(file, &filesystem);
        state->actual_filesystem = filesystem.f_type;
        state->expected_filesystem = expected_filesystem;
        open_check(state, !observed_filesystem && filesystem.f_type == static_cast<decltype(filesystem.f_type)>(expected_filesystem));
        close(file);
    }
    errno = 0;
    open_check(state, fchmod(root, 0777) < 0 && (errno == EPERM || errno == EACCES));
    errno = 0;
    open_check(state, syscall(SYS_unlinkat, root, "online", 0) < 0 && (errno == EACCES || errno == EPERM));
    close(root);
}

/** Exercise public CPU records with a bounded owned child; every normal, failed or timed-out run reaches directory cleanup. */
int thread_sample(const std::string &name, const nlohmann::ordered_json &nodes, const AppIdentity &identity) {
    std::vector<std::string> paths, values; std::vector<na_cpu_directory_record> records;
    paths.reserve(nodes.size()); values.reserve(nodes.size()); records.reserve(nodes.size());
    for (auto it = nodes.begin(); it != nodes.end(); ++it) {
        paths.push_back(it.key()); values.push_back(it->is_string() ? it->get<std::string>() : "");
        records.push_back({paths.back().c_str(), it->is_string() ? values.back().data() : nullptr, values.back().size(),
                           it->is_string() ? NA_CPU_DIRECTORY_VALUE : it->is_null() ? NA_CPU_DIRECTORY_ABSENT : NA_CPU_DIRECTORY_DENIED});
    }
    na_cpu_directory_tree *tree = nullptr;
    if (na_cpu_directory_build(records.data(), records.size(), &tree)) return 31;
    const std::unique_ptr<na_cpu_directory_tree, decltype(&na_cpu_directory_free)> tree_owner(tree, na_cpu_directory_free);
    std::map<std::string, int> literals;
    PreparedDirectory prepared(tree, identity.gid);
    if (!prepared.begin()) {
        std::fprintf(stderr, "root_directory_preparation_failed errno=%d\n", errno);
        return 36;
    }
    const std::set<int> retained{prepared.descriptor()};
    struct statfs prepared_filesystem{};
    if (fstatfs(prepared.descriptor(), &prepared_filesystem)) return 38;
    void *mapping = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return 32;
    auto *state = new(mapping) OpenState{};
    int channels[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, channels)) { munmap(mapping, 4096); return 33; }
    const pid_t original_parent = getpid();
    const pid_t child = fork();
    if (!child) {
        close(channels[0]); state->stage = 1; state->error = notify_enter_reader(identity, channels[1], retained);
        if (state->error) _exit(41);
        if (!nativeprofile::cpu_directory::fixture::bind_parent(original_parent)) _exit(49);
        close(channels[1]); state->stage = 2;
        ExistingThread existing{&nodes}; pthread_t previous;
        if (pthread_create(&previous, nullptr, thread_existing_client, &existing) || !wait_state(existing.ready, 1)) _exit(47);
        ThreadState service{tree, &literals, prepared.descriptor(), prepared.path()};
        service.stop = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (service.stop < 0) { state->error = errno; _exit(42); }
        service.listener = thread_install();
        if (service.listener < 0) { state->error = errno; _exit(43); }
        pthread_t supervisor;
        if (pthread_create(&supervisor, nullptr, thread_service, &service)) _exit(44);
        const int synchronized = thread_synchronize();
        if (synchronized) { state->service_error = synchronized < 0 ? errno : synchronized; _exit(48); }
        state->stage = 3;
        existing.command.store(1);
        open_client(nodes, state);
        thread_directory_client(nodes, tree, state, prepared_filesystem.f_type);
        pthread_join(previous, nullptr);
        state->checks += existing.state.checks;
        state->failures += existing.state.failures;
        if (!state->error) state->error = existing.state.error;
        const uint64_t token = 1; if (write(service.stop, &token, sizeof(token)) != sizeof(token)) _exit(45);
        pthread_join(supervisor, nullptr);
        close(service.stop); close(service.listener);
        state->stage = 4;
        if (!state->error) state->error = service.error;
        state->service_error = service.first_file_error;
        state->service_stage = service.first_file_stage;
        _exit(state->failures || service.error ? 46 : 0);
    }
    close(channels[0]); close(channels[1]);
    nativeprofile::cpu_directory::fixture::Child owner(child);
    const auto observed = owner.wait(5000);
    const int status = observed.status;
    const int result = observed.reaped && !observed.error && !observed.timed_out && WIFEXITED(status) &&
        !WEXITSTATUS(status) && !state->failures && !state->error ? 0 : 34;
    std::printf("profile=%s records=%zu uid=%u checks=%d failures=%d stage=%d errno=%d service_errno=%d service_stage=%d expected_fs=%lx actual_fs=%lx child_exit=%d child_reaped=%d child_timed_out=%d wait_errno=%d result=%d\n",
                name.c_str(), nodes.size(), identity.uid, state->checks, state->failures, state->stage, state->error,
                state->service_error, state->service_stage,
                state->expected_filesystem, state->actual_filesystem,
                observed.reaped && WIFEXITED(status) ? WEXITSTATUS(status) : -1, observed.reaped,
                observed.timed_out, observed.error, result);
    std::fflush(stdout);
    const bool cleaned = prepared.close();
    munmap(mapping, 4096); return cleaned ? result : 37;
}
}

/** Test isolated app-identity children with bounded cleanup; no existing application receives a filter or library. */
int main(int argc, char **argv) {
    if (argc != 3 || getuid() || geteuid()) return 2;
    char *end = nullptr; const long pid = std::strtol(argv[1], &end, 10);
    if (!end || *end || pid <= 0 || pid > INT32_MAX) return 3;
    struct stat app{}; AppIdentity identity{};
    if (stat(("/proc/" + std::to_string(pid)).c_str(), &app) || !app_identity(pid, app.st_uid, identity)) return 4;
    std::ifstream input(argv[2]); nlohmann::ordered_json fixtures;
    try { input >> fixtures; } catch (...) { return 5; }
    if (!fixtures.is_object() || fixtures.empty()) return 6;
    for (auto it = fixtures.begin(); it != fixtures.end(); ++it) {
        if (!nativeprofile::valid_cpu_sysfs(it.value())) return 7;
        const int result = thread_sample(it.key(), it.value(), identity);
        if (result) return result;
    }
    std::puts("thread_directory_gate=passed mounted=false scope=canonical-open-metadata-directory-snapshot production_integration=false");
    return 0;
}
