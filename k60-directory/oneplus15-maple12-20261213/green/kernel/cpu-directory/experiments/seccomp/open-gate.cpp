/* SPDX-License-Identifier: GPL-2.0-only */
#define NA_CPU_NOTIFY_GATE_NO_MAIN
#include "notify-gate.cpp"
#include "model.h"
#include <linux/memfd.h>
#include <sys/uio.h>

namespace {
struct OpenState {
    int stage, error, checks, failures, service_error, service_stage;
    long expected_filesystem, actual_filesystem;
};

/** Record an ordinary client's own syscall result in shared test memory, never in the production verdict. */
void open_check(OpenState *state, bool passed) {
    ++state->checks;
    if (!passed) { ++state->failures; state->error = errno ? errno : EPROTO; }
}

/** Read a bounded caller pathname once while its notification is blocked; no live caller memory is retained. */
int open_copy_path(pid_t pid, uint64_t address, std::string &output) {
    output.clear();
    if (!address) return -EFAULT;
    while (output.size() < 4096) {
        char bytes[128];
        const auto location = address + output.size();
        if (location < address) return -EFAULT;
        const size_t wanted = std::min(sizeof(bytes), size_t(4096) - output.size());
        iovec local{bytes, wanted}, remote{reinterpret_cast<void *>(static_cast<uintptr_t>(location)), wanted};
        const auto count = process_vm_readv(pid, &local, 1, &remote, 1, 0);
        if (count <= 0) return -EFAULT;
        const auto *zero = static_cast<const char *>(std::memchr(bytes, 0, static_cast<size_t>(count)));
        const size_t length = zero ? static_cast<size_t>(zero - bytes) : static_cast<size_t>(count);
        output.append(bytes, length);
        if (zero) return 0;
    }
    return -ENAMETOOLONG;
}

/** Allocate a real sealed literal file, then reopen it read-only so the client receives an ordinary immutable descriptor. */
int open_literal(const na_cpu_directory_view &view, uid_t uid, uint32_t flags) {
    const int file = static_cast<int>(syscall(SYS_memfd_create, "na-cpu-directory-literal", MFD_CLOEXEC | MFD_ALLOW_SEALING));
    if (file < 0) return -1;
    size_t offset = 0;
    while (offset < view.length) {
        const auto count = write(file, static_cast<const char *>(view.bytes) + offset, view.length - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { const int error = errno ? errno : EIO; close(file); errno = error; return -1; }
        offset += static_cast<size_t>(count);
    }
    constexpr char context[] = "u:object_r:system_file:s0";
    if (fchown(file, uid, uid) || fchmod(file, view.kind == NA_CPU_DIRECTORY_DENIED ? 0000 : 0400) ||
        fsetxattr(file, "security.selinux", context, sizeof(context), 0) ||
        fcntl(file, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL)) {
        const int error = errno; close(file); errno = error; return -1;
    }
    const auto name = "/proc/self/fd/" + std::to_string(file);
    const int reopened = open(name.c_str(), O_CLOEXEC | (flags & O_PATH ? O_PATH : O_RDONLY));
    const int error = errno; close(file); errno = error;
    return reopened;
}

/** Respond to one still-valid notification with an actual errno or ordinary continuation of the original syscall. */
bool open_reply(int listener, const seccomp_notif &request, int error, bool unchanged = false) {
    seccomp_notif_resp response{}; response.id = request.id; response.error = error;
    if (unchanged) response.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    return !ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &response) || errno == ENOENT;
}

/** Handle an owned client's absolute CPU leaf opens; directory routing deliberately remains outside this first integration gate. */
int open_serve(int listener, const seccomp_notif &request, const na_cpu_directory_tree *tree, uid_t uid, unsigned &served) {
    uint64_t id = request.id;
    if (ioctl(listener, SECCOMP_IOCTL_NOTIF_ID_VALID, &id)) return errno == ENOENT ? 0 : 1;
    std::string path;
    const int copied = open_copy_path(request.pid, request.data.args[1], path);
    if (copied) return open_reply(listener, request, copied) ? 0 : 2;
    constexpr char root[] = "/sys/devices/system/cpu/";
    if (path.rfind(root, 0) != 0) return open_reply(listener, request, 0, true) ? 0 : 3;
    const auto relative = path.substr(sizeof(root) - 1);
    na_cpu_directory_view view{};
    const int found = na_cpu_directory_lookup(tree, relative.c_str(), &view);
    if (found) return open_reply(listener, request, found) ? 0 : 4;
    ++served;
    if (view.kind == NA_CPU_DIRECTORY_SOURCE) return open_reply(listener, request, 0, true) ? 0 : 5;
    if (view.kind == NA_CPU_DIRECTORY_ABSENT) return open_reply(listener, request, -ENOENT) ? 0 : 6;
    if (view.kind == NA_CPU_DIRECTORY_DIRECTORY) return open_reply(listener, request, -EOPNOTSUPP) ? 0 : 7;
    const auto flags = static_cast<uint32_t>(request.data.args[2]);
    if (flags & (O_CREAT | O_TRUNC | O_APPEND) || (flags & O_ACCMODE) != O_RDONLY)
        return open_reply(listener, request, -EROFS) ? 0 : 8;
    if (flags & O_DIRECTORY) return open_reply(listener, request, -ENOTDIR) ? 0 : 9;
    if (view.kind == NA_CPU_DIRECTORY_DENIED && !(flags & O_PATH))
        return open_reply(listener, request, -EACCES) ? 0 : 10;
    const int file = open_literal(view, uid, flags);
    if (file < 0) return open_reply(listener, request, -errno) ? 0 : 11;
    seccomp_notif_addfd added{}; added.id = request.id; added.flags = SECCOMP_ADDFD_FLAG_SEND;
    added.srcfd = file; added.newfd_flags = flags & O_CLOEXEC;
    const int result = ioctl(listener, SECCOMP_IOCTL_NOTIF_ADDFD, &added);
    const int error = errno; close(file); errno = error;
    if (result < 0 && error != ENOENT)
        std::fprintf(stderr, "descriptor_delivery_failed flags=%x errno=%d\n", flags, error);
    return result >= 0 || error == ENOENT ? 0 : 12;
}

/** Exercise direct openat/read/pread/fstat/fcntl calls and immutable read-only errors using the existing public CPU reference. */
void open_client(const nlohmann::ordered_json &nodes, OpenState *state) {
    for (auto it = nodes.begin(); it != nodes.end(); ++it) {
        const auto path = "/sys/devices/system/cpu/" + it.key();
        errno = 0;
        const int file = static_cast<int>(syscall(SYS_openat, AT_FDCWD, path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW, 0));
        const int error = errno;
        if (it->is_null()) { open_check(state, file < 0 && error == ENOENT); continue; }
        if (!it->is_string()) {
            open_check(state, file < 0 && error == EACCES);
        } else {
            open_check(state, file >= 0);
            if (file < 0) continue;
            const auto expected = it->get<std::string>();
            std::string actual; char bytes[7];
            for (;;) {
                const auto count = syscall(SYS_read, file, bytes, sizeof(bytes));
                if (count < 0 && errno == EINTR) continue;
                open_check(state, count >= 0);
                if (count <= 0) break;
                actual.append(bytes, static_cast<size_t>(count));
                if (actual.size() > 8192) { open_check(state, false); break; }
            }
            open_check(state, actual == expected);
            struct stat metadata{};
            open_check(state, !fstat(file, &metadata) && S_ISREG(metadata.st_mode) && metadata.st_size == static_cast<off_t>(expected.size()));
            open_check(state, (fcntl(file, F_GETFD) & FD_CLOEXEC) && (fcntl(file, F_GETFL) & O_ACCMODE) == O_RDONLY);
            char first = 0;
            const auto first_read = pread(file, &first, 1, 0);
            open_check(state, expected.empty() ? first_read == 0 : first_read == 1 && first == expected.front());
            errno = 0;
            open_check(state, write(file, "x", 1) < 0 && errno == EBADF);
            close(file);
        }
        errno = 0;
        const int metadata = static_cast<int>(syscall(SYS_openat, AT_FDCWD, path.c_str(), O_PATH | O_CLOEXEC, 0));
        open_check(state, metadata >= 0);
        if (metadata >= 0) close(metadata);
        errno = 0;
        const int writable = static_cast<int>(syscall(SYS_openat, AT_FDCWD, path.c_str(), O_RDWR | O_CLOEXEC, 0));
        open_check(state, writable < 0 && errno == EROFS);
        if (writable >= 0) close(writable);
    }
    // Unrelated original proc reads continue through the real kernel, with no returned replacement bytes.
    const int proc = static_cast<int>(syscall(SYS_openat, AT_FDCWD, "/proc/self/stat", O_RDONLY | O_CLOEXEC, 0));
    char bytes[128]; open_check(state, proc >= 0 && read(proc, bytes, sizeof(bytes)) > 0);
    if (proc >= 0) close(proc);
}

/** Run one profile with a real ordinary-app client and a separate native supervisor; neither process mounts a filesystem. */
[[maybe_unused]] int open_sample(const std::string &name, const nlohmann::ordered_json &nodes, const AppIdentity &identity) {
    std::vector<std::string> paths, values;
    std::vector<na_cpu_directory_record> records;
    paths.reserve(nodes.size()); values.reserve(nodes.size()); records.reserve(nodes.size());
    for (auto it = nodes.begin(); it != nodes.end(); ++it) {
        paths.push_back(it.key()); values.push_back(it->is_string() ? it->get<std::string>() : "");
        records.push_back({paths.back().c_str(), it->is_string() ? values.back().data() : nullptr, values.back().size(),
                           it->is_string() ? NA_CPU_DIRECTORY_VALUE : it->is_null() ? NA_CPU_DIRECTORY_ABSENT : NA_CPU_DIRECTORY_DENIED});
    }
    na_cpu_directory_tree *tree = nullptr;
    if (na_cpu_directory_build(records.data(), records.size(), &tree)) return 41;
    void *mapping = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) { na_cpu_directory_free(tree); return 42; }
    auto *state = new(mapping) OpenState{};
    int channels[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, channels)) { munmap(mapping, 4096); na_cpu_directory_free(tree); return 43; }
    const pid_t child = fork();
    if (!child) {
        close(channels[0]); state->stage = 1; state->error = notify_enter_reader(identity, channels[1]);
        if (state->error) _exit(51);
        state->stage = 2; const int listener = notify_install({SYS_openat});
        if (listener < 0) { state->error = errno; _exit(52); }
        state->stage = 3;
        if (!notify_send_descriptor(channels[1], listener)) { state->error = errno; _exit(53); }
        close(listener); close(channels[1]); state->stage = 4;
        open_client(nodes, state); state->stage = 5;
        _exit(state->failures ? 54 : 0);
    }
    close(channels[1]);
    pollfd endpoint{channels[0], POLLIN, 0};
    const int listener = child > 0 && poll(&endpoint, 1, 3000) == 1 ? notify_receive_descriptor(channels[0]) : -1;
    close(channels[0]);
    const int owner = child > 0 ? static_cast<int>(syscall(SYS_pidfd_open, child, 0)) : -1;
    unsigned served = 0; int result = listener < 0 || owner < 0 ? 44 : 0;
    bool complete = false;
    while (!result && !complete) {
        pollfd ready[]{{listener, POLLIN, 0}, {owner, POLLIN, 0}};
        const int polled = poll(ready, 2, 3000);
        if (polled < 0 && errno == EINTR) continue;
        if (polled <= 0) { result = 45; break; }
        if (ready[1].revents) { complete = true; break; }
        if (!(ready[0].revents & POLLIN)) { result = 46; break; }
        seccomp_notif request{};
        if (ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, &request)) {
            if (errno == ENOENT || errno == EINTR) continue;
            result = 47; break;
        }
        if (request.pid != static_cast<uint32_t>(child) || request.flags || request.data.nr != SYS_openat) { result = 48; break; }
        result = open_serve(listener, request, tree, identity.uid, served);
    }
    if (result && child > 0) kill(child, SIGKILL);
    if (owner >= 0) close(owner);
    if (listener >= 0) close(listener);
    int status = 0;
    if (child > 0) while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    if (!result && (!WIFEXITED(status) || WEXITSTATUS(status) || state->failures)) result = 49;
    std::printf("profile=%s records=%zu notified_cpu_opens=%u checks=%d failures=%d stage=%d errno=%d child_exit=%d result=%d\n",
                name.c_str(), nodes.size(), served, state->checks, state->failures, state->stage, state->error,
                WIFEXITED(status) ? WEXITSTATUS(status) : -1, result);
    std::fflush(stdout); munmap(mapping, 4096); na_cpu_directory_free(tree); return result;
}
}

#ifndef NA_CPU_OPEN_GATE_NO_MAIN
/** Demonstrate real CPU leaf open/read integration for a self-owned app identity; this gate is not a production directory backend. */
int main(int argc, char **argv) {
    if (argc != 3 || getuid() || geteuid()) return 2;
    char *end = nullptr; const long pid = std::strtol(argv[1], &end, 10);
    if (!end || *end || pid <= 0 || pid > INT32_MAX) return 3;
    struct stat app{}; AppIdentity identity{};
    if (stat(("/proc/" + std::to_string(pid)).c_str(), &app) || !app_identity(pid, app.st_uid, identity)) return 4;
    std::ifstream input(argv[2]); nlohmann::ordered_json fixtures;
    try { input >> fixtures; } catch (...) { return 5; }
    if (!fixtures.is_object() || fixtures.empty()) return 6;
    alarm(25);
    for (auto it = fixtures.begin(); it != fixtures.end(); ++it) {
        if (!nativeprofile::valid_cpu_sysfs(it.value())) return 7;
        const int result = open_sample(it.key(), it.value(), identity);
        if (result) return result;
    }
    std::puts("open_gate=passed mounted=false target=disposable-native-child-only production_integration=false");
    return 0;
}
#endif
