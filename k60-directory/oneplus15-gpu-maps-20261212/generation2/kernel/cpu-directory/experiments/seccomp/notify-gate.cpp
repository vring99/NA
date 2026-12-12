/* SPDX-License-Identifier: GPL-2.0-only */
#define main existing_cpu_filesystem_probe_main
#include "probe/cpu-filesystem.cpp"
#undef main
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>

namespace {
struct NotifyState { int stage, error, calls; };

/** Transfer exactly one listener reference over the fixture's private socket; credentials and keys are never transmitted. */
bool notify_send_descriptor(int socket, int descriptor) {
    char marker = 'L'; iovec part{&marker, 1};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
    msghdr message{}; message.msg_iov = &part; message.msg_iovlen = 1;
    message.msg_control = control; message.msg_controllen = sizeof(control);
    auto *item = CMSG_FIRSTHDR(&message); item->cmsg_level = SOL_SOCKET;
    item->cmsg_type = SCM_RIGHTS; item->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(item), &descriptor, sizeof(descriptor));
    return sendmsg(socket, &message, MSG_NOSIGNAL) == 1;
}

/** Accept only one descriptor-bearing message with the expected marker and no truncation. */
int notify_receive_descriptor(int socket) {
    char marker = 0; iovec part{&marker, 1};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
    msghdr message{}; message.msg_iov = &part; message.msg_iovlen = 1;
    message.msg_control = control; message.msg_controllen = sizeof(control);
    if (recvmsg(socket, &message, MSG_CMSG_CLOEXEC) != 1) return -1;
    auto *item = CMSG_FIRSTHDR(&message); int result = -1;
    if (item && item->cmsg_level == SOL_SOCKET && item->cmsg_type == SCM_RIGHTS &&
        item->cmsg_len == CMSG_LEN(sizeof(int))) std::memcpy(&result, CMSG_DATA(item), sizeof(result));
    if (marker != 'L' || (message.msg_flags & (MSG_CTRUNC | MSG_TRUNC))) {
        if (result >= 0) close(result);
        return -1;
    }
    return result;
}

/** Lower a disposable child to the sampled self-owned detector identity, retaining only its private communication socket. */
int notify_enter_reader(const AppIdentity &identity, int socket, const std::set<int> &additional = {}) {
    const int context = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
    if (context < 0) return 1;
    DIR *directory = opendir("/proc/self/fd");
    if (!directory) { close(context); return 2; }
    const int own = dirfd(directory);
    for (;;) {
        errno = 0; auto *item = readdir(directory);
        if (!item) { const int error = errno; closedir(directory); if (error) return 3; break; }
        char *end = nullptr; long descriptor = std::strtol(item->d_name, &end, 10);
        if (end && !*end && descriptor >= 0 && descriptor != own && descriptor != socket && descriptor != context &&
            !additional.count(static_cast<int>(descriptor)))
            close(static_cast<int>(descriptor));
    }
    if (setgroups(identity.groups.size(), identity.groups.data()) || setgid(identity.gid) || setuid(identity.uid)) {
        close(context); return 4;
    }
    const auto written = write(context, identity.context.data(), identity.context.size());
    const int error = errno; close(context); errno = error;
    return written == static_cast<ssize_t>(identity.context.size()) ? 0 : 5;
}

/** Install a disposable ARM64 test listener for explicitly supplied calls; unrelated calls retain normal kernel execution. */
int notify_install(const std::vector<uint32_t> &calls = {SYS_getppid}) {
    std::vector<sock_filter> instructions{
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr))
    };
    if (calls.empty() || calls.size() > 32) { errno = EINVAL; return -1; }
    for (auto call : calls) {
        instructions.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, call, 0, 1));
        instructions.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF));
    }
    instructions.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    sock_fprog program{static_cast<unsigned short>(instructions.size()), instructions.data()};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return -1;
    return static_cast<int>(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &program));
}
}

#ifndef NA_CPU_NOTIFY_GATE_NO_MAIN
/** Test a real seccomp listener after entering an ordinary app identity; the filter exists only in a disposable native child. */
int main(int argc, char **argv) {
    if (argc != 2 || getuid() || geteuid()) return 2;
    char *end = nullptr; const long pid = std::strtol(argv[1], &end, 10);
    if (!end || *end || pid <= 0 || pid > INT32_MAX) return 3;
    struct stat app{}; AppIdentity identity{};
    if (stat(("/proc/" + std::to_string(pid)).c_str(), &app) || !app_identity(pid, app.st_uid, identity)) return 4;
    void *mapping = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return 5;
    auto *state = new(mapping) NotifyState{};
    int channels[2]; if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, channels)) return 6;
    alarm(15); const pid_t expected_parent = getpid();
    const pid_t child = fork();
    if (!child) {
        close(channels[0]);
        state->stage = 1; state->error = notify_enter_reader(identity, channels[1]);
        if (state->error) _exit(20);
        state->stage = 2; const int listener = notify_install();
        if (listener < 0) { state->error = errno; _exit(21); }
        state->stage = 3;
        if (!notify_send_descriptor(channels[1], listener)) { state->error = errno; _exit(22); }
        close(listener); close(channels[1]);
        for (int index = 0; index < 2; ++index) {
            state->stage = 4;
            if (syscall(SYS_getppid) != expected_parent) { state->error = errno ? errno : EPROTO; _exit(23); }
            ++state->calls;
        }
        state->stage = 5; _exit(0);
    }
    close(channels[1]);
    pollfd input{channels[0], POLLIN, 0};
    const int listener = child > 0 && poll(&input, 1, 3000) == 1 ? notify_receive_descriptor(channels[0]) : -1;
    close(channels[0]);
    int served = 0, result = listener < 0 ? 30 : 0;
    while (!result && served < 2) {
        pollfd ready{listener, POLLIN, 0};
        if (poll(&ready, 1, 3000) != 1) { result = 31; break; }
        seccomp_notif request{};
        if (ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, &request)) { result = 32; break; }
        if (request.pid != static_cast<uint32_t>(child) || request.data.nr != SYS_getppid || request.flags) { result = 33; break; }
        seccomp_notif_resp response{}; response.id = request.id; response.val = expected_parent;
        if (ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &response)) { result = 34; break; }
        ++served;
    }
    if (listener >= 0) close(listener);
    if (result && child > 0) kill(child, SIGKILL);
    int status = 0;
    if (child > 0) while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    if (!result && (!WIFEXITED(status) || WEXITSTATUS(status) || state->calls != 2)) result = 35;
    std::printf("uid=%u stage=%d errno=%d notified=%d child_calls=%d child_exit=%d result=%d scope=disposable-native-child-only\n",
                identity.uid, state->stage, state->error, served, state->calls,
                WIFEXITED(status) ? WEXITSTATUS(status) : -1, result);
    munmap(mapping, 4096); return result;
}
#endif
