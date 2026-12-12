/* SPDX-License-Identifier: GPL-2.0-only */
#include <jni.h>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <dirent.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <pthread.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <vector>

extern "C" long na_fixture_runtime_parent();
extern "C" const char na_fixture_runtime_after_svc[];
asm(".text\n.p2align 2\n.global na_fixture_runtime_parent\n.type na_fixture_runtime_parent,%function\n"
    "na_fixture_runtime_parent:\n.inst 0xd503245f\nmov x8,#173\nsvc #0\n"
    ".global na_fixture_runtime_after_svc\nna_fixture_runtime_after_svc:\nret\n"
    ".size na_fixture_runtime_parent,.-na_fixture_runtime_parent\n");

namespace {
struct Client {
    std::atomic<int> ready{0}, command{0}, calls{0}, failures{0};
    pid_t parent;
};
struct Server {
    int listener, stop;
    std::atomic<int> calls{0}, error{0};
};

/** Observe an actual monotonic deadline without modifying any clock or test result. */
int64_t milliseconds() {
    timespec now{};
    return clock_gettime(CLOCK_MONOTONIC, &now) ? 0 : int64_t(now.tv_sec) * 1000 + now.tv_nsec / 1000000;
}

/** Count the actual ART/native threads before the fixture installs its additional query filter. */
unsigned thread_count() {
    DIR *directory = opendir("/proc/self/task");
    if (!directory) return 0;
    unsigned count = 0;
    while (auto *entry = readdir(directory)) if (entry->d_name[0] >= '0' && entry->d_name[0] <= '9') ++count;
    closedir(directory); return count;
}

/** Query through libc eight times; the expected value is the unchanged real kernel parent PID. */
void client_calls(Client &client) {
    for (unsigned index = 0; index < 8; ++index) {
        if (getppid() != client.parent) ++client.failures;
        ++client.calls;
    }
}

/** Keep a real pre-existing thread idle until the fixture has attempted synchronization. */
void *existing_client(void *value) {
    auto &client = *static_cast<Client *>(value); client.ready.store(1);
    const auto deadline = milliseconds() + 3000;
    while (!client.command.load()) {
        if (milliseconds() >= deadline) { ++client.failures; return nullptr; }
        const timespec pause{0, 1000000}; nanosleep(&pause, nullptr);
    }
    if (client.command.load() == 1) client_calls(client);
    return nullptr;
}

/** Run an ordinary thread created after listener synchronization for comparison with the pre-existing one. */
void *new_client(void *value) { client_calls(*static_cast<Client *>(value)); return nullptr; }

/** Serve only same-process getppid requests and return the true kernel value through an explicit fixture-native query. */
void *serve(void *value) {
    auto &server = *static_cast<Server *>(value);
    for (;;) {
        pollfd endpoints[]{{server.listener, POLLIN, 0}, {server.stop, POLLIN, 0}};
        const int ready = poll(endpoints, 2, 3000);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) { server.error = 1; return nullptr; }
        if (endpoints[1].revents) return nullptr;
        if (!(endpoints[0].revents & POLLIN)) { server.error = 2; return nullptr; }
        seccomp_notif request{};
        if (ioctl(server.listener, SECCOMP_IOCTL_NOTIF_RECV, &request)) {
            if (errno == EINTR || errno == ENOENT) continue;
            server.error = 3; return nullptr;
        }
        seccomp_notif_resp response{}; response.id = request.id;
        if (request.flags || request.data.nr != SYS_getppid || syscall(SYS_tgkill, getpid(), request.pid, 0))
            response.error = -EXDEV;
        else { response.val = na_fixture_runtime_parent(); ++server.calls; }
        if (ioctl(server.listener, SECCOMP_IOCTL_NOTIF_SEND, &response) && errno != ENOENT) {
            server.error = 4; return nullptr;
        }
    }
}

/** Add a fixture-local query listener; no Android filter is removed, and no file or hardware read is intercepted. */
int install() {
    const auto address = reinterpret_cast<uintptr_t>(na_fixture_runtime_after_svc);
    std::vector<sock_filter> instructions{
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, instruction_pointer) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, uint32_t(address >> 32), 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, instruction_pointer)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, uint32_t(address), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    sock_fprog program{static_cast<unsigned short>(instructions.size()), instructions.data()};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return -1;
    return int(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &program));
}
}

/** Exercise harmless notification and TSYNC inside this APK's disposable ART service process, preserving the real parent PID. */
extern "C" JNIEXPORT jstring JNICALL
Java_io_nativeprofile_runtimefixture_NativeGate_run(JNIEnv *env, jclass) {
    static_assert(SYS_getppid == 173, "This independent fixture is ARM64-only");
    const int original_seccomp = prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
    const int original_nnp = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    const unsigned original_threads = thread_count();
    const pid_t parent = getppid();
    Client before{{0}, {0}, {0}, {0}, parent}, current{{0}, {0}, {0}, {0}, parent}, after{{0}, {0}, {0}, {0}, parent};
    pthread_t previous{}, supervisor{}, later{};
    int stage = 0, error = 0, synchronized = -1, synchronized_errno = 0;
    int listener = -1, stop = -1; bool previous_started = false, supervisor_started = false, later_started = false;
    Server server{-1, -1};
    do {
        stage = 1;
        error = pthread_create(&previous, nullptr, existing_client, &before);
        if (error) break;
        previous_started = true;
        const auto deadline = milliseconds() + 2000;
        while (!before.ready.load() && milliseconds() < deadline) { const timespec pause{0, 1000000}; nanosleep(&pause, nullptr); }
        if (!before.ready.load()) { error = ETIMEDOUT; break; }
        stage = 2; stop = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (stop < 0) { error = errno; break; }
        stage = 3; listener = install();
        if (listener < 0) { error = errno; break; }
        server.listener = listener; server.stop = stop;
        stage = 4; error = pthread_create(&supervisor, nullptr, serve, &server);
        if (error) break;
        supervisor_started = true;
        stage = 5;
        sock_filter allowed = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
        sock_fprog program{1, &allowed}; errno = 0;
        synchronized = int(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &program));
        synchronized_errno = errno;
        if (synchronized) { error = synchronized < 0 ? errno : EBUSY; break; }
        stage = 6; before.command.store(1);
        error = pthread_create(&later, nullptr, new_client, &after);
        if (error) break;
        later_started = true; client_calls(current);
        stage = 7;
    } while (false);
    if (stage < 6) before.command.store(2);
    if (later_started) pthread_join(later, nullptr);
    if (previous_started) pthread_join(previous, nullptr);
    if (supervisor_started) {
        const uint64_t token = 1;
        if (write(stop, &token, sizeof(token)) != sizeof(token) && !error) error = errno ? errno : EIO;
        pthread_join(supervisor, nullptr);
    }
    if (listener >= 0) close(listener);
    if (stop >= 0) close(stop);
    const int calls = before.calls + current.calls + after.calls;
    const int failures = before.failures + current.failures + after.failures;
    const bool passed = stage == 7 && !error && !failures && !server.error && calls == 24 && server.calls >= 24;
    char result[1024];
    std::snprintf(result, sizeof(result),
        "{\"passed\":%s,\"pid\":%d,\"uid\":%u,\"initial_seccomp\":%d,\"initial_no_new_privs\":%d,"
        "\"initial_threads\":%u,\"stage\":%d,\"error\":%d,\"tsync_result\":%d,\"tsync_errno\":%d,"
        "\"client_calls\":%d,\"mismatches\":%d,\"served\":%d,\"server_error\":%d,"
        "\"cpu_routing_tested\":false,\"parent_pid_unchanged\":%s}",
        passed ? "true" : "false", getpid(), getuid(), original_seccomp, original_nnp, original_threads,
        stage, error, synchronized, synchronized_errno, calls, failures, int(server.calls), int(server.error),
        failures ? "false" : "true");
    return env->NewStringUTF(result);
}
