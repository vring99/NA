// Real kernel-boundary tests. Every mount namespace belongs to a disposable child.
#include "../namespace_verifier_protocol.h"
#include "../runtime/namespace_verifier.hpp"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <linux/capability.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int checks, failures;
static std::string test_device = NA_NAMESPACE_DEVICE;

/** Record one observable kernel result; a missing backend cannot count as a positive pass. */
static void check(bool passed, const char *name) {
    ++checks;
    failures += !passed;
    printf("%s %s\n", passed ? "PASS" : "FAIL", name);
    fflush(stdout);
}

/** Parse the actual proc start tick independently of the verifier. */
static unsigned long long start_tick(pid_t pid) {
    char path[80], bytes[4096] = {};
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t count = read(fd, bytes, sizeof(bytes) - 1);
    close(fd);
    if (count <= 0) return 0;
    char *cursor = strrchr(bytes, ')');
    if (!cursor) return 0;
    for (int field = 3; field <= 22; ++field) {
        while (*++cursor == ' ') {}
        if (field == 22) return strtoull(cursor, nullptr, 10);
        while (*cursor && *cursor != ' ') ++cursor;
        if (!*cursor) return 0;
        --cursor;
    }
    return 0;
}

struct Child {
    pid_t pid = -1, peer = -1;
    int input = -1, output = -1, ns = -1;
    na_namespace_request request{};

    /** Start an ordinary unprivileged child, optionally in its own unchanged private mount namespace. */
    bool start(bool isolated) {
        int commands[2], replies[2];
        if (pipe2(commands, O_CLOEXEC) || pipe2(replies, O_CLOEXEC)) return false;
        pid = fork();
        if (pid < 0) return false;
        if (!pid) {
            close(commands[1]); close(replies[0]);
            if (isolated && (unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr))) _exit(91);
            if (setresgid(12345, 12345, 12345) || setresuid(12345, 12345, 12345)) _exit(92);
            pid_t ready = getpid();
            if (write(replies[1], &ready, sizeof(ready)) != sizeof(ready)) _exit(93);
            char command;
            pid_t local_peer = -1;
            while (read(commands[0], &command, 1) == 1) {
                if (command == 's') {
                    local_peer = fork();
                    if (!local_peer) { for (;;) pause(); }
                    if (write(replies[1], &local_peer, sizeof(local_peer)) != sizeof(local_peer)) _exit(94);
                } else if (command == 'k' && local_peer > 0) {
                    kill(local_peer, SIGKILL); waitpid(local_peer, nullptr, 0); local_peer = -1;
                    const pid_t done = 0;
                    if (write(replies[1], &done, sizeof(done)) != sizeof(done)) _exit(95);
                } else if (command == 'q') break;
            }
            if (local_peer > 0) { kill(local_peer, SIGKILL); waitpid(local_peer, nullptr, 0); }
            _exit(0);
        }
        close(commands[0]); close(replies[1]);
        input = commands[1]; output = replies[0];
        pid_t ready;
        if (read(output, &ready, sizeof(ready)) != sizeof(ready) || ready != pid) return false;
        char path[80];
        snprintf(path, sizeof(path), "/proc/%d/ns/mnt", pid);
        ns = open(path, O_RDONLY | O_CLOEXEC);
        struct stat info{};
        if (ns < 0 || fstat(ns, &info)) return false;
        request = {NA_NAMESPACE_VERSION, pid, 12345, ns, start_tick(pid), info.st_ino, 0, 0};
        return request.start_ticks != 0;
    }

    /** Ask the target itself to create or remove another TGID sharing its mount namespace. */
    bool sharing(bool enabled) {
        char command = enabled ? 's' : 'k';
        pid_t reply = -1;
        if (write(input, &command, 1) != 1 || read(output, &reply, sizeof(reply)) != sizeof(reply)) return false;
        peer = enabled ? reply : -1;
        return enabled ? reply > 0 : reply == 0;
    }

    /** Reap only children created by this test; keep an already opened namespace FD for stale-PID testing. */
    void stop() {
        if (input >= 0) { close(input); input = -1; }
        if (pid > 0) { waitpid(pid, nullptr, 0); pid = -1; }
        if (output >= 0) { close(output); output = -1; }
    }

    /** Release the retained namespace after the child and its peer have exited. */
    ~Child() { stop(); if (ns >= 0) close(ns); }
};

/** Expect rejection, retaining errno so unsupported requests cannot turn into an exclusive verdict. */
static void rejected(int fd, na_namespace_request request, int expected, const char *name) {
    errno = 0;
    const int result = ioctl(fd, NA_NAMESPACE_CHECK, &request);
    if (result != -1 || errno != expected) printf("DETAIL result=%d errno=%d expected=%d\n", result, errno, expected);
    check(result == -1 && errno == expected, name);
}

/** Exercise root/capability checks on an inherited root-opened device FD. */
static bool credential_rejection(int fd, na_namespace_request request, bool drop_uid) {
    const pid_t child = fork();
    if (!child) {
        if (drop_uid) {
            if (setresgid(12346, 12346, 12346) || setresuid(12346, 12346, 12346)) _exit(2);
        } else {
            __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
            __user_cap_data_struct data[2]{};
            if (syscall(SYS_capset, &header, data)) _exit(3);
        }
        errno = 0;
        const int result = ioctl(fd, NA_NAMESPACE_CHECK, &request);
        _exit(result == -1 && errno == EPERM ? 0 : 4);
    }
    int status = -1;
    return child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status);
}

struct ThreadPeer {
    pid_t pid = -1;
    int stop_fd = -1;
    struct ThreadInput { int ns, ready, stop; };

    /** Join only this thread to the target namespace, leaving its TGID leader in another namespace. */
    static void *join_namespace(void *data) {
        auto &input = *static_cast<ThreadInput *>(data);
        int result = 0;
        if (unshare(CLONE_FS) || setns(input.ns, CLONE_NEWNS)) result = errno;
        if (write(input.ready, &result, sizeof(result)) != sizeof(result)) return nullptr;
        if (!result) { char done; (void)read(input.stop, &done, 1); }
        return nullptr;
    }

    /** Create a different process whose non-leader thread alone shares the target's mount namespace. */
    bool start(int ns) {
        int ready[2], stop[2];
        if (pipe2(ready, O_CLOEXEC) || pipe2(stop, O_CLOEXEC)) return false;
        pid = fork();
        if (!pid) {
            close(ready[0]); close(stop[1]);
            ThreadInput input{ns, ready[1], stop[0]};
            pthread_t thread;
            int result = pthread_create(&thread, nullptr, join_namespace, &input);
            if (result) { (void)write(ready[1], &result, sizeof(result)); _exit(1); }
            pthread_join(thread, nullptr);
            _exit(0);
        }
        close(ready[1]); close(stop[0]);
        stop_fd = stop[1];
        int result = -1;
        const bool ready_ok = read(ready[0], &result, sizeof(result)) == sizeof(result) && result == 0;
        close(ready[0]);
        if (!ready_ok) printf("DETAIL thread_namespace_setup errno=%d\n", result);
        return pid > 0 && ready_ok;
    }

    /** Release and reap only the thread-sharing process created above. */
    void stop() {
        if (stop_fd >= 0) { close(stop_fd); stop_fd = -1; }
        if (pid > 0) { waitpid(pid, nullptr, 0); pid = -1; }
    }

    /** Keep thread-specific namespace tests isolated from every other test. */
    ~ThreadPeer() { stop(); }
};

/** Validate the real device boundary, including shared namespace, identity, FD and lifecycle failures. */
int main(int argc, char **argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    if (getuid() != 0) return 90;
    if (argc >= 3 && !strcmp(argv[1], "--device")) {
        test_device = argv[2]; argc -= 2; argv += 2;
    }
    if (argc == 2 && !strcmp(argv[1], "missing-backend")) {
        check(access(test_device.c_str(), F_OK) != 0 && errno == ENOENT, "optional backend absent");
        Child target;
        check(target.start(true), "private fallback target ready");
        check(!nativeprofile::namespace_verifier::exclusive(target.ns, target.request.namespace_inode, target.pid,
              target.request.uid, target.request.start_ticks, test_device), "missing backend requires the original userspace check");
        printf("RESULT checks=%d failures=%d\n", checks, failures);
        return failures ? 1 : 0;
    }
    const int fd = open(test_device.c_str(), O_RDWR | O_CLOEXEC);
    check(fd >= 0, "namespace verifier backend available");
    if (fd < 0) { printf("RESULT checks=%d failures=%d errno=%d\n", checks, failures, errno); return 1; }
    Child target;
    check(target.start(true), "private unprivileged target ready");
    if (target.ns < 0) return 2;
    auto request = target.request;
    check(ioctl(fd, NA_NAMESPACE_CHECK, &request) == 0 && request.exclusive == 1, "unique namespace accepted");
    check(nativeprofile::namespace_verifier::exclusive(target.ns, target.request.namespace_inode, target.pid,
          target.request.uid, target.request.start_ticks, test_device), "production client accepts a fresh unique namespace");
    check(target.sharing(true), "second TGID joins namespace");
    request = target.request;
    check(ioctl(fd, NA_NAMESPACE_CHECK, &request) == 0 && request.exclusive == 0, "shared namespace inconclusive");
    check(!nativeprofile::namespace_verifier::exclusive(target.ns, target.request.namespace_inode, target.pid,
          target.request.uid, target.request.start_ticks, test_device), "production client preserves fallback for shared namespaces");
    check(target.sharing(false), "sharing peer reaped");
    request = target.request;
    check(ioctl(fd, NA_NAMESPACE_CHECK, &request) == 0 && request.exclusive == 1, "peer exit requires a fresh unique verdict");
    request = target.request; ++request.uid;
    rejected(fd, request, ESTALE, "wrong UID rejected");
    request = target.request; ++request.start_ticks;
    rejected(fd, request, ESTALE, "wrong creation tick rejected");
    check(!nativeprofile::namespace_verifier::exclusive(target.ns, target.request.namespace_inode, target.pid,
          target.request.uid, target.request.start_ticks + 1, test_device), "production client preserves fallback for changed identities");
    request = target.request; ++request.namespace_inode;
    rejected(fd, request, ESTALE, "wrong namespace inode rejected");
    request = target.request; request.pid = 0;
    rejected(fd, request, EINVAL, "invalid PID rejected");
    request = target.request; request.pid = 2147483647;
    rejected(fd, request, ESRCH, "absent PID rejected");
    request = target.request; ++request.version;
    rejected(fd, request, EPROTO, "unknown version rejected");
    request = target.request; request.exclusive = 1;
    rejected(fd, request, EINVAL, "caller supplied verdict rejected");
    request = target.request; request.reserved = 1;
    rejected(fd, request, EINVAL, "unknown flags rejected");
    request = target.request; request.namespace_fd = -1;
    rejected(fd, request, EBADF, "closed FD rejected");
    const int null = open("/dev/null", O_RDONLY | O_CLOEXEC);
    request = target.request; request.namespace_fd = null;
    rejected(fd, request, EINVAL, "non-namespace FD rejected");
    close(null);
    const int other = open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC);
    struct stat info{}; fstat(other, &info);
    request = target.request; request.namespace_fd = other; request.namespace_inode = info.st_ino;
    rejected(fd, request, ESTALE, "unrelated namespace FD rejected");
    close(other);
    errno = 0;
    check(ioctl(fd, NA_NAMESPACE_CHECK, reinterpret_cast<void *>(1)) == -1 && errno == EFAULT, "bad request pointer rejected");
    request = target.request;
    errno = 0;
    check(ioctl(fd, _IO(0xb7, 2), &request) == -1 && errno == ENOTTY, "unknown ioctl rejected");
    check(credential_rejection(fd, target.request, true), "root FD handoff to non-root denied");
    check(credential_rejection(fd, target.request, false), "root without CAP_SYS_ADMIN denied");
    ThreadPeer thread_peer;
    check(thread_peer.start(target.ns), "foreign non-leader thread joins namespace");
    request = target.request;
    check(ioctl(fd, NA_NAMESPACE_CHECK, &request) == 0 && request.exclusive == 0, "non-leader namespace sharing detected");
    thread_peer.stop();
    request = target.request;
    check(ioctl(fd, NA_NAMESPACE_CHECK, &request) == 0 && request.exclusive == 1, "non-leader exit freshly revalidated");
    Child global;
    check(global.start(false), "ordinary shared namespace target ready");
    request = global.request;
    check(ioctl(fd, NA_NAMESPACE_CHECK, &request) == 0 && request.exclusive == 0, "global namespace cannot be exclusive");
    global.stop();
    target.stop();
    rejected(fd, target.request, ESRCH, "exited PID rejected despite retained namespace FD");
    close(fd);
    printf("RESULT checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
