#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

struct NamespaceRequest { int32_t pid, uid; uint64_t start_time; };
static constexpr const char *kTag = "fixture";
static constexpr int ANDROID_LOG_INFO = 4, ANDROID_LOG_WARN = 5;
static int open_error, write_error, legacy_error, opens, closes, writes, legacy_calls, failures, checks;
static bool short_write, interrupt_once;
static std::string sent;

/** Model only the control transport; no real rule is registered by this protocol test. */
static int fixture_open(const char *path, int flags) {
    ++opens;
    if (strcmp(path, "/proc/susfs_open_redirect") || !(flags & O_NOFOLLOW)) return -1;
    if (open_error) { errno = open_error; return -1; }
    return 17;
}
/** Capture the complete command and preserve partial-write and interrupt failures. */
static ssize_t fixture_write(int fd, const void *data, size_t size) {
    ++writes;
    if (fd != 17) { errno = EBADF; return -1; }
    sent.assign(static_cast<const char *>(data), size);
    if (interrupt_once) { interrupt_once = false; errno = EINTR; return -1; }
    if (write_error) { errno = write_error; return -1; }
    return short_write ? static_cast<ssize_t>(size - 1) : static_cast<ssize_t>(size);
}
/** Account for the control descriptor independently of registration success. */
static int fixture_close(int fd) { if (fd == 17) ++closes; return 0; }
/** Preserve the production SUSFS request layout and report only the supplied fixture status. */
static long fixture_syscall(long call, unsigned long first, unsigned long second, unsigned long command, void *data) {
    ++legacy_calls;
    if (call != SYS_reboot || first != 0xDEADBEEFUL || second != 0xFAFAFAFAUL || command != 0x555c0UL) return -1;
    struct Redirect { char target[256], source[256]; int32_t scheme, error; };
    auto *request = static_cast<Redirect *>(data);
    if (request->scheme != 3 || strcmp(request->target, "/proc/321/root/proc/cpuinfo") ||
        strcmp(request->source, "/proc/meminfo_fixture")) return -1;
    request->error = legacy_error;
    return 0;
}
/** Suppress fixture-only logs without changing the actual production return path. */
static int __android_log_print(int, const char *, const char *, ...) { return 0; }
#define open fixture_open
#define write fixture_write
#define close fixture_close
#define syscall fixture_syscall
#include "cpu-redirect-under-test.inc"
#undef open
#undef write
#undef close
#undef syscall
#include "cpu-descriptors-under-test.inc"

/** Reset fixture observations before one independent protocol branch. */
static void reset() {
    open_error = write_error = legacy_error = opens = closes = writes = legacy_calls = 0;
    short_write = interrupt_once = false; sent.clear();
}
/** Check each result and descriptor cleanup without conflating it with a real backend integration test. */
static void check(bool ok, const char *name) {
    ++checks; if (!ok) ++failures;
    printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
}
/** Exercise the actual registration wrappers and real SCM_RIGHTS capability-byte transport on both ABIs. */
int main(int argc, char **argv) {
    const NamespaceRequest owner{321, 10405, 98765};
    const auto invoke = [&] { return register_process_redirect(owner, "/proc/321/root/proc/cpuinfo", "/proc/meminfo_fixture"); };
    reset();
    check(invoke() == 2 && legacy_calls == 0 && closes == 1 &&
          sent == "add_process_redirect /proc/321/root/proc/cpuinfo /proc/meminfo_fixture 3 321 10405 98765\n",
          "owner-bound success preserves identity parameters and does not also register a legacy rule");
    reset(); write_error = EINVAL;
    check(invoke() == 1 && legacy_calls == 1 && closes == 1, "old unknown-command response uses legacy transport without managed capability");
    for (int error : {ENOENT, EACCES, EPERM}) {
        reset(); open_error = error;
        check(invoke() == 1 && legacy_calls == 1 && closes == 0, "unavailable proc control preserves the old SUSFS route");
    }
    for (int error : {ENOSPC, ESTALE, EIO}) {
        reset(); write_error = error;
        check(invoke() < 0 && legacy_calls == 0 && closes == 1, "a real leased-rule failure is not retried as an unowned rule");
    }
    reset(); short_write = true;
    check(invoke() < 0 && legacy_calls == 0 && closes == 1, "partial command never yields a successful ownership receipt");
    reset(); interrupt_once = true;
    check(invoke() == 2 && writes == 2 && closes == 1, "interrupted control write retries the unchanged complete command");
    reset(); write_error = EINVAL; legacy_error = -ENOSPC;
    check(invoke() < 0 && legacy_calls == 1, "legacy backend capacity failure is still a failure");
    int sockets[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets)) return 2;
    // --cpuinfo preserves the legacy-path diagnostic; managed rules retain that inode in the kernel itself.
    const bool legacy_cpu = argc == 2 && strcmp(argv[1], "--cpuinfo") == 0;
    const int pin = open(legacy_cpu ? "/proc/cpuinfo" : "/proc", O_PATH | O_CLOEXEC);
    if (pin < 0) return 2;
    for (unsigned char flag : {0, 1, 7}) {
        unsigned char received_flag = 255;
        check(send_descriptor(sockets[0], pin, flag), "worker transfers a real inode pin and its capability receipt");
        const int received = receive_descriptor(sockets[1], &received_flag);
        struct stat original{}, transferred{};
        const int original_status = fstat(pin, &original), original_error = errno;
        const int received_status = fstat(received, &transferred), received_error = errno;
        const int descriptor_flags = fcntl(received, F_GETFD);
        if (original_status || received_status || received_flag != flag || !(descriptor_flags & FD_CLOEXEC) ||
            original.st_ino != transferred.st_ino || original.st_dev != transferred.st_dev) {
            printf("descriptor_diagnostic received=%d flag=%u expected=%u stat=%d/%d errno=%d/%d flags=%d ino=%llu/%llu dev=%llu/%llu\n",
                received, received_flag, flag, original_status, received_status, original_error, received_error, descriptor_flags,
                static_cast<unsigned long long>(original.st_ino), static_cast<unsigned long long>(transferred.st_ino),
                static_cast<unsigned long long>(original.st_dev), static_cast<unsigned long long>(transferred.st_dev));
            for (int fd : {sockets[0], sockets[1], pin, received}) {
                char link[128]{}, path[64];
                snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
                const ssize_t size = readlink(path, link, sizeof(link)-1);
                printf("descriptor_path fd=%d flags=%x length=%ld path=%s\n", fd, fcntl(fd, F_GETFL), static_cast<long>(size), link);
            }
        }
        check(received >= 0 && received_flag == flag && !original_status && !received_status &&
              original.st_ino == transferred.st_ino && original.st_dev == transferred.st_dev &&
              (descriptor_flags & FD_CLOEXEC), "companion receives the same inode with CLOEXEC and the exact capability byte");
        if (received >= 0) close(received);
    }
    close(pin); close(sockets[0]); close(sockets[1]);
    printf("cpu_redirect_checks=%d cpu_redirect_failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
