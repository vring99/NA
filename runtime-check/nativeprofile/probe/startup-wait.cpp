#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <csignal>
#include <ctime>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

struct Fixture {
    int32_t state, payload, waits, wakes, private_ops, interrupts, races, deny_wait;
};
static Fixture *fixture;

/** Observe the real shared futex calls; fault injection stays entirely inside this test. */
static long observed_syscall(long number, int32_t *address, int operation, int value,
                             const timespec *timeout, void *second, int third) {
    if (operation & FUTEX_PRIVATE_FLAG) __atomic_add_fetch(&fixture->private_ops, 1, __ATOMIC_RELAXED);
    if ((operation & FUTEX_CMD_MASK) == FUTEX_WAIT) {
        __atomic_add_fetch(&fixture->waits, 1, __ATOMIC_RELAXED);
        if (fixture->deny_wait) { errno = EPERM; return -1; }
        if (fixture->races) { fixture->races = 0; __atomic_store_n(address, 7, __ATOMIC_RELEASE); }
    } else if ((operation & FUTEX_CMD_MASK) == FUTEX_WAKE) {
        __atomic_add_fetch(&fixture->wakes, 1, __ATOMIC_RELAXED);
    }
    const long result = ::syscall(number, address, operation, value, timeout, second, third);
    if (result < 0 && errno == EINTR) __atomic_add_fetch(&fixture->interrupts, 1, __ATOMIC_RELAXED);
    return result;
}

#define syscall observed_syscall
#ifdef NA_LEGACY_POLL_TEST
#include "startup-wait-legacy.inc"
#else
#include "startup_wait.hpp"
#endif
#undef syscall

/** Measure elapsed time independently from the production deadline implementation. */
static int64_t now_us() {
    timespec value{};
    clock_gettime(CLOCK_MONOTONIC, &value);
    return static_cast<int64_t>(value.tv_sec) * 1000000 + value.tv_nsec / 1000;
}
/** Reset only the disposable test page after all children have exited. */
static void reset(int32_t state = 0) { *fixture = {}; fixture->state = state; }
/** Reap a fixture worker and reject silent child failures. */
static bool joined(pid_t child) {
    if (child < 0) return false;
    int status = 0;
    while (waitpid(child, &status, 0) < 0) if (errno != EINTR) return false;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
/** Interrupt the wait without changing the completion state. */
static void interrupt_wait(int) {}

/** Verify real cross-process wakeups, publication ordering, deadlines and rejection results. */
int main() {
    fixture = static_cast<Fixture *>(mmap(nullptr, sizeof(Fixture), PROT_READ | PROT_WRITE,
                                        MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (fixture == MAP_FAILED) return 2;
    int failures = 0;
    const auto check = [&](bool passed, const char *label) {
        printf("%s %s\n", passed ? "PASS" : "FAIL", label);
        if (!passed) ++failures;
    };
    reset(2);
    check(nativeprofile::startup::await_change(&fixture->state, 0, 100) == 2 && !fixture->waits,
          "already published state returns without sleeping");

    reset();
    pid_t child = fork();
    if (child == 0) {
        usleep(20000);
        fixture->payload = 12345;
        nativeprofile::startup::publish(&fixture->state, 1);
        _exit(0);
    }
    int32_t value = nativeprofile::startup::await_change(&fixture->state, 0, 500);
    const bool child_ok = joined(child);
    check(child_ok && value == 1 && fixture->payload == 12345, "cross-process publication exposes completed payload");
    check(fixture->waits > 0 && fixture->wakes > 0 && !fixture->private_ops,
          "cross-process completion uses shared wait and wake instead of polling");

    reset();
    child = fork();
    if (child == 0) { usleep(10000); nativeprofile::startup::publish(&fixture->state, -46); _exit(0); }
    value = nativeprofile::startup::await_change(&fixture->state, 0, 500);
    check(joined(child) && value == -46, "authorization rejection is returned unchanged");

    reset();
    int64_t begin = now_us();
    value = nativeprofile::startup::await_change(&fixture->state, 0, 40);
    int64_t elapsed = now_us() - begin;
    check(value == 0 && elapsed >= 35000 && elapsed < 250000, "timeout remains pending with bounded elapsed time");

    struct sigaction action{};
    action.sa_handler = interrupt_wait;
    sigemptyset(&action.sa_mask);
    sigaction(SIGUSR1, &action, nullptr);
    reset();
    const pid_t parent = getpid();
    child = fork();
    if (child == 0) {
        for (int index = 0; index < 12; ++index) { usleep(5000); kill(parent, SIGUSR1); }
        _exit(0);
    }
    begin = now_us();
    value = nativeprofile::startup::await_change(&fixture->state, 0, 40);
    elapsed = now_us() - begin;
    check(joined(child) && value == 0 && fixture->interrupts > 0 && elapsed >= 35000 && elapsed < 70000,
          "interrupts do not restart the original deadline");

    reset();
    fixture->races = 1;
    check(nativeprofile::startup::await_change(&fixture->state, 0, 40) == 7,
          "publication between load and wait cannot lose a wakeup");

    reset();
    child = fork();
    if (child == 0) {
        usleep(5000);
        ::syscall(SYS_futex, &fixture->state, FUTEX_WAKE, 1, nullptr, nullptr, 0);
        usleep(15000);
        nativeprofile::startup::publish(&fixture->state, 2);
        _exit(0);
    }
    value = nativeprofile::startup::await_change(&fixture->state, 0, 500);
    check(joined(child) && value == 2, "spurious wakeup cannot acknowledge an unfinished operation");

    reset();
    fixture->deny_wait = 1;
    child = fork();
    if (child == 0) { usleep(15000); nativeprofile::startup::publish(&fixture->state, 2); _exit(0); }
    value = nativeprofile::startup::await_change(&fixture->state, 0, 100);
    check(joined(child) && value == 2, "blocked futex preserves bounded completion fallback");

    reset();
    fixture->deny_wait = 1;
    begin = now_us();
    value = nativeprofile::startup::await_change(&fixture->state, 0, 30);
    elapsed = now_us() - begin;
    check(value == 0 && elapsed >= 25000 && elapsed < 200000 && fixture->waits < 200,
          "blocked futex fallback neither spins nor disables the timeout");

    reset();
    begin = now_us();
    check(nativeprofile::startup::await_change(&fixture->state, 0, 0) == 0 && now_us() - begin < 10000,
          "zero timeout only observes the current state");
    printf("startup_wait_failures=%d\n", failures);
    munmap(fixture, sizeof(Fixture));
    return failures ? 1 : 0;
}
