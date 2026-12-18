#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <thread>
#include <vector>
#include "cpu-leases.hpp"

static int failures = 0, checks = 0;
/** Record both functional results and explicit resource-lifetime expectations. */
static void check(bool value, const char *name) {
    ++checks;
    if (!value) ++failures;
    printf("%s: %s\n", value ? "PASS" : "FAIL", name);
}

/** Use the same production start-tick parser in this test instead of a simplified PID model. */
#include "cpu-lease-start-time.inc"

/** Count the process's actual open descriptors; the enumeration descriptor contributes equally to every sample. */
static int descriptor_count() {
    DIR *directory = opendir("/proc/self/fd");
    if (!directory) return -1;
    int count = 0;
    while (auto *item = readdir(directory)) if (strcmp(item->d_name, ".") && strcmp(item->d_name, "..")) ++count;
    closedir(directory);
    return count;
}

/** Keep one real owner alive until the test explicitly exits it; parent death cannot leave it running. */
struct Owner {
    int pid = -1;
    uint64_t ticks = 0;
    /** Fork a bounded idle process; synchronize initialization before examining its identity. */
    Owner() {
        int pipe_fds[2];
        if (pipe2(pipe_fds, O_CLOEXEC)) return;
        pid = fork();
        if (pid == 0) {
            close(pipe_fds[0]);
            if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() == 1) _exit(2);
            const char ready = 'r';
            if (write(pipe_fds[1], &ready, 1) != 1) _exit(3);
            close(pipe_fds[1]);
            for (;;) pause();
        }
        close(pipe_fds[1]);
        char ready = 0;
        if (pid > 0 && read(pipe_fds[0], &ready, 1) == 1 && ready == 'r') ticks = process_start_time(pid);
        close(pipe_fds[0]);
    }
    /** Exit and optionally leave a zombie to test pidfd death before waitpid has reaped the PID. */
    void stop(bool reap = true) {
        if (pid <= 0) return;
        kill(pid, SIGKILL);
        siginfo_t result{};
        while (waitid(P_PID, pid, &result, WEXITED | WNOWAIT) && errno == EINTR) {}
        if (reap) { while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {} pid = -1; }
    }
    /** Clean up any owner left behind by a failed assertion. */
    ~Owner() { stop(); }
};

/** Detect the exact reserve race by changing the returned identity only after pidfd_open. */
static uint64_t changing_ticks(int pid) {
    static unsigned calls = 0;
    return process_start_time(pid) + (++calls == 2 ? 1 : 0);
}

/** Test live limits, failed handoff, exit, stale reservations, concurrency and more than 512 historical owners. */
int main() {
    setbuf(stdout, nullptr);
    const int initial = descriptor_count();
    const int unrelated = open("/proc/meminfo", O_RDONLY | O_CLOEXEC);
    check(initial >= 0 && unrelated >= 0, "real procfs fixture is available");
    {
        nativeprofile::CpuLeases registry(2);
        Owner first, second, third;
        check(first.ticks && second.ticks && third.ticks, "real child owners have kernel start ticks");
        const int before = descriptor_count();
        check(!registry.reserve(-1, first.ticks, process_start_time) &&
              !registry.reserve(first.pid, 0, process_start_time) &&
              !registry.reserve(first.pid, first.ticks + 1, process_start_time), "invalid or stale identities do not reserve");
        check(!registry.reserve(first.pid, first.ticks, changing_ticks) && descriptor_count() == before,
              "identity change across pidfd_open closes its new descriptor");
        {
            auto one = registry.reserve(first.pid, first.ticks, process_start_time);
            auto two = registry.reserve(second.pid, second.ticks, process_start_time);
            check(static_cast<bool>(one) && static_cast<bool>(two), "live pending workers consume two slots");
            check(!registry.reserve(third.pid, third.ticks, process_start_time) && errno == ENOSPC,
                  "capacity limits concurrently live pending reservations");
            check(!registry.reserve(first.pid, first.ticks, process_start_time) && errno == EALREADY,
                  "duplicate initialization cannot reserve another pin for the same process");
        }
        check(descriptor_count() == before, "early returns release both pending pidfds and capacity");
        auto one = registry.reserve(first.pid, first.ticks, process_start_time);
        const int pin = open("/proc/cpuinfo", O_PATH | O_CLOEXEC);
        check(one && pin >= 0 && one.retain(pin, true) && fcntl(pin, F_GETFD) >= 0, "successful handoff retains the real O_PATH pin");
        registry.prune();
        check(fcntl(pin, F_GETFD) >= 0, "pruning preserves live owner pins");
        first.stop(false);
        registry.prune();
        check(fcntl(pin, F_GETFD) < 0 && errno == EBADF && descriptor_count() == before,
              "owner exit releases pin and pidfd before zombie reap");
        auto failed = registry.reserve(second.pid, second.ticks, process_start_time);
        check(failed && !failed.retain(-1) && descriptor_count() == before, "failed FD handoff returns the reservation budget");
        auto late = registry.reserve(second.pid, second.ticks, process_start_time);
        second.stop();
        registry.prune();
        auto fresh = registry.reserve(third.pid, third.ticks, process_start_time);
        const int fresh_pin = open("/proc/cpuinfo", O_PATH | O_CLOEXEC);
        const bool fresh_reserved = static_cast<bool>(fresh);
        const bool fresh_retained = fresh.retain(fresh_pin, true);
        check(fresh_reserved && fresh_pin >= 0 && fresh_retained, "a new owner reuses capacity after the old one exits");
        const int late_pin = open("/proc/cpuinfo", O_PATH | O_CLOEXEC);
        check(late_pin >= 0 && !late.retain(late_pin, true) && fcntl(late_pin, F_GETFD) < 0 &&
              fcntl(fresh_pin, F_GETFD) >= 0, "late completion closes only its own FD and preserves the newer lease");
        const int duplicate_pin = open("/proc/cpuinfo", O_PATH | O_CLOEXEC);
        check(duplicate_pin >= 0 && !fresh.retain(duplicate_pin, true) && fcntl(duplicate_pin, F_GETFD) < 0 &&
              fcntl(fresh_pin, F_GETFD) >= 0, "duplicate completion cannot replace a committed pin");
        third.stop();
        registry.prune();
        check(descriptor_count() == before, "all exited owners return the registry to its initial FD count");
    }
    {
        nativeprofile::CpuLeases registry;
        Owner owner;
        auto lease = registry.reserve(owner.pid, owner.ticks, process_start_time);
        const int pin = open("/proc/cpuinfo", O_PATH | O_CLOEXEC);
        owner.stop();
        registry.prune();
        check(pin >= 0 && lease.retain(pin, false), "legacy handoff remains retainable when the owner exits before receipt");
        registry.prune();
        check(fcntl(pin, F_GETFD) >= 0, "unsupported legacy backend pins remain held to prevent stale inode reuse");
    }
    {
        nativeprofile::CpuLeases registry;
        Owner owner;
        const int before = descriptor_count();
        std::atomic<int> entered{0}, acquired{0};
        std::atomic<bool> release{false};
        std::vector<std::thread> threads;
        for (int index = 0; index < 8; ++index) threads.emplace_back([&] {
            auto lease = registry.reserve(owner.pid, owner.ticks, process_start_time);
            if (lease) ++acquired;
            ++entered;
            while (!release.load()) std::this_thread::yield();
        });
        while (entered.load() < 8) std::this_thread::yield();
        check(acquired.load() == 1, "eight simultaneous requests acquire only one owner lease");
        release = true;
        for (auto &thread : threads) thread.join();
        check(descriptor_count() == before, "concurrent rejected and abandoned reservations leak no descriptors");
    }
    {
        nativeprofile::CpuLeases registry;
        const int before = descriptor_count();
        int completed = 0, peak = before;
        for (int index = 0; index < 1030; ++index) {
            Owner owner;
            if (!owner.ticks) break;
            auto lease = registry.reserve(owner.pid, owner.ticks, process_start_time);
            const int pin = open("/proc/cpuinfo", O_PATH | O_CLOEXEC);
            if (!lease || pin < 0) { if (pin >= 0) close(pin); break; }
            if (!lease.retain(pin, true)) break;
            const int count = descriptor_count();
            if (count > peak) peak = count;
            owner.stop();
            registry.prune();
            ++completed;
        }
        printf("historical_owners=%d peak_extra_fds=%d final_extra_fds=%d\n", completed, peak - before, descriptor_count() - before);
        check(completed == 1030, "more than 1024 completed owners do not exhaust the 512 live-owner budget");
        check(peak == before + 2 && descriptor_count() == before, "repeated launch/exit keeps exactly one live pidfd and pin, then zero");
    }
    check(fcntl(unrelated, F_GETFD) >= 0, "cleanup preserves descriptors not owned by the registry");
    close(unrelated);
    check(descriptor_count() == initial, "full regression returns the process to its initial descriptor count");
    printf("cpu_lease_checks=%d cpu_lease_failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
