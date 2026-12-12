/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once
#include <cerrno>
#include <cstdint>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

namespace nativeprofile::cpu_directory::fixture {
struct ChildResult {
    int status = 0, error = 0;
    bool reaped = false, timed_out = false;
};

/** Read a real monotonic deadline; zero indicates that the observation itself failed. */
inline int64_t monotonic_ms() {
    timespec value{};
    return clock_gettime(CLOCK_MONOTONIC, &value) ? 0 :
        static_cast<int64_t>(value.tv_sec) * 1000 + value.tv_nsec / 1000000;
}

/** Stop only this newly forked fixture child if its original parent disappears, including the setup race. */
inline bool bind_parent(pid_t expected) {
    if (expected <= 0 || prctl(PR_SET_PDEATHSIG, SIGKILL)) return false;
    if (getppid() == expected) return true;
    errno = ESRCH;
    return false;
}

/** Retain ownership of exactly one direct child; never construct from a supplied application PID. */
class Child {
    pid_t pid_ = -1;

    /** Poll one still-owned child without consuming another task's exit status or blocking cleanup indefinitely. */
    bool collect(ChildResult &result, int duration_ms) {
        const auto started = monotonic_ms();
        if (!started) { result.error = errno ? errno : EIO; return false; }
        for (;;) {
            const auto observed = waitpid(pid_, &result.status, WNOHANG);
            if (observed == pid_) { result.reaped = true; pid_ = -1; return true; }
            if (observed < 0 && errno != EINTR) {
                result.error = errno;
                // ECHILD no longer establishes PID ownership; never signal it afterwards.
                if (errno == ECHILD) pid_ = -1;
                return false;
            }
            const auto now = monotonic_ms();
            if (!now) { result.error = errno ? errno : EIO; return false; }
            if (now - started >= duration_ms) return false;
            const timespec pause{0, 2000000};
            nanosleep(&pause, nullptr);
        }
    }

public:
    /** Adopt only the positive return of this caller's direct fork operation. */
    explicit Child(pid_t child) : pid_(child) {}
    Child(const Child &) = delete;
    Child &operator=(const Child &) = delete;
    /** Abort an unreaped test child on an early return, retaining bounded cleanup and avoiding unrelated PIDs. */
    ~Child() {
        if (pid_ <= 0) return;
        ChildResult discarded;
        if (!collect(discarded, 0) && pid_ > 0) {
            (void)kill(pid_, SIGKILL);
            (void)collect(discarded, 500);
        }
    }

    /** Return ordinary exit, crash or timeout separately; a timeout kills/reaps only the owned fixture before caller cleanup. */
    ChildResult wait(int timeout_ms) {
        ChildResult result;
        if (pid_ <= 0 || timeout_ms <= 0 || timeout_ms > 60000) { result.error = EINVAL; return result; }
        if (collect(result, timeout_ms) || pid_ <= 0) return result;
        if (!result.error) { result.timed_out = true; result.error = ETIMEDOUT; }
        const int cause = result.error;
        if (kill(pid_, SIGKILL) && errno != ESRCH) { result.error = errno; return result; }
        const bool reaped = collect(result, 500);
        if (reaped) result.error = cause;
        else if (!result.error) result.error = ETIMEDOUT;
        return result;
    }
};
} // namespace nativeprofile::cpu_directory::fixture
