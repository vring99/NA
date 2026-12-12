#pragma once
#include <cerrno>
#include <climits>
#include <cstdint>
#include <ctime>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace nativeprofile::startup {

/** Route only one explicitly scoped status object through its owning IPC transport. */
struct WaitTransport {
    uintptr_t begin = 0, end = 0;
    void *context = nullptr;
    void (*publish)(void *, int32_t *, int32_t) = nullptr;
    int32_t (*await)(void *, int32_t *, int32_t, int) = nullptr;

    /** Exclude unrelated waits and reject unaligned or incomplete status words. */
    bool contains(const int32_t *address) const {
        const auto value = reinterpret_cast<uintptr_t>(address);
        return value >= begin && value <= end && end - value >= sizeof(int32_t) &&
            value % alignof(int32_t) == 0;
    }
};
inline thread_local WaitTransport *wait_transport = nullptr;

/** Restore the previous thread-local route before the module or its status object can be released. */
class ScopedWaitTransport {
    WaitTransport *previous_;
public:
    /** Attach one explicit route without changing other threads or unrelated status objects. */
    explicit ScopedWaitTransport(WaitTransport *transport) : previous_(wait_transport) {
        wait_transport = transport;
    }
    /** Drop the borrowed route before returning to the enclosing initialization scope. */
    ~ScopedWaitTransport() { wait_transport = previous_; }
    ScopedWaitTransport(const ScopedWaitTransport &) = delete;
    ScopedWaitTransport &operator=(const ScopedWaitTransport &) = delete;
};

/** Publish completion before waking every process waiting on this shared, aligned status word. */
inline void publish(int32_t *address, int32_t value) {
    __atomic_store_n(address, value, __ATOMIC_RELEASE);
    if (wait_transport && wait_transport->contains(address)) {
        wait_transport->publish(wait_transport->context, address, value);
        return;
    }
    // The app and companion map the same memfd at different virtual addresses: never use PRIVATE.
    ::syscall(SYS_futex, address, FUTEX_WAKE, INT_MAX, nullptr, nullptr, 0);
}

/** Return a changed state or the still-pending value at a monotonic deadline; never imply success. */
inline int32_t await_change(int32_t *address, int32_t expected, int timeout_ms) {
    if (wait_transport && wait_transport->contains(address))
        return wait_transport->await(wait_transport->context, address, expected, timeout_ms);
    int32_t value = __atomic_load_n(address, __ATOMIC_ACQUIRE);
    if (value != expected || timeout_ms <= 0) return value;
    timespec now{};
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return value;
    const int64_t deadline = static_cast<int64_t>(now.tv_sec) * 1000000000 + now.tv_nsec +
                             static_cast<int64_t>(timeout_ms) * 1000000;
    while ((value = __atomic_load_n(address, __ATOMIC_ACQUIRE)) == expected) {
        if (clock_gettime(CLOCK_MONOTONIC, &now)) break;
        const int64_t remaining = deadline - static_cast<int64_t>(now.tv_sec) * 1000000000 - now.tv_nsec;
        if (remaining <= 0) break;
        const timespec timeout{static_cast<time_t>(remaining / 1000000000),
                               static_cast<long>(remaining % 1000000000)};
        const long result = ::syscall(SYS_futex, address, FUTEX_WAIT, expected, &timeout, nullptr, 0);
        if (result < 0 && errno != EINTR && errno != EAGAIN && errno != ETIMEDOUT) {
            // A restricted syscall must not disable verification or turn the wait into a busy loop.
            const timespec pause{0, static_cast<long>(remaining < 1000000 ? remaining : 1000000)};
            nanosleep(&pause, nullptr);
        }
    }
    return __atomic_load_n(address, __ATOMIC_ACQUIRE);
}

} // namespace nativeprofile::startup
