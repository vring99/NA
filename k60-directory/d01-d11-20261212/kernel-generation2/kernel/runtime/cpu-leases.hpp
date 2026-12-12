#pragma once
#include <cerrno>
#include <cstdint>
#include <limits>
#include <mutex>
#include <poll.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <vector>

namespace nativeprofile {
/** Retain CPU content-view controls or legacy inode pins; pending workers also consume the bounded budget. */
class CpuLeases {
    struct Entry {
        uint64_t token, ticks;
        int pid, owner, pin;
        bool managed;
    };
    std::mutex mutex_;
    std::vector<Entry> entries_;
    const size_t capacity_;
    uint64_t next_ = 0;

    /** Poll the retained kernel PID object, which cannot become a later process reusing its numeric PID. */
    static bool alive(int owner) {
        if (owner < 0) return false;
        pollfd item{owner, POLLIN, 0};
        int result;
        do { result = poll(&item, 1, 0); } while (result < 0 && errno == EINTR);
        return result == 0;
    }
    /** Close each owned descriptor exactly once; callers hold the registry mutex. */
    static void close_entry(const Entry &entry) {
        if (entry.pin >= 0) close(entry.pin);
        if (entry.owner >= 0) close(entry.owner);
    }
    /** Release exited owners without resolving an alias through a potentially reused PID pathname. */
    void prune_locked() {
        for (auto item = entries_.begin(); item != entries_.end();) {
            // An in-flight worker may still hand over a legacy inode pin after its app exits.
            if (item->pin < 0) { ++item; continue; }
            if (alive(item->owner)) { ++item; continue; }
            // Old built-in SUSFS may keep only inode numbers. Its pin must remain until reboot.
            if (item->pin >= 0 && !item->managed) {
                if (item->owner >= 0) close(item->owner);
                item->owner = -1;
                ++item;
                continue;
            }
            close_entry(*item);
            item = entries_.erase(item);
        }
    }
    /** Consume a worker's descriptor only while its exact reservation and kernel owner are still live. */
    bool finish(uint64_t token, int pin, bool managed = false) {
        std::lock_guard<std::mutex> lock(mutex_);
        prune_locked();
        for (auto item = entries_.begin(); item != entries_.end(); ++item) {
            if (item->token != token) continue;
            if (pin >= 0 && managed && !alive(item->owner)) {
                close(pin);
                close_entry(*item);
                entries_.erase(item);
                return false;
            }
            if (pin >= 0) { item->pin = pin; item->managed = managed; return true; }
            close_entry(*item);
            entries_.erase(item);
            return false;
        }
        if (pin >= 0) close(pin);
        return false;
    }
public:
    /** Own one in-flight reservation so every early parent return releases its budget and pidfd. */
    class Reservation {
        friend class CpuLeases;
        CpuLeases *registry_ = nullptr;
        uint64_t token_ = 0;
        /** Bind a token to its registry; tokens are never reused during this companion's lifetime. */
        Reservation(CpuLeases *registry, uint64_t token) : registry_(registry), token_(token) {}
    public:
        /** Represent an absent CPU request without allocating a descriptor. */
        Reservation() = default;
        Reservation(const Reservation &) = delete;
        Reservation &operator=(const Reservation &) = delete;
        /** Transfer ownership without duplicating the pending budget. */
        Reservation(Reservation &&other) noexcept : registry_(other.registry_), token_(other.token_) {
            other.registry_ = nullptr;
        }
        /** Release a failed or abandoned worker's pending reservation. */
        ~Reservation() { if (registry_) registry_->finish(token_, -1); }
        /** Report whether the CPU request acquired a pending owner lease. */
        explicit operator bool() const { return registry_ != nullptr; }
        /** Consume the received FD on both success and failure; a second completion cannot adopt another FD. */
        bool retain(int pin, bool managed = false) {
            auto *registry = registry_;
            registry_ = nullptr;
            if (registry) return registry->finish(token_, pin, managed);
            if (pin >= 0) close(pin);
            return false;
        }
    };

    /** Default capacity preserves the existing 512 concurrent initialization/pin budget. */
    explicit CpuLeases(size_t capacity = 512) : capacity_(capacity) {}
    /** Companion shutdown releases only descriptors owned by this registry. */
    ~CpuLeases() { for (const auto &entry : entries_) close_entry(entry); }
    /** Prune on companion requests as well as reservations, including requests with CPU disabled. */
    void prune() { std::lock_guard<std::mutex> lock(mutex_); prune_locked(); }
    /** Bind a kernel pidfd between two start-tick checks before accounting for a new worker. */
    Reservation reserve(int pid, uint64_t ticks, uint64_t (*read_ticks)(int)) {
        if (pid <= 0 || !ticks || !read_ticks || read_ticks(pid) != ticks) { errno = ESTALE; return {}; }
        const int owner = static_cast<int>(syscall(SYS_pidfd_open, pid, 0));
        if (owner < 0) return {};
        if (read_ticks(pid) != ticks || !alive(owner)) { close(owner); errno = ESTALE; return {}; }
        std::lock_guard<std::mutex> lock(mutex_);
        prune_locked();
        for (const auto &entry : entries_) {
            if (entry.pid == pid && entry.ticks == ticks) { close(owner); errno = EALREADY; return {}; }
        }
        if (entries_.size() >= capacity_) { close(owner); errno = ENOSPC; return {}; }
        if (next_ == std::numeric_limits<uint64_t>::max()) { close(owner); errno = EOVERFLOW; return {}; }
        const uint64_t token = ++next_;
        entries_.push_back({token, ticks, pid, owner, -1, false});
        return Reservation(this, token);
    }
};
} // namespace nativeprofile
