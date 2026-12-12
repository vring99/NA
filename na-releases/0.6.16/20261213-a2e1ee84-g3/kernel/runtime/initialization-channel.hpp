#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <poll.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <type_traits>
#include <unistd.h>
#include "startup_wait.hpp"

namespace nativeprofile::initialization {

/** Describe one short-lived abstract socket, bound to the authenticated companion and one app identity. */
struct ReconnectTicket {
    uint32_t magic = 0x4e505243, version = 1;
    int32_t server_pid = 0;
    unsigned char address[24]{}, secret[32]{};
};

/** Reconnect after specialization without retaining any app FD or creating an app shared mapping. */
class Reconnect {
    int listener_ = -1;
    bool consumed_ = false;

    /** Keep connection and authentication inside one monotonic deadline. */
    static int64_t now_ms() {
        timespec value{};
        return clock_gettime(CLOCK_MONOTONIC, &value) ? -1 :
            static_cast<int64_t>(value.tv_sec) * 1000 + value.tv_nsec / 1000000;
    }

    /** Obtain independent endpoint and authentication randomness without a filesystem credential. */
    static bool random_bytes(void *bytes, size_t size) {
        auto *cursor = static_cast<unsigned char *>(bytes);
        while (size) {
            const auto count = syscall(SYS_getrandom, cursor, size, 0);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) return false;
            cursor += count; size -= static_cast<size_t>(count);
        }
        return true;
    }

    /** Encode a fixed-length abstract address; no /dev, /proc or filesystem node is created. */
    static sockaddr_un address(const ReconnectTicket &ticket) {
        sockaddr_un value{};
        value.sun_family = AF_UNIX;
        std::memcpy(value.sun_path + 1, ticket.address, sizeof(ticket.address));
        return value;
    }

    /** Change only this thread's next-socket label; a zero-length write restores the kernel default. */
    static bool write_socket_context(const char *context, size_t size) {
        const int fd = open("/proc/thread-self/attr/sockcreate", O_WRONLY | O_CLOEXEC);
        if (fd < 0) return false;
        ssize_t count;
        do { count = ::write(fd, context, size); } while (count < 0 && errno == EINTR);
        const int error = count < 0 ? errno : count != static_cast<ssize_t>(size) ? EIO : 0;
        ::close(fd);
        if (error) errno = error;
        return !error;
    }

    /** Prefer the NA label; a missing type may use root's unchanged native IPC policy after restoring the default label. */
    static int create_listener_socket() {
        if (geteuid() != 0) { errno = EPERM; return -1; }
        char previous[4096]{};
        const int attribute = open("/proc/thread-self/attr/sockcreate", O_RDONLY | O_CLOEXEC);
        if (attribute < 0) return -1;
        ssize_t count;
        do { count = ::read(attribute, previous, sizeof(previous)); } while (count < 0 && errno == EINTR);
        const int read_error = count < 0 ? errno : count >= static_cast<ssize_t>(sizeof(previous)) ? EOVERFLOW : 0;
        ::close(attribute);
        if (read_error) { errno = read_error; return -1; }
        const size_t previous_size = count ? std::strlen(previous) + 1 : 0;
        constexpr char label[] = "u:object_r:nativeprofile_init_socket:s0";
        if (!write_socket_context(label, sizeof(label))) {
            const int error = errno;
            if (!write_socket_context(previous_size ? previous : nullptr, previous_size)) return -1;
            // Some enabled-after-boot installations lack the optional NA type. The existing root-manager
            // endpoint policy still applies at connect; exact peer identities and the one-use secret remain mandatory.
            // Never fall back after an access denial, with an explicit socket label, or by adding a policy grant.
            if (error != EINVAL || previous_size) { errno = error; return -1; }
            return socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        }
        const int socket_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        const int socket_error = errno;
        if (!write_socket_context(previous_size ? previous : nullptr, previous_size)) {
            const int error = errno;
            if (socket_fd >= 0) ::close(socket_fd);
            errno = error; return -1;
        }
        errno = socket_error;
        return socket_fd;
    }

    /** Bound exact authentication reads and writes, including fragmented traffic and closed peers. */
    static bool transfer(int socket, void *bytes, size_t size, bool sending, int64_t deadline) {
        auto *cursor = static_cast<unsigned char *>(bytes);
        while (size) {
            const auto now = now_ms();
            if (now < 0 || now >= deadline) { errno = ETIMEDOUT; return false; }
            pollfd item{socket, static_cast<short>(sending ? POLLOUT : POLLIN), 0};
            const int ready = poll(&item, 1, static_cast<int>(deadline - now));
            if (ready < 0 && errno == EINTR) continue;
            if (ready <= 0) { if (!ready) errno = ETIMEDOUT; return false; }
            const auto count = sending ? send(socket, cursor, size, MSG_NOSIGNAL | MSG_DONTWAIT) :
                recv(socket, cursor, size, MSG_DONTWAIT);
            if (count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            if (count <= 0) { if (!count) errno = ECONNRESET; return false; }
            cursor += count; size -= static_cast<size_t>(count);
        }
        return true;
    }

public:
    Reconnect() = default;
    Reconnect(const Reconnect &) = delete;
    Reconnect &operator=(const Reconnect &) = delete;
    /** Release a listener in every success, failure and fork-child cleanup path. */
    ~Reconnect() { close(); }
    /** Remove the abstract endpoint by closing its sole listener; no directory cleanup is needed. */
    void close() { if (listener_ >= 0) { ::close(listener_); listener_ = -1; } }

    /** Exchange a fixed ticket only over the original authenticated connection before specialization. */
    static bool transfer_ticket(int socket, ReconnectTicket &ticket, bool sending, int timeout_ms) {
        const auto now = now_ms();
        if (socket < 0 || now < 0 || timeout_ms <= 0) return false;
        return transfer(socket, &ticket, sizeof(ticket), sending, now + timeout_ms) &&
            ticket.magic == 0x4e505243 && ticket.version == 1 && ticket.server_pid > 0;
    }

    /** Create a fresh listener in the companion before delivering its ticket over the original authenticated socket. */
    bool prepare(ReconnectTicket &ticket) {
        close(); consumed_ = false; ticket = {};
        ticket.server_pid = getpid();
        if (!random_bytes(ticket.address, sizeof(ticket.address)) ||
            !random_bytes(ticket.secret, sizeof(ticket.secret))) return false;
        listener_ = create_listener_socket();
        if (listener_ < 0) return false;
        const auto target = address(ticket);
        if (bind(listener_, reinterpret_cast<const sockaddr *>(&target),
            offsetof(sockaddr_un, sun_path) + 1 + sizeof(ticket.address)) || listen(listener_, 2)) {
            const int error = errno; close(); errno = error; return false;
        }
        return true;
    }

    /** Admit only the exact app PID/UID and one-use ticket, then permanently close this listener. */
    int accept(const ReconnectTicket &ticket, int pid, int uid, int timeout_ms) {
        if (listener_ < 0 || consumed_ || pid <= 0 || uid < 0 || timeout_ms <= 0) { errno = EINVAL; return -1; }
        consumed_ = true;
        const auto start = now_ms();
        if (start < 0) return -1;
        const auto deadline = start + timeout_ms;
        while (true) {
            const auto now = now_ms();
            if (now < 0 || now >= deadline) { close(); errno = ETIMEDOUT; return -1; }
            pollfd item{listener_, POLLIN, 0};
            const int ready = poll(&item, 1, static_cast<int>(deadline - now));
            if (ready < 0 && errno == EINTR) continue;
            if (ready <= 0) { close(); if (!ready) errno = ETIMEDOUT; return -1; }
            const int client = accept4(listener_, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (client < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            if (client < 0) { const int error = errno; close(); errno = error; return -1; }
            ucred peer{}; socklen_t length = sizeof(peer);
            unsigned char secret[sizeof(ticket.secret)]{};
            bool valid = !getsockopt(client, SOL_SOCKET, SO_PEERCRED, &peer, &length) &&
                length == sizeof(peer) && peer.pid == pid && peer.uid == static_cast<uid_t>(uid) &&
                transfer(client, secret, sizeof(secret), false, deadline);
            unsigned char difference = 0;
            for (size_t index = 0; index < sizeof(secret); ++index) difference |= secret[index] ^ ticket.secret[index];
            valid = valid && !difference;
            uint32_t acknowledgement = ticket.magic;
            if (valid && transfer(client, &acknowledgement, sizeof(acknowledgement), true, deadline)) {
                close(); return client;
            }
            ::close(client);
        }
    }

    /** Connect as the specialized app and authenticate the root companion identity before sending the ticket. */
    static int connect(const ReconnectTicket &ticket, int timeout_ms) {
        if (ticket.magic != 0x4e505243 || ticket.version != 1 || ticket.server_pid <= 0 || timeout_ms <= 0) {
            errno = EINVAL; return -1;
        }
        const auto now = now_ms();
        if (now < 0) return -1;
        const auto deadline = now + timeout_ms;
        const int connection = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (connection < 0) return -1;
        const auto fail = [&](int error) { ::close(connection); errno = error; return -1; };
        const auto target = address(ticket);
        if (::connect(connection, reinterpret_cast<const sockaddr *>(&target),
            offsetof(sockaddr_un, sun_path) + 1 + sizeof(ticket.address))) return fail(errno);
        ucred peer{}; socklen_t length = sizeof(peer);
        if (getsockopt(connection, SOL_SOCKET, SO_PEERCRED, &peer, &length) ||
            length != sizeof(peer) || peer.uid != 0 || peer.pid != ticket.server_pid) return fail(EACCES);
        auto secret = ticket;
        uint32_t acknowledgement = 0;
        if (!transfer(connection, secret.secret, sizeof(secret.secret), true, deadline) ||
            !transfer(connection, &acknowledgement, sizeof(acknowledgement), false, deadline)) return fail(errno);
        if (acknowledgement != ticket.magic) return fail(EPROTO);
        return connection;
    }
};

/** Carry bounded initialization receipts over an already authenticated, retained companion socket. */
template <typename State>
class Channel {
    template<class T, class = void> struct HasGpuRequest : std::false_type {};
    template<class T> struct HasGpuRequest<T, std::void_t<decltype(T::gpu_driver_requested)>> : std::true_type {};
    static_assert(std::is_standard_layout_v<State> && std::is_trivially_copyable_v<State>);
    static_assert(sizeof(State) <= 4096);
    struct Header { uint32_t magic, version, kind, bytes; };
    struct Update { uint32_t offset; int32_t value; };
    static constexpr uint32_t magic = 0x4e504943, version = 1, snapshot = 1, update = 2;
    int socket_ = -1;
    State *state_ = nullptr;
    bool app_ = false, failed_ = false;
    startup::WaitTransport transport_{};

    /** Use monotonic deadlines for partial packets, interrupts and a non-reading peer. */
    static int64_t now_ms() {
        timespec value{};
        return clock_gettime(CLOCK_MONOTONIC, &value) ? -1 :
            static_cast<int64_t>(value.tv_sec) * 1000 + value.tv_nsec / 1000000;
    }

    /** Transfer an exact frame component without permitting SIGPIPE or resetting its deadline. */
    bool transfer(void *bytes, size_t size, bool sending, int64_t deadline) {
        auto *cursor = static_cast<unsigned char *>(bytes);
        while (size) {
            const auto now = now_ms();
            if (now < 0 || now >= deadline) { failed_ = true; return false; }
            pollfd descriptor{socket_, static_cast<short>(sending ? POLLOUT : POLLIN), 0};
            const int ready = poll(&descriptor, 1, static_cast<int>(deadline - now));
            if (ready < 0 && errno == EINTR) continue;
            if (ready <= 0) { failed_ = true; return false; }
            const ssize_t count = sending ?
                send(socket_, cursor, size, MSG_NOSIGNAL | MSG_DONTWAIT) :
                recv(socket_, cursor, size, MSG_DONTWAIT);
            if (count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            if (count <= 0) { if (!count) errno = ECONNRESET; failed_ = true; return false; }
            cursor += count;
            size -= static_cast<size_t>(count);
        }
        return true;
    }

    /** Admit the three verification words and optional token request, never worker-owned completion or metadata. */
    static bool acknowledgement(uint32_t offset, int32_t value) {
        if (offset == offsetof(State, app_specialized)) return value == 1;
        if constexpr (HasGpuRequest<State>::value)
            if (offset == offsetof(State, gpu_driver_requested)) return value == 1;
        return (offset == offsetof(State, property_verified) || offset == offsetof(State, cpu_verified)) &&
            (value == 1 || value == -1);
    }

    /** Send one complete snapshot or restricted acknowledgement together, retaining exact wire bytes and the total deadline. */
    void publish_word(int32_t *address, int32_t value) {
        if (failed_) return;
        const auto now = now_ms();
        if (now < 0) { failed_ = true; return; }
        Header header{magic, version, app_ ? update : snapshot,
            static_cast<uint32_t>(app_ ? sizeof(Update) : sizeof(State))};
        unsigned char frame[sizeof(Header) + sizeof(State)];
        std::memcpy(frame, &header, sizeof(header));
        if (app_) {
            const auto offset = reinterpret_cast<uintptr_t>(address) - reinterpret_cast<uintptr_t>(state_);
            if (offset > UINT32_MAX || !acknowledgement(static_cast<uint32_t>(offset), value)) {
                failed_ = true; return;
            }
            Update payload{static_cast<uint32_t>(offset), value};
            std::memcpy(frame + sizeof(header), &payload, sizeof(payload));
        } else {
            std::memcpy(frame + sizeof(header), state_, sizeof(State));
        }
        transfer(frame, sizeof(header) + header.bytes, true, now + 500);
    }

    /** Read only the peer's allowed frame type and keep locally owned acknowledgement words intact. */
    bool receive_state(int64_t deadline) {
        Header header{};
        if (!transfer(&header, sizeof(header), false, deadline)) return false;
        if (header.magic != magic || header.version != version ||
            header.kind != (app_ ? snapshot : update) ||
            header.bytes != (app_ ? sizeof(State) : sizeof(Update))) {
            failed_ = true; return false;
        }
        if (app_) {
            State received{};
            if (!transfer(&received, sizeof(received), false, deadline)) return false;
            const auto specialized = state_->app_specialized;
            const auto properties = state_->property_verified;
            const auto cpu = state_->cpu_verified;
            [[maybe_unused]] int32_t gpu_request = 0;
            if constexpr (HasGpuRequest<State>::value) gpu_request = state_->gpu_driver_requested;
            std::memcpy(state_, &received, sizeof(received));
            state_->app_specialized = specialized;
            state_->property_verified = properties;
            state_->cpu_verified = cpu;
            if constexpr (HasGpuRequest<State>::value) state_->gpu_driver_requested = gpu_request;
        } else {
            Update received{};
            if (!transfer(&received, sizeof(received), false, deadline)) return false;
            if (!acknowledgement(received.offset, received.value)) { failed_ = true; return false; }
            auto *word = reinterpret_cast<int32_t *>(reinterpret_cast<unsigned char *>(state_) + received.offset);
            __atomic_store_n(word, received.value, __ATOMIC_RELEASE);
        }
        return true;
    }

    /** Preserve the original pending state on timeout or disconnect, so existing transaction rollback still runs. */
    int32_t await_word(int32_t *address, int32_t expected, int timeout_ms) {
        auto value = __atomic_load_n(address, __ATOMIC_ACQUIRE);
        if (value != expected || timeout_ms <= 0 || failed_) return value;
        const auto now = now_ms();
        if (now < 0) { failed_ = true; return value; }
        const int64_t deadline = now + timeout_ms;
        while ((value = __atomic_load_n(address, __ATOMIC_ACQUIRE)) == expected) {
            if (!receive_state(deadline)) break;
        }
        return __atomic_load_n(address, __ATOMIC_ACQUIRE);
    }

public:
    /** Bind a borrowed FD and a process-local state; neither allocation nor a shared app mapping is required. */
    void bind(int socket, State *state, bool app) {
        socket_ = socket; state_ = state; app_ = app; failed_ = false;
        transport_.begin = reinterpret_cast<uintptr_t>(state);
        transport_.end = transport_.begin + sizeof(State);
        transport_.context = this;
        transport_.publish = [](void *context, int32_t *address, int32_t value) {
            static_cast<Channel *>(context)->publish_word(address, value);
        };
        transport_.await = [](void *context, int32_t *address, int32_t expected, int timeout) {
            return static_cast<Channel *>(context)->await_word(address, expected, timeout);
        };
    }

    /** Expose a route only while a caller owns its matching state and socket. */
    startup::WaitTransport *transport() { return socket_ >= 0 && state_ ? &transport_ : nullptr; }
    /** Report transport failure separately from a legitimate negative initialization receipt. */
    bool failed() const { return failed_; }
};

} // namespace nativeprofile::initialization
