#pragma once
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

namespace nativeprofile::cpu_directory {
/** Exchange the tree and its received FD number only at the agreed initialization phase on the authenticated socket. */
class Wire {
    /** Use a single monotonic deadline across interrupted and fragmented operations. */
    static int64_t now_ms() {
        timespec value{};
        return clock_gettime(CLOCK_MONOTONIC, &value) ? -1 :
            static_cast<int64_t>(value.tv_sec) * 1000 + value.tv_nsec / 1000000;
    }
    /** Bound socket operations independently of whether the existing initialization connection is nonblocking. */
    static bool ready(int socket, short events, int64_t deadline) {
        for (;;) {
            const auto now = now_ms();
            if (now < 0 || now >= deadline) { errno = ETIMEDOUT; return false; }
            pollfd item{socket, events, 0};
            const int result = poll(&item, 1, static_cast<int>(deadline - now));
            if (result < 0 && errno == EINTR) continue;
            if (result > 0 && (item.revents & events)) return true;
            errno = !result ? ETIMEDOUT : result > 0 ? EPIPE : errno;
            return false;
        }
    }
public:
    /** Send one ordinary directory FD or trusted root control, without consuming bytes from status frames. */
    static bool send_fd(int socket, int descriptor, int timeout_ms = 2000) {
        const auto now = now_ms();
        if (socket < 0 || descriptor < 0 || now < 0 || timeout_ms <= 0) { errno = EINVAL; return false; }
        const auto deadline = now + timeout_ms;
        char marker = 0x43;
        iovec vector{&marker, 1};
        alignas(cmsghdr) char bytes[CMSG_SPACE(sizeof(int))]{};
        msghdr message{};
        message.msg_iov = &vector; message.msg_iovlen = 1;
        message.msg_control = bytes; message.msg_controllen = sizeof(bytes);
        auto *header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(sizeof(int));
        std::memcpy(CMSG_DATA(header), &descriptor, sizeof(descriptor));
        for (;;) {
            if (!ready(socket, POLLOUT, deadline)) return false;
            const auto count = sendmsg(socket, &message, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            if (count == 1) return true;
            if (count >= 0) errno = EPROTO;
            return false;
        }
    }
    /** Accept exactly one CLOEXEC descriptor; close every installed descriptor on malformed ancillary data. */
    static int receive_fd(int socket, int timeout_ms = 2000) {
        const auto now = now_ms();
        if (socket < 0 || now < 0 || timeout_ms <= 0) { errno = EINVAL; return -1; }
        const auto deadline = now + timeout_ms;
        for (;;) {
            if (!ready(socket, POLLIN, deadline)) return -1;
            char marker = 0;
            iovec vector{&marker, 1};
            alignas(cmsghdr) char bytes[CMSG_SPACE(8 * sizeof(int))]{};
            msghdr message{};
            message.msg_iov = &vector; message.msg_iovlen = 1;
            message.msg_control = bytes; message.msg_controllen = sizeof(bytes);
            const auto count = recvmsg(socket, &message, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
            if (count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            if (count < 0) return -1;
            bool valid = count == 1 && marker == 0x43 && !(message.msg_flags & (MSG_CTRUNC | MSG_TRUNC));
            int descriptors[8]{}, total = 0;
            for (auto *header = CMSG_FIRSTHDR(&message); header; header = CMSG_NXTHDR(&message, header)) {
                if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
                    header->cmsg_len < CMSG_LEN(0)) { valid = false; continue; }
                const auto size = header->cmsg_len - CMSG_LEN(0);
                if (size % sizeof(int)) valid = false;
                const auto received = size / sizeof(int);
                for (size_t index = 0; index < received; ++index) {
                    int descriptor;
                    std::memcpy(&descriptor, CMSG_DATA(header) + index * sizeof(int), sizeof(descriptor));
                    if (total < 8) descriptors[total++] = descriptor;
                    else { close(descriptor); valid = false; }
                }
            }
            if (valid && total == 1) return descriptors[0];
            for (int index = 0; index < total; ++index) close(descriptors[index]);
            errno = EPROTO; return -1;
        }
    }
    /** Transfer exactly one fixed-width acknowledgement or received FD number within one total deadline. */
    static bool word(int socket, int32_t &value, bool sending, int timeout_ms = 2000) {
        const auto now = now_ms();
        if (socket < 0 || now < 0 || timeout_ms <= 0) { errno = EINVAL; return false; }
        const auto deadline = now + timeout_ms;
        auto *cursor = reinterpret_cast<unsigned char *>(&value);
        size_t remaining = sizeof(value);
        while (remaining) {
            if (!ready(socket, sending ? POLLOUT : POLLIN, deadline)) return false;
            const auto count = sending ? send(socket, cursor, remaining, MSG_NOSIGNAL | MSG_DONTWAIT) :
                recv(socket, cursor, remaining, MSG_DONTWAIT);
            if (count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            if (count <= 0) { if (!count) errno = EPIPE; return false; }
            cursor += count; remaining -= static_cast<size_t>(count);
        }
        return true;
    }
};
} // namespace nativeprofile::cpu_directory
