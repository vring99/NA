#include "channel.hpp"
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <thread>

namespace {
unsigned checks = 0, failures = 0;
/** Report only the invariant and observed verdict; no authentication or application data enters this fixture. */
void check(bool passed, const char *name) {
    ++checks;
    if (!passed) ++failures;
    std::printf("%s %s\n", passed ? "PASS" : "FAIL", name);
}
/** Count live descriptors so malformed ancillary frames cannot silently leak their installed FDs. */
size_t descriptors() {
    DIR *directory = opendir("/proc/self/fd");
    if (!directory) return 0;
    size_t total = 0;
    while (const auto entry = readdir(directory))
        if (entry->d_name[0] != '.') ++total;
    closedir(directory);
    return total;
}
}

/** Exercise actual stream/packet sockets, nonblocking peers, fragmented words and descriptor-rejection cleanup. */
int main() {
    using nativeprofile::cpu_directory::Wire;
    for (const int type : {SOCK_STREAM, SOCK_SEQPACKET}) {
        int sockets[2];
        if (socketpair(AF_UNIX, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sockets)) return 2;
        const int source = open("/dev/null", O_RDONLY | O_CLOEXEC);
        check(source >= 0 && Wire::send_fd(sockets[0], source), "send_normal_descriptor");
        const int received = Wire::receive_fd(sockets[1]);
        check(received >= 0 && (fcntl(received, F_GETFD) & FD_CLOEXEC), "receive_cloexec_descriptor");
        if (received >= 0) close(received);
        int32_t sent = 321, value = -1;
        check(Wire::word(sockets[0], sent, true) && Wire::word(sockets[1], value, false) && value == sent,
            "received_descriptor_number_has_fixed_width");
        const auto before = descriptors();
        char marker = 0x43;
        iovec vector{&marker, 1};
        alignas(cmsghdr) char ancillary[CMSG_SPACE(2 * sizeof(int))]{};
        msghdr message{};
        message.msg_iov = &vector; message.msg_iovlen = 1;
        message.msg_control = ancillary; message.msg_controllen = sizeof(ancillary);
        auto *header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(2 * sizeof(int));
        const int pair[]{source, source};
        std::memcpy(CMSG_DATA(header), pair, sizeof(pair));
        check(sendmsg(sockets[0], &message, MSG_NOSIGNAL) == 1 &&
            Wire::receive_fd(sockets[1]) < 0 && errno == EPROTO && descriptors() == before,
            "multiple_descriptors_rejected_without_leak");
        marker = 0x44; header->cmsg_len = CMSG_LEN(sizeof(int));
        message.msg_controllen = CMSG_SPACE(sizeof(int));
        check(sendmsg(sockets[0], &message, MSG_NOSIGNAL) == 1 &&
            Wire::receive_fd(sockets[1]) < 0 && errno == EPROTO && descriptors() == before,
            "wrong_phase_marker_rejected_without_leak");
        check(Wire::receive_fd(sockets[1], 10) < 0 && errno == ETIMEDOUT, "absent_peer_is_bounded_failure");
        close(source); close(sockets[0]);
        check(!Wire::word(sockets[1], value, false, 10), "closed_peer_is_failure");
        close(sockets[1]);
    }
    int sockets[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets)) return 3;
    int32_t expected = 0x12345678, actual = 0;
    std::thread writer([&] {
        const auto *bytes = reinterpret_cast<const char *>(&expected);
        for (size_t index = 0; index < sizeof(expected); ++index) {
            (void)send(sockets[0], bytes + index, 1, MSG_NOSIGNAL);
            usleep(2000);
        }
    });
    check(Wire::word(sockets[1], actual, false) && actual == expected, "fragmented_word_keeps_exact_bytes");
    writer.join(); close(sockets[0]); close(sockets[1]);
    std::printf("CHANNEL checks=%u failures=%u real_ART=false production_integrated=false\n", checks, failures);
    return failures ? 1 : 0;
}
