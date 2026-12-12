#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>
#include <grp.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <ctime>
#include <unistd.h>
static bool count_sends = false;
static unsigned send_calls = 0;
/** Count production sends only during the explicit publication contract; real socket semantics remain unchanged. */
static ssize_t counted_send(int socket, const void *bytes, size_t size, int flags) {
    if (count_sends) ++send_calls;
    return ::send(socket, bytes, size, flags);
}
#define send counted_send
#include "initialization-channel.hpp"
#undef send

struct State {
    int32_t app_specialized = 0, property_verified = 0, cpu_verified = 0;
    int32_t property_result = -100, cpu_result = -100, rolled_back = 0;
    int32_t gpu_driver_requested = 0, gpu_driver_result = 0;
    char payload[3600]{};
};
using Channel = nativeprofile::initialization::Channel<State>;
using nativeprofile::startup::publish;
using nativeprofile::startup::await_change;
using nativeprofile::startup::ScopedWaitTransport;
static unsigned checks = 0, failures = 0;

/** Change only this disposable process's SELinux context; no policy or target application is modified. */
static bool set_context(const char *context) {
    const int fd = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const auto length = strlen(context);
    const auto written = write(fd, context, length);
    close(fd);
    return written == static_cast<ssize_t>(length);
}

/** Record actual protocol and kernel-lifetime results, keeping each failure independently visible. */
static void check(bool passed, const char *label) {
    ++checks; failures += !passed;
    printf("%s %s\n", passed ? "PASS" : "FAIL", label);
}

/** Reap exactly the fixture worker; interrupted waits never turn a child error into success. */
static bool joined(pid_t child) {
    int status = 0;
    if (child <= 0) return false;
    while (waitpid(child, &status, 0) < 0) if (errno != EINTR) return false;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/** Exercise the same readiness, app verification and final-result waits used by model and CPU workers. */
static void worker(int socket, int property_ack, int cpu_ack, bool cpu_enabled) {
    State state{};
    if (!cpu_enabled) state.cpu_result = 0;
    Channel channel; channel.bind(socket, &state, false);
    ScopedWaitTransport route(channel.transport());
    if (await_change(&state.app_specialized, 0, 1000) != 1) _exit(20);
    memset(state.payload, 'x', sizeof(state.payload));
    publish(&state.property_result, 1);
    const int properties = await_change(&state.property_verified, 0, 500);
    if (properties != 1) {
        state.rolled_back = 1;
        publish(&state.property_result, -60);
        _exit(properties == property_ack ? 0 : 21);
    }
    publish(&state.property_result, 2);
    if (cpu_enabled) {
        publish(&state.cpu_result, 1);
        const int cpu = await_change(&state.cpu_verified, 0, 500);
        if (cpu != 1) state.rolled_back = 1;
        publish(&state.cpu_result, cpu == 1 ? 2 : -43);
        if (cpu != cpu_ack) _exit(22);
    }
    _exit(0);
}

/** Run the production acknowledgement sequence on a borrowed socket with ordinary app-local state. */
static bool app_receipts(int socket, int property_ack, int cpu_ack, bool cpu_enabled) {
    State state{};
    if (!cpu_enabled) state.cpu_result = 0;
    Channel channel; channel.bind(socket, &state, true);
    bool ok = true;
    {
        ScopedWaitTransport route(channel.transport());
        publish(&state.app_specialized, 1);
        ok &= await_change(&state.property_result, -100, 1000) == 1;
        ok &= state.payload[0] == 'x' && state.payload[sizeof(state.payload) - 1] == 'x';
        ok &= state.app_specialized == 1;
        publish(&state.property_verified, property_ack);
        const int result = await_change(&state.property_result, 1, 1000);
        ok &= result == (property_ack == 1 ? 2 : -60);
        if (property_ack != 1) ok &= state.rolled_back == 1;
        else if (cpu_enabled) {
            ok &= await_change(&state.cpu_result, -100, 1000) == 1;
            publish(&state.cpu_verified, cpu_ack);
            ok &= await_change(&state.cpu_result, 1, 1000) == (cpu_ack == 1 ? 2 : -43);
            ok &= state.property_verified == 1 && state.cpu_verified == cpu_ack;
            if (cpu_ack != 1) ok &= state.rolled_back == 1;
        } else ok &= await_change(&state.cpu_result, -100, 0) == 0;
        ok &= !channel.failed();
    }
    return ok && nativeprofile::startup::wait_transport == nullptr;
}

/** Verify independent app/worker state, large snapshots, negative receipts and property-only initialization. */
static bool handshake(int property_ack, int cpu_ack, bool cpu_enabled, int app_uid = -1, const char *app_context = nullptr) {
    int sockets[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets)) return false;
    const pid_t child = fork();
    if (!child) {
        close(sockets[0]);
        if (app_context && !set_context("u:r:nativeprofile_mount:s0")) _exit(40);
        worker(sockets[1], property_ack, cpu_ack, cpu_enabled);
    }
    close(sockets[1]);
    if (app_context && (setgroups(0, nullptr) || setresgid(app_uid, app_uid, app_uid) ||
        setresuid(app_uid, app_uid, app_uid) || !set_context(app_context))) {
        close(sockets[0]); (void)joined(child); return false;
    }
    const bool ok = app_receipts(sockets[0], property_ack, cpu_ack, cpu_enabled);
    close(sockets[0]);
    return joined(child) && ok;
}

/** Prove a new connection works after dropping privilege; the app inherits neither a connected FD nor a status page. */
static bool reconnect_handshake(int app_uid = 0, const char *app_context = nullptr, bool reject_first_ticket = false) {
    nativeprofile::initialization::Reconnect listener;
    nativeprofile::initialization::ReconnectTicket ticket;
    if (!listener.prepare(ticket)) return false;
    const pid_t app = fork();
    if (!app) {
        listener.close();
        if (app_context && (setgroups(0, nullptr) || setresgid(app_uid, app_uid, app_uid) ||
            setresuid(app_uid, app_uid, app_uid) || !set_context(app_context))) _exit(41);
        if (reject_first_ticket) {
            auto wrong = ticket; wrong.secret[0] ^= 1;
            const int rejected = nativeprofile::initialization::Reconnect::connect(wrong, 400);
            if (rejected >= 0) { close(rejected); _exit(46); }
        }
        const int socket = nativeprofile::initialization::Reconnect::connect(ticket, 1200);
        if (socket < 0) { printf("reconnect_app_errno=%d\n", errno); fflush(stdout); _exit(42); }
        const int replay = nativeprofile::initialization::Reconnect::connect(ticket, 100);
        if (replay >= 0) { close(replay); close(socket); _exit(45); }
        const bool ok = app_receipts(socket, 1, 1, true);
        close(socket); _exit(ok ? 0 : 43);
    }
    if (app < 0) return false;
    const int socket = listener.accept(ticket, app, app_uid, 1500);
    if (socket < 0) { printf("reconnect_server_errno=%d\n", errno); (void)joined(app); return false; }
    const pid_t mount_worker = fork();
    if (!mount_worker) {
        if (app_context && !set_context("u:r:nativeprofile_mount:s0")) _exit(44);
        worker(socket, 1, 1, true);
    }
    close(socket);
    const bool app_ok = joined(app), worker_ok = joined(mount_worker);
    return app_ok && worker_ok;
}

/** Feed a frame without relying on the sender implementation, including deliberate byte fragmentation. */
static void raw_frame(int socket, uint32_t kind, uint32_t bytes, const void *payload, bool fragmented) {
    uint32_t header[]{0x4e504943, 1, kind, bytes};
    const auto send_all = [&](const void *data, size_t length) {
        const auto *cursor = static_cast<const unsigned char *>(data);
        while (length) {
            const ssize_t n = send(socket, cursor, fragmented ? 1 : length, MSG_NOSIGNAL);
            if (n <= 0) _exit(30);
            cursor += n; length -= static_cast<size_t>(n);
        }
    };
    send_all(header, sizeof(header));
    if (payload && bytes) send_all(payload, bytes);
}

/** Reject malformed frame sizes or attempts to overwrite worker-owned state. */
static void invalid_frames() {
    for (bool app : {false, true}) {
        int sockets[2]; socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets);
        State state{}; Channel channel; channel.bind(sockets[0], &state, app);
        if (app) raw_frame(sockets[1], 1, sizeof(State) + 1, nullptr, false);
        else {
            uint32_t forged[]{static_cast<uint32_t>(offsetof(State, property_result)), 2};
            raw_frame(sockets[1], 2, sizeof(forged), forged, false);
        }
        {
            ScopedWaitTransport route(channel.transport());
            auto *word = app ? &state.property_result : &state.app_specialized;
            const auto pending = *word;
            check(await_change(word, pending, 100) == pending && channel.failed() && state.property_result == -100,
                app ? "oversized_snapshot_cannot_acknowledge_success" : "app_cannot_forge_worker_completion");
        }
        close(sockets[0]); close(sockets[1]);
    }
}

/** Accept complete fragmented frames while refusing partial frames, timeouts and closed peers as successes. */
static void transfer_failures() {
    int sockets[2]; socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets);
    pid_t child = fork();
    if (!child) {
        close(sockets[0]);
        State sent{}; sent.property_result = 2; sent.payload[3599] = 'z';
        raw_frame(sockets[1], 1, sizeof(sent), &sent, true);
        close(sockets[1]); _exit(0);
    }
    close(sockets[1]);
    State state{}; Channel channel; channel.bind(sockets[0], &state, true);
    {
        ScopedWaitTransport route(channel.transport());
        check(await_change(&state.property_result, -100, 1000) == 2 && state.payload[3599] == 'z',
            "partial_reads_reassemble_one_exact_snapshot");
    }
    close(sockets[0]); check(joined(child), "fragment_sender_exits_cleanly");
    for (bool disconnected : {false, true}) {
        socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets);
        State pending{}; Channel receiver; receiver.bind(sockets[0], &pending, true);
        if (disconnected) close(sockets[1]);
        {
            ScopedWaitTransport route(receiver.transport());
            check(await_change(&pending.property_result, -100, 30) == -100 && receiver.failed(),
                disconnected ? "peer_exit_remains_uncommitted" : "deadline_never_becomes_completion");
        }
        close(sockets[0]); if (!disconnected) close(sockets[1]);
    }
}

/** Require one initial send per complete acknowledgement or snapshot without changing the original wire bytes. */
static void publication_work() {
    for (bool app : {false, true}) {
        int sockets[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets)) { check(false, "publication_socketpair"); continue; }
        State state{};
        state.payload[sizeof(state.payload) - 1] = 'z';
        Channel channel; channel.bind(sockets[0], &state, app);
        send_calls = 0;
        count_sends = true;
        {
            ScopedWaitTransport route(channel.transport());
            if (app) publish(&state.app_specialized, 1);
            else publish(&state.property_result, 1);
        }
        count_sends = false;
        check(send_calls == 1 && !channel.failed(), app ? "one_send_per_complete_acknowledgement" : "one_send_per_complete_snapshot");
        unsigned char bytes[sizeof(State) + 16]{};
        const size_t expected = app ? 24 : sizeof(State) + 16;
        const auto size = recv(sockets[1], bytes, sizeof(bytes), MSG_DONTWAIT);
        uint32_t header[4]{};
        memcpy(header, bytes, sizeof(header));
        check(size == static_cast<ssize_t>(expected) && header[0] == 0x4e504943 && header[1] == 1 &&
              header[2] == static_cast<uint32_t>(app ? 2 : 1) && header[3] == expected - 16,
              "coalesced_publication_retains_the_original_header_and_complete_length");
        close(sockets[0]); close(sockets[1]);
    }
}

/** Transfer a real FD after its framed status so ordinary reads cannot discard SCM_RIGHTS. */
static bool gpu_token_handoff() {
    int sockets[2], payload[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets)) return false;
    if (pipe(payload)) { close(sockets[0]); close(sockets[1]); return false; }
    const char expected = 'G';
    if (write(payload[1], &expected, 1) != 1) return false;
    const pid_t child = fork();
    if (!child) {
        close(sockets[0]); close(payload[1]);
        State state{}; Channel channel; channel.bind(sockets[1], &state, false);
        ScopedWaitTransport route(channel.transport());
        if (await_change(&state.gpu_driver_requested, 0, 1000) != 1) _exit(50);
        state.gpu_driver_requested = 0; // A worker snapshot must not overwrite the app-owned request.
        publish(&state.gpu_driver_result, 1);
        char marker = 'F';
        alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
        iovec vector{&marker, 1};
        msghdr message{}; message.msg_iov = &vector; message.msg_iovlen = 1;
        message.msg_control = control; message.msg_controllen = sizeof(control);
        auto *header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS; header->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(header), &payload[0], sizeof(int));
        const bool sent = sendmsg(sockets[1], &message, MSG_NOSIGNAL) == 1;
        close(payload[0]); close(sockets[1]); _exit(sent && !channel.failed() ? 0 : 51);
    }
    close(sockets[1]); close(payload[0]); close(payload[1]);
    if (child < 0) { close(sockets[0]); return false; }
    State state{}; Channel channel; channel.bind(sockets[0], &state, true);
    bool ready = false;
    {
        ScopedWaitTransport route(channel.transport());
        publish(&state.gpu_driver_requested, 1);
        ready = await_change(&state.gpu_driver_result, 0, 1000) == 1 && state.gpu_driver_requested == 1;
    }
    char marker = 0;
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
    iovec vector{&marker, 1};
    msghdr message{}; message.msg_iov = &vector; message.msg_iovlen = 1;
    message.msg_control = control; message.msg_controllen = sizeof(control);
    int token = -1;
    if (ready && recvmsg(sockets[0], &message, MSG_CMSG_CLOEXEC) == 1 && !(message.msg_flags & MSG_CTRUNC))
        for (auto *header = CMSG_FIRSTHDR(&message); header; header = CMSG_NXTHDR(&message, header))
            if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS &&
                header->cmsg_len == CMSG_LEN(sizeof(int))) memcpy(&token, CMSG_DATA(header), sizeof(token));
    char received = 0;
    const bool valid = ready && marker == 'F' && token >= 0 && (fcntl(token, F_GETFD) & FD_CLOEXEC) &&
        read(token, &received, 1) == 1 && received == expected && !channel.failed();
    if (token >= 0) close(token);
    close(sockets[0]);
    return joined(child) && valid;
}

/** Refuse forged token completion and invalid request values at the same production acknowledgement gate. */
static void gpu_token_rejections() {
    for (bool completion : {false, true}) {
        int sockets[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets)) {
            check(false, "gpu_token_rejection_socketpair"); continue;
        }
        State state{}; Channel channel; channel.bind(sockets[0], &state, true);
        {
            ScopedWaitTransport route(channel.transport());
            publish(completion ? &state.gpu_driver_result : &state.gpu_driver_requested, completion ? 1 : -1);
        }
        check(channel.failed(), completion ? "app_cannot_forge_gpu_token_completion" :
            "app_cannot_publish_invalid_gpu_token_request");
        close(sockets[0]); close(sockets[1]);
    }
}

/** Measure complete unchanged handshakes in independent workers; these are component timings, never app startup results. */
static int benchmark(unsigned count) {
    if (!count || count > 256) return 64;
    for (unsigned sample = 0; sample < count; ++sample) {
        timespec before{}, after{};
        if (clock_gettime(CLOCK_MONOTONIC, &before)) return 65;
        const bool ok = handshake(1, 1, true);
        if (clock_gettime(CLOCK_MONOTONIC, &after)) return 65;
        const int64_t elapsed = (int64_t(after.tv_sec) - before.tv_sec) * 1000000000 + after.tv_nsec - before.tv_nsec;
        printf("channel_sample=%u ok=%d handshake_us=%lld\n", sample, ok, static_cast<long long>(elapsed / 1000));
        fflush(stdout);
        if (!ok) return 1;
    }
    return 0;
}

/** Count only this probe's own descriptors, excluding the directory stream used for enumeration. */
static unsigned descriptor_count() {
    unsigned count = 0;
    DIR *directory = opendir("/proc/self/fd");
    if (!directory) return UINT32_MAX;
    while (const auto *entry = readdir(directory))
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) ++count;
    closedir(directory);
    return count;
}

/** Reject wrong credentials, wrong tickets, a forged server identity and absent clients without leaking an endpoint. */
static void reconnect_rejections() {
    const auto before = descriptor_count();
    for (int scenario = 0; scenario < 4; ++scenario) {
        nativeprofile::initialization::Reconnect listener;
        nativeprofile::initialization::ReconnectTicket ticket;
        if (!listener.prepare(ticket)) { check(false, "reconnect_rejection_fixture"); continue; }
        const pid_t child = fork();
        if (!child) {
            listener.close();
            auto received = ticket;
            if (scenario == 0) received.secret[0] ^= 1;
            if (scenario == 2) ++received.server_pid;
            const int socket = nativeprofile::initialization::Reconnect::connect(received, 300);
            if (socket >= 0) close(socket);
            _exit(socket < 0 ? 0 : 1);
        }
        const int socket = listener.accept(ticket, scenario == 3 ? child + 1 : child, scenario == 1 ? 1 : 0, 80);
        const int error = errno;
        if (socket >= 0) close(socket);
        check(socket < 0 && error == ETIMEDOUT && joined(child),
            scenario == 0 ? "wrong_ticket_cannot_open_status_channel" :
            scenario == 1 ? "wrong_uid_cannot_open_status_channel" :
            scenario == 2 ? "wrong_server_identity_is_rejected" : "same_uid_wrong_pid_cannot_open_status_channel");
    }
    nativeprofile::initialization::Reconnect listener;
    nativeprofile::initialization::ReconnectTicket ticket;
    const bool prepared = listener.prepare(ticket);
    const int socket = prepared ? listener.accept(ticket, getpid(), getuid(), 20) : -1;
    const int error = errno;
    const int after_timeout = nativeprofile::initialization::Reconnect::connect(ticket, 20);
    if (socket >= 0) close(socket);
    if (after_timeout >= 0) close(after_timeout);
    check(prepared && socket < 0 && error == ETIMEDOUT && after_timeout < 0 && descriptor_count() == before,
        "reconnect_timeout_closes_listener_and_all_owned_fds");
}

/** Check the real syscall-visible view of this independent test process, never another app's maps. */
static bool has_initialization_mapping() {
    std::ifstream maps("/proc/self/maps");
    std::string line;
    while (std::getline(maps, line)) if (line.find("/memfd:nativeprofile-init") != std::string::npos) return true;
    return false;
}

/** Test protocol behavior and repeated FD release without installing or modifying any target application. */
int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "--benchmark")) return benchmark(static_cast<unsigned>(atoi(argv[2])));
    if (argc == 4 && !strcmp(argv[1], "--reconnect-sandbox")) {
        const int uid = atoi(argv[2]);
        if (uid < 10000 || uid > 200000) return 64;
        return reconnect_handshake(uid, argv[3]) ? 0 : 1;
    }
    if (argc == 4 && !strcmp(argv[1], "--sandbox")) {
        const int uid = atoi(argv[2]);
        if (uid < 10000 || uid > 200000) return 64;
        return handshake(1, 1, true, uid, argv[3]) ? 0 : 1;
    }
    check(handshake(1, 1, true), "model_and_cpu_commit_with_process_local_app_state");
    check(handshake(-1, 1, true), "model_rejection_keeps_rollback_result");
    check(handshake(1, -1, true), "cpu_rejection_keeps_rollback_result");
    check(handshake(1, 1, false), "model_only_needs_no_cpu_acknowledgement");
    check(reconnect_handshake(), "specialized_app_reconnects_without_inherited_descriptor");
    check(reconnect_handshake(0, nullptr, true), "invalid_ticket_is_rejected_before_the_legitimate_app_commits");
    reconnect_rejections();
    invalid_frames();
    transfer_failures();
    publication_work();
    check(gpu_token_handoff(), "gpu_token_snapshot_precedes_real_fd_and_preserves_app_request");
    gpu_token_rejections();
    const auto before = descriptor_count();
    bool stable = true;
    for (int trial = 0; trial < 30; ++trial) stable &= handshake(1, 1, true);
    check(stable && descriptor_count() == before, "thirty_startups_release_all_owned_descriptors");
    const auto reconnect_before = descriptor_count();
    bool reconnect_stable = true;
    for (int trial = 0; trial < 30; ++trial) reconnect_stable &= reconnect_handshake();
    check(reconnect_stable && descriptor_count() == reconnect_before,
        "thirty_reconnects_release_all_owned_descriptors_and_listener_cannot_be_replayed");
    check(!has_initialization_mapping(), "channel_creates_no_named_initialization_vma_in_this_probe");
    check(nativeprofile::startup::wait_transport == nullptr, "status_route_is_removed_after_scope");
    printf("initialization_channel_checks=%u failures=%u\n", checks, failures);
    return failures ? 1 : 0;
}
