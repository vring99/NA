#include "client.hpp"
#include "../json.hpp"
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace {
using Json = nlohmann::ordered_json;

/** Keep controller descriptors scoped to this one bounded fixture invocation. */
struct Descriptor {
    int value;
    /** Adopt one newly opened controller descriptor. */
    explicit Descriptor(int number = -1) : value(number) {}
    /** Close only this controller's adopted descriptor. */
    ~Descriptor() { if (value >= 0) close(value); }
    Descriptor(const Descriptor &) = delete;
    Descriptor &operator=(const Descriptor &) = delete;
};

/** Bound every report frame and retain raw JSON; malformed, missing and timed-out frames fail the test. */
bool receive(int socket, Json &frame) {
    std::string raw;
    char byte;
    while (raw.size() < 32768) {
        ssize_t count;
        do { count = read(socket, &byte, 1); } while (count < 0 && errno == EINTR);
        if (count != 1) return false;
        if (byte == '\n') {
            try { frame = Json::parse(raw); } catch (...) { return false; }
            std::printf("ART_ROUTE_REPORT=%s\n", raw.c_str());
            std::fflush(stdout);
            return frame.is_object();
        }
        raw += byte;
    }
    return false;
}

/** Send a phase acknowledgement only after the corresponding normal ioctl completed successfully. */
bool acknowledge(int socket, char phase) {
    return send(socket, &phase, 1, MSG_NOSIGNAL) == 1;
}
}

/** Supply an honest detached tree and bind only the ordinary and isolated ART processes reporting through the owned APK. */
int main(int argc, char **argv) {
    if (argc != 3 || getuid() || std::strlen(argv[2]) != 12) return 2;
    for (const char *part = argv[2]; *part; ++part)
        if (!(*part >= '0' && *part <= '9') && !(*part >= 'a' && *part <= 'f')) return 3;
    nativeprofile::cpu_directory::Snapshot snapshot;
    const std::vector<nativeprofile::cpu_directory::Record> records{
        {"cpu0/cpu_capacity", "route-k60\n", NA_CPU_MODEL_VALUE},
        {"cpu255/topology/core_id", "route-missing\n", NA_CPU_MODEL_VALUE},
        {"cpufreq/policy0/scaling_min_freq", "route-frequency\n", NA_CPU_MODEL_VALUE},
        {"offline", "", NA_CPU_MODEL_VALUE}, {"cpu0/online", "", NA_CPU_MODEL_DENIED},
        {"cpu0/topology/core_siblings_list", "", NA_CPU_MODEL_ABSENT}};
    if (!snapshot.prepare(argv[1], records)) {
        std::fprintf(stderr, "ART_DETACHED_PREPARE errno=%d\n", errno);
        return 7;
    }
    const int tree = snapshot.descriptor();
    Descriptor socket(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (socket.value < 0) return 11;
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const std::string name = "na.sysfs.route." + std::string(argv[2]);
    std::memcpy(address.sun_path + 1, name.data(), name.size());
    if (connect(socket.value, reinterpret_cast<sockaddr *>(&address),
                offsetof(sockaddr_un, sun_path) + name.size() + 1)) return 12;
    const timeval timeout{15, 0};
    setsockopt(socket.value, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    ucred peer{};
    socklen_t peer_length = sizeof(peer);
    if (getsockopt(socket.value, SOL_SOCKET, SO_PEERCRED, &peer, &peer_length)) return 13;
    char control_bytes[CMSG_SPACE(sizeof(int))]{}, marker = 1;
    iovec vector{&marker, 1};
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1;
    message.msg_control = control_bytes;
    message.msg_controllen = sizeof(control_bytes);
    auto header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(header), &tree, sizeof(tree));
    if (sendmsg(socket.value, &message, MSG_NOSIGNAL) != 1) return 14;
    unsigned failures = 0;
    for (const char *process : {"ordinary", "isolated"}) {
        Json frame;
        if (!receive(socket.value, frame) || frame.value("process", "") != process ||
            frame.value("stage", "") != "ready" || !frame.contains("result")) return 15;
        const auto &identity = frame["result"];
        if (!identity.value("baseline_ready", false) || !identity.value("real_ART", false)) return 16;
        na_cpu_model_route request{};
        try {
            request = {NA_CPU_MODEL_VERSION, identity.at("pid").get<uint32_t>(), identity.at("uid").get<uint32_t>(),
                identity.at("tree_fd").get<int32_t>(), -1, tree, identity.at("start_ticks").get<uint64_t>(), {0, 0}};
        } catch (...) { return 17; }
        if (std::string(process) == "ordinary" &&
            (request.pid != static_cast<unsigned>(peer.pid) || request.uid != peer.uid)) return 18;
        Descriptor space(open(("/proc/" + std::to_string(request.pid) + "/ns/mnt").c_str(), O_RDONLY | O_CLOEXEC));
        request.namespace_fd = space.value;
        if (!snapshot.bind(request.pid, request.uid, request.start_ticks, request.target_root_fd, space.value)) {
            std::fprintf(stderr, "ART_ROUTE_BIND process=%s errno=%d\n", process, errno);
            return 19;
        }
        if (!acknowledge(socket.value, 'B') || !receive(socket.value, frame) ||
            frame.value("process", "") != process || frame.value("stage", "") != "routed" ||
            !frame.contains("result") || !frame["result"].contains("failures")) return 20;
        failures += frame["result"]["failures"].get<unsigned>();
        if (!snapshot.unbind() || !acknowledge(socket.value, 'U')) return 21;
        if (!receive(socket.value, frame) || frame.value("process", "") != process ||
            frame.value("stage", "") != "revoked" || !frame.contains("result") ||
            !frame["result"].contains("failures")) return 22;
        failures += frame["result"]["failures"].get<unsigned>();
    }
    std::printf("ART_ROUTE failures=%u production_integrated=false duck_acceptance=false\n", failures);
    return failures ? 1 : 0;
}
