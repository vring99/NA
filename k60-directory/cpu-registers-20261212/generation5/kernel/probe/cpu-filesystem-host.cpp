#include "runtime/cpu-filesystem.hpp"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>

namespace {
int checks = 0, failures = 0;
/** Retain every failed protocol contract in the result. */
void check(bool ok, const char *name) {
    ++checks;
    if (!ok) { ++failures; std::fprintf(stderr, "FAIL %s\n", name); }
}
/** Encode a real FUSE request packet for the production dispatcher. */
std::vector<char> packet(uint32_t operation, uint64_t node, const void *body = nullptr, size_t size = 0, uint32_t uid = 10094) {
    std::vector<char> result(sizeof(fuse_in_header) + size);
    fuse_in_header header{}; header.len = result.size(); header.opcode = operation; header.unique = checks + 1;
    header.nodeid = node; header.uid = uid; header.gid = uid;
    std::memcpy(result.data(), &header, sizeof(header));
    if (size) std::memcpy(result.data() + sizeof(header), body, size);
    return result;
}
/** Decode a reply header without alignment assumptions. */
int status(const std::vector<char> &reply) {
    if (reply.size() < sizeof(fuse_out_header)) return -EPROTO;
    fuse_out_header header{}; std::memcpy(&header, reply.data(), sizeof(header)); return header.error;
}
/** Decode a successful typed response. */
template<class T> T body(const std::vector<char> &reply) {
    T value{};
    if (status(reply) == 0 && reply.size() >= sizeof(fuse_out_header) + sizeof(T))
        std::memcpy(&value, reply.data() + sizeof(fuse_out_header), sizeof(T));
    return value;
}
/** Resolve only normal path components through actual LOOKUP requests. */
uint64_t lookup(nativeprofile::cpu_filesystem::Server &server, const std::string &path) {
    uint64_t current = FUSE_ROOT_ID; size_t begin = 0;
    while (begin < path.size()) {
        const auto end = path.find('/', begin);
        const auto name = path.substr(begin, end == std::string::npos ? end : end - begin);
        const auto reply = server.dispatch(packet(FUSE_LOOKUP, current, name.c_str(), name.size() + 1));
        if (status(reply)) return 0;
        current = body<fuse_entry_out>(reply).nodeid;
        if (end == std::string::npos) break;
        begin = end + 1;
    }
    return current;
}
/** Open a path using the same request sequence as a mounted client. */
uint64_t open_file(nativeprofile::cpu_filesystem::Server &server, uint64_t node, uint32_t flags = O_RDONLY) {
    fuse_open_in request{}; request.flags = flags;
    const auto reply = server.dispatch(packet(FUSE_OPEN, node, &request, sizeof(request)));
    return status(reply) ? 0 : body<fuse_open_out>(reply).fh;
}
/** Read one range through a retained virtual-filesystem handle. */
std::string read_file(nativeprofile::cpu_filesystem::Server &server, uint64_t node, uint64_t handle, uint64_t offset = 0, uint32_t size = 8192) {
    fuse_read_in request{}; request.fh = handle; request.offset = offset; request.size = size;
    const auto reply = server.dispatch(packet(FUSE_READ, node, &request, sizeof(request)));
    return status(reply) ? "<error>" : std::string(reply.data() + sizeof(fuse_out_header), reply.size() - sizeof(fuse_out_header));
}
/** Release the exact handle acquired by OPEN. */
void release(nativeprofile::cpu_filesystem::Server &server, uint64_t node, uint64_t handle) {
    fuse_release_in request{}; request.fh = handle;
    check(status(server.dispatch(packet(FUSE_RELEASE, node, &request, sizeof(request)))) == 0, "file handle release succeeds");
}
/** Write only a test-owned lower fixture, never the host CPU tree. */
void write_file(const std::string &path, const std::string &value) {
    std::ofstream output(path); output << value; output.close();
    if (!output) std::abort();
}

/** Drive the real service loop with owned socket pairs and a pipe standing in for the owner's pidfd. */
struct LifecycleSession {
    int connection = -1, lifecycle = -1, owner = -1;
    pid_t child = -1;
    /** Start an isolated service without mounting a filesystem or changing application state. */
    LifecycleSession(int original, const nativeprofile::Profile &profile) {
        int transport[2], state[2], alive[2];
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, transport) ||
            socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, state) || pipe(alive)) std::abort();
        child = fork();
        if (child < 0) std::abort();
        if (!child) {
            close(transport[0]); close(state[0]); close(alive[1]);
            nativeprofile::cpu_filesystem::Server server(original, profile, 10094);
            _exit(server.run(transport[1], alive[0], state[1]));
        }
        close(transport[1]); close(state[1]); close(alive[0]);
        connection = transport[0]; lifecycle = state[0]; owner = alive[1];
    }
    /** Close only fixture-owned descriptors and reap only this fixture's service child. */
    ~LifecycleSession() {
        if (connection >= 0) close(connection);
        if (lifecycle >= 0) close(lifecycle);
        if (owner >= 0) close(owner);
        if (child > 0 && waitpid(child, nullptr, WNOHANG) == 0) {
            kill(child, SIGTERM);
            while (waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
        }
    }
    /** Deliver one lifecycle notification without allowing a failed child to signal the test process. */
    bool notify(char token) { return send(lifecycle, &token, 1, MSG_NOSIGNAL) == 1; }
    /** Queue one normal FUSE request using the production packet layout. */
    bool request(const std::vector<char> &bytes) {
        return send(connection, bytes.data(), bytes.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(bytes.size());
    }
    /** Await one response under a fixed deadline rather than hanging when the old protocol exits. */
    std::vector<char> response(int milliseconds = 500) {
        pollfd ready{connection, POLLIN, 0};
        if (poll(&ready, 1, milliseconds) != 1 || !(ready.revents & POLLIN)) return {};
        std::vector<char> bytes(8192);
        const auto count = recv(connection, bytes.data(), bytes.size(), 0);
        if (count <= 0) return {};
        bytes.resize(static_cast<size_t>(count)); return bytes;
    }
    /** Require service shutdown after owner loss, cancellation or invalid notifications. */
    bool stopped() {
        for (unsigned attempt = 0; attempt < 500; ++attempt) {
            int result = 0;
            const auto observed = waitpid(child, &result, WNOHANG);
            if (observed == child) { child = -1; return WIFEXITED(result) && WEXITSTATUS(result) == 0; }
            if (observed < 0 && errno != EINTR) return false;
            usleep(1000);
        }
        return false;
    }
};

/** Verify mount activation and acceptance separately through the actual service loop. */
void lifecycle_contracts(int original, const nativeprofile::Profile &profile) {
    fuse_init_in init{}; init.major = 7; init.minor = 35;
    const auto initialize = packet(FUSE_INIT, 0, &init, sizeof(init), 0);
    {
        LifecycleSession session(original, profile);
        check(session.request(initialize), "queue the first kernel request before mount notification");
        pollfd premature{session.connection, POLLIN, 0};
        check(poll(&premature, 1, 20) == 0, "lifecycle service waits for mount activation instead of polling an unattached connection");
        check(session.notify('M'), "mount activation uses the existing private lifecycle channel");
        const auto initialized = session.response();
        check(status(initialized) == 0 && body<fuse_init_out>(initialized).major == 7,
              "mount notification immediately releases normal FUSE initialization");
        check(session.request(packet(FUSE_STATFS, FUSE_ROOT_ID)) && status(session.response()) == 0,
              "real filesystem queries complete after activation and before acceptance");
        close(session.lifecycle); session.lifecycle = -1;
        check(session.stopped(), "unaccepted service exits when its owning worker disappears");
    }
    {
        LifecycleSession session(original, profile);
        check(session.notify('M') && session.request(initialize) && status(session.response()) == 0,
              "a second service independently completes activation");
        check(session.notify('A'), "acceptance remains a separate application-readback notification");
        close(session.lifecycle); session.lifecycle = -1;
        check(session.request(packet(FUSE_STATFS, FUSE_ROOT_ID)) && status(session.response()) == 0,
              "accepted service survives its worker closing the lifecycle channel");
        close(session.owner); session.owner = -1;
        check(session.stopped(), "accepted service still exits when its exact owner disappears");
    }
    for (const char invalid : {'A', 'X'}) {
        LifecycleSession session(original, profile);
        check(session.notify(invalid), "send one invalid pre-mount lifecycle token");
        check(session.stopped(), "premature acceptance and unknown startup tokens cannot start a service");
    }
    {
        LifecycleSession session(original, profile);
        close(session.owner); session.owner = -1;
        check(session.stopped(), "owner exit before mount activation cannot leak a waiting service");
    }
}
}

/** Exercise the real read-only server against an ordinary temporary directory without mounting anything. */
int main() {
#if defined(__ANDROID__)
    char temporary[] = "/data/local/tmp/na-cpu-fs-host-XXXXXX";
#else
    char temporary[] = "/tmp/na-cpu-fs-host-XXXXXX";
#endif
    const char *created = mkdtemp(temporary);
    if (!created) return 2;
    const std::string root = created;
    mkdir((root + "/cpu0").c_str(), 0755); mkdir((root + "/cpu0/topology").c_str(), 0755);
    mkdir((root + "/cpufreq").c_str(), 0755); mkdir((root + "/cpufreq/policy6").c_str(), 0755);
    write_file(root + "/online", "original\n"); write_file(root + "/untouched", "first\n");
    write_file(root + "/cpu0/topology/cluster_id", "0\n");
    if (symlink("online", (root + "/alias").c_str())) return 4;
    const int original = open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (original < 0) return 3;
    nativeprofile::Profile profile;
    profile.cpu_sysfs = {{"online", "0-7\n", true}, {"cpu0/online", "1\n", true},
        {"cpu0/cpufreq/scaling_governor", "", false},
        {"cpu6/cpufreq/cpuinfo_max_freq", "2151000\n", true},
        {"cpu7/cpufreq/cpuinfo_max_freq", "2500000\n", true},
        {"cpufreq/policy1/cpuinfo_max_freq", "2151000\n", true}};
    profile.cpu_sysfs_missing.insert("cpu0/topology/cluster_id");
    {
        nativeprofile::cpu_filesystem::Server server(original, profile, 10094);
        fuse_init_in init{}; init.major = 7; init.minor = 39;
        auto response = server.dispatch(packet(FUSE_INIT, 0, &init, sizeof(init), 0));
        check(status(response) == 0 && body<fuse_init_out>(response).minor == 35, "bounded normal FUSE protocol negotiation");
        init.flags = FUSE_ASYNC_READ | FUSE_PARALLEL_DIROPS | FUSE_POSIX_LOCKS;
        response = server.dispatch(packet(FUSE_INIT, 0, &init, sizeof(init), 0));
        check(body<fuse_init_out>(response).flags == (FUSE_ASYNC_READ | FUSE_PARALLEL_DIROPS),
              "negotiate only offered independent read and parallel directory capabilities");
        init.flags = 0;
        response = server.dispatch(packet(FUSE_INIT, 0, &init, sizeof(init), 0));
        check(body<fuse_init_out>(response).flags == 0, "never invent unoffered kernel capabilities");
        init.minor = 24; init.flags = FUSE_ASYNC_READ | FUSE_PARALLEL_DIROPS;
        response = server.dispatch(packet(FUSE_INIT, 0, &init, sizeof(init), 0));
        check(body<fuse_init_out>(response).flags == FUSE_ASYNC_READ,
              "old protocol keeps async reads without unsupported parallel directory operations");
        init.minor = 5;
        response = server.dispatch(packet(FUSE_INIT, 0, &init, sizeof(init), 0));
        check(body<fuse_init_out>(response).flags == 0, "legacy INIT does not acquire newer capability bits");
        init.minor = 39; init.flags = FUSE_ASYNC_READ | FUSE_PARALLEL_DIROPS;
        response = server.dispatch(packet(FUSE_INIT, 0, &init, sizeof(init), 0));
        check(server.dispatch(std::vector<char>(3)).empty(), "incomplete headers are not dereferenced");
        auto invalid = packet(FUSE_GETATTR, 1); invalid.push_back(0);
        check(status(server.dispatch(invalid)) == -EPROTO, "packet length mismatch is rejected");
        check(status(server.dispatch(packet(FUSE_GETATTR, 1, nullptr, 0, 10095))) == -EACCES, "a different UID cannot use the view");
        const auto online = lookup(server, "online");
        check(online > FUSE_ROOT_ID, "literal is available through LOOKUP");
        const char online_name[] = "online";
        response = server.dispatch(packet(FUSE_LOOKUP, 1, online_name, sizeof(online_name)));
        const auto literal_entry = body<fuse_entry_out>(response);
        check(literal_entry.entry_valid == 1 && literal_entry.attr_valid == 1,
              "immutable literal lookup and metadata can be reused by the kernel for one second");
        check(literal_entry.attr.uid == 10094 && (literal_entry.attr.mode & 0777) == 0400,
              "kernel-cached literal permissions remain private to the target UID");
        response = server.dispatch(packet(FUSE_GETATTR, 1));
        const auto root_attr = body<fuse_attr_out>(response).attr;
        check(root_attr.uid == 10094 && (root_attr.mode & 0777) == 0700,
              "cached directory traversal is restricted to the target UID");
        response = server.dispatch(packet(FUSE_GETATTR, online));
        check(body<fuse_attr_out>(response).attr_valid == 1,
              "immutable literal getattr retains its bounded kernel cache lifetime");
        fuse_open_in literal_open{};
        response = server.dispatch(packet(FUSE_OPEN, online, &literal_open, sizeof(literal_open)));
        const auto literal_response = body<fuse_open_out>(response);
        check((literal_response.open_flags & FOPEN_KEEP_CACHE) && !(literal_response.open_flags & FOPEN_DIRECT_IO),
              "immutable literal data can use the ordinary kernel page cache");
        check(literal_response.open_flags & FOPEN_NOFLUSH, "immutable read-only literals need no flush request on protocol 7.35");
        release(server, online, literal_response.fh);
        const auto handle = open_file(server, online);
        check(handle != 0, "literal OPEN succeeds");
        check(read_file(server, online, handle) == "0-7\n", "literal bytes are exact");
        check(read_file(server, online, handle, 2, 1) == "7", "range reads retain ordinary offsets");
        check(read_file(server, online, handle, 999).empty(), "range past EOF is empty");
        fuse_open_in write{}; write.flags = O_WRONLY;
        check(status(server.dispatch(packet(FUSE_OPEN, online, &write, sizeof(write)))) == -EROFS, "writes are rejected by the server");
        check(status(server.dispatch(packet(FUSE_SETATTR, online))) == -EROFS, "attribute mutation is read-only");
        const auto denied = lookup(server, "cpu0/cpufreq/scaling_governor");
        check(denied != 0 && open_file(server, denied) == 0, "read denial is a present file, not absence");
        response = server.dispatch(packet(FUSE_GETATTR, denied));
        check((body<fuse_attr_out>(response).attr.mode & 0777) == 0, "read-denied metadata has no read mode");
        check(lookup(server, "cpu0/topology/cluster_id") == 0, "explicit absence overrides a real lower entry");
        check(lookup(server, "cpufreq/policy6") == 0, "unconfigured numbered frequency groups stay excluded");
        const auto six = lookup(server, "cpu6/cpufreq/cpuinfo_max_freq");
        const auto seven = lookup(server, "cpu7/cpufreq/cpuinfo_max_freq");
        const auto six_handle = open_file(server, six), seven_handle = open_file(server, seven);
        check(six && seven && six != seven, "separate CPU paths have independent virtual identities");
        check(read_file(server, six, six_handle) == "2151000\n" && read_file(server, seven, seven_handle) == "2500000\n", "different CPU reference values cannot overwrite one another");
        const auto policy = lookup(server, "cpufreq/policy1/cpuinfo_max_freq");
        const auto policy_handle = open_file(server, policy);
        check(policy && read_file(server, policy, policy_handle) == "2151000\n", "configured paths absent in the lower tree are real files in the new filesystem");
        const auto untouched = lookup(server, "untouched");
        const char source_name[] = "untouched";
        response = server.dispatch(packet(FUSE_LOOKUP, 1, source_name, sizeof(source_name)));
        const auto source_entry = body<fuse_entry_out>(response);
        check(!source_entry.entry_valid && !source_entry.attr_valid, "live source names and metadata are not cached");
        response = server.dispatch(packet(FUSE_GETATTR, untouched));
        check(!body<fuse_attr_out>(response).attr_valid, "live source getattr remains fresh");
        response = server.dispatch(packet(FUSE_OPEN, untouched, &literal_open, sizeof(literal_open)));
        const auto source_open = body<fuse_open_out>(response);
        check((source_open.open_flags & FOPEN_DIRECT_IO) && !(source_open.open_flags & FOPEN_KEEP_CACHE),
              "live source reads keep their direct-IO and access-recheck contract");
        release(server, untouched, source_open.fh);
        const auto untouched_handle = open_file(server, untouched);
        check(read_file(server, untouched, untouched_handle) == "first\n", "unconfigured source bytes are forwarded");
        write_file(root + "/untouched", "second\n");
        check(read_file(server, untouched, untouched_handle) == "second\n", "source reads remain live instead of a copied snapshot");
        unlink((root + "/untouched").c_str());
        check(read_file(server, untouched, untouched_handle) == "second\n", "an opened source survives pathname removal");
        const auto alias = lookup(server, "alias");
        response = server.dispatch(packet(FUSE_READLINK, alias));
        check(status(response) == 0 && std::string(response.data() + sizeof(fuse_out_header), response.size() - sizeof(fuse_out_header)) == "online", "original symlink bytes are retained");
        const char traversal[] = "../online";
        check(status(server.dispatch(packet(FUSE_LOOKUP, 1, traversal, sizeof(traversal)))) == -EINVAL, "lookup components cannot traverse outside the source");
        fuse_open_in directory{};
        response = server.dispatch(packet(FUSE_OPENDIR, FUSE_ROOT_ID, &directory, sizeof(directory)));
        const auto directory_handle = body<fuse_open_out>(response).fh;
        check(status(response) == 0 && directory_handle, "union directory OPEN succeeds");
        fuse_read_in read_directory{}; read_directory.fh = directory_handle; read_directory.size = 8192;
        response = server.dispatch(packet(FUSE_READDIR, 1, &read_directory, sizeof(read_directory)));
        std::set<std::string> names;
        for (size_t offset = sizeof(fuse_out_header); offset < response.size();) {
            fuse_dirent entry{}; std::memcpy(&entry, response.data() + offset, FUSE_NAME_OFFSET);
            names.emplace(response.data() + offset + FUSE_NAME_OFFSET, entry.namelen);
            offset += FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET + entry.namelen);
        }
        check(status(response) == 0 && names.count("cpu6") && names.count("cpu7") && names.count("cpufreq") && names.count("alias"), "directory listings include configured and original entries");
        fuse_getxattr_in xattr{};
        const char xattr_name[] = "security.selinux";
        std::vector<char> xattr_body(sizeof(xattr) + sizeof(xattr_name));
        std::memcpy(xattr_body.data(), &xattr, sizeof(xattr)); std::memcpy(xattr_body.data() + sizeof(xattr), xattr_name, sizeof(xattr_name));
        response = server.dispatch(packet(FUSE_GETXATTR, online, xattr_body.data(), xattr_body.size()));
        check(status(response) == 0 && body<fuse_getxattr_out>(response).size > 1, "literal label query follows the normal xattr protocol");
        release(server, online, handle); release(server, six, six_handle); release(server, seven, seven_handle);
        release(server, policy, policy_handle); release(server, untouched, untouched_handle);
        check(read_file(server, online, handle) == "<error>", "released handles cannot be reused");
        bool source_read_allowed = false;
        write_file(root + "/guarded", "ordinary-source\n");
        nativeprofile::cpu_filesystem::Server guarded(original, profile, 10094,
            [&](const std::string &path, nativeprofile::cpu_filesystem::SourceOperation operation) {
                if (path == "guarded" && operation == nativeprofile::cpu_filesystem::SourceOperation::read && !source_read_allowed) {
                    errno = EACCES; return false;
                }
                return true;
            });
        const auto protected_node = lookup(guarded, "guarded");
        check(protected_node && open_file(guarded, protected_node) == 0, "lower source access denial is preserved");
        source_read_allowed = true;
        const auto protected_handle = open_file(guarded, protected_node);
        check(protected_handle && read_file(guarded, protected_node, protected_handle) == "ordinary-source\n", "authorized lower source is forwarded");
        source_read_allowed = false;
        check(read_file(guarded, protected_node, protected_handle) == "<error>", "later source access revocation also blocks retained-handle reads");
        release(guarded, protected_node, protected_handle);
        unlink((root + "/guarded").c_str());
        nativeprofile::cpu_filesystem::Server legacy(original, profile, 10094);
        fuse_init_in legacy_init{}; legacy_init.major = 7; legacy_init.minor = 31;
        response = legacy.dispatch(packet(FUSE_INIT, 0, &legacy_init, 4 * sizeof(uint32_t), 0));
        check(status(response) == 0 && body<fuse_init_out>(response).minor == 31, "short legacy INIT request remains supported");
        const auto legacy_node = lookup(legacy, "online");
        response = legacy.dispatch(packet(FUSE_OPEN, legacy_node, &literal_open, sizeof(literal_open)));
        const auto legacy_file = body<fuse_open_out>(response);
        check(status(response) == 0 && !(legacy_file.open_flags & FOPEN_NOFLUSH), "older kernels are never given an unsupported no-flush hint");
        release(legacy, legacy_node, legacy_file.fh);
    }
    lifecycle_contracts(original, profile);
    close(original);
    unlink((root + "/online").c_str()); unlink((root + "/alias").c_str());
    unlink((root + "/cpu0/topology/cluster_id").c_str());
    rmdir((root + "/cpu0/topology").c_str()); rmdir((root + "/cpu0").c_str());
    rmdir((root + "/cpufreq/policy6").c_str()); rmdir((root + "/cpufreq").c_str()); rmdir(root.c_str());
    if (failures) return 1;
    std::printf("PASS %d CPU filesystem protocol contracts\n", checks);
    return 0;
}
