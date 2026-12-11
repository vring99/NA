#include "model-protocol.h"
#include "fixture-child.hpp"
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <grp.h>
#include <sched.h>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
constexpr const char *cpu = "/sys/devices/system/cpu";
unsigned checks = 0, failures = 0;

/** Preserve every failing syscall assertion; this forked fixture never claims to be a real ART process. */
void check(bool condition, const char *name) {
    ++checks;
    if (!condition) { ++failures; std::fprintf(stderr, "FAIL %s errno=%d\n", name, errno); }
}

/** Exchange one bounded phase marker, treating interruption or EOF as failure. */
bool marker(int socket, char value, bool send) {
    char byte = value;
    ssize_t result;
    do { result = send ? write(socket, &byte, 1) : read(socket, &byte, 1); } while (result < 0 && errno == EINTR);
    return result == 1 && byte == value;
}

/** Read a complete short fixture node through ordinary caller-side openat and read operations. */
std::string bytes_at(int root, const std::string &path, int &error) {
    const int file = openat(root, path.c_str(), O_RDONLY | O_CLOEXEC);
    if (file < 0) { error = errno; return {}; }
    std::string result;
    char buffer[4096];
    ssize_t size;
    while ((size = read(file, buffer, sizeof(buffer))) > 0) result.append(buffer, static_cast<size_t>(size));
    error = size < 0 ? errno : 0;
    close(file);
    return result;
}

/** Parse Linux's actual process start ticks after the final command-name parenthesis. */
uint64_t start_ticks(pid_t pid) {
    std::ifstream input("/proc/" + std::to_string(pid) + "/stat");
    std::string line, part;
    std::getline(input, line);
    const auto end = line.rfind(')');
    if (end == std::string::npos) return 0;
    std::istringstream fields(line.substr(end + 1));
    for (unsigned field = 3; field <= 22; ++field) {
        if (!(fields >> part)) return 0;
        if (field == 22) return std::strtoull(part.c_str(), nullptr, 10);
    }
    return 0;
}

/** Add one small allowed CPU record, preserving the protocol's explicit missing and denied states. */
bool record(int control, const char *path, unsigned kind, const char *value = "") {
    na_cpu_model_record request{NA_CPU_MODEL_VERSION, kind, static_cast<uint32_t>(std::strlen(path)),
        kind == NA_CPU_MODEL_VALUE ? static_cast<uint32_t>(std::strlen(value)) : 0,
        reinterpret_cast<uintptr_t>(path),
        kind == NA_CPU_MODEL_VALUE ? reinterpret_cast<uintptr_t>(value) : 0, {0, 0}};
    return ioctl(control, NA_CPU_MODEL_ADD, &request) == 0;
}

/** Preserve native getname failures while a route exists, including calls from an unrelated process. */
void check_lookup_input_errors() {
    struct stat status{};
    struct statfs filesystem{};
    check(fstatat(AT_FDCWD, "", &status, 0) == -1 && errno == ENOENT,
          "empty fstatat path retains native ENOENT");
    check(statfs("", &filesystem) == -1 && errno == ENOENT,
          "empty statfs path retains native ENOENT");
    check(syscall(SYS_faccessat, AT_FDCWD, "", F_OK) == -1 && errno == ENOENT,
          "empty faccessat path retains native ENOENT");
    check(syscall(SYS_faccessat, AT_FDCWD, static_cast<uintptr_t>(1), F_OK) == -1 && errno == EFAULT,
          "unreadable faccessat path retains native EFAULT");
    const std::string overlong(4096, 'x');
    check(fstatat(AT_FDCWD, overlong.c_str(), &status, 0) == -1 && errno == ENAMETOOLONG,
          "overlong fstatat path retains native ENAMETOOLONG");
}

/** Exercise absolute paths, invalid lookup arguments, relative directory FDs and lifecycle rollback. */
int child_reader(int socket, int control, int tree, int source, uid_t uid, pid_t parent) {
    close(control);
    if (!nativeprofile::cpu_directory::fixture::bind_parent(parent) || setgroups(0, nullptr) ||
        setresgid(uid, uid, uid) || setresuid(uid, uid, uid)) return 20;
    int error = 0;
    const auto original = bytes_at(source, "cpu0/cpu_capacity", error);
    check(!error && original != "route-k60\n", "capture native value before binding");
    int protected_error = 0;
    const auto protected_bytes = bytes_at(source, "cpu0/cpufreq/cpuinfo_cur_freq", protected_error);
    const int original_cpu0 = openat(source, "cpu0", O_PATH | O_DIRECTORY | O_CLOEXEC);
    check(original_cpu0 >= 0 && !fchdir(source), "retain native nested directory and working directory before binding");
    check(marker(socket, 'R', true) && marker(socket, 'B', false), "receive exact-process binding");
    check_lookup_input_errors();
    check(bytes_at(AT_FDCWD, std::string(cpu) + "/cpu0/cpu_capacity", error) == "route-k60\n" && !error,
          "absolute open reads configured bytes");
    check(bytes_at(AT_FDCWD, std::string(cpu) + "/cpu255/topology/core_id", error) == "route-missing\n" && !error,
          "absolute open creates a natively missing directory and file");
    check(bytes_at(AT_FDCWD, std::string(cpu) + "/offline", error).empty() && !error,
          "configured empty file is readable");
    bytes_at(AT_FDCWD, std::string(cpu) + "/cpu0/online", error);
    check(error == EACCES, "absolute configured denial");
    bytes_at(AT_FDCWD, std::string(cpu) + "/cpu0/topology/core_siblings_list", error);
    check(error == ENOENT, "absolute configured absence");
    struct stat status{};
    check(!fstatat(AT_FDCWD, (std::string(cpu) + "/cpu255/topology/core_id").c_str(), &status, 0) &&
          status.st_size == 14, "stat traverses configured missing parents");
    check(!access((std::string(cpu) + "/cpu255/topology/core_id").c_str(), R_OK), "access uses configured path");
    struct statfs filesystem{};
    check(!statfs(cpu, &filesystem) && filesystem.f_type == 0x4e414350, "statfs reports the real routed filesystem");
    const int routed = open(cpu, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    check(routed >= 0 && bytes_at(routed, "cpu0/cpu_capacity", error) == "route-k60\n" && !error,
          "relative open from a newly routed directory");
    check(bytes_at(source, "cpu0/cpu_capacity", error) == "route-k60\n" && !error,
          "new open relative to a pre-existing native CPU descriptor");
    check(bytes_at(original_cpu0, "cpu_capacity", error) == "route-k60\n" && !error,
          "new open relative to a pre-existing native nested descriptor");
    check(bytes_at(AT_FDCWD, "cpu0/cpu_capacity", error) == "route-k60\n" && !error,
          "new open from a pre-existing native CPU working directory");
    check(!statfs((std::string(cpu) + "/..").c_str(), &filesystem) && filesystem.f_type == 0x62656572,
          "parent traversal leaves the CPU subtree normally");
    bytes_at(-9, "cpu0/cpu_capacity", error);
    check(error == EBADF, "invalid relative descriptor keeps native EBADF");
    check(!fstatfs(source, &filesystem) && filesystem.f_type == 0x62656572,
          "existing native descriptor metadata is not rewritten");
    const auto forwarded = bytes_at(AT_FDCWD, std::string(cpu) + "/cpu0/cpufreq/cpuinfo_cur_freq", error);
    check(error == protected_error && (error == EACCES || (!error && forwarded == protected_bytes)),
          "native SOURCE permission stays exact through a declared policy group");
    std::atomic<unsigned> mixed{0};
    std::vector<std::thread> readers;
    for (unsigned thread = 0; thread < 4; ++thread) readers.emplace_back([&, thread] {
        for (unsigned index = 0; index < 64; ++index) {
            int read_error = 0;
            const bool missing = ((index + thread) & 1U) != 0;
            const auto actual = bytes_at(source, missing ? "cpu255/topology/core_id" : "cpu0/cpu_capacity", read_error);
            if (read_error || actual != (missing ? "route-missing\n" : "route-k60\n")) ++mixed;
        }
    });
    for (auto &reader : readers) reader.join();
    check(mixed == 0, "256 concurrent relative opens keep distinct paths and exact bytes");
    const pid_t unbound = fork();
    if (!unbound) {
        check_lookup_input_errors();
        int child_error = 0;
        _exit(!failures && bytes_at(AT_FDCWD, std::string(cpu) + "/cpu0/cpu_capacity", child_error) == original &&
              !child_error ? 0 : 21);
    }
    nativeprofile::cpu_directory::fixture::Child owned(unbound);
    const auto unbound_result = owned.wait(3000);
    check(unbound_result.reaped && !unbound_result.timed_out && WIFEXITED(unbound_result.status) &&
          !WEXITSTATUS(unbound_result.status), "inherited child with the same UID remains outside the binding");
    check(marker(socket, 'D', true) && marker(socket, 'U', false), "receive explicit unroute");
    check(bytes_at(AT_FDCWD, std::string(cpu) + "/cpu0/cpu_capacity", error) == original && !error,
          "explicit unroute restores native absolute opens");
    check(routed >= 0 && bytes_at(routed, "cpu0/cpu_capacity", error) == "route-k60\n" && !error,
          "an existing snapshot descriptor retains its immutable generation");
    check(marker(socket, 'D', true) && marker(socket, 'K', false), "receive root transaction clear");
    check(bytes_at(AT_FDCWD, std::string(cpu) + "/cpu0/cpu_capacity", error) == original && !error,
          "clearing the root transaction revokes new path routing");
    check(marker(socket, 'D', true) && marker(socket, 'X', false), "receive controller close");
    check(bytes_at(AT_FDCWD, std::string(cpu) + "/cpu0/cpu_capacity", error) == original && !error,
          "closing the root control revokes new path routing");
    check(marker(socket, 'D', true) && marker(socket, 'B', false), "receive descriptor-lifetime binding");
    close(tree);
    check(bytes_at(AT_FDCWD, std::string(cpu) + "/cpu0/cpu_capacity", error) == original && !error,
          "closing the registered target descriptor stops routing");
    const int unrelated = open("/dev/null", O_RDONLY | O_CLOEXEC);
    check(unrelated >= 0 && dup2(unrelated, tree) == tree, "reuse the exact descriptor number with an unrelated file");
    check(bytes_at(AT_FDCWD, std::string(cpu) + "/cpu0/cpu_capacity", error) == original && !error,
          "descriptor number reuse cannot reactivate routing");
    if (unrelated >= 0 && unrelated != tree) close(unrelated);
    close(tree);
    if (routed >= 0) close(routed);
    if (original_cpu0 >= 0) close(original_cpu0);
    close(source);
    std::printf("ROUTE child_checks=%u failures=%u uid=%u real_ART=false\n", checks, failures, getuid());
    std::fflush(stdout);
    return failures ? 1 : 0;
}
}

/** Create only a detached test tree and bind an owned forked process; all changes retire on ordinary FD close. */
int main(int argc, char **argv) {
    if (argc != 3 || getuid()) return 2;
    char *end = nullptr;
    const auto parsed = std::strtoul(argv[2], &end, 10);
    if (!end || *end || parsed < 10000 || parsed > 199999) return 3;
    if (unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return 4;
    int control = open(argv[1], O_RDWR | O_CLOEXEC);
    if (control < 0) return 5;
    if (ioctl(control, NA_CPU_MODEL_BEGIN, 0) ||
        !record(control, "cpu0/cpu_capacity", NA_CPU_MODEL_VALUE, "route-k60\n") ||
        !record(control, "cpu255/topology/core_id", NA_CPU_MODEL_VALUE, "route-missing\n") ||
        !record(control, "cpufreq/policy0/scaling_min_freq", NA_CPU_MODEL_VALUE, "route-frequency\n") ||
        !record(control, "offline", NA_CPU_MODEL_VALUE) ||
        !record(control, "cpu0/online", NA_CPU_MODEL_DENIED) ||
        !record(control, "cpu0/topology/core_siblings_list", NA_CPU_MODEL_ABSENT) ||
        ioctl(control, NA_CPU_MODEL_COMMIT, 0)) return 6;
    char folder[] = "/data/local/tmp/na-route-fixture-XXXXXX";
    if (!mkdtemp(folder)) return 7;
    if (mount("na_cpu_directory", folder, "na_cpu_directory", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
              "context=u:object_r:system_file:s0,fscontext=u:object_r:tmpfs:s0")) { rmdir(folder); return 8; }
    const int tree = open(folder, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    const int source = open(cpu, O_PATH | O_DIRECTORY | O_CLOEXEC);
    na_cpu_model_source_tree source_request{NA_CPU_MODEL_VERSION, tree, source, 0};
    const int attached = ioctl(control, NA_CPU_MODEL_ATTACH_SOURCE_TREE, &source_request);
    umount2(folder, MNT_DETACH);
    rmdir(folder);
    if (attached) return 9;
    int sockets[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets)) return 10;
    const timeval timeout{10, 0};
    for (int socket : sockets) setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    const pid_t parent = getpid(), child = fork();
    if (!child) { close(sockets[0]); _exit(child_reader(sockets[1], control, tree, source, parsed, parent)); }
    close(sockets[1]);
    nativeprofile::cpu_directory::fixture::Child owned(child);
    const int space = open(("/proc/" + std::to_string(child) + "/ns/mnt").c_str(), O_RDONLY | O_CLOEXEC);
    na_cpu_model_route request{NA_CPU_MODEL_VERSION, static_cast<uint32_t>(child), static_cast<uint32_t>(parsed),
        tree, space, tree, start_ticks(child), {0, 0}};
    check(marker(sockets[0], 'R', false), "owned child reports its lowered identity");
    ++request.start_ticks;
    check(ioctl(control, NA_CPU_MODEL_ROUTE, &request) == -1 && errno == ESTALE, "stale process start ticks rejected");
    --request.start_ticks;
    ++request.uid;
    check(ioctl(control, NA_CPU_MODEL_ROUTE, &request) == -1 && errno == ESTALE, "mismatched target UID rejected");
    --request.uid;
    request.namespace_fd = tree;
    check(ioctl(control, NA_CPU_MODEL_ROUTE, &request) == -1 && errno == EINVAL, "ordinary tree cannot masquerade as nsfs");
    request.namespace_fd = space;
    check(!ioctl(control, NA_CPU_MODEL_ROUTE, &request), "bind exact owned task and tree");
    check_lookup_input_errors();
    check(marker(sockets[0], 'B', true) && marker(sockets[0], 'D', false), "collect routed syscall phase");
    check(!ioctl(control, NA_CPU_MODEL_UNROUTE, 0), "explicit unroute succeeds");
    check(marker(sockets[0], 'U', true) && marker(sockets[0], 'D', false), "collect restored syscall phase");
    check(!ioctl(control, NA_CPU_MODEL_ROUTE, &request) && !ioctl(control, NA_CPU_MODEL_CLEAR, 0),
          "clear retires the exact route while preserving independent snapshot descriptors");
    check(marker(sockets[0], 'K', true) && marker(sockets[0], 'D', false), "collect transaction-clear phase");
    check(!ioctl(control, NA_CPU_MODEL_ROUTE, &request), "rebind before root control close");
    close(control);
    control = -1;
    check(marker(sockets[0], 'X', true) && marker(sockets[0], 'D', false), "collect root-control close phase");
    control = open(argv[1], O_RDWR | O_CLOEXEC);
    check(control >= 0 && !ioctl(control, NA_CPU_MODEL_ROUTE, &request), "fresh root control can bind the same live snapshot");
    check(marker(sockets[0], 'B', true), "release descriptor-lifetime phase");
    const auto result = owned.wait(15000);
    check(result.reaped && !result.timed_out && WIFEXITED(result.status) && !WEXITSTATUS(result.status),
          "owned path reader completes all phases");
    close(sockets[0]);
    if (control >= 0) close(control);
    if (space >= 0) close(space);
    if (source >= 0) close(source);
    if (tree >= 0) close(tree);
    std::printf("ROUTE controller_checks=%u failures=%u real_ART=false abi_bits=%zu\n", checks, failures, sizeof(void *) * 8);
    return failures ? 1 : 0;
}
