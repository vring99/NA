/* SPDX-License-Identifier: GPL-2.0-only */
#include "../runtime/file-view.hpp"
#include "../cpu-directory/fixture-child.hpp"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <fstream>
#include <grp.h>
#include <poll.h>
#include <sched.h>
#include <set>
#include <sstream>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static_assert(sizeof(na_file_view_cpu_path) == 148, "CPU path ABI must match both clients");
namespace {
unsigned checks = 0, failures = 0;
const std::string root = "/sys/devices/system/cpu/";
const std::string first = "cpu0/cpufreq/scaling_cur_freq", second = "cpu4/cpufreq/scaling_cur_freq";
const std::string first_bytes = "NA_CPU_PATH_A\n", second_bytes = "NA_CPU_PATH_B\n";

struct Fd {
    int value;
    /** Own only the descriptor obtained by this fixture. */
    explicit Fd(int fd) : value(fd) {}
    /** Release every pinned source and test descriptor on ordinary returns. */
    ~Fd() { if (value >= 0) close(value); }
    Fd(const Fd &) = delete;
    Fd &operator=(const Fd &) = delete;
};

/** Record each real failure, including unknown errors, without changing the original data or outcome. */
void check(bool valid, const char *name) {
    ++checks;
    if (!valid) { ++failures; std::fprintf(stderr, "FAIL %s errno=%d\n", name, errno); }
}

/** Exchange one bounded stage marker over this fixture's own connected socket. */
bool marker(int socket, char expected, bool send_marker) {
    if (send_marker) return send(socket, &expected, 1, MSG_NOSIGNAL) == 1;
    char actual = 0;
    pollfd ready{socket, POLLIN, 0};
    return poll(&ready, 1, 5000) == 1 && read(socket, &actual, 1) == 1 && actual == expected;
}

/** Close inherited privileged descriptors before a self-created child starts lower-UID reads. */
bool close_unowned(int socket) {
    DIR *directory = opendir("/proc/self/fd");
    if (!directory) return false;
    const int own = dirfd(directory);
    for (;;) {
        errno = 0; auto *entry = readdir(directory);
        if (!entry) { const bool good = !errno; closedir(directory); return good; }
        char *end = nullptr; const long fd = std::strtol(entry->d_name, &end, 10);
        if (end && !*end && fd > 2 && fd != own && fd != socket) close(static_cast<int>(fd));
    }
}

/** Read a bounded exact literal using a normal read or pread from an already-open descriptor. */
bool bytes(int fd, std::string &value, bool positioned = false) {
    value.clear(); char data[256]; off_t position = 0;
    for (;;) {
        const auto count = positioned ? pread(fd, data, sizeof(data), position) : read(fd, data, sizeof(data));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) return false;
        if (!count) return true;
        value.append(data, static_cast<size_t>(count)); position += count;
        if (value.size() > 8192) { errno = EFBIG; return false; }
    }
}

/** Exercise the requested path through actual absolute and relative opens; the source inode must stay unchanged. */
void literal(const std::string &relative, const std::string &wanted, const struct stat &original) {
    Fd opened(open((root + relative).c_str(), O_RDONLY | O_CLOEXEC));
    std::string value; struct stat info{};
    check(opened.value >= 0 && bytes(opened.value, value) && value == wanted, "absolute CPU literal");
    check(opened.value >= 0 && !fstat(opened.value, &info) && info.st_ino == original.st_ino && info.st_dev == original.st_dev,
          "genuine source inode retained");
    Fd directory(open(root.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
    Fd relative_file(directory.value < 0 ? -1 : openat(directory.value, relative.c_str(), O_RDONLY | O_CLOEXEC));
    check(relative_file.value >= 0 && bytes(relative_file.value, value) && value == wanted, "CPU root O_PATH relative literal");
    const auto slash = relative.rfind('/');
    Fd parent(open((root + relative.substr(0, slash)).c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
    Fd leaf(parent.value < 0 ? -1 : openat(parent.value, relative.substr(slash + 1).c_str(), O_RDONLY | O_CLOEXEC));
    check(leaf.value >= 0 && bytes(leaf.value, value) && value == wanted, "symlinked cpufreq O_PATH parent retains requested CPU");
    check(leaf.value >= 0 && bytes(leaf.value, value, true) && value == wanted, "pread uses exact path literal");
    check(leaf.value >= 0 && lseek(leaf.value, 0, SEEK_SET) == 0 && bytes(leaf.value, value) && value == wanted,
          "independent cursor and seek");
}

/** Compare a mount table only for equality; the test never creates or masks a mount. */
std::string mounts() { std::ifstream input("/proc/self/mountinfo"); std::ostringstream text; text << input.rdbuf(); return text.str(); }

/** Run actual lower-UID CPU opens only in this fixture's own namespace; existing NA or detector processes are not selected. */
int child(int socket, pid_t parent) {
    if (!nativeprofile::cpu_directory::fixture::bind_parent(parent) || unshare(CLONE_NEWNS) ||
        !close_unowned(socket) || setgroups(0, nullptr) || setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534) ||
        !nativeprofile::cpu_directory::fixture::bind_parent(parent)) return 90;
    struct stat original_first{}, original_second{};
    Fd a(open((root + first).c_str(), O_RDONLY | O_CLOEXEC)), b(open((root + second).c_str(), O_RDONLY | O_CLOEXEC));
    std::string value;
    check(a.value >= 0 && b.value >= 0 && !fstat(a.value, &original_first) && !fstat(b.value, &original_second), "ordinary source opens");
    check(original_first.st_ino && original_first.st_ino == original_second.st_ino && original_first.st_dev == original_second.st_dev,
          "two CPU spellings share the real inode");
    check(a.value >= 0 && bytes(a.value, value) && value != first_bytes, "unconfigured source baseline");
    const auto before_mounts = mounts();
    const int before_seccomp = prctl(PR_GET_SECCOMP), before_nnp = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    if (!marker(socket, 'R', true) || !marker(socket, 'C', false)) return 91;
    literal(first, first_bytes, original_first);
    literal(second, second_bytes, original_second);
    Fd empty(open((root + "possible").c_str(), O_RDONLY | O_CLOEXEC));
    check(empty.value >= 0 && bytes(empty.value, value) && value.empty(), "explicit zero-byte CPU literal");
    errno = 0; Fd denied(open((root + "online").c_str(), O_RDONLY | O_CLOEXEC));
    check(denied.value < 0 && errno == EACCES, "path-specific read denial");
    Fd metadata(open((root + "online").c_str(), O_PATH | O_CLOEXEC));
    check(metadata.value >= 0, "denied read retains O_PATH metadata access");
    Fd held(open((root + first).c_str(), O_RDONLY | O_CLOEXEC));
    check(held.value >= 0 && bytes(held.value, value) && value == first_bytes, "held literal before control close");
    if (!marker(socket, 'T', true) || !marker(socket, 'U', false)) return 92;
    check(held.value >= 0 && bytes(held.value, value, true) && value == first_bytes, "open literal survives control close");
    Fd restored(open((root + first).c_str(), O_RDONLY | O_CLOEXEC));
    check(restored.value >= 0 && bytes(restored.value, value) && value != first_bytes && value != second_bytes,
          "new opens return original source after control close");
    check(!before_mounts.empty() && mounts() == before_mounts, "actual mountinfo remains identical");
    check(before_seccomp >= 0 && before_nnp >= 0 && prctl(PR_GET_SECCOMP) == before_seccomp &&
          prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == before_nnp, "seccomp and no_new_privs unchanged");
    std::printf("cpu_path_child_checks=%u failures=%u abi_bits=%zu real_cpu_opens=true\n", checks, failures, sizeof(void *) * 8);
    std::fflush(stdout);
    return failures ? 1 : 0;
}

/** Read the exact self-created target's start tick for the existing production identity binding protocol. */
uint64_t start_tick(pid_t pid) {
    std::ifstream input("/proc/" + std::to_string(pid) + "/stat"); std::string line, item;
    std::getline(input, line); const auto end = line.rfind(')');
    if (end == std::string::npos) return 0;
    std::istringstream fields(line.substr(end + 2));
    for (unsigned index = 0; index < 20; ++index) if (!(fields >> item)) return 0;
    char *tail = nullptr; errno = 0; const auto value = std::strtoull(item.c_str(), &tail, 10);
    return !errno && tail && !*tail ? value : 0;
}
}

/** Validate the actual scoped CPU file path extension; this test is not a complete-directory or Duck acceptance gate. */
int main(int argc, char **argv) {
    if (argc != 2 || getuid() != 0) return 2;
    int channel[2]; if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, channel)) return 3;
    const pid_t parent = getpid(), spawned = fork();
    if (spawned < 0) { close(channel[0]); close(channel[1]); return 4; }
    if (!spawned) { close(channel[0]); const int result = child(channel[1], parent); close(channel[1]); _exit(result); }
    close(channel[1]); Fd communication(channel[0]);
    nativeprofile::cpu_directory::fixture::Child owned(spawned);
    if (!marker(communication.value, 'R', false)) return 5;
    const auto ticks = start_tick(spawned);
    Fd a(open((root + first).c_str(), O_RDONLY | O_CLOEXEC)), b(open((root + second).c_str(), O_RDONLY | O_CLOEXEC));
    Fd empty(open((root + "possible").c_str(), O_PATH | O_CLOEXEC)), denied(open((root + "online").c_str(), O_PATH | O_CLOEXEC));
    if (!ticks || a.value < 0 || b.value < 0 || empty.value < 0 || denied.value < 0) return 6;
    {
        nativeprofile::file_view::Session legacy;
        check(legacy.bind(spawned, 65534, ticks, argv[1]), "legacy target binding");
        check(legacy.add_bytes(a.value, first_bytes), "legacy first inode registration");
        check(!legacy.add_bytes(b.value, second_bytes) && errno == EEXIST, "legacy shared-inode limitation reproduced");
    }
    nativeprofile::file_view::Session candidate;
    if (!candidate.bind(spawned, 65534, ticks, argv[1]) || !candidate.supports_cpu_path_reads()) return 7;
    check(candidate.add_cpu_bytes(a.value, first, first_bytes), "first requested CPU path registration");
    check(candidate.add_cpu_bytes(b.value, second, second_bytes), "second alias receives distinct bytes");
    check(candidate.add_cpu_bytes(empty.value, "possible", ""), "zero-byte CPU value registration");
    check(candidate.add_cpu_path(denied.value, -1, "online", true), "requested CPU read-denial registration");
    check(!candidate.add_cpu_bytes(a.value, "cpu0/../online", "invalid") && errno == EINVAL, "noncanonical control path rejected");
    if (failures || !candidate.commit()) return 8;
    if (!marker(communication.value, 'C', true) || !marker(communication.value, 'T', false)) return 9;
    check(candidate.healthy(), "real backend reports no lost or failed opens");
    candidate.reset();
    if (!marker(communication.value, 'U', true)) return 10;
    const auto result = owned.wait(10000);
    check(result.reaped && !result.error && !result.timed_out && WIFEXITED(result.status) && WEXITSTATUS(result.status) == 0,
          "self-created reader completed and was reaped");
    std::printf("cpu_path_parent_checks=%u failures=%u kernel_mount_added=false complete_directory_backend=false\n", checks, failures);
    return failures ? 1 : 0;
}
