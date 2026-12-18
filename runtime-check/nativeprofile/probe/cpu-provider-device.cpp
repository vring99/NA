#include "../cpu_provider.hpp"
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

static_assert(sizeof(na_cpu_publish) == 32 && sizeof(na_cpu_ack) == 48, "provider wire layout");
namespace {
int failures;
std::string test_module = "na_cpu_provider", test_prefix = NA_CPU_DATA_PREFIX;
std::map<unsigned, std::string> paths;

/** Keep test reporting independent of private profiles and collected device identifiers. */
void check(bool condition, const char *name) {
    printf("%s: %s errno=%d\n", condition ? "PASS" : "FAIL", name, errno);
    if (!condition) ++failures;
}

/** Drop all Unix credentials for protocol tests; this is not an Android app SELinux transition. */
bool drop(unsigned uid) {
    return !setgroups(0, nullptr) && !setresgid(uid, uid, uid) && !setresuid(uid, uid, uid);
}

/** Hold a disposable owner; arrange automatic termination if the test runner exits unexpectedly. */
pid_t owner(unsigned uid) {
    int ready[2];
    if (pipe(ready)) return -1;
    const pid_t parent = getpid(), child = fork();
    if (!child) {
        close(ready[0]);
        if (!drop(uid) || prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent || write(ready[1], "1", 1) != 1) _exit(2);
        close(ready[1]);
        for (;;) pause();
    }
    close(ready[1]);
    char byte = 0;
    const bool ok = child > 0 && read(ready[0], &byte, 1) == 1 && byte == '1';
    close(ready[0]);
    return ok ? child : -1;
}

/** Terminate only the test-created child and consume its exit status. */
void stop_owner(pid_t child) {
    if (child > 0) { kill(child, SIGTERM); while (waitpid(child, nullptr, 0) < 0 && errno == EINTR) {} }
}

/** Wait for normal procfs removal after owner exit without causing another publication. */
bool wait_removed(const std::string &node, unsigned milliseconds = 2500) {
    struct stat metadata{};
    for (unsigned elapsed = 0; elapsed <= milliseconds; elapsed += 20) {
        if (stat(node.c_str(), &metadata) < 0 && errno == ENOENT) return true;
        usleep(20000);
    }
    return false;
}

/** Read field 22 from the owner's proc stat, accepting command names containing spaces or parentheses. */
uint64_t process_ticks(pid_t pid) {
    char file[64], line[4096];
    snprintf(file, sizeof(file), "/proc/%d/stat", pid);
    FILE *input = fopen(file, "re");
    if (!input) return 0;
    const bool read = fgets(line, sizeof(line), input) != nullptr;
    fclose(input);
    char *cursor = read ? strrchr(line, ')') : nullptr;
    if (!cursor) return 0;
    ++cursor;
    for (int field = 3; field <= 22; ++field) {
        while (*cursor == ' ') ++cursor;
        if (!*cursor) return 0;
        if (field == 22) {
            char *end = nullptr;
            errno = 0;
            const auto ticks = strtoull(cursor, &end, 10);
            return !errno && end != cursor && (*end == ' ' || *end == '\n') ? ticks : 0;
        }
        while (*cursor && *cursor != ' ') ++cursor;
    }
    return 0;
}

/** Assemble a request bound to the current /proc creation tick, never a placeholder PID identity. */
std::string packet(pid_t pid, unsigned uid, const std::string &bytes) {
    const na_cpu_publish header{NA_CPU_MAGIC, NA_CPU_VERSION, uid, static_cast<unsigned>(bytes.size()),
                                static_cast<unsigned>(pid), 0, process_ticks(pid)};
    return std::string(reinterpret_cast<const char *>(&header), sizeof(header)) + bytes;
}

/** Publish through the discovered control; monotonic receipt IDs are independent of reusable live slots. */
unsigned publish(pid_t pid, unsigned uid, const std::string &bytes) {
    const auto control = nativeprofile::cpu_provider_control_path(test_module);
    const int fd = control.empty() ? -1 : open(control.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0) return 0;
    const auto request = packet(pid, uid, bytes);
    na_cpu_ack reply{};
    const bool ok = write(fd, request.data(), request.size()) == static_cast<ssize_t>(request.size()) &&
        read(fd, &reply, sizeof(reply)) == sizeof(reply) && reply.magic == NA_CPU_MAGIC &&
        reply.version == NA_CPU_VERSION && reply.uid == uid && reply.id > 0 &&
        nativeprofile::valid_cpu_node_name(reply.name, sizeof(reply.name));
    const int error = errno;
    close(fd); errno = error;
    if (ok) paths[reply.id] = "/proc/" + test_prefix + std::string(reply.name, sizeof(reply.name));
    return ok ? reply.id : 0;
}

/** Resolve only receipt names, deliberately avoiding any formula based on the sequential ID. */
std::string path(unsigned id) {
    const auto entry = paths.find(id);
    return entry == paths.end() ? "" : entry->second;
}

/** Read a complete bounded proc stream, including fstat size zero. */
std::string read_node(unsigned id) {
    const int fd = open(path(id).c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    std::string bytes; char buffer[4096]; ssize_t count;
    while ((count = read(fd, buffer, sizeof(buffer))) > 0 && bytes.size() <= NA_CPU_MAX_BYTES) bytes.append(buffer, count);
    close(fd);
    return count == 0 && bytes.size() <= NA_CPU_MAX_BYTES ? bytes : std::string();
}

/** Require malformed payloads to fail before consuming a provider slot. */
void bad_payloads(pid_t pid, unsigned uid) {
    check(!publish(pid, uid, "x") && errno == EINVAL, "short payload rejected");
    check(!publish(pid, uid, std::string(NA_CPU_MAX_BYTES + 1, 'x')) && errno == EINVAL, "oversized payload rejected");
    auto nul = std::string(128, 'x'); nul[64] = 0;
    check(!publish(pid, uid, nul) && errno == EINVAL, "NUL payload rejected");
    check(!publish(pid, uid + 1, std::string(128, 'x')), "owner UID mismatch rejected");
    const int control = open(nativeprofile::cpu_provider_control_path(test_module).c_str(), O_RDWR | O_CLOEXEC);
    auto stale = packet(pid, uid, std::string(128, 'x'));
    na_cpu_publish header{};
    memcpy(&header, stale.data(), sizeof(header));
    ++header.start_ticks;
    memcpy(stale.data(), &header, sizeof(header));
    check(control >= 0 && write(control, stale.data(), stale.size()) < 0 && errno == ESRCH,
          "mismatched owner creation tick rejected before publication");
    if (control >= 0) close(control);
    const int legacy = open(nativeprofile::cpu_provider_control_path(test_module).c_str(), O_RDWR | O_CLOEXEC);
    auto old = packet(pid, uid, std::string(128, 'x'));
    memcpy(&header, old.data(), sizeof(header));
    header.version = 1;
    memcpy(old.data(), &header, sizeof(header));
    check(legacy >= 0 && write(legacy, old.data(), old.size()) < 0 && errno == EINVAL, "legacy protocol rejected without publication");
    if (legacy >= 0) close(legacy);
}

/** Race independent readers against immutable same-UID snapshots, with a literal expected value per stream. */
void concurrent_reads(unsigned first, unsigned second, unsigned uid, const std::string &a, const std::string &b) {
    std::vector<pid_t> readers;
    for (int index = 0; index < 8; ++index) {
        const pid_t child = fork();
        if (!child) {
            if (!drop(uid)) _exit(2);
            for (int count = 0; count < 200; ++count)
                if (read_node(index % 2 ? first : second) != (index % 2 ? a : b)) _exit(3);
            _exit(0);
        }
        readers.push_back(child);
    }
    bool ok = true;
    for (pid_t child : readers) {
        int status = 0;
        if (child <= 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) ok = false;
    }
    check(ok, "8 readers / 1600 independent same-UID snapshot reads");
}

/** Reject foreign use of already-open, already-buffered data and privileged control descriptors. */
void transferred_fds(unsigned id, pid_t pid, unsigned uid, const std::string &bytes) {
    const int data = open(path(id).c_str(), O_RDONLY | O_CLOEXEC);
    const int control = open(nativeprofile::cpu_provider_control_path(test_module).c_str(), O_RDWR | O_CLOEXEC);
    char byte = 0;
    const bool ready = data >= 0 && control >= 0 && read(data, &byte, 1) == 1;
    const pid_t child = ready ? fork() : -1;
    if (!child) {
        if (!drop(uid + 1)) _exit(2);
        const bool read_denied = read(data, &byte, 1) < 0 && errno == EACCES;
        const bool seek_denied = lseek(data, 0, SEEK_SET) < 0 && errno == EACCES;
        const auto request = packet(pid, uid, bytes);
        const bool write_denied = write(control, request.data(), request.size()) < 0 && errno == EPERM;
        const bool open_denied = open(path(id).c_str(), O_RDONLY | O_CLOEXEC) < 0 && errno == EACCES;
        _exit(read_denied && seek_denied && write_denied && open_denied ? 0 : 3);
    }
    int status = 0;
    check(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status), "transferred FD read/seek/control and foreign open denied");
    if (data >= 0) close(data);
    if (control >= 0) close(control);
}

/** Reproduce the expired-entry leak using only disposable owners and public provider operations. */
int lifecycle_only() {
    constexpr unsigned uid = 10409;
    const pid_t child = owner(uid);
    check(child > 0, "create disposable lifecycle owner");
    if (child <= 0) return 1;
    const std::string bytes = "processor : 0\nHardware : Lifecycle Test\n" + std::string(200, 'x') + "\n";
    const unsigned id = publish(child, uid, bytes);
    check(id && read_node(id) == bytes, "live owner's proc node is readable");
    stop_owner(child);
    check(id && wait_removed(path(id)), "owner exit removes proc node without further publication");
    printf("provider_lifecycle_failures=%d\n", failures);
    return failures ? 1 : 0;
}

/** Exercise repeated exit/publication races without reusing a name or keeping an expired node. */
void churn_owners(unsigned uid, const std::string &bytes) {
    std::vector<unsigned> ids;
    std::set<std::string> names;
    bool valid = true;
    for (int attempt = 0; attempt < 24; ++attempt) {
        const pid_t child = owner(uid);
        const unsigned id = child > 0 ? publish(child, uid, bytes) : 0;
        if (!id || (!ids.empty() && id <= ids.back()) || read_node(id) != bytes ||
            path(id).size() != 6 + test_prefix.size() + NA_CPU_NODE_HEX_LENGTH || !names.insert(path(id)).second) valid = false;
        if (id) ids.push_back(id);
        stop_owner(child);
        if (!valid) break;
    }
    check(valid && ids.size() == 24, "24 sequential owners retain immutable unique snapshots");
    check(valid && names.size() == 24, "24 random receipt names remain unique after owner exit");
    bool removed = !ids.empty() && wait_removed(path(ids.back()));
    for (unsigned id : ids) {
        struct stat metadata{};
        removed = removed && stat(path(id).c_str(), &metadata) < 0 && errno == ENOENT;
    }
    check(removed, "all 24 expired proc entries are physically removed");
}

/** Fill the live limit twice, then reuse drained storage without reviving old FDs or repeating a generation/name. */
int capacity_only() {
    constexpr unsigned uid = 10409;
    const std::string bytes = "processor : 0\nHardware : Capacity Test\n" + std::string(160, 'x') + "\n";
    std::set<std::string> names;
    std::vector<int> old_files;
    unsigned last = 0;
    for (unsigned cycle = 0; cycle < 2; ++cycle) {
        const pid_t child = owner(uid);
        check(child > 0, "capacity owner created");
        if (child <= 0) break;
        bool valid = true;
        for (unsigned index = 0; index < 512; ++index) {
            const unsigned id = publish(child, uid, bytes);
            if (!id || id <= last || path(id).size() != 6 + test_prefix.size() + NA_CPU_NODE_HEX_LENGTH || !names.insert(path(id)).second || read_node(id) != bytes) {
                valid = false; break;
            }
            last = id;
            if (!index) {
                const int held = open(path(id).c_str(), O_RDONLY | O_CLOEXEC);
                char first;
                check(held >= 0 && read(held, &first, 1) == 1, "hold an already-buffered snapshot across owner exit");
                if (held >= 0) old_files.push_back(held);
            }
        }
        check(valid && names.size() == (cycle + 1) * 512, "each cycle fills 512 live slots with fresh immutable generations");
        if (valid) check(!publish(child, uid, bytes) && errno == ENOSPC, "513 simultaneously live snapshots remain refused");
        stop_owner(child);
        bool removed = last && wait_removed(path(last));
        for (const auto &name : names) {
            struct stat metadata{};
            removed = removed && stat(name.c_str(), &metadata) < 0 && errno == ENOENT;
        }
        check(removed, "all exited-owner proc nodes are physically removed");
        if (!valid) break;
    }
    const pid_t later = owner(uid);
    const unsigned fresh = later > 0 ? publish(later, uid, bytes) : 0;
    check(fresh > 1024 && fresh > last && names.insert(path(fresh)).second && read_node(fresh) == bytes,
          "publication continues past 1024 historical snapshots without identity reuse");
    bool revoked = !old_files.empty();
    for (int fd : old_files) {
        char byte;
        revoked = (read(fd, &byte, 1) < 0) && revoked;
        close(fd);
    }
    check(revoked, "old buffered descriptors never become a later owner's snapshot");
    stop_owner(later);
    check(fresh && wait_removed(path(fresh)), "final node is reclaimed without another publication");
    printf("capacity_generations=%zu provider_capacity_failures=%d\n", names.size(), failures);
    return failures ? 1 : 0;
}
} // namespace

/** Verify immutable live snapshots and normal dead-owner procfs removal; IDs still never repeat this boot. */
int main(int argc, char **argv) {
    setbuf(stdout, nullptr);
    if (argc >= 4 && !strcmp(argv[1], "--names")) {
        test_module = argv[2]; test_prefix = argv[3]; argc -= 3; argv += 3;
    }
    if (geteuid()) return 2;
    const auto control_path = nativeprofile::cpu_provider_control_path(test_module);
    const int control = control_path.empty() ? -1 : open(control_path.c_str(), O_RDWR | O_CLOEXEC);
    check(control >= 0, "versioned provider control available");
    if (control < 0) return 10;
    close(control);
    check(nativeprofile::cpu_provider_control_path(test_module) == control_path, "control name stable during module lifetime");
    if (argc == 2 && !strcmp(argv[1], "--capacity")) return capacity_only();
    if (argc == 2 && !strcmp(argv[1], "--lifecycle")) return lifecycle_only();
    constexpr unsigned uid = 10409;
    const pid_t first_owner = owner(uid), second_owner = owner(uid);
    if (first_owner < 0 || second_owner < 0) { stop_owner(first_owner); stop_owner(second_owner); return 3; }
    const std::string a = "processor : 0\nHardware : Provider A\n" + std::string(200, 'a') + "\n";
    const std::string b = "processor : 0\nHardware : Provider B\n" + std::string(200, 'b') + "\n";
    bad_payloads(first_owner, uid);
    const unsigned first = publish(first_owner, uid, a), second = publish(second_owner, uid, b);
    unsigned third = 0;
    check(first && second && first != second, "same UID receives distinct immutable process snapshots");
    if (first && second) {
        check(path(first) != path(second) && path(first) != control_path && path(second) != control_path &&
            path(first).size() == 6 + test_prefix.size() + 32 && path(second).size() == 6 + test_prefix.size() + 32, "control and publication paths have distinct random names");
        const std::string cpu = "processor\t: 0\nCPU architecture: 8\nCPU implementer\t: 0x41\nHardware\t: Client Test\n" + std::string(160, 'x') + "\n";
        const auto client_path = nativeprofile::cpu_provider_publish(first_owner, uid, process_ticks(first_owner), cpu, test_module, test_prefix);
        const int client = client_path.empty() ? -1 : open(client_path.c_str(), O_RDONLY | O_CLOEXEC);
        char client_bytes[1024]{};
        const ssize_t client_size = client >= 0 ? read(client, client_bytes, sizeof(client_bytes)) : -1;
        if (client >= 0) close(client);
        check(client_size == static_cast<ssize_t>(cpu.size()) && std::string(client_bytes, client_size > 0 ? client_size : 0) == cpu &&
            client_path != path(first) && client_path != path(second), "production SO client reads the actual receipt path");
        check(read_node(first) == a && read_node(second) == b, "both snapshots keep their own bytes");
        usleep(2200000);
        check(read_node(first) == a && read_node(second) == b, "periodic collection preserves both live owners");
        struct stat metadata{}; struct statfs filesystem{};
        check(!stat(path(first).c_str(), &metadata) && metadata.st_size == 0 &&
              !statfs(path(first).c_str(), &filesystem) && filesystem.f_type == 0x9fa0, "real procfs metadata and zero size");
        concurrent_reads(first, second, uid, a, b);
        transferred_fds(first, first_owner, uid, a);
        int buffered = open(path(first).c_str(), O_RDONLY | O_CLOEXEC); char byte = 0;
        check(buffered >= 0 && read(buffered, &byte, 1) == 1, "owner-exit stream buffered");
        stop_owner(first_owner);
        check(!client_path.empty() && wait_removed(client_path), "production client publication is reclaimed after owner exit");
        check(buffered >= 0 && read(buffered, &byte, 1) < 0 && (errno == EACCES || errno == EIO), "dead owner cannot expose already-buffered bytes");
        check(wait_removed(path(first)), "dead owner entry is removed by periodic work");
        check(buffered >= 0 && pread(buffered, &byte, 1, 0) < 0, "retired open descriptor cannot expose freed payload");
        if (buffered >= 0) close(buffered);
        check(read_node(first).empty() && read_node(second) == b, "owner exit leaves other snapshot intact");
        third = publish(second_owner, uid, a);
        check(third > second && access(path(first).c_str(), F_OK) < 0 && errno == ENOENT, "removed node ID never reused");
    } else stop_owner(first_owner);
    stop_owner(second_owner);
    check(second && wait_removed(path(second)), "second owner entry is reclaimed independently");
    check(third && wait_removed(path(third)), "same-owner additional snapshot is reclaimed");
    if (!failures) churn_owners(uid, a);
    printf("provider_failures=%d cleanup=entries_removed_module_pin_requires_reboot\n", failures);
    return failures ? 1 : 0;
}
