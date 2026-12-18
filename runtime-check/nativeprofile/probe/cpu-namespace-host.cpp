#include <cstdint>
#include <cstdio>
#include <cerrno>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <sstream>

constexpr const char *kModule = "/module", *kRuntime = "/runtime", *kTag = "test";
constexpr int ANDROID_LOG_INFO = 4, ANDROID_LOG_WARN = 5, O_PATH = 1, O_CLOEXEC = 2, MNT_DETACH = 2;
constexpr unsigned MS_BIND = 1, MS_REC = 2, MS_NOSUID = 4, MS_NODEV = 8, MS_NOEXEC = 16, MS_RELATIME = 32, MS_MOVE = 64;
struct NamespaceRequest { int pid = 123, uid = 10123; unsigned long long start_time = 321; };
struct SharedStatus { int32_t property_result, property_verified, property_areas, cpu_result, cpu_verified; };
/** Inject a provider refusal so the unpublished case is covered, not assumed to succeed. */
bool provider_failure;
namespace nativeprofile {
/** Model a provider that publishes for the live app owner; real kernel protocol coverage lives in the device probe. */
std::string cpu_provider_publish(int, unsigned, uint64_t, const std::string &) { return provider_failure ? "" : "/proc/meminfo_0123456789abcdef0123456789abcdef"; }
}
struct Mount { unsigned long long device; bool visible; };
struct FakeStat { unsigned long long st_dev, st_ino = 10; };
std::vector<Mount> mounts;
std::vector<Mount> backup;
std::map<std::string, std::vector<Mount>> staging;
/** Child mounts under /proc, keyed by their current live path so moves can be modelled. */
std::map<std::string, unsigned long long> children;
std::string swap_root;
std::set<std::string> directories;
SharedStatus *current;
bool hidden, mount_failure, redirect_failure, pin_failure, reject, timeout_reader;
int original_detaches;
int staging_failure;
std::string unreadable_path;
std::string mountinfo_input;
/** Inspect the simulated app-visible proc files through the production validation helper below. */
bool cpu_proc_readable();

/** Return the proc mount visible to the real app, which cannot traverse SUSFS-hidden mounts. */
unsigned long long app_proc() {
    for (auto entry = mounts.rbegin(); entry != mounts.rend(); ++entry) if (entry->visible) return entry->device;
    return 0;
}
/** Supply a profile and proc reads, or inject failure for one critical Android proc path. */
std::string read_stream(const char *path, size_t = 65536) {
    if (std::string(path) == "/proc/self/mountinfo") return mountinfo_input;
    return path == unreadable_path ? "" : "processor : 0\nHardware : test\n";
}
/** The fixture input is valid; these cases exercise mount failures rather than profile parsing. */
bool valid_cpu(const std::string &) { return true; }
/** The simulated kernel advertises the supported redirect API. */
/** Keep the kernel capability fixture available for either root or a borrowed worker channel. */
bool supports_redirect(int = -1) { return true; }
/** Preserve representative Android proc options in the production transaction. */
std::string proc_options() { return "hidepid=2,gid=3009"; }
/** Staging succeeds so every failure is injected at its intended boundary. */
bool stage_directory(const char *) { return true; }
/** No real fixture files need to be written. */
bool write_cpu(const std::string &, const std::string &) { return true; }
/** Root sees the top mount, even when SUSFS makes that mount invisible to an app. */
int fake_stat(const char *, FakeStat *value) {
    if (mounts.empty()) return -1;
    value->st_dev = mounts.back().device;
    return 0;
}
/** Match the app-owned anonymous inode without creating any fixture file. */
int fstat(int, FakeStat *value) { value->st_dev=mounts.back().device; value->st_ino=10; return 0; }
/** Model ownership changes performed by the privileged worker, not Zygote. */
int fchown(int, int, int) { return 0; }
/** Model the read-only mode installed before CPU redirection. */
int fchmod(int, unsigned) { return 0; }
/** Label changes are injected separately on Android; host tests exercise mount rollback. */
int fsetxattr(int,const char *,const void *,size_t,int) { return 0; }
/** Reserve a simulated private directory without creating files on the host. */
char *mkdtemp(char *path) {
    if (staging_failure == 1) return nullptr;
    swap_root = path;
    directories.insert(path);
    return path;
}
/** Inject a partial staging-directory failure before any mount is moved. */
int mkdir(const char *path, unsigned) {
    if (staging_failure == 2 && std::string(path).find("/replacement") != std::string::npos) return -1;
    directories.insert(path);
    return 0;
}
/** Rebase modelled child mount keys when the /proc tree itself is moved. */
void rebase_children(const std::string &from, const std::string &to) {
    std::map<std::string, unsigned long long> moved;
    for (auto entry = children.begin(); entry != children.end();) {
        if (entry->first.rfind(from + "/", 0) == 0) {
            moved[to + entry->first.substr(from.size())] = entry->second;
            entry = children.erase(entry);
        } else ++entry;
    }
    for (const auto &entry : moved) children.emplace(entry.first, entry.second);
}
/** Model actual mount-object moves, preserving SUSFS visibility and child mounts instead of remounting aliases. */
int mount(const char *source, const char *target, const char *, unsigned flags, const void *) {
    const std::string from = source ? source : "", to = target;
    if (flags & MS_MOVE) {
        if (from == "/proc") {
            if (staging_failure == 3 || mounts.empty()) return -1;
            staging[to] = mounts; mounts.clear();
            rebase_children("/proc", to);
            return 0;
        }
        if (!swap_root.empty() && from == swap_root + "/original") {
            auto found = staging.find(from);
            if (to != "/proc" || found == staging.end() || !mounts.empty()) return -1;
            mounts = found->second; staging.erase(found);
            rebase_children(from, "/proc");
            return 0;
        }
        if (children.count(from)) {
            if (staging_failure == 6) return -1;
            const unsigned long long device = children[from];
            children.erase(from);
            children[to] = device;
            return 0;
        }
        if (staging_failure == 4 && from.find("/replacement") != std::string::npos) return -1;
        auto found = staging.find(from);
        if (to != "/proc" || found == staging.end() || !mounts.empty()) return -1;
        mounts = found->second; staging.erase(found);
        return 0;
    }
    if (flags & MS_BIND) {
        for (auto item : backup) { item.visible = !hidden; mounts.push_back(item); }
        return 0;
    }
    if (mount_failure) return -1;
    if (to == "/proc") mounts.push_back({99, !hidden});
    else staging[to] = {{99, !hidden}};
    return 0;
}
/** Record original-mount release only on a successful commit, or inject failure before its destruction. */
int umount2(const char *target, int) {
    if (std::string(target) != "/proc") {
        auto found = staging.find(target);
        if (found == staging.end()) return -1;
        if (found->second.back().device == 21) {
            if (staging_failure == 5) return -1;
            ++original_detaches;
        }
        staging.erase(found);
        return 0;
    }
    if (mounts.empty()) return -1;
    if (mounts.back().device == 21) ++original_detaches;
    mounts.pop_back();
    return 0;
}
/** Inject rejection by the real kernel redirect transport. */
int register_redirect(const std::string &, const std::string &) { return redirect_failure ? -33 : 1; }
/** Simulate an inode pin without touching the host's proc filesystem. */
int open(const char *, int) { return 7; }
/** Inject failure to retain the CPU inode in the companion. */
bool send_descriptor(int, int) { return !pin_failure; }
/** Fixture descriptors do not own host resources. */
int close(int) { return 0; }
/** Fixture paths do not own host resources. */
int unlink(const char *) { return 0; }
/** Fixture directories do not own host resources. */
int rmdir(const char *path) { directories.erase(path); return 0; }
/** Advance the app handshake using mount visibility and production checks for critical proc files. */
int usleep(unsigned) {
    if (current->cpu_result == 1 && !timeout_reader)
        current->cpu_verified = !reject && app_proc() == 99 && cpu_proc_readable() ? 1 : -1;
    return 0;
}
namespace nativeprofile::startup {
/** Publish into the deterministic transaction fixture; real futex behavior is tested on both Android ABIs. */
void publish(int32_t *address, int32_t value) { __atomic_store_n(address, value, __ATOMIC_RELEASE); }
/** Advance the simulated app once, or retain pending state to exercise the real rollback branch. */
int32_t await_change(int32_t *address, int32_t expected, int timeout_ms) {
    if (__atomic_load_n(address, __ATOMIC_ACQUIRE) == expected && timeout_ms > 0) ::usleep(1);
    return __atomic_load_n(address, __ATOMIC_ACQUIRE);
}
}
/** Keep transaction diagnostics available without an Android logger. */
int __android_log_print(int, const char *, const char *, ...) { return 0; }

#define stat FakeStat
#define FakeStat(...) fake_stat(__VA_ARGS__)
#include "cpu-namespace-under-test.inc"
#undef FakeStat
#undef stat

/** Assert one committed proc, or the exact original mount on failure; all owned staging objects must be gone. */
bool run(const char *name, bool hide, bool fail_mount, bool fail_redirect, bool fail_pin, bool reject_app, bool no_reply,
         const char *unreadable = "", int stage_failure = 0, const char *mountinfo = nullptr, int provider_fail = 0,
         bool nested = false) {
    mounts = {{21, true}}; backup.clear(); staging.clear(); directories.clear(); original_detaches = 0;
    children.clear(); swap_root.clear();
    hidden = hide; mount_failure = fail_mount; redirect_failure = fail_redirect; pin_failure = fail_pin;
    reject = reject_app; timeout_reader = no_reply;
    provider_failure = provider_fail != 0;
    unreadable_path = unreadable;
    staging_failure = stage_failure;
    mountinfo_input = mountinfo ? mountinfo : "15 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw,hidepid=2,gid=3009\n";
    const bool child_case = nested;
    if (child_case) children["/proc/sys/fs/binfmt_misc"] = 22;
    SharedStatus status{}; status.cpu_result = -100; current = &status;
    int result = initialize_cpu(NamespaceRequest{}, "processor : 0\nHardware : test\n", &status, 8);
    const bool success = !hide && !fail_mount && !fail_redirect && !fail_pin && !reject_app && !no_reply &&
        unreadable_path.empty() && !stage_failure && (!mountinfo || child_case) && !provider_fail;
    const bool child_ok = !child_case || !success || (children.size() == 1 && children.count("/proc/sys/fs/binfmt_misc"));
    const bool ok = (success ? result == 2 : result < 0) && original_detaches == (success ? 1 : 0) &&
        app_proc() == (success ? 99 : 21) && mounts.size() == 1U && staging.empty() && directories.empty() && child_ok;
    printf("%s: %s (result=%d visible_proc=%llu original_detaches=%d)\n", ok ? "PASS" : "FAIL", name, result, app_proc(), original_detaches);
    return ok;
}

/** Cover the observed hidden-mount crash and independent mount, redirect, pin, and reader failures. */
int main() {
    int failures = 0;
    failures += !run("successful CPU setup leaves exactly one proc mount", false, false, false, false, false, false);
    failures += !run("SUSFS-hidden proc rejection preserves boot_id and meminfo", true, false, false, false, false, false);
    failures += !run("mount failure leaves original proc attached", false, true, false, false, false, false);
    failures += !run("redirect failure detaches only the replacement", false, false, true, false, false, false);
    failures += !run("inode pin failure restores app proc access", false, false, false, true, false, false);
    failures += !run("app validation failure preserves original proc", false, false, false, false, true, false);
    failures += !run("app timeout preserves original proc", false, false, false, false, false, true);
    failures += !run("provider refusal leaves original proc attached", false, false, false, false, false, false, "", 0, nullptr, 1);
    for (const char *path : {"/proc/meminfo", "/proc/self/stat", "/proc/sys/kernel/random/boot_id"})
        failures += !run(path, false, false, false, false, false, false, path);
    for (int stage = 1; stage <= 5; ++stage) {
        const auto name = "staging/move/commit failure " + std::to_string(stage);
        failures += !run(name.c_str(), false, false, false, false, false, false, "", stage);
    }
    failures += !run("empty mount evidence refuses replacement", false, false, false, false, false, false, "", 0, "");
    failures += !run("malformed mount evidence refuses replacement", false, false, false, false, false, false, "", 0, "incomplete\n");
    failures += !run("truncated final mount record refuses replacement", false, false, false, false, false, false, "", 0,
        "15 1 0:21 / /proc rw - proc proc rw");
    failures += !run("missing filesystem fields refuse replacement", false, false, false, false, false, false, "", 0,
        "15 1 0:21 / /proc rw - proc\n");
    failures += !run("non-proc filesystem refuses replacement", false, false, false, false, false, false, "", 0,
        "15 1 0:21 / /proc rw - tmpfs tmpfs rw\n");
    failures += !run("nested child mount survives a successful swap", false, false, false, false, false, false, "", 0,
        "15 1 0:21 / /proc rw - proc proc rw\n16 15 0:22 / /proc/sys/fs/binfmt_misc rw - none binfmt_misc rw\n", 0, true);
    failures += !run("child mount move failure restores the original tree", false, false, false, false, false, false, "", 6,
        "15 1 0:21 / /proc rw - proc proc rw\n16 15 0:22 / /proc/sys/fs/binfmt_misc rw - none binfmt_misc rw\n", 0, true);    failures += !run("overlapping nested mounts refuse replacement", false, false, false, false, false, false, "", 0,
        "15 1 0:21 / /proc rw - proc proc rw\n16 15 0:22 / /proc/sys rw - tmpfs tmpfs rw\n17 16 0:23 / /proc/sys/fs/binfmt_misc rw - none binfmt_misc rw\n");
    failures += !run("ambiguous duplicate proc mounts refuse replacement", false, false, false, false, false, false, "", 0,
        "15 1 0:21 / /proc rw - proc proc rw\n16 15 0:22 / /proc rw - proc proc rw\n");
    return failures ? 1 : 0;
}
