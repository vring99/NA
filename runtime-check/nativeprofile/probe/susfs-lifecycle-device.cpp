#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <new>
#include <signal.h>
#include <string>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

static std::string control;
static int failures, checks;
/** Keep each test outcome explicit; resource cleanup also runs after failed assertions. */
static void check(bool ok, const char *name) {
    ++checks;
    if (!ok) ++failures;
    printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
}
/** Read only this fixture's files or independent control node, preserving actual kernel output. */
static std::string read_file(const std::string &path) {
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    std::string value;
    char buffer[4096];
    ssize_t count;
    while ((count = read(fd, buffer, sizeof(buffer))) > 0 && value.size() < 65536) value.append(buffer, count);
    close(fd);
    return value;
}
/** Submit exactly one complete Root management command and return its real errno. */
static int command(const std::string &value) {
    const int fd = open(control.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return errno;
    const auto text = value + "\n";
    const ssize_t count = write(fd, text.data(), text.size());
    const int error = count < 0 ? errno : count == static_cast<ssize_t>(text.size()) ? 0 : EIO;
    close(fd);
    return error;
}
/** Record the production kernel start-tick parser alongside the fixture. */
#include "cpu-lease-start-time.inc"

/** Restrict all rule targets and cleanup to a fresh directory owned by this probe. */
struct Files {
    std::string directory;
    std::vector<std::string> files, targets;
    /** Create a private scratch directory without overwriting any pre-existing file. */
    Files() {
        char path[] = "/data/local/tmp/na-or-lifecycle-XXXXXX";
        if (mkdtemp(path)) directory = path;
    }
    /** Create one new immutable fixture payload; a later rule changes only which payload is opened. */
    std::string make(const char *name, const std::string &bytes, bool target = false, bool fifo = false) {
        if (directory.empty()) return {};
        const auto path = directory + "/" + name;
        if (fifo) { if (mkfifo(path.c_str(), 0600)) return {}; }
        else {
            const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
            if (fd < 0) return {};
            const ssize_t count = write(fd, bytes.data(), bytes.size());
            close(fd);
            if (count != static_cast<ssize_t>(bytes.size())) { unlink(path.c_str()); return {}; }
        }
        files.push_back(path);
        if (target) targets.push_back(path);
        return path;
    }
    /** Delete only recorded fixture targets; never issue a global clear command. */
    ~Files() {
        for (const auto &path : targets) (void)command("del " + path);
        for (const auto &path : files) unlink(path.c_str());
        if (!directory.empty()) rmdir(directory.c_str());
    }
};

/** Require children to exit if their test parent unexpectedly dies. */
static void protect_child() {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() == 1) _exit(90);
}
/** Bound each wait and reap even a failed or stuck child before returning its actual outcome. */
static bool child_ok(int pid) {
    int status = 0;
    if (pid <= 0) return false;
    for (int attempt = 0; attempt < 500; ++attempt) {
        const int result = waitpid(pid, &status, WNOHANG);
        if (result == pid) return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        if (result < 0 && errno != EINTR) return false;
        usleep(10000);
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0) if (errno != EINTR) break;
    return false;
}
/** Read an additive status counter without mistaking a missing field for zero. */
static long counter(const std::string &text, const char *name) {
    const auto field = std::string(name) + "=";
    const auto position = text.find(field);
    return position == std::string::npos ? -1 : strtol(text.c_str() + position + field.size(), nullptr, 10);
}
/** Await asynchronous release or owner cleanup using actual control output, with a bounded timeout. */
template <typename Predicate> static bool await(Predicate predicate) {
    for (int attempt = 0; attempt < 150; ++attempt) {
        if (predicate(read_file(control))) return true;
        usleep(20000);
    }
    return false;
}

/** Verify immutable publication during active forward reads; accepted results must be complete old or new payloads. */
static void concurrent_replace(const std::string &target, const std::string &one, const std::string &two) {
    struct Shared { std::atomic<int> ready, reads, errors; std::atomic<bool> start, stop; };
    auto *shared = static_cast<Shared *>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (shared == MAP_FAILED) { check(false, "concurrent fixture allocation"); return; }
    new (shared) Shared{};
    std::vector<int> children;
    check(command("add_open_redirect " + target + " " + one + " 0") == 0, "concurrent baseline rule registers");
    for (int index = 0; index < 8; ++index) {
        const int pid = fork();
        if (pid == 0) {
            protect_child();
            ++shared->ready;
            while (!shared->start.load()) usleep(1000);
            do {
                const auto actual = read_file(target);
                if (actual != "payload-one\n" && actual != "payload-two\n") ++shared->errors;
                ++shared->reads;
            } while (!shared->stop.load());
            _exit(0);
        }
        if (pid > 0) children.push_back(pid);
    }
    for (int attempt = 0; attempt < 3000 && shared->ready.load() < static_cast<int>(children.size()); ++attempt)
        usleep(1000);
    const bool all_ready = shared->ready.load() == 8;
    shared->start = true;
    int updates = 0;
    for (int index = 0; index < 800; ++index) {
        if (command("add_open_redirect " + target + " " + (index % 2 ? one : two) + " 0")) break;
        ++updates;
    }
    shared->stop = true;
    bool children_clean = true;
    for (int pid : children) children_clean = child_ok(pid) && children_clean;
    printf("concurrent_updates=%d reads=%d invalid_reads=%d\n", updates, shared->reads.load(), shared->errors.load());
    check(all_ready && children.size() == 8 && children_clean && updates == 800 && shared->reads > 0 && shared->errors == 0,
          "eight concurrent readers see only complete snapshots across 800 replacements");
    shared->~Shared();
    munmap(shared, 4096);
    check(command("del " + target) == 0, "concurrent rule retires");
}

/** Hold vfs_open inside a blocking FIFO open, retire its rule, and verify that the original borrowed path survives. */
static void blocked_read(Files &files, const std::string &replacement) {
    const auto target = files.make("blocking-target", "original\n", true);
    const auto fifo = files.make("blocking-source", "", false, true);
    if (target.empty() || fifo.empty()) { check(false, "blocking fixtures created"); return; }
    check(command("add_open_redirect " + target + " " + fifo + " 0") == 0, "blocking rule registers");
    const int child = fork();
    if (child == 0) { protect_child(); _exit(read_file(target) == "old-call\n" ? 0 : 1); }
    const bool held = await([](const std::string &text) { return counter(text, "readers") >= 1; });
    check(held, "original vfs_open is still using a borrowed path after its entry handler returns");
    check(command("del " + target) == 0 && command("add_open_redirect " + target + " " + replacement + " 0") == 0,
          "delete and replacement complete while the original call remains blocked");
    const auto during = read_file(control);
    check(counter(during, "readers") >= 1 && counter(during, "allocated") > counter(during, "live"),
          "retired storage stays allocated until the original function returns");
    check(read_file(target) == "payload-two\n", "new opens select the replacement without changing the blocked call");
    const int writer = open(fifo.c_str(), O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    bool resumed = false;
    if (writer >= 0) { resumed = write(writer, "old-call\n", 9) == 9; close(writer); }
    if (!resumed && child > 0) kill(child, SIGKILL);
    const bool child_finished = child_ok(child);
    check(resumed && child_finished, "blocked old call finishes with its original source bytes");
    check(await([](const std::string &text) { return counter(text, "readers") == 0 && counter(text, "allocated") == counter(text, "live"); }),
          "last return releases retired paths in the workqueue");
    check(command("del " + target) == 0, "replacement rule retires after the blocked-call test");
}

/** Register and expire one real owner while a separately managed rule remains live. */
static void process_owner(Files &files, const std::string &source, const std::string &sentinel) {
    const auto target = files.make("owned-target", "original\n", true);
    const int child = fork();
    if (child == 0) { protect_child(); for (;;) pause(); }
    if (child < 0) { check(false, "owner process starts"); return; }
    const auto ticks = process_start_time(child);
    const auto prefix = "add_process_redirect " + target + " " + source + " 0 " + std::to_string(child) + " ";
    check(command(prefix + "10001 " + std::to_string(ticks)) == ESTALE, "wrong owner UID is rejected before publication");
    check(command(prefix + "0 " + std::to_string(ticks + 1)) == ESTALE, "wrong creation tick is rejected before publication");
    check(command(prefix + "0 " + std::to_string(ticks)) == 0 && read_file(target) == "payload-one\n",
          "process-owned rule binds the actual live PID object");
    kill(child, SIGKILL);
    int status;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    check(await([&](const std::string &text) { return text.find(target + " ->") == std::string::npos; }),
          "owner exit reclaims its rule even without another registration");
    check(read_file(target) == "original\n" && read_file(sentinel) == "payload-one\n",
          "automatic cleanup restores its target and preserves the unrelated ordinary rule");
    check(command(prefix + "0 " + std::to_string(ticks)) == ESTALE, "a dead owner cannot publish using its stale numeric PID");
}

/** Run isolated old/new capacity tests, then apply the additional ownership and borrow-lifetime gates to the candidate. */
int main(int argc, char **argv) {
    setbuf(stdout, nullptr);
    if (getuid() != 0 || argc != 3) return 2;
    control = argv[1];
    if (control != "/proc/na_or_lease_red" && control != "/proc/na_or_lease_green") return 2;
    const bool green = strcmp(argv[2], "green") == 0;
    if ((!green && strcmp(argv[2], "red") != 0) || control != std::string("/proc/na_or_lease_") + argv[2]) return 2;
    {
        Files files;
        const auto one = files.make("source-one", "payload-one\n");
        const auto two = files.make("source-two", "payload-two\n");
        const auto sentinel = files.make("sentinel", "original\n", true);
        const auto churn = files.make("churn", "original\n", true);
        if (one.empty() || two.empty() || sentinel.empty() || churn.empty()) return 2;
        check(command("add_open_redirect " + sentinel + " " + one + " 0") == 0, "unrelated ordinary sentinel rule registers");
        int completed = 0, last_error = 0;
        for (int index = 0; index < 1024; ++index) {
            last_error = command("add_open_redirect " + churn + " " + one + " 0");
            if (last_error || read_file(churn) != "payload-one\n") break;
            last_error = command("del " + churn);
            if (last_error || read_file(churn) != "original\n") break;
            ++completed;
        }
        printf("completed_add_delete_cycles=%d last_error=%d\n", completed, last_error);
        check(completed == 1024 && last_error == 0, "1024 rule add/delete cycles reuse capacity without changing reads");
        check(read_file(sentinel) == "payload-one\n", "repeated cleanup leaves the unrelated rule active");
        if (green) {
            concurrent_replace(churn, one, two);
            blocked_read(files, two);
            process_owner(files, one, sentinel);
            std::vector<std::string> targets;
            for (int index = 0; index < 64; ++index) targets.push_back(files.make(("capacity-" + std::to_string(index)).c_str(), "original\n", true));
            int added = 0;
            for (int index = 0; index < 63; ++index)
                if (command("add_open_redirect " + targets[index] + " " + one + " 0") == 0) ++added;
            check(added == 63 && counter(read_file(control), "live") == 64, "64 concurrently active rules remain the bounded limit");
            check(command("add_open_redirect " + targets[63] + " " + one + " 0") == ENOSPC,
                  "the 65th active rule fails without deleting existing rules");
            check(command("add_open_redirect " + targets[0] + " " + two + " 0") == 0 && read_file(targets[0]) == "payload-two\n",
                  "replacement at full active capacity publishes atomically");
            for (const auto &target : targets) (void)command("del " + target);
            check(await([](const std::string &text) { return counter(text, "live") == 1 && counter(text, "allocated") == 1; }),
                  "active and retired allocation counts return to the sentinel only");
            const auto status = read_file(control);
            check(counter(status, "missed_open") == 0 && counter(status, "missed_dpath") == 0 && counter(status, "missed_statfs") == 0,
                  "return probe exhaustion did not silently skip tested operations");
            printf("final_status_before_cleanup:\n%s", status.c_str());
        }
    }
    if (green) check(await([](const std::string &text) {
        return counter(text, "live") == 0 && counter(text, "allocated") == 0 && counter(text, "readers") == 0;
    }), "all fixture rules, path references and borrows are released");
    printf("susfs_lifecycle_checks=%d susfs_lifecycle_failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
