#include "../proc_mount.hpp"
#include <cstdio>
#include <fcntl.h>
#include <sched.h>
#include <cstring>
#include <string>
#include <vector>
#include <sys/wait.h>

/** Read bounded proc evidence from a temporary test namespace only. */
std::string read_text(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    std::string text; char buffer[4096]; ssize_t count;
    while ((count = read(fd, buffer, sizeof(buffer))) > 0 && text.size() < 1024 * 1024) text.append(buffer, count);
    close(fd); return text;
}

/** Count exact proc mountpoints, not incidental paths containing proc. */
size_t proc_count() {
    auto mounts = read_text("/proc/self/mountinfo");
    size_t count = 0, at = 0;
    while ((at = mounts.find(" /proc ", at)) != std::string::npos) { ++count; at += 7; }
    return count;
}

/** List mountpoints nested below /proc so preservation is asserted instead of assumed. */
std::vector<std::string> nested_points() {
    const auto mounts = read_text("/proc/self/mountinfo");
    std::vector<std::string> result;
    size_t at = 0;
    while ((at = mounts.find(" /proc/", at)) != std::string::npos) {
        const size_t start = at + 1, end = mounts.find(' ', start);
        if (end == std::string::npos) break;
        result.push_back(mounts.substr(start, end - start));
        at = end;
    }
    return result;
}

/** Ensure ordinary UID reads survive the transaction; this does not replace ART/Zygisk verification. */
bool child_read(const std::string &boot) {
    const pid_t child = fork();
    if (!child) {
        if (setresgid(10409, 10409, 10409) || setresuid(10409, 10409, 10409)) _exit(2);
        const bool ready = proc_count() == 1 && read_text("/proc/sys/kernel/random/boot_id") == boot && !read_text("/proc/meminfo").empty();
        printf("app_uid=%d proc_count=%zu readable=%d\n", getuid(), proc_count(), ready);
        _exit(ready ? 0 : 1);
    }
    int status = 0;
    return child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status);
}

/** Verify real mount-object rollback and a single committed proc without touching the phone's global namespace. */
int exercise(bool worker) {
    setbuf(stdout, nullptr);
    if (geteuid() || unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return 2;
    if (worker) {
        const int attr = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
        constexpr char context[] = "u:r:nativeprofile_mount:s0";
        const bool changed = attr >= 0 && write(attr, context, strlen(context)) == static_cast<ssize_t>(strlen(context));
        if (attr >= 0) close(attr);
        if (!changed) { printf("domain_error=%d\n", errno); return 2; }
    }
    const auto boot = read_text("/proc/sys/kernel/random/boot_id");
    const auto nested_before = nested_points();
    struct stat before{}, during{}, after{};
    if (boot.empty() || stat("/proc", &before)) return 3;
    {
        nativeprofile::ProcMountSwap swap;
        if (!swap.begin("hidepid=2,gid=3009", read_text("/proc/self/mountinfo")) || stat("/proc", &during)) { printf("begin_error=%d\n", errno); return 4; }
        const bool ready = before.st_dev != during.st_dev && proc_count() == 1 && read_text("/proc/sys/kernel/random/boot_id") == boot;
        const bool nested_during = nested_points() == nested_before;
        if (!swap.rollback() || stat("/proc", &after)) return 5;
        const bool restored = before.st_dev == after.st_dev && proc_count() == 1 && read_text("/proc/sys/kernel/random/boot_id") == boot;
        const bool nested_restored = nested_points() == nested_before;
        printf("new_proc=%d original_restored=%d nested_during=%d nested_restored=%d\n", ready, restored, nested_during, nested_restored);
        if (!ready || !restored || !nested_during || !nested_restored) return 6;
    }
    {
        nativeprofile::ProcMountSwap swap;
        if (!swap.begin("hidepid=2,gid=3009", read_text("/proc/self/mountinfo")) || !swap.commit()) { printf("commit_error=%d\n", errno); return 7; }
    }
    const bool committed = proc_count() == 1 && read_text("/proc/sys/kernel/random/boot_id") == boot && !read_text("/proc/meminfo").empty();
    const bool nested_kept = nested_points() == nested_before;
    printf("committed=%d proc_count=%zu nested_kept=%d nested_count=%zu\n", committed, proc_count(), nested_kept, nested_before.size());
    return committed && nested_kept && (worker || child_read(boot)) ? 0 : 8;
}

/** Keep result reporting in the root parent because the worker cannot write the inherited adbd descriptor. */
int main(int argc, char **) {
    if (argc == 1) return exercise(false);
    if (argc != 2) return 2;
    const pid_t child = fork();
    if (!child) _exit(exercise(true));
    int status = 0;
    if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status)) return 9;
    printf("worker_domain_result=%d\n", WEXITSTATUS(status));
    return WEXITSTATUS(status);
}
