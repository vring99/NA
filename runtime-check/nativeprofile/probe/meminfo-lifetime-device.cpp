#define NATIVEPROFILE_STANDALONE
#define main unused_nativeprofile_main
#include "runtime.cpp"
#undef main
#include <sys/wait.h>

static bool fail_bind, fail_proc_mount;
extern "C" int __real_mount(const char *, const char *, const char *, unsigned long, const void *);

/** Fail only the selected mount operation; all successful paths use real isolated mount objects. */
extern "C" int __wrap_mount(const char *source, const char *target, const char *type,
                            unsigned long flags, const void *data) {
    if ((fail_bind && flags == MS_BIND && !strcmp(target, "/proc/meminfo")) ||
        (fail_proc_mount && type && !strcmp(type, "proc"))) {
        errno = EIO;
        return -1;
    }
    return __real_mount(source, target, type, flags, data);
}

/** Check the production meminfo creator and proc transaction while retaining the caller's cleanup order. */
int exercise(int scenario) {
    if (unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return 10;
    NamespaceRequest request{};
    request.pid = getpid();
    const auto source = "/dev/.na_mem_" + std::to_string(request.pid) + "_" + std::to_string(getpid());
    std::string retained;
    fail_bind = scenario == 3;
#ifdef NP_RETAIN_MEMINFO
    const int applied = mask_meminfo(request, retained);
#else
    const int applied = mask_meminfo(request);
#endif
    fail_bind = false;
    const bool linked = access(source.c_str(), F_OK) == 0;
    if (scenario == 3) {
        printf("case=bind_failure applied=%d source_absent=%d retained_empty=%d\n", applied, !linked, retained.empty());
        return !applied && !linked && retained.empty() ? 0 : 11;
    }
    const auto masked = read_stream("/proc/meminfo");
    const bool masked_before = masked.rfind("MemTotal:        7900000 kB\n", 0) == 0;
    bool started = true, finished = true, original_restored = true;
    int error = 0;
    std::string stage = "none";
    struct stat before{}, after{};
    stat("/proc", &before);
    if (scenario != 2) {
        // KSU may hide child mounts in its text view. The fixture creates exactly this meminfo child.
        const std::string tree = "20 1 0:1 / /proc rw - proc proc rw\n"
            "21 20 0:2 / /proc/meminfo rw - tmpfs tmpfs rw\n";
        nativeprofile::ProcMountSwap transaction;
        fail_proc_mount = scenario == 4;
        started = transaction.begin("hidepid=2,gid=3009", tree);
        fail_proc_mount = false;
        error = transaction.failure_errno();
        stage = transaction.failure_stage();
        if (scenario == 1 && started) finished = transaction.commit();
        else finished = transaction.rollback();
        stat("/proc", &after);
        original_restored = scenario == 1 ? before.st_dev != after.st_dev : before.st_dev == after.st_dev;
    }
    // Match the worker: release the source only after the CPU transaction has returned.
#ifdef NP_RETAIN_MEMINFO
    const bool released = release_meminfo_source(retained) && retained.empty();
#else
    const bool released = retained.empty();
#endif
    const bool removed = access(source.c_str(), F_OK) != 0 && errno == ENOENT;
    const bool readable = read_stream("/proc/meminfo") == masked;
    // Inspect the mounted inode, not its name: deletion must not invalidate the bound content.
    struct stat bound{};
    const bool unlinked_bound = stat("/proc/meminfo", &bound) == 0 && bound.st_nlink == 0;
    printf("case=%d applied=%d linked_during_cpu=%d masked=%d begin=%d stage=%s errno=%d finish=%d proc_identity=%d cleanup=%d readable=%d nlink_zero=%d\n",
        scenario, applied, linked, masked_before, started, stage.c_str(), error, finished,
        original_restored, removed, readable, unlinked_bound);
    umount2("/proc/meminfo", MNT_DETACH);
    if (!removed) unlink(source.c_str());
    const bool expected_begin = scenario == 4 ? !started && error == EIO : started;
    return applied && linked && masked_before && expected_begin && finished && original_restored &&
        released && removed && readable && unlinked_bound ? 0 : 12;
}

/** Fork one private mount namespace per success, rollback, disabled-CPU and failure scenario. */
int main() {
    setbuf(stdout, nullptr);
    int failures = 0;
    for (int scenario = 0; scenario < 5; ++scenario) {
        const pid_t child = fork();
        if (!child) _exit(exercise(scenario));
        int status = 0;
        if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) ++failures;
    }
    printf("meminfo_lifetime_cases=5 failures=%d\n", failures);
    return failures ? 1 : 0;
}
