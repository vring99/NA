// Compile against the hook-free staged runtime, never the worktree's unrelated experiments.
#define NATIVEPROFILE_STANDALONE
#define main unused_standalone_entry
#include "runtime.cpp"
#undef main
#include "namespace-scan-baseline.inc"

/** Compare fresh workers with inherited bionic read mappings; retain no config or edit cache. */
static bool measure_forked_edits(const nativeprofile::Profile &profile, bool warm, int sample) {
    fflush(stdout);
    const pid_t child = fork();
    if (child < 0) return false;
    if (child == 0) {
        const auto begin = perf_clock_us();
        const auto edits = profile_edits(profile);
        const auto elapsed = perf_clock_us() - begin;
        printf("fork_sample=%d inherited_mappings=%d edits_us=%llu areas=%zu\n", sample, warm,
               (unsigned long long)elapsed, edits.size());
        fflush(stdout);
        _exit(edits.empty() ? 1 : 0);
    }
    int result = 0;
    while (waitpid(child, &result, 0) < 0) if (errno != EINTR) return false;
    return WIFEXITED(result) && WEXITSTATUS(result) == 0;
}

/** Time namespace entry and propagation setup only in a disposable clone, never the target's mounts. */
static bool measure_private_namespace(int target, int sample) {
    struct Timing { uint64_t entered, propagation, domain; int prepared, error; };
    auto *timing = static_cast<Timing *>(mmap(nullptr, sizeof(Timing), PROT_READ | PROT_WRITE,
                                            MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (timing == MAP_FAILED) return false;
    fflush(stdout);
    const pid_t child = fork();
    if (child < 0) { munmap(timing, sizeof(Timing)); return false; }
    if (child == 0) {
        const int fd = open(("/proc/" + std::to_string(target) + "/ns/mnt").c_str(), O_RDONLY | O_CLOEXEC);
        const auto begin = perf_clock_us();
        if (fd < 0 || setns(fd, CLONE_NEWNS)) { timing->error = errno; _exit(2); }
        const auto entered = perf_clock_us();
        timing->entered = entered - begin;
        close(fd);
        // The target is observed only; propagation changes happen after this private clone exists.
        if (unshare(CLONE_NEWNS)) { timing->error = errno; _exit(3); }
        const auto private_begin = perf_clock_us();
        if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) { timing->error = errno; _exit(4); }
        const auto mounted = perf_clock_us();
        timing->propagation = mounted - private_begin;
        const int prepared = prepare_mount_worker();
        const auto finished = perf_clock_us();
        timing->prepared = prepared;
        timing->domain = finished - mounted;
        timing->error = prepared > 0 ? 0 : errno;
        _exit(prepared > 0 ? 0 : 5);
    }
    int result = 0;
    while (waitpid(child, &result, 0) < 0) if (errno != EINTR) { munmap(timing, sizeof(Timing)); return false; }
    const bool ok = WIFEXITED(result) && WEXITSTATUS(result) == 0;
    printf("private_sample=%d setns_us=%llu propagation_us=%llu domain_us=%llu prepared=%d exit=%d signal=%d errno=%d\n", sample,
           (unsigned long long)timing->entered, (unsigned long long)timing->propagation,
           (unsigned long long)timing->domain, timing->prepared,
           WIFEXITED(result) ? WEXITSTATUS(result) : -1, WIFSIGNALED(result) ? WTERMSIG(result) : 0, timing->error);
    munmap(timing, sizeof(Timing));
    return ok;
}

/** Measure read-only setup components and, when requested, propagation in a disposable private clone. */
int main(int argc, char **argv) {
    if ((argc != 4 && argc != 5) || geteuid() != 0) return 64;
    if (argc == 5 && strcmp(argv[4], "--private-clone") && strcmp(argv[4], "--fork-read")) return 64;
    char *end = nullptr;
    const long target = strtol(argv[2], &end, 10);
    if (!end || *end || target <= 0 || target > INT32_MAX) return 64;
    const long count = strtol(argv[3], &end, 10);
    if (!end || *end || count < 1 || count > 20 || strlen(argv[1]) > 255) return 64;
    const std::string package = process_package(static_cast<int>(target));
    if (package != argv[1]) return 65;
    struct stat ns{};
    if (stat(("/proc/" + std::to_string(target) + "/ns/mnt").c_str(), &ns)) return 66;
    nativeprofile::cache::Snapshot snapshot;
    std::string error;
    if (!nativeprofile::cache::get(kModule, snapshot, error)) return 77;
    auto profile = nativeprofile::select_profile(snapshot.config.dump(), package, process_uid(target) / 100000);
    if (!profile.matched) return 78;
    omit_unavailable_version_aliases(profile);
    nativeprofile::add_vendor_identity_overrides(profile, vendor_identity_mask(profile));
    nativeprofile::add_vivo_identity_overrides(profile, vivo_identity_mask(profile));
    puts("diagnostic=na-readonly-setup-v1 unit=microseconds target_mutation=none");
    if (argc == 5 && !strcmp(argv[4], "--fork-read")) {
        for (int index = 0; index < count; ++index)
            if (!measure_forked_edits(profile, false, index)) return 1;
        const auto begin = perf_clock_us();
        const auto parent_edits = profile_edits(profile);
        printf("parent_read_us=%llu areas=%zu\n", (unsigned long long)(perf_clock_us() - begin), parent_edits.size());
        for (int index = 0; index < count; ++index)
            if (!measure_forked_edits(profile, true, index)) return 1;
        return 0;
    }
    for (int index = 0; index < count; ++index) {
        auto begin = perf_clock_us();
        const auto edits = profile_edits(profile);
        const auto edits_us = perf_clock_us() - begin;
        begin = perf_clock_us();
        const bool exclusive = namespace_is_exclusive(ns.st_ino, target, package);
        const auto scan_us = perf_clock_us() - begin;
        begin = perf_clock_us();
        const bool previous = namespace_is_exclusive_baseline(ns.st_ino, target, package);
        const auto previous_us = perf_clock_us() - begin;
        begin = perf_clock_us();
        const auto mappings = property_mappings();
        const auto maps_us = perf_clock_us() - begin;
        printf("sample=%d edits_us=%llu scan_us=%llu previous_scan_us=%llu maps_us=%llu areas=%zu mappings=%zu exclusive=%d same_decision=%d\n",
               index, (unsigned long long)edits_us, (unsigned long long)scan_us,
               (unsigned long long)previous_us, (unsigned long long)maps_us,
               edits.size(), mappings.size(), exclusive, exclusive == previous);
        if (exclusive != previous) return 1;
    }
    if (argc == 5) {
        puts("namespace_benchmark=private-child-clone target_mounts=unchanged");
        for (int index = 0; index < count; ++index)
            if (!measure_private_namespace(target, index)) return 1;
    }
    return 0;
}
