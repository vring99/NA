/* SPDX-License-Identifier: GPL-2.0-only */
#include "fixture-child.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <new>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>

namespace {
unsigned checks = 0, failures = 0;

/** Retain all failed process-lifecycle contracts in this fixture's final exit status. */
void check(bool passed, const char *name) {
    ++checks;
    if (!passed) { ++failures; std::fprintf(stderr, "FAIL %s\n", name); }
}

/** Exercise direct owned-child cleanup with a normal exit, nonzero exit or deliberately stalled child. */
void ordinary(int mode) {
    const pid_t original = getpid();
    const pid_t child = fork();
    if (!child) {
        if (!nativeprofile::cpu_directory::fixture::bind_parent(original)) _exit(90);
        if (!mode) _exit(0);
        if (mode == 1) _exit(7);
        if (mode == 2) { raise(SIGTERM); _exit(91); }
        for (;;) pause();
    }
    check(child > 0, "fixture fork succeeds");
    if (child <= 0) return;
    nativeprofile::cpu_directory::fixture::Child owner(child);
    const auto start = nativeprofile::cpu_directory::fixture::monotonic_ms();
    const auto result = owner.wait(mode == 3 ? 60 : 1000);
    check(result.reaped, "owned child exit status collected");
    if (mode == 3) {
        check(result.timed_out && result.error == ETIMEDOUT, "timeout is explicit failure");
        check(WIFSIGNALED(result.status) && WTERMSIG(result.status) == SIGKILL, "only stalled fixture is terminated");
        check(nativeprofile::cpu_directory::fixture::monotonic_ms() - start < 900, "fixture timeout is bounded");
    } else {
        check(!result.timed_out && !result.error, "ordinary exit is not a timeout");
        if (mode == 2) check(WIFSIGNALED(result.status) && WTERMSIG(result.status) == SIGTERM, "signal exit remains distinct");
        else check(WIFEXITED(result.status) && WEXITSTATUS(result.status) == (mode ? 7 : 0), "exact child exit code retained");
    }
    int status = 0; errno = 0;
    check(waitpid(child, &status, WNOHANG) < 0 && errno == ECHILD, "no fixture zombie remains");
}

struct Recovery { volatile pid_t child; volatile int timed_out, reaped, cleaned; };

/** Drive the exact former blocking wait shape and the bounded candidate against the same temporary directory cleanup. */
void cleanup_regression() {
    char directory[] = "/data/local/tmp/na-fixture-recovery-XXXXXX";
    if (!mkdtemp(directory)) { check(false, "private recovery directory created"); return; }
    const std::string marker = std::string(directory) + "/pending";
    int file = open(marker.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    check(file >= 0, "private marker created");
    if (file >= 0) close(file);
    void *shared = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) { unlink(marker.c_str()); rmdir(directory); check(false, "recovery state allocated"); return; }
    auto *state = new(shared) Recovery{};
    const pid_t original = getpid();
    const pid_t coordinator = fork();
    if (!coordinator) {
        if (!nativeprofile::cpu_directory::fixture::bind_parent(original)) _exit(92);
        const pid_t expected = getpid(); const pid_t stalled = fork();
        if (!stalled) {
            if (!nativeprofile::cpu_directory::fixture::bind_parent(expected)) _exit(93);
            for (;;) pause();
        }
        if (stalled <= 0) _exit(94);
        state->child = stalled;
#ifdef NA_FIXTURE_LEGACY_WAIT
        int status = 0;
        while (waitpid(stalled, &status, 0) < 0 && errno == EINTR) {}
        state->reaped = 1;
#else
        nativeprofile::cpu_directory::fixture::Child owner(stalled);
        const auto result = owner.wait(60);
        state->timed_out = result.timed_out && result.error == ETIMEDOUT;
        state->reaped = result.reaped;
#endif
        state->cleaned = !unlink(marker.c_str()) && !rmdir(directory);
        _exit(0);
    }
    check(coordinator > 0, "recovery coordinator created");
    if (coordinator > 0) {
        nativeprofile::cpu_directory::fixture::Child owner(coordinator);
        const auto result = owner.wait(600);
        check(result.reaped && !result.timed_out && !result.error, "blocked fixture returns through caller cleanup");
        check(state->timed_out && state->reaped, "stalled child terminated and reaped before cleanup");
        check(state->cleaned && access(directory, F_OK) < 0 && errno == ENOENT, "private directory reclaimed on timeout");
    }
    // The independent outer bound also cleans the legacy control without touching any production directory.
    if (!state->cleaned) { unlink(marker.c_str()); rmdir(directory); }
    munmap(shared, 4096);
}
}

/** Validate owned-process timeout, error and cleanup semantics; no filter, hook, mount or production application is used. */
int main() {
    for (int mode = 0; mode < 4; ++mode) ordinary(mode);
    cleanup_regression();
    std::printf("checks=%u failures=%u scope=owned-process-cleanup-only\n", checks, failures);
    return failures ? 1 : 0;
}
