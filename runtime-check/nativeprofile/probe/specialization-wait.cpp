#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include "startup_wait.hpp"

struct NamespaceRequest { int32_t pid, uid; uint64_t start_time; };
struct SharedStatus { int32_t app_specialized; };
#include "specialization-test-production.inc"

struct Fixture { SharedStatus status; int32_t done; uint64_t published_us; };

/** Measure real notification latency independently of the production wait implementation. */
static uint64_t clock_us() {
    timespec value{};
    clock_gettime(CLOCK_MONOTONIC, &value);
    return static_cast<uint64_t>(value.tv_sec) * 1000000 + value.tv_nsec / 1000;
}

/** Reject silent failures in the disposable credential-transition child. */
static bool joined(pid_t child) {
    int status = 0;
    while (waitpid(child, &status, 0) < 0) if (errno != EINTR) return false;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/** Exercise actual shared wakeups and /proc identities; no installed-module state is changed. */
int main() {
    auto *fixture = static_cast<Fixture *>(mmap(nullptr, sizeof(Fixture), PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (fixture == MAP_FAILED || getuid() != 0) return 2;
    int failures = 0;
    const auto check = [&](bool passed, const char *label) {
        printf("%s %s\n", passed ? "PASS" : "FAIL", label);
        if (!passed) ++failures;
    };
    NamespaceRequest own{getpid(), static_cast<int32_t>(getuid()), process_start_time(getpid())};
    *fixture = {};
    uint64_t begin = clock_us();
    check(!await_app_specialization(own, &fixture->status, 20) && clock_us() - begin >= 15000,
        "matching credentials without callback remain unready until the deadline");
    fixture->status.app_specialized = -1;
    check(!await_app_specialization(own, &fixture->status, 20), "negative callback result cannot authorize setup");
    fixture->status.app_specialized = 1;
    begin = clock_us();
    check(await_app_specialization(own, &fixture->status, 20) && clock_us() - begin < 10000,
        "notification published before the wait is not lost");
    auto recycled = own;
    ++recycled.start_time;
    check(!await_app_specialization(recycled, &fixture->status, 20), "callback cannot authorize a recycled process identity");
    auto wrong_uid = own;
    wrong_uid.uid = 2001;
    check(!await_app_specialization(wrong_uid, &fixture->status, 20), "callback cannot authorize mismatched credentials");
    uint64_t delays[7]{};
    bool valid = true;
    for (unsigned index = 0; index < 7; ++index) {
        *fixture = {};
        const pid_t child = fork();
        if (child == 0) {
            usleep(1000);
            if (setresuid(2000, 2000, 2000)) _exit(3);
            fixture->published_us = clock_us();
            nativeprofile::startup::publish(&fixture->status.app_specialized, 1);
            _exit(nativeprofile::startup::await_change(&fixture->done, 0, 500) == 1 ? 0 : 4);
        }
        if (child < 0) return 2;
        NamespaceRequest request{child, 2000, process_start_time(child)};
        const bool accepted = await_app_specialization(request, &fixture->status, 200);
        const auto finished = clock_us();
        valid = valid && accepted && fixture->published_us && finished >= fixture->published_us;
        delays[index] = accepted && fixture->published_us ? finished - fixture->published_us : UINT64_MAX;
        nativeprofile::startup::publish(&fixture->done, 1);
        valid = joined(child) && valid;
        printf("sample=%u notification_to_return_us=%llu\n", index, static_cast<unsigned long long>(delays[index]));
    }
    check(valid, "all actual credential transitions preserve the requested live identity");
    std::sort(delays, delays + 7);
    check(delays[3] < 5000, "notification wakes the worker without the legacy 10 ms polling gap");
    printf("specialization_wait_failures=%d median_notification_us=%llu\n", failures,
        static_cast<unsigned long long>(delays[3]));
    munmap(fixture, sizeof(Fixture));
    return failures ? 1 : 0;
}
