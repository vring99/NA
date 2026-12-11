#include "auth.hpp"
#include "cache.hpp"
#include "worker-affinity.hpp"
#include <cstdio>
#include <ctime>
#include <sys/wait.h>
#include <unistd.h>

/** Read monotonic wall or thread CPU time without changing clock inputs or scheduling policy. */
static uint64_t clock_us(clockid_t clock) {
    timespec value{};
    return clock_gettime(clock, &value) ? 0 : uint64_t(value.tv_sec) * 1000000 + uint64_t(value.tv_nsec) / 1000;
}

/** Measure cold verification on one allowed capacity CPU in this independent probe; app scheduling remains unchanged. */
int main() {
    if (geteuid() != 0) return 77;
    if (apply_startup_worker_affinity() != 1) return 8;
    cpu_set_t allowed, selected;
    if (sched_getaffinity(0, sizeof(allowed), &allowed)) return 9;
    CPU_ZERO(&selected);
    int selected_cpu = -1;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) if (CPU_ISSET(cpu, &allowed)) { selected_cpu = cpu; break; }
    if (selected_cpu < 0) return 10;
    CPU_SET(selected_cpu, &selected);
    if (sched_setaffinity(0, sizeof(selected), &selected)) return 11;
    std::printf("probe_cpu=%d app_scheduling_changed=false\n", selected_cpu);
    std::fflush(stdout);
    std::string error, key;
    nativeprofile::auth::WipeString wipe(key);
    nativeprofile::auth::Binding binding;
    if (!nativeprofile::auth::verify_manifest(nativeprofile::auth::kActiveModule, error) ||
        !nativeprofile::auth::load_binding(nativeprofile::auth::collect_identity(), binding, key, error)) return 1;
    nativeprofile::cache::Json response;
    if (!nativeprofile::cache::call({{"operation", "get"}, {"transaction", true}}, response, error) ||
        !response.contains("envelope") || !response["envelope"].is_string()) return 2;
    const auto envelope = response["envelope"].get<std::string>();
    const auto expected = nativeprofile::cache::Json::parse(envelope, nullptr, false);
    if (!expected.is_object() || !expected.contains("payload")) return 3;
    for (unsigned sample = 0; sample < 16; ++sample) {
        const auto child = fork();
        if (child < 0) return 4;
        if (!child) {
            nativeprofile::cache::Snapshot snapshot;
            const auto wall_begin = clock_us(CLOCK_MONOTONIC);
            const auto cpu_begin = clock_us(CLOCK_THREAD_CPUTIME_ID);
            const bool valid = nativeprofile::cache::verify(envelope, nativeprofile::auth::public_key(), binding, snapshot, error);
            const auto cpu = clock_us(CLOCK_THREAD_CPUTIME_ID) - cpu_begin;
            const auto wall = clock_us(CLOCK_MONOTONIC) - wall_begin;
            const bool preserved = valid && snapshot.allow && snapshot.config == expected["payload"]["config"] &&
                snapshot.cpu == expected["payload"]["cpu"] && snapshot.envelope == envelope;
            std::printf("cold_child=%u ok=%d default_verify_wall_us=%llu default_verify_cpu_us=%llu envelope_bytes=%zu\n",
                sample, preserved, (unsigned long long)wall, (unsigned long long)cpu, envelope.size());
            std::fflush(stdout);
            _exit(preserved ? 0 : 5);
        }
        int status = 0;
        if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 6;
    }
    return 0;
}
