#include "auth.hpp"
#include "cache.hpp"
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <cstring>
#include <unistd.h>

/** Read a monotonic clock without storing wall time or device identity. */
static uint64_t now_ns() {
    timespec time{};
    if (clock_gettime(CLOCK_MONOTONIC, &time)) return 0;
    return static_cast<uint64_t>(time.tv_sec) * 1000000000ULL + time.tv_nsec;
}

/** Measure one real operation; output is emitted later, outside all timed spans. */
template<class Operation>
static bool measure(uint64_t &elapsed, Operation operation) {
    const uint64_t start = now_ns();
    const bool ok = operation();
    const uint64_t end = now_ns();
    elapsed = end >= start ? (end - start) / 1000 : 0;
    return start && end >= start && ok;
}

/** Accept only a bounded process name and iteration count; never accept a custom state path. */
static bool valid_arguments(int argc, char **argv, unsigned &iterations) {
    if (argc != 3 || !*argv[1] || strlen(argv[1]) > 255 || !*argv[2]) return false;
    for (const char *p = argv[1]; *p; ++p)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') || *p == '_' || *p == '.' || *p == ':')) return false;
    for (const char *p = argv[2]; *p; ++p) if (*p < '0' || *p > '9') return false;
    if (strlen(argv[2]) > 2) return false;
    iterations = static_cast<unsigned>(strtoul(argv[2], nullptr, 10));
    return iterations >= 1 && iterations <= 20;
}

/** Benchmark production read/verify operations without mutating configuration or loading runtime hooks. */
int main(int argc, char **argv) {
    unsigned iterations = 0;
    if (!valid_arguments(argc, argv, iterations)) {
        fputs("usage: startup-timing PROCESS ITERATIONS(1..20)\n", stderr);
        return 64;
    }
    if (geteuid() != 0) { fputs("root_required\n", stderr); return 77; }
    puts("diagnostic=na-startup-cost-v1 unit=microseconds mutation=none");
    for (unsigned index = 0; index < iterations; ++index) {
        uint64_t manifest = 0, identity = 0, binding_time = 0, ipc = 0, verify = 0, select = 0, whole = 0;
        std::string error, key;
        nativeprofile::auth::WipeString wipe(key);
        nativeprofile::auth::Identity device;
        nativeprofile::auth::Binding binding;
        nativeprofile::cache::Json response;
        nativeprofile::cache::Snapshot snapshot, complete;
        const bool valid_manifest = measure(manifest, [&] {
            return nativeprofile::auth::verify_manifest(nativeprofile::auth::kActiveModule, error);
        });
        const bool valid_identity = valid_manifest && measure(identity, [&] {
            device = nativeprofile::auth::collect_identity();
            return !device.cpuid.empty() && device.device_hash.size() == 64;
        });
        const bool bound = valid_identity && measure(binding_time, [&] {
            return nativeprofile::auth::load_binding(device, binding, key, error);
        });
        const bool received = bound && measure(ipc, [&] {
            return nativeprofile::cache::call({{"operation", "get"}}, response, error) &&
                response.contains("envelope") && response["envelope"].is_string();
        });
        const bool verified = received && measure(verify, [&] {
            return nativeprofile::cache::verify(response["envelope"].get<std::string>(),
                nativeprofile::auth::public_key(), binding, snapshot, error) && snapshot.allow;
        });
        bool matched = false;
        const bool selected = verified && measure(select, [&] {
            matched = nativeprofile::select_profile(snapshot.config.dump(), argv[1], 0).matched;
            return true;
        });
        const bool complete_ok = selected && measure(whole, [&] {
            return nativeprofile::cache::get(nativeprofile::auth::kActiveModule, complete, error);
        });
        printf("sample=%u ok=%d matched=%d manifest_us=%llu identity_us=%llu binding_us=%llu daemon_ipc_us=%llu envelope_us=%llu selection_us=%llu whole_get_us=%llu\n",
            index, complete_ok, matched, static_cast<unsigned long long>(manifest),
            static_cast<unsigned long long>(identity), static_cast<unsigned long long>(binding_time),
            static_cast<unsigned long long>(ipc), static_cast<unsigned long long>(verify),
            static_cast<unsigned long long>(select), static_cast<unsigned long long>(whole));
        if (!complete_ok) {
            printf("failed_stage=%s\n", !valid_manifest ? "manifest" : !valid_identity ? "identity" :
                !bound ? "binding" : !received ? "daemon_ipc" : !verified ? "envelope" : "whole_get");
            return 1;
        }
    }
    return 0;
}
