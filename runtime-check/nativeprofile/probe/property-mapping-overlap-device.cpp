#define NATIVEPROFILE_STANDALONE
#define main unused_nativeprofile_main
#include "runtime.cpp"
#undef main
#include <atomic>
#include <thread>

static std::atomic<unsigned> map_reads{0}, early_reads{0};
static SharedStatus *watched;
extern "C" FILE *__real_fopen(const char *, const char *);

/** Observe the real maps read relative to the producer's readiness, leaving all file data unchanged. */
extern "C" FILE *__wrap_fopen(const char *path, const char *mode) {
    if (!strcmp(path, "/proc/self/maps")) {
        ++map_reads;
        if (watched && __atomic_load_n(&watched->property_result, __ATOMIC_ACQUIRE) == -100) ++early_reads;
    }
    return __real_fopen(path, mode);
}

/** Prove startup scans while the producer works and supplied snapshots do not trigger a second full scan. */
int main() {
    unsigned checks = 0, failures = 0;
    const auto check = [&](bool ok, const char *name) {
        ++checks; failures += !ok; printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    };
    char model[PROP_VALUE_MAX]{}; __system_property_get("ro.product.model", model);
    nativeprofile::Profile profile{}; profile.properties.push_back({"ro.product.model", model});
    for (int outcome : {1, -46}) {
        SharedStatus status{}; nativeprofile::startup::publish(&status.property_result, -100);
        map_reads = 0; early_reads = 0; watched = &status;
        std::thread producer([&] {
            const auto deadline = observed_clock_us() + 50000;
            while (!early_reads.load() && observed_clock_us() < deadline) usleep(100);
            nativeprofile::startup::publish(&status.property_result, outcome);
        });
        std::vector<Mapping> captured;
        const int result = await_property_view(&status, captured);
        producer.join(); watched = nullptr;
        check(result == outcome, "exact_producer_result_is_preserved");
        check(early_reads == 1 && map_reads == 1, "one_mapping_scan_overlaps_producer_before_readiness");
        check(!captured.empty(), "captured_all_original_property_mappings");
        const auto current = property_mappings();
        bool same = current.size() == captured.size();
        for (size_t index = 0; same && index != current.size(); ++index) {
            const auto &a = current[index], &b = captured[index];
            same = a.start == b.start && a.end == b.end && a.offset == b.offset && a.path == b.path;
        }
        check(same, "captured_paths_offsets_and_aliases_match_live_view");
        if (outcome > 0) {
            map_reads = 0;
            check(apply_shared_areas(profile, nullptr, &captured) == static_cast<int>(captured.size()),
                  "captured_view_remaps_all_original_aliases");
            check(map_reads == 0, "supplied_mapping_snapshot_has_no_second_scan");
            char actual[PROP_VALUE_MAX]{}; __system_property_get("ro.product.model", actual);
            check(!strcmp(model, actual), "property_value_is_preserved_after_remap");
            std::vector<Mapping> empty;
            map_reads = 0;
            check(apply_shared_areas(profile, nullptr, &empty) > 0 && map_reads == 1,
                  "unavailable_snapshot_keeps_original_scan_fallback");
        }
    }
    printf("RESULT checks=%u failures=%u\n", checks, failures);
    return failures ? 1 : 0;
}
