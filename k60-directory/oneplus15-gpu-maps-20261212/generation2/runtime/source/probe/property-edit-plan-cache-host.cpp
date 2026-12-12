#include "runtime/property-edit-plan-cache.hpp"
#include <atomic>
#include <cstdio>
#include <thread>
#if defined(__unix__) || defined(__ANDROID__)
#include <sys/wait.h>
#include <unistd.h>
#endif

struct EditPlanRecord { size_t offset; std::string key, value; bool remove = false; };
using Plan = std::map<std::string, std::vector<EditPlanRecord>>;
using Cache = nativeprofile::property_plan::Cache<Plan>;
using Generation = nativeprofile::property_plan::Generation;
static unsigned checks, failures;

/** Keep independent failure evidence for each invariant rather than stopping after a cache miss. */
static void check(bool passed, const char *name) {
    ++checks; failures += !passed;
    printf("%s %s\n", passed ? "PASS" : "FAIL", name);
}

/** Model only deterministic property-edit output; every cache decision still uses the production class. */
static Plan plan(const nativeprofile::Profile &profile, const std::string &value) {
    return {{"/dev/__properties__/test", {{16, profile.key, value, !profile.matched}}}};
}

/** Use an uncached control to prove repeated-computation checks distinguish the original call pattern. */
template <typename Store, typename Capture, typename Build>
static Plan read(Store &store, const nativeprofile::Profile &profile, Capture capture, Build build) {
#ifdef NA_PROPERTY_PLAN_REFERENCE_CONTROL
    (void)store; (void)profile; (void)capture;
    return build();
#else
    return store.read(profile, capture, build);
#endif
}

/** Force a contended try-lock without exposing or changing the production cache's private state. */
struct BusyMutex {
    static bool busy;
    std::mutex actual;
    /** Match mutex ownership while allowing deterministic contention in this fixture. */
    bool try_lock() { return !busy && actual.try_lock(); }
    /** Release only a lock acquired by this same unique_lock. */
    void unlock() { actual.unlock(); }
};
bool BusyMutex::busy = false;

/** Exercise generation and keyword-policy changes, ownership, bounds, contention and fork behavior. */
int main() {
    nativeprofile::Profile profile;
    profile.matched = true; profile.key = "original";
    profile.properties = {{"ro.product.model", "value"}};
    profile.explicit_properties = {"ro.product.model"};
    profile.remove_properties = {"ro.legacy.*", "ro.other"};
    Generation generation{true, 10, 100, 200, "routing-bytes"};
    Cache cache;
    unsigned builds = 0;
    std::string value = "original";
    const auto capture = [&] { return generation; };
    const auto build = [&] { ++builds; return plan(profile, value); };
    const auto first = read(cache, profile, capture, build);
    check(builds == 1 && first.begin()->second[0].value == value, "cold_plan_uses_original_computation");
    auto repeated = read(cache, profile, capture, build);
    check(builds == 1, "exact_repeated_plan_avoids_live_reenumeration");
    repeated.begin()->second[0].value = "caller-write";
    check(read(cache, profile, capture, build).begin()->second[0].value == value, "returned_plans_own_independent_bytes");
    /** Every property-policy input must independently force a fresh computation. */
    const auto expect_miss = [&](const char *name) {
        const auto before = builds;
        const auto result = read(cache, profile, capture, build);
        check(builds == before + 1 && result.begin()->second[0].value == value, name);
    };
    profile.properties[0].second = "changed"; expect_miss("assignment_value_changes_invalidate");
    profile.properties[0].first = "ro.other.model"; expect_miss("assignment_name_changes_invalidate");
    profile.explicit_properties.clear(); expect_miss("explicit_property_precedence_changes_invalidate");
    std::reverse(profile.remove_properties.begin(), profile.remove_properties.end()); expect_miss("removal_order_changes_invalidate");
    profile.remove_properties.push_back("ro.new"); expect_miss("removal_rule_changes_invalidate");
    profile.remove_property_keywords.emplace(); expect_miss("missing_to_empty_keywords_invalidates");
    profile.remove_property_keywords->push_back("nubia"); expect_miss("keyword_rule_changes_invalidate");
    profile.remove_property_keywords->front() = "custombrand"; expect_miss("keyword_value_changes_invalidate");
    profile.remove_property_keywords.reset(); expect_miss("keywords_to_legacy_defaults_invalidates");
    profile.grouped_property_removal = true; expect_miss("group_mode_disables_legacy_defaults_and_invalidates");
    profile.grouped_property_removal = false; expect_miss("returning_to_legacy_defaults_invalidates");
    profile.key = "another"; expect_miss("profile_identity_changes_invalidate");
    profile.matched = false; expect_miss("restoration_or_unmatched_profiles_do_not_reuse_matched_edits");
    profile.matched = true; expect_miss("returning_to_matched_profile_recomputes");
    ++generation.serial; value = "new-property-value"; expect_miss("live_property_updates_invalidate");
    ++generation.mount_namespace; expect_miss("changed_mount_namespace_invalidates");
    ++generation.owner_pid; expect_miss("fork_or_new_process_identity_invalidates");
    generation.contexts[0] ^= 1; expect_miss("same_length_routing_byte_changes_invalidate");
    generation.available = false; expect_miss("unavailable_generation_uses_full_original_path");
    expect_miss("unavailable_generation_never_becomes_a_hit");
    generation.available = true; generation.mount_namespace = 0; expect_miss("missing_namespace_uses_original_path");
    generation.mount_namespace = 100; generation.owner_pid = 0; expect_miss("missing_original_owner_uses_original_path");
    generation.owner_pid = 200; generation.serial = 0; expect_miss("uninitialized_property_generation_uses_original_path");
    generation.serial = UINT32_MAX; expect_miss("unavailable_property_generation_uses_original_path");
    generation.serial = 10; generation.contexts.assign(1024 * 1024 + 1, 'x');
    expect_miss("oversized_routing_bytes_are_not_retained");
    expect_miss("oversized_routing_bytes_recompute_again");
    generation.contexts = "routing-bytes";
    Cache large;
    unsigned large_builds = 0;
    const auto large_build = [&] { ++large_builds; return plan(profile, std::string(2 * 1024 * 1024 + 1, 'x')); };
    read(large, profile, capture, large_build); read(large, profile, capture, large_build);
    check(large_builds == 2, "oversized_plan_is_returned_but_not_cached");
    Cache many;
    unsigned many_builds = 0;
    const auto many_build = [&] { ++many_builds; auto result = plan(profile, value); result.begin()->second.resize(8193); return result; };
    read(many, profile, capture, many_build); read(many, profile, capture, many_build);
    check(many_builds == 2, "excessive_edit_count_is_not_cached");
    Cache wide;
    unsigned wide_builds = 0;
    /** Empty containers also consume retained memory and must obey an independent count bound. */
    const auto wide_build = [&] {
        ++wide_builds; Plan result;
        for (unsigned index = 0; index < 513; ++index)
            result.emplace(std::to_string(index), std::vector<EditPlanRecord>{});
        return result;
    };
    read(wide, profile, capture, wide_build); read(wide, profile, capture, wide_build);
    check(wide_builds == 2, "excessive_empty_area_count_is_not_cached");
    profile.properties[0].second.assign(65537, 'x');
    const auto before_large_key = builds;
    read(cache, profile, capture, build); read(cache, profile, capture, build);
    check(builds == before_large_key + 2, "oversized_profile_key_is_not_retained");
    profile.properties.assign(4097, {"", ""});
    const auto before_wide_key = builds;
    read(cache, profile, capture, build); read(cache, profile, capture, build);
    check(builds == before_wide_key + 2, "excessive_empty_profile_field_count_is_not_retained");
    profile.properties = {{"ro.product.model", "value"}};
    Cache racing;
    unsigned captures = 0;
    const auto racing_capture = [&] { auto result = generation; if (++captures % 2 == 0) ++result.serial; return result; };
    const auto before_race = builds;
    read(racing, profile, racing_capture, build); read(racing, profile, racing_capture, build);
    check(builds == before_race + 2, "generation_race_during_build_does_not_cache_the_plan");
    Cache hit_race;
    read(hit_race, profile, capture, build);
    captures = 0; value = "changed-during-copy";
    check(read(hit_race, profile, racing_capture, build).begin()->second[0].value == value,
          "generation_race_after_hit_copy_returns_fresh_computation");
    nativeprofile::property_plan::Cache<Plan, BusyMutex> contended;
    BusyMutex::busy = true;
    const auto before_contention = builds;
    read(contended, profile, capture, build);
    check(builds == before_contention + 1, "contended_or_inherited_lock_falls_back_without_waiting");
    BusyMutex::busy = false;
    Cache concurrent;
    const auto fixed_profile = profile;
    const auto fixed_generation = generation;
    std::atomic<unsigned> invalid{0};
    std::vector<std::thread> threads;
    for (unsigned index = 0; index < 8; ++index) threads.emplace_back([&] {
        for (unsigned iteration = 0; iteration < 20; ++iteration) {
            auto result = read(concurrent, fixed_profile, [&] { return fixed_generation; }, [&] { return plan(fixed_profile, "shared"); });
            if (result.begin()->second[0].value != "shared") ++invalid;
            result.begin()->second[0].value = "independent";
        }
    });
    for (auto &thread : threads) thread.join();
    check(invalid == 0, "concurrent_returns_remain_independent_and_exact");
#if defined(__unix__) || defined(__ANDROID__)
    Cache forked;
    /** The production wrapper always captures the live process ID rather than inheriting an owner token. */
    const auto live_capture = [&] { auto result = generation; result.owner_pid = getpid(); return result; };
    read(forked, profile, live_capture, [&] { return plan(profile, "parent"); });
    const auto child = fork();
    if (child == 0) {
        alarm(2);
        const auto result = read(forked, profile, live_capture, [&] { return plan(profile, "child"); });
        _exit(result.begin()->second[0].value == "child" ? 0 : 1);
    }
    int status = 0;
    const bool waited = child > 0 && waitpid(child, &status, 0) == child;
    check(waited && WIFEXITED(status) && WEXITSTATUS(status) == 0, "real_fork_recomputes_instead_of_reusing_parent_edits");
#endif
    printf("RESULT checks=%u failures=%u\n", checks, failures);
    return failures ? 1 : 0;
}
