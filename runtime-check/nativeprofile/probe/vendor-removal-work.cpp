#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <string>
#include <utility>
#include <vector>
#include <sys/system_properties.h>
#include "worker-affinity.hpp"
static unsigned na_test_policy_calls;
#include "vendor-identity-observed.hpp"
#include "vendor-identity-legacy.hpp"

using Entry = std::pair<std::string, std::string>;

/** Measure actual predicate work without changing the property service or the module configuration. */
static uint64_t clock_us() {
    timespec value{};
    clock_gettime(CLOCK_MONOTONIC, &value);
    return static_cast<uint64_t>(value.tv_sec) * 1000000 + value.tv_nsec / 1000;
}

/** Evaluate the unchanged legacy policy for every live value, including source-value vendor gates. */
static std::vector<bool> legacy(const nativeprofile::Profile &profile, const std::vector<Entry> &entries) {
    std::vector<bool> result;
    for (const auto &[key, value] : entries) result.push_back(na_legacy::remove_vendor_property(profile, key, value));
    return result;
}

/** Select the current production predicate; the legacy adapter makes pre-fix work measurable. */
static std::vector<bool> current(const nativeprofile::Profile &profile, const std::vector<Entry> &entries) {
    std::vector<bool> result;
#ifdef NA_VENDOR_SNAPSHOT
    const nativeprofile::VendorRemovalPolicy policy(profile);
    for (const auto &[key, value] : entries) result.push_back(policy.removes(key, value));
#else
    for (const auto &[key, value] : entries) result.push_back(nativeprofile::remove_vendor_property(profile, key, value));
#endif
    return result;
}

/** Regress all real property decisions and bound policy derivation per complete enumeration. */
int main() {
    (void)apply_startup_worker_affinity();
    std::vector<Entry> entries;
    const int enumerated = __system_property_foreach([](const prop_info *property, void *cookie) {
        __system_property_read_callback(property, [](void *cookie, const char *key, const char *value, uint32_t) {
            static_cast<std::vector<Entry> *>(cookie)->emplace_back(key, value);
        }, cookie);
    }, &entries);
    if (enumerated || entries.size() < 100) return 2;
    for (const auto &key : {"ro.vendor.feature.brand.internal", "ro.build.user", "ro.security.signature_key"})
        for (const auto &value : {"nubia", "OnePlus", "vivo", "ordinary", ""}) entries.emplace_back(key, value);
    for (const auto &key : {"ro.vendor.notoplus.flag", "ro.vendor.oplus.flag", "ro.vendor.oplusx.flag",
                            "ro.vivo.flag", "ro.vendor.feature.zte_flag", "ro.vendor.feature.ztex_flag"})
        entries.emplace_back(key, "1");
    unsigned failures = 0, decisions = 0;
    uint64_t durations[7]{};
    nativeprofile::Profile profile;
    profile.matched = true;
    for (unsigned index = 0; index < 56; ++index)
        profile.properties.emplace_back("ro.na.test.field" + std::to_string(index), "value");
    profile.properties.emplace_back("ro.product.brand", "HUAWEI");
    profile.properties.emplace_back("ro.product.manufacturer", "HUAWEI");
    profile.properties.emplace_back("ro.product.model", "SCA-AL00");
    for (unsigned sample = 0; sample < 7; ++sample) {
        na_test_policy_calls = 0;
        const auto begin = clock_us();
        const auto result = current(profile, entries);
        durations[sample] = clock_us() - begin;
        const unsigned calls = na_test_policy_calls;
        const auto legacy_begin = clock_us();
        const auto expected = legacy(profile, entries);
        const auto legacy_elapsed = clock_us() - legacy_begin;
        const bool equal = result == expected;
        failures += !equal;
        failures += calls > 3;
        printf("sample=%u entries=%zu policy_derivations=%u duration_us=%llu legacy_us=%llu same_decisions=%d\n", sample,
            entries.size(), calls, static_cast<unsigned long long>(durations[sample]),
            static_cast<unsigned long long>(legacy_elapsed), equal);
    }
    for (const auto &identity : {"HUAWEI", "OnePlus", "vivo", "nubia", "ZTE", "RedMagic", ""}) {
        auto candidate = profile;
        for (auto &property : candidate.properties)
            if (property.first == "ro.product.brand" || property.first == "ro.product.manufacturer" || property.first == "ro.product.model")
                property.second = identity;
        for (const bool matched : {false, true}) {
            candidate.matched = matched;
            failures += current(candidate, entries) != legacy(candidate, entries);
            decisions += entries.size();
        }
    }
    std::sort(durations, durations + 7);
    printf("vendor_removal_work_failures=%u equivalence_decisions=%u median_us=%llu\n", failures,
        decisions, static_cast<unsigned long long>(durations[3]));
    return failures ? 1 : 0;
}
