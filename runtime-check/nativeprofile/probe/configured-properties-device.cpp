#define NATIVEPROFILE_STANDALONE
#define main unused_nativeprofile_main
#include "runtime.cpp"
#undef main
#include <grp.h>

/** Verify the production prepared view in a disposable namespace under the actual target app's UID and domain. */
int main(int argc, char **argv) {
    if (argc != 3 || geteuid()) return 77;
    const auto uid = atoi(argv[1]);
    const std::string domain = argv[2];
    std::string input; char buffer[4096];
    for (;;) { const auto count = read(0, buffer, sizeof(buffer)); if (count <= 0) break; input.append(buffer, count); if (input.size() > 1024 * 1024) return 78; }
    const auto response = nlohmann::ordered_json::parse(input, nullptr, false);
    if (!response.is_object() || !response.value("ok", false)) return 79;
    auto profile = nativeprofile::select_process_profile(response["config"].dump(), "com.liuzh.deviceinfo", 0, false);
    omit_unavailable_version_aliases(profile);
    if (!profile.matched || profile.explicit_properties.size() != 152) return 80;
    const auto started = observed_clock_us();
    const auto edits = profile_edits(profile);
    printf("edits_us=%llu areas=%zu\n", (unsigned long long)(observed_clock_us() - started), edits.size()); fflush(stdout);
    uint64_t warm[5]{};
    for (unsigned trial = 0; trial < 5; ++trial) {
        const auto before = observed_clock_us(); const auto repeated = profile_edits(profile);
        warm[trial] = observed_clock_us() - before;
        if (repeated.size() != edits.size()) return 86;
    }
    std::sort(warm, warm + 5);
    printf("routing_warm_median_us=%llu\n", (unsigned long long)warm[2]); fflush(stdout);
    if (!__system_property_find("ro.product.model") || unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return 81;
    NamespaceRequest request{}; request.property_reload = 1;
    SharedStatus status{}; status.property_verified = 1;
    const auto staged = initialize_properties(request, profile, edits, &status);
    printf("staged=%d failure_stage=%d area=%s errno=%d\n",staged,status.property_failure_stage,status.property_failure_area,errno); fflush(stdout);
    if (staged != 2) return 82;
    if (apply_shared_areas(profile) < 0 || !properties_match(profile)) return 84;
    const int domain_fd = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
    if (domain_fd < 0 || setgroups(0, nullptr) || setresgid(uid, uid, uid) || setresuid(uid, uid, uid) ||
        write(domain_fd, domain.c_str(), domain.size()) != static_cast<ssize_t>(domain.size())) { printf("credentials_failed errno=%d uid=%u\n",errno,getuid()); return 85; }
    close(domain_fd);
    unsigned failures = 0;
    for (const auto &property : profile.properties) {
        char actual[PROP_VALUE_MAX]{};
        __system_property_get(property.first.c_str(), actual);
        if (property.second != actual) { ++failures; printf("FAIL key=%s readable=%d actual_size=%zu expected_size=%zu\n",property.first.c_str(),__system_property_find(property.first.c_str()) != nullptr,strlen(actual),property.second.size()); }
    }
    printf("RESULT configured=%zu checks=%zu failures=%u uid=%u elapsed_us=%llu\n",profile.explicit_properties.size(),profile.properties.size(),failures,getuid(),(unsigned long long)(observed_clock_us()-started));
    fflush(stdout);
    _exit(failures ? 1 : 0);
}
