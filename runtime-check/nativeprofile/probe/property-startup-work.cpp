#define NATIVEPROFILE_STANDALONE
#define main unused_nativeprofile_main
#include "runtime.cpp"
#undef main

struct StartupWork { uint64_t select, originals, rollback, maps, backend; size_t mappings, paths; int available; };

/** Measure only existing startup operations in an isolated zygote-domain helper; no views are installed. */
int main() {
    if (geteuid()) return 77;
    std::string input; char buffer[4096];
    for (;;) {
        const auto size = read(0, buffer, sizeof(buffer));
        if (size < 0 && errno == EINTR) continue;
        if (size <= 0) break;
        input.append(buffer, size);
        if (input.size() > 1024 * 1024) return 78;
    }
    const auto response = nlohmann::ordered_json::parse(input, nullptr, false);
    if (!response.is_object() || !response.value("ok", false) || !response.contains("config")) return 79;
    const auto config = response["config"].dump();
    auto *measurements = static_cast<StartupWork *>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (measurements == MAP_FAILED) return 79;
    const auto child = fork();
    if (child < 0) return 79;
    if (child > 0) {
        int status = 0;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
        if (!WIFEXITED(status) || WEXITSTATUS(status)) return 80;
        for (int trial = 0; trial < 15; ++trial) {
            const auto &row = measurements[trial];
            printf("WORK trial=%d select_us=%llu originals_us=%llu rollback_us=%llu maps_us=%llu backend_us=%llu mappings=%zu paths=%zu backend=%d\n",
                trial, (unsigned long long)row.select, (unsigned long long)row.originals, (unsigned long long)row.rollback,
                (unsigned long long)row.maps, (unsigned long long)row.backend, row.mappings, row.paths, row.available);
        }
        munmap(measurements, 4096);
        return 0;
    }
    const char *context = "u:r:zygote:s0";
    const int attribute = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
    const bool labeled = attribute >= 0 && write(attribute, context, strlen(context)) == static_cast<ssize_t>(strlen(context));
    if (attribute >= 0) close(attribute);
    if (!labeled) return 80;
    for (int trial = 0; trial < 15; ++trial) {
        const auto started = observed_clock_us();
        auto profile = nativeprofile::select_process_profile(config, "com.liuzh.deviceinfo", 0, false);
        omit_unavailable_version_aliases(profile);
        nativeprofile::add_vendor_identity_overrides(profile, vendor_identity_mask(profile));
        nativeprofile::add_vivo_identity_overrides(profile, vivo_identity_mask(profile));
        const auto selected = observed_clock_us();
        auto original = profile; original.matched = false;
        for (auto &property : original.properties) {
            char value[PROP_VALUE_MAX]{};
            __system_property_get(property.first.c_str(), value);
            property.second = value;
        }
        const auto saved = observed_clock_us();
        const auto paths = mapped_property_paths();
        const auto captured = observed_clock_us();
        const auto maps = property_mappings();
        const auto mapped = observed_clock_us();
        const auto backend = nativeprofile::cpu_backend();
        const auto queried = observed_clock_us();
        measurements[trial] = {selected-started, saved-selected, captured-saved, mapped-captured,
                              queried-mapped, maps.size(), paths.size(), backend.available};
        if (!profile.matched || paths.empty() || maps.empty()) return 81;
    }
    return 0;
}
