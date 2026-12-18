#define NATIVEPROFILE_STANDALONE
#define main unused_nativeprofile_main
#include "runtime.cpp"
#undef main
#include <cstdarg>
#include <sys/ioctl.h>

static unsigned text_reads, query_calls;
static int fault;
extern "C" FILE *__real_fopen(const char *, const char *);
extern "C" int __real_ioctl(int, unsigned long, ...);

/** Count only full proc-map scans at the real grouping call site, without changing its data. */
extern "C" FILE *__wrap_fopen(const char *path, const char *mode) {
    if (!strcmp(path, "/proc/self/maps")) ++text_reads;
    return __real_fopen(path, mode);
}

/** Inject unsupported or partially denied map queries; every other kernel request is passed through. */
extern "C" int __wrap_ioctl(int fd, unsigned long command, ...) {
    va_list args; va_start(args, command); void *argument = va_arg(args, void *); va_end(args);
    if ((command & 0xffff) == 0x6611) {
        ++query_calls;
        if (fault == 1 || (fault == 2 && query_calls > 1)) { errno = fault == 1 ? ENOTTY : EACCES; return -1; }
    }
    return __real_ioctl(fd, command, argument);
}

/** Compare every real grouping decision, including removal entries and file offsets. */
bool same_edits(const std::map<std::string, std::vector<Edit>> &left,
                const std::map<std::string, std::vector<Edit>> &right) {
    if (left.size() != right.size()) return false;
    for (const auto &[path, changes] : left) {
        auto other = right.find(path);
        if (other == right.end() || other->second.size() != changes.size()) return false;
        for (size_t i = 0; i < changes.size(); ++i) {
            const auto &a = changes[i]; const auto &b = other->second[i];
            if (a.offset != b.offset || a.key != b.key || a.value != b.value || a.remove != b.remove) return false;
        }
    }
    return true;
}

/** Exercise the production edit grouping with actual device properties and deterministic ioctl failures. */
int main() {
    if (geteuid()) return 77;
    std::string input; char buffer[4096];
    for (;;) { auto count = read(0, buffer, sizeof(buffer)); if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break; input.append(buffer, count); if (input.size() > 1024 * 1024) return 78; }
    const auto response = nlohmann::ordered_json::parse(input, nullptr, false);
    if (!response.is_object() || !response.value("ok", false) || !response.contains("config")) return 79;
    auto profile = nativeprofile::select_process_profile(response["config"].dump(), "com.reveny.nativecheck", 0, false);
    omit_unavailable_version_aliases(profile);
    nativeprofile::add_vendor_identity_overrides(profile, vendor_identity_mask(profile));
    nativeprofile::add_vivo_identity_overrides(profile, vivo_identity_mask(profile));
    if (!profile.matched) return 80;
    (void)profile_edits(profile);
    unsigned failures = 0;
    for (int scenario : {0, 1, 2}) {
        fault = scenario;
        for (unsigned trial = 0; trial < 5; ++trial) {
            const auto started = observed_clock_us();
            const auto expected = profile_edits(profile, property_mappings());
            const auto legacy_us = observed_clock_us() - started;
            text_reads = query_calls = 0;
            const auto candidate_started = observed_clock_us();
            const auto actual = profile_edits(profile);
            const auto candidate_us = observed_clock_us() - candidate_started;
            const bool equal = same_edits(expected, actual);
            bool bounded;
            if (sizeof(uintptr_t) == 8 && scenario == 0) bounded = query_calls > 0 && text_reads == 0;
            else bounded = text_reads == 1;
            failures += !equal || !bounded;
            printf("scenario=%d trial=%u equal=%d bounded=%d text_reads=%u queries=%u legacy_us=%llu candidate_us=%llu\n",
                scenario, trial, equal, bounded, text_reads, query_calls, (unsigned long long)legacy_us, (unsigned long long)candidate_us);
        }
    }
    fault = 0;
    printf("property_query_failures=%u\n", failures);
    return failures ? 1 : 0;
}
