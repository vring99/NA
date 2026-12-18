#define NATIVEPROFILE_STANDALONE
#define main unused_nativeprofile_main
#include "runtime.cpp"
#undef main

static const char *source_path = nullptr;
static bool buffered = false;
extern "C" FILE *__real_fopen(const char *, const char *);

/** Redirect only the fixture's maps source; buffer selection is confined to this disposable benchmark. */
extern "C" FILE *__wrap_fopen(const char *path, const char *mode) {
    const bool maps = !strcmp(path, "/proc/self/maps");
    FILE *file = __real_fopen(maps && source_path ? source_path : path, mode);
    if (file && maps && buffered) setvbuf(file, nullptr, _IOFBF, 65536);
    return file;
}

/** Compare complete mapping results and interleaved timings against one unchanged real process map. */
int main(int argc, char **argv) {
    if (argc != 2 || geteuid()) return 77;
    const auto path = "/proc/" + std::string(argv[1]) + "/maps";
    source_path = path.c_str();
    buffered = false; const auto expected = property_mappings();
    if (expected.empty()) return 78;
    unsigned failures = 0;
    for (unsigned trial = 0; trial < 24; ++trial) {
        buffered = (trial % 2) != 0;
        const auto start = observed_clock_us();
        const auto actual = property_mappings();
        const auto elapsed = observed_clock_us() - start;
        bool same = actual.size() == expected.size();
        for (size_t i = 0; same && i < actual.size(); ++i)
            same = actual[i].start == expected[i].start && actual[i].end == expected[i].end &&
                actual[i].offset == expected[i].offset && actual[i].path == expected[i].path;
        if (!same) ++failures;
        printf("MAP_WORK trial=%u buffered=%d elapsed_us=%llu mappings=%zu same=%d\n", trial, buffered,
            (unsigned long long)elapsed, actual.size(), same);
    }
    return failures ? 1 : 0;
}
