// Disposable integration harness: production property transaction in a new, private mount namespace.
#define NATIVEPROFILE_STANDALONE
#define main nativeprofile_legacy_probe_main
#include "../runtime.cpp"
#include <pthread.h>
#include <sstream>
#undef main

/** Count only cross-vendor entries visible through bionic enumeration; never print their values. */
size_t vendor_count(const nativeprofile::Profile &profile) {
    struct Count { const nativeprofile::Profile &profile; size_t count; } count{profile, 0};
    const int result = __system_property_foreach([](const prop_info *pi, void *cookie) {
        __system_property_read_callback(pi, [](void *cookie, const char *name, const char *, uint32_t) {
            auto &count = *static_cast<Count *>(cookie);
            if (nativeprofile::remove_vendor_property(count.profile, name)) ++count.count;
        }, cookie);
    }, &count);
    return result == 0 ? count.count : SIZE_MAX;
}

/** Check a newly created thread sees the remapped identity and no cross-vendor properties. */
bool thread_view(const nativeprofile::Profile &profile) {
    struct View { const nativeprofile::Profile &profile; bool valid = false; } view{profile};
    pthread_t thread;
    if (pthread_create(&thread, nullptr, [](void *cookie) -> void * {
        auto &view = *static_cast<View *>(cookie);
        view.valid = properties_match(view.profile) && vendor_count(view.profile) == 0;
        return nullptr;
    }, &view)) return false;
    return pthread_join(thread, nullptr) == 0 && view.valid;
}

/** Check a fresh getprop exec sees the bound files, including vendor enumeration, not inherited mappings. */
bool child_view(const nativeprofile::Profile &profile) {
    int fds[2];
    if (pipe2(fds, O_CLOEXEC)) return false;
    const pid_t child = fork();
    if (!child) {
        close(fds[0]); dup2(fds[1], STDOUT_FILENO); close(fds[1]);
        execl("/system/bin/getprop", "getprop", nullptr);
        _exit(127);
    }
    close(fds[1]);
    std::string output;
    char buffer[4096];
    ssize_t size;
    while ((size = read(fds[0], buffer, sizeof(buffer))) != 0) {
        if (size < 0) { if (errno == EINTR) continue; break; }
        if (output.size() + size > 2 * 1024 * 1024) break;
        output.append(buffer, size);
    }
    close(fds[0]);
    int status = 0;
    if (child < 0 || waitpid(child, &status, 0) < 0) return false;
    if (size != 0 || !WIFEXITED(status) || WEXITSTATUS(status)) {
        fprintf(stderr, "child_capture incomplete=%d bytes=%zu status=%d\n", size != 0, output.size(), status);
        return false;
    }
    std::istringstream lines(output);
    std::string line;
    bool brand = false;
    while (std::getline(lines, line)) {
        if (line == "[ro.product.brand]: [HUAWEI]") brand = true;
        const auto end = line.find("]: [");
        // getprop emits multiline values literally (e.g. boot.reason.history); only header lines contain keys.
        if (line.empty() || line[0] != '[' || end == std::string::npos) continue;
        if (nativeprofile::remove_vendor_property(profile, line.substr(1, end - 1))) {
            fprintf(stderr, "child_vendor key=%s\n", line.substr(1, end - 1).c_str());
            return false;
        }
    }
    if (!brand) fprintf(stderr, "child_brand not_matched=1\n");
    return brand;
}

/** Exercise actual production bind/reload/pruning/rollback without changing any installed module or global namespace. */
int main() {
    if (getuid() != 0 || unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return 20;
    const std::string config = R"({"schema":1,"enabled":true,"cpu_enabled":false,"profiles":{"check":{"device":{"MODEL":"SCA-AL00","MANUFACTURER":"HUAWEI","FINGERPRINT":"HUAWEI/SCA-AL00/SCA-AL00:15/OHOS.6.1.1.125/6.1.1.125:user/release-keys"}}},"targets":[{"package":"io.na.check","profile":"check"}]})";
    auto profile = nativeprofile::select_profile(config, "io.na.check", 0);
    omit_unavailable_version_aliases(profile);
    const auto before = vendor_count(profile);
    char original_brand[PROP_VALUE_MAX]{};
    __system_property_get("ro.product.brand", original_brand);
    SavedPropertyMappings originals;
    if (!originals.capture(profile)) return 21;
    auto *state = static_cast<SharedStatus *>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (state == MAP_FAILED) return 22;
    state->property_result = -100;
    const pid_t worker = fork();
    if (!worker) {
        NamespaceRequest request{}; request.pid = getppid();
        const auto edits = profile_edits(profile);
        const int result = initialize_properties(request, profile, edits, state);
        __atomic_store_n(&state->property_result, result, __ATOMIC_RELEASE);
        _exit(result == 2 ? 0 : 1);
    }
    if (worker < 0) return 23;
    int result = -100;
    for (int attempt = 0; attempt < 500 && result == -100; ++attempt) {
        usleep(10000); result = __atomic_load_n(&state->property_result, __ATOMIC_ACQUIRE);
    }
    const int reloaded = result == 1 ? reload_bound_areas(profile, &originals) : -1;
    const auto after = vendor_count(profile);
    const bool verified = reloaded >= 0 && properties_match(profile) && vendor_properties_absent(profile) && after == 0;
    __atomic_store_n(&state->property_verified, verified ? 1 : -1, __ATOMIC_RELEASE);
    int status = 0; waitpid(worker, &status, 0);
    const bool thread = verified && thread_view(profile);
    const bool child = verified && child_view(profile);
    const bool restored = originals.restore();
    char restored_brand[PROP_VALUE_MAX]{};
    __system_property_get("ro.product.brand", restored_brand);
    const auto restored_count = vendor_count(profile);
    const bool rollback = restored && restored_count == before && !strcmp(original_brand, restored_brand);
    printf("worker=%d reloaded=%d vendor_before=%zu vendor_after=%zu thread=%d child=%d rollback=%d\n",
        state->property_result, reloaded, before, after, thread, child, rollback);
    munmap(state, 4096);
    return verified && thread && child && rollback && WIFEXITED(status) && !WEXITSTATUS(status) ? 0 : 1;
}
