#define NATIVEPROFILE_STANDALONE
#define main unused_nativeprofile_main
#include "runtime.cpp"
#undef main

static bool preparing;
static unsigned attempted_forks;
extern "C" pid_t __real_fork();

/** Fail only preparer forks in this disposable executable; other production operations remain real. */
extern "C" pid_t __wrap_fork() {
    if (preparing) { ++attempted_forks; errno = EAGAIN; return -1; }
    return __real_fork();
}

/** Check the actual memory preparation path without changing installed configuration or global properties. */
int main() {
    if (geteuid()) return 77;
    std::string input; char buffer[4096];
    for (;;) {
        const auto count = read(0, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0 || input.size() > 1048576) return 78;
        if (!count) break;
        input.append(buffer, count);
    }
    const auto response = nlohmann::ordered_json::parse(input, nullptr, false);
    if (!response.is_object() || !response.value("ok", false) || !response.contains("config")) return 79;
    const auto config = response["config"].dump();
    auto profile = nativeprofile::select_process_profile(config, "com.liuzh.deviceinfo", 0, false);
    omit_unavailable_version_aliases(profile);
    nativeprofile::add_vendor_identity_overrides(profile, vendor_identity_mask(profile));
    nativeprofile::add_vivo_identity_overrides(profile, vivo_identity_mask(profile));
    if (!profile.matched || access("/dev/na_file_view", F_OK)) return 80;
    char original[PROP_VALUE_MAX]{}; __system_property_get("ro.product.model", original);
    const auto edits = profile_edits(profile);
    NamespaceRequest request{}; request.property_reload = 1; request.uid = 10000;
    const auto key = prepared_properties_key(config, request, profile, edits);
    preparing = true;
    const auto begin = observed_clock_us();
    auto generation = PreparedProperties::create(key, request, profile, edits);
    const auto elapsed = observed_clock_us() - begin;
    preparing = false;
    char after[PROP_VALUE_MAX]{}; __system_property_get("ro.product.model", after);
    unsigned checks = 0, failures = 0;
    const auto check = [&](bool passed, const char *name) {
        ++checks; failures += !passed;
        printf("%s %s\n", passed ? "PASS" : "FAIL", name);
    };
    check(attempted_forks == 0, "memory_generation_never_forks_a_preparer");
    check(bool(generation), "generation_completes_while_preparer_forks_are_denied");
    check(!strcmp(original, after), "global_property_bytes_remain_unchanged");
    if (generation) {
        check(generation->file_view_only && generation->tree < 0 && generation->space < 0,
              "memory_generation_retains_no_staging_mount_or_namespace");
        check(generation->source.unchanged(), "every_original_source_still_matches");
        nativeprofile::file_view::Session session;
        check(!generation->register_files(session, key + "wrong") && errno == ESTALE,
              "different_generation_key_remains_rejected");
        check(generation->clone(key, true, false) < 0 && errno == EPERM,
              "memory_generation_cannot_be_installed_as_directory_mount");
        check(generation->complete(edits, true), "actual_retained_bytes_labels_and_metadata_are_valid");
        bool sealed = true, protected_bytes = true, dense = true, owned = true;
        std::vector<int> descriptors;
        for (const auto &[name, fd] : generation->memory_files) {
            descriptors.push_back(fd);
            const int flags = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
            sealed = sealed && fcntl(fd, F_GET_SEALS) == flags && (fcntl(fd, F_GETFD) & FD_CLOEXEC);
            char altered = 'x'; errno = 0;
            protected_bytes = protected_bytes && pwrite(fd, &altered, 1, 0) < 0 && errno == EPERM;
            struct stat info{};
            if (fstat(fd, &info)) { dense = false; continue; }
            std::string bytes(static_cast<size_t>(info.st_size), '\0');
            std::vector<nativeprofile::property_area::Entry> entries;
            dense = dense && pread(fd, bytes.data(), bytes.size(), 0) == static_cast<ssize_t>(bytes.size()) &&
                nativeprofile::property_area::inspect(bytes.data(), bytes.size(), entries, true);
            const int copy = generation->open_prepared(name);
            owned = owned && copy >= 0 && copy != fd && (fcntl(copy, F_GETFD) & FD_CLOEXEC);
            if (copy >= 0) close(copy);
        }
        check(sealed && !descriptors.empty(), "every_prepared_file_is_fully_sealed_and_close_on_exec");
        check(protected_bytes, "retained_file_bytes_cannot_be_modified");
        check(dense, "every_final_property_trie_is_complete_and_dense");
        check(owned, "callers_receive_independently_owned_descriptors");
        auto incorrect = edits;
        for (auto &[path, changes] : incorrect) for (auto &edit : changes)
            if (!edit.remove && !edit.value.empty()) { edit.value = "incorrect-expected-value"; break; }
        check(!generation->complete(incorrect, true), "incorrect_required_values_remain_rejected");
        generation.reset();
        bool released = true;
        for (int fd : descriptors) { errno = 0; released = released && fcntl(fd, F_GETFD) < 0 && errno == EBADF; }
        check(released, "discarding_generation_releases_every_owned_data_descriptor");
    }
    printf("RESULT checks=%u failures=%u preparer_forks=%u generation_us=%llu\n", checks, failures,
           attempted_forks, static_cast<unsigned long long>(elapsed));
    return failures ? 1 : 0;
}
