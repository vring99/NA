#define NATIVEPROFILE_STANDALONE
#define main unused_nativeprofile_main
#include "runtime.cpp"
#undef main
#include <cstdarg>

static unsigned checks, failures;
static bool refuse_builder;
static bool simulate_registration;
static unsigned stages, adds, staged_adds, commits;
static int registration_fault;
static std::string registration_area;
static bool advance_serial(const std::string &name);
extern "C" int __real_ioctl(int, unsigned long, ...);
extern "C" int __real_pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);

/** Simulate unavailable background workers only inside the disposable refresh regression executable. */
extern "C" int __wrap_pthread_create(pthread_t *thread, const pthread_attr_t *attr, void *(*start)(void *), void *arg) {
    return refuse_builder ? EAGAIN : __real_pthread_create(thread, attr, start, arg);
}

/** Inject an original-source race at the real registration boundary; never publish a real kernel rule here. */
extern "C" int __wrap_ioctl(int fd, unsigned long command, ...) {
    va_list arguments; va_start(arguments, command); void *argument = va_arg(arguments, void *); va_end(arguments);
    if (simulate_registration) {
        if (command == NA_FILE_VIEW_STAGE || command == NA_FILE_VIEW_BIND) {
            ++stages; staged_adds = 0; return 0;
        }
        if (command == NA_FILE_VIEW_ADD) {
            ++adds; ++staged_adds;
            if (registration_fault == 3 || registration_fault == 4) {
                errno = registration_fault == 3 ? EACCES : ESTALE; return -1;
            }
            if ((registration_fault == 1 && adds == 1) || (registration_fault == 2 && staged_adds == 1)) {
                if (!advance_serial(registration_area)) { errno = EIO; return -1; }
            }
            return 0;
        }
        if (command == NA_FILE_VIEW_COMMIT) { ++commits; errno = EACCES; return -1; }
    }
    return __real_ioctl(fd, command, argument);
}

/** Report explicit assertions for the real generation implementation, never inferred cache hits. */
static bool check_refresh(bool value, const char *name) {
    ++checks; failures += !value;
    printf("%s %s\n", value ? "PASS" : "FAIL", name); fflush(stdout);
    return value;
}

/** Exercise the old rebuild for the red control or the new previous-generation API for the green run. */
static std::shared_ptr<PreparedProperties> refresh_generation(const std::string &key, const NamespaceRequest &request,
        const nativeprofile::Profile &profile, const std::map<std::string, std::vector<Edit>> &edits,
        const std::shared_ptr<PreparedProperties> &previous) {
#ifdef NA_TEST_LEGACY_REFRESH
    return PreparedProperties::create(key, request, profile, edits);
#else
    return PreparedProperties::create(key, request, profile, edits, previous);
#endif
}

/** Count exact retained shmem inode reuse; descriptor-number reuse is not evidence of immutable data reuse. */
static size_t shared_files(const PreparedProperties &before, const PreparedProperties &after) {
    size_t shared = 0;
    for (const auto &[name, fd] : before.memory_files) {
        const auto found = after.memory_files.find(name);
        struct stat left{}, right{};
        if (found != after.memory_files.end() && !fstat(fd, &left) && !fstat(found->second, &right) &&
            left.st_dev == right.st_dev && left.st_ino == right.st_ino) ++shared;
    }
    return shared;
}

/** Copy a captured original into this process's private property mount, preserving its complete bytes and metadata. */
static bool copy_source(const std::string &name, const prepared_probe::Source &source) {
    const auto path = "/dev/__properties__/" + name;
    const int fd = open(path.c_str(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    bool ok = !ftruncate(fd, source.metadata.st_size);
    for (const auto &span : source.retained->image().spans)
        ok = ok && pwrite(fd, span.bytes.data(), span.bytes.size(), span.offset) == static_cast<ssize_t>(span.bytes.size());
    const struct timespec stamp[2] = {source.metadata.st_atim, source.metadata.st_mtim};
    ok = ok && !fchown(fd, source.metadata.st_uid, source.metadata.st_gid) &&
        !fchmod(fd, source.metadata.st_mode & 0777) && !futimens(fd, stamp) &&
        !fsetxattr(fd, "security.selinux", source.label.data(), source.label.size(), 0);
    close(fd);
    return ok;
}

/** Change only a private fixture's area serial; no global Android property file is written. */
static bool advance_serial(const std::string &name) {
    const auto path = "/dev/__properties__/" + name;
    const int fd = open(path.c_str(), O_RDWR | O_CLOEXEC);
    uint32_t serial = 0;
    const bool read = fd >= 0 && pread(fd, &serial, sizeof(serial), 4) == sizeof(serial);
    serial += 2;
    const bool ok = read && pwrite(fd, &serial, sizeof(serial), 4) == sizeof(serial);
    if (fd >= 0) close(fd);
    return ok;
}

/** Exercise real source verification with a controlled unpublished session, including a change after ADD begins. */
static void registration_checks(const nativeprofile::Profile &profile, NamespaceRequest request,
        const std::map<std::string, std::vector<Edit>> &edits, const std::string &key) {
    request.pid = getpid(); request.start_time = process_start_time(getpid());
    for (int scenario = 0; scenario != 5; ++scenario) {
        auto selected = PreparedProperties::create(key, request, profile, edits);
        if (!check_refresh(bool(selected), "registration_fixture_has_current_source")) return;
        size_t expected_rules = 0;
        for (const auto &[name, source] : selected->source.files())
            if (source.metadata.st_size) ++expected_rules;
        registration_area = selected->memory_files.begin()->first;
        stages = adds = staged_adds = commits = 0;
        registration_fault = scenario; simulate_registration = true;
        nativeprofile::file_view::Session session;
        bool stale = false; std::string difference;
        const bool bound = session.bind(request.pid, request.uid, request.start_time);
        const bool ok = bound && register_prepared_files(session, key, request, profile, edits, selected, stale, &difference);
        const int error = errno;
        if (scenario == 0)
            check_refresh(ok && !stale && stages == 1 && session.rules() == expected_rules,
                          "stable_source_registers_once_without_extra_transaction");
        if (scenario == 1)
            check_refresh(ok && stale && stages == 2 && session.rules() == expected_rules && selected->source.unchanged(),
                          "source_change_during_registration_rebuilds_without_directory_fallback");
        if (scenario == 2)
            check_refresh(!ok && stale && stages == 3 && session.descriptor() < 0 && error == ESTALE,
                          "repeated_source_changes_stop_after_three_unpublished_attempts");
        if (scenario == 3 || scenario == 4)
            check_refresh(!ok && !stale && stages == 1 && session.descriptor() < 0 &&
                          error == (scenario == 3 ? EACCES : ESTALE),
                          scenario == 3 ? "registration_denial_is_not_retried_or_downgraded" :
                                          "target_stale_error_is_not_mistaken_for_source_change");
        check_refresh(commits == 0, "registration_never_publishes_before_caller_commit");
        session.reset(); simulate_registration = false;
    }
}

/** Verify immutable reuse, exact-source invalidation, key isolation and FD lifetime in a disposable private namespace. */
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
    auto profile = nativeprofile::select_process_profile(config, "com.reveny.nativecheck", 0, false);
    omit_unavailable_version_aliases(profile);
    nativeprofile::add_vendor_identity_overrides(profile, vendor_identity_mask(profile));
    nativeprofile::add_vivo_identity_overrides(profile, vivo_identity_mask(profile));
    const auto edits = profile_edits(profile);
    NamespaceRequest request{}; request.property_reload = 1; request.uid = 10000;
    const auto key = prepared_properties_key(config, request, profile, edits);
    auto original = PreparedProperties::create(key, request, profile, edits);
    if (!check_refresh(bool(original) && original->memory_files.size() > 2, "capture_complete_original_generation")) return 1;
    if (!check_refresh(!unshare(CLONE_NEWNS) && !mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) &&
            !mount("tmpfs", "/dev/__properties__", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=0755"),
            "source_changes_are_confined_to_disposable_namespace")) return 1;
    for (const auto &[name, file] : original->source.files())
        if (!copy_source(name, file)) return 81;
    auto baseline = PreparedProperties::create(key, request, profile, edits);
    original.reset();
    if (!check_refresh(bool(baseline), "capture_stable_private_source")) return 1;
    const auto count = baseline->memory_files.size();
    const auto begin = observed_clock_us();
    auto same = refresh_generation(key, request, profile, edits, baseline);
    const auto same_us = observed_clock_us() - begin;
    if (!check_refresh(bool(same) && same->complete(edits, true), "unchanged_refresh_remains_complete")) return 1;
    check_refresh(shared_files(*baseline, *same) == count, "unchanged_refresh_reuses_every_sealed_file");
    const std::string changed = baseline->memory_files.begin()->first;
    check_refresh(advance_serial(changed), "mutate_one_private_source_area");
    std::string difference;
    check_refresh(!same->source.unchanged(&difference) && difference == changed, "single_source_change_is_detected");
    const auto changed_begin = observed_clock_us();
    auto next = refresh_generation(key, request, profile, edits, same);
    const auto changed_us = observed_clock_us() - changed_begin;
    if (!check_refresh(bool(next) && next->complete(edits, true) && next->source.unchanged(), "changed_refresh_has_exact_current_source")) return 1;
    check_refresh(shared_files(*same, *next) == count - 1, "only_changed_area_is_rebuilt");
    auto other_key = refresh_generation(key + "-other", request, profile, edits, next);
    check_refresh(bool(other_key) && shared_files(*next, *other_key) == 0, "different_config_key_never_reuses_prepared_bytes");
    auto invalid = edits;
    bool changed_value = false;
    for (auto &[path, changes] : invalid) {
        for (auto &edit : changes) if (!edit.remove) { edit.value = "refresh-negative"; changed_value = true; break; }
        if (changed_value) break;
    }
    check_refresh(changed_value && !next->complete(invalid, true), "wrong_expected_values_remain_rejected");
    auto inconsistent = refresh_generation(key, request, profile, invalid, next);
    check_refresh(!inconsistent || inconsistent->complete(invalid, true), "same_key_with_different_edits_cannot_return_stale_values");
    const auto state = prepared_generation_state();
    { std::lock_guard<std::mutex> guard(state->mutex); state->current = next; state->key = key; }
    uint64_t active_epoch;
    { std::lock_guard<std::mutex> guard(state->mutex); state->building = true; active_epoch = state->epoch; }
    prepared_properties_refresh(next, key, request, profile, edits);
    { std::lock_guard<std::mutex> guard(state->mutex);
      check_refresh(state->epoch == active_epoch && state->current == next,
                    "repeated_stale_requests_do_not_cancel_active_refresh");
      state->building = false; }
    check_refresh(advance_serial(changed), "second_private_source_change_is_created");
    refuse_builder = true;
    prepared_properties_refresh(next, key, request, profile, edits);
    const auto retained = prepared_properties_get(key, request, profile, edits);
    check_refresh(retained == next, "builder_failure_keeps_previous_data_for_incremental_rebuild");
    nativeprofile::file_view::Session unpublished;
    check_refresh(!retained || (!retained->source.unchanged() && !retained->register_files(unpublished, key)),
                  "stale_retained_data_cannot_register_or_publish");
    auto refreshed = refresh_generation(key, request, profile, edits, retained);
    check_refresh(refreshed && refreshed->complete(edits, true) && refreshed->source.unchanged() &&
                  shared_files(*next, *refreshed) == count - 1, "foreground_can_recover_incrementally_without_builder");
    prepared_properties_invalidate();
    check_refresh(!prepared_properties_get(key + "-invalidated", request, profile, edits),
                  "config_invalidation_never_exposes_old_generation");
    refuse_builder = false;
    next = std::move(refreshed);
    baseline.reset(); same.reset(); other_key.reset();
    check_refresh(next->complete(edits, true) && next->source.unchanged(), "new_generation_survives_previous_owner_release");
    std::vector<int> owned;
    for (const auto &[name, fd] : next->memory_files) owned.push_back(fd);
    inconsistent.reset(); next.reset();
    bool released = true;
    for (int fd : owned) { errno = 0; released = released && fcntl(fd, F_GETFD) < 0 && errno == EBADF; }
    check_refresh(released, "discard_releases_all_generation_descriptors");
    registration_checks(profile, request, edits, key);
    printf("RESULT checks=%u failures=%u areas=%zu unchanged_us=%llu single_change_us=%llu\n", checks, failures, count,
        (unsigned long long)same_us, (unsigned long long)changed_us);
    return failures ? 1 : 0;
}
