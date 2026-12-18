#define NATIVEPROFILE_STANDALONE
#define main unused_nativeprofile_main
#include "runtime.cpp"
#undef main
#include <grp.h>

struct ReaderIdentity { uid_t uid; gid_t gid; std::vector<gid_t> groups; std::string context; };
struct Result { int final_result, restored, readable, model, direct, metadata, mounts, proc, remapped, gpu_errno; char family[96], gpu[96]; };
#ifdef NA_TEST_MAPPING_SELECTION
static SharedStatus *selection_status;
static int selection_remaps = 0, selection_total = 0;
#endif
static int checks = 0, failures = 0;

/** Keep every result explicit; a missing app read is a failure. */
static bool check(bool value, const char *name) {
    ++checks; if (!value) ++failures;
    printf("%s %s errno=%d\n", value ? "PASS" : "FAIL", name, value ? 0 : errno);
    fflush(stdout); return value;
}

/** Enter only from a disposable root worker, keeping the fixture's namespace unchanged. */
static int enter_verified_view(const NamespaceRequest &request, const nativeprofile::file_view::Session &session,
                               uint64_t namespace_inode) {
    const uint64_t original = observed_namespace();
    int channel[2];
    if (pipe2(channel, O_CLOEXEC)) return -1;
    const pid_t child = fork();
    if (!child) {
        close(channel[0]);
        const int result = enter_file_view_namespace(request, session);
        const int observed = result == 3 && observed_namespace() == namespace_inode ? result : -1;
        const bool sent = write(channel[1], &observed, sizeof(observed)) == sizeof(observed);
        close(channel[1]); _exit(sent ? 0 : 1);
    }
    close(channel[1]); int result = -1, exit = 0;
    const bool received = child > 0 && read(channel[0], &result, sizeof(result)) == sizeof(result);
    close(channel[0]);
    if (child > 0) while (waitpid(child, &exit, 0) < 0 && errno == EINTR) {}
    check(observed_namespace() == original, "namespace_entry_does_not_change_parent");
    return received && WIFEXITED(exit) && !WEXITSTATUS(exit) ? result : -1;
}

/** Capture the selected real app's complete identity without entering its namespace. */
static bool identity(int pid, ReaderIdentity &out) {
    const auto base = "/proc/" + std::to_string(pid);
    const auto status = read_stream((base + "/status").c_str());
    size_t cursor = 0; bool uid = false, gid = false, groups = false;
    while (cursor < status.size()) {
        const auto end = status.find('\n', cursor);
        const auto line = status.substr(cursor, end == std::string::npos ? end : end - cursor);
        unsigned value = 0;
        if (sscanf(line.c_str(), "Uid: %u", &value) == 1) { out.uid = value; uid = true; }
        if (sscanf(line.c_str(), "Gid: %u", &value) == 1) { out.gid = value; gid = true; }
        if (line.rfind("Groups:", 0) == 0) {
            const char *part = line.c_str() + 7; char *next = nullptr;
            while (*part) { const auto number = strtoul(part, &next, 10); if (next == part) break; out.groups.push_back(number); part = next; }
            groups = true;
        }
        if (end == std::string::npos) break; cursor = end + 1;
    }
    out.context = read_stream((base + "/attr/current").c_str(), 512);
    while (!out.context.empty() && (out.context.back() == '\0' || out.context.back() == '\n')) out.context.pop_back();
    return uid && gid && groups && out.uid >= 10000 && !out.context.empty();
}

/** Drop to the real app's SELinux and Unix identity in a disposable namespace only. */
static bool become_reader(const ReaderIdentity &who) {
    if (unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return false;
    if (setgroups(who.groups.size(), who.groups.data()) || setresgid(who.gid, who.gid, who.gid) ||
        setresuid(who.uid, who.uid, who.uid)) return false;
    const int attribute = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
    const bool labeled = attribute >= 0 && write(attribute, who.context.data(), who.context.size()) == static_cast<ssize_t>(who.context.size());
    if (attribute >= 0) close(attribute);
    return labeled;
}

/** Observe real app reads; startup may reuse its early mapping scan while rollback takes a fresh one. */
static void sample(Result &out, const nativeprofile::Profile &profile, bool remap,
                   const std::vector<Mapping> *captured = nullptr) {
#ifdef NA_TEST_MAPPING_SELECTION
    if (remap && selection_status) {
        const auto mappings = property_mappings();
        selection_total = static_cast<int>(mappings.size());
        selection_remaps = 0;
        for (const auto &mapping : mappings)
            if (selection_status->changed_mappings.contains(mapping.path)) ++selection_remaps;
    }
#endif
    const auto remap_begin = observed_clock_us();
#ifdef NA_TEST_MAPPING_SELECTION
    if (remap) out.remapped = apply_shared_areas(profile, selection_status ? &selection_status->changed_mappings : nullptr, captured);
    if (remap && selection_status) {
        printf("SELECTION remapped=%d expected=%d total=%d\n", out.remapped, selection_remaps, selection_total);
        // Preserve a failing result across the process boundary instead of relying on child-only counters.
        if (out.remapped != selection_remaps || selection_remaps <= 0 || selection_remaps >= selection_total) out.remapped = -1;
    }
#else
    if (remap) out.remapped = apply_shared_areas(profile, nullptr, captured);
#endif
    const auto remap_elapsed = observed_clock_us() - remap_begin;
    const auto verify_begin = observed_clock_us();
    char model[PROP_VALUE_MAX]{}; __system_property_get("ro.product.model", model);
    out.model = properties_match(profile);
    printf("PERF sample pid=%d remap_us=%llu property_verify_us=%llu mappings=%zu\n",getpid(),(unsigned long long)remap_elapsed,(unsigned long long)(observed_clock_us()-verify_begin),property_mappings().size()); fflush(stdout);
    const auto family = read_stream("/sys/devices/soc0/family", 96);
    const int gpu_file = open("/sys/class/kgsl/kgsl-3d0/gpu_model", O_RDONLY | O_CLOEXEC);
    if (gpu_file < 0) out.gpu_errno = errno;
    else {
        const ssize_t count = read(gpu_file, out.gpu, sizeof(out.gpu) - 1);
        if (count < 0) out.gpu_errno = errno;
        close(gpu_file);
    }
    snprintf(out.family, sizeof(out.family), "%s", family.c_str());
    out.readable = !family.empty() && out.gpu[0];
    const auto mounts = read_stream("/proc/self/mountinfo", 1024 * 1024);
    out.mounts = mounts.find(".na_sys_") == std::string::npos && mounts.find(" /dev/__properties__ ") == std::string::npos;
    for (size_t at = 0; (at = mounts.find(" /proc ", at)) != std::string::npos; at += 7) ++out.proc;
    const char *path = "/dev/__properties__/u:object_r:build_prop:s0";
    const int file = open(path, O_RDONLY | O_CLOEXEC); struct stat fd{}, name{};
    out.metadata = file >= 0 && !fstat(file, &fd) && !stat(path, &name) && fd.st_ino == name.st_ino && fd.st_dev == name.st_dev;
    if (out.metadata && fd.st_size > 0 && fd.st_size <= 1024 * 1024) {
        std::string bytes(fd.st_size, '\0');
        const auto count = pread(file, bytes.data(), bytes.size(), 0);
        void *mapped = mmap(nullptr, bytes.size(), PROT_READ, MAP_SHARED, file, 0);
        out.direct = count == static_cast<ssize_t>(bytes.size()) && mapped != MAP_FAILED && !memcmp(mapped, bytes.data(), bytes.size());
        if (mapped != MAP_FAILED) munmap(mapped, bytes.size());
    }
    if (file >= 0) close(file);
}

#include <sys/prctl.h>

/** Capture production optional-alias selection in a separate zygote-domain child, before root enumeration. */
static bool omit_as_zygote(nativeprofile::Profile &profile) {
    const size_t size = (profile.properties.size() + 1) * sizeof(int);
    auto *selected = static_cast<int *>(mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (selected == MAP_FAILED) return false;
    const pid_t child = fork();
    if (!child) {
        const char *context = "u:r:zygote:s0";
        const int attribute = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
        const bool labeled = attribute >= 0 && write(attribute, context, strlen(context)) == static_cast<ssize_t>(strlen(context));
        if (attribute >= 0) close(attribute);
        if (!labeled) _exit(1);
        auto actual = profile;
        omit_unavailable_version_aliases(actual);
        selected[0] = 1;
        for (size_t i = 0; i < profile.properties.size(); ++i)
            for (const auto &property : actual.properties)
                if (profile.properties[i].first == property.first) { selected[i + 1] = 1; break; }
        _exit(0);
    }
    int status = 0;
    if (child > 0) while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    const bool valid = child > 0 && WIFEXITED(status) && !WEXITSTATUS(status) && selected[0];
    if (valid) {
        size_t index = 0;
        profile.properties.erase(std::remove_if(profile.properties.begin(), profile.properties.end(),
            [&](const auto &property) {
                const bool keep = selected[++index];
                if (!keep) printf("zygote_omits_unavailable_alias=%s\n", property.first.c_str());
                return !keep;
            }), profile.properties.end());
    }
    munmap(selected, size);
    return valid;
}

/** Exercise registration, rollback and unchanged GPU reads; optional argument 0 simulates an absent legacy-Android reload symbol. */
int main(int argc, char **argv) {
    if ((argc != 3 && argc != 4) || geteuid()) return 77;
    if (argc == 4 && strcmp(argv[3], "0") && strcmp(argv[3], "1")) return 77;
    const auto reload = argc == 4 && !strcmp(argv[3], "0") ? nullptr : nativeprofile_zygote_reload;
#ifdef NA_TEST_MAPPING_SELECTION
    PropertyMappingSelection selection{};
    const std::string chosen = "/dev/__properties__/u:object_r:build_prop:s0";
    const std::string untouched = "/dev/__properties__/properties_serial";
    check(selection.contains(untouched), "missing_selection_keeps_full_remap");
    selection.assign({{chosen, {}}});
    check(selection.contains(chosen) && !selection.contains(untouched), "selection_matches_exact_path_only");
    selection.paths[selection.size - 1] = 'x';
    check(selection.contains(untouched), "unterminated_selection_keeps_full_remap");
    selection.size = sizeof(selection.paths) + 1;
    check(selection.contains(untouched), "invalid_selection_size_keeps_full_remap");
    selection.assign({{chosen, {}}, {"/dev/__properties__/" + std::string(4096, 'z'), {}}});
    check(!selection.size && selection.contains(untouched), "oversized_list_cannot_publish_partial_selection");
#endif
    const int failure_mode = atoi(argv[2]);
    ReaderIdentity who{};
    if (!check(identity(atoi(argv[1]), who), "capture_app_identity")) return 1;
    std::string input; char buffer[4096];
    for (;;) { const auto n = read(0, buffer, sizeof(buffer)); if (n < 0 && errno == EINTR) continue; if (n <= 0) break; input.append(buffer, n); if (input.size() > 1024 * 1024) return 78; }
    const auto response = nlohmann::ordered_json::parse(input, nullptr, false);
    if (!check(response.is_object() && response.value("ok", false) && response.contains("config"), "read_existing_config_in_pipe")) return 1;
    auto profile = nativeprofile::select_process_profile(response["config"].dump(), "com.liuzh.deviceinfo", who.uid / 100000, false);
    if (!check(omit_as_zygote(profile), "optional_alias_selection_in_actual_zygote_domain")) return 1;
    nativeprofile::add_vendor_identity_overrides(profile, vendor_identity_mask(profile));
    nativeprofile::add_vivo_identity_overrides(profile, vivo_identity_mask(profile));
    if (!check(profile.matched, "select_current_signed_profile")) return 1;
    auto original_profile = profile;
    original_profile.matched = false;
    for (auto &property : original_profile.properties) {
        char current[PROP_VALUE_MAX]{}; __system_property_get(property.first.c_str(), current); property.second = current;
    }
    auto *shared = static_cast<SharedStatus *>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (shared == MAP_FAILED) return 79;
    nativeprofile::startup::publish(&shared->property_result, -100);
    int channel[2]; if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, channel)) return 79;
    const pid_t reader = fork();
    if (!reader) {
        if (prctl(PR_SET_PDEATHSIG,SIGKILL) || getppid()==1) _exit(80);
        close(channel[0]); const char ready = become_reader(who) ? 'y' : 'n';
        write(channel[1], &ready, 1);
        char command = 0; while (read(channel[1], &command, 1) == 1 && command != 'q') {
            Result result{};
            if (command == 'a') {
#ifdef NA_TEST_MAPPING_SELECTION
                selection_status = shared;
#endif
                std::vector<Mapping> captured;
                const int ready = await_property_view(shared, captured);
                if (ready == 1) sample(result, profile, true, &captured);
#ifdef NA_TEST_MAPPING_SELECTION
                selection_status = nullptr;
#endif
                nativeprofile::startup::publish(&shared->property_verified, ready == 1 && result.model && failure_mode != 2 ? 1 : -1);
                result.final_result = nativeprofile::startup::await_change(&shared->property_result, 1, 3000);
                if (result.final_result != 2) {
                    // Characterize late capture only after the production worker has revoked the rejected view.
                    const int rollback = restore_property_view(original_profile, reload, &shared->changed_mappings);
                    Result restored{}; sample(restored, original_profile, false);
                    result.restored = rollback >= 0 && restored.model;
                }
            } else sample(result, original_profile, true);
            write(channel[1], &result, sizeof(result));
        }
        _exit(0);
    }
    close(channel[1]);
    char ready = 0; read(channel[0], &ready, 1);
    check(reader > 0 && ready == 'y', "reader_owns_disposable_app_namespace");
    NamespaceRequest request{}; request.property_reload = reload ? 1U : 0U; request.uid = who.uid;
    const auto edits_begin = observed_clock_us();
    const auto edits = profile_edits(profile);
    shared->changed_mappings.assign(edits);
#ifdef NA_TEST_MAPPING_SELECTION
    check(shared->changed_mappings.size > 0, "exact_changed_paths_fit_shared_message");
#endif
    printf("PERF edits_us=%llu areas=%zu\n",(unsigned long long)(observed_clock_us()-edits_begin),edits.size());
    const auto key = prepared_properties_key(response["config"].dump(), request, profile, edits);
    auto changed_edits = edits;
    if (!changed_edits.empty() && !changed_edits.begin()->second.empty())
        changed_edits.begin()->second.front().remove = !changed_edits.begin()->second.front().remove;
    check(!changed_edits.empty() && key != prepared_properties_key(response["config"].dump(), request, profile, changed_edits),
          "different_area_removals_have_separate_prepared_generations");
#ifdef NA_TEST_CAPTURE_FAULT
    // Fault injection is confined to this disposable test executable, never the module runtime.
    extern void np_arm_capture_fault();
    np_arm_capture_fault();
#endif
#ifdef NA_TEST_UNMODIFIED_ENUMERATION
    extern void np_block_unmodified_enumeration();
    np_block_unmodified_enumeration();
#endif
    const auto generation_begin = observed_clock_us();
    auto generation = PreparedProperties::create(key, request, profile, edits);
    printf("PERF generation_us=%llu\n",(unsigned long long)(observed_clock_us()-generation_begin));
#ifdef NA_TEST_CAPTURE_PERSISTENT
    check(!generation, "persistent_source_failure_rejects_generation");
    check(np_capture_fault_count == 3, "persistent_source_failure_is_bounded");
    printf("RESULT checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
#endif
    if (!check(bool(generation), "build_complete_outside_app_namespace")) return 1;
#ifdef NA_TEST_LEGACY_PREPARATION
    check(!generation->file_view_only && generation->source.files().count("properties_serial") &&
          generation->source.files().size() > edits.size(), "missing_backend_keeps_full_source_snapshot");
    struct stat original_space{}, restored_space{};
    const bool recorded_space = !stat("/proc/self/ns/mnt", &original_space);
    const int clone = generation->clone(key, true, false);
    struct stat serial{};
    check(clone >= 0 && !fstatat(clone, "properties_serial", &serial, AT_SYMLINK_NOFOLLOW),
          "legacy_clone_contains_unmodified_serial_file");
    for (const auto &area : edits) {
        const auto name = area.first.substr(area.first.rfind('/') + 1);
        struct stat info{};
        check(clone >= 0 && !fstatat(clone, name.c_str(), &info, AT_SYMLINK_NOFOLLOW),
              "legacy_clone_retains_each_edited_area");
    }
    if (clone >= 0) close(clone);
    check(recorded_space && !stat("/proc/self/ns/mnt", &restored_space) &&
          original_space.st_dev == restored_space.st_dev && original_space.st_ino == restored_space.st_ino,
          "legacy_clone_restores_reader_namespace");
    printf("RESULT checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
#endif
    check(!generation->source.files().count("properties_serial") && generation->source.files().size() <= edits.size(),
          "unchanged_property_areas_keep_original_live_files");
    check(generation->clone(key, true, false) < 0 && errno == EPERM,
          "partial_file_view_cannot_be_installed_as_directory_mount");
    nativeprofile::file_view::Session session;
    request.pid = reader; request.start_time = process_start_time(reader);
    struct stat reader_space{};
    const auto reader_space_path = "/proc/" + std::to_string(reader) + "/ns/mnt";
    check(!stat(reader_space_path.c_str(), &reader_space), "capture_pinned_reader_namespace");
    const bool bound = ready == 'y' && session.bind(reader, who.uid, request.start_time);
    check(bound, "production_binds_exact_reader");
    check(session.verified_namespace(reader, who.uid, request.start_time) < 0,
          "bound_uncommitted_transaction_cannot_authorize_entry");
    std::string difference;
    const auto current_begin = observed_clock_us();
    check(generation->source.unchanged(),"fresh_source_before_profile");
    printf("PERF source_unchanged_us=%llu files=%zu\n",(unsigned long long)(observed_clock_us()-current_begin),generation->source.files().size());
    const auto register_begin = observed_clock_us();
    bool stale = false;
    const bool registered = bound && register_prepared_files(session, key, request, profile, edits, generation, stale, &difference);
    printf("PERF register_files_us=%llu\n",(unsigned long long)(observed_clock_us()-register_begin));
    check(registered, "production_registers_complete_tree");
    if (!registered && !difference.empty()) printf("difference=%s\n", difference.c_str());
    check(registered && nativeprofile::file_view::add_sysfs_identity(session, profile) >= 0, "production_registers_sysfs");
    const bool committed = registered && session.commit(); check(committed, "production_commits_one_transaction");
    if (committed) {
        check(session.verified_namespace(reader + 1, who.uid, request.start_time) < 0 &&
              session.verified_namespace(reader, who.uid + 1, request.start_time) < 0 &&
              session.verified_namespace(reader, who.uid, request.start_time + 1) < 0,
              "namespace_reuse_rejects_every_mismatched_identity");
        const int verified = session.verified_namespace(reader, who.uid, request.start_time);
        struct stat pinned{};
        check(verified >= 0 && !fstat(verified, &pinned) && pinned.st_ino == reader_space.st_ino &&
              (fcntl(verified, F_GETFD) & FD_CLOEXEC), "committed_view_returns_same_pinned_namespace");
        if (verified >= 0) close(verified);
        nativeprofile::file_view::Session moved(std::move(session));
        check(session.descriptor() < 0 && !session.rules() &&
              session.verified_namespace(reader, who.uid, request.start_time) < 0,
              "move_constructor_revokes_old_namespace_ownership");
        session = std::move(moved);
        check(moved.descriptor() < 0 && !moved.rules() && session.healthy(),
              "move_assignment_preserves_only_one_live_owner");
        int transfer[2];
        check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, transfer), "control_transfer_channel");
        const char command = 'a'; Result result{}; write(channel[0], &command, 1);
        const int completed = complete_file_view_properties(session, shared, generation->areas, failure_mode == 3 ? -1 : transfer[1], [&] {
            const int reading = nativeprofile::startup::await_change(&shared->property_verified, 0, 750);
            check(reading != 0 && reading != -100, "actual_app_reads_progress_while_namespace_check_waits");
            return failure_mode == 1 || !reading ? -11 : enter_verified_view(request, session, reader_space.st_ino);
        });
        nativeprofile::startup::publish(&shared->property_result, completed);
        const int retained = completed == 2 ? receive_descriptor(transfer[0]) : -1;
        check(session.verified_namespace(reader, who.uid, request.start_time) < 0 && !session.rules(),
              "finished_worker_cannot_reuse_released_or_reset_namespace");
        close(transfer[0]); close(transfer[1]);
        check(completed == (failure_mode == 1 ? -11 : failure_mode ? -60 : 2), "namespace_verification_and_transfer_must_all_pass");
        const bool received = read(channel[0], &result, sizeof(result)) == sizeof(result);
        check(received, "reader_returns_actual_results");
        check(received && result.final_result == completed, "app_receives_exact_final_status");
        if (!failure_mode) {
            check(received && result.remapped > 0 && result.model, "property_api_after_original_inode_remap");
            check(result.direct && result.metadata, "actual_direct_mmap_and_original_metadata");
            check(result.mounts && result.proc == 1, "no_sysfs_or_property_mount_added");
            check(std::string(result.family) == "HiSilicon\n", "family_keeps_profile");
            na_file_view_status health{}; health.version = NA_FILE_VIEW_VERSION;
            check(retained >= 0 && !ioctl(retained, NA_FILE_VIEW_STATUS, &health) && health.active && !health.missed_opens && !health.failed_opens,
                  "transferred_control_owns_exact_healthy_view");
        } else {
            check(retained < 0 && session.descriptor() < 0 && result.restored, "failed_transaction_revokes_view_before_original_remap");
        }
        if (retained >= 0) close(retained);
        session.reset();
        const char restore = 'r'; write(channel[0], &restore, 1);
        Result restored{};
        check(read(channel[0], &restored, sizeof(restored)) == sizeof(restored) && restored.model &&
              restored.readable && restored.mounts, "closing_control_restores_new_file_opens");
        if (!failure_mode)
            check(result.gpu_errno == restored.gpu_errno && !strcmp(result.gpu, restored.gpu), "gpu_keeps_original_read_behavior");
        /** Stage another real transaction to exercise revocation and stale-owner namespace authorization. */
        const auto stage = [&] {
            // Full rollback may emit logd updates; each new test transaction needs a fresh source snapshot.
            auto current = generation;
            bool changed = false;
            return session.bind(reader, who.uid, request.start_time) &&
                register_prepared_files(session, key, request, profile, edits, current, changed, &difference) && session.commit();
        };
        check(stage() && !ioctl(session.descriptor(), NA_FILE_VIEW_CLEAR, 0UL) &&
              session.verified_namespace(reader, who.uid, request.start_time) < 0,
              "explicitly_cleared_view_cannot_authorize_namespace_entry");
        session.reset();
        check(stage(), "reset_allows_fresh_transaction_without_stale_rules");
    }
    munmap(shared, 4096);
    const char quit = 'q'; write(channel[0], &quit, 1); close(channel[0]);
    int exit = 0; while (waitpid(reader, &exit, 0) < 0 && errno == EINTR) {}
    check(WIFEXITED(exit) && WEXITSTATUS(exit) == 0, "reader_exits_cleanly");
    check(session.verified_namespace(reader, who.uid, request.start_time) < 0,
          "exited_owner_cannot_authorize_pinned_namespace");
    session.reset();
    printf("RESULT checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
