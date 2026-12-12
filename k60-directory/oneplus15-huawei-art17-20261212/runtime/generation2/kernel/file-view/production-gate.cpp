#define NATIVEPROFILE_STANDALONE
#define main unused_nativeprofile_main
#include "runtime.cpp"
#undef main
#include <grp.h>

struct ReaderIdentity { uid_t uid; gid_t gid; std::vector<gid_t> groups; std::string context; };
struct Result { int readable, model, direct, metadata, mounts, proc, remapped, gpu_errno; char family[96], gpu[96]; };
static int checks = 0, failures = 0;

/** Keep every result explicit; a missing app read is a failure. */
static bool check(bool value, const char *name) {
    ++checks; if (!value) ++failures;
    printf("%s %s errno=%d\n", value ? "PASS" : "FAIL", name, value ? 0 : errno);
    fflush(stdout); return value;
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

/** Observe real GPU open errors, family bytes, property mappings and unchanged file identity. */
static void sample(Result &out, const nativeprofile::Profile &profile, bool remap) {
    if (remap) out.remapped = apply_shared_areas(profile);
    char model[PROP_VALUE_MAX]{}; __system_property_get("ro.product.model", model);
    out.model = properties_match(profile);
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

/** Run the real production registration and remapping in disposable app-identity children, without changing installed state. */
int main(int argc, char **argv) {
    if (argc != 2 || geteuid()) return 77;
    ReaderIdentity who{};
    if (!check(identity(atoi(argv[1]), who), "capture_app_identity")) return 1;
    std::string input; char buffer[4096];
    for (;;) { const auto n = read(0, buffer, sizeof(buffer)); if (n < 0 && errno == EINTR) continue; if (n <= 0) break; input.append(buffer, n); if (input.size() > 1024 * 1024) return 78; }
    const auto response = nlohmann::ordered_json::parse(input, nullptr, false);
    if (!check(response.is_object() && response.value("ok", false) && response.contains("config"), "read_existing_config_in_pipe")) return 1;
    auto profile = nativeprofile::select_process_profile(response["config"].dump(), "com.liuzh.deviceinfo", who.uid / 100000, false);
    omit_unavailable_version_aliases(profile);
    nativeprofile::add_vendor_identity_overrides(profile, vendor_identity_mask(profile));
    nativeprofile::add_vivo_identity_overrides(profile, vivo_identity_mask(profile));
    if (!check(profile.matched, "select_current_signed_profile")) return 1;
    auto original_profile = profile;
    for (auto &property : original_profile.properties) {
        char current[PROP_VALUE_MAX]{}; __system_property_get(property.first.c_str(), current); property.second = current;
    }
    NamespaceRequest request{}; request.property_reload = 1; request.uid = who.uid;
    const auto edits = profile_edits(profile);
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
    const auto generation = PreparedProperties::create(key, request, profile, edits);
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
    int channel[2]; if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, channel)) return 79;
    const pid_t reader = fork();
    if (!reader) {
        close(channel[0]); const char ready = become_reader(who) ? 'y' : 'n';
        write(channel[1], &ready, 1);
        char command = 0; while (read(channel[1], &command, 1) == 1 && command != 'q') {
            Result result{};
            sample(result, command == 'r' ? original_profile : profile, command == 'a' || command == 'r');
            write(channel[1], &result, sizeof(result));
        }
        _exit(0);
    }
    close(channel[1]);
    char ready = 0; read(channel[0], &ready, 1);
    check(reader > 0 && ready == 'y', "reader_owns_disposable_app_namespace");
    nativeprofile::file_view::Session session;
    const bool bound = ready == 'y' && session.bind(reader, who.uid, process_start_time(reader));
    check(bound, "production_binds_exact_reader");
    std::string difference;
    const bool registered = bound && generation->register_files(session, key, &difference);
    check(registered, "production_registers_complete_tree");
    if (!registered && !difference.empty()) printf("difference=%s\n", difference.c_str());
    check(registered && nativeprofile::file_view::add_sysfs_identity(session, profile) >= 0, "production_registers_sysfs");
    const bool committed = registered && session.commit(); check(committed, "production_commits_one_transaction");
    if (committed) {
        auto *domain = static_cast<int *>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_SHARED, -1, 0));
        const pid_t worker = domain == MAP_FAILED ? -1 : fork();
        if (!worker) { domain[0] = prepare_mount_worker(); domain[1] = session.healthy(); domain[2] = errno; _exit(0); }
        int worker_status = 0;
        if (worker > 0) while (waitpid(worker, &worker_status, 0) < 0 && errno == EINTR) {}
        if (domain != MAP_FAILED) errno = domain[2];
        check(worker > 0 && WIFEXITED(worker_status) && !WEXITSTATUS(worker_status) && domain[0] > 0 && domain[1],
              "worker_domain_can_verify_registered_view");
        if (domain != MAP_FAILED) munmap(domain, 4096);
        const char command = 'a'; Result result{}; write(channel[0], &command, 1);
        const bool received = read(channel[0], &result, sizeof(result)) == sizeof(result);
        check(received, "reader_returns_actual_results");
        check(received && result.remapped > 0 && result.model, "property_api_after_original_inode_remap");
        check(received && result.direct, "direct_bytes_equal_mmap");
        check(received && result.metadata, "original_file_and_path_identity");
        check(received && result.mounts && result.proc == 1, "no_sysfs_or_property_mount_added");
        check(received && result.gpu_errno == EACCES && !result.gpu[0], "gpu_open_is_denied_with_eacces");
        check(received && std::string(result.family) == "HiSilicon\n", "family_uses_soc_manufacturer");
        check(session.healthy(), "zero_lost_or_failed_opens");
        session.reset();
        const char restore = 'r'; write(channel[0], &restore, 1);
        Result restored{};
        check(read(channel[0], &restored, sizeof(restored)) == sizeof(restored) && restored.model &&
              restored.readable && restored.mounts, "closing_control_restores_new_file_opens");
    }
    const char quit = 'q'; write(channel[0], &quit, 1); close(channel[0]);
    int exit = 0; while (waitpid(reader, &exit, 0) < 0 && errno == EINTR) {}
    check(WIFEXITED(exit) && WEXITSTATUS(exit) == 0, "reader_exits_cleanly");
    printf("RESULT checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
