constexpr const char *kModule = "/data/adb/modules/native_profile";
/** Measure actual monotonic time for startup diagnostics; no clock or result is changed. */
uint64_t observed_clock_us() {
    timespec value{};
    return clock_gettime(CLOCK_MONOTONIC, &value) ? 0 :
        static_cast<uint64_t>(value.tv_sec) * 1000000 + value.tv_nsec / 1000;
}

/** Measure thread CPU time for debug observations only; release performs no extra clock syscall here. */
uint64_t observed_thread_us() {
#if NATIVEPROFILE_DEBUG
    timespec value{};
    return clock_gettime(CLOCK_THREAD_CPUTIME_ID, &value) ? 0 :
        static_cast<uint64_t>(value.tv_sec) * 1000000 + value.tv_nsec / 1000;
#else
    return 0;
#endif
}

/** Identify the calling thread's actual mount namespace without changing it. */
uint64_t observed_namespace() {
    struct stat value{};
    return stat("/proc/thread-self/ns/mnt", &value) ? 0 : static_cast<uint64_t>(value.st_ino);
}

/** Reuse an exact live property plan; optional reused reports only data reuse, never application authorization. */
std::map<std::string, std::vector<Edit>> cached_profile_edits(const nativeprofile::Profile &profile, bool *reused = nullptr) {
    using ReadSerial = uint32_t (*)();
    static const auto serial = reinterpret_cast<ReadSerial>(dlsym(RTLD_DEFAULT, "__system_property_area_serial"));
    static nativeprofile::property_plan::Cache<std::map<std::string, std::vector<Edit>>> cache;
    /** Capture full routing bytes and the current namespace before the publishing property generation. */
    const auto capture = [&] {
        nativeprofile::property_plan::Generation generation;
        if (!serial) return generation;
        if (!profile.explicit_properties.empty()) {
            generation.contexts = read_property_contexts();
            if (generation.contexts.empty()) return generation;
        }
        struct stat space{};
        if (stat("/proc/thread-self/ns/mnt", &space)) return generation;
        generation.mount_namespace = space.st_ino;
        generation.owner_pid = getpid();
        generation.serial = serial();
        generation.available = true;
        return generation;
    };
    return cache.read(profile, capture, [&] { return profile_edits(profile); }, reused);
}

struct SharedStatus {
    int32_t property_result, property_verified, property_areas, cpu_result, cpu_verified;
    int32_t property_failure_stage;
    int32_t prepared_result, namespace_path;
    int32_t file_view_result, file_view_rules, file_view_properties;
    int32_t file_view_failure_stage, file_view_error;
    int32_t app_specialized;
    int32_t gpu_driver_requested, gpu_driver_result;
    uint64_t namespace_inode, live_app_namespace_inode;
    uint64_t auth_us, edits_us, preparation_us, fork_us, clone_us, uid_us;
    uint64_t namespace_us, domain_us, properties_us, auxiliary_us, cpu_us;
    uint64_t view_registration_us, view_commit_us;
    char prepared_difference[256];
    char property_failure_area[256], property_failure_key[256];
    PropertyMappingSelection changed_mappings;
};
static_assert(sizeof(SharedStatus) <= 4096, "Initialization status must fit the smallest supported page");

/** Scan this callback's original mappings while the worker prepares; remapping still waits for explicit readiness. */
int await_property_view(SharedStatus *status, std::vector<Mapping> &mappings) {
    mappings = property_mappings();
    return nativeprofile::startup::await_change(&status->property_result, -100, 5000);
}

/** Wait for the real post-specialization callback, then independently recheck the target's live identity. */
bool await_app_specialization(const NamespaceRequest &request, SharedStatus *status, int timeout_ms = 4000) {
    if (nativeprofile::startup::await_change(&status->app_specialized, 0, timeout_ms) != 1) return false;
    return process_uid(request.pid) == request.uid && request.start_time &&
        process_start_time(request.pid) == request.start_time;
}

/** Read procfs or profile data with a strict bound, including files whose stat size is zero. */
std::string read_stream(const char *path, size_t limit = 65536) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    std::string result;
    char buffer[4096];
    while (result.size() <= limit) {
        ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) { result.clear(); break; }
        if (count == 0) break;
        result.append(buffer, count);
    }
    close(fd);
    if (result.size() > limit) result.clear();
    return result;
}

/** Require a parseable nonempty CPU profile before touching the application's namespace. */
bool valid_cpu(const std::string &bytes) {
    return nativeprofile::valid_cpu_data(bytes);
}

/** Require Android's basic proc reads to survive CPU setup before the app accepts the replacement. */
bool cpu_proc_readable() {
    for (const char *path : {"/proc/meminfo", "/proc/self/stat", "/proc/sys/kernel/random/boot_id"}) {
        if (read_stream(path).empty()) {
            __android_log_print(ANDROID_LOG_INFO, kTag, "cpu_proc_unreadable path=%s errno=%d", path, errno);
            return false;
        }
    }
    return true;
}

/** Confine the authenticated root worker from its observed source domain and verify the actual transition. */
int prepare_mount_worker() {
    if (getuid() != 0 || geteuid() != 0) {
        errno = EPERM;
        __android_log_print(ANDROID_LOG_INFO, kTag, "mount_worker root_required uid=%u euid=%u", getuid(), geteuid());
        return -15;
    }
    errno = 0;
    auto context = read_stream("/proc/self/attr/current", 512);
    while (!context.empty() && (context.back() == '\0' || context.back() == '\n')) context.pop_back();
    if (context.empty()) { if (!errno) errno = ENODATA; return -14; }
    constexpr char worker[] = "u:r:nativeprofile_mount:s0";
    if (context == worker) return 1;
    const int fd = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
    ssize_t written = -1;
    if (fd >= 0) do { written = write(fd, worker, sizeof(worker) - 1); } while (written < 0 && errno == EINTR);
    const bool changed = written == static_cast<ssize_t>(sizeof(worker) - 1);
    const int error = changed ? 0 : written >= 0 ? EIO : errno;
    if (fd >= 0) close(fd);
    if (!changed) {
        __android_log_print(ANDROID_LOG_INFO, kTag, "mount_worker source=%s transition_failed errno=%d", context.c_str(), error);
        errno = error;
        return -15;
    }
    errno = 0;
    auto actual = read_stream("/proc/self/attr/current", 512);
    while (!actual.empty() && (actual.back() == '\0' || actual.back() == '\n')) actual.pop_back();
    if (actual != worker) {
        const int error = actual.empty() && errno ? errno : EPROTO;
        __android_log_print(ANDROID_LOG_INFO, kTag, "mount_worker source=%s verification_failed actual=%s errno=%d",
                            context.c_str(), actual.c_str(), error);
        errno = error;
        return -16;
    }
    __android_log_print(ANDROID_LOG_INFO, kTag, "mount_worker source=%s domain=%s", context.c_str(), actual.c_str());
    return 1;
}

/** Preserve the current proc mount's options instead of relaxing Android's process visibility. */
std::string proc_options() {
    const auto mountinfo = read_stream("/proc/self/mountinfo", 1024 * 1024);
    size_t position = 0;
    while (position < mountinfo.size()) {
        const auto next = mountinfo.find('\n', position);
        const auto line = mountinfo.substr(position, next == std::string::npos ? next : next - position);
        const auto proc = line.find(" /proc ");
        const auto separator = line.find(" - proc ");
        if (proc != std::string::npos && separator != std::string::npos) {
            const auto start = proc + 7, end = line.find(' ', start);
            const auto source_end = line.find(' ', separator + 8);
            if (end != std::string::npos && source_end != std::string::npos) {
                // mount(2) accepts filesystem data only; generic options belong in mount flags.
                const auto options = line.substr(source_end + 1);
                std::string data;
                size_t cursor = 0;
                while (cursor < options.size()) {
                    const auto comma = options.find(',', cursor);
                    const auto option = options.substr(cursor, comma == std::string::npos ? comma : comma - cursor);
                    if (option != "rw" && option != "ro" && option != "nosuid" && option != "nodev" && option != "noexec" &&
                        option != "relatime" && option != "noatime" && option != "strictatime" && option != "nodiratime") {
                        if (!data.empty()) data += ',';
                        data += option;
                    }
                    if (comma == std::string::npos) break;
                    cursor = comma + 1;
                }
                return data;
            }
        }
        if (next == std::string::npos) break;
        position = next + 1;
    }
    return {};
}

/** Use the documented SUSFS kernel transport, preserving each private proc alias verbatim. */
int register_redirect(const std::string &target, const std::string &source) {
    struct Redirect { char target[256], source[256]; int32_t scheme, error; } request{};
    if (target.size() >= sizeof(request.target) || source.size() >= sizeof(request.source)) return -33;
    memcpy(request.target, target.c_str(), target.size() + 1);
    memcpy(request.source, source.c_str(), source.size() + 1);
    request.scheme = 3;
    request.error = 126;
    // These magic values address SUSFS; 0x555c0 is not a Linux reboot command.
    syscall(SYS_reboot, 0xDEADBEEFUL, 0xFAFAFAFAUL, 0x555c0UL, &request);
    __android_log_print(ANDROID_LOG_INFO, kTag, "redirect result=%d target=%s", request.error, target.c_str());
    return request.error == 0 ? 1 : -33;
}

/** Use the pre-opened worker channel for this LKM; retain the safe legacy pin policy for built-in backends. */
int register_process_redirect(const NamespaceRequest &owner, const std::string &target, const std::string &source,
                              int control) {
    const int result = nativeprofile::susfs_control::call_channel(control, NP_SUSFS_CONTROL_ADD,
        owner.pid, owner.uid, owner.start_time, target, source);
    if (!result) return 2;
    const auto backend = nativeprofile::cpu_backend();
    if (!backend.loadable && (result == -ENOENT || result == -ENODEV || result == -ENOTTY || result == -EOPNOTSUPP))
        return register_redirect(target, source);
    __android_log_print(ANDROID_LOG_WARN, kTag, "cpu_process_redirect_failed pid=%d error=%d", owner.pid, result);
    return -33;
}

/** Verify the kernel API before attempting a namespace change. */
bool supports_redirect(int control = -1) {
    return nativeprofile::cpu_backend(control).available;
}

/** Validate parsed profile data; the companion additionally enforces the live backend before takeover. */
bool cpu_condition_met_document(const nlohmann::ordered_json &document, const nativeprofile::cache::Snapshot &snapshot,
                                bool check_backend = true) {
    if (access((std::string(kModule) + "/disable").c_str(), F_OK) == 0) return false;
    if (!nativeprofile::valid_document(document)) return false;
    if (!document["enabled"].get<bool>()) return false;
    if (check_backend && !nativeprofile::file_view::proc_stream_available(nativeprofile::install_names::device_path(
            nativeprofile::install_names::DeviceFileView)) && !supports_redirect()) return false;
    for (const auto &entry : document["profiles"]) {
        const auto file = entry.find("cpu");
        if (file == entry.end() || !file->is_string() || file->get<std::string>().empty()) continue;
        const auto key=file->get<std::string>();
        if (!snapshot.cpu.contains(key) || !valid_cpu(snapshot.cpu[key].get<std::string>())) return false;
    }
    return true;
}

/** Keep text-based callers on the same complete document, data and backend checks. */
bool cpu_condition_met(const std::string &text, const nativeprofile::cache::Snapshot &snapshot, bool check_backend = true) {
    return cpu_condition_met_document(nlohmann::ordered_json::parse(text, nullptr, false), snapshot, check_backend);
}

/** Acquire the exact target namespace and retain kernel/userspace ownership checks before entering it. */
int enter_app_namespace(const NamespaceRequest &request, const std::string &package) {
    if (request.uid < 10000 || process_uid(request.pid) != request.uid || !request.start_time || process_start_time(request.pid) != request.start_time) return -10;
    int target_ns = nativeprofile::file_view::open_mount_namespace(request.pid);
    int worker_ns = open("/proc/thread-self/ns/mnt", O_RDONLY | O_CLOEXEC);
    struct stat target{}, worker{};
    const bool isolated = target_ns >= 0 && worker_ns >= 0 && fstat(target_ns, &target) == 0 &&
        fstat(worker_ns, &worker) == 0 && target.st_ino != worker.st_ino;
    if (worker_ns >= 0) close(worker_ns);
    const bool kernel_exclusive = isolated && !package.empty() &&
        nativeprofile::namespace_verifier::exclusive(target_ns, target.st_ino, request.pid, request.uid, request.start_time, nativeprofile::install_names::device_path(nativeprofile::install_names::DeviceNamespace));
    const bool exclusive = isolated && !package.empty() &&
        (kernel_exclusive ||
         namespace_is_exclusive(target.st_ino, request.pid, package));
    if (!exclusive) {
        if (target_ns >= 0) close(target_ns);
        return -11;
    }
    if (setns(target_ns, CLONE_NEWNS)) { close(target_ns); return -12; }
    close(target_ns);
    if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return -13;
    return kernel_exclusive ? 2 : 1;
}

/** Recheck the live owner; isolate CPU staging/publication parents or retain the legacy real-mount scope. */
int enter_file_view_namespace(const NamespaceRequest &request, const nativeprofile::file_view::Session &view,
                             bool mount_required,
                             nativeprofile::mount_isolation::Mode mode = nativeprofile::mount_isolation::Mode::legacy) {
    const int target_ns = view.verified_namespace(request.pid, request.uid, request.start_time);
    struct stat target{}, worker{};
    const bool isolated = target_ns >= 0 && !fstat(target_ns, &target) &&
        !stat("/proc/thread-self/ns/mnt", &worker) && target.st_ino != worker.st_ino;
    if (!isolated) { if (target_ns >= 0) close(target_ns); return -11; }
    // Content views are already bound to this exact namespace in the kernel; no mount operation is needed.
    if (!mount_required) { close(target_ns); return 3; }
    if (setns(target_ns, CLONE_NEWNS)) { close(target_ns); return -12; }
    close(target_ns);
    if (mode == nativeprofile::mount_isolation::Mode::cpu_sysfs) {
        if (!nativeprofile::mount_isolation::privatize_cpu_parents()) return -13;
    } else if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return -13;
    return 3;
}

/** Label a freshly created directory so the confined worker can populate it.
 *  A new directory under /dev inherits the device type, which the worker may only relabel, not write. */
bool stage_directory(const char *path) {
    constexpr char label[] = "u:object_r:system_file:s0";
    return setxattr(path, "security.selinux", label, sizeof(label), 0) == 0;
}

/** Own only this transaction's directory and tmpfs; committed target mounts outlive the worker. */
struct PropertyView {
    std::string target, path;
    size_t rewritten = 0;
    bool created = false, staging_mounted = false, mounted = false, keep = false;
    /** Detach a rejected tmpfs before removing its empty mountpoint; never unlink mounted contents. */
    ~PropertyView() {
        if (!created) return;
        const char *mountpoint = staging_mounted ? path.c_str() : (mounted && !keep ? target.c_str() : nullptr);
        if (mountpoint && umount2(mountpoint, MNT_DETACH)) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "property_cleanup_detach_failed errno=%d", errno);
            return;
        }
        if (rmdir(path.c_str()) && errno != ENOENT)
            __android_log_print(ANDROID_LOG_WARN, kTag, "property_cleanup_rmdir_failed errno=%d", errno);
    }
};

/** Stage assignments/removals with original metadata and labels; only private per-file preparations may omit unedited areas.
 *  Application directory installation always retains the default complete-directory behavior. */
int initialize_properties(const NamespaceRequest &request, const nativeprofile::Profile &profile,
                          const std::map<std::string, std::vector<Edit>> &edits, SharedStatus *status,
                          bool edited_areas_only = false) {
    if (!nativeprofile::property_view_requested(profile)) return 0;
    if (request.property_reload != 1) return -64;
    size_t count = 0;
    for (const auto &area : edits) for (const auto &edit : area.second) if (!edit.remove && !edit.key.empty()) ++count;
    if (count != profile.properties.size()) return -50;
    PropertyView view;
    view.target = "/dev/__properties__";
    // The view must share the property directory's filesystem, otherwise untouched areas cannot be linked.
    view.path = "/dev/.na_props_" + std::to_string(request.pid) + "_" + std::to_string(getpid());
    if (mkdir(view.path.c_str(), 0700)) return -51;
    view.created = true;
    // The worker may only write inside a directory it has relabeled, not one that still carries the device type.
    if (!stage_directory(view.path.c_str())) return -51;
    // A fresh tmpfs moved onto the target reports root "/" and type "tmpfs" in mountinfo, exactly
    // like the system's own property mount; a bind of a scratch directory would expose that path.
    if (mount("tmpfs", view.path.c_str(), "tmpfs", 0, nullptr)) return -51;
    view.staging_mounted = true;
    for (const auto &area : edits) {
        NP_DEBUG_LOG("debug_property_area pid=%d path=%s fields=%zu", request.pid, area.first.c_str(), area.second.size());
        int original = open(area.first.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        struct stat original_stat{};
        if (original < 0 || fstat(original, &original_stat) || !S_ISREG(original_stat.st_mode) || original_stat.st_size <= 0 ||
            original_stat.st_size > 1024 * 1024 || (original_stat.st_mode & 0222)) { if (original >= 0) close(original); return -53; }
        std::string bytes(original_stat.st_size, '\0');
        size_t offset = 0;
        while (offset < bytes.size()) {
            ssize_t size = read(original, bytes.data() + offset, bytes.size() - offset);
            if (size < 0 && errno == EINTR) continue;
            if (size <= 0) { close(original); return -54; }
            offset += size;
        }
        char label[256];
        const ssize_t label_size = fgetxattr(original, "security.selinux", label, sizeof(label));
        close(original);
        if (label_size <= 0) return -55;
        std::set<std::string> removed;
        for (const auto &edit : area.second) {
            if (edit.remove) removed.insert(edit.key);
            else if (!write_property(bytes.data(), bytes.size(), edit)) {
                snprintf(status->property_failure_area, sizeof(status->property_failure_area), "%s", area.first.c_str());
                snprintf(status->property_failure_key, sizeof(status->property_failure_key), "%s", edit.key.c_str());
                status->property_failure_stage = 1;
                return -56;
            }
        }
        // Value-only edits may orphan a former long value too, so every private area is rebuilt.
        if (area.first != "/dev/__properties__/property_info" && !nativeprofile::property_area::remove(bytes, removed)) {
            snprintf(status->property_failure_area, sizeof(status->property_failure_area), "%s", area.first.c_str());
            status->property_failure_stage = 2;
            return -56;
        }
        const auto name = area.first.substr(area.first.rfind('/') + 1);
        const auto staged = view.path + "/" + name;
        int copy = open(staged.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (copy < 0) return -57;
        offset = 0;
        while (offset < bytes.size()) {
            ssize_t size = write(copy, bytes.data() + offset, bytes.size() - offset);
            if (size < 0 && errno == EINTR) continue;
            if (size <= 0) break;
            offset += size;
        }
        // Keep the original timestamps: a freshly written copy would otherwise show today's mtime
        // while every system property file carries the boot-relative time, which is easy to spot.
        // Apply them before the SELinux relabel, because the worker may not setattr a property_type file.
        struct timespec stamp[2] = {original_stat.st_atim, original_stat.st_mtim};
        const bool ready = offset == bytes.size() && fchown(copy, original_stat.st_uid, original_stat.st_gid) == 0 &&
            fchmod(copy, original_stat.st_mode & 0777) == 0 && futimens(copy, stamp) == 0 &&
            fsetxattr(copy, "security.selinux", label, label_size, 0) == 0;
        close(copy);
        if (!ready) return -58;
        ++view.rewritten;
    }
    DIR *directory = edited_areas_only ? nullptr : opendir(view.target.c_str());
    if (!edited_areas_only && !directory) return -53;
    size_t linked = 0;
    // Per-file preparations leave every unrelated area live in the application; no copy is needed here.
    while (directory) {
        auto *entry = readdir(directory);
        if (!entry) break;
        const std::string name = entry->d_name;
        if (name == "." || name == "..") continue;
        if (edits.count(view.target + "/" + name)) continue;
        const std::string source = view.target + "/" + name;
        const std::string destination = view.path + "/" + name;
        struct stat info{};
        if (stat(source.c_str(), &info) || !S_ISREG(info.st_mode) || info.st_size <= 0) continue;
        const int input = open(source.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (input < 0) continue;
        char area_label[256];
        const ssize_t area_label_size = fgetxattr(input, "security.selinux", area_label, sizeof(area_label));
        if (area_label_size <= 0) { close(input); continue; }
        const int output = open(destination.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (output < 0) { close(input); continue; }
        const bool copied = nativeprofile::copy_file_exact(input, output, info.st_size);
        close(input);
        struct timespec stamp[2] = {info.st_atim, info.st_mtim};
        const bool ok = copied && fchown(output, info.st_uid, info.st_gid) == 0 &&
            fchmod(output, info.st_mode & 0777) == 0 && futimens(output, stamp) == 0 &&
            fsetxattr(output, "security.selinux", area_label, area_label_size, 0) == 0;
        close(output);
        if (!ok) { unlink(destination.c_str()); continue; }
        ++linked;
    }
    if (directory) closedir(directory);
    // An empty view would present an unusable property directory to the app.
    if (!edited_areas_only && !linked) return -61;
    struct stat target_stat{};
    if (stat(view.target.c_str(), &target_stat)) return -53;
    if (chown(view.path.c_str(), target_stat.st_uid, target_stat.st_gid) ||
        chmod(view.path.c_str(), target_stat.st_mode & 07777)) return -62;
    char directory_label[256];
    const ssize_t directory_label_size = getxattr(view.target.c_str(), "security.selinux", directory_label, sizeof(directory_label));
    if (directory_label_size <= 0 || setxattr(view.path.c_str(), "security.selinux", directory_label, directory_label_size, 0)) return -62;
    if (mount(view.path.c_str(), view.target.c_str(), nullptr, MS_MOVE, nullptr)) return -63;
    view.staging_mounted = false;
    view.mounted = true;
    __atomic_store_n(&status->property_areas, static_cast<int>(view.rewritten), __ATOMIC_RELEASE);
    nativeprofile::startup::publish(&status->property_result, 1);
    const int verification = nativeprofile::startup::await_change(&status->property_verified, 0, 3000);
    if (verification != 1) {
        if (umount2(view.target.c_str(), MNT_DETACH)) return -65;
        view.mounted = false;
        return -60;
    }
    view.keep = true;
    return 2;
}

#include "prepared-properties.hpp"

/** Rewrite MemTotal in a copy of /proc/meminfo and bind it in place.
 *  Retain the successful source name until the CPU proc transaction finishes: moving a bind mount
 *  whose backing dentry was already unlinked can fail with ENOENT. Preserve the original label,
 *  owner and permissions before binding so the app retains its original read access. */
int mask_meminfo(const NamespaceRequest &request, std::string &retained_source) {
    static const char *const target = "/proc/meminfo";
    struct stat probe{};
    if (stat(target, &probe)) return 0;
    char label[256]{};
    const ssize_t label_size = getxattr(target, "security.selinux", label, sizeof(label));
    if (label_size <= 0 || label_size >= static_cast<ssize_t>(sizeof(label))) return 0;
    const int input = open(target, O_RDONLY | O_CLOEXEC);
    if (input < 0) return 0;
    char buffer[4096];
    const ssize_t length = read(input, buffer, sizeof(buffer) - 1);
    close(input);
    if (length <= 0) return 0;
    buffer[length] = '\0';
    char *total = strstr(buffer, "MemTotal:");
    if (!total) return 0;
    char *line_end = strchr(total, '\n');
    if (!line_end) return 0;
    // Keep roughly 8 GiB, which is the common configuration for the spoofed family.
    const char *replacement = "MemTotal:        7900000 kB";
    std::string output(buffer, static_cast<size_t>(total - buffer));
    output += replacement;
    output.append(line_end, static_cast<size_t>(length - (line_end - buffer)));
    const std::string staging = "/dev/.na_mem_" + std::to_string(request.pid) + "_" + std::to_string(getpid());
    const int fd = open(staging.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return 0;
    const ssize_t written = write(fd, output.data(), output.size());
    const bool prepared = written == static_cast<ssize_t>(output.size()) &&
        fchown(fd, probe.st_uid, probe.st_gid) == 0 && fchmod(fd, probe.st_mode & 0777) == 0 &&
        fsetxattr(fd, "security.selinux", label, static_cast<size_t>(label_size), 0) == 0;
    close(fd);
    if (!prepared) { unlink(staging.c_str()); return 0; }
    const int applied = mount(staging.c_str(), target, nullptr, MS_BIND, nullptr) == 0 ? 1 : 0;
    if (applied) retained_source = staging;
    else unlink(staging.c_str());
    NP_DEBUG_LOG("meminfo_masked pid=%d applied=%d", request.pid, applied);
    return applied;
}

/** Release only the temporary source name after proc commit/rollback; the live meminfo bind stays readable. */
bool release_meminfo_source(std::string &source) {
    if (source.empty()) return true;
    int result;
    do { result = unlink(source.c_str()); } while (result && errno == EINTR);
    if (result && errno != ENOENT) return false;
    source.clear();
    return true;
}

/** Publish authenticated CPU bytes; only a bound original-inode content view can consume a native proc-labeled provider FD. */
std::string prepare_cpu_source(const NamespaceRequest &request, const std::string &bytes, bool original_inode_view = false) {
    if (!valid_cpu(bytes)) { errno = EINVAL; return {}; }
    const auto *installation = nativeprofile::install_names::current();
    if (!installation) {
        __android_log_print(ANDROID_LOG_WARN, kTag, "cpu_installation_invalid");
        return {};
    }
    const auto cpu = nativeprofile::cpu_provider_publish(request.pid, request.uid, request.start_time, bytes,
        installation->value(nativeprofile::install_names::ModuleCpu), installation->cpu_prefix());
    if (cpu.empty()) {
        __android_log_print(ANDROID_LOG_WARN, kTag, "cpu_provider_publish_failed pid=%d errno=%d", request.pid, errno);
        return {};
    }
    // Path redirects require an app-readable label. Original-inode streams retain cpuinfo's own VFS/LSM checks
    // and consume only this exact-owner immutable provider, without opening its pathname as the app.
    char cpu_label[128]{};
    const auto label_size = getxattr(cpu.c_str(), "security.selinux", cpu_label, sizeof(cpu_label) - 1);
    const bool label_allowed = label_size > 0 && (!strcmp(cpu_label, "u:object_r:proc_meminfo:s0") ||
        (original_inode_view && !strcmp(cpu_label, "u:object_r:proc:s0")));
    if (!label_allowed) {
        __android_log_print(ANDROID_LOG_WARN, kTag, "cpu_installation_label_invalid pid=%d errno=%d", request.pid, errno);
        return {};
    }
    return cpu;
}

/** Verify the CPU transaction published before namespace entry, then retain it after the app confirms real reads. */
int initialize_cpu_view(nativeprofile::file_view::Session &view, SharedStatus *status, int pin_socket) {
    if (!view.healthy()) return -74;
    nativeprofile::startup::publish(&status->cpu_result, 1);
    const int verified = nativeprofile::startup::await_change(&status->cpu_verified, 0, 2000);
    int result = verified == 1 && view.healthy() ? 2 : -43;
    if (result > 0 && !send_descriptor(pin_socket, view.descriptor(), 1)) result = -44;
    if (result > 0) {
        const int own = view.release();
        if (own >= 0) close(own);
    } else view.reset();
    return result;
}

/** Transfer the ordinary tree after specialization, then bind only the exact file already held by the authenticated target. */
bool bind_cpu_directory(nativeprofile::cpu_directory::Snapshot &tree, const NamespaceRequest &request,
                        SharedStatus *status, int app_socket) {
    nativeprofile::startup::publish(&status->cpu_result, 3);
    int32_t received = -1;
    if (!nativeprofile::cpu_directory::Wire::send_fd(app_socket, tree.descriptor()) ||
        !nativeprofile::cpu_directory::Wire::word(app_socket, received, false) || received < 0) return false;
    const int space = nativeprofile::file_view::open_mount_namespace(request.pid);
    const bool bound = space >= 0 && tree.bind(request.pid, request.uid, request.start_time, received, space);
    const int error = errno;
    if (space >= 0) close(space);
    errno = error;
    return bound;
}

/** Retain the verified directory control in the companion before publishing final CPU success; failure revokes routing. */
bool retain_cpu_directory(nativeprofile::cpu_directory::Snapshot &tree, int lease_socket) {
    int32_t accepted = 0;
    const bool retained = nativeprofile::cpu_directory::Wire::send_fd(lease_socket, tree.control_descriptor()) &&
        nativeprofile::cpu_directory::Wire::word(lease_socket, accepted, false) && accepted == 1;
    if (retained) {
        const int descriptor = tree.release_control();
        if (descriptor >= 0) close(descriptor);
    } else {
        (void)tree.unbind();
    }
    return retained;
}

/** Retain the previous private-proc redirect transport only when the content-view extension is unavailable. */
int initialize_cpu(const NamespaceRequest &request, const std::string &bytes, SharedStatus *status, int pin_socket,
                   int control, const std::string &prepared_source = {}) {
    if (!valid_cpu(bytes)) return -34;
    if (!supports_redirect(control)) return -30;
    const auto options = proc_options();
    struct stat before{}, after{};
    if (options.empty() || stat("/proc", &before)) return -35;
    const auto cpu = prepared_source.empty() ? prepare_cpu_source(request, bytes) : prepared_source;
    if (cpu.empty()) return -36;
    nativeprofile::ProcMountSwap transaction;
    const auto mountinfo = read_stream("/proc/self/mountinfo", 1024 * 1024);
    const bool mounted = transaction.begin(options, mountinfo);
    if (!mounted) {
        __android_log_print(ANDROID_LOG_WARN, kTag,
            "cpu_proc_prepare_failed pid=%d stage=%s errno=%d mountinfo_bytes=%zu",
            request.pid, transaction.failure_stage(), transaction.failure_errno(), mountinfo.size());
    }
    int result = -40;
    if (mounted && stat("/proc", &after) == 0 && after.st_dev != before.st_dev) {
        // A per-PID alias keeps SUSFS entries distinct between concurrently configured apps.
        const auto alias = "/proc/" + std::to_string(request.pid) + "/root/proc/cpuinfo";
        result = register_process_redirect(request, alias, cpu, control);
    } else if (mounted) result = -41;
    if (result > 0) {
        // The managed backend retains both real paths. Legacy kernels still need the actual cpuinfo inode pin.
        // A 32-bit compatibility runtime may synthesize /proc/cpuinfo, so managed leases keep only a proc marker here.
        int pin = open(result == 2 ? "/proc" : "/proc/cpuinfo", O_PATH | O_CLOEXEC | (result == 2 ? O_DIRECTORY : 0));
        if (pin < 0 || !send_descriptor(pin_socket, pin, result == 2 ? 1 : 0)) result = -44;
        if (pin >= 0) close(pin);
    }
    if (result > 0) {
        nativeprofile::startup::publish(&status->cpu_result, 1);
        const int verification = nativeprofile::startup::await_change(&status->cpu_verified, 0, 2000);
        result = verification == 1 ? 2 : -43;
    }
    if (result > 0 && !transaction.commit()) result = -42;
    if (result < 0 && !transaction.rollback()) result = -42;
    NP_DEBUG_LOG("cpu_worker pid=%d result=%d proc_before=%llu proc_after=%llu errno=%d", request.pid, result,
        static_cast<unsigned long long>(before.st_dev), static_cast<unsigned long long>(after.st_dev), errno);
    return result;
}

#ifndef NATIVEPROFILE_STANDALONE
/** Own only a newly accepted initialization socket; the original companion socket belongs to Zygisk. */
struct InitializationSocket {
    int value = -1;
    /** Close the accepted descriptor on every companion return; forked workers close their copy on exit. */
    ~InitializationSocket() { if (value >= 0) close(value); }
};

/** Authenticate targets, retain committed views in the companion, and confine setup to workers. */
void namespace_companion(int socket) {
    // Verify and cache installation state before any worker enters an application namespace.
    (void)nativeprofile::install_names::current();
    static nativeprofile::TargetFilter target_filter;
    static nativeprofile::CpuLeases cpu_leases;
    static nativeprofile::CpuLeases cpu_directory_leases;
    static nativeprofile::file_view::Registry file_views;
    cpu_leases.prune();
    cpu_directory_leases.prune();
    file_views.prune();
    struct timeval timeout{8, 0};
    setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    int32_t operation=0;
    if (!transfer_bytes(socket,&operation,sizeof(operation),false)) return;
    nativeprofile::cache::Snapshot snapshot;
    nativeprofile::initialization::Continuation continuation;
    std::string authenticated_device;
    std::string authenticated_config, selected_system_version;
    nativeprofile::Profile selected_profile;
    if (operation==1 || operation==3 || operation==4) {
        SnapshotRequest request{};
        std::string process;
        int32_t initial_pid = 0;
        uint64_t initial_start = 0;
        if (operation==3 || operation==4) {
            if (!transfer_bytes(socket,&request,sizeof(request),false) || request.uid<10000 ||
                !request.name_size || request.name_size>255 || request.child_zygote>1) return;
            if (operation==4 && (!transfer_bytes(socket,&initial_pid,sizeof(initial_pid),false) ||
                !transfer_bytes(socket,&initial_start,sizeof(initial_start),false) || initial_pid<=0 ||
                !initial_start || process_start_time(initial_pid)!=initial_start)) return;
            process.resize(request.name_size);
            if (!transfer_bytes(socket,process.data(),process.size(),false) || process.find('\0')!=std::string::npos) return;
        }
        const auto routed_process = nativeprofile::application_process(process, request.child_zygote != 0);
        if (operation!=1 && routed_process.empty()) return;
        const auto routing_stamp = nativeprofile::target_stamp(kModule, nativeprofile::auth::kStateDirectory);
        if (operation!=1 && target_filter.excludes(routing_stamp,routed_process,request.uid/100000)) {
            nativeprofile::cache::send_json(socket,nlohmann::ordered_json{{"ok",true},{"matched",false}},500);
            return;
        }
        // This is a root companion handler, separate from the application and zygote threads.
        (void)apply_startup_worker_affinity();
        std::string error,key;
        nativeprofile::auth::WipeString wipe(key); nativeprofile::auth::Binding binding;
        bool ready=nativeprofile::cache::get(kModule,snapshot,error,false,operation==4);
        if (!ready || !nativeprofile::model_requested(snapshot.config)) prepared_properties_invalidate();
        target_filter.remember(routing_stamp, nativeprofile::target_stamp(kModule,nativeprofile::auth::kStateDirectory),
            ready ? snapshot.config : nlohmann::ordered_json{});
        if (ready && operation!=1) {
            selected_system_version = nativeprofile::system_android_version();
            selected_profile = nativeprofile::select_process_profile_document(snapshot.config,process,request.uid/100000,
                request.child_zygote != 0,selected_system_version);
            if (!selected_profile.matched) {
                nativeprofile::cache::send_json(socket,nlohmann::ordered_json{{"ok",true},{"matched",false}},500);
                return;
            }
        }
        ready=ready && nativeprofile::auth::load_binding(nativeprofile::auth::collect_identity(),binding,key,error);
        if (ready && operation==4) {
            authenticated_device = binding.device_hash;
            authenticated_config = snapshot.config.dump();
            ready = continuation.begin({initial_pid,request.uid,request.child_zygote,initial_start,
                config_hash(authenticated_config),process},snapshot.state_revision,nativeprofile::initialization::now_milliseconds());
            if (!ready) error = "continuation_invalid";
        }
        std::string gpu_redaction_path;
        if (ready && operation == 4 && selected_profile.hide_gpu_info && !request.child_zygote) {
            // Root reads only its private location note. The real app later authenticates and opens the immutable APK image.
            const int directory = open(kModule, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
            if (directory >= 0) {
                nativeprofile::gpu_redaction::container::read_location(directory, gpu_redaction_path);
                close(directory);
            }
        }
        const bool sent = !ready ?
            nativeprofile::cache::send_json(socket,nlohmann::ordered_json{{"ok",false},{"code",error}},500) :
            gpu_redaction_path.empty() ?
                nativeprofile::cache::send_snapshot_response(socket,snapshot.envelope,binding.device_hash,500) :
                nativeprofile::cache::send_json(socket,nlohmann::ordered_json{{"ok",true},
                    {"envelope",snapshot.envelope},{"device_hash",binding.device_hash},
                    {"gpu_redaction_path",gpu_redaction_path}},500);
        if (operation!=4 || !ready || !sent) return;
        // A successful snapshot can continue only on this same, bounded connection.
        timeout = {2,0};
        setsockopt(socket,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    }
    if (operation!=2 && operation!=4) return;
    NamespaceRequest request{};
    if (!transfer_bytes(socket, &request, sizeof(request), false) || !request.name_size || request.name_size > 255 ||
        (request.vendor_mask & ~nativeprofile::oplus_identity_mask) ||
        (request.vivo_mask & ~nativeprofile::vivo_identity_mask) || request.property_reload > 1 || request.child_zygote > 1 ||
        request.status_channel > 2 || (request.status_channel == 2 && operation != 4) ||
        (request.child_zygote && request.cpu_requested)) return;
    std::string name(request.name_size, '\0');
    if (!transfer_bytes(socket, name.data(), name.size(), false) || nativeprofile::application_process(name, request.child_zygote != 0).empty()) return;
    struct stat stat{};
    SharedStatus *status = nullptr;
    if (request.status_channel) {
        // Only the root companion and its forked worker share this anonymous page; it never enters the app.
        stat.st_size = sysconf(_SC_PAGESIZE);
        status = static_cast<SharedStatus *>(mmap(nullptr, stat.st_size, PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_ANONYMOUS, -1, 0));
        if (status != MAP_FAILED) {
            status->property_result = -100;
            status->cpu_result = request.cpu_requested ? -100 : 0;
        }
    } else {
        const int fd = receive_descriptor(socket);
        if (fd < 0 || fstat(fd, &stat) || stat.st_size != sysconf(_SC_PAGESIZE)) { if (fd >= 0) close(fd); return; }
        status = static_cast<SharedStatus *>(mmap(nullptr, stat.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
        close(fd);
    }
    if (status == MAP_FAILED) return;
    nativeprofile::initialization::Channel<SharedStatus> initialization_channel;
    if (request.status_channel == 1) initialization_channel.bind(socket, status, false);
    nativeprofile::startup::ScopedWaitTransport initialization_route(initialization_channel.transport());
    const auto observed_authorize = observed_clock_us();
    std::string authorization_error;
    bool authorized = false;
    if (operation==4) {
        nativeprofile::auth::Binding binding;
        std::string key,current_state; nativeprofile::auth::WipeString wipe(key);
        const bool unchanged = access((std::string(kModule)+"/disable").c_str(),F_OK)!=0 &&
            access((std::string(kModule)+"/remove").c_str(),F_OK)!=0 &&
            nativeprofile::auth::verify_manifest(kModule,authorization_error) &&
            nativeprofile::auth::load_binding(nativeprofile::auth::collect_identity(),binding,key,authorization_error) &&
            binding.device_hash==authenticated_device &&
            nativeprofile::initialization::capture_state(nativeprofile::auth::kStateDirectory,current_state);
        authorized = continuation.consume({request.pid,request.uid,request.child_zygote,request.start_time,
            request.config_hash,name},unchanged?current_state:std::string(),nativeprofile::initialization::now_milliseconds()) && unchanged;
        if (!authorized) authorization_error = "initialization_changed";
    } else authorized = nativeprofile::cache::get(kModule,snapshot,authorization_error);
    status->auth_us = observed_clock_us() - observed_authorize;
    const auto config=authorized?(operation==4?std::move(authenticated_config):snapshot.config.dump()):std::string();
    if (!authorized) {
        prepared_properties_invalidate();
        nativeprofile::startup::publish(&status->property_result, -46);
        nativeprofile::startup::publish(&status->cpu_result, -46);
        __android_log_print(ANDROID_LOG_WARN, kTag, "authorization_blocked stage=companion code=%s", authorization_error.c_str());
        munmap(status, stat.st_size); return;
    }
    const auto system_version = nativeprofile::system_android_version();
    auto profile = operation == 4 && selected_system_version == system_version ? std::move(selected_profile) :
        nativeprofile::select_process_profile_document(snapshot.config, name, request.uid / 100000,
            request.child_zygote != 0, system_version);
    omit_unavailable_version_aliases(profile);
    // Vendor removals stay outside required assignments, matching app verification.
    if (request.cpu_requested != 1 || !cpu_condition_met_document(snapshot.config,snapshot)) profile.cpu_file.clear();
    if (!profile.matched || config_hash(config) != request.config_hash) {
        nativeprofile::startup::publish(&status->property_result, -23);
        nativeprofile::startup::publish(&status->cpu_result, -23);
        munmap(status, stat.st_size); return;
    }
    nativeprofile::initialization::Reconnect reconnection;
    InitializationSocket reconnected_socket;
    if (request.status_channel == 2) {
        nativeprofile::initialization::ReconnectTicket ticket;
        if (!reconnection.prepare(ticket) ||
            !nativeprofile::initialization::Reconnect::transfer_ticket(socket, ticket, true, 1000)) {
            munmap(status, stat.st_size); return;
        }
        reconnected_socket.value = reconnection.accept(ticket, request.pid, request.uid, 2500);
        if (reconnected_socket.value < 0 || process_start_time(request.pid) != request.start_time ||
            process_uid(request.pid) != request.uid) {
            munmap(status, stat.st_size); return;
        }
        initialization_channel.bind(reconnected_socket.value, status, false);
    }
    nativeprofile::startup::ScopedWaitTransport connected_route(initialization_channel.transport());
    const auto cpu_bytes=profile.cpu_file.empty()?std::string():snapshot.cpu[profile.cpu_file].get<std::string>();
    if (request.cpu_requested && profile.cpu_file.empty()) nativeprofile::startup::publish(&status->cpu_result, -34);
    auto cpu_lease = profile.cpu_file.empty() ? nativeprofile::CpuLeases::Reservation{} :
        cpu_leases.reserve(request.pid, request.start_time, process_start_time);
    const bool reserve_cpu = static_cast<bool>(cpu_lease);
    const bool directory_requested = reserve_cpu && !request.child_zygote &&
        (!profile.cpu_sysfs.empty() || !profile.cpu_sysfs_missing.empty());
    auto directory_lease = !directory_requested ? nativeprofile::CpuLeases::Reservation{} :
        cpu_directory_leases.reserve(request.pid, request.start_time, process_start_time);
    if (!profile.cpu_file.empty() && !reserve_cpu) {
        __android_log_print(ANDROID_LOG_WARN, kTag, "cpu_owner_reserve_failed pid=%d errno=%d", request.pid, errno);
        nativeprofile::startup::publish(&status->cpu_result, -45);
    }
    int pin_sockets[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pin_sockets)) {
        nativeprofile::startup::publish(&status->property_result, -44);
        nativeprofile::startup::publish(&status->cpu_result, -44);
        munmap(status, stat.st_size);
        return;
    }
    int view_sockets[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, view_sockets)) {
        close(pin_sockets[0]); close(pin_sockets[1]);
        nativeprofile::startup::publish(&status->property_result, -44);
        nativeprofile::startup::publish(&status->cpu_result, -44);
        munmap(status, stat.st_size);
        return;
    }
    const bool gpu_maps_requested = profile.hide_gpu_info && !request.child_zygote;
    int gpu_maps_sockets[2]{-1, -1};
    if (gpu_maps_requested &&
        socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, gpu_maps_sockets)) {
        close(pin_sockets[0]); close(pin_sockets[1]);
        close(view_sockets[0]); close(view_sockets[1]);
        nativeprofile::startup::publish(&status->property_result, -44);
        nativeprofile::startup::publish(&status->cpu_result, -44);
        munmap(status, stat.st_size);
        return;
    }
    int directory_sockets[2]{-1, -1};
    if (directory_requested && directory_lease &&
        socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, directory_sockets)) {
        close(pin_sockets[0]); close(pin_sockets[1]);
        close(view_sockets[0]); close(view_sockets[1]);
        if (gpu_maps_sockets[0] >= 0) close(gpu_maps_sockets[0]);
        if (gpu_maps_sockets[1] >= 0) close(gpu_maps_sockets[1]);
        nativeprofile::startup::publish(&status->property_result, -44);
        nativeprofile::startup::publish(&status->cpu_result, -44);
        munmap(status, stat.st_size);
        return;
    }
    const int app_socket = reconnected_socket.value >= 0 ? reconnected_socket.value : socket;
    // Compute current-request edits before fork; only bionic read mappings are retained.
    const auto observed_edits = observed_clock_us();
    const auto edits = cached_profile_edits(profile);
    status->edits_us = observed_clock_us() - observed_edits;
    const auto observed_preparation = observed_clock_us();
    const auto prepared_key = prepared_properties_key(config,request,profile,edits);
    const bool property_requested = nativeprofile::property_view_requested(profile);
    const bool property_edits_requested = property_requested && (!profile.properties.empty() || !edits.empty());
    const auto prepared = property_edits_requested ? prepared_properties_get(prepared_key,request,profile,edits) :
        std::shared_ptr<PreparedProperties>{};
    status->preparation_us = observed_clock_us() - observed_preparation;
    const auto observed_fork = observed_clock_us();
    const pid_t worker = fork();
    if (worker == 0) {
        close(pin_sockets[0]);
        close(view_sockets[0]);
        if (gpu_maps_sockets[0] >= 0) close(gpu_maps_sockets[0]);
        if (directory_sockets[0] >= 0) close(directory_sockets[0]);
        status->fork_us = observed_clock_us() - observed_fork;
        (void)apply_startup_worker_affinity();
        std::string prepared_difference;
        int prepared_tree = -1;
        const auto observed_uid = observed_clock_us();
        const bool specialized = await_app_specialization(request, status);
        status->uid_us = observed_clock_us() - observed_uid;
        if (!specialized) {
            nativeprofile::startup::publish(&status->property_result, -37);
            nativeprofile::startup::publish(&status->cpu_result, -37);
            _exit(52);
        }
        const bool active = access((std::string(kModule)+"/disable").c_str(),F_OK) != 0 &&
            access((std::string(kModule)+"/remove").c_str(),F_OK) != 0;
        nativeprofile::file_view::Session file_view, cpu_view, gpu_maps_view;
        if (active && gpu_maps_requested) {
            const auto gpu_device = nativeprofile::install_names::device_path(nativeprofile::install_names::DeviceFileView);
            const bool bound = gpu_maps_view.bind(request.pid, request.uid, request.start_time, gpu_device);
            const int added = bound ? nativeprofile::file_view::add_gpu_mapping_view(gpu_maps_view) : -1;
            const bool committed = added > 0 && gpu_maps_view.commit();
            // A queued SCM_RIGHTS reference survives this worker's _exit until the companion receives it.
            const bool transferred = committed &&
                send_descriptor(gpu_maps_sockets[1], gpu_maps_view.descriptor());
            const int error = transferred ? 0 : errno;
            if (!transferred) gpu_maps_view.reset();
            __android_log_print(ANDROID_LOG_INFO, kTag,
                "gpu_maps_stage pid=%d staged=%d fields=%d transferred=%d errno=%d", request.pid,
                committed ? 1 : -1, added, transferred ? 1 : 0, error);
        }
        if (gpu_maps_sockets[1] >= 0) close(gpu_maps_sockets[1]);
        std::string cpu_source;
        bool cpu_view_ready = false;
        if (active && reserve_cpu && !profile.cpu_file.empty()) {
            const auto cpu_device = nativeprofile::install_names::device_path(nativeprofile::install_names::DeviceFileView);
            if (cpu_view.bind(request.pid, request.uid, request.start_time, cpu_device)) {
                cpu_source = prepare_cpu_source(request, cpu_bytes, true);
                const int original = cpu_source.empty() ? -1 : open("/proc/cpuinfo", O_RDONLY | O_CLOEXEC);
                const int source = cpu_source.empty() ? -1 : open(cpu_source.c_str(), O_RDONLY | O_CLOEXEC);
                // Commit before this root worker enters the app namespace, preserving its exclusivity check.
                cpu_view_ready = original >= 0 && source >= 0 &&
                    cpu_view.add_proc_stream(original, source, cpu_bytes.size()) && cpu_view.commit();
                const int stream_error = errno;
                if (original >= 0) close(original);
                if (source >= 0) close(source);
                if (!cpu_view_ready) {
                    cpu_view.reset();
                    if (stream_error != ENOTTY)
                        __android_log_print(ANDROID_LOG_WARN, kTag, "cpu_file_view_prepare_failed pid=%d errno=%d", request.pid, stream_error);
                }
            }
        }
        std::shared_ptr<PreparedProperties> selected_prepared = prepared;
        bool stale_prepared = false;
        if (property_edits_requested && active && access(nativeprofile::install_names::device_path(nativeprofile::install_names::DeviceFileView).c_str(), F_OK) == 0) {
            if (!file_view.bind(request.pid, request.uid, request.start_time, nativeprofile::install_names::device_path(nativeprofile::install_names::DeviceFileView))) {
                status->file_view_error = errno; status->file_view_failure_stage = 1; status->file_view_result = -70;
            }
            else {
                const auto observed_registration = observed_clock_us();
                const bool properties_ready = register_prepared_files(file_view, prepared_key, request, profile,
                    edits, selected_prepared, stale_prepared, &prepared_difference);
                status->view_registration_us = observed_clock_us() - observed_registration;
                if (!properties_ready) { status->file_view_error = errno; status->file_view_failure_stage = 2; }
                const int added = !properties_ready ? -1 : request.child_zygote ? 0 :
                    nativeprofile::file_view::add_sysfs_identity(file_view, profile);
                if (properties_ready && added < 0) { status->file_view_error = errno; status->file_view_failure_stage = 3; }
                bool committed = false;
                if (properties_ready && added >= 0) {
                    const auto observed_commit = observed_clock_us();
                    committed = file_view.commit();
                    status->view_commit_us = observed_clock_us() - observed_commit;
                    if (!committed) { status->file_view_error = errno; status->file_view_failure_stage = 4; }
                }
                if (!committed) status->file_view_result = -71;
                else {
                    status->file_view_result = 1;
                    status->file_view_rules = file_view.rules();
                    status->changed_mappings.assign(edits);
                    status->file_view_properties = 1;
                }
                if (status->file_view_result != 1) file_view.reset();
            }
        }
        const auto observed_clone = observed_clock_us();
        if (property_edits_requested && !status->file_view_properties && active && prepared && !prepared->file_view_only)
            prepared_tree = prepared->clone(prepared_key,true,false,&prepared_difference);
        status->clone_us = observed_clock_us() - observed_clone;
        snprintf(status->prepared_difference,sizeof(status->prepared_difference),"%s",prepared_difference.c_str());
        status->prepared_result = stale_prepared ? -1 : status->file_view_properties ? (selected_prepared == prepared ? 1 : 0) :
            prepared_tree >= 0 ? 1 : (prepared && !prepared->file_view_only && errno == ESTALE ? -1 : 0);
        if (prepared_tree == -2) {
            nativeprofile::startup::publish(&status->property_result,-67);
            nativeprofile::startup::publish(&status->cpu_result,-67);
            _exit(51);
        }
        // Only the authenticated root worker opens this channel; it never reaches the application or companion cache.
        // SELinux already permits ioctl on an inherited control, while opening arbitrary device nodes stays denied.
        const int cpu_control = active && reserve_cpu && !profile.cpu_file.empty() && !cpu_view_ready ?
            nativeprofile::susfs_control::open_channel() : -ENOENT;
        int entered = -46, namespace_check = -46;
        const bool legacy_namespace_mounts = (property_edits_requested && !status->file_view_properties) ||
            (reserve_cpu && !profile.cpu_file.empty() && !cpu_view_ready);
        const bool namespace_mounts_required = legacy_namespace_mounts;
        const auto namespace_mount_mode = nativeprofile::mount_isolation::Mode::legacy;
        /** Validate committed content views without changing propagation; retain isolation for real mount fallbacks. */
        const auto enter = [&] {
            const auto observed_ns = observed_clock_us();
            entered = !active ? -46 : status->file_view_properties ?
                enter_file_view_namespace(request, file_view, namespace_mounts_required, namespace_mount_mode) :
                !property_edits_requested && cpu_view_ready ?
                enter_file_view_namespace(request, cpu_view, namespace_mounts_required, namespace_mount_mode) :
                enter_app_namespace(request, name.substr(0, name.find(':')));
            namespace_check = entered;
            status->namespace_path = entered;
            status->namespace_inode = observed_namespace();
            status->namespace_us = observed_clock_us() - observed_ns;
            const auto observed_domain = observed_clock_us();
            if (entered > 0 && namespace_mounts_required) entered = prepare_mount_worker();
            status->domain_us = observed_clock_us() - observed_domain;
            return entered;
        };
        const auto observed_properties = observed_clock_us();
        int properties;
        if (!property_requested) {
            // A CPU content view validates its namespace without changing mounts or preparing property views.
            entered = enter();
            properties = entered > 0 ? 0 : entered;
        } else if (!property_edits_requested) {
            // Absent removal keys need no new view. Still require the app's real enumeration acknowledgment.
            entered = reserve_cpu && !profile.cpu_file.empty() ? enter() : active ? 1 : -46;
            properties = entered;
            if (entered > 0) {
                nativeprofile::startup::publish(&status->property_result, 1);
                properties = nativeprofile::startup::await_change(&status->property_verified, 0, 3000) == 1 ? 2 : -60;
            }
        } else if (status->file_view_properties) {
            properties = complete_file_view_properties(file_view, status, selected_prepared->areas, view_sockets[1], enter);
        } else {
            entered = enter();
            properties = entered;
            if (entered > 0) properties = prepared_tree >= 0 ? install_prepared_properties(prepared_tree,prepared->areas,status) : -66;
            if (entered > 0 && properties == -66) {
                if (status->prepared_result > 0) status->prepared_result = 0;
                properties = initialize_properties(request,profile,edits,status);
            }
        }
        if (prepared_tree >= 0) close(prepared_tree);
#if NATIVEPROFILE_DEBUG
        // This proc observation serves debug output only; production ownership checks use pinned descriptors.
        struct stat observed_live_app{};
        const auto observed_leader = std::to_string(request.pid);
        const auto observed_live_path = "/proc/"+observed_leader+"/task/"+observed_leader+"/ns/mnt";
        status->live_app_namespace_inode = ::stat(observed_live_path.c_str(),&observed_live_app) ? 0 : observed_live_app.st_ino;
#endif
        status->properties_us = observed_clock_us() - observed_properties - status->namespace_us - status->domain_us;
        nativeprofile::startup::publish(&status->property_result, properties);
        NP_DEBUG_LOG("property_worker pid=%d result=%d areas=%d prepared=%d namespace=%s", request.pid, properties, status->property_areas, status->prepared_result,
            namespace_check == 3 ? "file_view" : namespace_check == 2 ? "kernel" : namespace_check == 1 ? "userspace" : "rejected");
        const auto observed_auxiliary = observed_clock_us();
        if (file_view.descriptor() >= 0) file_view.reset();
        // Preserve the original memory information; profiles do not configure a memory override.
        status->auxiliary_us = observed_clock_us() - observed_auxiliary;
        const auto observed_cpu = observed_clock_us();
        if (reserve_cpu && !profile.cpu_file.empty()) {
            // The provider owns the payload, so only the live app identity still has to be rechecked here.
            const bool same_process = process_uid(request.pid) == request.uid &&
                process_start_time(request.pid) == request.start_time;
            nativeprofile::cpu_directory::Snapshot topology;
            const bool topology_requested = directory_requested;
            bool topology_ready = !topology_requested;
            const char *topology_stage = entered <= 0 ? "namespace" : !same_process ? "owner" :
                !directory_lease ? "lease" : "prepare";
            if (topology_requested && entered > 0 && same_process && directory_lease) {
                topology_ready = nativeprofile::prepare_cpu_directory(topology, profile,
                    nativeprofile::install_names::device_path(nativeprofile::install_names::DeviceCpuDirectory));
                if (topology_ready) {
                    topology_stage = "bind";
                    topology_ready = bind_cpu_directory(topology, request, status, app_socket);
                }
            }
            // Preserve the failure before timing, transport logging or cleanup can overwrite errno.
            const int topology_error = topology_ready ? 0 : errno;
            int cpu = entered <= 0 ? entered : !same_process ? -37 : !topology_ready ? -91 : cpu_view_ready ?
                initialize_cpu_view(cpu_view, status, pin_sockets[1]) :
                initialize_cpu(request, cpu_bytes, status, pin_sockets[1], cpu_control, cpu_source);
            if (cpu_view_ready)
                __android_log_print(cpu == 2 ? ANDROID_LOG_INFO : ANDROID_LOG_WARN, kTag,
                    "cpu_transport pid=%d mode=original_inode_view result=%d", request.pid, cpu);
            status->cpu_us = observed_clock_us() - observed_cpu;
            if (topology_requested) {
                if (cpu > 0 && !retain_cpu_directory(topology, directory_sockets[1])) cpu = -92;
                if (cpu <= 0) (void)topology.unbind();
                topology.reset();
                if (directory_sockets[1] >= 0) close(directory_sockets[1]);
            }
            if (!topology_ready) __android_log_print(ANDROID_LOG_WARN, kTag,
                "cpu_sysfs_failed pid=%d errno=%d stage=%s", request.pid, topology_error, topology_stage);
            nativeprofile::startup::publish(&status->cpu_result, cpu);
        }
        if (cpu_control >= 0) close(cpu_control);
        if (gpu_maps_requested &&
            nativeprofile::startup::await_change(&status->gpu_driver_requested, 0, 3000) == 1) {
            const int token = gpu_maps_view.gpu_driver_control();
            // Publish the framed status before SCM_RIGHTS, just like the existing CPU-directory handoff.
            nativeprofile::startup::publish(&status->gpu_driver_result, token >= 0 ? 1 : -1);
            if (token >= 0) {
                if (!nativeprofile::cpu_directory::Wire::send_fd(app_socket, token))
                    nativeprofile::startup::publish(&status->gpu_driver_result, -1);
                close(token);
            }
        }
        _exit(0);
    }
    close(pin_sockets[1]);
    close(view_sockets[1]);
    if (gpu_maps_sockets[1] >= 0) close(gpu_maps_sockets[1]);
    if (directory_sockets[1] >= 0) close(directory_sockets[1]);
    if (worker < 0) {
        nativeprofile::startup::publish(&status->property_result, -24);
        nativeprofile::startup::publish(&status->cpu_result, -24);
    }
    if (gpu_maps_sockets[0] >= 0) {
        const int gpu_maps_control = worker >= 0 ? receive_descriptor(gpu_maps_sockets[0]) : -1;
        close(gpu_maps_sockets[0]);
        const bool retained = gpu_maps_control >= 0 && file_views.retain(gpu_maps_control);
        __android_log_print(retained ? ANDROID_LOG_INFO : ANDROID_LOG_WARN, kTag,
            "gpu_maps_retained pid=%d status=%d", request.pid, retained ? 1 : -1);
    }
    if (directory_sockets[0] >= 0) {
        const int control = worker < 0 ? -1 :
            nativeprofile::cpu_directory::Wire::receive_fd(directory_sockets[0], 16000);
        int32_t accepted = directory_lease.retain(control, true) ? 1 : 0;
        if (control >= 0) (void)nativeprofile::cpu_directory::Wire::word(directory_sockets[0], accepted, true);
        close(directory_sockets[0]);
    }
    if (worker >= 0) while (waitpid(worker, nullptr, 0) < 0 && errno == EINTR) {}
    const int view_control = worker >= 0 ? receive_descriptor(view_sockets[0]) : -1;
    close(view_sockets[0]);
    if (view_control >= 0 && !file_views.retain(view_control)) status->file_view_result = -73;
    if (status->prepared_result < 0) prepared_properties_refresh(prepared,prepared_key,request,profile,edits);
    unsigned char cpu_lease_flags = 0;
    int pin = worker >= 0 && reserve_cpu ? receive_descriptor(pin_sockets[0], &cpu_lease_flags) : -1;
    close(pin_sockets[0]);
    // Managed controls can be revoked on a rejected combined transaction; legacy inode-only pins must keep their old lifetime.
    if (status->cpu_result != 2 && cpu_lease_flags == 1 && pin >= 0) { close(pin); pin = -1; }
    // A worker can send a pin and subsequently roll back; retain it only until this exact owner exits.
    (void)cpu_lease.retain(pin, cpu_lease_flags == 1);
    munmap(status, stat.st_size);
}
#endif
} // namespace

#ifdef NATIVEPROFILE_STANDALONE
/** Verify the property replacement in a disposable native process. */
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    auto profile = nativeprofile::select_profile(read_config(argv[1]), argv[2], 0);
    omit_unavailable_version_aliases(profile);
    // Build only configured assignments; profile_edits owns vendor removals.
    printf("matched=%d profile=%s updated=%d\n", profile.matched, profile.key.c_str(), apply_profile(profile));
    for (const auto &property : profile.properties) {
        std::string value;
        const bool found = read_property_value(property.first.c_str(), value);
        printf("%s=%s\n", property.first.c_str(), value.c_str());
        if (!found || property.second != value) return 1;
    }
    return profile.matched ? 0 : 3;
}
#else
class NativeProfile final : public zygisk::ModuleBase {
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
    nativeprofile::Profile profile_;
    nativeprofile::Profile original_;
    std::string cpu_bytes_;
    SharedStatus *status_ = nullptr;
    SharedStatus local_status_{};
    nativeprofile::initialization::Channel<SharedStatus> initialization_channel_;
    int initialization_socket_ = -1;
    // Received after specialization; successful routing keeps this ordinary FD until process exit, including library dlclose.
    int cpu_directory_fd_ = -1;
    nativeprofile::initialization::ReconnectTicket reconnect_ticket_;
    int initialization_mode_ = 0, initialization_error_ = 0;
    bool reconnect_pending_ = false;
    int updated_ = 0;
    uint32_t vendor_mask_ = 0;
    uint32_t vivo_mask_ = 0;
    uint64_t config_hash_ = 0;
    int snapshot_socket_ = -1;
    bool child_zygote_ = false;
    bool brand_deferred_ = false;
    std::string gpu_redaction_path_;
    uint64_t observed_start_ = 0, observed_snapshot_ = 0, observed_pre_ = 0;
    uint64_t observed_snapshot_connect_ = 0, observed_snapshot_rpc_ = 0, observed_snapshot_verify_ = 0;
    int (*property_reload_)() = nullptr;
    /** Ask the trusted companion to select first; unmatched apps never receive or verify the full snapshot. */
    bool cache_snapshot(nativeprofile::cache::Snapshot &snapshot,std::string &error,const char *process,int uid) {
        gpu_redaction_path_.clear();
        error="cache_unavailable";
        if (!process || !*process || strlen(process)>255 || uid<10000) return false;
        const auto connect_started = observed_clock_us();
        const int socket=api_->connectCompanion();
        observed_snapshot_connect_ = observed_clock_us() - connect_started;
        if (socket<0) return false;
        snapshot_socket_ = socket;
        const auto rpc_started = observed_clock_us();
        int32_t operation=4, pid=getpid(); nativeprofile::auth::Json response;
        const uint64_t start=process_start_time(pid);
        SnapshotRequest request{uid,static_cast<uint32_t>(strlen(process)),child_zygote_ ? 1U : 0U};
        const bool received=transfer_bytes(socket,&operation,sizeof(operation),true) &&
            transfer_bytes(socket,&request,sizeof(request),true) &&
            transfer_bytes(socket,&pid,sizeof(pid),true) &&
            transfer_bytes(socket,const_cast<uint64_t *>(&start),sizeof(start),true) &&
            transfer_bytes(socket,const_cast<char *>(process),request.name_size,true) &&
            nativeprofile::cache::receive_json(socket,response,1000);
        observed_snapshot_rpc_ = observed_clock_us() - rpc_started;
        if (!received || !response.contains("ok") || !response["ok"].is_boolean() || !response["ok"].get<bool>()) {
            if (received && response.contains("code") && response["code"].is_string()) error=response["code"].get<std::string>();
            return false;
        }
        if (response.contains("matched") && response["matched"].is_boolean() && !response["matched"].get<bool>()) {
            error="not_targeted";
            return false;
        }
        if (!response.contains("envelope") || !response["envelope"].is_string() || !response.contains("device_hash") ||
            !response["device_hash"].is_string()) return false;
        nativeprofile::auth::Binding binding{response["device_hash"].get<std::string>(),nativeprofile::auth::build_id()};
        const auto verify_started = observed_clock_us();
        const bool verified = nativeprofile::cache::verify(response["envelope"].get<std::string>(),nativeprofile::auth::public_key(),binding,snapshot,error);
        observed_snapshot_verify_ = observed_clock_us() - verify_started;
        if (!verified) return false;
        if (!snapshot.allow) { error="unauthorized"; return false; }
        if (response.contains("gpu_redaction_path") && response["gpu_redaction_path"].is_string()) {
            const auto &path = response["gpu_redaction_path"].get_ref<const std::string &>();
            if (path.size() < 4096) gpu_redaction_path_ = path;
        }
        return true;
    }
public:
    /** Cache original device identity before any application view, and retain module initialization callbacks. */
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        (void)nativeprofile::system_device_identity();
        api_ = api;
        env_ = env;
    }
    /** Leave unmatched apps untouched after selection; probe CPU only when this process requests it. */
    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        const char *name = env_->GetStringUTFChars(args->nice_name, nullptr);
        if (!name) { api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY); return; }
        child_zygote_ = args->is_child_zygote && *args->is_child_zygote;
        nativeprofile::cache::Snapshot snapshot; std::string error;
        observed_start_ = observed_clock_us();
        const bool authorized=cache_snapshot(snapshot,error,name,args->uid);
        observed_snapshot_ = observed_clock_us() - observed_start_;
        const auto config=authorized?snapshot.config.dump():std::string();
        profile_=authorized?nativeprofile::select_process_profile_document(snapshot.config,name,args->uid/100000,child_zygote_):
            nativeprofile::Profile{};
        if (!profile_.matched) {
            if (snapshot_socket_>=0) { close(snapshot_socket_); snapshot_socket_=-1; }
            if (!authorized && args->uid>=10000 && error!="not_targeted")
                __android_log_print(ANDROID_LOG_INFO,kTag,"cache_blocked stage=app code=%s",error.c_str());
            env_->ReleaseStringUTFChars(args->nice_name, name);
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        config_hash_=config_hash(config);
        nativeprofile::gpu_redaction::container::prepare_location(profile_.hide_gpu_info && !child_zygote_, gpu_redaction_path_);
        omit_unavailable_version_aliases(profile_);
        vendor_mask_ = vendor_identity_mask(profile_);
        vivo_mask_ = vivo_identity_mask(profile_);
        // Removal-only vendor keys must not become required empty assignments.
        // The app must not open the root-only control node; the companion checks it again before publishing CPU data.
        if (!profile_.cpu_file.empty() && !cpu_condition_met_document(snapshot.config,snapshot,false)) profile_.cpu_file.clear();
        if (profile_.matched) {
            // Bionic reload is main-thread only and absent before API 35; file-view startup does not require it.
            if (getpid() == syscall(SYS_gettid)) property_reload_ = nativeprofile_zygote_reload;
            original_ = profile_;
            // Restoration must reopen every changed area without applying the target's vendor-removal policy.
            original_.matched = false;
            original_.explicit_properties.clear();
            original_.remove_properties.clear();
            original_.remove_property_keywords.reset();
            original_.grouped_property_removal = false;
            // Added scheme keys had no original prop_info record and must disappear on rollback.
            original_.properties.erase(std::remove_if(original_.properties.begin(), original_.properties.end(),
                [](const auto &property) { return !__system_property_find(property.first.c_str()); }), original_.properties.end());
            for (auto &property : original_.properties) {
                read_property_value(property.first.c_str(), property.second);
            }
            // Original-value getters prime contexts before specialization. Capture rollback paths only on failure,
            // after the worker has revoked its view; successful startup does not need an extra maps/file scan.
            if (!profile_.cpu_file.empty()) {
                cpu_bytes_=snapshot.cpu[profile_.cpu_file].get<std::string>();
            }
            if (nativeprofile::property_view_requested(profile_) || !profile_.cpu_file.empty()) {
                    int socket = snapshot_socket_;
                    const bool retained_socket = socket >= 0 && api_->exemptFd(socket);
                    initialization_mode_ = retained_socket ? 1 : 2;
                    NamespaceRequest request{getpid(), args->uid, profile_.cpu_file.empty()?0:1,
                        static_cast<uint32_t>(strlen(name)), vendor_mask_, vivo_mask_, process_start_time(getpid()),
                        config_hash_, property_reload_ ? 1U : 0U, child_zygote_ ? 1U : 0U, retained_socket ? 1U : 2U};
                    local_status_ = {};
                    local_status_.property_result = -100;
                    local_status_.cpu_result = profile_.cpu_file.empty() ? 0 : -100;
                    if (retained_socket) {
                        // A retained authenticated connection carries receipts; the application owns only ordinary local state.
                        initialization_socket_ = socket;
                        socket = -1;
                        if (transfer_bytes(initialization_socket_, &request, sizeof(request), true) &&
                            transfer_bytes(initialization_socket_, const_cast<char *>(name), request.name_size, true)) {
                            status_ = &local_status_;
                            initialization_channel_.bind(initialization_socket_, status_, true);
                        } else initialization_error_ = errno ? errno : EIO;
                    } else {
                        // A one-use ticket lets this same app reconnect after specialization without an inherited FD.
                        if (socket >= 0 && transfer_bytes(socket, &request, sizeof(request), true) &&
                            transfer_bytes(socket, const_cast<char *>(name), request.name_size, true) &&
                            nativeprofile::initialization::Reconnect::transfer_ticket(socket, reconnect_ticket_, false, 1500)) {
                            status_ = &local_status_;
                            reconnect_pending_ = true;
                        } else initialization_error_ = errno ? errno : EIO;
                    }
                    if (socket >= 0) close(socket);
                    snapshot_socket_=-1;
            }
            __android_log_print(ANDROID_LOG_INFO, kTag, "init pid=%d uid=%d package=%s profile=%s property_requested=%zu cpu=%s build=%s", getpid(), args->uid, name,
                profile_.key.c_str(), profile_.properties.size(), profile_.cpu_file.empty() ? "off" : profile_.cpu_file.c_str(), NATIVEPROFILE_DEBUG ? "debug" : "release");
        } else api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
        if (snapshot_socket_>=0) { close(snapshot_socket_); snapshot_socket_=-1; }
        env_->ReleaseStringUTFChars(args->nice_name, name);
        observed_pre_ = observed_clock_us() - observed_start_;
    }
    /** Verify model/CPU results and install explicitly configured target-local Java and GPU compatibility after specialization. */
    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        if (!profile_.matched) return;
        int gpu_driver_control = -1;
        if (reconnect_pending_) {
            initialization_socket_ = nativeprofile::initialization::Reconnect::connect(reconnect_ticket_, 1500);
            reconnect_pending_ = false;
            reconnect_ticket_ = {};
            if (initialization_socket_ >= 0) initialization_channel_.bind(initialization_socket_, status_, true);
            else { initialization_error_ = errno ? errno : EIO; status_ = nullptr; }
        }
        nativeprofile::startup::ScopedWaitTransport initialization_route(initialization_channel_.transport());
        const auto vulkan = status_ ? nativeprofile::vulkan_startup::initialize(profile_, child_zygote_) :
            nativeprofile::vulkan_startup::Result{};
        if (vulkan.state)
            __android_log_print(ANDROID_LOG_INFO, kTag, "vulkan_startup pid=%d uid=%d result=%d create=%d enumerate=%d devices=%u",
                getpid(), getuid(), vulkan.state, vulkan.create_result, vulkan.enumerate_result, vulkan.devices);
        if (status_) nativeprofile::startup::publish(&status_->app_specialized, 1);
        const auto observed_post = observed_clock_us();
        const auto observed_post_cpu = observed_thread_us();
        uint64_t remap_us = 0, remap_cpu_us = 0;
        // Do not perform an extra proc lookup solely for a log that release builds omit.
        const auto observed_app_ns = NATIVEPROFILE_DEBUG ? observed_namespace() : 0;
        const bool property_requested = nativeprofile::property_view_requested(profile_);
        int property_result = property_requested ? -101 : 0;
        bool property_verified = !property_requested;
        std::vector<Mapping> startup_mappings;
        if (status_ && property_requested) {
            property_result = await_property_view(status_, startup_mappings);
            if (property_result >= 0) {
                const auto remap_start = observed_clock_us(), remap_cpu_start = observed_thread_us();
                // The committed file view names every changed area; directory fallback still remaps all areas.
                updated_ = status_->property_areas ? apply_shared_areas(profile_,
                    status_->file_view_properties ? &status_->changed_mappings : nullptr, &startup_mappings) : 0;
                if (updated_ >= 0 && (!properties_match(profile_) || !vendor_properties_match(profile_))) updated_ = -1;
                property_verified = updated_ >= 0;
                remap_us = observed_clock_us() - remap_start;
                remap_cpu_us = observed_thread_us() - remap_cpu_start;
                nativeprofile::startup::publish(&status_->property_verified, property_verified ? 1 : -1);
                property_result = nativeprofile::startup::await_change(&status_->property_result, 1, 3000);
                if (property_result != 2) {
                    property_verified = false;
                    // Reopen only after the worker has detached its rejected bind; never reuse old offsets.
                    updated_ = property_result < 0 ? restore_property_view(original_, property_reload_,
                        status_->file_view_properties ? &status_->changed_mappings : nullptr) : -1;
                    if (updated_ < 0) __android_log_print(ANDROID_LOG_WARN, kTag, "property_context_restore_failed result=%d", property_result);
                }
            }
        }
        // Emit worker diagnostics from the app process, whose log output is known to be available on affected devices.
        if (status_ && status_->file_view_result) {
            NP_DEBUG_LOG("file_view pid=%d result=%d rules=%d", getpid(), status_->file_view_result, status_->file_view_rules);
            if (status_->file_view_result < 0)
                __android_log_print(ANDROID_LOG_WARN,kTag,"file_view_failed pid=%d result=%d stage=%d error=%d",getpid(),
                    status_->file_view_result,status_->file_view_failure_stage,status_->file_view_error);
        }
        if (status_ && property_result == -56 && status_->property_failure_stage) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "property_stage_failed pid=%d stage=%s area=%.*s key=%.*s", getpid(),
                status_->property_failure_stage == 1 ? "write" : "rebuild",
                static_cast<int>(sizeof(status_->property_failure_area) - 1), status_->property_failure_area,
                static_cast<int>(sizeof(status_->property_failure_key) - 1), status_->property_failure_key);
        }
        int result = profile_.cpu_file.empty() ? 0 : -101;
        if (status_) {
            result = nativeprofile::startup::await_change(&status_->cpu_result, -100, 5000);
            if (result == 3) {
                cpu_directory_fd_ = nativeprofile::cpu_directory::Wire::receive_fd(initialization_socket_);
                int32_t received = cpu_directory_fd_;
                const bool sent = nativeprofile::cpu_directory::Wire::word(initialization_socket_, received, true);
                result = sent ? nativeprofile::startup::await_change(&status_->cpu_result, 3, 5000) : -93;
            }
        }
        const auto actual_cpu = read_stream("/proc/cpuinfo");
        const bool cpu_data_valid = result == 1 && !profile_.cpu_file.empty() && valid_cpu(cpu_bytes_);
        const bool cpu_data_matches = cpu_data_valid && actual_cpu == cpu_bytes_;
        const bool cpu_proc_valid = cpu_data_matches && cpu_proc_readable();
        const bool verified = cpu_proc_valid && nativeprofile::verify_cpu_sysfs(profile_);
        if (result == 1 && !verified) {
            struct statfs cpu_filesystem{};
            const int filesystem_result = statfs("/sys/devices/system/cpu", &cpu_filesystem);
            const int filesystem_error = filesystem_result ? errno : 0;
            __android_log_print(ANDROID_LOG_WARN, kTag,
                "cpu_verify_failed pid=%d stage=%s expected_bytes=%zu actual_bytes=%zu expected_hash=%016llx actual_hash=%016llx sysfs_type=%lx sysfs_errno=%d app_ns=%llu worker_ns=%llu",
                getpid(), !cpu_data_valid ? "payload" : !cpu_data_matches ? "cpuinfo" : !cpu_proc_valid ? "proc" : "sysfs",
                cpu_bytes_.size(), actual_cpu.size(), static_cast<unsigned long long>(config_hash(cpu_bytes_)),
                static_cast<unsigned long long>(config_hash(actual_cpu)), static_cast<unsigned long>(cpu_filesystem.f_type),
                filesystem_error, static_cast<unsigned long long>(observed_namespace()),
                static_cast<unsigned long long>(status_ ? status_->namespace_inode : 0));
        }
        if (status_) {
            NP_DEBUG_LOG(
                "startup_work pid=%d post_thread_us=%llu remap_us=%llu remap_thread_us=%llu register_us=%llu commit_us=%llu view_stage=%d view_error=%d",
                getpid(),(unsigned long long)(observed_thread_us()-observed_post_cpu),
                (unsigned long long)remap_us,(unsigned long long)remap_cpu_us,
                (unsigned long long)status_->view_registration_us,(unsigned long long)status_->view_commit_us,
                status_->file_view_failure_stage,status_->file_view_error);
            if (!profile_.cpu_file.empty()) nativeprofile::startup::publish(&status_->cpu_verified, verified ? 1 : -1);
            if (result == 1) {
                result = nativeprofile::startup::await_change(&status_->cpu_result, 1, 2000);
            }
            NP_DEBUG_LOG(
                "perf_observe pid=%d cache_us=%llu cache_connect_us=%llu cache_rpc_us=%llu cache_verify_us=%llu pre_us=%llu post_us=%llu worker_auth_us=%llu parent_edits_us=%llu preparation_us=%llu fork_us=%llu clone_us=%llu uid_us=%llu setup_us=%llu properties_us=%llu auxiliary_us=%llu cpu_us=%llu",
                getpid(),(unsigned long long)observed_snapshot_,(unsigned long long)observed_snapshot_connect_,
                (unsigned long long)observed_snapshot_rpc_,(unsigned long long)observed_snapshot_verify_,(unsigned long long)observed_pre_,
                (unsigned long long)(observed_clock_us()-observed_post),(unsigned long long)status_->auth_us,
                (unsigned long long)status_->edits_us,(unsigned long long)status_->preparation_us,
                (unsigned long long)status_->fork_us,(unsigned long long)status_->clone_us,
                (unsigned long long)status_->uid_us,(unsigned long long)status_->namespace_us,
                (unsigned long long)status_->properties_us,(unsigned long long)status_->auxiliary_us,
                (unsigned long long)status_->cpu_us);
            NP_DEBUG_LOG(
                "startup_observe pid=%d prepared=%d namespace_path=%d worker_ns=%llu app_ns=%llu live_app_ns=%llu domain_us=%llu difference=%.*s",
                getpid(),status_->prepared_result,status_->namespace_path,
                (unsigned long long)status_->namespace_inode,(unsigned long long)observed_app_ns,
                (unsigned long long)status_->live_app_namespace_inode,
                (unsigned long long)status_->domain_us,
                static_cast<int>(sizeof(status_->prepared_difference)-1),status_->prepared_difference);
            if (profile_.hide_gpu_info && !child_zygote_) {
                nativeprofile::startup::publish(&status_->gpu_driver_requested, 1);
                if (nativeprofile::startup::await_change(&status_->gpu_driver_result, 0, 2000) == 1)
                    gpu_driver_control = nativeprofile::cpu_directory::Wire::receive_fd(initialization_socket_);
            }
            // No callbacks retain the initialization view after property, CPU and restricted token transfer.
            status_ = nullptr;
        }
        if (initialization_socket_ >= 0) {
            close(initialization_socket_);
            initialization_socket_ = -1;
        }
        if (cpu_directory_fd_ >= 0 && result != 2) {
            close(cpu_directory_fd_);
            cpu_directory_fd_ = -1;
        }
        const std::pair<const char *, const char *> build[] = {
            {"ro.product.model", "MODEL"}, {"ro.product.brand", "BRAND"}, {"ro.product.manufacturer", "MANUFACTURER"},
            {"ro.product.device", "DEVICE"}, {"ro.product.board", "BOARD"}, {"ro.hardware", "HARDWARE"},
            {"ro.product.name", "PRODUCT"}, {"ro.build.fingerprint", "FINGERPRINT"},
            {"ro.soc.manufacturer", "SOC_MANUFACTURER"}, {"ro.soc.model", "SOC_MODEL"},
            {"ro.build.type", "TYPE"}, {"ro.build.tags", "TAGS"}, {"ro.build.display.id", "DISPLAY"}, {"ro.build.id", "ID"}, {"ro.bootloader", "BOOTLOADER"}
        };
        const std::pair<const char *, const char *> version[] = {
            {"ro.build.version.release", "RELEASE"}, {"ro.build.version.incremental", "INCREMENTAL"},
            {"ro.build.version.security_patch", "SECURITY_PATCH"}, {"ro.build.version.codename", "CODENAME"},
            {"ro.build.version.sdk", "SDK"}, {"ro.build.version.release_or_codename", "RELEASE_OR_CODENAME"},
            {"ro.build.version.release_or_preview_display", "RELEASE_OR_PREVIEW_DISPLAY"}
        };
        if (property_verified && (!profile_.properties.empty() || !profile_.java_build.empty())) {
            brand_deferred_ = nativeprofile::deferred_brand::install(env_, profile_, child_zygote_);
            if (profile_.defer_brand)
                NP_DEBUG_LOG("brand_startup pid=%d armed=%d", getpid(), static_cast<int>(brand_deferred_));
            set_build_strings("android/os/Build", build, sizeof(build) / sizeof(build[0]));
            set_build_strings("android/os/Build$VERSION", version, sizeof(version) / sizeof(version[0]));
            set_build_sdk();
            const auto metadata = nativeprofile::build_identity::apply(env_, profile_);
            NP_DEBUG_LOG("build_metadata pid=%d applied=%u unavailable=%u failed=%u", getpid(), metadata.applied, metadata.unavailable, metadata.failed);
        }
        if (property_verified && profile_.huawei_framework.enabled) {
            const auto framework = nativeprofile::huawei_framework::install(env_, profile_, child_zygote_);
            __android_log_print(ANDROID_LOG_INFO, kTag,
                "huawei_framework pid=%d status=%d created=%u existing=%u verified=%u bridged=%u",
                getpid(), framework.status, framework.created, framework.existing, framework.verified, framework.bridged);
        }
        const auto gpu_redaction = nativeprofile::gpu_redaction::container::install(
            profile_.hide_gpu_info && !child_zygote_, gpu_driver_control, profile_.gpu_vendor, profile_.gpu_model,
            profile_.gpu_version, profile_.gpu_shading_language_version);
        if (gpu_driver_control >= 0) close(gpu_driver_control);
        if (profile_.hide_gpu_info && !child_zygote_)
            __android_log_print(ANDROID_LOG_INFO, kTag,
                "gpu_redaction pid=%d status=%d imports=%u observers=%u protection_errors=%u helper_resident=%u device_metadata=%u",
                getpid(), gpu_redaction.status, gpu_redaction.imports, gpu_redaction.observers,
                gpu_redaction.protection_errors, gpu_redaction.resident, gpu_redaction.device_metadata);
        __android_log_print(ANDROID_LOG_INFO, kTag, "ready pid=%d properties=%d property_setup=%d property_verified=%d cpu_setup=%d cpu_verified=%d bytes=%zu vendor_policy=%d vendor_mask=%u vivo_policy=%d vivo_mask=%u config_revision=%016llx initialization_transport=%s transport_failed=%d unload=%d", getpid(), updated_, property_result, property_verified, result, verified, actual_cpu.size(),
            static_cast<int>(nativeprofile::vendor_policy(profile_)), vendor_mask_, static_cast<int>(nativeprofile::vivo_policy(profile_)), vivo_mask_, static_cast<unsigned long long>(config_hash_),
            initialization_mode_ == 1 ? "socket" : initialization_mode_ == 2 ? "reconnect" : "none",
            static_cast<int>(initialization_error_ != 0 || initialization_channel_.failed()), 1);
        if (initialization_error_)
            __android_log_print(ANDROID_LOG_WARN, kTag, "initialization_connection_failed pid=%d mode=%d errno=%d",
                getpid(), initialization_mode_, initialization_error_);
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }
    /** Set only known string fields; safely skip fields unavailable on this Android version. */
    void set_build_strings(const char *class_name, const std::pair<const char *, const char *> *fields, size_t count) {
        jclass cls = env_->FindClass(class_name);
        if (!cls) { env_->ExceptionClear(); return; }
        for (const auto &property : profile_.properties) {
            for (size_t i = 0; i < count; ++i) {
                if (property.first != fields[i].first) continue;
                if (brand_deferred_ && !strcmp(class_name, "android/os/Build") &&
                    (!strcmp(fields[i].second, "BRAND") || !strcmp(fields[i].second, "MANUFACTURER"))) continue;
                jfieldID id = env_->GetStaticFieldID(cls, fields[i].second, "Ljava/lang/String;");
                if (!id) { env_->ExceptionClear(); continue; }
                jstring value = env_->NewStringUTF(property.second.c_str());
                if (value) { env_->SetStaticObjectField(cls, id, value); env_->DeleteLocalRef(value); }
                if (env_->ExceptionCheck()) env_->ExceptionClear();
            }
        }
        env_->DeleteLocalRef(cls);
    }
    /** Align public and derived resource SDK caches; preserve Android's active-codename offset and skip absent optional fields. */
    void set_build_sdk() {
        int sdk = 0;
        for (const auto &property : profile_.properties)
            if (property.first == "ro.build.version.release") sdk = nativeprofile::android_sdk(property.second);
        if (!sdk) return;
        jclass cls = env_->FindClass("android/os/Build$VERSION");
        if (!cls) { env_->ExceptionClear(); return; }
        jint active_codenames = 0;
        jfieldID active = env_->GetStaticFieldID(cls, "ACTIVE_CODENAMES", "[Ljava/lang/String;");
        if (!active) env_->ExceptionClear();
        else {
            auto names = static_cast<jobjectArray>(env_->GetStaticObjectField(cls, active));
            if (!env_->ExceptionCheck() && names) active_codenames = env_->GetArrayLength(names);
            if (names) env_->DeleteLocalRef(names);
            if (env_->ExceptionCheck()) env_->ExceptionClear();
        }
        const jint sdk_full = sdk * 100000;
        const std::pair<const char *, jint> fields[] = {
            {"SDK_INT", sdk}, {"SDK_INT_FULL", sdk_full},
            {"RESOURCES_SDK_INT", sdk + active_codenames},
            {"RESOURCES_SDK_INT_FULL", sdk_full + active_codenames * 100000}
        };
        for (const auto &field : fields) {
            jfieldID id = env_->GetStaticFieldID(cls, field.first, "I");
            if (!id) { env_->ExceptionClear(); continue; }
            env_->SetStaticIntField(cls, id, field.second);
            if (env_->ExceptionCheck()) env_->ExceptionClear();
        }
        env_->DeleteLocalRef(cls);
    }
    /** Keep system_server outside per-app spoofing. */
    void preServerSpecialize(zygisk::ServerSpecializeArgs *) override { api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY); }
};
REGISTER_ZYGISK_MODULE(NativeProfile)
REGISTER_ZYGISK_COMPANION(namespace_companion)
#endif
