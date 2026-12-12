#pragma once
#include "retained-directory.hpp"
#include "install_names.hpp"
#include <memory>
#include <mutex>
#include <new>
#include <pthread.h>

/** Own immutable property data; only the directory fallback retains a namespace, never authorization or CPU state. */
struct PreparedProperties {
    prepared_probe::Directory source;
    std::string key;
    int space = -1, tree = -1, areas = 0;
    bool file_view_only = false;
    std::map<std::string, int> memory_files;
    /** Release private sealed files, source descriptors and any fallback preparing namespace. */
    ~PreparedProperties() {
        for (const auto &[name, fd] : memory_files) close(fd);
        if (tree >= 0) close(tree);
        if (space >= 0) close(space);
    }
    /** Open a caller-owned reference to retained data; sealed files cannot regain a writable content view. */
    int open_prepared(const std::string &name) const {
        if (!file_view_only) return openat(tree, name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NOATIME);
        const auto file = memory_files.find(name);
        return file == memory_files.end() ? -1 : fcntl(file->second, F_DUPFD_CLOEXEC, 0);
    }
    /** Verify actual final files and edits; retained mode reads owned data rather than the caller's namespace. */
    bool complete(const std::map<std::string, std::vector<Edit>> &edits, bool retained = false) const {
        for (const auto &[name, record] : source.files()) {
            const std::string path = "/dev/__properties__/" + name;
            const int fd = retained ? open_prepared(name) : open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NOATIME);
            struct stat info{}; char label[256]; source_probe::Image image;
            const auto length = fd < 0 ? -1 : fgetxattr(fd, "security.selinux", label, sizeof(label));
            bool ok = fd >= 0 && !fstat(fd, &info) && info.st_mode == record.metadata.st_mode &&
                info.st_uid == record.metadata.st_uid && info.st_gid == record.metadata.st_gid &&
                info.st_size == record.metadata.st_size && info.st_mtim.tv_sec == record.metadata.st_mtim.tv_sec &&
                info.st_mtim.tv_nsec == record.metadata.st_mtim.tv_nsec && length > 0 &&
                record.label == std::string(label, length);
            const auto edited = edits.find(path);
            if (ok && edited == edits.end())
                ok = source_probe::capture_image(fd, image) && source_probe::same_image(image, record.retained->image());
            else if (ok) {
                std::string bytes(static_cast<size_t>(info.st_size), '\0');
                size_t done = 0;
                while (done < bytes.size()) {
                    const auto count = pread(fd, bytes.data() + done, bytes.size() - done, done);
                    if (count < 0 && errno == EINTR) continue;
                    if (count <= 0) break;
                    done += count;
                }
                std::vector<nativeprofile::property_area::Entry> entries;
                if (name == "property_info") {
                    ok = done == bytes.size() && edited->second.size() == 1 &&
                        edited->second[0].offset == SIZE_MAX - 1 && edited->second[0].key.empty() && bytes == edited->second[0].value;
                    if (fd >= 0) close(fd);
                    if (!ok) return false;
                    continue;
                }
                ok = done == bytes.size() && nativeprofile::property_area::inspect(bytes.data(), bytes.size(), entries);
                for (const auto &edit : edited->second) {
                    const auto entry = std::find_if(entries.begin(), entries.end(), [&](const auto &item) { return item.name == edit.key; });
                    const bool absent = edit.remove || (edit.value.empty() &&
                        std::any_of(edited->second.begin(), edited->second.end(), [&](const auto &other) {
                            return other.remove && other.key == edit.key;
                        }));
                    if (absent ? entry != entries.end() : entry == entries.end() ||
                        !nativeprofile::property_area::matches(bytes.data(), bytes.size(), entry->record, edit.key, edit.value)) ok = false;
                }
            }
            if (fd >= 0) close(fd);
            if (!ok) return false;
        }
        return true;
    }
    /** Reuse unchanged sealed areas of the same generation key; rebuild changed sources and recheck the complete result. */
    bool prepare_memory(const nativeprofile::Profile &profile, const std::map<std::string, std::vector<Edit>> &edits,
                        const PreparedProperties *previous = nullptr) {
        size_t count = 0;
        for (const auto &[path, changes] : edits)
            for (const auto &edit : changes) if (!edit.remove && !edit.key.empty()) ++count;
        if (!file_view_only || count != profile.properties.size() || source.files().size() != edits.size()) return false;
        for (const auto &[name, record] : source.files()) {
            if (previous && previous->file_view_only && previous->key == key) {
                const auto old_source = previous->source.files().find(name);
                const auto old_file = previous->memory_files.find(name);
                if (old_source != previous->source.files().end() && old_source->second.retained == record.retained &&
                    old_file != previous->memory_files.end()) {
                    const int seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
                    if (fcntl(old_file->second, F_GET_SEALS) != seals) return false;
                    const int retained = fcntl(old_file->second, F_DUPFD_CLOEXEC, 0);
                    if (retained < 0) return false;
                    memory_files.emplace(name, retained);
                    continue;
                }
            }
            const auto &image = record.retained->image();
            if (image.size <= 0 || image.size > 1024 * 1024 || image.size != record.metadata.st_size) return false;
            std::string bytes(static_cast<size_t>(image.size), '\0');
            for (const auto &span : image.spans) {
                if (span.offset < 0 || static_cast<uint64_t>(span.offset) > bytes.size() ||
                    span.bytes.size() > bytes.size() - static_cast<size_t>(span.offset)) return false;
                memcpy(bytes.data() + span.offset, span.bytes.data(), span.bytes.size());
            }
            const auto changes = edits.find("/dev/__properties__/" + name);
            if (changes == edits.end()) return false;
            std::set<std::string> removed;
            for (const auto &edit : changes->second) {
                if (edit.remove) removed.insert(edit.key);
                else if (!write_property(bytes.data(), bytes.size(), edit)) return false;
            }
            if (name != "property_info" && !nativeprofile::property_area::remove(bytes, removed)) return false;
            const int fd = static_cast<int>(syscall(SYS_memfd_create, "na-prepared-area", MFD_CLOEXEC | MFD_ALLOW_SEALING));
            if (fd < 0) return false;
            size_t done = 0;
            while (done < bytes.size()) {
                const auto written = write(fd, bytes.data() + done, bytes.size() - done);
                if (written < 0 && errno == EINTR) continue;
                if (written <= 0) break;
                done += static_cast<size_t>(written);
            }
            const struct timespec stamp[2] = {record.metadata.st_atim, record.metadata.st_mtim};
            const bool ready = done == bytes.size() && !fchown(fd, record.metadata.st_uid, record.metadata.st_gid) &&
                !fchmod(fd, record.metadata.st_mode & 0777) && !futimens(fd, stamp) &&
                !fsetxattr(fd, "security.selinux", record.label.data(), record.label.size(), 0) &&
                !fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL);
            if (!ready) { close(fd); return false; }
            memory_files.emplace(name, fd);
        }
        areas = static_cast<int>(edits.size());
        return complete(edits, true) && source.unchanged();
    }
    /** Prepare assignment/removal views up to three times; file views do not require bionic reload. */
    static std::shared_ptr<PreparedProperties> create(const std::string &key, const NamespaceRequest &request,
        const nativeprofile::Profile &profile, const std::map<std::string, std::vector<Edit>> &edits,
        const std::shared_ptr<PreparedProperties> &previous = {}) {
        if (key.empty() || !profile.matched || !nativeprofile::property_view_requested(profile) ||
            edits.empty() || request.property_reload > 1) return {};
        for (unsigned attempt = 0; attempt < 3; ++attempt) {
            auto generation = create_once(key, request, profile, edits, previous);
            if (generation) return generation;
        }
        return {};
    }
    /** Prepare shmem on all supported Android versions; the directory fallback still requires safe bionic reload. */
    static std::shared_ptr<PreparedProperties> create_once(const std::string &key, const NamespaceRequest &request,
        const nativeprofile::Profile &profile, const std::map<std::string, std::vector<Edit>> &edits,
        const std::shared_ptr<PreparedProperties> &previous = {}) {
        auto generation = std::make_shared<PreparedProperties>();
        generation->key = key;
        generation->file_view_only = access(nativeprofile::install_names::device_path(nativeprofile::install_names::DeviceFileView).c_str(), F_OK) == 0;
        if (!generation->file_view_only && request.property_reload != 1) { errno = ENOTSUP; return {}; }
        std::vector<std::string> selected;
        if (generation->file_view_only) {
            const std::string prefix = "/dev/__properties__/";
            for (const auto &[path, area] : edits) {
                if (path.rfind(prefix, 0) != 0) return {};
                selected.push_back(path.substr(prefix.size()));
            }
            if (selected.empty()) return {};
        }
        const auto *retained = generation->file_view_only && previous && previous->file_view_only && previous->key == key ?
            previous.get() : nullptr;
        if (!generation->source.load("/dev/__properties__", selected, retained ? &retained->source : nullptr)) return {};
        if (generation->file_view_only)
            return generation->prepare_memory(profile, edits, retained) ? generation : std::shared_ptr<PreparedProperties>{};
        int sockets[2];
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets)) return {};
        timeval timeout{3, 0}; setsockopt(sockets[0], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        const pid_t preparer = fork();
        if (!preparer) {
            close(sockets[0]);
            if (unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) _exit(31);
            auto local = request; local.pid = getpid(); local.cpu_requested = 0;
            SharedStatus status{}; status.property_verified = 1;
            // Preparation is checked independently here; each real application still performs its own handshake.
            if (initialize_properties(local, profile, edits, &status, generation->file_view_only) != 2 ||
                !generation->complete(edits)) _exit(32);
            if (mount(nullptr, "/dev/__properties__", nullptr, MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr)) _exit(33);
            const int tree = static_cast<int>(syscall(SYS_open_tree, AT_FDCWD, "/dev/__properties__", OPEN_TREE_CLOEXEC));
            const int space = open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC);
            const bool sent = tree >= 0 && space >= 0 && send_descriptor(sockets[1], tree) && send_descriptor(sockets[1], space);
            if (tree >= 0) close(tree); if (space >= 0) close(space);
            _exit(sent ? 0 : 34);
        }
        close(sockets[1]);
        if (preparer < 0) { close(sockets[0]); return {}; }
        generation->tree = receive_descriptor(sockets[0]); generation->space = receive_descriptor(sockets[0]);
        close(sockets[0]);
        int status = 0;
        while (waitpid(preparer, &status, 0) < 0) if (errno != EINTR) return {};
        if (!WIFEXITED(status) || WEXITSTATUS(status) || generation->tree < 0 || generation->space < 0 || !generation->source.unchanged()) return {};
        fcntl(generation->tree, F_SETFD, FD_CLOEXEC); fcntl(generation->space, F_SETFD, FD_CLOEXEC);
        generation->areas = static_cast<int>(edits.size());
        return generation;
    }
    /** Register complete data; source_changed distinguishes a source race from target or backend rejection. */
    bool register_files(nativeprofile::file_view::Session &session, const std::string &requested,
                        std::string *difference = nullptr, bool *source_changed = nullptr) const {
        if (source_changed) *source_changed = false;
        const bool prepared = file_view_only ? memory_files.size() == source.files().size() && !memory_files.empty() :
            tree >= 0 && space >= 0;
        if (requested != key || !prepared) { errno = ESTALE; return false; }
        if (!source.unchanged(difference)) {
            if (source_changed) *source_changed = true;
            errno = ESTALE; return false;
        }
        for (const auto &[name, record] : source.files()) {
            const std::string path = "/dev/__properties__/" + name;
            const int original = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NOATIME);
            const int replacement = open_prepared(name);
            struct stat before{}, after{};
            const bool same = original >= 0 && replacement >= 0 && !fstat(original, &before) &&
                !fstat(replacement, &after) && source_probe::same_metadata(before, record.metadata) &&
                after.st_mode == record.metadata.st_mode && after.st_uid == record.metadata.st_uid &&
                after.st_gid == record.metadata.st_gid && after.st_size == record.metadata.st_size;
            // Empty files have no alternate bytes or pages; keeping their original view is exact.
            const bool ok = same && (!after.st_size || session.add(original, replacement));
            const int error = errno;
            if (original >= 0) close(original);
            if (replacement >= 0) close(replacement);
            if (!ok) { if (difference) *difference = name; errno = error; return false; }
        }
        if (!source.unchanged(difference)) {
            if (source_changed) *source_changed = true;
            errno = ESTALE; return false;
        }
        return true;
    }
    /** Clone in a disposable root worker; -2 means namespace restoration failed and the worker must exit. */
    int clone(const std::string &requested, bool enabled, bool removing, std::string *difference = nullptr) const {
        if (file_view_only || !enabled || removing || requested != key || tree < 0 || space < 0) { errno = EPERM; return -1; }
        if (!source.unchanged(difference)) { errno = ESTALE; return -1; }
        const int original = open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC);
        if (original < 0) return -1;
        if (setns(space, CLONE_NEWNS)) { close(original); return -1; }
        const int result = static_cast<int>(syscall(SYS_open_tree, tree, "", OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH));
        const int error = errno;
        const bool restored = !setns(original, CLONE_NEWNS);
        close(original);
        if (!restored) { if (result >= 0) close(result); return -2; }
        errno = error; return result;
    }
};

/** Retry only source races in fresh unpublished sessions; preserve backend failures and bound work to three attempts. */
bool register_prepared_files(nativeprofile::file_view::Session &session, const std::string &key,
        const NamespaceRequest &request, const nativeprofile::Profile &profile,
        const std::map<std::string, std::vector<Edit>> &edits,
        std::shared_ptr<PreparedProperties> &selected, bool &stale, std::string *difference = nullptr) {
    for (unsigned attempt = 0; attempt != 3; ++attempt) {
        if (!selected) {
            selected = PreparedProperties::create(key, request, profile, edits);
            if (!selected && difference) *difference = "initial_generation";
        }
        bool changed = false;
        if (selected && selected->register_files(session, key, difference, &changed)) return true;
        const int error = errno;
        session.reset();
        stale = stale || changed;
        if (!changed || attempt == 2) { errno = error; return false; }
        auto refreshed = PreparedProperties::create(key, request, profile, edits, selected);
        if (!refreshed) { if (difference) *difference = "refresh_generation"; return false; }
        selected = std::move(refreshed);
        if (!session.bind(request.pid, request.uid, request.start_time, nativeprofile::install_names::device_path(nativeprofile::install_names::DeviceFileView))) return false;
    }
    return false;
}

/** Commit one independent clone with the same application verification handshake and rollback as the uncached path. */
int install_prepared_properties(int tree, int areas, SharedStatus *status) {
    if (tree < 0 || areas <= 0 || !status ||
        syscall(SYS_move_mount, tree, "", AT_FDCWD, "/dev/__properties__", MOVE_MOUNT_F_EMPTY_PATH)) return -66;
    __atomic_store_n(&status->property_areas, areas, __ATOMIC_RELEASE);
    nativeprofile::startup::publish(&status->property_result, 1);
    if (nativeprofile::startup::await_change(&status->property_verified, 0, 3000) != 1)
        return umount2("/dev/__properties__", MNT_DETACH) ? -65 : -60;
    return 2;
}

/** Overlap reads of a kernel-validated view with namespace checks; all checks must pass before final acceptance. */
template <typename Enter>
int complete_file_view_properties(nativeprofile::file_view::Session &view, SharedStatus *status,
                                  int areas, int transfer_socket, Enter enter) {
    __atomic_store_n(&status->property_areas, areas, __ATOMIC_RELEASE);
    nativeprofile::startup::publish(&status->property_result, 1);
    const int entered = enter();
    // Revoke before the caller publishes failure, so app rollback opens the original source again.
    if (entered <= 0) { view.reset(); return entered; }
    const bool verified = nativeprofile::startup::await_change(&status->property_verified, 0, 3000) == 1;
    const bool transferred = verified && view.healthy() && send_descriptor(transfer_socket, view.descriptor());
    if (transferred) status->file_view_result = 2;
    view.reset();
    return transferred ? 2 : -60;
}

/** Frame the same prepared-data inputs without rebuilding a JSON tree; authorization remains separate. */
std::string prepared_properties_key(const std::string &config, const NamespaceRequest &request,
                                    const nativeprofile::Profile &profile,
                                    const std::map<std::string, std::vector<Edit>> &edits) {
    std::string key = "nativeprofile.prepared.v2\n";
    key.reserve(config.size() + profile.properties.size() * 128 + edits.size() * 128 + 256);
    /** Length-prefix arbitrary bytes so delimiters and embedded text cannot collide across fields. */
    const auto append = [&](const std::string &value) {
        key += std::to_string(value.size()); key.push_back(':'); key += value;
    };
    append(config); append(std::to_string(request.uid / 100000)); append(profile.key);
    append(std::to_string(profile.properties.size()));
    for (const auto &property : profile.properties) { append(property.first); append(property.second); }
    append(std::to_string(request.vendor_mask)); append(std::to_string(request.vivo_mask));
    append(access(nativeprofile::install_names::device_path(nativeprofile::install_names::DeviceFileView).c_str(),F_OK) == 0 ? "1" : "0");
    append(std::to_string(request.property_reload)); append(std::to_string(edits.size()));
    for (const auto &[path, changes] : edits) {
        append(path); append(std::to_string(changes.size()));
        for (const auto &edit : changes) { append(edit.key); append(edit.remove ? "1" : "0"); }
    }
    return key;
}

/** Own one prepared generation and at most one background builder; no authorization result is stored. */
struct PreparedGenerationState {
    std::mutex mutex;
    std::shared_ptr<PreparedProperties> current;
    std::string key;
    uint64_t epoch = 0;
    bool building = false;
};

/** Retain state until its detached builder exits, including during companion shutdown. */
std::shared_ptr<PreparedGenerationState> prepared_generation_state() {
    static auto state = std::make_shared<PreparedGenerationState>();
    return state;
}

/** Copy only reusable-data inputs; this job never authorizes or initializes an application. */
struct PreparedGenerationJob {
    std::shared_ptr<PreparedGenerationState> state;
    std::string key;
    NamespaceRequest request;
    nativeprofile::Profile profile;
    std::map<std::string,std::vector<Edit>> edits;
    uint64_t epoch;
    std::shared_ptr<PreparedProperties> previous;
};

/** Publish only a complete current-key generation; invalidation and key changes discard stale completions. */
void *build_prepared_generation(void *context) {
    std::unique_ptr<PreparedGenerationJob> job(static_cast<PreparedGenerationJob *>(context));
    auto generation = PreparedProperties::create(job->key,job->request,job->profile,job->edits,job->previous);
    std::lock_guard<std::mutex> guard(job->state->mutex);
    if (job->state->epoch == job->epoch && job->state->key == job->key)
        job->state->current = std::move(generation);
    job->state->building = false;
    return nullptr;
}

/** Start one detached builder, retaining any prior immutable data until refresh finishes; the caller never waits. */
void start_prepared_generation_locked(const std::shared_ptr<PreparedGenerationState> &state,
        const std::string &key,const NamespaceRequest &request,const nativeprofile::Profile &profile,
        const std::map<std::string,std::vector<Edit>> &edits, const std::shared_ptr<PreparedProperties> &previous = {}) {
    if (state->building) return;
    auto *job = new (std::nothrow) PreparedGenerationJob{state,key,request,profile,edits,state->epoch,previous};
    if (!job) return;
    pthread_attr_t attributes;
    if (pthread_attr_init(&attributes)) { delete job; return; }
    int error = pthread_attr_setdetachstate(&attributes,PTHREAD_CREATE_DETACHED);
    if (!error) {
        pthread_t thread;
        state->building = true;
        error = pthread_create(&thread,&attributes,build_prepared_generation,job);
        if (error) state->building = false;
    }
    pthread_attr_destroy(&attributes);
    if (error) delete job;
}

/** Return ready data immediately; a miss starts background work without delaying the full initialization path. */
std::shared_ptr<PreparedProperties> prepared_properties_get(const std::string &key,const NamespaceRequest &request,
        const nativeprofile::Profile &profile,const std::map<std::string,std::vector<Edit>> &edits) {
    if (key.empty()) return {};
    const auto state = prepared_generation_state();
    std::lock_guard<std::mutex> guard(state->mutex);
    if (state->key != key) {
        state->current.reset(); state->key = key; ++state->epoch;
    }
    if (state->current || state->building) return state->current;
    start_prepared_generation_locked(state,key,request,profile,edits);
    return {};
}

/** Retain stale data only as refresh input; every worker rechecks sources before publication, including builder failures. */
void prepared_properties_refresh(const std::shared_ptr<PreparedProperties> &expected,const std::string &key,
        const NamespaceRequest &request,const nativeprofile::Profile &profile,
        const std::map<std::string,std::vector<Edit>> &edits) {
    if (!expected || key.empty()) return;
    const auto state = prepared_generation_state();
    std::lock_guard<std::mutex> guard(state->mutex);
    if (state->current != expected || state->key != key || state->building) return;
    ++state->epoch;
    start_prepared_generation_locked(state,key,request,profile,edits,expected);
}

/** Invalidate ready and in-flight data without waiting; an old receiver cannot discard a newer generation. */
void prepared_properties_invalidate(const std::shared_ptr<PreparedProperties> &expected = {}) {
    const auto state = prepared_generation_state();
    std::lock_guard<std::mutex> guard(state->mutex);
    if (!expected || state->current == expected) {
        state->current.reset(); state->key.clear(); ++state->epoch;
    }
}
