#include <android/log.h>
#include <algorithm>
#include <cstdio>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <unistd.h>
#include <map>
#include <mutex>
#include <sched.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <sys/syscall.h>
#include "profile.hpp"
#include "process_route.hpp"
#include "target_filter.hpp"
#include "vendor_identity.hpp"
#include "property_area.hpp"
#include "susfs.hpp"
#include "cpu_data.hpp"
#include "debug_log.hpp"
#include "auth.hpp"
#include "cache.hpp"
#include "cache_ipc.hpp"
#include "cpu_memory.hpp"
#include "cpu_provider.hpp"
#include "namespace_verifier.hpp"
#include "install_names.hpp"
#include "susfs_rules.hpp"
#include "proc_mount.hpp"
#include "startup_wait.hpp"
#include "file_copy.hpp"
#ifndef NATIVEPROFILE_STANDALONE
#include "zygisk.hpp"
#endif

// Weak alias keeps API-26 libraries loadable; bionic exports this entry point starting at API 35.
extern "C" int nativeprofile_zygote_reload() __asm__("__system_properties_zygote_reload") __attribute__((weak));

namespace {
constexpr const char *kTag = "NATIVEPROFILE";
struct Mapping { uintptr_t start, end; unsigned long offset; std::string path; };
struct Edit { size_t offset; std::string key, value; bool remove = false; };
/** Bind setup to a live process and explicitly distinguish app-zygote model-only inheritance. */
struct NamespaceRequest { int32_t pid, uid, cpu_requested; uint32_t name_size, vendor_mask, vivo_mask; uint64_t start_time, config_hash; uint32_t property_reload, child_zygote; };
/** Carry the framework's child-zygote flag without guessing it from a package suffix alone. */
struct SnapshotRequest { int32_t uid; uint32_t name_size, child_zygote; };

/** Resolve optional identity properties before specialization; the companion uses this exact safe-key mask. */
uint32_t vendor_identity_mask(const nativeprofile::Profile &profile) {
    if (nativeprofile::vendor_policy(profile) != nativeprofile::VendorPolicy::clear_oplus_identity) return 0;
    uint32_t mask = 0;
    for (size_t index = 0; index < 4; ++index)
        if (__system_property_find(nativeprofile::oplus_identity_keys[index])) mask |= 1U << index;
    return mask;
}

/** Resolve existing Vivo identity properties before specialization; feature properties are excluded. */
uint32_t vivo_identity_mask(const nativeprofile::Profile &profile) {
    if (nativeprofile::vivo_policy(profile) != nativeprofile::VivoPolicy::clear_vivo_identity) return 0;
    uint32_t mask = 0;
    for (size_t index = 0; index < 4; ++index)
        if (__system_property_find(nativeprofile::vivo_identity_keys[index])) mask |= 1U << index;
    return mask;
}

/** Enumerate property mappings after bionic has opened the requested contexts. */
std::vector<Mapping> property_mappings();

/** Transfer the complete initialization message, tolerating interrupted socket operations. */
bool transfer_bytes(int fd, void *bytes, size_t size, bool sending) {
    auto *cursor = static_cast<char *>(bytes);
    while (size) {
        ssize_t count = sending ? send(fd, cursor, size, MSG_NOSIGNAL) : read(fd, cursor, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        cursor += count;
        size -= static_cast<size_t>(count);
    }
    return true;
}

/** Pass a temporary status file to the root companion without keeping an app file descriptor open. */
bool send_descriptor(int socket, int fd) {
    char payload = 0;
    struct iovec io{&payload, 1};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
    struct msghdr message{};
    message.msg_iov = &io; message.msg_iovlen = 1;
    message.msg_control = control; message.msg_controllen = sizeof(control);
    auto *header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS; header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &fd, sizeof(fd));
    return sendmsg(socket, &message, MSG_NOSIGNAL) == 1;
}

/** Receive only the single shared-status descriptor supplied by the initialization request. */
int receive_descriptor(int socket) {
    char payload;
    struct iovec io{&payload, 1};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
    struct msghdr message{};
    message.msg_iov = &io; message.msg_iovlen = 1;
    message.msg_control = control; message.msg_controllen = sizeof(control);
    if (recvmsg(socket, &message, MSG_CMSG_CLOEXEC) != 1 || (message.msg_flags & MSG_CTRUNC)) return -1;
    auto *header = CMSG_FIRSTHDR(&message);
    if (!header || header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS || header->cmsg_len != CMSG_LEN(sizeof(int))) return -1;
    int fd = -1;
    memcpy(&fd, CMSG_DATA(header), sizeof(fd));
    return fd;
}

/** Group edits by original property file; saved mappings retain canonical paths across a detached rollback. */
std::map<std::string, std::vector<Edit>> profile_edits(const nativeprofile::Profile &profile,
                                                   const std::vector<Mapping> &saved_mappings = {}) {
    std::vector<std::pair<const prop_info *, Edit>> pointers;
    for (const auto &property : profile.properties) {
        if (property.second.size() >= PROP_VALUE_MAX) continue;
        if (const auto *pi = __system_property_find(property.first.c_str()))
            pointers.push_back({pi, {0, property.first, property.second}});
    }
    if (nativeprofile::vendor_policy(profile) == nativeprofile::VendorPolicy::clear_oplus_identity ||
        nativeprofile::vivo_policy(profile) == nativeprofile::VivoPolicy::clear_vivo_identity) {
        struct Enumeration { const nativeprofile::Profile *profile; decltype(pointers) *pointers; } enumeration{&profile, &pointers};
        __system_property_foreach([](const prop_info *pi, void *cookie) {
            struct Read { const prop_info *pi; Enumeration *enumeration; } read{pi, static_cast<Enumeration *>(cookie)};
            __system_property_read_callback(pi, [](void *cookie, const char *name, const char *, uint32_t) {
                auto &read = *static_cast<Read *>(cookie);
                if (nativeprofile::remove_vendor_property(*read.enumeration->profile, name))
                    read.enumeration->pointers->push_back({read.pi, {0, name, {}, true}});
            }, &read);
        }, &enumeration);
    }
    const auto mappings = saved_mappings.empty() ? property_mappings() : saved_mappings;
    std::map<std::string, std::vector<Edit>> result;
    for (const auto &pointer : pointers) {
        const auto address = reinterpret_cast<uintptr_t>(pointer.first);
        for (const auto &mapping : mappings) {
            if (address >= mapping.start && address < mapping.end) {
                auto edit = pointer.second;
                edit.offset = static_cast<size_t>(address - mapping.start + mapping.offset);
                result[mapping.path].push_back(std::move(edit));
                break;
            }
        }
    }
    return result;
}

/** Require real bionic enumeration to agree with the private view before reporting initialization success. */
bool vendor_properties_match(const nativeprofile::Profile &profile) {
    struct Verification { const nativeprofile::Profile *profile; size_t remaining = 0; } verification{&profile};
    const int result = __system_property_foreach([](const prop_info *pi, void *cookie) {
        __system_property_read_callback(pi, [](void *cookie, const char *name, const char *, uint32_t) {
            auto &verification = *static_cast<Verification *>(cookie);
            if (nativeprofile::remove_vendor_property(*verification.profile, name)) ++verification.remaining;
        }, cookie);
    }, &verification);
    if (result || verification.remaining)
        __android_log_print(ANDROID_LOG_WARN, kTag, "property_vendor_remaining count=%zu enumeration=%d", verification.remaining, result);
    return result == 0 && verification.remaining == 0;
}

/** Read a bounded regular config file; invalid or oversized input disables this process's patch. */
std::string read_config(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return {};
    struct stat before{}, after{};
    std::string text;
    if (fstat(fd, &before) == 0 && S_ISREG(before.st_mode) && before.st_size > 0 && before.st_size <= 1024 * 1024) {
        text.resize(before.st_size);
        size_t offset = 0;
        while (offset < text.size()) {
            ssize_t count = read(fd, text.data() + offset, text.size() - offset);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) { text.clear(); break; }
            offset += static_cast<size_t>(count);
        }
        if (fstat(fd, &after) || before.st_size != after.st_size ||
            before.st_mtim.tv_sec != after.st_mtim.tv_sec || before.st_mtim.tv_nsec != after.st_mtim.tv_nsec) text.clear();
    }
    close(fd);
    return text;
}

/** Tie companion initialization to the exact config snapshot selected by the app. */
uint64_t config_hash(const std::string &text) {
    uint64_t hash = 14695981039346656037ULL;
    for (unsigned char byte : text) { hash ^= byte; hash *= 1099511628211ULL; }
    return hash;
}

/** Collect only readable Android property areas; executable memory is never modified. */
std::vector<Mapping> property_mappings() {
    std::vector<Mapping> result;
    FILE *file = fopen("/proc/self/maps", "re");
    if (!file) return result;
    char line[2048];
    while (fgets(line, sizeof(line), file)) {
        unsigned long start, end, offset;
        char perms[5] = {}, path[1024] = {};
        if (sscanf(line, "%lx-%lx %4s %lx %*s %*s %1023s", &start, &end, perms, &offset, path) != 5) continue;
        // properties_serial is mapped by bionic as well; keeping only the typed areas would leave it
        // pointing at the pre-mount file and show up as an inode mismatch in /proc/self/maps.
        if (perms[0] != 'r' || perms[2] == 'x' || strncmp(path, "/dev/__properties__/", 20)) continue;
        result.push_back({start, end, offset, path});
    }
    fclose(file);
    return result;
}

/** Validate the stable bionic prop_info layout before writing a short read-only property value. */
bool write_property(char *bytes, size_t size, const Edit &edit) {
    if (edit.value.size() >= PROP_VALUE_MAX || edit.offset > size || size - edit.offset < 96 + edit.key.size() + 1) return false;
    char *record = bytes + edit.offset;
    if (memcmp(record + 96, edit.key.c_str(), edit.key.size() + 1) != 0) return false;
    uint32_t serial;
    memcpy(&serial, record, sizeof(serial));
    if (serial & 1) return false;
    memset(record + 4, 0, PROP_VALUE_MAX);
    memcpy(record + 4, edit.value.c_str(), edit.value.size());
    serial = (static_cast<uint32_t>(edit.value.size()) << 24) | ((serial + 2) & 0x00fefffeU);
    memcpy(record, &serial, sizeof(serial));
    return true;
}

/** Copy selected property areas to private file mappings, update validated data, then atomically replace the local mappings. */
int apply_profile(const nativeprofile::Profile &profile) {
    // Resolve first so bionic maps every area required by this profile before the maps snapshot.
    std::vector<std::pair<const prop_info *, const std::pair<std::string, std::string> *>> pointers;
    for (const auto &property : profile.properties) {
        if (property.first.rfind("ro.", 0) || property.second.size() >= PROP_VALUE_MAX) continue;
        if (const auto *pi = __system_property_find(property.first.c_str())) pointers.push_back({pi, &property});
    }
    const auto mappings = property_mappings();
    std::map<std::string, std::vector<Edit>> edits;
    for (const auto &pointer : pointers) {
        const uintptr_t address = reinterpret_cast<uintptr_t>(pointer.first);
        for (const auto &mapping : mappings) {
            if (address < mapping.start || address >= mapping.end) continue;
            edits[mapping.path].push_back({static_cast<size_t>(address - mapping.start + mapping.offset), pointer.second->first, pointer.second->second});
            break;
        }
    }
    int updated = 0;
    __android_log_print(ANDROID_LOG_INFO, kTag, "apply_profile pointers=%zu mappings=%zu edits=%zu",
        pointers.size(), mappings.size(), edits.size());
    for (const auto &mapping : mappings) {
        auto found = edits.find(mapping.path);
        if (found == edits.end()) continue;
        const size_t size = mapping.end - mapping.start;
        int fd = open(mapping.path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "apply_open path=%s errno=%d", mapping.path.c_str(), errno);
            continue;
        }
        void *replacement = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, mapping.offset);
        close(fd);
        if (replacement == MAP_FAILED) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "apply_mmap path=%s size=%zu errno=%d", mapping.path.c_str(), size, errno);
            continue;
        }
        memcpy(replacement, reinterpret_cast<void *>(mapping.start), size);
        int count = 0;
        bool valid = true;
        for (const auto &edit : found->second) {
            if (edit.offset < mapping.offset || edit.offset >= mapping.offset + size) continue;
            Edit local = edit;
            local.offset -= mapping.offset;
            if (!write_property(static_cast<char *>(replacement), size, local)) { valid = false; break; }
            ++count;
        }
        if (!valid || count == 0 || mprotect(replacement, size, PROT_READ) != 0) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "apply_write path=%s count=%d valid=%d errno=%d",
                mapping.path.c_str(), count, valid ? 1 : 0, errno);
            munmap(replacement, size);
            continue;
        }
        void *moved = mremap(replacement, size, size, MREMAP_MAYMOVE | MREMAP_FIXED, reinterpret_cast<void *>(mapping.start));
        if (moved == MAP_FAILED) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "apply_mremap path=%s errno=%d", mapping.path.c_str(), errno);
            munmap(replacement, size);
            continue;
        }
        updated += count;
    }
    __android_log_print(ANDROID_LOG_INFO, kTag, "apply_profile updated=%d", updated);
    return updated;
}

/** Replace the process's property mappings with shared views of the bound copies.
 *  The worker already wrote the configured values into those copies, so no byte rewrite is
 *  needed here; the important part is MAP_SHARED, which keeps the permission of a normal
 *  process (r--s) instead of the r--p a private mremap would leave behind. */
int apply_shared_areas(const nativeprofile::Profile &profile) {
    const auto mappings = property_mappings();
    const auto edits = profile_edits(profile);
    std::set<std::string> areas;
    for (const auto &edit : edits) areas.insert(edit.first);
    int updated = 0;
    for (const auto &mapping : mappings) {
        // Every property mapping must be re-pointed at the mounted view; an untouched area would
        // otherwise keep the stale inode of the pre-mount file, which is visible as a mismatch
        // between /proc/self/maps and the file under /dev/__properties__.
        if (mapping.path.rfind("/dev/__properties__/", 0) != 0) continue;
        const size_t size = static_cast<size_t>(mapping.end - mapping.start);
        const int fd = open(mapping.path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "shared_open path=%s errno=%d", mapping.path.c_str(), errno);
            continue;
        }
        void *replacement = mmap(nullptr, size, PROT_READ, MAP_SHARED, fd, mapping.offset);
        close(fd);
        if (replacement == MAP_FAILED) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "shared_mmap path=%s errno=%d", mapping.path.c_str(), errno);
            continue;
        }
        void *moved = mremap(replacement, size, size, MREMAP_MAYMOVE | MREMAP_FIXED,
            reinterpret_cast<void *>(mapping.start));
        if (moved == MAP_FAILED) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "shared_mremap path=%s errno=%d", mapping.path.c_str(), errno);
            munmap(replacement, size);
            continue;
        }
        ++updated;
    }
    __android_log_print(ANDROID_LOG_INFO, kTag, "shared_areas updated=%d areas=%zu", updated, areas.size());
    return updated;
}

/** Read the actual child uid from proc rather than trusting the namespace request. */
int process_uid(int pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    FILE *file = fopen(path, "re");
    if (!file) return -1;
    char line[256];
    int uid = -1;
    while (fgets(line, sizeof(line), file)) if (sscanf(line, "Uid:\t%d", &uid) == 1) break;
    fclose(file);
    return uid;
}

/** Read only the command name used to confirm the requested package and namespace peers. */
std::string process_package(int pid) {
    char path[64], name[512] = {};
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    ssize_t count = read(fd, name, sizeof(name) - 1);
    close(fd);
    if (count <= 0) return {};
    std::string result(name);
    const auto colon = result.find(':');
    if (colon != std::string::npos) result.resize(colon);
    return result;
}

/** Read the kernel start tick to reject recycled PIDs without waiting for Android's later process rename. */
uint64_t process_start_time(int pid) {
    char path[64], line[2048] = {};
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE *file = fopen(path, "re");
    if (!file) return 0;
    char *read = fgets(line, sizeof(line), file);
    fclose(file);
    if (!read) return 0;
    char *cursor = strrchr(line, ')');
    if (!cursor) return 0;
    ++cursor;
    for (int field = 3; field <= 22; ++field) {
        while (*cursor == ' ') ++cursor;
        if (!*cursor) return 0;
        if (field == 22) {
            char *end = nullptr;
            const auto tick = strtoull(cursor, &end, 10);
            return end != cursor ? tick : 0;
        }
        while (*cursor && *cursor != ' ') ++cursor;
    }
    return 0;
}

/** Reject foreign apps sharing the namespace; read identities only for matching namespace inodes. */
bool namespace_is_exclusive(ino_t namespace_inode, int requested_pid, const std::string &package) {
    DIR *directory = opendir("/proc");
    if (!directory) return false;
    bool exclusive = true;
    while (auto *entry = readdir(directory)) {
        if (entry->d_name[0] < '1' || entry->d_name[0] > '9') continue;
        char *end = nullptr;
        long pid = strtol(entry->d_name, &end, 10);
        if (!end || *end || pid > INT32_MAX || pid == requested_pid) continue;
        char path[64];
        snprintf(path, sizeof(path), "/proc/%ld/ns/mnt", pid);
        struct stat candidate{};
        if (stat(path, &candidate) != 0 || candidate.st_ino != namespace_inode) continue;
        if (process_uid(pid) >= 10000 && process_package(pid) != package) { exclusive = false; break; }
    }
    closedir(directory);
    return exclusive;
}

/** Omit version aliases absent before specialization and optional system_ext fields; core properties stay mandatory. */
void omit_unavailable_version_aliases(nativeprofile::Profile &profile) {
    auto &properties = profile.properties;
    properties.erase(std::remove_if(properties.begin(), properties.end(), [](const auto &property) {
        const bool alias = property.first == "ro.build.version.sdk_full" ||
            property.first == "ro.build.version.release_or_codename" ||
            property.first == "ro.build.version.release_or_preview_display";
        const bool extended = property.first.rfind("ro.product.system_ext.", 0) == 0 || property.first == "ro.system_ext.build.fingerprint";
        return (alias || extended) && !__system_property_find(property.first.c_str());
    }), properties.end());
}

/** Validate configured values and the absence of removed trie references before remapping any area. */
bool mapping_matches_profile(const char *bytes, size_t size, unsigned long file_offset, const std::vector<Edit> &edits) {
    std::set<std::string> removed;
    for (const auto &edit : edits) {
        if (edit.offset < file_offset || edit.offset >= file_offset + size) continue;
        if (edit.remove) { removed.insert(edit.key); continue; }
        const auto offset = edit.offset - file_offset;
        if (size - offset < 96 + edit.key.size() + 1) return false;
        if (memcmp(bytes + offset + 96, edit.key.c_str(), edit.key.size() + 1) ||
            memcmp(bytes + offset + 4, edit.value.c_str(), edit.value.size() + 1)) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "property_bytes key=%s offset=%lu mismatch=1 expected_length=%zu", edit.key.c_str(), offset, edit.value.size());
            return false;
        }
    }
    if (!removed.empty()) {
        std::vector<nativeprofile::property_area::Entry> entries;
        if (file_offset || !nativeprofile::property_area::inspect(bytes, size, entries)) return false;
        for (const auto &entry : entries) if (removed.count(entry.name)) return false;
    }
    return true;
}

/** Retain shared VMAs atomically; saved pre-remap paths restore all changed areas after the bind is detached. */
int reload_bound_areas(const nativeprofile::Profile &profile, const std::set<std::string> &extra_paths = {},
                       const std::vector<Mapping> &saved_mappings = {}) {
    auto selected = profile_edits(profile, saved_mappings);
    for (const auto &path : extra_paths) selected.try_emplace(path);
    NP_DEBUG_LOG("debug_reload requested=%zu areas=%zu", profile.properties.size(), selected.size());
    std::vector<std::pair<Mapping, void *>> replacements;
    std::set<std::string> resolved;
    bool ready = true;
    const auto mappings = saved_mappings.empty() ? property_mappings() : saved_mappings;
    for (const auto &mapping : mappings) {
        const auto edits = selected.find(mapping.path);
        if (edits == selected.end()) continue;
        const size_t size = mapping.end - mapping.start;
        int fd = open(mapping.path.c_str(), O_RDONLY | O_CLOEXEC);
        struct stat file{};
        void *replacement = MAP_FAILED;
        if (fd >= 0 && fstat(fd, &file) == 0 && S_ISREG(file.st_mode) && !(file.st_mode & 0222) &&
            mapping.offset <= static_cast<unsigned long>(file.st_size) && size <= file.st_size - mapping.offset)
            replacement = mmap(nullptr, size, PROT_READ, MAP_SHARED, fd, mapping.offset);
        if (fd >= 0) close(fd);
        if (replacement == MAP_FAILED) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "property_map path=%s errno=%d mode=%o file_size=%lld map_size=%zu offset=%lu", mapping.path.c_str(), errno, file.st_mode, static_cast<long long>(file.st_size), size, mapping.offset);
            ready = false; break;
        }
        if (!mapping_matches_profile(static_cast<const char *>(replacement), size, mapping.offset, edits->second)) {
            munmap(replacement, size); ready = false; break;
        }
        replacements.push_back({mapping, replacement});
        for (const auto &edit : edits->second)
            if (!edit.remove && edit.offset >= mapping.offset && edit.offset < mapping.offset + size) resolved.insert(edit.key);
    }
    size_t inaccessible_identity = 0;
    for (const auto &property : profile.properties) {
        if (resolved.count(property.first)) continue;
        const bool readable = __system_property_find(property.first.c_str()) != nullptr;
        if (!readable && nativeprofile::optional_identity_property(property.first)) {
            // Specialization can revoke access that the root companion had. Its namespace bind stays in place;
            // no mapping exists to reload here. This also allows visible mappings to be restored on rollback.
            ++inaccessible_identity;
            __android_log_print(ANDROID_LOG_INFO, kTag, "property_inaccessible_identity key=%s", property.first.c_str());
        } else {
            __android_log_print(ANDROID_LOG_WARN, kTag, "property_missing key=%s readable=%d", property.first.c_str(), readable);
        }
    }
    if (resolved.size() + inaccessible_identity != profile.properties.size()) {
        __android_log_print(ANDROID_LOG_WARN, kTag, "property_count resolved=%zu inaccessible_identity=%zu expected=%zu areas=%zu", resolved.size(), inaccessible_identity, profile.properties.size(), selected.size());
        ready = false;
    }
    std::vector<void *> originals(replacements.size(), MAP_FAILED);
    if (ready) {
        for (size_t index = 0; index < replacements.size(); ++index) {
            const auto &mapping = replacements[index].first;
            // old_size=0 duplicates a shareable VMA without moving it or reopening the now-bound path.
            // Retain the actual backing inode and shared updates, not an anonymous byte snapshot.
            originals[index] = mremap(reinterpret_cast<void *>(mapping.start), 0,
                mapping.end - mapping.start, MREMAP_MAYMOVE);
            if (originals[index] == MAP_FAILED) {
                __android_log_print(ANDROID_LOG_WARN, kTag, "property_backup path=%s errno=%d", mapping.path.c_str(), errno);
                ready = false;
                break;
            }
        }
    }
    size_t committed = 0;
    if (ready) {
        for (auto &replacement : replacements) {
            const auto &mapping = replacement.first;
            const size_t size = mapping.end - mapping.start;
            if (mremap(replacement.second, size, size, MREMAP_MAYMOVE | MREMAP_FIXED,
                    reinterpret_cast<void *>(mapping.start)) == MAP_FAILED) {
                __android_log_print(ANDROID_LOG_WARN, kTag, "property_remap path=%s errno=%d", mapping.path.c_str(), errno);
                ready = false;
                break;
            }
            replacement.second = MAP_FAILED;
            ++committed;
        }
    }
    bool restored = true;
    if (!ready) {
        while (committed) {
            const size_t index = --committed;
            const auto &mapping = replacements[index].first;
            const size_t size = mapping.end - mapping.start;
            if (mremap(originals[index], size, size, MREMAP_MAYMOVE | MREMAP_FIXED,
                    reinterpret_cast<void *>(mapping.start)) != MAP_FAILED) {
                originals[index] = MAP_FAILED;
            } else {
                restored = false;
                __android_log_print(ANDROID_LOG_WARN, kTag, "property_restore path=%s errno=%d", mapping.path.c_str(), errno);
            }
        }
    }
    for (size_t index = 0; index < replacements.size(); ++index) {
        const size_t size = replacements[index].first.end - replacements[index].first.start;
        if (replacements[index].second != MAP_FAILED) munmap(replacements[index].second, size);
        if (originals[index] != MAP_FAILED) munmap(originals[index], size);
    }
    return ready ? static_cast<int>(resolved.size()) : restored ? -1 : -2;
}

/** Verify actual bionic reads before changing Java fields; logs contain match results and lengths only. */
bool properties_match(const nativeprofile::Profile &profile) {
    for (const auto &property : profile.properties) {
        char value[PROP_VALUE_MAX] = {};
        __system_property_get(property.first.c_str(), value);
        NP_DEBUG_LOG("debug_property_get key=%s match=%d actual_length=%zu expected_length=%zu", property.first.c_str(), property.second==value, strlen(value), property.second.size());
        if (property.second != value) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "property_get key=%s mismatch=1 actual_length=%zu expected_length=%zu", property.first.c_str(), strlen(value), property.second.size());
            return false;
        }
    }
    return true;
}

/** Validate bound files before asking bionic to reopen them; resolve every property by name afterwards.
 *  No old prop_info pointer or VMA address survives this operation. Rollback allows original allocation gaps. */
int reload_rebuilt_properties(const nativeprofile::Profile &profile, const std::set<std::string> &paths,
                             int (*reload)(), bool dense = true) {
    if (!reload || paths.empty()) return -1;
    for (const auto &path : paths) {
        const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        // UID/domain specialization may revoke optional contexts. Mandatory getters are checked below.
        if (fd < 0 && errno == EACCES) continue;
        struct stat file{};
        std::string bytes;
        if (fd >= 0 && fstat(fd, &file) == 0 && S_ISREG(file.st_mode) && !(file.st_mode & 0222) &&
            file.st_size >= 240 && file.st_size <= 1024 * 1024) {
            // Read through pread instead of mmap: this validation must not add a property-area
            // mapping to the target process, because duplicate mappings are a detection signal.
            bytes.resize(static_cast<size_t>(file.st_size));
            size_t done = 0;
            while (done < bytes.size()) {
                const ssize_t got = pread(fd, bytes.data() + done, bytes.size() - done, static_cast<off_t>(done));
                if (got <= 0) { bytes.clear(); break; }
                done += static_cast<size_t>(got);
            }
        }
        if (fd >= 0) close(fd);
        if (bytes.empty() || bytes.size() != static_cast<size_t>(file.st_size)) return -1;
        std::vector<nativeprofile::property_area::Entry> entries;
        bool valid = nativeprofile::property_area::inspect(bytes.data(), file.st_size, entries, dense);
        if (valid) for (const auto &entry : entries)
            if (nativeprofile::remove_vendor_property(profile, entry.name)) { valid = false; break; }
        if (!valid) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "property_context_layout path=%s dense=%d", path.c_str(), dense);
            return -1;
        }
    }
    if (reload() != 0) return -1;
    int resolved = 0;
    for (const auto &property : profile.properties) {
        if (__system_property_find(property.first.c_str())) ++resolved;
        else if (!nativeprofile::optional_identity_property(property.first) || !property.second.empty()) return -1;
    }
    return properties_match(profile) && vendor_properties_match(profile) ? resolved : -1;
}


#include "runtime_tail.inc"
