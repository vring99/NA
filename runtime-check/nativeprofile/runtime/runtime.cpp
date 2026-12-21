#include <time.h>
#include <android/log.h>
#include <algorithm>
#include <cstdio>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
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
#include <sys/ioctl.h>
#include <climits>
#include "profile.hpp"
#include "build_identity.hpp"
#include "deferred-brand.hpp"
#include "huawei-framework.hpp"
#include "process_route.hpp"
#include "worker-affinity.hpp"
#include "target_filter.hpp"
#include "vendor_identity.hpp"
#include "property_area.hpp"
#include "property_context.hpp"
#include "property_context_overlay.hpp"
#include "susfs.hpp"
#include "cpu_data.hpp"
#include "debug_log.hpp"
#include "auth.hpp"
#include "cache.hpp"
#include "cache_ipc.hpp"
#include "cpu_memory.hpp"
#include "cpu_provider.hpp"
#include "cpu-leases.hpp"
#include "proc_mount.hpp"
#include "startup_wait.hpp"
#include "initialization-channel.hpp"
#include "property-edit-plan-cache.hpp"
#include "file_copy.hpp"
#include "initialization_session.hpp"
#include "namespace_verifier.hpp"
#include "install_names.hpp"
#include "susfs-control.hpp"
#include "sysfs-identity.hpp"
#include "cpu-sysfs-view.hpp"
#include "cpu-directory-view.hpp"
#include "../cpu-directory/channel.hpp"
#include "mount-isolation.hpp"
#ifndef NATIVEPROFILE_STANDALONE
#include "zygisk.hpp"
#endif

// Weak alias keeps API-26 libraries loadable; bionic exports this entry point starting at API 35.
extern "C" int nativeprofile_zygote_reload() __asm__("__system_properties_zygote_reload") __attribute__((weak));

namespace {
constexpr const char *kTag = "NATIVEPROFILE";
struct Mapping { uintptr_t start, end; unsigned long offset; std::string path; };
struct Edit { size_t offset; std::string key, value; bool remove = false; };
struct NamespaceRequest { int32_t pid, uid, cpu_requested; uint32_t name_size, vendor_mask, vivo_mask; uint64_t start_time, config_hash; uint32_t property_reload, child_zygote, status_channel; };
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

/** Transfer one descriptor; the CPU worker may also attest that its rule uses kernel-owned lifecycle management. */
bool send_descriptor(int socket, int fd, unsigned char flags = 0) {
    char payload = static_cast<char>(flags);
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

/** Receive one descriptor and optionally the worker's single-byte capability receipt. */
int receive_descriptor(int socket, unsigned char *flags = nullptr) {
    char payload;
    struct iovec io{&payload, 1};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
    struct msghdr message{};
    message.msg_iov = &io; message.msg_iovlen = 1;
    message.msg_control = control; message.msg_controllen = sizeof(control);
    if (recvmsg(socket, &message, MSG_CMSG_CLOEXEC) != 1 || (message.msg_flags & MSG_CTRUNC)) return -1;
    auto *header = CMSG_FIRSTHDR(&message);
    if (!header || header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS || header->cmsg_len != CMSG_LEN(sizeof(int))) return -1;
    if (flags) *flags = static_cast<unsigned char>(payload);
    int fd = -1;
    memcpy(&fd, CMSG_DATA(header), sizeof(fd));
    return fd;
}

/** Query VMAs covering the actual property records on supported 64-bit kernels; failure requests the original text-map path. */
bool property_mappings_for(const std::vector<std::pair<const prop_info *, Edit>> &pointers,
                          std::vector<Mapping> &mappings) {
    // Linux v6.12 include/uapi/linux/fs.h PROCMAP_QUERY ABI. Existing 32-bit paths remain unchanged.
    if (sizeof(uintptr_t) != sizeof(uint64_t)) return false;
    struct Query {
        uint64_t size, flags, address, start, end, permissions, page_size, offset, inode;
        uint32_t major, minor, name_size, build_id_size;
        uint64_t name, build_id;
    };
    static_assert(sizeof(Query) == 104);
    mappings.clear();
    const int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    for (const auto &pointer : pointers) {
        const auto address = reinterpret_cast<uintptr_t>(pointer.first);
        if (std::any_of(mappings.begin(), mappings.end(), [&](const auto &mapping) {
                return address >= mapping.start && address < mapping.end;
            })) continue;
        char name[1024]{};
        Query query{};
        query.size = sizeof(query); query.flags = 0x21; query.address = address;
        query.name_size = sizeof(name); query.name = reinterpret_cast<uintptr_t>(name);
        int result;
        do { result = ioctl(fd, _IOWR('f', 17, Query), &query); } while (result < 0 && errno == EINTR);
        if (result || query.start > address || query.end <= address || query.start > UINTPTR_MAX ||
            query.end > UINTPTR_MAX || query.offset > ULONG_MAX || !(query.permissions & 1) ||
            (query.permissions & 4) || !query.name_size || query.name_size > sizeof(name) ||
            name[query.name_size - 1] || strnlen(name, sizeof(name)) + 1 != query.name_size ||
            strncmp(name, "/dev/__properties__/", 20) || strpbrk(name, " \t\r\n\v\f")) {
            const int error = errno;
            close(fd); mappings.clear(); errno = error;
            return false;
        }
        mappings.push_back({static_cast<uintptr_t>(query.start), static_cast<uintptr_t>(query.end),
                            static_cast<unsigned long>(query.offset), name});
    }
    close(fd);
    return true;
}

/** Read immutable property contexts once per edit batch; malformed or unavailable metadata leaves a diagnostic failure. */
std::string read_property_contexts() {
    const int fd = open("/dev/__properties__/property_info", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    struct stat info{};
    std::string bytes;
    if (fd >= 0 && !fstat(fd, &info) && S_ISREG(info.st_mode) && !(info.st_mode & 0222) &&
        info.st_size >= 24 && info.st_size <= 4 * 1024 * 1024) {
        bytes.resize(static_cast<size_t>(info.st_size));
        size_t done = 0;
        while (done < bytes.size()) {
            const auto count = pread(fd, bytes.data() + done, bytes.size() - done, done);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) break;
            done += static_cast<size_t>(count);
        }
        if (done != bytes.size()) bytes.clear();
    }
    if (fd >= 0) close(fd);
    return bytes;
}

/** Reuse one exact immutable metadata/key routing plan; authorization and live values remain per request. */
bool private_property_routes(const std::string &contexts, const std::set<std::string> &keys,
        std::string &exported, std::map<std::string, std::string> &original, std::string &bytes) {
    struct Routing {
        std::string source, exported, bytes;
        std::set<std::string> keys;
        std::map<std::string, std::string> original;
    };
    static std::mutex lock;
    static std::shared_ptr<const Routing> cached;
    std::lock_guard<std::mutex> guard(lock);
    if (!cached || cached->source != contexts || cached->keys != keys) {
        auto candidate = std::make_shared<Routing>(); candidate->source = contexts; candidate->keys = keys;
        nativeprofile::property_context::Reader reader(contexts);
        candidate->exported = reader.context("ro.product.model");
        if (candidate->exported.empty()) return false;
        nativeprofile::property_context::Overlay overlay(contexts);
        for (const auto &key : keys) {
            nativeprofile::property_context::Reader original_reader(contexts);
            candidate->original[key] = original_reader.context(key);
            if (!overlay.route(key, candidate->exported)) return false;
        }
        if (!overlay.build(candidate->bytes)) return false;
        cached = std::move(candidate);
    }
    exported = cached->exported; original = cached->original; bytes = cached->bytes;
    return true;
}

/** Plan resolved source-group rules, bypassing other vendor decisions when grouped cleanup owns the view. */
std::map<std::string, std::vector<Edit>> profile_edits(const nativeprofile::Profile &profile,
                                                   const std::vector<Mapping> &saved_mappings = {}) {
    std::vector<std::pair<const prop_info *, Edit>> pointers;
    std::map<std::string, std::vector<Edit>> result;
    std::string contexts;
    std::string exported_context;
    std::map<std::string, std::string> original_contexts;
    if (!profile.explicit_properties.empty()) {
        contexts = read_property_contexts();
        std::string bytes;
        if (!private_property_routes(contexts, profile.explicit_properties, exported_context, original_contexts, bytes)) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "property_config_unresolved reason=private_context_overlay");
            return {};
        }
        result["/dev/__properties__/property_info"].push_back({SIZE_MAX - 1, {}, std::move(bytes)});
    }
    for (const auto &property : profile.properties) {
        if (!nativeprofile::property_area::value_supported(property.first, property.second)) continue;
        if (profile.explicit_properties.count(property.first)) {
            const auto &context = original_contexts.at(property.first);
            if (context != exported_context) {
                result["/dev/__properties__/" + exported_context].push_back({SIZE_MAX, property.first, property.second});
                if (const auto *pi = __system_property_find(property.first.c_str())) pointers.push_back({pi, {0, property.first, {}, true}});
                continue;
            }
        }
        if (const auto *pi = __system_property_find(property.first.c_str()))
            pointers.push_back({pi, {0, property.first, property.second}});
        else if (profile.explicit_properties.count(property.first)) {
            if (contexts.empty()) contexts = read_property_contexts();
            nativeprofile::property_context::Reader reader(contexts);
            const auto context = reader.context(property.first);
            const std::string path = context.empty() ? std::string() : "/dev/__properties__/" + context;
            struct stat info{};
            if (!path.empty() && !lstat(path.c_str(), &info) && S_ISREG(info.st_mode) && !(info.st_mode & 0222))
                result[path].push_back({SIZE_MAX, property.first, property.second});
            else __android_log_print(ANDROID_LOG_WARN, kTag, "property_config_unresolved key=%s reason=context_unavailable", property.first.c_str());
        }
    }
    if ((profile.matched && (!profile.remove_properties.empty() ||
            (profile.remove_property_keywords && !profile.remove_property_keywords->empty()))) ||
        (!profile.grouped_property_removal &&
        (nativeprofile::vendor_policy(profile) == nativeprofile::VendorPolicy::clear_oplus_identity ||
        nativeprofile::vivo_policy(profile) == nativeprofile::VivoPolicy::clear_vivo_identity ||
        nativeprofile::nubia_policy(profile) == nativeprofile::NubiaPolicy::clear_nubia_identity ||
        nativeprofile::xiaomi_policy(profile) == nativeprofile::XiaomiPolicy::clear_xiaomi_identity))) {
        struct Enumeration { nativeprofile::VendorRemovalPolicy policy; decltype(pointers) *pointers; }
            enumeration{nativeprofile::VendorRemovalPolicy(profile), &pointers};
        __system_property_foreach([](const prop_info *pi, void *cookie) {
            struct Read { const prop_info *pi; Enumeration *enumeration; } read{pi, static_cast<Enumeration *>(cookie)};
            __system_property_read_callback(pi, [](void *cookie, const char *name, const char *value, uint32_t) {
                auto &read = *static_cast<Read *>(cookie);
                if (read.enumeration->policy.removes(name, value))
                    read.enumeration->pointers->push_back({read.pi, {0, name, {}, true}});
            }, &read);
        }, &enumeration);
    }
    auto mappings = saved_mappings;
    if (mappings.empty() && !property_mappings_for(pointers, mappings)) mappings = property_mappings();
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

/** Enumerate requested cleanup through bionic; an empty resolved group policy needs no property scan. */
bool vendor_properties_match(const nativeprofile::Profile &profile) {
    if (profile.grouped_property_removal && profile.remove_properties.empty() &&
        (!profile.remove_property_keywords || profile.remove_property_keywords->empty())) return true;
    struct Verification { nativeprofile::VendorRemovalPolicy policy; size_t remaining = 0; }
        verification{nativeprofile::VendorRemovalPolicy(profile)};
    const int result = __system_property_foreach([](const prop_info *pi, void *cookie) {
        __system_property_read_callback(pi, [](void *cookie, const char *name, const char *value, uint32_t) {
            auto &verification = *static_cast<Verification *>(cookie);
            if (verification.policy.removes(name, value)) ++verification.remaining;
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

/** Parse bounded kernel VMA fields directly; preserve readable property aliases without touching executable memory. */
std::vector<Mapping> property_mappings() {
    std::vector<Mapping> result;
    FILE *file = fopen("/proc/self/maps", "re");
    if (!file) return result;
    char line[2048];
    while (fgets(line, sizeof(line), file)) {
        if (!strstr(line, "/dev/__properties__/")) continue;
        const char *cursor = line;
        const auto whitespace = [](char value) {
            return value == ' ' || value == '\t' || value == '\n' || value == '\r' || value == '\v' || value == '\f';
        };
        const auto spaces = [&] { while (whitespace(*cursor)) ++cursor; };
        const auto number = [&](unsigned long &value) {
            value = 0;
            const char *first = cursor;
            for (;;) {
                const unsigned char byte = *cursor;
                const unsigned digit = byte >= '0' && byte <= '9' ? byte - '0' :
                    byte >= 'a' && byte <= 'f' ? byte - 'a' + 10 :
                    byte >= 'A' && byte <= 'F' ? byte - 'A' + 10 : 16;
                if (digit == 16) break;
                if (value > (~0UL - digit) / 16) return false;
                value = value * 16 + digit;
                ++cursor;
            }
            return cursor != first;
        };
        unsigned long start, end, offset;
        if (!number(start) || *cursor++ != '-' || !number(end) || end <= start || !whitespace(*cursor)) continue;
        spaces();
        const char *permissions = cursor;
        while (*cursor && !whitespace(*cursor)) ++cursor;
        if (cursor - permissions != 4 || permissions[0] != 'r' || permissions[2] == 'x') continue;
        spaces();
        if (!number(offset) || !whitespace(*cursor)) continue;
        bool fields = true;
        for (unsigned index = 0; index < 2; ++index) {
            spaces();
            const char *first = cursor;
            while (*cursor && !whitespace(*cursor)) ++cursor;
            if (cursor == first || !*cursor) { fields = false; break; }
        }
        if (!fields) continue;
        spaces();
        const char *path = cursor;
        while (*cursor && !whitespace(*cursor)) ++cursor;
        const size_t length = static_cast<size_t>(cursor - path);
        // properties_serial is mapped by bionic as well; keeping only the typed areas would leave it
        // pointing at the pre-mount file and show up as an inode mismatch in /proc/self/maps.
        if (length < 20 || length > 1023 || memcmp(path, "/dev/__properties__/", 20)) continue;
        result.push_back({start, end, offset, std::string(path, length)});
    }
    fclose(file);
    return result;
}

/** Remember genuine already-open areas for exceptional rollback without opening unrelated contexts.
 *  Read bounded headers through descriptors; the existing rollback still fully validates each area. */
std::set<std::string> mapped_property_paths() {
    std::set<std::string> paths, visited;
    for (const auto &mapping : property_mappings()) {
        if (!visited.insert(mapping.path).second) continue;
        const int fd = open(mapping.path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        struct stat file{};
        char header[16];
        size_t done = 0;
        if (fd >= 0 && !fstat(fd, &file) && S_ISREG(file.st_mode) &&
            file.st_size >= 240 && file.st_size <= 1024 * 1024 && !(file.st_mode & 0222)) {
            while (done < sizeof(header)) {
                const auto count = pread(fd, header + done, sizeof(header) - done, done);
                if (count < 0 && errno == EINTR) continue;
                if (count <= 0) break;
                done += static_cast<size_t>(count);
            }
        }
        if (fd >= 0) close(fd);
        if (done == sizeof(header) && nativeprofile::property_area::word(header, 8) == 0x504f5250 &&
            nativeprofile::property_area::word(header, 12) == 0xfc6ed0ab) paths.insert(mapping.path);
    }
    return paths;
}

/** Preserve unchanged private records byte-for-byte; update changed values or insert missing keys without editing live files. */
bool write_property(char *bytes, size_t size, const Edit &edit) {
    if (edit.offset == SIZE_MAX - 1 && edit.key.empty()) {
        if (edit.value.size() != size) return false;
        memcpy(bytes, edit.value.data(), size); return true;
    }
    if (edit.offset == SIZE_MAX) return nativeprofile::property_area::insert(bytes, size, edit.key, edit.value);
    if (edit.value.size() >= PROP_VALUE_MAX)
        return nativeprofile::property_area::update(bytes, size, edit.offset, edit.key, edit.value);
    if (edit.value.size() >= PROP_VALUE_MAX || edit.offset > size || size - edit.offset < 96 + edit.key.size() + 1) return false;
    char *record = bytes + edit.offset;
    if (memcmp(record + 96, edit.key.c_str(), edit.key.size() + 1) != 0) return false;
    uint32_t serial;
    memcpy(&serial, record, sizeof(serial));
    if (serial & 1) return false;
    if (!(serial & (1U << 16)) && (serial >> 24) == edit.value.size() &&
        memcmp(record + 4, edit.value.c_str(), edit.value.size() + 1) == 0) return true;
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
        if (property.first.rfind("ro.", 0) || !nativeprofile::property_area::value_supported(property.first, property.second)) continue;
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

/** Carry exact property-area suffixes in the existing bounded frame; old receivers safely retain full remapping. */
struct PropertyMappingSelection {
    uint32_t size = 0;
    char paths[3072]{};

    /** Omit the common directory prefix, preserving every path and publishing only a complete selection. */
    void assign(const std::map<std::string, std::vector<Edit>> &edits) {
        size = 0;
        if (edits.empty()) return;
        constexpr char prefix[] = "/dev/__properties__/";
        constexpr size_t prefix_length = sizeof(prefix) - 1;
        paths[0] = '\0'; // Legacy readers treat this as malformed metadata and take their existing full fallback.
        memcpy(paths + 1, "NPMP", 4);
        size_t written = 5;
        for (const auto &[path, changes] : edits) {
            if (path.rfind(prefix, 0) || path.size() <= prefix_length || path.find('\0') != std::string::npos) return;
            const size_t length = path.size() - prefix_length + 1;
            if (length > sizeof(paths) - written) return;
            memcpy(paths + written, path.c_str() + prefix_length, length);
            written += length;
        }
        size = static_cast<uint32_t>(written);
    }

    /** Read compact or legacy exact paths; every malformed frame retains the full safe fallback. */
    bool contains(const std::string &path) const {
        if (!size || size > sizeof(paths)) return true;
        constexpr char prefix[] = "/dev/__properties__/";
        constexpr size_t prefix_length = sizeof(prefix) - 1;
        const bool compact = size >= 5 && paths[0] == '\0' && !memcmp(paths + 1, "NPMP", 4);
        if (compact && size == 5) return true;
        bool found = false;
        size_t cursor = compact ? 5 : 0;
        while (cursor < size) {
            const size_t remaining = size - cursor;
            const size_t length = strnlen(paths + cursor, remaining);
            if (!length || length == remaining) return true;
            if (compact ? path.size() == prefix_length + length && !path.compare(0, prefix_length, prefix) &&
                    !memcmp(path.data() + prefix_length, paths + cursor, length) :
                    path.size() == length && !memcmp(path.data(), paths + cursor, length)) found = true;
            cursor += length + 1;
        }
        return found;
    }
};

/** Reopen changed file-view areas, or every area for the directory fallback, using the same shared mappings.
 *  The companion publishes its complete changed-path list before readiness; aliases of each selected path
 *  are all remapped. Unselected file-view areas keep their original live backing and permissions.
 *  A snapshot collected earlier in the same startup callback avoids a second full maps scan;
 *  missing snapshots retain the original scan, and rollback always collects its own current mappings. */
int apply_shared_areas(const nativeprofile::Profile &profile, const PropertyMappingSelection *selection = nullptr,
                       const std::vector<Mapping> *captured = nullptr) {
    const bool supplied = captured && !captured->empty();
    const auto discovered = supplied ? std::vector<Mapping>{} : property_mappings();
    const auto &mappings = supplied ? *captured : discovered;
    int updated = 0;
    for (const auto &mapping : mappings) {
        // A directory replacement changes every backing file; a file-view transaction changes only its list.
        if (mapping.path.rfind("/dev/__properties__/", 0) != 0) continue;
        if (selection && !selection->contains(mapping.path)) continue;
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
    NP_DEBUG_LOG("shared_areas updated=%d requested=%zu", updated, profile.properties.size());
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

/** Keep optional identity nodes existence-only; other explicit properties retain their private-insertion behavior. */
void omit_unavailable_version_aliases(nativeprofile::Profile &profile) {
    auto &properties = profile.properties;
    properties.erase(std::remove_if(properties.begin(), properties.end(), [&profile](const auto &property) {
        if (nativeprofile::attestation_property(property.first)) {
            if (__system_property_find(property.first.c_str())) return false;
            profile.explicit_properties.erase(property.first);
            return true;
        }
        if (profile.explicit_properties.count(property.first)) return false;
        const bool alias = property.first == "ro.build.version.sdk_full" ||
            property.first == "ro.build.version.release_or_codename" ||
            property.first == "ro.build.version.release_or_preview_display";
        const bool extended = property.first.rfind("ro.product.system_ext.", 0) == 0 || property.first == "ro.system_ext.build.fingerprint";
        return (alias || extended || nativeprofile::optional_partition_alias(property.first)) && !__system_property_find(property.first.c_str());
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
        if (!nativeprofile::property_area::matches(bytes, size, offset, edit.key, edit.value)) {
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

/** Compare an actual mismatch against the current file and mapped record; log booleans and metadata only. */
void observe_property_view(const std::string &key,const std::string &expected) {
    const auto *property = __system_property_find(key.c_str());
    const auto address = reinterpret_cast<uintptr_t>(property);
    for (const auto &mapping : property_mappings()) {
        if (!property || address < mapping.start || address >= mapping.end) continue;
        const bool memory_matches = nativeprofile::property_area::matches(reinterpret_cast<const char *>(mapping.start),
            mapping.end - mapping.start, address - mapping.start, key, expected);
        struct stat info{};
        bool found = false, file_matches = false;
        const int fd = open(mapping.path.c_str(),O_RDONLY|O_CLOEXEC);
        if (fd >= 0 && !fstat(fd,&info) && info.st_size > 0 && info.st_size <= 1024*1024) {
            std::string bytes(static_cast<size_t>(info.st_size),'\0');
            size_t done = 0;
            while (done < bytes.size()) {
                const auto count = pread(fd,bytes.data()+done,bytes.size()-done,done);
                if (count < 0 && errno == EINTR) continue;
                if (count <= 0) break;
                done += count;
            }
            std::vector<nativeprofile::property_area::Entry> entries;
            if (done == bytes.size() && nativeprofile::property_area::inspect(bytes.data(),bytes.size(),entries))
                for (const auto &entry : entries) if (entry.name == key) {
                    found = true;
                    file_matches = nativeprofile::property_area::matches(bytes.data(), bytes.size(), entry.record, key, expected);
                    break;
                }
        }
        if (fd >= 0) close(fd);
        unsigned long long mapped_inode = 0;
        FILE *maps = fopen("/proc/self/maps","re");
        if (maps) {
            char line[2048];
            while (fgets(line,sizeof(line),maps)) {
                unsigned long start = 0,end = 0,offset = 0; char mode[5]; unsigned major = 0,minor = 0;
                unsigned long long inode = 0;
                if (sscanf(line,"%lx-%lx %4s %lx %x:%x %llu",&start,&end,mode,&offset,&major,&minor,&inode)==7 &&
                    address >= start && address < end) { mapped_inode = inode; break; }
            }
            fclose(maps);
        }
        __android_log_print(ANDROID_LOG_WARN,kTag,
            "property_mismatch_view key=%s memory_matches=%d file_found=%d file_matches=%d file_inode=%llu mapped_inode=%llu area=%s",
            key.c_str(),memory_matches,found,file_matches,(unsigned long long)info.st_ino,mapped_inode,mapping.path.c_str());
        return;
    }
    __android_log_print(ANDROID_LOG_WARN,kTag,"property_mismatch_view key=%s mapping_unavailable=1",key.c_str());
}

/** Verify actual bionic reads before changing Java fields; logs contain match results and lengths only. */
bool read_property_value(const char *key, std::string &value) {
    value.clear();
    const auto *pi = __system_property_find(key);
    if (!pi) return false;
    __system_property_read_callback(pi, [](void *cookie, const char *, const char *text, uint32_t) {
        static_cast<std::string *>(cookie)->assign(text);
    }, &value);
    return true;
}

/** Verify every configured property through bionic; summarize success once and retain detailed failures. */
bool properties_match(const nativeprofile::Profile &profile) {
    for (const auto &property : profile.properties) {
        std::string value;
        const bool found = read_property_value(property.first.c_str(), value);
        if (!found || property.second != value) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "property_get key=%s mismatch=1 actual_length=%zu expected_length=%zu", property.first.c_str(), value.size(), property.second.size());
            observe_property_view(property.first,property.second);
            return false;
        }
    }
    NP_DEBUG_LOG("property_reads_verified count=%zu", profile.properties.size());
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
        if (valid) for (const auto &entry : entries) {
            // inspect bounded every short/long value before this source-value policy lookup.
            const auto serial = nativeprofile::property_area::word(bytes.data(), entry.record);
            const size_t value_offset = entry.record + ((serial & (1U << 16)) ?
                nativeprofile::property_area::word(bytes.data(), entry.record + 60) : 4);
            if (nativeprofile::remove_vendor_property(profile, entry.name, bytes.c_str() + value_offset)) { valid = false; break; }
        }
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

/** Restore only after the worker revokes its view. Older bionic keeps every changed VMA at its original address. */
int restore_property_view(const nativeprofile::Profile &original, int (*reload)(),
                          const PropertyMappingSelection *changed) {
    if (reload) return reload_rebuilt_properties(original, mapped_property_paths(), reload, false);
    // Only file-view transactions can restore existing mappings without bionic context reinitialization.
    if (!changed) return -1;
    const auto mappings = property_mappings();
    const auto expected = std::count_if(mappings.begin(), mappings.end(), [&](const auto &mapping) {
        return mapping.path.rfind("/dev/__properties__/", 0) == 0 && changed->contains(mapping.path);
    });
    if (!expected) return -1;
    const int restored = apply_shared_areas(original, changed, &mappings);
    return restored == expected && properties_match(original) && vendor_properties_match(original) ? restored : -1;
}


#include "runtime_tail.inc"
