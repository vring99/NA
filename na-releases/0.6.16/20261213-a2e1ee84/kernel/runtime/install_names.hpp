#pragma once
#include "auth.hpp"
#include "install_names_schema.hpp"
#include <mutex>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>

namespace nativeprofile::install_names {
/** Accept an administrator-owned installation directory with no group or other write access. */
inline bool directory_allowed(const std::string &module) {
    struct stat info{};
    return !lstat(module.c_str(), &info) && S_ISDIR(info.st_mode) && info.st_uid == 0 && !(info.st_mode & 0022);
}

/** Read one protected current mapping; corruption never selects a different generation behind the caller's back. */
inline bool load_with_key(const std::string &module, const std::string &key, Names &out, std::string &error) {
    error = "install_names_invalid";
    if (!directory_allowed(module) || key.size() != 32) return false;
    const auto path = module + "/" + kFilename;
    struct stat info{};
    Names candidate;
    if (lstat(path.c_str(), &info) || !S_ISREG(info.st_mode) || info.st_uid != 0 ||
        (info.st_mode & 0077) || !parse(auth::read_regular(path, 8192), candidate) ||
        candidate.key_binding != binding(candidate, key)) return false;
    out = std::move(candidate);
    error.clear();
    return true;
}

/** Obtain the same protected random key already used by the local encrypted configuration. */
inline std::string local_key() {
    const auto path = std::string(auth::kStateDirectory) + "/config.key";
    struct stat info{};
    if (lstat(auth::kStateDirectory, &info) || !S_ISDIR(info.st_mode) || info.st_uid != 0 || (info.st_mode & 0077))
        return {};
    if (lstat(path.c_str(), &info) || !S_ISREG(info.st_mode) || info.st_uid != 0 || (info.st_mode & 0077))
        return {};
    return auth::read_regular(path, 32);
}

/** Load and verify the one active installation against its local config key. */
inline bool load(const std::string &module, Names &out, std::string &error) {
    std::string key = local_key();
    auth::WipeString wipe(key);
    return load_with_key(module, key, out, error);
}

/** Initialize under the install lock; explicit installs rotate names even when extraction reused the directory. */
inline bool ensure(const std::string &module, const std::string &key, std::string &error, bool new_install = false) {
    error = "install_names_invalid";
    if (geteuid() != 0 || key.size() != 32 || !directory_allowed(module)) return false;
    struct stat info{};
    Names names;
    if (!lstat((module + "/" + kFilename).c_str(), &info)) {
        if (!new_install) return load_with_key(module, key, names, error);
        if (!S_ISREG(info.st_mode) || info.st_uid != 0 || (info.st_mode & 0077)) return false;
    } else if (errno != ENOENT) return false;
    std::string entropy;
    for (size_t block = 0; block <= RoleCount; ++block) {
        std::string sample;
        if (!auth::random_bytes(16, sample)) { error = "install_names_random_failed"; return false; }
        entropy += sample;
    }
    if (!from_entropy(entropy, names)) { error = "install_names_random_failed"; return false; }
    names.key_binding = binding(names, key);
    if (!auth::atomic_write(module, kFilename, serialize(names))) {
        error = "install_names_write_failed";
        return false;
    }
    return load_with_key(module, key, names, error);
}

/** Cache a verified map in the root companion before it forks workers into application namespaces. */
inline const Names *current() {
    static Names names;
    static bool loaded = false;
    static std::once_flag once;
    std::call_once(once, [] { std::string error; loaded = load(kModule, names, error); });
    return loaded ? &names : nullptr;
}
/** Resolve only a verified installation device; invalid state never falls back to a fixed production path. */
inline std::string device_path(Role role) {
    const auto *names = current();
    return names ? names->device(role) : std::string();
}
} // namespace nativeprofile::install_names
