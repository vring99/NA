#pragma once
#include "cache.hpp"
#include "install_config.hpp"
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>

namespace nativeprofile::cache {
constexpr size_t kCacheLimit = kPayloadLimit + 80;
/** Release the process-wide cache lock on all return paths. */
struct Lock {
    int fd = -1;
    /** Serialize installation and WebUI cache commits across processes. */
    Lock() { fd = open((std::string(auth::kStateDirectory) + "/cache.lock").c_str(), O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW, 0600);
        if (fd >= 0 && flock(fd, LOCK_EX | LOCK_NB)) { close(fd); fd = -1; } }
    /** Closing the descriptor also releases flock. */
    ~Lock() { if (fd >= 0) close(fd); }
    Lock(const Lock &) = delete;
    Lock &operator=(const Lock &) = delete;
};

/** Derive a cache key from the random install secret, per-write salt and freshly sampled CPUID binding. */
inline std::string cache_key(const std::string &key, const auth::Binding &binding, const std::string &salt) {
    std::string derived;
    if (key.size() != 32 || salt.size() != 32) return {};
    auth::unhex(auth::hmac_sha256(key, "nativeprofile.cache.key.v2\n" + auth::hex(salt) + "\n" + associated_data(binding)), derived);
    return derived;
}

/** Read the unmodified server envelope and verify its current-device binding on every load. */
inline bool load_server_payload(const auth::Binding &binding, Json &payload, std::string &source, std::string &error) {
    payload = {}; error = "cache_invalid";
    const auto path = std::string(auth::kStateDirectory) + "/config.enc";
    struct stat info{};
    if (lstat(path.c_str(), &info) || !S_ISREG(info.st_mode) || info.st_uid != 0 || (info.st_mode & 0077)) return false;
    source = auth::read_regular(path, kInstallLimit);
    std::string master = transport_key(); auth::WipeString wipe(master);
    return decode_install(source, binding.device_hash, auth::public_key(), master, payload, error);
}

/** Layer NPO2 local edits over the signed original, rejecting legacy or damaged records at runtime. */
inline bool load_payload(const auth::Binding &binding, const std::string &key, Json &payload, std::string &error) {
    std::string source;
    if (!load_server_payload(binding, payload, source, error)) return false;
    const auto path = std::string(auth::kStateDirectory) + "/overrides.enc";
    struct stat info{};
    if (lstat(path.c_str(), &info)) {
        if (errno == ENOENT) return true;
        error = "cache_invalid"; return false;
    }
    error = "cache_invalid";
    if (!S_ISREG(info.st_mode) || info.st_uid != 0 || (info.st_mode & 0077)) { error = "cache_invalid"; return false; }
    const auto record = auth::read_regular(path, kCacheLimit + 68);
    if (record.size() <= 148 || record.compare(0, 4, "NPO2")) { error = "cache_invalid"; return false; }
    // A new signed install invalidates old edits; interrupted installs therefore remain recoverable.
    if (record.substr(4, 64) != auth::sha256(source)) { error.clear(); return true; }
    const auto file = record.substr(68);
    if (file.size() <= 80 || file.compare(0, 4, "NPC2")) return false;
    const auto salt = file.substr(4, 32);
    std::string plain, derived = cache_key(key, binding, salt);
    auth::WipeString wipe(plain), wipe_key(derived);
    if (!decrypt(file.substr(36), derived, associated_data(binding) + "\n" + auth::sha256(source), plain)) return false;
    const auto config = Json::parse(plain, nullptr, false);
    payload["config"] = config;
    if (!valid_payload(payload)) { payload = {}; return false; }
    error.clear(); return true;
}

/** Commit NPO2 edits using the random local key, dynamic device binding and signed original. */
inline bool store_payload(const auth::Binding &binding, const std::string &key, const Json &payload, std::string &error) {
    error = "cache_write_failed";
    if (!valid_payload(payload)) { error = "invalid_config"; return false; }
    Json original; std::string source;
    if (!load_server_payload(binding, original, source, error) || original["cpu"] != payload["cpu"]) return false;
    std::string salt, nonce, sealed, plain = payload["config"].dump(), derived;
    auth::WipeString wipe(plain), wipe_key(derived);
    if (!auth::random_bytes(32, salt) || !auth::random_bytes(24, nonce)) return false;
    derived = cache_key(key, binding, salt);
    if (!encrypt(plain, derived, nonce, associated_data(binding) + "\n" + auth::sha256(source), sealed) ||
        !auth::atomic_write(auth::kStateDirectory, "overrides.enc", "NPO2" + auth::sha256(source) + "NPC2" + salt + sealed, 0600)) return false;
    error.clear(); return true;
}

/** Validate first, then atomically replace only the server-signed original; failures preserve the old config. */
inline bool import_payload(const auth::Binding &binding, const std::string &source, std::string &error) {
    Json payload; std::string master = transport_key(); auth::WipeString wipe(master);
    if (!decode_install(source, binding.device_hash, auth::public_key(), master, payload, error)) return false;
    if (!auth::atomic_write(auth::kStateDirectory, "config.enc", source, 0600)) { error = "cache_write_failed"; return false; }
    error.clear(); return true;
}

/** On explicit installation only, discard legacy edits and unlink the obsolete identity without reading it. */
inline bool retire_legacy_state(std::string &error) {
    error = "state_cleanup_failed";
    const int dir = open(auth::kStateDirectory, O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (dir < 0) return false;
    const auto record = auth::read_regular(std::string(auth::kStateDirectory) + "/overrides.enc", kCacheLimit + 68);
    bool ready = record.compare(0, 4, "NPO1") != 0 || !unlinkat(dir, "overrides.enc", 0);
    if (ready && unlinkat(dir, "identity.json", 0) && errno != ENOENT) ready = false;
    if (ready) ready = !fsync(dir);
    close(dir);
    if (ready) error.clear();
    return ready;
}
} // namespace nativeprofile::cache
