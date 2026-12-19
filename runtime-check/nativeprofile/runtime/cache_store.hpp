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
constexpr size_t kLocalRecordLimit = kCacheLimit + 133;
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

/** Keep the historical encryption build inside the authenticated record so upgrades can retain local edits. */
inline bool local_build(const std::string &build) {
    if (build.empty() || build.size() > 64) return false;
    for (unsigned char c : build)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_')) return false;
    return true;
}

/** Decode NPO2 with its caller-supplied legacy build, or NPO3 with an AEAD-bound build header. */
inline bool decode_local(const std::string &record, const std::string &source_hash,
        const auth::Binding &binding, const std::string &key, std::string &plain, bool &superseded) {
    plain.clear(); superseded = false;
    auth::Binding origin = binding; size_t hash_offset = 4;
    if (record.size() > 5 && !record.compare(0,4,"NPO3")) {
        size_t length = static_cast<unsigned char>(record[4]);
        if (!length || length > 64 || record.size() <= 5 + length + 144) return false;
        origin.build = record.substr(5,length);
        if (!local_build(origin.build)) return false;
        hash_offset = 5 + length;
    } else if (record.size() <= 148 || record.compare(0,4,"NPO2")) return false;
    if (record.size() > kLocalRecordLimit || source_hash.size() != 64) return false;
    if (record.substr(hash_offset,64) != source_hash) { superseded = true; return true; }
    const auto file = record.substr(hash_offset + 64);
    if (file.size() <= 80 || file.compare(0,4,"NPC2")) return false;
    std::string derived = cache_key(key,origin,file.substr(4,32)); auth::WipeString wipe(derived);
    return decrypt(file.substr(36),derived,associated_data(origin) + "\n" + source_hash,plain);
}

/** Preserve the existing device/install binding while recording the build used to seal new edits. */
inline bool encode_local(const std::string &plain, const std::string &source_hash,
        const auth::Binding &binding, const std::string &key, const std::string &salt,
        const std::string &nonce, std::string &record) {
    record.clear();
    if (!local_build(binding.build) || source_hash.size() != 64) return false;
    std::string derived = cache_key(key,binding,salt), sealed; auth::WipeString wipe(derived);
    if (!encrypt(plain,derived,nonce,associated_data(binding) + "\n" + source_hash,sealed)) return false;
    record = "NPO3" + std::string(1,static_cast<char>(binding.build.size())) + binding.build + source_hash + "NPC2" + salt + sealed;
    return true;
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

/** Read optional root-owned private supplementary rules without creating or modifying their file. */
inline bool read_package_bindings(const Json &profiles, Json &targets) {
    targets = Json::array();
    const auto path = std::string(auth::kStateDirectory) + "/" + kPackageBindingsFile;
    struct stat info{};
    if (lstat(path.c_str(), &info)) return errno == ENOENT;
    if (!S_ISREG(info.st_mode) || info.st_uid != 0 || (info.st_mode & 0077) ||
        info.st_size < 0 || static_cast<uint64_t>(info.st_size) > kPackageBindingsLimit) {
        return false;
    }
    const auto text = auth::read_regular(path, kPackageBindingsLimit);
    return !(text.empty() && info.st_size > 0) && parse_package_bindings(text, profiles, targets);
}

/** Overlay valid supplementary profiles; missing, invalid or oversized supplements never disable built-in rules. */
inline bool apply_package_bindings(Json &payload, std::string &error) {
    error.clear();
    Json manual;
    if (!read_package_bindings(payload["config"]["profiles"], manual) || manual.empty()) return true;
    auto original = payload["config"]["targets"];
    if (!merge_package_bindings(payload["config"], manual) || !valid_payload(payload))
        payload["config"]["targets"] = std::move(original);
    return true;
}

/** Read the authenticated built-in settings without folding supplementary file rules into storage. */
inline bool load_stored_payload(const auth::Binding &binding, const std::string &key, Json &payload, std::string &error) {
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
    const auto record = auth::read_regular(path, kLocalRecordLimit);
    std::string plain; auth::WipeString wipe(plain); bool superseded = false;
    if (!decode_local(record,auth::sha256(source),binding,key,plain,superseded)) return false;
    if (superseded) { error.clear(); return true; }
    const auto config = Json::parse(plain, nullptr, false);
    payload["config"] = config;
    if (!valid_payload(payload)) { payload = {}; return false; }
    error.clear(); return true;
}

/** Authenticate built-in settings and then add valid optional manual rules for the returned snapshot only. */
inline bool load_payload(const auth::Binding &binding, const std::string &key, Json &payload, std::string &error) {
    return load_stored_payload(binding, key, payload, error) && apply_package_bindings(payload, error);
}

/** Commit NPO3 edits using the random local key, dynamic device binding and signed original. */
inline bool store_payload(const auth::Binding &binding, const std::string &key, const Json &payload, std::string &error) {
    error = "cache_write_failed";
    if (!valid_payload(payload)) { error = "invalid_config"; return false; }
    Json original; std::string source;
    if (!load_server_payload(binding, original, source, error) || original["cpu"] != payload["cpu"]) return false;
    std::string salt, nonce, record, plain = payload["config"].dump();
    auth::WipeString wipe(plain);
    if (!auth::random_bytes(32, salt) || !auth::random_bytes(24, nonce)) return false;
    if (!encode_local(plain,auth::sha256(source),binding,key,salt,nonce,record) ||
        !auth::atomic_write(auth::kStateDirectory, "overrides.enc", record, 0600)) return false;
    error.clear(); return true;
}

/** During explicit upgrade, recover NPO2 using only the installed package's signed build identity. */
inline bool migrate_local_install(const auth::Binding &binding, const std::string &key, std::string &error) {
    Json payload;
    if (load_stored_payload(binding,key,payload,error)) return true;
    const auto record = auth::read_regular(std::string(auth::kStateDirectory) + "/overrides.enc",kLocalRecordLimit);
    if (record.compare(0,4,"NPO2")) return false;
    Json previous;
    if (!auth::signed_claims(auth::read_regular("/data/adb/modules/native_profile/.manifest.json",90000),
            auth::public_key(),previous,error)) return false;
    error = "upgrade_config_migration_failed";
    if (!auth::string_claim(previous,"protocol","nativeprofile.manifest.v1") ||
        !auth::string_claim(previous,"module","native_profile") || !previous.contains("build") ||
        !previous["build"].is_string() || !local_build(previous["build"].get<std::string>())) return false;
    auth::Binding origin = binding; origin.build = previous["build"].get<std::string>();
    if (origin.build == binding.build || !load_stored_payload(origin,key,payload,error)) return false;
    return store_payload(binding,key,payload,error);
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
    const auto record = auth::read_regular(std::string(auth::kStateDirectory) + "/overrides.enc", kLocalRecordLimit);
    bool ready = record.compare(0, 4, "NPO1") != 0 || !unlinkat(dir, "overrides.enc", 0);
    if (ready && unlinkat(dir, "identity.json", 0) && errno != ENOENT) ready = false;
    if (ready) ready = !fsync(dir);
    close(dir);
    if (ready) error.clear();
    return ready;
}
} // namespace nativeprofile::cache
