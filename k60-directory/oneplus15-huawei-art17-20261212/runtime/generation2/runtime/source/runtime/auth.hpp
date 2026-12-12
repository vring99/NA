#pragma once
#include "auth_protocol.hpp"

namespace nativeprofile::auth {
constexpr const char *kActiveModule = "/data/adb/modules/native_profile";
#ifndef NATIVEPROFILE_AUTH_STATE_DIRECTORY
#define NATIVEPROFILE_AUTH_STATE_DIRECTORY "/data/nativeprofile-state"
#endif
constexpr const char *kStateDirectory = NATIVEPROFILE_AUTH_STATE_DIRECTORY;
struct Identity { std::string cpuid, device_hash; };
struct Result { bool authorized = false; std::string code; };

/** Read an immutable bounded regular file; reject symlinks and unstable snapshots. */
std::string read_regular(const std::string &path, size_t limit = 65536);
/** Atomically commit bytes under a no-follow directory, with fixed mode and fsync. */
bool atomic_write(const std::string &directory, const std::string &name, const std::string &bytes, unsigned mode = 0600);
/** Sample the current original device identity; never trust a copied parameter file. */
Identity collect_identity();
/** Obtain cryptographic random bytes for salts, nonces and local keys. */
bool random_bytes(size_t size, std::string &bytes);
/** Return the compile-time public trust anchor and build/version record. */
std::string public_key();
/** Return the exact metadata bound to this compiled variant. */
std::string build_id();
/** Return the signed version file bytes, independent of module.prop. */
std::string version_record();
/** Verify the signed fixed-file manifest against this compiled build and current files. */
bool verify_manifest(const std::string &module, std::string &error);
/** Best-effort kernel immutability for fully verified programs; unsupported files retain full hashing. */
unsigned prepare_immutable_manifest_files(const std::string &module);
/** Bind the private local key to the freshly sampled device without a persisted identity. */
bool load_binding(const Identity &identity, Binding &binding, std::string &key, std::string &error);
/** Verify fixed programs and the SO-validated local config snapshot before any spoofing. */
Result check(const std::string &module, const std::string &config, bool with_config = true, bool allow_disabled = false);
/** Bootstrap private local state; new_install rotates names while preserving the encrypted configuration key. */
bool initialize(const std::string &module, std::string &error, bool new_install = false);
/** Apply only the two installation defaults while preserving all target/profile fields. */
bool install_defaults(const std::string &module, bool enabled, bool cpu_enabled, std::string &error);
} // namespace nativeprofile::auth
