#pragma once
#include "cache.hpp"
#include "config_key.hpp"
#include "obfuscated_string.hpp"

namespace nativeprofile::cache {
/** Decode only the transport encryption key; the server signing private key is never available here. */
inline std::string transport_key() {
    static constexpr EncodedLiteral encoded{NATIVEPROFILE_CONFIG_KEY};
    std::string key;
    auth::unhex(encoded.decode(), key);
    return key;
}

/** Verify the server signature before decryption and compare both bindings to freshly collected CPUID. */
inline bool decode_install(const std::string &envelope, const std::string &device, const std::string &public_key,
                           const std::string &master, Json &payload, std::string &error) {
    payload = {};
    Json claims;
    if (!auth::signed_claims(envelope, public_key, claims, error, kInstallLimit, 786432)) return false;
    error = "config_binding_mismatch";
    if (device.size() != 64 || master.size() != 32 || !auth::string_claim(claims, "protocol", "nativeprofile.install.v1") ||
        !auth::string_claim(claims, "module", "native_profile") || !auth::string_claim(claims, "device_hash", device) ||
        !claims.contains("salt") || !claims["salt"].is_string() || !claims.contains("sealed") || !claims["sealed"].is_string()) return false;
    std::string salt, sealed, derived, plain;
    auth::WipeString wipe(plain), wipe_key(derived);
    if (!auth::unhex(claims["salt"].get<std::string>(), salt) || salt.size() != 32 ||
        !auth::unbase64(claims["sealed"].get<std::string>(), sealed, kInstallLimit)) return false;
    auth::unhex(auth::hmac_sha256(master, "nativeprofile.install.key.v1\n" + device + "\n" + auth::hex(salt)), derived);
    if (!decrypt(sealed, derived, "nativeprofile.install.v1\nnative_profile\n" + device, plain)) { error = "config_decrypt_failed"; return false; }
    const auto inner = Json::parse(plain, nullptr, false);
    if (!inner.is_object() || !auth::string_claim(inner, "device_hash", device) || !inner.contains("payload") || !valid_payload(inner["payload"])) return false;
    payload = inner["payload"]; error.clear(); return true;
}
} // namespace nativeprofile::cache
