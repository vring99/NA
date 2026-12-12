#pragma once
#include "auth_protocol.hpp"

namespace nativeprofile::cache {
constexpr size_t kPayloadLimit = 393216;
constexpr size_t kInstallLimit = 1048576;
constexpr size_t kEnvelopeLimit = 2 * kInstallLimit;

/** Bind local edits to the live device and compiled build; the random key isolates installations. */
inline std::string associated_data(const auth::Binding &binding) {
    return "nativeprofile.cache.v2\n" + binding.device_hash + "\n" + binding.build;
}

/** Seal a bounded payload with standard XChaCha20-Poly1305 and a fresh 192-bit nonce. */
inline bool encrypt(const std::string &plain, const std::string &key, const std::string &nonce,
                    const std::string &context, std::string &sealed) {
    sealed.clear();
    if (plain.empty() || plain.size() > kPayloadLimit || key.size() != 32 || nonce.size() != 24) return false;
    sealed = "NPC1" + nonce + std::string(16 + plain.size(), '\0');
    crypto_aead_lock(reinterpret_cast<uint8_t *>(sealed.data() + 44),
        reinterpret_cast<uint8_t *>(sealed.data() + 28), reinterpret_cast<const uint8_t *>(key.data()),
        reinterpret_cast<const uint8_t *>(nonce.data()), reinterpret_cast<const uint8_t *>(context.data()), context.size(),
        reinterpret_cast<const uint8_t *>(plain.data()), plain.size());
    return true;
}

/** Authenticate the entire envelope before returning plaintext; corruption never yields partial config. */
inline bool decrypt(const std::string &sealed, const std::string &key, const std::string &context, std::string &plain) {
    plain.clear();
    if (sealed.size() <= 44 || sealed.size() > kPayloadLimit + 44 || sealed.compare(0, 4, "NPC1") || key.size() != 32) return false;
    plain.resize(sealed.size() - 44);
    if (crypto_aead_unlock(reinterpret_cast<uint8_t *>(plain.data()), reinterpret_cast<const uint8_t *>(sealed.data() + 28),
        reinterpret_cast<const uint8_t *>(key.data()), reinterpret_cast<const uint8_t *>(sealed.data() + 4),
        reinterpret_cast<const uint8_t *>(context.data()), context.size(),
        reinterpret_cast<const uint8_t *>(sealed.data() + 44), plain.size()) != 0) {
        crypto_wipe(plain.data(), plain.size()); plain.clear(); return false;
    }
    return true;
}
} // namespace nativeprofile::cache
