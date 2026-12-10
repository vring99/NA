#pragma once
#include <array>
#include <string>
#include <cstdint>
#include "json.hpp"
#include "compact_json.hpp"
#include "signature_memo.hpp"
extern "C" {
#include "mbedtls/sha256.h"
#include "mbedtls/md.h"
#include "monocypher-ed25519.h"
#include "monocypher.h"
}

namespace nativeprofile::auth {
using Json = nlohmann::ordered_json;
struct Binding { std::string device_hash, build; };

/** Encode bytes in lowercase hex for fixed-length digests and public identifiers. */
inline std::string hex(const std::string &bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    for (unsigned char ch : bytes) { result.push_back(digits[ch >> 4]); result.push_back(digits[ch & 15]); }
    return result;
}

/** Decode bounded lowercase hex; malformed input never becomes a shorter key. */
inline bool unhex(const std::string &text, std::string &bytes) {
    bytes.clear();
    if (text.empty() || text.size() % 2 || text.size() > 1024) return false;
    for (size_t offset = 0; offset < text.size(); offset += 2) {
        unsigned value = 0;
        for (size_t index = offset; index < offset + 2; ++index) {
            const char ch = text[index];
            if ((ch < '0' || ch > '9') && (ch < 'a' || ch > 'f')) return false;
            value = value * 16 + (ch <= '9' ? ch - '0' : ch - 'a' + 10);
        }
        bytes.push_back(static_cast<char>(value));
    }
    return true;
}

/** Hash exact UTF-8/file bytes with the standard SHA256 implementation. */
inline std::string sha256(const std::string &bytes) {
    unsigned char digest[32]{};
    if (mbedtls_sha256(reinterpret_cast<const unsigned char *>(bytes.data()), bytes.size(), digest, 0)) return {};
    return hex(std::string(reinterpret_cast<char *>(digest), sizeof(digest)));
}

/** Bind the persist digest used by existing none_ matching, independent of raw-block UUID permissions. */
inline std::string device_hash(const std::string &cpuid) {
    const auto separator = cpuid.find('_');
    if (separator == std::string::npos || cpuid.size() - separator - 1 != 32) return {};
    const auto prefix = cpuid.substr(0, separator);
    if (prefix != "none") {
        if (prefix.size() != 36) return {};
        for (size_t index = 0; index < prefix.size(); ++index) {
            if (index == 8 || index == 13 || index == 18 || index == 23) { if (prefix[index] != '-') return {}; }
            else if ((prefix[index] < '0' || prefix[index] > '9') && (prefix[index] < 'a' || prefix[index] > 'f')) return {};
        }
    }
    const auto suffix = cpuid.substr(separator + 1);
    std::string digest;
    if (!unhex(suffix, digest) || digest.size() != 16) return {};
    return sha256("nativeprofile.device.v1\npersist-md5:" + suffix);
}

/** Erase an install key on every exit path before its string storage is released. */
struct WipeString {
    std::string &bytes;
    /** Keep a reference without making another secret-bearing allocation. */
    explicit WipeString(std::string &value) : bytes(value) {}
    /** Use the crypto library's non-elidable memory clearing. */
    ~WipeString() { if (!bytes.empty()) crypto_wipe(bytes.data(), bytes.size()); }
    WipeString(const WipeString &) = delete;
    WipeString &operator=(const WipeString &) = delete;
};

/** Authenticate variable config records using the install-specific key and standard HMAC. */
inline std::string hmac_sha256(const std::string &key, const std::string &bytes) {
    unsigned char digest[32]{};
    const auto *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md || mbedtls_md_hmac(md, reinterpret_cast<const unsigned char *>(key.data()), key.size(),
        reinterpret_cast<const unsigned char *>(bytes.data()), bytes.size(), digest)) return {};
    return hex(std::string(reinterpret_cast<char *>(digest), sizeof(digest)));
}

/** Encode signed payload bytes without changing their JSON whitespace or field order. */
inline std::string base64(const std::string &bytes) {
    constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string result;
    for (size_t offset = 0; offset < bytes.size(); offset += 3) {
        uint32_t value = static_cast<unsigned char>(bytes[offset]) << 16;
        if (offset + 1 < bytes.size()) value |= static_cast<unsigned char>(bytes[offset + 1]) << 8;
        if (offset + 2 < bytes.size()) value |= static_cast<unsigned char>(bytes[offset + 2]);
        result.push_back(alphabet[value >> 18]); result.push_back(alphabet[(value >> 12) & 63]);
        result.push_back(offset + 1 < bytes.size() ? alphabet[(value >> 6) & 63] : '=');
        result.push_back(offset + 2 < bytes.size() ? alphabet[value & 63] : '=');
    }
    return result;
}

/** Decode canonical padded Base64 with one bounded output reservation and unchanged trailing-bit checks. */
inline bool unbase64(const std::string &text, std::string &bytes, size_t limit = 90000) {
    bytes.clear();
    if (text.empty() || text.size() % 4 || text.size() > limit) return false;
    bytes.reserve(text.size() / 4 * 3);
    for (size_t offset = 0; offset < text.size(); offset += 4) {
        unsigned value = 0, padding = 0;
        for (size_t index = 0; index < 4; ++index) {
            const char ch = text[offset + index];
            if (ch == '=') {
                if (index < 2 || offset + 4 != text.size()) return false;
                ++padding; value <<= 6;
            } else {
                const unsigned digit = ch >= 'A' && ch <= 'Z' ? ch - 'A' :
                    ch >= 'a' && ch <= 'z' ? ch - 'a' + 26 :
                    ch >= '0' && ch <= '9' ? ch - '0' + 52 : ch == '+' ? 62 : ch == '/' ? 63 : 64;
                if (padding || digit == 64) return false;
                value = (value << 6) | digit;
            }
        }
        if (padding > 2 || (padding == 2 && (value & 0xffff)) || (padding == 1 && (value & 0xff))) return false;
        bytes.push_back(value >> 16);
        if (padding < 2) bytes.push_back(value >> 8);
        if (!padding) bytes.push_back(value);
    }
    return true;
}

/** Retain decoded bytes and independent parsed JSON only; no key, device binding or authorization result is retained. */
struct DecodedSignedReceipt {
    std::string envelope, payload, signature;
    Json claims;
    bool claims_parsed = false;
};

/** Keep two bounded pure-data generations without thread-local destructors extending a module's unload lifetime. */
class SignedReceiptDataCache {
    std::array<DecodedSignedReceipt, 2> entries_{};
    size_t next_ = 0;
    std::mutex mutex_;
public:
    static constexpr size_t envelope_limit = 1048576;
    /** Contention, inherited fork locks and oversized inputs use independent data; cached references stay guarded through use. */
    template<class Decode, class Use>
    bool with(const std::string &envelope, Decode decode, Use use) {
        std::unique_lock<std::mutex> guard(mutex_, std::try_to_lock);
        if (!guard.owns_lock() || envelope.empty() || envelope.size() > envelope_limit) {
            DecodedSignedReceipt uncached;
            return decode(uncached) && use(uncached);
        }
        for (auto &entry : entries_) if (entry.envelope == envelope) return use(entry);
        DecodedSignedReceipt candidate;
        if (!decode(candidate)) return false;
        candidate.envelope = envelope;
        auto &entry = entries_[next_];
        entry = std::move(candidate);
        next_ = (next_ + 1) % entries_.size();
        return use(entry);
    }
};

/** Reuse pure decoded data; check current limits and the exact signature/key on every call before returning a JSON copy. */
inline bool signed_claims(const std::string &envelope, const std::string &public_key, Json &claims, std::string &error,
                          size_t envelope_limit = 90000, size_t payload_limit = 65536) {
    error = "invalid_receipt";
    if (envelope.empty() || envelope.size() > envelope_limit || public_key.size() != 32) return false;
    /** Decode the unchanged wire schema in spans; fallback and signature/authorization boundaries remain independent. */
    const auto decode = [&](DecodedSignedReceipt &value) {
        const auto document = json_wire::parse(envelope);
        if (!document.is_object() || !document.contains("payload") || !document["payload"].is_string() ||
            !document.contains("signature") || !document["signature"].is_string() ||
            (document.contains("ok") && (!document["ok"].is_boolean() || !document["ok"].get<bool>()))) return false;
        return unbase64(document["payload"].get<std::string>(), value.payload, envelope_limit) &&
            unbase64(document["signature"].get<std::string>(), value.signature) && value.signature.size() == 64;
    };
    static SignedReceiptDataCache decoded_cache;
    static SignatureMemo signatures;
    /** Preserve rejection order and fresh signature/key checks while returning an independently owned claims value. */
    return decoded_cache.with(envelope, decode, [&](DecodedSignedReceipt &decoded) {
        if (decoded.payload.size() > payload_limit) return false;
        const auto &payload = decoded.payload;
        const auto &signature = decoded.signature;
        if (!signatures.verify(payload, public_key, signature, [&] {
            return crypto_ed25519_check(reinterpret_cast<const uint8_t *>(signature.data()),
                reinterpret_cast<const uint8_t *>(public_key.data()), reinterpret_cast<const uint8_t *>(payload.data()), payload.size()) == 0;
        })) {
            error = "signature_invalid"; return false;
        }
        if (!decoded.claims_parsed) {
            decoded.claims = json_wire::parse(payload);
            decoded.claims_parsed = true;
        }
        claims = decoded.claims;
        if (!claims.is_object()) return false;
        error.clear(); return true;
    });
}

/** Require a typed string claim equal to the expected device/build/boot value. */
inline bool string_claim(const Json &claims, const char *key, const std::string &expected) {
    return claims.contains(key) && claims[key].is_string() && claims[key].get<std::string>() == expected;
}

} // namespace nativeprofile::auth
