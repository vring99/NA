/** Preserve the installed signed-claims implementation as an independent differential reference. */
inline bool signed_claims_reference(const std::string &envelope, const std::string &public_key, Json &claims, std::string &error,
                                   size_t envelope_limit = 90000, size_t payload_limit = 65536) {
    error = "invalid_receipt";
    if (envelope.empty() || envelope.size() > envelope_limit || public_key.size() != 32) return false;
    const auto document = Json::parse(envelope, nullptr, false);
    if (!document.is_object() || !document.contains("payload") || !document["payload"].is_string() ||
        !document.contains("signature") || !document["signature"].is_string() ||
        (document.contains("ok") && (!document["ok"].is_boolean() || !document["ok"].get<bool>()))) return false;
    std::string payload, signature;
    if (!unbase64(document["payload"].get<std::string>(), payload, envelope_limit) || payload.size() > payload_limit ||
        !unbase64(document["signature"].get<std::string>(), signature) || signature.size() != 64) return false;
    static SignatureMemo signatures;
    if (!signatures.verify(payload, public_key, signature, [&] {
        return crypto_ed25519_check(reinterpret_cast<const uint8_t *>(signature.data()),
            reinterpret_cast<const uint8_t *>(public_key.data()), reinterpret_cast<const uint8_t *>(payload.data()), payload.size()) == 0;
    })) {
        error = "signature_invalid"; return false;
    }
    claims = Json::parse(payload, nullptr, false);
    if (!claims.is_object()) return false;
    error.clear(); return true;
}
