#pragma once
namespace nativeprofile::cache {
/** Preserve the installed v7 verifier as the independent data/error reference for parser reuse tests. */
inline bool verify_reference(const std::string &envelope, const std::string &key, const auth::Binding &binding,
                             Snapshot &snapshot, std::string &error) {
    snapshot = {}; error = "cache_invalid";
    if (envelope.size() > kEnvelopeLimit) return false;
    const auto wire = Json::parse(envelope, nullptr, false);
    if (!wire.is_object() || !wire.contains("installation") || !wire["installation"].is_string() ||
        !wire.contains("payload") || !valid_payload(wire["payload"])) return false;
    Json claims;
    if (!auth::signed_claims(wire["installation"].get<std::string>(), key, claims, error, kInstallLimit, 786432)) return false;
    error = "config_binding_mismatch";
    if (binding.device_hash.size() != 64 || !auth::string_claim(claims, "protocol", "nativeprofile.install.v1") ||
        !auth::string_claim(claims, "module", "native_profile") || !auth::string_claim(claims, "device_hash", binding.device_hash)) return false;
    snapshot.allow = true; snapshot.config = wire["payload"]["config"]; snapshot.cpu = wire["payload"]["cpu"];
    snapshot.revision = auth::sha256(wire["payload"].dump()); snapshot.envelope = envelope;
    error.clear(); return true;
}
}
