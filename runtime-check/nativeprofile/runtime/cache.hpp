#pragma once
#include "auth.hpp"
#include "profile.hpp"
#include "cpu_data.hpp"
#include "cache_crypto.hpp"

namespace nativeprofile::cache {
using auth::Json;
struct Snapshot { bool allow = false; Json config, cpu; std::string envelope, revision, state_revision; };

/** Validate model, target and CPU fields together before encryption or use. */
inline bool valid_payload(const Json &payload) {
    if (!payload.is_object() || payload.size() != 2 || !payload.contains("config") || !payload.contains("cpu") ||
        !nativeprofile::valid_document(payload["config"]) || payload["config"].dump().size() > 65536 ||
        !payload["cpu"].is_object() || payload["cpu"].size() > 64 || payload["cpu"].dump().size() > 262144) return false;
    for (auto entry = payload["cpu"].begin(); entry != payload["cpu"].end(); ++entry)
        if (!nativeprofile::identifier(entry.key()) || !entry->is_string() || !nativeprofile::valid_cpu_data(entry->get<std::string>())) return false;
    for (const auto &profile : payload["config"]["profiles"])
        if (profile.contains("cpu") && profile["cpu"] != "" && !payload["cpu"].contains(profile["cpu"].get<std::string>())) return false;
    return true;
}

/** Verify the device-bound install signature on SO-validated snapshots received through trusted root IPC. */
inline bool verify(const std::string &envelope, const std::string &key, const auth::Binding &binding,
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

/** Send one bounded root-only request; configuration operations never use the network. */
bool call(const Json &request, Json &response, std::string &error, bool saving = false);
/** Send freshly verified snapshot bytes using the unchanged companion JSON schema and transport bounds. */
bool send_snapshot_response(int fd, const std::string &envelope, const std::string &device, int milliseconds);
/** Verify local configuration and program integrity; transaction reads also bind the exact locked ciphertext state. */
bool get(const std::string &module, Snapshot &snapshot, std::string &error, bool allow_disabled = false, bool transaction = false);
/** Run the local SO cache owner without network access or per-boot authorization. */
int run(const std::string &module, bool for_config);
/** Prepare private state and import a staged server-signed configuration during installation. */
int install(const std::string &module);
/** Change installer switches in the encrypted cache without a cloud request. */
int defaults(const std::string &module, bool enabled, bool cpu_enabled);
} // namespace nativeprofile::cache
