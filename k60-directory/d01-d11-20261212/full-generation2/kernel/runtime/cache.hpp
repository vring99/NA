#pragma once
#include "auth.hpp"
#include "profile.hpp"
#include "cpu_data.hpp"
#include "cache_crypto.hpp"

namespace nativeprofile::cache {
using auth::Json;
struct Snapshot { bool allow = false; Json config, cpu; std::string envelope, revision, state_revision; };

/** Bound configuration at 96 KiB and validate model, target and CPU fields before encryption or use. */
inline bool valid_payload(const Json &payload) {
    if (!payload.is_object() || payload.size() != 2 || !payload.contains("config") || !payload.contains("cpu") ||
        !nativeprofile::valid_document(payload["config"]) || payload["config"].dump().size() > 98304 ||
        !payload["cpu"].is_object() || payload["cpu"].size() > 64 || payload["cpu"].dump().size() > 262144) return false;
    for (auto entry = payload["cpu"].begin(); entry != payload["cpu"].end(); ++entry)
        if (!nativeprofile::identifier(entry.key()) || !entry->is_string() || !nativeprofile::valid_cpu_data(entry->get<std::string>())) return false;
    for (const auto &profile : payload["config"]["profiles"])
        if (profile.contains("cpu") && profile["cpu"] != "" && !payload["cpu"].contains(profile["cpu"].get<std::string>())) return false;
    return true;
}

/** Retain parsed data and its deterministic revision, without an authorization result or transaction state. */
struct ParsedSnapshotWire {
    Json wire;
    std::string revision;
};

/** Cache one exact byte sequence; root callers own an independent instance in each worker thread. */
class ParsedSnapshotCache {
    std::string envelope_;
    ParsedSnapshotWire parsed_;
    bool ready_ = false;
public:
    /** Forget parsed data after a changed generation or failed signature/device verification. */
    void clear() {
        ready_ = false;
        parsed_ = {};
        envelope_.clear();
    }
    /** Reuse only identical bounded input; decode canonical wrappers in spans and validate every new payload. */
    const ParsedSnapshotWire *read(const std::string &envelope) {
        if (ready_ && envelope_ == envelope) return &parsed_;
        clear();
        if (envelope.size() > kEnvelopeLimit) return nullptr;
        auto wire = json_wire::parse_snapshot(envelope);
        if (!wire.is_object() || !wire.contains("installation") || !wire["installation"].is_string() ||
            !wire.contains("payload") || !valid_payload(wire["payload"])) return nullptr;
        auto revision = auth::sha256(wire["payload"].dump());
        parsed_.wire = std::move(wire);
        parsed_.revision = std::move(revision);
        envelope_ = envelope;
        ready_ = true;
        return &parsed_;
    }
};

/** Verify the device-bound signature on every call; compact decoding and optional root-only reuse retain full payload validation. */
inline bool verify(const std::string &envelope, const std::string &key, const auth::Binding &binding,
                   Snapshot &snapshot, std::string &error, ParsedSnapshotCache *parsed_cache = nullptr) {
    snapshot = {}; error = "cache_invalid";
    if (envelope.size() > kEnvelopeLimit) {
        if (parsed_cache) parsed_cache->clear();
        return false;
    }
    Json uncached;
    const ParsedSnapshotWire *parsed = nullptr;
    if (parsed_cache) {
        parsed = parsed_cache->read(envelope);
        if (!parsed) return false;
    } else {
        uncached = json_wire::parse_snapshot(envelope);
        if (!uncached.is_object() || !uncached.contains("installation") || !uncached["installation"].is_string() ||
            !uncached.contains("payload") || !valid_payload(uncached["payload"])) return false;
    }
    const auto &wire = parsed ? parsed->wire : uncached;
    Json claims;
    if (!auth::signed_claims(wire["installation"].get<std::string>(), key, claims, error, kInstallLimit, 786432)) {
        if (parsed_cache) parsed_cache->clear();
        return false;
    }
    error = "config_binding_mismatch";
    if (binding.device_hash.size() != 64 || !auth::string_claim(claims, "protocol", "nativeprofile.install.v1") ||
        !auth::string_claim(claims, "module", "native_profile") || !auth::string_claim(claims, "device_hash", binding.device_hash)) {
        if (parsed_cache) parsed_cache->clear();
        return false;
    }
    snapshot.allow = true; snapshot.config = wire["payload"]["config"]; snapshot.cpu = wire["payload"]["cpu"];
    snapshot.revision = parsed ? parsed->revision : auth::sha256(wire["payload"].dump()); snapshot.envelope = envelope;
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
