#include "cache_ipc.hpp"
#include "cache_store.hpp"
#include "initialization_session.hpp"
#include "worker-affinity.hpp"
#include <mutex>

namespace nativeprofile::cache {
/** Identify only verified data, using fresh device/build binding and the actual protected ciphertext/key bytes. */
struct StablePayloadKey {
    std::string device, build, state;
    /** Reject incomplete fingerprints rather than treating unknown state as a reusable generation. */
    bool valid() const { return device.size() == 64 && !build.empty() && state.size() == 64; }
    /** Compare data provenance without retaining a process, authorization result, or plaintext key. */
    bool operator==(const StablePayloadKey &other) const {
        return device == other.device && build == other.build && state == other.state;
    }
};

/** Bound transaction data to one generation; callers still authenticate and hold the cache lock for every request. */
class StablePayloadCache {
    StablePayloadKey key_;
    Json payload_;
    bool ready_ = false;
public:
    /** Discard data after failed verification, a write attempt, or an unstable request. */
    void clear() { ready_ = false; key_ = {}; payload_ = {}; }
    /** Build each wire response before the final fresh-state guard; failures publish neither data nor a response. */
    template<class Load, class Serialize, class Guard, class Wire>
    bool read(const StablePayloadKey &key, Load load, Serialize serialize, Guard guard,
              Json &payload, Wire &wire, std::string &error) {
        payload = {}; wire = {};
        if (!key.valid()) { clear(); error = "state_unavailable"; return false; }
        Json selected;
        if (ready_ && key_ == key) selected = payload_;
        else if (!load(selected)) { clear(); return false; }
        Wire candidate = serialize(selected);
        if (!guard(key.state)) { clear(); error = "state_changed"; return false; }
        key_ = key; payload_ = selected; ready_ = true;
        payload = std::move(selected); wire = std::move(candidate);
        error.clear(); return true;
    }
};

/** Memoize deterministic response bytes only; callers reread installation bytes and validate each locked request afresh. */
class StableResponseFrame {
    StablePayloadKey key_;
    std::string installation_, frame_;
    bool ready_ = false;
public:
    /** Discard pure encoding data together with a failed request, write, or verified-data invalidation. */
    void clear() { ready_ = false; key_ = {}; installation_.clear(); frame_.clear(); }
    /** Preserve the original JSON field order and escaping, using only an exact verified generation and fresh original bytes. */
    std::string encode(const StablePayloadKey &key, const std::string &installation, const Json &payload) {
        if (!key.valid()) { clear(); return {}; }
        if (ready_ && key_ == key && installation_ == installation) return frame_;
        const auto wire = Json{{"installation", installation}, {"payload", payload}}.dump();
        auto candidate = Json{{"ok", true}, {"envelope", wire}, {"state_revision", key.state}}.dump();
        key_ = key; installation_ = installation; frame_ = std::move(candidate); ready_ = true;
        return frame_;
    }
};

/** Reuse only deterministic companion-response encoding, keyed by complete freshly verified envelope and device bytes. */
class StableSnapshotFrame {
    std::string envelope_, device_, frame_;
public:
    /** Drop the retained encoding after incomplete inputs or explicit invalidation. */
    void clear() { envelope_.clear(); device_.clear(); frame_.clear(); }
    /** Preserve the companion's original response schema without retaining a PID, continuation or authorization result. */
    std::string encode(const std::string &envelope, const std::string &device) {
        if (envelope.empty() || device.size() != 64) { clear(); return {}; }
        if (envelope_ == envelope && device_ == device && !frame_.empty()) return frame_;
        auto candidate = Json{{"ok", true}, {"envelope", envelope}, {"device_hash", device}}.dump();
        envelope_ = envelope; device_ = device; frame_ = std::move(candidate);
        return frame_;
    }
};

/** Send already encoded JSON with the unchanged frame bound, size prefix and per-transfer deadlines. */
bool send_transaction_frame(int fd, std::string &text, int milliseconds) {
    if (text.empty() || text.size() > kEnvelopeLimit + 4096) return false;
    uint32_t size = static_cast<uint32_t>(text.size());
    return bytes(fd, &size, sizeof(size), true, milliseconds) &&
        bytes(fd, text.data(), size, true, milliseconds);
}

/** Encode a freshly authorized snapshot with bounded shared data reuse; send from an owned copy outside the encoding lock. */
bool send_snapshot_response(int fd, const std::string &envelope, const std::string &device, int milliseconds) {
    static std::mutex mutex;
    static StableSnapshotFrame encoded;
    std::string response;
    {
        std::lock_guard<std::mutex> guard(mutex);
        response = encoded.encode(envelope, device);
    }
    return send_transaction_frame(fd, response, milliseconds);
}

/** Rotate installation names, import a staged server envelope and retire obsolete identity state under the cache lock. */
int install(const std::string &module) {
    std::string key, error; auth::WipeString wipe(key); auth::Binding binding;
    if (!auth::initialize(module, error, true) || !auth::load_binding(auth::collect_identity(), binding, key, error)) return 3;
    Lock lock;
    if (lock.fd < 0) return 3;
    const auto staged = std::string(auth::kStateDirectory) + "/.install-config.enc";
    struct stat info{};
    if (lstat(staged.c_str(), &info)) {
        if (errno != ENOENT) return 3;
    } else if (!S_ISREG(info.st_mode) || info.st_uid != 0 || (info.st_mode & 0077) ||
        !import_payload(binding, auth::read_regular(staged, kInstallLimit), error)) return 3;
    if (!retire_legacy_state(error)) return 3;
    // A first install may not yet have a server envelope; a present configuration must remain readable.
    const auto original = std::string(auth::kStateDirectory) + "/config.enc";
    if (lstat(original.c_str(), &info)) return errno == ENOENT ? 0 : 3;
    return migrate_local_install(binding,key,error) ? 0 : 3;
}

/** Apply model-dependent CPU defaults from the signed server original on explicit installation only. */
int defaults(const std::string &module, bool model_enabled, bool cpu_enabled) {
    std::string key, error, source; auth::WipeString wipe(key); auth::Binding binding; Json payload;
    if (!auth::verify_manifest(module, error) || !auth::load_binding(auth::collect_identity(), binding, key, error)) return 3;
    Lock lock;
    if (lock.fd < 0 || !load_server_payload(binding, payload, source, error)) return 3;
    set_feature_choices(payload["config"], model_enabled, cpu_enabled);
    return store_payload(binding, key, payload, error) ? 0 : 3;
}

/** Serve authenticated settings; optional manual overrides affect snapshots without being persisted into built-ins. */
int run(const std::string &module, bool for_config) {
    if (geteuid() != 0 || access((module + "/remove").c_str(), F_OK) == 0) return 3;
    (void)apply_startup_worker_affinity();
    std::string error;
    if (!auth::verify_manifest(module, error)) return 3;
    (void)auth::prepare_immutable_manifest_files(module);
    sockaddr_un endpoint{}; const auto length = address(endpoint);
    const int server = socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0);
    if (server < 0) return 3;
    if (bind(server, reinterpret_cast<sockaddr *>(&endpoint), length) || listen(server, 16)) { close(server); return 0; }
    StablePayloadCache verified_payload;
    StableResponseFrame encoded_payload;
    while (access((module + "/remove").c_str(), F_OK) != 0) {
        pollfd ready{server, POLLIN, 0};
        if (poll(&ready, 1, 250) <= 0 || !(ready.revents & POLLIN)) continue;
        const int client = accept4(server, nullptr, nullptr, SOCK_CLOEXEC|SOCK_NONBLOCK);
        if (client < 0) continue;
        Json request, payload, response;
        std::string encoded_response;
        std::string key; auth::WipeString wipe(key); auth::Binding binding;
        if (!root_peer(client) || !receive_json(client, request, 200, 70000)) { close(client); continue; }
        const bool bound = auth::load_binding(auth::collect_identity(), binding, key, error);
        if (!bound || !auth::verify_manifest(module, error)) {
            verified_payload.clear();
            encoded_payload.clear();
            response = {{"ok", false}, {"code", error}};
        }
        else {
            Lock lock;
            const auto op = request.contains("operation") && request["operation"].is_string() ? request["operation"].get<std::string>() : "";
            const bool transaction = op == "get" && request.contains("transaction") &&
                request["transaction"].is_boolean() && request["transaction"].get<bool>();
            std::string state_before, state_after;
            bool accepted = lock.fd >= 0;
            if (accepted && request.contains("transaction") && !request["transaction"].is_boolean()) {
                accepted = false; error = "invalid_request";
            }
            if (accepted && (transaction || op == "save")) {
                // The state sampled before and after decryption belongs to this locked request only.
                accepted = initialization::capture_state(auth::kStateDirectory, state_before) &&
                    auth::load_binding(auth::collect_identity(), binding, key, error);
                if (!accepted) error = "state_unavailable";
            }
            std::string transaction_wire;
            if (accepted && transaction) {
                const StablePayloadKey generation{binding.device_hash, binding.build, state_before};
                accepted = verified_payload.read(generation,
                    [&](Json &value) { return load_payload(binding, key, value, error); },
                    [&](const Json &value) {
                        return encoded_payload.encode(generation,
                            auth::read_regular(std::string(auth::kStateDirectory) + "/config.enc", kInstallLimit), value);
                    },
                    [&](const std::string &before) {
                        return initialization::capture_state(auth::kStateDirectory, state_after) && state_after == before;
                    }, payload, transaction_wire, error);
                if (accepted && transaction_wire.empty()) { accepted = false; error = "state_unavailable"; }
            } else {
                verified_payload.clear();
                encoded_payload.clear();
                accepted = accepted && load_payload(binding, key, payload, error);
            }
            if (accepted && op == "save") {
                if (!request.contains("revision") || !request["revision"].is_string() || request["revision"] != auth::sha256(payload.dump())) {
                    accepted = false; error = "conflict";
                } else if (!request.contains("config") || !request["config"].is_object()) { accepted = false; error = "invalid_config"; }
                else {
                    payload["config"] = request["config"];
                    if (valid_document(payload["config"])) {
                        set_feature_choices(payload["config"], model_requested(payload["config"]),
                            payload["config"].value("cpu_enabled", true));
                        Json stored, manual;
                        accepted = load_stored_payload(binding, key, stored, error);
                        if (accepted && read_package_bindings(stored["config"]["profiles"], manual)) {
                            auto effective = stored;
                            if (merge_package_bindings(effective["config"], manual) && valid_payload(effective))
                                strip_package_binding_overlays(payload["config"], stored["config"], manual);
                        }
                    }
                    if (accepted && (!initialization::capture_state(auth::kStateDirectory, state_after) || state_after != state_before)) {
                        accepted = false; error = "conflict";
                    }
                    if (accepted) accepted = store_payload(binding, key, payload, error);
                    if (accepted) accepted = apply_package_bindings(payload, error);
                }
            } else if (accepted && op != "get") { accepted = false; error = "invalid_request"; }
            if (accepted) {
                if (transaction) encoded_response = std::move(transaction_wire);
                else {
                    const Json wire{{"installation", auth::read_regular(std::string(auth::kStateDirectory) + "/config.enc", kInstallLimit)}, {"payload", payload}};
                    response = {{"ok", true}, {"envelope", wire.dump()}};
                }
            } else {
                verified_payload.clear();
                encoded_payload.clear();
                response = {{"ok", false}, {"code", error.empty() ? "cache_locked" : error}};
            }
        }
        if (encoded_response.empty()) send_json(client, response, 500);
        else send_transaction_frame(client, encoded_response, 500);
        close(client);
    }
    close(server); return 0;
}
} // namespace nativeprofile::cache
