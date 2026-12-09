#include "cache_ipc.hpp"
#include "cache_store.hpp"
#include "initialization_session.hpp"
#include "worker-affinity.hpp"

namespace nativeprofile::cache {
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

/** Own local configuration and root-only IPC; prefer capacity only on this service thread before fresh verification. */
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
    while (access((module + "/remove").c_str(), F_OK) != 0) {
        pollfd ready{server, POLLIN, 0};
        if (poll(&ready, 1, 250) <= 0 || !(ready.revents & POLLIN)) continue;
        const int client = accept4(server, nullptr, nullptr, SOCK_CLOEXEC|SOCK_NONBLOCK);
        if (client < 0) continue;
        Json request, payload, response;
        std::string key; auth::WipeString wipe(key); auth::Binding binding;
        if (!root_peer(client) || !receive_json(client, request, 200, 70000)) { close(client); continue; }
        const bool bound = auth::load_binding(auth::collect_identity(), binding, key, error);
        if (!bound || !auth::verify_manifest(module, error)) response = {{"ok", false}, {"code", error}};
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
            if (accepted && transaction) {
                // The state sampled before and after decryption belongs to this locked request only.
                accepted = initialization::capture_state(auth::kStateDirectory, state_before) &&
                    auth::load_binding(auth::collect_identity(), binding, key, error);
                if (!accepted) error = "state_unavailable";
            }
            accepted = accepted && load_payload(binding, key, payload, error);
            if (accepted && op == "save") {
                if (!request.contains("revision") || !request["revision"].is_string() || request["revision"] != auth::sha256(payload.dump())) {
                    accepted = false; error = "conflict";
                } else if (!request.contains("config")) { accepted = false; error = "invalid_config"; }
                else {
                    payload["config"] = request["config"];
                    if (valid_document(payload["config"]))
                        set_feature_choices(payload["config"], model_requested(payload["config"]),
                            payload["config"].value("cpu_enabled", true));
                    accepted = store_payload(binding, key, payload, error);
                }
            } else if (accepted && op != "get") { accepted = false; error = "invalid_request"; }
            if (accepted) {
                const Json wire = {{"installation", auth::read_regular(std::string(auth::kStateDirectory) + "/config.enc", kInstallLimit)}, {"payload", payload}};
                if (transaction && (!initialization::capture_state(auth::kStateDirectory, state_after) || state_after != state_before))
                    response = {{"ok", false}, {"code", "state_changed"}};
                else {
                    response = {{"ok", true}, {"envelope", wire.dump()}};
                    if (transaction) response["state_revision"] = state_after;
                }
            } else response = {{"ok", false}, {"code", error.empty() ? "cache_locked" : error}};
        }
        send_json(client, response, 500); close(client);
    }
    close(server); return 0;
}
} // namespace nativeprofile::cache
