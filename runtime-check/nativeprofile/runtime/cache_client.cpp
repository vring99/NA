#include "cache_ipc.hpp"
#include <fcntl.h>

namespace nativeprofile::cache {
/** Perform local IPC only; reads and saves never initiate HTTPS. */
bool call(const Json &request,Json &response,std::string &error,bool saving) {
    error="cache_unavailable";
    if (geteuid()!=0) { error="root_required"; return false; }
    sockaddr_un endpoint{}; const auto length=address(endpoint);
    const int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return false;
    const bool connected=connect(fd,reinterpret_cast<sockaddr *>(&endpoint),length)==0;
    bool ok=connected && root_peer(fd) && send_json(fd,request,200) && receive_json(fd,response,saving?3000:1000);
    close(fd);
    if (!ok) return false;
    if (!response.contains("ok") || !response["ok"].is_boolean() || !response["ok"].get<bool>()) {
        if (response.contains("code") && response["code"].is_string()) error=response["code"].get<std::string>();
        return false;
    }
    error.clear(); return true;
}

/** Verify every local snapshot with fresh guards; root worker threads reuse only exact parsed byte generations. */
bool get(const std::string &module,Snapshot &snapshot,std::string &error,bool allow_disabled,bool transaction) {
    snapshot={};
    if ((!allow_disabled && access((module+"/disable").c_str(),F_OK)==0) || access((module+"/remove").c_str(),F_OK)==0) { error="module_disabled"; return false; }
    if (!auth::verify_manifest(module,error)) return false;
    auth::Binding binding; std::string key; auth::WipeString wipe(key);
    if (!auth::load_binding(auth::collect_identity(),binding,key,error)) return false;
    Json response;
    Json request = {{"operation","get"}};
    if (transaction) request["transaction"] = true;
    if (!call(request,response,error) || !response.contains("envelope") || !response["envelope"].is_string()) return false;
    // App receivers use the uncached default verifier; this root-only path never retains an authorization verdict.
    static thread_local ParsedSnapshotCache parsed_cache;
    if (!verify(response["envelope"].get<std::string>(),auth::public_key(),binding,snapshot,error,&parsed_cache)) return false;
    if (!snapshot.allow) { error="unauthorized"; return false; }
    if (transaction) {
        if (!response.contains("state_revision") || !response["state_revision"].is_string() ||
            response["state_revision"].get<std::string>().size() != 64) { snapshot = {}; error = "state_unavailable"; return false; }
        snapshot.state_revision = response["state_revision"].get<std::string>();
    }
    return true;
}
} // namespace nativeprofile::cache
