#pragma once
namespace nativeprofile::cache {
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
}
