#pragma once
#include "cache.hpp"
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <poll.h>
#include <cerrno>
#include <cstring>
#include <chrono>

namespace nativeprofile::cache {
/** Name one abstract socket per compiled build; nothing is created in the filesystem. */
inline socklen_t address(sockaddr_un &value) {
    value={}; value.sun_family=AF_UNIX;
    const auto name="nativeprofile.cache."+auth::sha256(auth::build_id()).substr(0,24);
    memcpy(value.sun_path+1,name.data(),name.size());
    return offsetof(sockaddr_un,sun_path)+1+name.size();
}
/** Reject non-root peers on both sides; untrusted application UIDs cannot read or save configuration. */
inline bool root_peer(int fd) {
    struct ucred credential{}; socklen_t size=sizeof(credential);
    return getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&credential,&size)==0 && size==sizeof(credential) && credential.uid==0;
}
/** Transfer an entire frame under a total deadline, without SIGPIPE or per-chunk timeout extension. */
inline bool bytes(int fd, void *data, size_t size, bool writing, int milliseconds) {
    auto *buffer=static_cast<char *>(data);
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(milliseconds);
    while (size) {
        const auto left=std::chrono::duration_cast<std::chrono::milliseconds>(deadline-std::chrono::steady_clock::now()).count();
        if (left<=0) return false;
        pollfd wait{fd,static_cast<short>(writing?POLLOUT:POLLIN),0};
        const auto polled=poll(&wait,1,static_cast<int>(left));
        if (polled<0 && errno==EINTR) continue;
        if (polled<=0) return false;
        const auto count=writing?send(fd,buffer,size,MSG_NOSIGNAL|MSG_DONTWAIT):recv(fd,buffer,size,MSG_DONTWAIT);
        if (count<0 && (errno==EINTR || errno==EAGAIN)) continue;
        if (count<=0) return false;
        buffer+=count; size-=count;
    }
    return true;
}
/** Prefix UTF-8 JSON with a fixed-width size; reject oversized frames before allocating. */
inline bool send_json(int fd,const Json &document,int milliseconds) {
    auto text=document.dump(); uint32_t size=text.size();
    if (!size || size>kEnvelopeLimit+4096) return false;
    return bytes(fd,&size,sizeof(size),true,milliseconds) && bytes(fd,text.data(),size,true,milliseconds);
}
/** Read one size-bounded JSON frame without following filesystem paths or evaluating text. */
inline bool receive_json(int fd,Json &document,int milliseconds,size_t limit=kEnvelopeLimit+4096) {
    uint32_t size=0;
    if (!bytes(fd,&size,sizeof(size),false,milliseconds) || !size || size>limit) return false;
    std::string text(size,'\0');
    if (!bytes(fd,text.data(),size,false,milliseconds)) return false;
    document=Json::parse(text,nullptr,false); return document.is_object();
}
} // namespace nativeprofile::cache
