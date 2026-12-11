#pragma once
#include "cpu_data.hpp"
#include <sys/syscall.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>

namespace nativeprofile {
/** Seal CPU bytes after app specialization; the privileged worker labels them before use. */
inline int cpu_memory(const std::string &bytes) {
    if (!valid_cpu_data(bytes)) { errno=EINVAL; return -1; }
    const int fd=static_cast<int>(syscall(SYS_memfd_create,"nativeprofile-cpu",3U)); // CLOEXEC | ALLOW_SEALING
    if (fd<0) return -1;
    size_t offset=0;
    while (offset<bytes.size()) {
        const auto count=write(fd,bytes.data()+offset,bytes.size()-offset);
        if (count<0 && errno==EINTR) continue;
        if (count<=0) break;
        offset+=count;
    }
    // SEAL_SEAL | SEAL_SHRINK | SEAL_GROW | SEAL_WRITE. Content remains immutable even through a copied FD.
    if (offset!=bytes.size() || fcntl(fd,F_ADD_SEALS,15)) { const int error=errno; close(fd); errno=error; return -1; }
    return fd;
}
/** Verify received memory bytes and seals against the signed catalog before relabeling or redirecting. */
inline bool cpu_memory_matches(int fd,const std::string &bytes) {
    struct stat info{};
    const int seals=fd>=0?fcntl(fd,F_GET_SEALS):-1;
    if (fd<0 || fstat(fd,&info) || !S_ISREG(info.st_mode) || info.st_size!=static_cast<off_t>(bytes.size()) ||
        seals<0 || (seals&15)!=15) return false;
    std::string actual(bytes.size(),'\0'); size_t offset=0;
    while (offset<actual.size()) {
        const auto count=pread(fd,actual.data()+offset,actual.size()-offset,offset);
        if (count<0 && errno==EINTR) continue;
        if (count<=0) return false;
        offset+=count;
    }
    return actual==bytes;
}
} // namespace nativeprofile
