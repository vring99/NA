#pragma once
#include <linux/fsverity.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#include <map>
#include <mutex>
#include <string>

namespace nativeprofile::integrity {
/** Read the SHA256 fs-verity content measurement from this exact open descriptor. */
inline std::string immutable_digest(int fd) {
    alignas(8) unsigned char storage[sizeof(fsverity_digest)+64]{};
    auto *value=reinterpret_cast<fsverity_digest *>(storage);
    value->digest_size=64;
    if (ioctl(fd,FS_IOC_MEASURE_VERITY,value) || value->digest_algorithm!=FS_VERITY_HASH_ALG_SHA256 || value->digest_size!=32) return {};
    return std::string(reinterpret_cast<const char *>(value->digest),value->digest_size);
}

/** Enable immutable file contents only on an already verified read-only descriptor; failure is a fallback. */
inline bool enable_immutable(int fd) {
    if (!immutable_digest(fd).empty()) return true;
    fsverity_enable_arg argument{};
    argument.version=1;
    argument.hash_algorithm=FS_VERITY_HASH_ALG_SHA256;
    argument.block_size=4096;
    return ioctl(fd,FS_IOC_ENABLE_VERITY,&argument)==0;
}

/** Memoize only fully hashed kernel-immutable contents; this stores no authorization or device decision. */
class FileVerifier {
    std::mutex mutex_;
    std::map<std::string,std::string> proofs_;
public:
    /** Validate every current descriptor; mutable or unsupported files always use complete stable-file hashing. */
    template<class Hash> bool verify(int fd,const std::string &expected,Hash hash) {
        if (expected.size()!=64) return false;
        struct stat before{},after{};
        if (fstat(fd,&before) || !S_ISREG(before.st_mode) || before.st_size<=0 || before.st_size>16*1024*1024) return false;
        const auto measurement=immutable_digest(fd);
        if (!measurement.empty()) {
            std::lock_guard<std::mutex> guard(mutex_);
            const auto found=proofs_.find(measurement);
            if (found!=proofs_.end() && found->second==expected) return true;
        }
        std::string bytes(static_cast<size_t>(before.st_size),'\0');
        size_t done=0;
        while (done<bytes.size()) {
            const auto count=pread(fd,bytes.data()+done,bytes.size()-done,done);
            if (count<0 && errno==EINTR) continue;
            if (count<=0) return false;
            done+=static_cast<size_t>(count);
        }
        if (fstat(fd,&after) || before.st_size!=after.st_size ||
            before.st_mtim.tv_sec!=after.st_mtim.tv_sec || before.st_mtim.tv_nsec!=after.st_mtim.tv_nsec || hash(bytes)!=expected) return false;
        if (!measurement.empty() && immutable_digest(fd)==measurement) {
            std::lock_guard<std::mutex> guard(mutex_);
            if (proofs_.size()>=64) proofs_.clear();
            proofs_[measurement]=expected;
        }
        return true;
    }
};
}
