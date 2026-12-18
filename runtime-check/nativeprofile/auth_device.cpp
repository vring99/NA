#include "auth.hpp"
#include <sys/system_properties.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>
#include <sstream>
#include <algorithm>
extern "C" {
#include "mbedtls/md5.h"
}

namespace nativeprofile::auth {
/** Read proc/sysfs and trusted kernel mount metadata, including files whose reported size is zero. */
static std::string stream_file(const std::string &path, size_t limit = 65536) {
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return {};
    std::string bytes;
    char chunk[4096];
    while (bytes.size() <= limit) {
        auto count = read(fd, chunk, sizeof(chunk));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) { bytes.clear(); break; }
        if (!count) break;
        bytes.append(chunk, count);
    }
    close(fd);
    if (bytes.size() > limit) return {};
    while (!bytes.empty() && (bytes.back() == '\n' || bytes.back() == '\r')) bytes.pop_back();
    return bytes;
}

/** Read the ext4 persist UUID in the same spelling produced by blkid; other filesystems use none_. */
static std::string persist_uuid() {
    std::istringstream mounts(stream_file("/proc/mounts", 1024 * 1024));
    std::string source, destination, filesystem, options, trailing;
    while (mounts >> source >> destination >> filesystem >> options) {
        std::getline(mounts, trailing);
        if (destination != "/mnt/vendor/persist" || filesystem != "ext4" || source.rfind("/dev/block/", 0)) continue;
        int fd = open(source.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) break;
        unsigned char superblock[128]{};
        const auto count = pread(fd, superblock, sizeof(superblock), 1024);
        close(fd);
        if (count != sizeof(superblock) || superblock[56] != 0x53 || superblock[57] != 0xef) break;
        const auto value = hex(std::string(reinterpret_cast<char *>(superblock + 104), 16));
        return value.substr(0, 8) + "-" + value.substr(8, 4) + "-" + value.substr(12, 4) + "-" + value.substr(16, 4) + "-" + value.substr(20);
    }
    return "none";
}

/** Reproduce the existing persist-ID CPUID without creating or restoring an identity from copied files. */
Identity collect_identity() {
    Identity identity;
    const auto persist = stream_file("/mnt/vendor/persist/display/device_display.txt", 4096);
    if (persist.empty()) return identity;
    unsigned char digest[16]{};
    if (mbedtls_md5(reinterpret_cast<const unsigned char *>(persist.data()), persist.size(), digest)) return identity;
    identity.cpuid = persist_uuid() + "_" + hex(std::string(reinterpret_cast<char *>(digest), sizeof(digest)));
    identity.device_hash = device_hash(identity.cpuid);
    return identity;
}

/** Fill requested key/nonce bytes from kernel entropy; never accept partial output. */
bool random_bytes(size_t size, std::string &bytes) {
    if (!size || size > 128) return false;
    bytes.assign(size, '\0');
    size_t offset = 0;
    while (offset < size) {
        const auto count = syscall(SYS_getrandom, bytes.data() + offset, size - offset, 0);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { bytes.clear(); return false; }
        offset += static_cast<size_t>(count);
    }
    return true;
}
} // namespace nativeprofile::auth
