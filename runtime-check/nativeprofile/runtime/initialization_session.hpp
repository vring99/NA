#pragma once
#include "auth.hpp"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#include <chrono>

namespace nativeprofile::initialization {
struct Identity {
    int pid = 0, uid = 0;
    unsigned child_zygote = 0;
    uint64_t start = 0, config_hash = 0;
    std::string process;
};

/** Read protected regular state files; only an explicitly permitted manual binding file may be empty. */
inline bool append_file(int directory, const char *name, size_t limit, bool optional, std::string &material,
                        bool allow_empty = false) {
    const int fd = openat(directory, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        if (!optional || errno != ENOENT) return false;
        material += std::string(name) + "\nabsent\n";
        return true;
    }
    struct stat before{}, after{};
    std::string bytes; auth::WipeString wipe(bytes);
    bool ok = !fstat(fd, &before) && S_ISREG(before.st_mode) && before.st_uid == 0 &&
        !(before.st_mode & 0077) && before.st_size >= 0 && (before.st_size > 0 ||
            (allow_empty && std::string(name) == "packages.conf")) && static_cast<uint64_t>(before.st_size) <= limit;
    if (ok) {
        bytes.resize(static_cast<size_t>(before.st_size));
        size_t done = 0;
        while (done < bytes.size()) {
            const auto count = read(fd, bytes.data() + done, bytes.size() - done);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) break;
            done += static_cast<size_t>(count);
        }
        ok = done == bytes.size() && !fstat(fd, &after) && before.st_dev == after.st_dev &&
            before.st_ino == after.st_ino && before.st_mode == after.st_mode && before.st_uid == after.st_uid &&
            before.st_gid == after.st_gid && before.st_size == after.st_size &&
            before.st_mtim.tv_sec == after.st_mtim.tv_sec && before.st_mtim.tv_nsec == after.st_mtim.tv_nsec &&
            before.st_ctim.tv_sec == after.st_ctim.tv_sec && before.st_ctim.tv_nsec == after.st_ctim.tv_nsec;
        if (ok && std::string(name) == "config.key") ok = bytes.size() == 32;
        if (ok) material += std::string(name) + "\npresent\n" + std::to_string(bytes.size()) + "\n" + bytes + "\n";
    }
    close(fd);
    return ok;
}

/** Fingerprint encrypted settings and the manual application list; no key or plaintext is persisted. */
inline bool capture_state(const std::string &state, std::string &revision) {
    revision.clear();
    const int directory = open(state.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (directory < 0) return false;
    struct stat info{};
    std::string material; auth::WipeString wipe(material);
    const bool ok = !fstat(directory, &info) && S_ISDIR(info.st_mode) && info.st_uid == 0 &&
        !(info.st_mode & 0077) && append_file(directory, "config.enc", 1048576, false, material) &&
        append_file(directory, "config.key", 32, false, material) &&
        append_file(directory, "overrides.enc", 524288, true, material);
    // Invalid optional rules are ignored, while protected encrypted/key failures still reject the request.
    if (ok && !append_file(directory, "packages.conf", 65536, true, material, true))
        material += "packages.conf\nignored\n";
    close(directory);
    if (ok) revision = auth::sha256(material);
    return ok && revision.size() == 64;
}

/** Use a monotonic deadline so wall-clock adjustments cannot extend an issued continuation. */
inline uint64_t now_milliseconds() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

class Continuation {
    Identity identity_;
    std::string revision_;
    uint64_t issued_at_ = 0;
    bool issued_ = false, consumed_ = false;
public:
    /** Issue exactly once, after authenticating one configuration for this connection and live process. */
    bool begin(const Identity &identity, const std::string &revision, uint64_t now) {
        if (issued_ || identity.pid <= 0 || identity.uid < 10000 || identity.child_zygote > 1 || !identity.start ||
            identity.process.empty() || identity.process.size() > 255 || identity.process.find('\0') != std::string::npos ||
            revision.size() != 64) return false;
        identity_ = identity; revision_ = revision; issued_at_ = now; issued_ = true;
        return true;
    }
    /** Consume on every attempt; reject identity/state changes, expiry and reuse before performing any setup. */
    bool consume(const Identity &identity, const std::string &revision, uint64_t now) {
        if (!issued_ || consumed_) return false;
        consumed_ = true;
        return now >= issued_at_ && now - issued_at_ < 2000 && revision == revision_ &&
            identity.pid == identity_.pid && identity.uid == identity_.uid && identity.start == identity_.start &&
            identity.child_zygote == identity_.child_zygote && identity.config_hash == identity_.config_hash &&
            identity.process == identity_.process;
    }
};
} // namespace nativeprofile::initialization
