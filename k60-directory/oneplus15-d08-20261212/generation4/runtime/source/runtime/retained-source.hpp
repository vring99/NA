#pragma once
#include "source-image.hpp"
#include <sys/xattr.h>

namespace source_probe {
/** Compare identity and material metadata without treating reader-induced atime updates as a source change. */
inline bool same_metadata(const struct stat &left, const struct stat &right) {
    return left.st_dev == right.st_dev && left.st_ino == right.st_ino && left.st_mode == right.st_mode &&
        left.st_uid == right.st_uid && left.st_gid == right.st_gid && left.st_size == right.st_size &&
        left.st_nlink == right.st_nlink && left.st_mtim.tv_sec == right.st_mtim.tv_sec &&
        left.st_mtim.tv_nsec == right.st_mtim.tv_nsec && left.st_ctim.tv_sec == right.st_ctim.tv_sec &&
        left.st_ctim.tv_nsec == right.st_ctim.tv_nsec;
}

/** Retain a read-only source descriptor; this build-local feasibility class never modifies source files. */
class RetainedSource {
    int fd_ = -1;
    struct stat metadata_{};
    std::string label_;
    Image image_;
public:
    RetainedSource() = default;
    RetainedSource(const RetainedSource &) = delete;
    RetainedSource &operator=(const RetainedSource &) = delete;
    /** Close the retained descriptor when its generation is discarded. */
    ~RetainedSource() { if (fd_ >= 0) close(fd_); }
    /** Open one named, non-symlink regular file and record its initial exact image and SELinux label. */
    bool load(int directory, const std::string &name) {
        if (fd_ >= 0 || name.empty() || name.find('/') != std::string::npos || name == "." || name == "..") return false;
        const int fd = openat(directory, name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NOATIME);
        if (fd < 0) return false;
        struct stat before{}, after{};
        char label[256];
        const auto label_size = fgetxattr(fd, "security.selinux", label, sizeof(label));
        Image candidate;
        const bool ok = label_size > 0 && !fstat(fd, &before) && capture_image(fd, candidate) &&
            !fstat(fd, &after) && same_metadata(before, after);
        if (!ok) { close(fd); return false; }
        fd_ = fd; metadata_ = before; image_ = std::move(candidate); label_.assign(label, label_size);
        return true;
    }
    /** Bracket a no-allocation exact byte/extent comparison with pathname identity, complete metadata and labels. */
    bool unchanged(int directory, const std::string &name) const {
        if (fd_ < 0 || name.empty() || name.find('/') != std::string::npos) return false;
        struct stat current{};
        char label[256];
        const auto label_size = fgetxattr(fd_, "security.selinux", label, sizeof(label));
        if (fstatat(directory, name.c_str(), &current, AT_SYMLINK_NOFOLLOW) || !same_metadata(metadata_, current) ||
            label_size <= 0 || static_cast<size_t>(label_size) != label_.size() ||
            memcmp(label, label_.data(), label_.size())) return false;
        if (!matches_image(fd_, image_)) return false;
        struct stat after{};
        const auto final_label_size = fgetxattr(fd_, "security.selinux", label, sizeof(label));
        return !fstatat(directory, name.c_str(), &after, AT_SYMLINK_NOFOLLOW) && same_metadata(metadata_, after) &&
            final_label_size > 0 && static_cast<size_t>(final_label_size) == label_.size() &&
            !memcmp(label, label_.data(), label_.size());
    }
    /** Expose the initial immutable image solely for the independent probe's equivalence check. */
    const Image &image() const { return image_; }
};
} // namespace source_probe
