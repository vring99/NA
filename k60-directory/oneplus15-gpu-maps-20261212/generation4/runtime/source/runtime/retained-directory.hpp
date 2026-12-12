#pragma once
#include "retained-source.hpp"
#include <dirent.h>
#include <map>
#include <memory>

namespace prepared_probe {
struct Source {
    struct stat metadata{};
    std::string label;
    std::shared_ptr<source_probe::RetainedSource> retained;
};

/** Retain an exact read-only source generation; this probe never caches authorization or process identity. */
class Directory {
    int fd_ = -1;
    std::string path_, label_;
    struct stat metadata_{};
    std::map<std::string, Source> files_;
    std::vector<std::string> selected_;
    /** Use explicit area names or enumerate through a fresh handle, preserving the retained directory offset. */
    bool names(std::vector<std::string> &result) const {
        if (!selected_.empty()) { result = selected_; return true; }
        result.clear();
        const int copy = openat(fd_, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW | O_NOATIME);
        if (copy < 0) return false;
        DIR *entries = fdopendir(copy);
        if (!entries) { close(copy); return false; }
        bool ok = true;
        for (;;) {
            errno = 0;
            const auto *entry = readdir(entries);
            if (!entry) { if (errno) ok = false; break; }
            const std::string name(entry->d_name);
            if (name == "." || name == "..") continue;
            if (name.empty() || name.size() > 255 || result.size() >= 2048) { ok = false; break; }
            result.push_back(name);
        }
        closedir(entries);
        std::sort(result.begin(), result.end());
        return ok && !result.empty();
    }
    /** Recheck both the selected pathname and retained directory label; replaced directories are misses. */
    bool identity() const {
        struct stat current{};
        char label[256];
        const auto size = fgetxattr(fd_, "security.selinux", label, sizeof(label));
        return fd_ >= 0 && !lstat(path_.c_str(), &current) && source_probe::same_metadata(metadata_, current) &&
            size > 0 && label_ == std::string(label, size);
    }
public:
    Directory() = default;
    Directory(const Directory &) = delete;
    Directory &operator=(const Directory &) = delete;
    /** Release every original read-only descriptor when a generation is discarded. */
    ~Directory() { if (fd_ >= 0) close(fd_); }
    /** Capture current sources; reuse only individually unchanged immutable records from the same directory path. */
    bool load(const std::string &path, const std::vector<std::string> &selected = {}, const Directory *previous = nullptr) {
        if (fd_ >= 0) return false;
        if (selected.size() > 2048) return false;
        for (const auto &name : selected)
            if (name.empty() || name.size() > 255 || name == "." || name == ".." || name.find('/') != std::string::npos) return false;
        selected_ = selected;
        std::sort(selected_.begin(), selected_.end());
        if (std::adjacent_find(selected_.begin(), selected_.end()) != selected_.end()) return false;
        path_ = path;
        fd_ = open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW | O_NOATIME);
        char label[256];
        const auto label_size = fd_ < 0 ? -1 : fgetxattr(fd_, "security.selinux", label, sizeof(label));
        if (fd_ < 0 || fstat(fd_, &metadata_) || label_size <= 0) return false;
        label_.assign(label, label_size);
        std::vector<std::string> entries;
        if (!names(entries)) return false;
        uint64_t logical_bytes = 0;
        for (const auto &name : entries) {
            Source item;
            const int file = openat(fd_, name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NOATIME);
            const auto size = file < 0 ? -1 : fgetxattr(file, "security.selinux", label, sizeof(label));
            const bool ok = file >= 0 && !fstat(file, &item.metadata) && S_ISREG(item.metadata.st_mode) &&
                item.metadata.st_size >= 0 && !(item.metadata.st_mode & 0222) && size > 0;
            if (file >= 0) close(file);
            if (!ok) return false;
            logical_bytes += item.metadata.st_size;
            if (logical_bytes > 256 * 1024 * 1024) return false;
            item.label.assign(label, size);
            if (previous && previous->path_ == path_) {
                const auto found = previous->files_.find(name);
                if (found != previous->files_.end() && source_probe::same_metadata(item.metadata, found->second.metadata) &&
                    item.label == found->second.label && found->second.retained->unchanged(fd_, name))
                    item.retained = found->second.retained;
            }
            if (!item.retained) {
                item.retained = std::make_shared<source_probe::RetainedSource>();
                if (!item.retained->load(fd_, name)) return false;
            }
            const int confirmed = openat(fd_, name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NOATIME);
            struct stat after{};
            const auto final_size = confirmed < 0 ? -1 : fgetxattr(confirmed, "security.selinux", label, sizeof(label));
            const bool same = confirmed >= 0 && !fstat(confirmed, &after) && source_probe::same_metadata(item.metadata, after) &&
                final_size > 0 && item.label == std::string(label, final_size);
            if (confirmed >= 0) close(confirmed);
            if (!same || !item.retained->unchanged(fd_, name)) return false;
            files_.emplace(name, std::move(item));
        }
        return unchanged();
    }
    /** Compare exact names, every source byte/extent and labels; serial is rechecked in addition to those checks. */
    bool unchanged(std::string *difference = nullptr) const {
        const auto changed = [&](const std::string &name) { if (difference) *difference = name; return false; };
        if (difference) difference->clear();
        if (fd_ < 0 || files_.empty() || !identity()) return changed("directory_identity");
        std::vector<std::string> entries;
        if (!names(entries) || entries.size() != files_.size()) return changed("directory_entries");
        size_t index = 0;
        for (const auto &[name, source] : files_)
            if (entries[index++] != name || !source.retained->unchanged(fd_, name)) return changed(name);
        const auto serial = files_.find("properties_serial");
        if (!identity()) return changed("directory_identity");
        return serial == files_.end() || serial->second.retained->unchanged(fd_, serial->first) || changed(serial->first);
    }
    /** Provide immutable source records to the separate generation builder. */
    const std::map<std::string, Source> &files() const { return files_; }
    /** Preserve the original directory's owner and permissions in the synthetic view. */
    const struct stat &metadata() const { return metadata_; }
    /** Preserve the original directory's exact SELinux label. */
    const std::string &label() const { return label_; }
};
} // namespace prepared_probe
