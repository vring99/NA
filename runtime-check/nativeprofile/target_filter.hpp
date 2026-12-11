#pragma once
#include "profile.hpp"
#include <array>
#include <mutex>
#include <sys/stat.h>
#include <cerrno>

namespace nativeprofile {
struct TargetStamp {
    bool valid = false;
    std::vector<std::array<uint64_t, 10>> files;
    /** Compare all routing inputs without treating an unreadable state as reusable. */
    bool operator==(const TargetStamp &other) const { return valid && other.valid && files == other.files; }
};

/** Capture the config/key and module-state revisions used only to invalidate negative routing hints. */
inline TargetStamp target_stamp(const std::string &module, const std::string &state) {
    TargetStamp result;
    const std::pair<std::string, bool> paths[] = {
        {module + "/.manifest.json", true}, {module + "/.version", true},
        {module + "/disable", false}, {module + "/remove", false},
        {state + "/config.enc", true}, {state + "/config.key", true},
        {state + "/overrides.enc", false}
    };
    for (const auto &path : paths) {
        struct stat value{};
        if (lstat(path.first.c_str(), &value)) {
            if (errno != ENOENT || path.second) return {};
            result.files.push_back({});
            continue;
        }
        if (!S_ISREG(value.st_mode) || value.st_uid != 0) return {};
        result.files.push_back({static_cast<uint64_t>(value.st_dev), static_cast<uint64_t>(value.st_ino),
            static_cast<uint64_t>(value.st_mode), static_cast<uint64_t>(value.st_uid), static_cast<uint64_t>(value.st_gid),
            static_cast<uint64_t>(value.st_size), static_cast<uint64_t>(value.st_mtim.tv_sec),
            static_cast<uint64_t>(value.st_mtim.tv_nsec), static_cast<uint64_t>(value.st_ctim.tv_sec),
            static_cast<uint64_t>(value.st_ctim.tv_nsec)});
    }
    result.valid = true;
    return result;
}

class TargetFilter {
    std::mutex mutex_;
    TargetStamp stamp_;
    nlohmann::ordered_json document_;
public:
    /** A negative hint can only skip work; it must never authorize a matching application. */
    bool excludes(const TargetStamp &current, std::string process, int user) {
        std::lock_guard<std::mutex> guard(mutex_);
        if (!(current == stamp_) || process.empty() || user < 0) return false;
        if (!document_["enabled"].get<bool>()) return true;
        process.resize(process.find(':') == std::string::npos ? process.size() : process.find(':'));
        for (const auto &target : document_["targets"]) {
            if (target["package"] != process || (target.contains("enabled") && !target["enabled"].get<bool>())) continue;
            const auto scope = target.find("user");
            if (scope == target.end() || !scope->is_number_integer() || *scope == user) return false;
        }
        return true;
    }
    /** Remember routing only after the caller validated a snapshot and observed stable backing files. */
    bool remember(const TargetStamp &before, const TargetStamp &after, const nlohmann::ordered_json &config) {
        std::lock_guard<std::mutex> guard(mutex_);
        stamp_ = {}; document_ = {};
        if (!(before == after) || !valid_document(config)) return false;
        document_ = config;
        stamp_ = after;
        return true;
    }
};
} // namespace nativeprofile
