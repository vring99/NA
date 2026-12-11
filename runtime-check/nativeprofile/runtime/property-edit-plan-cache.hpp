#pragma once
#include "profile.hpp"
#include <cstdint>
#include <memory>
#include <mutex>
#include <utility>

namespace nativeprofile::property_plan {

/** Identify the live property generation, exact routing bytes, namespace and original process. */
struct Generation {
    bool available = false;
    uint32_t serial = 0;
    uint64_t mount_namespace = 0;
    int32_t owner_pid = 0;
    std::string contexts;

    /** Incomplete observations never qualify a previously computed plan for reuse. */
    bool valid() const {
        return available && serial && serial != UINT32_MAX && mount_namespace && owner_pid > 0 &&
            contexts.size() <= 1024 * 1024;
    }
    /** Compare actual inputs rather than hashes or elapsed time. */
    bool operator==(const Generation &other) const {
        return valid() && other.valid() && serial == other.serial &&
            mount_namespace == other.mount_namespace && owner_pid == other.owner_pid && contexts == other.contexts;
    }
};

/** Retain only profile fields consumed by property editing; CPU and authorization state stay with their caller. */
struct Key {
    bool matched;
    bool grouped;
    std::string profile;
    std::vector<std::pair<std::string, std::string>> properties;
    std::set<std::string> explicit_properties;
    std::vector<std::string> removals;
    std::optional<std::vector<std::string>> keywords;

    /** Own resolved edits and group mode, distinguishing legacy defaults and missing or empty keyword lists. */
    explicit Key(const Profile &input) : matched(input.matched), grouped(input.grouped_property_removal),
        profile(input.key), properties(input.properties),
        explicit_properties(input.explicit_properties), removals(input.remove_properties), keywords(input.remove_property_keywords) {}

    /** Include every assignment and removal policy input when deciding whether a cached plan is reusable. */
    bool matches(const Profile &input) const {
        return matched == input.matched && grouped == input.grouped_property_removal &&
            profile == input.key && properties == input.properties &&
            explicit_properties == input.explicit_properties && removals == input.remove_properties &&
            keywords == input.remove_property_keywords;
    }
};

/** Cache one bounded pure plan; live source checks and application verification remain with their callers. */
template <typename Plan, typename Mutex = std::mutex>
class Cache {
    struct Entry { Key key; Generation generation; Plan plan; };
    Mutex mutex_;
    std::shared_ptr<const Entry> current_;

    /** Bound retained profile keys, including one resolved source group plus standalone keywords. */
    static bool bounded_profile(const Profile &profile) {
        size_t bytes = profile.key.size();
        constexpr size_t limit = 65536;
        if (bytes > limit || profile.properties.size() > 4096 || profile.explicit_properties.size() > 4096 ||
            profile.remove_properties.size() > 4096 ||
            (profile.remove_property_keywords && profile.remove_property_keywords->size() > 2 * 64)) return false;
        /** Add one existing string without overflow or allocating an encoded copy. */
        const auto add = [&](const std::string &value) {
            if (value.size() > limit - bytes) return false;
            bytes += value.size(); return true;
        };
        for (const auto &[name, value] : profile.properties) if (!add(name) || !add(value)) return false;
        for (const auto &name : profile.explicit_properties) if (!add(name)) return false;
        for (const auto &name : profile.remove_properties) if (!add(name)) return false;
        if (profile.remove_property_keywords)
            for (const auto &keyword : *profile.remove_property_keywords) if (!add(keyword)) return false;
        return true;
    }

    /** Bound retained paths, edits and routing data independently of accepted configuration limits. */
    static bool bounded(const Plan &plan) {
        size_t bytes = 0, count = 0, areas = 0;
        constexpr size_t limit = 2 * 1024 * 1024;
        for (const auto &[path, edits] : plan) {
            if (++areas > 512 || sizeof(typename Plan::value_type) > limit - bytes) return false;
            bytes += sizeof(typename Plan::value_type);
            if (path.size() > limit - bytes) return false;
            bytes += path.size();
            for (const auto &edit : edits) {
                if (++count > 8192 || sizeof(edit) > limit - bytes) return false;
                bytes += sizeof(edit);
                if (edit.key.size() > limit - bytes) return false;
                bytes += edit.key.size();
                if (edit.value.size() > limit - bytes) return false;
                bytes += edit.value.size();
            }
        }
        return true;
    }

public:
    /** Recheck generation after copying a hit; contention and fork-inherited locks use independent computation. */
    template <typename Capture, typename Build>
    Plan read(const Profile &profile, Capture capture, Build build, bool *reused = nullptr) {
        if (reused) *reused = false;
        const auto before = capture();
        if (!before.valid()) return build();
        std::shared_ptr<const Entry> entry;
        {
            std::unique_lock<Mutex> lock(mutex_, std::try_to_lock);
            if (!lock.owns_lock()) return build();
            entry = current_;
        }
        if (entry && entry->generation == before && entry->key.matches(profile)) {
            Plan result = entry->plan;
            if (capture() == before) {
                if (reused) *reused = true;
                return result;
            }
            // A racing update makes fresh live computation authoritative, never the old plan.
            return build();
        }
        auto result = build();
        if (bounded_profile(profile) && bounded(result) && capture() == before) {
            auto next = std::make_shared<Entry>(Entry{Key(profile), before, result});
            std::unique_lock<Mutex> lock(mutex_, std::try_to_lock);
            if (lock.owns_lock()) current_ = std::move(next);
        }
        return result;
    }
};

} // namespace nativeprofile::property_plan
