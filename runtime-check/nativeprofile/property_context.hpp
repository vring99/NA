#pragma once
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace nativeprofile::property_context {
// Resolve the public AOSP serialized property_info format without depending on private bionic symbols.
// Format reference: platform/system/core/property_service/libpropertyinfoparser.
class Reader {
    const std::string &bytes_;
    bool valid_ = true;
    static constexpr uint32_t unset = std::numeric_limits<uint32_t>::max();

    /** Read a bounded little-endian field; invalid offsets reject the entire lookup. */
    uint32_t word(size_t offset) {
        if (offset > bytes_.size() || bytes_.size() - offset < 4) { valid_ = false; return unset; }
        uint32_t value; memcpy(&value, bytes_.data() + offset, 4); return value;
    }
    /** Read a bounded NUL-terminated metadata string. */
    std::string_view text(uint32_t offset) {
        if (offset >= bytes_.size()) { valid_ = false; return {}; }
        const char *begin = bytes_.data() + offset;
        const char *end = static_cast<const char *>(memchr(begin, 0, bytes_.size() - offset));
        if (!end) { valid_ = false; return {}; }
        return {begin, static_cast<size_t>(end - begin)};
    }
    /** Check one offset table before traversing entries. */
    bool table(uint32_t at, uint32_t count) {
        if (count > 65536 || at > bytes_.size() || count > (bytes_.size() - at) / 4) valid_ = false;
        return valid_;
    }
    /** Apply the longest matching partial-token prefix, preserving inherited context indexes. */
    void prefix(uint32_t node, std::string_view remaining, uint32_t &context) {
        const auto count = word(size_t(node) + 12), at = word(size_t(node) + 16);
        if (!table(at, count)) return;
        const auto inherited = context;
        size_t longest = 0; bool found = false;
        for (uint32_t i = 0; i < count && valid_; ++i) {
            const auto entry = word(size_t(at) + i * 4);
            const auto name = text(word(entry));
            if (name.size() != word(size_t(entry) + 4)) { valid_ = false; return; }
            if ((!found || name.size() > longest) && remaining.substr(0, name.size()) == name) {
                found = true; longest = name.size();
                const auto candidate = word(size_t(entry) + 8);
                context = candidate == unset ? inherited : candidate;
            }
        }
    }
public:
    /** Borrow one immutable metadata image for a single lookup. */
    explicit Reader(const std::string &bytes) : bytes_(bytes) {}

    /** Match AOSP node inheritance, prefix and exact rules; return no path on malformed metadata. */
    std::string context(std::string_view key) {
        if (bytes_.size() < 24 || bytes_.size() > 4 * 1024 * 1024 || word(4) > 1 || word(0) < 1 || word(8) != bytes_.size()) return {};
        uint32_t node = word(20), chosen = unset;
        std::string_view remaining = key;
        for (unsigned depth = 0; depth <= 128 && valid_; ++depth) {
            if (node > bytes_.size() || bytes_.size() - node < 28) return {};
            const auto entry = word(node), inherited = word(size_t(entry) + 8);
            if (inherited != unset) chosen = inherited;
            prefix(node, remaining, chosen);
            const auto dot = remaining.find('.');
            bool child_found = false;
            if (dot != std::string_view::npos) {
                const auto count = word(size_t(node) + 4), at = word(size_t(node) + 8);
                if (!table(at, count)) return {};
                for (uint32_t i = 0; i < count && valid_; ++i) {
                    const auto child = word(size_t(at) + i * 4), child_entry = word(child);
                    if (text(word(child_entry)) == remaining.substr(0, dot)) {
                        node = child; remaining.remove_prefix(dot + 1); child_found = true; break;
                    }
                }
            }
            if (child_found) continue;
            const auto count = word(size_t(node) + 20), at = word(size_t(node) + 24);
            if (!table(at, count)) return {};
            for (uint32_t i = 0; i < count && valid_; ++i) {
                const auto exact = word(size_t(at) + i * 4);
                if (text(word(exact)) == remaining) {
                    const auto candidate = word(size_t(exact) + 8);
                    if (candidate != unset) chosen = candidate;
                    break;
                }
            }
            const auto contexts = word(12), total = word(contexts);
            if (!valid_ || chosen == unset || chosen >= total || !table(contexts + 4, total)) return {};
            const auto result = text(word(size_t(contexts) + 4 + chosen * 4));
            if (!valid_ || result.rfind("u:object_r:", 0) != 0 || result.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_:") != std::string_view::npos) return {};
            return std::string(result);
        }
        return {};
    }
};
}
