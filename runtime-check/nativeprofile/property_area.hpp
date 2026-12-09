#pragma once
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace nativeprofile::property_area {
struct Entry { std::string name; size_t node, record; };
/** Decode a uint32 field after its containing object has passed bounds checks. */
inline uint32_t word(const char *bytes, size_t offset) {
    uint32_t value;
    memcpy(&value, bytes + offset, sizeof(value));
    return value;
}
/** Validate aligned bionic allocations with one shared traversal path; dense mode also rejects allocation holes. */
inline bool inspect(const char *bytes, size_t size, std::vector<Entry> &entries, bool dense = false) {
    entries.clear();
    constexpr size_t header = 128;
    if (!bytes || size < header + 112 || size > 1024 * 1024 || word(bytes, 8) != 0x504f5250 ||
        word(bytes, 12) != 0xfc6ed0ab) return false;
    const size_t used = word(bytes, 0);
    if (used < 112 || used > size - header) return false;
    // The reserved root and dirty-backup buffer are never valid allocated-object destinations.
    // Every object starts and ends on a four-byte boundary, so each byte tracks one exact allocation unit.
    std::vector<unsigned char> claimed(used / 4, 0);
    std::fill(claimed.begin() + 20 / 4, claimed.begin() + 112 / 4, 1);
    const auto reserve = [&](size_t offset, size_t length) {
        if (offset % 4 || offset > used || length > used - offset) return false;
        const size_t padded = (length + 3) & ~size_t(3);
        if (padded > used - offset) return false;
        const auto first = claimed.begin() + offset / 4, last = first + padded / 4;
        if (std::find(first, last, 1) != last) return false;
        std::fill(first, last, 1);
        return true;
    };
    struct Pending { uint32_t offset; size_t prefix; unsigned depth; };
    std::vector<Pending> pending{{0, 0, 0}};
    std::string full;
    std::vector<Entry> parsed;
    while (!pending.empty()) {
        auto current = pending.back(); pending.pop_back();
        const size_t offset = current.offset, at = header + offset;
        if (current.depth > 128 || offset > used || used - offset < 20) return false;
        const size_t length = word(bytes, at);
        if (length > 1024 || (offset == 0 ? length != 0 : length == 0) ||
            !reserve(offset, offset == 0 ? 20 : 21 + length)) return false;
        // Depth-first pending siblings retain an ancestor prefix of the current path, never its copied text.
        if (current.prefix > full.size()) return false;
        full.resize(current.prefix);
        if (offset) {
            if (bytes[at + 20 + length] || memchr(bytes + at + 20, '\0', length) ||
                memchr(bytes + at + 20, '.', length)) return false;
            if (!full.empty()) full.push_back('.');
            full.append(bytes + at + 20, length);
        }
        if (full.size() > 1024) return false;
        const uint32_t record = word(bytes, at + 4);
        if (record) {
            if (!offset || record < 112 || record > used || used - record < 97 + full.size()) return false;
            const size_t record_at = header + record;
            if (!reserve(record, 97 + full.size()) ||
                memcmp(bytes + record_at + 96, full.c_str(), full.size() + 1)) return false;
            const uint32_t serial = word(bytes, record_at);
            if (serial & 1) return false;
            if (serial & (1U << 16)) {
                const size_t delta = word(bytes, record_at + 60);
                if (delta > used - record) return false;
                const size_t text = record + delta;
                const auto *end = static_cast<const char *>(memchr(bytes + header + text, 0, used - text));
                if (!end || !reserve(text, static_cast<size_t>(end - (bytes + header + text)) + 1)) return false;
            }
            // Short values occupy the fixed-size record and are copied as-is, including vendor-specific encodings.
            parsed.push_back({full, at, record_at});
        }
        for (const size_t link : {size_t(8), size_t(12), size_t(16)}) {
            const auto next = word(bytes, at + link);
            if (next) {
                if (next < 112) return false;
                pending.push_back({next, link == 16 ? full.size() : current.prefix, current.depth + 1});
            }
        }
    }
    if (dense && (used % 4 || std::find(claimed.begin(), claimed.end(), 0) != claimed.end())) return false;
    entries = std::move(parsed);
    return true;
}
/** Order sibling tokens exactly as bionic's length-first property trie search. */
struct TokenOrder {
    /** Compare sibling names in bionic lookup order. */
    bool operator()(const std::string &a, const std::string &b) const {
        return a.size() == b.size() ? a < b : a.size() < b.size();
    }
};

/** Bound read-only long values while retaining Android's short limit for mutable properties. */
inline bool value_supported(const std::string &key, const std::string &value) {
    return value.size() <= 4096 && value.find('\0') == std::string::npos &&
        (value.size() < 92 || key.rfind("ro.", 0) == 0);
}

/** Compare either bionic record representation inside the supplied mapped window, never reading past it. */
inline bool matches(const char *bytes, size_t size, size_t record, const std::string &key, const std::string &value) {
    if (!bytes || record > size || size - record < 97 + key.size() ||
        memcmp(bytes + record + 96, key.c_str(), key.size() + 1)) return false;
    const uint32_t serial = word(bytes, record);
    if (serial & 1) return false;
    size_t text = record + 4;
    if (serial & (1U << 16)) {
        const auto delta = word(bytes, record + 60);
        if (delta > size - record) return false;
        text = record + delta;
    } else if ((serial >> 24) >= 92 || (serial >> 24) != value.size()) return false;
    return text < size && value.size() < size - text &&
        memcmp(bytes + text, value.c_str(), value.size() + 1) == 0;
}

/** Update a validated record transactionally; identical values retain offsets, serials and every original byte. */
inline bool update(char *bytes, size_t size, size_t record, const std::string &key, const std::string &value) {
    std::vector<Entry> entries;
    if (!value_supported(key, value) || !inspect(bytes, size, entries) ||
        std::none_of(entries.begin(), entries.end(), [&](const auto &entry) { return entry.record == record && entry.name == key; })) return false;
    if (matches(bytes, size, record, key, value)) return true;
    std::string staged(bytes, size);
    const uint32_t serial = word(bytes, record);
    const auto put = [&](size_t offset, uint32_t value) { memcpy(staged.data() + offset, &value, 4); };
    if (value.size() < 92) {
        memset(staged.data() + record + 4, 0, 92);
        memcpy(staged.data() + record + 4, value.c_str(), value.size() + 1);
        put(record, (static_cast<uint32_t>(value.size()) << 24) | ((serial + 2) & 0x00fefffeU));
    } else {
        size_t text = 0;
        if (serial & (1U << 16)) {
            const auto old_text = record + word(bytes, record + 60);
            const auto old_length = strlen(bytes + old_text);
            if (value.size() <= old_length) { text = old_text; memset(staged.data() + text, 0, old_length + 1); }
        }
        if (!text) {
            const size_t used = word(bytes, 0), padded = (value.size() + 4) & ~size_t(3);
            if (padded > size - 128 - used) return false;
            text = 128 + used;
            memset(staged.data() + text, 0, padded);
            put(0, static_cast<uint32_t>(used + padded));
        }
        // AOSP prop_info's long-property layout: relative text offset at +60 and the legacy-read diagnostic at +4.
        // https://android.googlesource.com/platform/bionic/+/refs/heads/main/libc/system_properties/prop_info.cpp
        constexpr char legacy[] = "Must use __system_property_read_callback() to read";
        memset(staged.data() + record + 4, 0, 92);
        memcpy(staged.data() + record + 4, legacy, sizeof(legacy));
        put(record + 60, static_cast<uint32_t>(text - record));
        memcpy(staged.data() + text, value.c_str(), value.size() + 1);
        put(record, (static_cast<uint32_t>(sizeof(legacy) - 1) << 24) | (1U << 16) | ((serial + 2) & 0x00fefffeU));
    }
    if (!inspect(staged.data(), staged.size(), entries)) return false;
    memcpy(bytes, staged.data(), size);
    return true;
}

/** Add a short or read-only long property transactionally, keeping existing record offsets stable. */
inline bool insert(char *bytes, size_t size, const std::string &key, const std::string &value) {
    std::vector<Entry> entries;
    if (key.empty() || key.front() == '.' || key.back() == '.' || key.find("..") != std::string::npos ||
        key.size() > 1024 || !value_supported(key, value) ||
        !inspect(bytes, size, entries)) return false;
    for (const auto &entry : entries) if (entry.name == key) return false;
    std::string staged(bytes, size);
    size_t used = word(bytes, 0);
    const auto put = [&](size_t at, uint32_t number) { memcpy(staged.data() + at, &number, 4); };
    const auto allocate = [&](size_t length, uint32_t &offset) {
        const size_t padded = (length + 3) & ~size_t(3);
        if (padded > size - 128 - used) return false;
        offset = static_cast<uint32_t>(used); used += padded;
        memset(staged.data() + 128 + offset, 0, padded);
        return true;
    };
    uint32_t parent = 0;
    size_t start = 0;
    while (start < key.size()) {
        const auto end = key.find('.', start);
        const auto token = key.substr(start, end == std::string::npos ? end : end - start);
        size_t link = 128 + parent + 16;
        auto node = word(staged.data(), link);
        while (node) {
            const std::string name(staged.data() + 128 + node + 20);
            const int compare = token.size() == name.size() ? token.compare(name) : token.size() < name.size() ? -1 : 1;
            if (!compare) break;
            link = 128 + node + (compare < 0 ? 8 : 12);
            node = word(staged.data(), link);
        }
        if (!node) {
            if (!allocate(21 + token.size(), node)) return false;
            put(link, node); put(128 + node, static_cast<uint32_t>(token.size()));
            memcpy(staged.data() + 128 + node + 20, token.c_str(), token.size() + 1);
        }
        parent = node;
        if (end == std::string::npos) break;
        start = end + 1;
    }
    uint32_t record;
    if (!allocate(97 + key.size(), record)) return false;
    put(128 + parent + 4, record);
    if (value.size() < 92) {
        put(128 + record, static_cast<uint32_t>(value.size()) << 24);
        memcpy(staged.data() + 128 + record + 4, value.c_str(), value.size() + 1);
    } else {
        uint32_t text;
        if (!allocate(value.size() + 1, text)) return false;
        constexpr char legacy[] = "Must use __system_property_read_callback() to read";
        put(128 + record, (static_cast<uint32_t>(sizeof(legacy) - 1) << 24) | (1U << 16));
        memcpy(staged.data() + 128 + record + 4, legacy, sizeof(legacy));
        put(128 + record + 60, text - record);
        memcpy(staged.data() + 128 + text, value.c_str(), value.size() + 1);
    }
    memcpy(staged.data() + 128 + record + 96, key.c_str(), key.size() + 1);
    put(0, static_cast<uint32_t>(used)); put(4, word(bytes, 4) + 1);
    if (!inspect(staged.data(), staged.size(), entries)) return false;
    memcpy(bytes, staged.data(), size);
    return true;
}

/** Rebuild retained properties transactionally; record offsets change and require a fresh bionic context. */
inline bool remove(std::string &bytes, const std::set<std::string> &names) {
    std::vector<Entry> entries;
    if (!inspect(bytes.data(), bytes.size(), entries)) return false;
    // Canonical insertion order keeps offsets stable across repeated reconstruction.
    std::sort(entries.begin(), entries.end(), [](const Entry &a, const Entry &b) { return a.name < b.name; });
    struct Node {
        std::string token;
        std::map<std::string, size_t, TokenOrder> children;
        const Entry *entry = nullptr;
        uint32_t offset = 0;
    };
    std::vector<Node> nodes(1);
    for (const auto &entry : entries) {
        if (names.count(entry.name)) continue;
        size_t parent = 0, start = 0;
        while (start < entry.name.size()) {
            const auto dot = entry.name.find('.', start);
            const auto token = entry.name.substr(start, dot == std::string::npos ? dot : dot - start);
            auto child = nodes[parent].children.find(token);
            size_t index;
            if (child == nodes[parent].children.end()) {
                index = nodes.size();
                nodes[parent].children.emplace(token, index);
                nodes.push_back({token, {}, nullptr, 0});
            } else index = child->second;
            parent = index;
            if (dot == std::string::npos) break;
            start = dot + 1;
        }
        if (nodes[parent].entry) return false;
        nodes[parent].entry = &entry;
    }
    constexpr size_t header = 128;
    std::string rebuilt(bytes.size(), '\0');
    memcpy(rebuilt.data(), bytes.data(), header);
    size_t used = 112;
    const auto put = [&](size_t at, uint32_t value) { memcpy(rebuilt.data() + at, &value, sizeof(value)); };
    const auto allocate = [&](size_t length, uint32_t &offset) {
        const auto padded = (length + 3) & ~size_t(3);
        if (padded > rebuilt.size() - header - used) return false;
        offset = static_cast<uint32_t>(used); used += padded;
        return true;
    };
    // Assign every node's offset before emitting references between siblings and children.
    for (size_t index = 1; index < nodes.size(); ++index) {
        auto &node = nodes[index];
        if (!allocate(21 + node.token.size(), node.offset)) return false;
        put(header + node.offset, static_cast<uint32_t>(node.token.size()));
        memcpy(rebuilt.data() + header + node.offset + 20, node.token.c_str(), node.token.size() + 1);
    }
    for (const auto &node : nodes) {
        std::vector<size_t> children;
        for (const auto &child : node.children) children.push_back(child.second);
        // Balance each sibling tree so rebuilding many properties cannot create a deep linear search.
        const auto link = [&](const auto &self, size_t first, size_t end) -> uint32_t {
            if (first == end) return 0;
            const size_t middle = first + (end - first) / 2;
            const auto offset = nodes[children[middle]].offset;
            put(header + offset + 8, self(self, first, middle));
            put(header + offset + 12, self(self, middle + 1, end));
            return offset;
        };
        put(header + node.offset + 16, link(link, 0, children.size()));
        if (!node.entry) continue;
        const auto &entry = *node.entry;
        uint32_t record;
        const auto length = 97 + entry.name.size();
        if (!allocate(length, record)) return false;
        memcpy(rebuilt.data() + header + record, bytes.data() + entry.record, length);
        put(header + node.offset + 4, record);
        if (word(bytes.data(), entry.record) & (1U << 16)) {
            const auto *value = bytes.c_str() + entry.record + word(bytes.data(), entry.record + 60);
            const auto value_size = strlen(value) + 1; // inspect bounded this long value before any writes.
            uint32_t text;
            if (!allocate(value_size, text)) return false;
            memcpy(rebuilt.data() + header + text, value, value_size);
            put(header + record + 60, text - record);
        }
    }
    put(0, static_cast<uint32_t>(used));
    std::vector<Entry> verified;
    if (!inspect(rebuilt.data(), rebuilt.size(), verified, true)) return false;
    bytes.swap(rebuilt);
    return true;
}
}
