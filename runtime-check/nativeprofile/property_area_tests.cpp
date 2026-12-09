#include <cstdio>
#include <cstdlib>
#include <map>
#include "property_area.hpp"
#include "vendor_identity.hpp"

namespace {
int failures = 0;
/** Report behavior assertions, including rejection paths, without stopping independent cases. */
void check(bool ok, const char *name) { printf("%s: %s\n", ok ? "PASS" : "FAIL", name); failures += !ok; }
/** Read a fixture's little-endian uint32 without relying on production parser helpers. */
uint32_t word(const std::string &s, size_t at) { uint32_t n; memcpy(&n, s.data() + at, 4); return n; }
/** Write a fixture field at its independently specified bionic layout offset. */
void word(std::string &s, size_t at, uint32_t n) { memcpy(s.data() + at, &n, 4); }

struct Fixture {
    std::string bytes = std::string(16384, '\0');
    uint32_t used = 112;
    std::map<std::string, uint32_t> records, nodes;
    /** Build the AOSP header and empty root with a reserved dirty-backup region. */
    Fixture() { word(bytes, 8, 0x504f5250); word(bytes, 12, 0xfc6ed0ab); word(bytes, 0, used); }
    /** Allocate aligned fixture objects, keeping the header's used-length accurate. */
    uint32_t allocate(size_t size) { auto at = used; used += (size + 3) & ~3U; word(bytes, 0, used); return at; }
    /** Insert using Android's length-then-lexical sibling order, independently of the pruning code. */
    void add(const std::string &key, const std::string &value, bool long_value = false) {
        uint32_t parent = 0;
        size_t start = 0;
        while (start < key.size()) {
            const auto end = key.find('.', start);
            const auto token = key.substr(start, end == std::string::npos ? end : end - start);
            size_t link = 128 + parent + 16;
            uint32_t node = word(bytes, link);
            while (node) {
                const std::string name(bytes.data() + 128 + node + 20);
                const int cmp = token.size() != name.size() ? (token.size() < name.size() ? -1 : 1) : token.compare(name);
                if (!cmp) break;
                link = 128 + node + (cmp < 0 ? 8 : 12);
                node = word(bytes, link);
            }
            if (!node) {
                node = allocate(21 + token.size()); word(bytes, link, node);
                word(bytes, 128 + node, static_cast<uint32_t>(token.size()));
                memcpy(bytes.data() + 128 + node + 20, token.c_str(), token.size() + 1);
            }
            parent = node;
            if (end == std::string::npos) break;
            start = end + 1;
        }
        const auto record = allocate(97 + key.size());
        word(bytes, 128 + parent + 4, record);
        memcpy(bytes.data() + 128 + record + 96, key.c_str(), key.size() + 1);
        if (long_value) {
            const auto text = allocate(value.size() + 1);
            word(bytes, 128 + record, 1U << 16);
            word(bytes, 128 + record + 60, text - record);
            memcpy(bytes.data() + 128 + text, value.c_str(), value.size() + 1);
        } else {
            word(bytes, 128 + record, static_cast<uint32_t>(value.size()) << 24);
            memcpy(bytes.data() + 128 + record + 4, value.c_str(), value.size() + 1);
        }
        records[key] = record; nodes[key] = parent;
    }
};

/** Model bionic find's exact path traversal; terminal prop=0 means absent even with intact descendants. */
bool find(const std::string &bytes, const std::string &key) {
    uint32_t parent = 0;
    size_t start = 0;
    while (start < key.size()) {
        const auto end = key.find('.', start);
        const auto token = key.substr(start, end == std::string::npos ? end : end - start);
        uint32_t node = word(bytes, 128 + parent + 16);
        while (node) {
            const std::string name(bytes.data() + 128 + node + 20);
            const int cmp = token.size() != name.size() ? (token.size() < name.size() ? -1 : 1) : token.compare(name);
            if (!cmp) break;
            node = word(bytes, 128 + node + (cmp < 0 ? 8 : 12));
        }
        if (!node) return false;
        parent = node;
        if (end == std::string::npos) return word(bytes, 128 + parent + 4) != 0;
        start = end + 1;
    }
    return false;
}

/** Model bionic foreach independently, following only nonzero property references. */
void enumerate(const std::string &bytes, uint32_t node, std::set<std::string> &names) {
    const size_t at = 128 + node;
    if (auto left = word(bytes, at + 8)) enumerate(bytes, left, names);
    if (auto record = word(bytes, at + 4)) names.emplace(bytes.data() + 128 + record + 96);
    if (auto child = word(bytes, at + 16)) enumerate(bytes, child, names);
    if (auto right = word(bytes, at + 12)) enumerate(bytes, right, names);
}

/** Independently account for every allocated byte; unused file capacity is not an allocation hole. */
bool dense_layout(const std::string &bytes) {
    const size_t used = word(bytes, 0);
    std::vector<unsigned char> coverage(used, 0);
    if (used < 112 || used > bytes.size() - 128) return false;
    for (size_t n = 20; n < 112; ++n) coverage[n] = 1;
    const auto mark = [&](size_t at, size_t length) {
        length = (length + 3) & ~size_t(3);
        if (at > used || length > used - at) return false;
        for (size_t n = at; n < at + length; ++n) if (coverage[n]++) return false;
        return true;
    };
    std::vector<size_t> nodes{0};
    while (!nodes.empty()) {
        const auto node = nodes.back(); nodes.pop_back();
        if (node + 20 > used || !mark(node, node ? 21 + word(bytes, 128 + node) : 20)) return false;
        const auto record = word(bytes, 128 + node + 4);
        if (record) {
            const auto end = bytes.find('\0', 128 + record + 96);
            if (end == std::string::npos || !mark(record, end - 128 - record + 1)) return false;
            if (word(bytes, 128 + record) & (1U << 16)) {
                const auto text = record + word(bytes, 128 + record + 60);
                const auto finish = bytes.find('\0', 128 + text);
                if (finish == std::string::npos || !mark(text, finish - 128 - text + 1)) return false;
            }
        }
        for (size_t link : {8U, 12U, 16U}) if (auto next = word(bytes, 128 + node + link)) nodes.push_back(next);
    }
    for (auto count : coverage) if (count != 1) return false;
    return true;
}

/** Read independently by enumerating record names, including values stored outside prop_info. */
std::map<std::string, std::string> values(const std::string &bytes) {
    std::map<std::string, std::string> result;
    std::vector<size_t> nodes{0};
    while (!nodes.empty()) {
        const auto node = nodes.back(); nodes.pop_back();
        if (auto record = word(bytes, 128 + node + 4)) {
            const size_t at = 128 + record;
            const size_t value = word(bytes, at) & (1U << 16) ? at + word(bytes, at + 60) : at + 4;
            result[bytes.c_str() + at + 96] = bytes.c_str() + value;
        }
        for (size_t link : {8U, 12U, 16U}) if (auto next = word(bytes, 128 + node + link)) nodes.push_back(next);
    }
    return result;
}

/** Check malformed input is refused before any byte is changed. */
void rejected(const std::string &source, const char *name) {
    auto copy = source;
    check(!nativeprofile::property_area::remove(copy, {"ro.oplus.feature"}) && copy == source, name);
}
}

/** Catch visible empty vendor names, corrupt trie traversal, lost neighbors, and policy overreach. */
int main() {
    Fixture f;
    f.add("ro.product.brand", "HUAWEI"); f.add("ro.oplus.feature", "1");
    f.add("ro.oplus", "parent"); f.add("ro.oppo.empty", "");
    f.add("ro.vendor.oplus.long", std::string(400, 'x'), true);
    f.add("ro.vivo.os.version", "15"); f.add("ro.oplusish.feature", "keep");
    std::vector<nativeprofile::property_area::Entry> entries;
    check(nativeprofile::property_area::inspect(f.bytes.data(), f.bytes.size(), entries) && entries.size() == 7, "inspect valid short, empty, parent and long properties");
    auto copy = f.bytes;
    check(nativeprofile::property_area::remove(copy, {"ro.oplus.feature", "ro.oppo.empty", "ro.vendor.oplus.long", "ro.oplus"}), "remove validated property references");
    check(dense_layout(copy), "removed properties leave no orphaned allocations in bytes_used");
    check(word(copy, 0) < word(f.bytes, 0) && copy.size() == f.bytes.size(), "reconstruction reduces used bytes without shrinking the file");
    check(copy.find("ro.oplus.feature") == std::string::npos && copy.find(std::string(100, 'x')) == std::string::npos,
          "deleted records and long-value payloads are not left in unused capacity");
    std::set<std::string> names; enumerate(copy, 0, names);
    check(names == std::set<std::string>{"ro.product.brand", "ro.vivo.os.version", "ro.oplusish.feature"}, "foreach no longer returns removed names including empty values");
    check(!find(copy, "ro.oplus.feature") && !find(copy, "ro.oppo.empty") && !find(copy, "ro.vendor.oplus.long"), "find cannot rediscover removed names");
    check(find(copy, "ro.product.brand") && find(copy, "ro.vivo.os.version") && find(copy, "ro.oplusish.feature"), "retained siblings and separate vendors remain queryable");
    auto parent = f.bytes;
    check(nativeprofile::property_area::remove(parent, {"ro.oplus"}) && !find(parent, "ro.oplus") && find(parent, "ro.oplus.feature"), "removing a parent property preserves its child trie");
    check(dense_layout(parent) && values(parent).at("ro.vendor.oplus.long") == std::string(400, 'x'),
          "retained long values survive relocation with a corrected relative offset");
    const auto after = copy;
    check(nativeprofile::property_area::remove(copy, {"ro.oplus.feature"}) && copy == after, "repeated pruning is idempotent");
    auto empty = f.bytes;
    std::set<std::string> all;
    for (const auto &entry : f.records) all.insert(entry.first);
    check(nativeprofile::property_area::remove(empty, all) && dense_layout(empty) && word(empty, 0) == 112 &&
          values(empty).empty(), "deleting every property leaves only root and reserved backup storage");
    auto orphan = f.bytes;
    word(orphan, 128 + f.nodes["ro.oplus.feature"] + 4, 0);
    const auto orphan_values = values(orphan);
    check(nativeprofile::property_area::remove(orphan, {}) && dense_layout(orphan) && values(orphan) == orphan_values,
          "reconstruction also removes pre-existing orphaned records without losing live values");
    auto shortened = f.bytes;
    const auto old_record = 128 + f.records["ro.vendor.oplus.long"];
    word(shortened, old_record, 1U << 24);
    memset(shortened.data() + old_record + 4, 0, 92); shortened[old_record + 4] = 'y';
    check(nativeprofile::property_area::remove(shortened, {}) && dense_layout(shortened) &&
          values(shortened).at("ro.vendor.oplus.long") == "y", "long-to-short edits reclaim the detached long allocation");
    Fixture many;
    for (int n = 0; n < 60; ++n) many.add("ro.field" + std::to_string(n), std::to_string(n));
    auto rebuilt_many = many.bytes;
    check(nativeprofile::property_area::remove(rebuilt_many, {"ro.field1", "ro.field30"}) && dense_layout(rebuilt_many) &&
          find(rebuilt_many, "ro.field59") && !find(rebuilt_many, "ro.field30"), "sibling search order survives a dense rebuild");
    const auto canonical = rebuilt_many;
    check(nativeprofile::property_area::remove(rebuilt_many, {}) && rebuilt_many == canonical,
          "rebuilding a balanced multi-sibling area is byte-for-byte idempotent");
    bool permutations = true;
    for (unsigned seed = 1; seed <= 32; ++seed) {
        Fixture varied;
        // Multiplication by an odd number permutes the 32 keys without using production ordering.
        for (unsigned n = 0; n < 32; ++n) {
            const auto key = (n * (seed * 2 + 1) + seed) % 32;
            varied.add("ro.test" + std::to_string(key), key % 7 ? std::to_string(key) : std::string(150, 'L'), key % 7 == 0);
        }
        auto expected = values(varied.bytes);
        const std::set<std::string> removed{"ro.test0", "ro.test17", "ro.test31"};
        for (const auto &key : removed) expected.erase(key);
        permutations &= nativeprofile::property_area::remove(varied.bytes, removed) && dense_layout(varied.bytes) && values(varied.bytes) == expected;
        const auto once = varied.bytes;
        permutations &= nativeprofile::property_area::remove(varied.bytes, {}) && varied.bytes == once;
    }
    check(permutations, "32 insertion orders preserve retained values and stable compact layouts");
    auto bad = f.bytes; word(bad, 8, 0); rejected(bad, "reject unknown area magic");
    bad = f.bytes; word(bad, 12, 0); rejected(bad, "reject unknown area version");
    bad = f.bytes; word(bad, 0, 0xffffffff); rejected(bad, "reject oversized used region");
    bad = f.bytes; word(bad, 128 + 16, 0xfffffffc); rejected(bad, "reject out-of-range trie link");
    bad = f.bytes; word(bad, 128 + f.nodes["ro.oplus.feature"] + 12, f.nodes["ro.oplus.feature"]); rejected(bad, "reject cyclic or multiply referenced trie");
    bad = f.bytes; word(bad, 128 + f.nodes["ro.oplus.feature"] + 4, 0xfffffffc); rejected(bad, "reject out-of-range property record");
    bad = f.bytes; word(bad, 128 + f.records["ro.vendor.oplus.long"] + 60, 0xfffffffc); rejected(bad, "reject overflowing long-value offset");
    bad = f.bytes; word(bad, 128 + f.records["ro.oplus.feature"], 1); rejected(bad, "reject a dirty property snapshot");
    bad = f.bytes; bad[128 + f.records["ro.product.brand"] + 96] = 'x'; rejected(bad, "reject record names inconsistent with trie path");
    rejected(f.bytes.substr(0, 128), "reject truncated area");
    auto profile = nativeprofile::Profile{}; profile.matched = true;
    nativeprofile::set_property(profile, "ro.product.brand", "HUAWEI");
    // Policy assertions use the public predicate also consumed by runtime enumeration.
    for (const char *key : {"ro.oplus.feature", "ro.vendor.oplus.long", "ro.oppo.empty", "ro.vivo.os.version", "persist.sys.identifierid"})
        check(nativeprofile::remove_vendor_property(profile, key), "cross-vendor key is selected");
    for (const char *key : {"ro.product.brand", "ro.oplusish.feature", "ro.vivox.test", "persist.sys.identifierid_extra"})
        check(!nativeprofile::remove_vendor_property(profile, key), "unrelated key stays intact");
    nativeprofile::set_property(profile, "ro.product.brand", "OnePlus");
    check(!nativeprofile::remove_vendor_property(profile, "ro.oplus.feature") && nativeprofile::remove_vendor_property(profile, "ro.vivo.os.version"), "same-vendor properties stay intact");
    profile.matched = false;
    check(!nativeprofile::remove_vendor_property(profile, "ro.vivo.os.version"), "unmatched process has no vendor edits");
    printf("property area failures=%d\n", failures);
    return failures ? 1 : 0;
}
