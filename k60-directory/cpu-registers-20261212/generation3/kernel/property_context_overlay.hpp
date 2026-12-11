#pragma once
#include <algorithm>
#include <map>
#include <set>
#include <tuple>
#include "property_context.hpp"

namespace nativeprofile::property_context {
/** Rebuild only routing rules; preserve context indexes and every existing context/type string address. */
class Overlay {
    static constexpr uint32_t unset = UINT32_MAX;
    struct Rule { std::string name; uint32_t context, type; };
    struct Node { Rule entry; std::vector<size_t> children; std::vector<Rule> prefixes, exact; };
    const std::string &source_;
    std::vector<Node> nodes_;
    std::set<uint32_t> visited_;
    std::vector<std::string> contexts_;
    size_t prefix_ = 24;
    bool valid_ = true;

    /** Read one checked serialized uint32; invalid input poisons the complete transaction. */
    uint32_t word(size_t at) {
        if (at > source_.size() || source_.size() - at < 4) { valid_ = false; return unset; }
        uint32_t value; memcpy(&value, source_.data() + at, 4); return value;
    }
    /** Copy a bounded metadata string, optionally pinning its original address for bionic context nodes. */
    std::string text(uint32_t at, bool pin = false) {
        if (at >= source_.size()) { valid_ = false; return {}; }
        const auto end = source_.find('\0', at);
        if (end == std::string::npos) { valid_ = false; return {}; }
        if (pin) prefix_ = std::max(prefix_, end + 1);
        return source_.substr(at, end - at);
    }
    /** Decode one bounded offset array before following any of its entries. */
    std::vector<uint32_t> table(uint32_t at, uint32_t count, bool pin = false) {
        if (count > 65536 || at > source_.size() || count > (source_.size() - at) / 4) { valid_ = false; return {}; }
        if (pin) prefix_ = std::max(prefix_, size_t(at) + count * 4);
        std::vector<uint32_t> result;
        for (uint32_t i = 0; i < count; ++i) result.push_back(word(size_t(at) + i * 4));
        return result;
    }
    /** Preserve the name/context/type triple used by AOSP exact and prefix rules. */
    Rule rule(uint32_t at) {
        Rule result{text(word(at)), word(size_t(at) + 8), word(size_t(at) + 12)};
        if (result.name.size() != word(size_t(at) + 4) ||
            (result.context != unset && result.context >= contexts_.size())) valid_ = false;
        return result;
    }
    /** Decode one tree node with bounded recursion and reject cycles or repeated node ownership. */
    size_t node(uint32_t at, unsigned depth) {
        if (depth > 128 || nodes_.size() >= 65536 || at > source_.size() || source_.size() - at < 28 || !visited_.insert(at).second) {
            valid_ = false; return 0;
        }
        const size_t index = nodes_.size(); nodes_.push_back({rule(word(at)), {}, {}, {}});
        const auto children = table(word(size_t(at) + 8), word(size_t(at) + 4));
        for (auto child : children) {
            const auto parsed = node(child, depth + 1);
            nodes_[index].children.push_back(parsed);
            if (!valid_) return index;
        }
        for (auto entry : table(word(size_t(at) + 16), word(size_t(at) + 12))) nodes_[index].prefixes.push_back(rule(entry));
        for (auto entry : table(word(size_t(at) + 24), word(size_t(at) + 20))) nodes_[index].exact.push_back(rule(entry));
        return index;
    }
public:
    /** Decode one immutable platform file; there is no process-wide or cross-configuration cache. */
    explicit Overlay(const std::string &source) : source_(source) {
        if (source_.size() < 24 || source_.size() > 4 * 1024 * 1024 || word(0) < 1 || word(4) > 1 || word(8) != source_.size()) { valid_ = false; return; }
        for (size_t header : {size_t(12), size_t(16)}) {
            const auto at = word(header), count = word(at);
            prefix_ = std::max(prefix_, size_t(at) + 4);
            for (auto value : table(at + 4, count, true)) {
                const auto name = text(value, true);
                if (header == 12) contexts_.push_back(name);
            }
        }
        prefix_ = (prefix_ + 3) & ~size_t(3);
        if (!valid_ || prefix_ > source_.size()) { valid_ = false; return; }
        node(word(20), 0);
    }
    /** Add an exact configured-key exception while retaining every unrelated inherited/prefix rule. */
    bool route(const std::string &key, const std::string &context) {
        if (!valid_ || nodes_.empty()) return false;
        const auto found = std::find(contexts_.begin(), contexts_.end(), context);
        if (found == contexts_.end()) return false;
        const auto context_index = static_cast<uint32_t>(found - contexts_.begin());
        size_t index = 0, begin = 0;
        for (;;) {
            const auto dot = key.find('.', begin);
            if (dot == std::string::npos) break;
            const auto token = key.substr(begin, dot - begin);
            const auto &children = nodes_[index].children;
            const auto child = std::find_if(children.begin(), children.end(), [&](size_t child) { return nodes_[child].entry.name == token; });
            if (child == children.end()) break;
            index = *child; begin = dot + 1;
        }
        auto &exact = nodes_[index].exact;
        const auto name = key.substr(begin);
        auto entry = std::find_if(exact.begin(), exact.end(), [&](const Rule &rule) { return rule.name == name; });
        if (entry == exact.end()) exact.push_back({name, context_index, unset});
        else entry->context = context_index;
        std::sort(exact.begin(), exact.end(), [](const Rule &a, const Rule &b) { return a.name < b.name; });
        return true;
    }
    /** Fit the original capacity by interning names and identical typed rules; retain context/type addresses. */
    bool build(std::string &output) const {
        if (!valid_ || nodes_.empty()) return false;
        std::string bytes(source_.size(), '\0'); memcpy(bytes.data(), source_.data(), prefix_);
        size_t used = prefix_; bool ok = true;
        const auto allocate = [&](size_t length) -> uint32_t {
            const auto padded = (length + 3) & ~size_t(3);
            if (padded > bytes.size() - used) { ok = false; return 0; }
            const auto at = static_cast<uint32_t>(used); used += padded; return at;
        };
        const auto put = [&](size_t at, uint32_t value) { if (ok && at <= bytes.size() && bytes.size() - at >= 4) memcpy(bytes.data() + at, &value, 4); else ok = false; };
        std::map<std::string, uint32_t> strings;
        std::map<std::tuple<std::string, uint32_t, uint32_t>, uint32_t> rules;
        /** Share only immutable records whose name, context and type all agree. */
        const auto emit_rule = [&](const Rule &rule) {
            const auto identity = std::make_tuple(rule.name, rule.context, rule.type);
            const auto existing = rules.find(identity);
            if (existing != rules.end()) return existing->second;
            auto found = strings.find(rule.name);
            uint32_t name;
            if (found == strings.end()) {
                name = allocate(rule.name.size() + 1);
                if (ok) memcpy(bytes.data() + name, rule.name.c_str(), rule.name.size() + 1);
                strings.emplace(rule.name, name);
            } else name = found->second;
            const auto at = allocate(16); put(at, name); put(at + 4, static_cast<uint32_t>(rule.name.size())); put(at + 8, rule.context); put(at + 12, rule.type);
            if (ok) rules.emplace(identity, at);
            return at;
        };
        const auto emit = [&](const auto &self, size_t index) -> uint32_t {
            if (!ok) return 0;
            const auto &node = nodes_[index]; const auto at = allocate(28);
            put(at, emit_rule(node.entry));
            const auto children = allocate(node.children.size() * 4);
            put(at + 4, static_cast<uint32_t>(node.children.size())); put(at + 8, children);
            for (size_t i = 0; i < node.children.size() && ok; ++i) put(children + i * 4, self(self, node.children[i]));
            for (unsigned which = 0; which < 2; ++which) {
                const auto &rules = which ? node.exact : node.prefixes;
                const auto list = allocate(rules.size() * 4);
                put(at + 12 + which * 8, static_cast<uint32_t>(rules.size())); put(at + 16 + which * 8, list);
                for (size_t i = 0; i < rules.size() && ok; ++i) put(list + i * 4, emit_rule(rules[i]));
            }
            return at;
        };
        const auto root = emit(emit, 0); put(20, root);
        if (!ok) return false;
        output.swap(bytes); return true;
    }
};
}
