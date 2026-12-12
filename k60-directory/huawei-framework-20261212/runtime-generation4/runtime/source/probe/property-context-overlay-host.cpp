#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <set>
#include <tuple>
#include "property_context_overlay.hpp"

using Rules = std::map<std::string, std::tuple<std::string, uint32_t, uint32_t>>;

/** Read a serialized word from independently generated, valid fixture metadata. */
uint32_t word(const std::string &bytes, size_t offset) {
    return static_cast<uint32_t>(static_cast<unsigned char>(bytes.at(offset))) |
        (static_cast<uint32_t>(static_cast<unsigned char>(bytes.at(offset + 1))) << 8) |
        (static_cast<uint32_t>(static_cast<unsigned char>(bytes.at(offset + 2))) << 16) |
        (static_cast<uint32_t>(static_cast<unsigned char>(bytes.at(offset + 3))) << 24);
}

/** Describe every original rule by its owner, retaining both context and type indexes. */
void record_rules(const std::string &bytes, uint32_t node, const std::string &path, Rules &rules) {
    const auto record = [&](uint32_t at, const std::string &owner) {
        const auto name = std::string(bytes.c_str() + word(bytes, at));
        rules.emplace(owner, std::make_tuple(name, word(bytes, at + 8), word(bytes, at + 12)));
    };
    record(word(bytes, node), path + "/node");
    for (unsigned kind = 0; kind < 3; ++kind) {
        const auto count = word(bytes, node + 4 + kind * 8);
        const auto table = word(bytes, node + 8 + kind * 8);
        for (uint32_t i = 0; i < count; ++i) {
            const auto at = word(bytes, table + i * 4);
            const auto owner = path + "/" + std::to_string(kind) + ":" + std::to_string(i);
            if (!kind) record_rules(bytes, at, owner, rules);
            else record(at, owner);
        }
    }
}

/** Compute the immutable context/type prefix whose addresses existing bionic readers retain. */
size_t pinned_prefix(const std::string &bytes) {
    size_t end = 24;
    for (const auto header : {12U, 16U}) {
        const auto table = word(bytes, header), count = word(bytes, table);
        end = std::max(end, static_cast<size_t>(table) + 4 + count * 4);
        for (uint32_t i = 0; i < count; ++i)
            end = std::max(end, bytes.find('\0', word(bytes, table + 4 + i * 4)) + 1);
    }
    return (end + 3) & ~size_t(3);
}

/** Exercise complete configured-key routing, byte capacity, rule semantics and failure atomicity. */
int main(int argc, char **argv) {
    if (argc != 4) return 77;
    std::ifstream input(argv[1], std::ios::binary), key_input(argv[2]);
    const std::string source((std::istreambuf_iterator<char>(input)), {});
    std::set<std::string> keys;
    for (std::string key; std::getline(key_input, key);) keys.insert(key);
    if (source.empty() || keys.empty()) return 77;
    nativeprofile::property_context::Reader reader(source);
    const auto exported = reader.context("ro.product.model");
    unsigned failures = exported.empty();
    std::string compacted;
    nativeprofile::property_context::Overlay baseline(source);
    const bool rebuilt = baseline.build(compacted);
    failures += !rebuilt;
    if (rebuilt) {
        Rules before, after;
        record_rules(source, word(source, 20), "", before);
        record_rules(compacted, word(compacted, 20), "", after);
        failures += before != after;
        const auto pinned = pinned_prefix(source);
        failures += compacted.size() != source.size() || compacted.substr(0, 20) != source.substr(0, 20) ||
            compacted.substr(24, pinned - 24) != source.substr(24, pinned - 24);
    }
    nativeprofile::property_context::Overlay routed(source);
    for (const auto &key : keys) failures += !routed.route(key, exported);
    std::string result = "not-published";
    const bool built = routed.build(result), expected = std::string(argv[3]) == "fit";
    failures += built != expected;
    if (built) {
        failures += result.size() != source.size();
        for (const auto &key : keys) {
            nativeprofile::property_context::Reader actual(result);
            failures += actual.context(key) != exported;
        }
        for (const auto *key : {"unconfigured.key", "branch0000.flag", "branch0001.name", "ro.unconfigured"}) {
            nativeprofile::property_context::Reader original(source), actual(result);
            failures += original.context(key) != actual.context(key);
        }
    } else failures += result != "not-published";
    auto malformed = source;
    malformed[8] ^= 1;
    nativeprofile::property_context::Overlay rejected(malformed);
    failures += rejected.route("ro.product.model", exported) || rejected.build(result);
    std::cout << "property-context-overlay bytes=" << source.size() << " keys=" << keys.size()
              << " expected=" << argv[3] << " built=" << built << " failures=" << failures << '\n';
    return failures ? 1 : 0;
}
