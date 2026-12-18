#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <vector>
#include "property_area.hpp"
#include "property-area-reference.hpp"

namespace {
int checks = 0, failures = 0;

/** Read and write independent fixture fields at the documented bionic offsets. */
uint32_t word(const std::string &bytes, size_t at) {
    uint32_t value;
    memcpy(&value, bytes.data() + at, sizeof(value));
    return value;
}
/** Store a fixture field without using either parser under comparison. */
void put(std::string &bytes, size_t at, uint32_t value) {
    memcpy(bytes.data() + at, &value, sizeof(value));
}

struct Fixture {
    std::string bytes = std::string(262144, '\0');
    size_t used = 112;
    /** Start with the root and reserved dirty-backup region used by Android property areas. */
    Fixture() {
        put(bytes, 8, 0x504f5250);
        put(bytes, 12, 0xfc6ed0ab);
        put(bytes, 0, static_cast<uint32_t>(used));
    }
    /** Allocate aligned independent fixture objects, refusing insufficient capacity. */
    uint32_t allocate(size_t length) {
        const size_t padded = (length + 3) & ~size_t(3);
        if (padded > bytes.size() - 128 - used) std::abort();
        const auto offset = static_cast<uint32_t>(used);
        used += padded;
        put(bytes, 0, static_cast<uint32_t>(used));
        return offset;
    }
    /** Build sibling links independently in bionic's length-first token order. */
    void add(const std::string &key, const std::string &value) {
        uint32_t parent = 0;
        size_t begin = 0;
        while (begin < key.size()) {
            const auto dot = key.find('.', begin);
            const auto token = key.substr(begin, dot == std::string::npos ? dot : dot - begin);
            size_t link = 128 + parent + 16;
            auto node = word(bytes, link);
            while (node) {
                const std::string name(bytes.data() + 128 + node + 20);
                const int order = token.size() == name.size() ? token.compare(name) : token.size() < name.size() ? -1 : 1;
                if (!order) break;
                link = 128 + node + (order < 0 ? 8 : 12);
                node = word(bytes, link);
            }
            if (!node) {
                node = allocate(21 + token.size());
                put(bytes, link, node);
                put(bytes, 128 + node, static_cast<uint32_t>(token.size()));
                memcpy(bytes.data() + 128 + node + 20, token.c_str(), token.size() + 1);
            }
            parent = node;
            if (dot == std::string::npos) break;
            begin = dot + 1;
        }
        const auto record = allocate(97 + key.size());
        put(bytes, 128 + parent + 4, record);
        memcpy(bytes.data() + 128 + record + 96, key.c_str(), key.size() + 1);
        if (value.size() < 92) {
            put(bytes, 128 + record, static_cast<uint32_t>(value.size()) << 24);
            memcpy(bytes.data() + 128 + record + 4, value.c_str(), value.size() + 1);
        } else {
            const auto text = allocate(value.size() + 1);
            put(bytes, 128 + record, 1U << 16);
            put(bytes, 128 + record + 60, text - record);
            memcpy(bytes.data() + 128 + text, value.c_str(), value.size() + 1);
        }
    }
};

/** Compare success, rejection and every returned name/offset with the exact installed v4 parser. */
void compare(const char *bytes, size_t size, bool dense) {
    std::vector<nativeprofile::property_area::Entry> actual;
    std::vector<property_area_reference::Entry> expected;
    const bool old_ok = property_area_reference::inspect(bytes, size, expected, dense);
    const bool new_ok = nativeprofile::property_area::inspect(bytes, size, actual, dense);
    bool same = old_ok == new_ok && actual.size() == expected.size();
    for (size_t index = 0; same && index < actual.size(); ++index)
        same = actual[index].name == expected[index].name && actual[index].node == expected[index].node &&
            actual[index].record == expected[index].record;
    ++checks;
    if (!same && ++failures <= 10)
        std::fprintf(stderr, "FAIL property_scan size=%zu dense=%d reference=%d actual=%d\n", size, dense, old_ok, new_ok);
}

/** Benchmark complete real scans while consuming results; timings remain observations, never acceptance substitutes. */
template <class Inspect>
double measure(const std::string &bytes, Inspect inspect) {
    constexpr unsigned repeat = 24;
    const auto start = std::chrono::steady_clock::now();
    size_t entries = 0;
    for (unsigned index = 0; index < repeat; ++index) entries += inspect(bytes);
    if (!entries) std::abort();
    return std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - start).count() / repeat;
}
}

/** Exercise shared-prefix traversal, four-byte boundaries and corrupt layouts before alternating timed scans. */
int main(int argc, char **argv) {
    Fixture fixture;
    for (unsigned group = 0; group < 12; ++group)
        for (unsigned item = 0; item < 32; ++item) {
            const auto key = "ro.vendor.fixture.group" + std::to_string(group) + ".field" + std::to_string(item);
            fixture.add(key, item % 11 ? std::to_string(item) : std::string(153, 'L'));
        }
    fixture.add("ro.vendor.fixture", "parent");
    fixture.add("ro.vendor.fixture.empty", "");
    compare(nullptr, 0, false);
    compare(nullptr, fixture.bytes.size(), true);
    for (bool dense : {false, true}) {
        compare(fixture.bytes.data(), fixture.bytes.size(), dense);
        for (size_t size = 0; size <= 260; ++size) compare(fixture.bytes.data(), size, dense);
        for (uint32_t extra = 0; extra < 8; ++extra) {
            auto changed = fixture.bytes;
            put(changed, 0, static_cast<uint32_t>(fixture.used) + extra);
            compare(changed.data(), changed.size(), dense);
        }
        for (uint32_t link : {0U, 4U, 20U, 108U, 112U, 113U, 0xfffffffcU}) {
            auto changed = fixture.bytes;
            put(changed, 128 + 16, link);
            compare(changed.data(), changed.size(), dense);
        }
    }
    std::mt19937 random(0x4e415035);
    for (unsigned index = 0; index < 2400; ++index) {
        auto changed = fixture.bytes;
        const size_t offset = random() % (fixture.used + 128);
        changed[offset] ^= static_cast<char>(1U << (random() % 8));
        compare(changed.data(), changed.size(), false);
        compare(changed.data(), changed.size(), true);
    }
    std::string bytes = fixture.bytes;
    if (argc > 1) {
        std::ifstream input(argv[1], std::ios::binary);
        if (!input) return 2;
        bytes.assign(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
        compare(bytes.data(), bytes.size(), false);
    }
    std::vector<nativeprofile::property_area::Entry> entries;
    if (!nativeprofile::property_area::inspect(bytes.data(), bytes.size(), entries) || entries.empty()) return 3;
    std::vector<double> reference, candidate;
    const auto old_scan = [](const std::string &area) {
        std::vector<property_area_reference::Entry> found;
        return property_area_reference::inspect(area.data(), area.size(), found) ? found.size() : 0;
    };
    const auto new_scan = [](const std::string &area) {
        std::vector<nativeprofile::property_area::Entry> found;
        return nativeprofile::property_area::inspect(area.data(), area.size(), found) ? found.size() : 0;
    };
    for (unsigned pair = 0; pair < 6; ++pair) {
        if (pair % 2) {
            candidate.push_back(measure(bytes, new_scan));
            reference.push_back(measure(bytes, old_scan));
        } else {
            reference.push_back(measure(bytes, old_scan));
            candidate.push_back(measure(bytes, new_scan));
        }
    }
    std::sort(reference.begin(), reference.end());
    std::sort(candidate.begin(), candidate.end());
    const double old_median = (reference[2] + reference[3]) / 2;
    const double new_median = (candidate[2] + candidate[3]) / 2;
    std::printf("property_scan checks=%d failures=%d records=%zu bytes=%zu reference_us=%.3f candidate_us=%.3f speedup=%.3f\n",
                checks, failures, entries.size(), bytes.size(), old_median, new_median, old_median / new_median);
    return failures ? 1 : 0;
}
