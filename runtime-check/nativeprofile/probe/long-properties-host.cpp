#include <cstdio>
#include "profile.hpp"
#include "property_area.hpp"

constexpr size_t PROP_VALUE_MAX = 92;
constexpr int ANDROID_LOG_WARN = 5;
constexpr const char *kTag = "NATIVEPROFILE";
struct Edit { size_t offset; std::string key, value; bool remove = false; };

/** Keep production diagnostics callable without treating host log output as a verification signal. */
int __android_log_print(int, const char *, const char *, ...) { return 0; }
#include "long-property-write-under-test.inc"

/** Create the independently defined empty bionic property-area wire layout. */
std::string empty_area(size_t size = 16384) {
    std::string bytes(size, '\0');
    const auto put = [&](size_t offset, uint32_t value) { memcpy(bytes.data() + offset, &value, 4); };
    put(0, 112); put(8, 0x504f5250); put(12, 0xfc6ed0ab);
    return bytes;
}

/** Find a validated record without using a production value-comparison helper. */
size_t record_offset(const std::string &bytes, const std::string &key) {
    std::vector<nativeprofile::property_area::Entry> entries;
    if (!nativeprofile::property_area::inspect(bytes.data(), bytes.size(), entries)) return SIZE_MAX;
    for (const auto &entry : entries) if (entry.name == key) return entry.record;
    return SIZE_MAX;
}

/** Decode either record representation using the documented bionic flags and relative offset. */
std::string observed_value(const std::string &bytes, size_t record) {
    if (record == SIZE_MAX) return {};
    const auto serial = nativeprofile::property_area::word(bytes.data(), record);
    if (serial & (1U << 16)) return std::string(bytes.data() + record + nativeprofile::property_area::word(bytes.data(), record + 60));
    return bytes.substr(record + 4, serial >> 24);
}

/** Retain a separate assertion for each insertion, update, validation and legacy compatibility boundary. */
void long_check(bool condition, const char *name, int &failures) {
    printf("%s: %s\n", condition ? "PASS" : "FAIL", name);
    if (!condition) ++failures;
}

/** Exercise long values through the real area writer and profile selector, including transactional failures. */
int main() {
    namespace area = nativeprofile::property_area;
    int failures = 0;
    const std::string key = "ro.build.version.known_codenames", value(309, 'A');
    auto bytes = empty_area();
    const bool inserted = area::insert(bytes.data(), bytes.size(), key, value);
    long_check(inserted && observed_value(bytes, record_offset(bytes, key)) == value,
               "long read-only values are represented without truncation", failures);
    {
        auto normal = empty_area();
        long_check(area::insert(normal.data(), normal.size(), "ro.test.short", "short") &&
                   observed_value(normal, record_offset(normal, "ro.test.short")) == "short",
                   "legacy short insertion keeps its layout", failures);
        const auto before = normal;
        long_check(!area::insert(normal.data(), normal.size(), "persist.test.long", value) && normal == before,
                   "long mutable properties remain rejected", failures);
    }
    if (inserted) {
        const auto at = record_offset(bytes, key);
        const auto before = bytes;
        long_check(write_property(bytes.data(), bytes.size(), {at, key, value}) && bytes == before,
                   "unchanged long records retain every byte and serial", failures);
        const std::string changed(333, 'B');
        long_check(write_property(bytes.data(), bytes.size(), {at, key, changed}) &&
                   observed_value(bytes, at) == changed && mapping_matches_profile(bytes.data(), bytes.size(), 0, {{at, key, changed}}),
                   "changed long values pass the real writer and mapping verifier", failures);
        auto full = empty_area(512);
        const auto full_before = full;
        long_check(!area::insert(full.data(), full.size(), key, std::string(4096, 'X')) && full == full_before,
                   "insufficient area capacity fails without partial allocation", failures);
    }
    nlohmann::ordered_json document = {
        {"schema", 1}, {"enabled", true},
        {"profiles", {{"reference", {{"properties", {{"ro.product.model", "VYG-AL00"}}},
                                    {"long_properties", {{key, value}}}}}}},
        {"targets", {{{"package", "dev.test.app"}, {"profile", "reference"}}}}
    };
    const auto selected = nativeprofile::select_profile(document.dump(), "dev.test.app", 0, "17");
    bool selected_long = false;
    for (const auto &property : selected.properties) if (property.first == key && property.second == value) selected_long = true;
    long_check(selected.matched && selected_long && selected.explicit_properties.count(key),
               "the real selector keeps extended read-only values and readable routing", failures);
    document["profiles"]["reference"]["long_properties"] = {{"persist.test.long", value}};
    long_check(!nativeprofile::valid_document(document), "extended values cannot target mutable property names", failures);
    document["profiles"]["reference"]["long_properties"] = {{key, std::string(4097, 'X')}};
    long_check(!nativeprofile::valid_document(document), "extended values remain bounded", failures);
    printf("long property failures=%d\n", failures);
    return failures ? 1 : 0;
}
