#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <sys/stat.h>
#include "vendor_identity.hpp"
#include "property_area.hpp"
#include "property_context.hpp"
#include "property_context_overlay.hpp"

constexpr size_t PROP_VALUE_MAX = 92;
constexpr int ANDROID_LOG_WARN = 5;
constexpr const char *kTag = "test";
constexpr int O_RDONLY = 0, O_CLOEXEC = 0, O_NOFOLLOW = 0;
struct prop_info { std::string key, value; };
struct Mapping { uintptr_t start, end; unsigned long offset; std::string path; };
struct Edit { size_t offset; std::string key, value; bool remove = false; };
std::map<std::string, prop_info> live;
std::string metadata;
bool context_available = true;
namespace fixture {
#include "property-area-fixture.inc"
}

/** Serve only the immutable property-context metadata expected by the real runtime reader. */
int fake_open(const char *path, int) { return std::string(path) == "/dev/__properties__/property_info" ? 7 : -1; }
/** Release the fixture reader without touching host descriptors. */
int fake_close(int) { return 0; }
/** Return immutable Android-sized metadata for the reader. */
int fake_fstat(int, struct stat *result) { *result = {}; result->st_mode = S_IFREG | 0444; result->st_size = metadata.size(); return 0; }
/** Expose existing property areas only when their device context is available. */
int fake_lstat(const char *, struct stat *result) {
    *result = {}; result->st_mode = S_IFREG | 0444;
    return context_available ? 0 : -1;
}
/** Read the borrowed serialized metadata using production bounds and offsets. */
long long fake_pread(int, void *buffer, size_t length, long long offset) {
    if (offset < 0 || static_cast<size_t>(offset) > metadata.size()) return -1;
    const auto count = std::min(length, metadata.size() - static_cast<size_t>(offset));
    memcpy(buffer, metadata.data() + offset, count); return static_cast<long long>(count);
}
/** Ignore log transport while retaining the actual refusal branch. */
int __android_log_print(int, const char *, const char *, ...) { return 0; }
/** Model an absent key separately from a present key with an empty value. */
const prop_info *__system_property_find(const char *key) {
    const auto found = live.find(key); return found == live.end() ? nullptr : &found->second;
}
/** Enumerate original values so configured keys and genuine removals share the real decision path. */
int __system_property_foreach(void (*callback)(const prop_info *, void *), void *cookie) {
    for (const auto &[key, value] : live) callback(&value, cookie);
    return 0;
}
/** Supply one original property value to the production vendor-removal callback. */
void __system_property_read_callback(const prop_info *property, void (*callback)(void *, const char *, const char *, uint32_t), void *cookie) {
    callback(cookie, property->key.c_str(), property->value.c_str(), 0);
}
/** Give every existing record its own deterministic mapped area for edit-path assertions. */
bool property_mappings_for(const std::vector<std::pair<const prop_info *, Edit>> &pointers, std::vector<Mapping> &mappings) {
    for (const auto &pointer : pointers) {
        const auto address = reinterpret_cast<uintptr_t>(pointer.first);
        mappings.push_back({address, address + sizeof(prop_info), 0, "/dev/__properties__/" + pointer.second.key});
    }
    return true;
}
/** Keep the adaptive fallback deterministic if no record pointers exist. */
std::vector<Mapping> property_mappings() { return {}; }

#define open fake_open
#define close fake_close
#define fstat fake_fstat
#define lstat fake_lstat
#define pread fake_pread
#include "configured-property-edits-under-test.inc"
#undef open
#undef close
#undef fstat
#undef lstat
#undef pread
#include "configured-property-write-under-test.inc"

/** Replay legacy, mixed and literal selections through production routing, including restricted and absent aliases. */
unsigned selected_profile_routes() {
    auto document = nlohmann::ordered_json::parse(R"({"schema":1,"enabled":true,"cpu_enabled":true,
        "profiles":{"legacy":{"device":{"BRAND":"HUAWEI","MANUFACTURER":"HUAWEI","MODEL":"SCA-AL00",
        "DEVICE":"SCA-AL00","PRODUCT":"SCA-AL00","FINGERPRINT":"HUAWEI/SCA-AL00/SCA-AL00:15/id/1:user/release-keys"},
        "cpu":"kirin_9030s"}},"targets":[{"package":"dev.test.app","profile":"legacy","user":0}]})");
    const auto original_live = live;
    unsigned failures = 0, checked = 0;
    for (unsigned format = 0; format < 3; ++format) {
        auto &scheme = document["profiles"]["legacy"];
        if (format == 1) scheme["properties"] = {{"ro.product.bootimage.brand", "Configured"}, {"ro.vendor.optional", ""}};
        if (format == 2) {
            scheme.erase("device");
            scheme["properties"] = {{"ro.product.brand", "HUAWEI"}, {"ro.product.model", "SCA-AL00"},
                {"ro.build.fingerprint", "HUAWEI/SCA-AL00/SCA-AL00:15/id/1:user/release-keys"}};
        }
        const auto profile = nativeprofile::select_profile(document.dump(), "dev.test.app", 0, "17");
        failures += !profile.matched || profile.cpu_file != "kirin_9030s";
        const auto unchanged = document.dump();
        // The readable route must cover resolved settings even when the original record is restricted or absent.
        live = {{"ro.product.bootimage.brand", {"ro.product.bootimage.brand", "original"}}};
        for (unsigned missing = 0; missing < 2; ++missing) {
            if (missing) live.clear();
            const auto edits = profile_edits(profile);
            const auto overlay = edits.find("/dev/__properties__/property_info");
            if (overlay == edits.end()) { ++failures; continue; }
            nativeprofile::property_context::Reader reader(overlay->second.front().value);
            for (const auto &property : profile.properties) {
                ++checked;
                if (!profile.explicit_properties.count(property.first) ||
                    reader.context(property.first) != "u:object_r:exported_system_prop:s0") {
                    printf("FAIL selected format=%u missing=%u key=%s route_unconfigured=1\n", format, missing, property.first.c_str());
                    ++failures;
                }
                bool written = false;
                for (const auto &[path, changes] : edits) for (const auto &edit : changes)
                    if (!edit.remove && edit.key == property.first && edit.value == property.second) written = true;
                failures += !written;
            }
        }
        auto cleanup = profile;
        nativeprofile::add_vendor_identity_overrides(cleanup, 15);
        for (const auto &property : cleanup.properties)
            if (property.first.find("oplus") != std::string::npos)
                failures += cleanup.explicit_properties.count(property.first) != 0;
        failures += document.dump() != unchanged;
    }
    live = original_live;
    printf("selected-property routes failures=%u checks=%u\n", failures, checked);
    return failures;
}

/** Exercise actual runtime grouping and writes, including absent keys, configured empties and legacy removals. */
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    std::ifstream input(argv[1], std::ios::binary); std::stringstream buffer; buffer << input.rdbuf(); metadata = buffer.str();
    nativeprofile::Profile profile; profile.matched = true;
    profile.properties = {{"ro.product.brand", "HUAWEI"}, {"ro.vendor.oplus.market.name", "configured"},
                          {"ro.vendor.new_key", ""}, {"ro.unscoped.value", "value"}};
    for (const auto &property : profile.properties) profile.explicit_properties.insert(property.first);
    live = {{"ro.product.brand", {"ro.product.brand", "OnePlus"}},
            {"ro.vendor.oplus.market.name", {"ro.vendor.oplus.market.name", "old"}},
            {"ro.vendor.oplus.unconfigured", {"ro.vendor.oplus.unconfigured", "old"}}};
    const auto edits = profile_edits(profile);
    unsigned failures = 0, additions = 0, values = 0, removals = 0;
    for (const auto &[path, changes] : edits) for (const auto &edit : changes) {
        if (edit.remove) { ++removals; failures += edit.key != "ro.vendor.oplus.unconfigured" && edit.key != "ro.vendor.oplus.market.name"; continue; }
        if (edit.key.empty()) {
            auto copied = metadata;
            failures += !write_property(copied.data(), copied.size(), edit) || copied != edit.value;
            for (const auto &key : profile.explicit_properties) {
                nativeprofile::property_context::Reader reader(copied);
                failures += reader.context(key) != "u:object_r:exported_system_prop:s0";
            }
            nativeprofile::property_context::Reader unchanged(copied);
            failures += unchanged.context("ro.vendor.other") != "u:object_r:vendor_prop:s0";
            continue;
        }
        ++values;
        if (edit.offset != SIZE_MAX) continue;
        ++additions;
        failures += path != "/dev/__properties__/u:object_r:exported_system_prop:s0";
        fixture::Fixture area;
        failures += !write_property(area.bytes.data(), area.bytes.size(), edit);
        failures += !fixture::find(area.bytes, edit.key);
        std::vector<nativeprofile::property_area::Entry> entries;
        failures += !nativeprofile::property_area::inspect(area.bytes.data(), area.bytes.size(), entries);
        failures += entries.size() != 1 || std::string(area.bytes.c_str() + entries.front().record + 4) != edit.value;
    }
    failures += additions != 2 || values != 4 || removals != 1;
    context_available = false;
    const auto rejected = profile_edits(profile);
    unsigned unresolved = 0;
    for (const auto &[path, changes] : rejected) for (const auto &edit : changes) unresolved += edit.offset == SIZE_MAX;
    failures += unresolved != 1;
    // A different key set cannot reuse the old exact exceptions, even when every source byte is unchanged.
    auto reduced = profile; reduced.explicit_properties.erase("ro.vendor.new_key");
    const auto reduced_edits = profile_edits(reduced);
    const auto &metadata_edit = reduced_edits.at("/dev/__properties__/property_info").front();
    nativeprofile::property_context::Reader reduced_reader(metadata_edit.value);
    failures += reduced_reader.context("ro.vendor.new_key") != "u:object_r:vendor_prop:s0";
    const auto good = metadata;
    metadata[8] ^= 1;
    failures += !profile_edits(profile).empty();
    metadata = good;
    context_available = true;
    failures += selected_profile_routes();
    printf("production configured-property edits failures=%u additions=%u values=%u removals=%u\n", failures, additions, values, removals);
    return failures ? 1 : 0;
}
