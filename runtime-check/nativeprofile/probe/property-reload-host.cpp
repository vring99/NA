#include <algorithm>
#include <cstdarg>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <vector>
#include "vendor_identity.hpp"
#include "property_area.hpp"
#include "debug_log.hpp"

constexpr size_t PROP_VALUE_MAX = 92, kAreaSize = 8192;
constexpr int ANDROID_LOG_INFO = 4, ANDROID_LOG_WARN = 5;
constexpr const char *kTag = "NATIVEPROFILE";
struct Mapping { uintptr_t start, end; unsigned long offset; std::string path; };
struct Edit { size_t offset; std::string key, value; bool remove = false; };
struct FakeStat { unsigned st_mode; long long st_size; };
struct Slot { size_t area, offset; bool readable = true, mapped = true; };
struct Area { char live[kAreaSize]{}, bound[kAreaSize]{}; };
std::vector<std::unique_ptr<Area>> areas;
std::map<std::string, Slot> slots;
std::map<std::string, std::string> getter_overrides;
std::string logs;
int remaps = 0;
int fixed_attempts = 0, clone_attempts = 0, fail_fixed_at = 0, fail_clone_at = 0;
bool fail_restore = false;
bool context_reloaded = false;
int context_calls = 0, context_result = 0;
std::set<int> denied_areas;
std::set<void *> temporary_maps, original_clones;
namespace area_fixture {
#include "property-area-fixture.inc"
}

/** Record exact production diagnostics without requiring Android logd. */
int __android_log_print(int, const char *, const char *format, ...) {
    char buffer[2048];
    va_list args;
    va_start(args, format);
    const int result = vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    logs += std::string(buffer) + '\n';
    return result;
}

/** Model bionic denying a property after the app changes UID/SELinux context. */
const void *__system_property_find(const char *key) {
    const auto found = slots.find(key);
    if (found == slots.end() || !found->second.readable) return nullptr;
    const auto &slot = found->second;
    return (context_reloaded ? areas[slot.area]->bound : areas[slot.area]->live) + slot.offset;
}

/** Model bionic reopening its context, retaining old mappings but resolving new record locations. */
int fake_context_reload() {
    ++context_calls;
    if (context_result) return context_result;
    slots.clear();
    for (size_t index = 0; index < areas.size(); ++index) {
        if (denied_areas.count(static_cast<int>(index))) continue;
        const char *bytes = areas[index]->bound;
        const auto word = [&](size_t at) { uint32_t value; memcpy(&value, bytes + at, 4); return value; };
        if (word(8) != 0x504f5250) continue;
        std::vector<size_t> nodes{0};
        while (!nodes.empty()) {
            const auto node = nodes.back(); nodes.pop_back();
            if (const auto record = word(128 + node + 4)) slots[bytes + 128 + record + 96] = {index, 128 + record};
            for (const size_t link : {8U, 12U, 16U}) if (const auto next = word(128 + node + link)) nodes.push_back(next);
        }
    }
    context_reloaded = true;
    return 0;
}

/** Enumerate the current fixture context using the same removal policy as the Android adapter. */
bool vendor_properties_match(const nativeprofile::Profile &profile) {
    for (const auto &slot : slots)
        if (slot.second.readable && nativeprofile::remove_vendor_property(profile, slot.first)) return false;
    return true;
}

/** Read actual remapped bytes; inaccessible properties return an empty value like bionic. */
int __system_property_get(const char *key, char *value) {
    const auto *record = static_cast<const char *>(__system_property_find(key));
    const auto overridden = getter_overrides.find(key);
    const std::string result = overridden != getter_overrides.end() ? overridden->second : record ? record + 4 : "";
    strcpy(value, result.c_str());
    return static_cast<int>(result.size());
}

/** Resolve only accessible property pointers into areas visible in the app's maps. */
std::map<std::string, std::vector<Edit>> profile_edits(const nativeprofile::Profile &profile,
                                                   const std::vector<Mapping> & = {}) {
    std::map<std::string, std::vector<Edit>> result;
    for (const auto &property : profile.properties) {
        const auto found = slots.find(property.first);
        if (found == slots.end()) continue;
        const auto &slot = found->second;
        if (slot.readable && slot.mapped)
            result[std::to_string(slot.area)].push_back({slot.offset, property.first, property.second});
    }
    return result;
}

/** Expose the real fixture buffers as mapped address ranges. */
std::vector<Mapping> property_mappings() {
    std::vector<Mapping> result;
    std::set<size_t> visible;
    for (const auto &entry : slots) if (entry.second.readable && entry.second.mapped) visible.insert(entry.second.area);
    for (size_t index : visible) {
        const auto start = reinterpret_cast<uintptr_t>(areas[index]->live);
        result.push_back({start, start + kAreaSize, 0, std::to_string(index)});
    }
    return result;
}

/** Return an area index as the fixture's file descriptor. */
int fake_open(const char *name, int) {
    const int fd = std::stoi(name);
    if (denied_areas.count(fd)) { errno = EACCES; return -1; }
    return fd;
}
/** Describe an immutable property file of the same size as its mapping. */
int fake_fstat(int, FakeStat *value) { value->st_mode = 0444; value->st_size = kAreaSize; return 0; }
/** Fixture descriptors have no external resources. */
int fake_close(int) { return 0; }
/** Stage fresh bound bytes independently from the app's current memory. */
void *fake_mmap(void *, size_t size, int, int, int fd, unsigned long offset) {
    auto *bytes = new char[size];
    memcpy(bytes, areas.at(fd)->bound + offset, size);
    temporary_maps.insert(bytes);
    return bytes;
}
/** Model shared-VMA duplication and inject a fixed-move failure without changing the source mapping. */
void *fake_mremap(void *source, size_t old_size, size_t new_size, int, void *target = nullptr) {
    if (old_size == 0) {
        if (++clone_attempts == fail_clone_at) { errno = ENOMEM; return reinterpret_cast<void *>(-1); }
        auto *copy = new char[new_size];
        memcpy(copy, source, new_size);
        temporary_maps.insert(copy);
        original_clones.insert(copy);
        return copy;
    }
    if (++fixed_attempts == fail_fixed_at) { errno = ENOMEM; return reinterpret_cast<void *>(-1); }
    if (fail_restore && original_clones.count(source)) { errno = ENOMEM; return reinterpret_cast<void *>(-1); }
    memcpy(target, source, new_size);
    temporary_maps.erase(source);
    original_clones.erase(source);
    delete[] static_cast<char *>(source);
    ++remaps;
    return target;
}
/** Discard an uncommitted mapping after validation fails. */
int fake_munmap(void *value, size_t) {
    temporary_maps.erase(value);
    original_clones.erase(value);
    delete[] static_cast<char *>(value);
    return 0;
}

#define O_RDONLY 0
#define O_CLOEXEC 0
#define O_NOFOLLOW 0
#define PROT_READ 0
#define MAP_SHARED 0
#define MREMAP_MAYMOVE 0
#define MREMAP_FIXED 0
#define MAP_FAILED reinterpret_cast<void *>(-1)
#define S_ISREG(mode) true
#define open fake_open
#define fstat fake_fstat
#define stat FakeStat
#define close fake_close
#define mmap fake_mmap
#define mremap fake_mremap
#define munmap fake_munmap
#include "property-reload-under-test.inc"
#undef open
#undef fstat
#undef stat
#undef close
#undef mmap
#undef mremap
#undef munmap

/** Recreate configured standard fields in five areas plus optional identity areas. */
void fixture(const nativeprofile::Profile &profile) {
    areas.clear(); slots.clear(); getter_overrides.clear(); logs.clear(); remaps = 0;
    fixed_attempts = clone_attempts = fail_fixed_at = fail_clone_at = 0;
    fail_restore = false;
    context_reloaded = false; context_calls = context_result = 0; denied_areas.clear();
    for (size_t index = 0; index < 13; ++index) areas.emplace_back(new Area);
    size_t standard = 0, optional = 5;
    std::map<size_t, size_t> offsets;
    for (const auto &property : profile.properties) {
        const bool identity = property.first == "ro.vendor.oplus.regionmark" || property.first.rfind("ro.vivo.", 0) == 0 || property.first.rfind("persist.sys.identifierid", 0) == 0;
        const size_t area = identity ? optional++ : standard++ % 5;
        const size_t offset = offsets[area]; offsets[area] += 256;
        slots[property.first] = {area, offset};
        strcpy(areas[area]->live + offset + 4, "original");
        strcpy(areas[area]->live + offset + 96, property.first.c_str());
        strcpy(areas[area]->bound + offset + 4, property.second.c_str());
        strcpy(areas[area]->bound + offset + 96, property.first.c_str());
    }
}

/** Count failures while allowing every independent regression case to execute. */
void check(bool condition, const char *name, int &failures) {
    printf("%s: %s\n", condition ? "PASS" : "FAIL", name);
    if (!condition) { ++failures; fputs(logs.c_str(), stdout); }
}

/** Verify every original property and an unconfigured byte survived a rejected mapping transaction. */
bool original_view_intact() {
    for (const auto &entry : slots) {
        const auto &slot = entry.second;
        if (strcmp(areas[slot.area]->live + slot.offset + 4, "original")) return false;
    }
    for (const auto &area : areas) if (area->live[kAreaSize - 1] != 'Q') return false;
    return true;
}

/** Regress explicit SDK/release values, absent aliases, inherited versions, and mandatory core property verification. */
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    std::ifstream config(argv[1]);
    const std::string text((std::istreambuf_iterator<char>(config)), std::istreambuf_iterator<char>());
    auto document = nlohmann::ordered_json::parse(text);
    document["profiles"]["huawei_sca_al00"]["device"]["ANDROID_VERSION"] = "14";
    auto profile = nativeprofile::select_profile(document.dump(), "com.liuzh.deviceinfo", 0);
    nativeprofile::add_vendor_identity_overrides(profile, 1);
    const size_t profile_count = profile.properties.size();
    int failures = 0;
    check(profile_count >= 24, "profile includes partition-scoped product fields", failures);
    fixture(profile);
    check(reload_bound_areas(profile) == static_cast<int>(profile_count) && properties_match(profile), "all readable fields are replaced and verified", failures);
    char release[PROP_VALUE_MAX]{};
    __system_property_get("ro.build.version.release", release);
    check(std::string(release) == "14", "explicit Android version survives property remapping independently of fingerprint", failures);
    char sdk[PROP_VALUE_MAX]{}, full[PROP_VALUE_MAX]{}, alias[PROP_VALUE_MAX]{};
    __system_property_get("ro.build.version.sdk", sdk);
    __system_property_get("ro.build.version.sdk_full", full);
    __system_property_get("ro.build.version.release_or_codename", alias);
    check(std::string(sdk) == "34" && std::string(full) == "34.0" && std::string(alias) == "14",
          "native SDK and release alias follow the explicit Android version", failures);
    check(logs.find("HUAWEI/SCA-AL00")==std::string::npos && logs.find("Kirin 9030S")==std::string::npos,
          "successful Debug verification does not write cloud values to logs", failures);

    for (int failed_move : {1, 2, 5}) {
        fixture(profile);
        for (auto &area : areas) area->live[kAreaSize - 1] = 'Q';
        fail_fixed_at = failed_move;
        check(reload_bound_areas(profile) == -1 && original_view_intact(),
              "a rejected fixed remap preserves all original property mappings", failures);
        check(temporary_maps.empty(), "rejected remap releases staged and backup mappings", failures);
    }
    fixture(profile);
    for (auto &area : areas) area->live[kAreaSize - 1] = 'Q';
    fail_clone_at = 2;
    check(reload_bound_areas(profile) == -1 && remaps == 0 && original_view_intact(),
          "failure to retain an original VMA rejects the transaction before any replacement", failures);
    check(temporary_maps.empty(), "backup failure releases every temporary mapping", failures);

    fixture(profile);
    for (auto &area : areas) area->live[kAreaSize - 1] = 'Q';
    fail_fixed_at = 2;
    fail_restore = true;
    check(reload_bound_areas(profile) == -2 && !original_view_intact(),
          "failed restoration is distinguished from a fully rolled-back rejection", failures);
    check(temporary_maps.empty() && original_clones.empty(),
          "failed restoration still releases all temporary VMA references", failures);

    fixture(profile);
    for (const auto &entry : std::vector<std::pair<const char *, const char *>>{
             {"ro.board.platform", "mt6895"}, {"ro.soc.model", "Dimensity 8100"}, {"ro.soc.manufacturer", "MediaTek"}}) {
        const auto slot = slots.at(entry.first);
        strcpy(areas[slot.area]->live + slot.offset + 4, entry.second);
    }
    char platform[PROP_VALUE_MAX]{}, soc[PROP_VALUE_MAX]{}, manufacturer[PROP_VALUE_MAX]{};
    const auto platform_count = reload_bound_areas(profile);
    __system_property_get("ro.board.platform", platform);
    __system_property_get("ro.soc.model", soc);
    __system_property_get("ro.soc.manufacturer", manufacturer);
    check(platform_count == static_cast<int>(profile_count) && std::string(platform) == "Kirin 9030S" &&
          std::string(soc) == "Kirin 9030S" && std::string(manufacturer) == "HiSilicon",
          "MediaTek platform, SoC model and manufacturer all follow the selected Kirin profile", failures);

    fixture(profile);
    slots["ro.vendor.oplus.regionmark"].readable = false;
    check(reload_bound_areas(profile) == static_cast<int>(profile_count - 1) && remaps == 5 && properties_match(profile), "unreadable OPLUS identity does not roll back core mappings", failures);

    for (const char *missing : {"ro.build.version.sdk_full", "ro.build.version.release_or_codename", "ro.build.version.release_or_preview_display", "all"}) {
        fixture(profile);
        for (const char *key : {"ro.build.version.sdk_full", "ro.build.version.release_or_codename", "ro.build.version.release_or_preview_display"})
            if (std::string(missing) == "all" || std::string(missing) == key) slots.erase(key);
        auto older = profile;
        omit_unavailable_version_aliases(older);
        const int expected = static_cast<int>(profile_count - (std::string(missing) == "all" ? 3 : 1));
        check(older.properties.size() == static_cast<size_t>(expected) && reload_bound_areas(older) == expected && properties_match(older),
              "absent optional version aliases do not reject older Android core fields", failures);
        __system_property_get("ro.build.version.sdk", sdk);
        check(std::string(sdk) == "34", "core SDK still changes when version aliases are absent", failures);
    }

    fixture(profile);
    auto lost_alias = profile;
    omit_unavailable_version_aliases(lost_alias);
    slots["ro.build.version.sdk_full"].readable = false;
    check(reload_bound_areas(lost_alias) == -1 && remaps == 0,
          "alias visible before specialization remains subject to verification", failures);

    fixture(profile);
    slots.erase("ro.build.version.sdk");
    auto missing_sdk = profile;
    omit_unavailable_version_aliases(missing_sdk);
    check(missing_sdk.properties.size() == profile_count && reload_bound_areas(missing_sdk) == -1 && remaps == 0,
          "missing core SDK is never treated as optional", failures);

    fixture(profile);
    getter_overrides["ro.build.version.sdk"] = "36";
    check(reload_bound_areas(profile) == static_cast<int>(profile_count) && !properties_match(profile),
          "native SDK that stays at Android 16 is rejected before Java fields change", failures);

    fixture(profile);
    slots["ro.build.fingerprint"].readable = false;
    check(reload_bound_areas(profile) == -1 && remaps == 0, "missing Fingerprint still rejects every staged mapping", failures);

    fixture(profile);
    slots["ro.vendor.oplus.regionmark"].mapped = false;
    check(reload_bound_areas(profile) == -1 && remaps == 0, "readable OPLUS property without mapping still fails", failures);

    fixture(profile);
    const auto fingerprint = slots.at("ro.build.fingerprint");
    areas[fingerprint.area]->bound[fingerprint.offset + 4] = 'X';
    check(reload_bound_areas(profile) == -1 && remaps == 0, "incorrect bound bytes cannot be reported as success", failures);
    check(logs.find("HUAWEI/SCA-AL00")==std::string::npos, "mapping failures do not leak configured fingerprints", failures);

    fixture(profile);
    getter_overrides["ro.product.model"] = "OPD2404";
    check(reload_bound_areas(profile) == static_cast<int>(profile_count) && !properties_match(profile), "final real getter must match configured model", failures);
    check(logs.find("SCA-AL00")==std::string::npos && logs.find("OPD2404")==std::string::npos,
          "getter failures do not persist device or cloud model values", failures);

    auto nonempty = profile;
    nativeprofile::set_property(nonempty, "ro.vendor.oplus.regionmark", "CN");
    fixture(nonempty);
    slots["ro.vendor.oplus.regionmark"].readable = false;
    check(reload_bound_areas(nonempty) == static_cast<int>(profile_count - 1) && !properties_match(nonempty), "unreadable property cannot verify a nonempty expected value", failures);

    auto rollback = profile;
    for (auto &property : rollback.properties) property.second = "original";
    fixture(rollback);
    slots["ro.vendor.oplus.regionmark"].readable = false;
    strcpy(areas[slots["ro.product.model"].area]->live + slots["ro.product.model"].offset + 4, "SCA-AL00");
    char restored[PROP_VALUE_MAX]{};
    const auto restored_count = reload_bound_areas(rollback);
    __system_property_get("ro.product.model", restored);
    check(restored_count == static_cast<int>(profile_count - 1) && std::string(restored) == "original", "rollback restores visible fields despite inaccessible identity", failures);

    auto vivo = profile;
    nativeprofile::add_vivo_identity_overrides(vivo, nativeprofile::vivo_identity_mask);
    fixture(vivo);
    for (const char *key : nativeprofile::vivo_identity_keys) slots[key].readable = false;
    check(reload_bound_areas(vivo) == static_cast<int>(profile_count) && properties_match(vivo), "Vivo identity access changes follow the same scoped rule", failures);

    document["profiles"]["huawei_sca_al00"]["device"].erase("ANDROID_VERSION");
    auto inherited = nativeprofile::select_profile(document.dump(), "com.liuzh.deviceinfo", 0);
    nativeprofile::add_vendor_identity_overrides(inherited, 1);
    auto system = inherited;
    nativeprofile::set_property(system, "ro.build.version.release", "16");
    fixture(system);
    const auto release_slot = slots.at("ro.build.version.release");
    strcpy(areas[release_slot.area]->live + release_slot.offset + 4, "16");
    const auto inherited_count = reload_bound_areas(inherited);
    __system_property_get("ro.build.version.release", release);
    check(inherited_count == static_cast<int>(profile_count - 5) && properties_match(inherited) && std::string(release) == "16",
          "unconfigured Android version preserves system bytes while adjacent properties are remapped", failures);
    document["profiles"]["huawei_sca_al00"]["device"]["FINGERPRINT"] = "HUAWEI/SCA-AL00/SCA-AL00:${ANDROID_VERSION}/OHOS.6.1.1.125/6.1.1.125:user/release-keys";
    auto dynamic = nativeprofile::select_profile(document.dump(), "com.liuzh.deviceinfo", 0, "16");
    auto dynamic_system = dynamic;
    nativeprofile::set_property(dynamic_system, "ro.build.version.release", "16");
    fixture(dynamic_system);
    const auto dynamic_release = slots.at("ro.build.version.release");
    strcpy(areas[dynamic_release.area]->live + dynamic_release.offset + 4, "16");
    const auto dynamic_count = reload_bound_areas(dynamic);
    char actual_fingerprint[PROP_VALUE_MAX]{};
    __system_property_get("ro.build.fingerprint", actual_fingerprint);
    __system_property_get("ro.build.version.release", release);
    check(dynamic.matched && dynamic_count > 0 && properties_match(dynamic) && std::string(release) == "16" &&
          std::string(actual_fingerprint) == "HUAWEI/SCA-AL00/SCA-AL00:16/OHOS.6.1.1.125/6.1.1.125:user/release-keys",
          "system-version template reaches the property getter and preserves the original Android release", failures);
    check(temporary_maps.empty() && original_clones.empty(), "all property reload paths release temporary mappings", failures);
    nativeprofile::Profile compact;
    compact.matched = true;
    compact.properties = {{"ro.product.brand", "HUAWEI"}};
    fixture(compact);
    area_fixture::Fixture original_area;
    original_area.add("ro.oplus.feature", "1");
    original_area.add("ro.product.brand", "HUAWEI");
    auto rebuilt = original_area.bytes;
    nativeprofile::property_area::remove(rebuilt, {"ro.oplus.feature"});
    memcpy(areas[0]->live, original_area.bytes.data(), kAreaSize);
    memcpy(areas[0]->bound, rebuilt.data(), kAreaSize);
    slots["ro.product.brand"] = {0, 128 + original_area.records.at("ro.product.brand")};
    const auto old_offset = slots["ro.product.brand"].offset;
    check(reload_rebuilt_properties(compact, {"0"}, fake_context_reload) == 1 && properties_match(compact) &&
          slots["ro.product.brand"].offset != old_offset && remaps == 0 &&
          !memcmp(areas[0]->live, original_area.bytes.data(), kAreaSize),
          "relocated records are re-resolved by name instead of compared at obsolete offsets", failures);
    check(reload_rebuilt_properties(compact, {"0"}, fake_context_reload) == 1 && context_calls == 2,
          "repeated context reload obtains current records without fixed-address remapping", failures);
    check(reload_rebuilt_properties(compact, {"0"}, nullptr) < 0 && context_calls == 2,
          "missing system reload API cannot accept a rebuilt view", failures);
    context_result = -1;
    check(reload_rebuilt_properties(compact, {"0"}, fake_context_reload) < 0,
          "system reload failure cannot be acknowledged as a verified view", failures);
    context_result = 0;
    memcpy(areas[0]->bound, original_area.bytes.data(), kAreaSize);
    auto restore_profile = compact; restore_profile.matched = false;
    check(reload_rebuilt_properties(restore_profile, {"0"}, fake_context_reload, false) == 1 &&
          slots.count("ro.oplus.feature") && slots["ro.product.brand"].offset == old_offset,
          "rollback reopens original context and restores deletion-only entries", failures);
    const int calls = context_calls;
    check(reload_rebuilt_properties(compact, {"0"}, fake_context_reload) < 0 && context_calls == calls,
          "foreign vendor records are rejected before switching contexts", failures);
    memcpy(areas[0]->bound, rebuilt.data(), kAreaSize);
    uint32_t used; memcpy(&used, areas[0]->bound, 4); used += 4; memcpy(areas[0]->bound, &used, 4);
    check(reload_rebuilt_properties(compact, {"0"}, fake_context_reload) < 0 && context_calls == calls,
          "an unreachable allocation rejects the staged view before bionic parses it", failures);
    memcpy(areas[0]->bound, rebuilt.data(), kAreaSize);
    getter_overrides["ro.product.brand"] = "OnePlus";
    check(reload_rebuilt_properties(compact, {"0"}, fake_context_reload) < 0,
          "real getter mismatch rejects an otherwise valid rebuilt file", failures);
    getter_overrides.clear(); denied_areas.insert(0);
    check(reload_rebuilt_properties(compact, {"0"}, fake_context_reload) < 0,
          "inaccessible mandatory identity never passes verification", failures);
    denied_areas.clear(); denied_areas.insert(1);
    auto optional = compact;
    optional.properties.push_back({"ro.vendor.oplus.regionmark", ""});
    check(reload_rebuilt_properties(optional, {"0", "1"}, fake_context_reload) == 1,
          "post-specialization denial of an optional empty identity does not reject core fields", failures);
    check(temporary_maps.empty() && remaps == 0, "context reload releases validation maps without touching old VMAs", failures);
    printf("property reload failures=%d\n", failures);
    return failures ? 1 : 0;
}
