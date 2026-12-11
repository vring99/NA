#include <cstdarg>
#include <cstdio>
#include <map>
#include <sys/stat.h>
#include "vendor_identity.hpp"
#include "property_area.hpp"
#include "backend_plan.hpp"
#include "property_context.hpp"

// Only Android's read-only property APIs are substituted; the edit planner and verifier are production source.
constexpr int ANDROID_LOG_WARN = 5;
constexpr size_t PROP_VALUE_MAX = 92;
constexpr const char *kTag = "host-test";
struct prop_info { std::string name, value; };
struct Mapping { uintptr_t start, end; unsigned long offset; std::string path; };
struct Edit { size_t offset; std::string key, value; bool remove = false; };
static std::vector<prop_info> properties;
static unsigned traversals = 0, checks = 0, failures = 0;
static int enumeration_result = 0;

/** Keep production diagnostic calls side-effect free in the host fixture. */
static int __android_log_print(int, const char *, const char *, ...) { return 0; }
/** Look up the fixture's current property record by its literal name. */
static const prop_info *__system_property_find(const char *name) {
    for (const auto &property : properties) if (property.name == name) return &property;
    return nullptr;
}
/** Exercise the real enumeration callbacks, including failure propagation. */
static int __system_property_foreach(void (*callback)(const prop_info *, void *), void *cookie) {
    ++traversals;
    for (const auto &property : properties) callback(&property, cookie);
    return enumeration_result;
}
/** Expose the actual fixture name/value to production removal policy callbacks. */
static void __system_property_read_callback(const prop_info *property,
    void (*callback)(void *, const char *, const char *, uint32_t), void *cookie) {
    callback(cookie, property->name.c_str(), property->value.c_str(), 0);
}
/** Supply deterministic immutable mapping boundaries for property record addresses. */
static std::vector<Mapping> property_mappings() {
    std::vector<Mapping> result;
    for (size_t index = 0; index < properties.size(); ++index) {
        const auto address = reinterpret_cast<uintptr_t>(&properties[index]);
        result.push_back({address, address + sizeof(prop_info), static_cast<unsigned long>(index * sizeof(prop_info)),
            "/dev/__properties__/fixture"});
    }
    return result;
}
/** Let the production planner resolve pointers through the fixture's mappings. */
static bool property_mappings_for(const std::vector<std::pair<const prop_info *, Edit>> &, std::vector<Mapping> &mappings) {
    mappings = property_mappings(); return true;
}
/** Context routing is unused by removal-only schemes. */
static std::string read_property_contexts() { return {}; }
/** Assignment routing has its own regression suite; reject unexpected use in this fixture. */
static bool private_property_routes(const std::string &, const std::set<std::string> &, std::string &,
    std::map<std::string, std::string> &, std::string &) { return false; }
#ifdef _WIN32
#define lstat stat
#endif
#include "property-removal-runtime.inc"

struct SharedStatus { int32_t property_result = -100, property_verified = 0; };
static unsigned publications = 0, waits = 0;
namespace nativeprofile::startup {
/** Observe the extracted worker's publication without altering app confirmation. */
static void publish(int32_t *field, int32_t value) { ++publications; *field = value; }
/** Substitute deterministic acknowledgment/failure/timeout outcomes for the worker's bounded wait. */
static int32_t await_change(int32_t *field, int32_t, int milliseconds) {
    ++waits;
    return milliseconds == 3000 ? *field : -99;
}
}
/** Execute the actual no-edit worker branch, retaining CPU namespace rejection and the app handshake. */
static int verify_unchanged(bool active, bool reserve_cpu, const nativeprofile::Profile &profile,
                            SharedStatus *status, int namespace_result) {
    int entered = -46, properties = -46;
    const auto enter = [&] { return active ? namespace_result : -46; };
#include "property-removal-no-edits.inc"
    return properties;
}

/** Report failures against independent expected edit sets. */
static void check(bool condition, const char *message) {
    ++checks;
    if (!condition) { ++failures; std::printf("FAIL %s\n", message); }
}
/** Require production traversal to use only the source group and skip enumeration for same-family or unknown sources. */
static void vendor_keyword_traversal() {
    using Json = nlohmann::ordered_json;
    const Json document = {{"property_removal_groups", {
        {"family_a", {{"brands", {"vivo", "iqoo"}}, {"keywords", {"vivo", "iqoo"}},
            {"properties", {"ro.example.own_v"}}}},
        {"family_b", {{"brands", {"oppo", "oneplus"}}, {"keywords", {"oppo", "oplus", "oneplus"}},
            {"properties", {"ro.example.own_o"}}}}}}};
    const Json scheme = {{"remove_property_groups", {"family_a", "family_b"}}};
    for (const auto &original : {"vivo", "iQOO", "OPPO", "OnePlus", "Unknown"}) {
        for (const auto &brand : {"vivo", "iQOO", "OPPO", "OnePlus", "HUAWEI"}) {
            nativeprofile::Profile profile;
            profile.matched = true;
            profile.properties = {{"ro.product.brand", brand}, {"ro.product.manufacturer", brand}};
            nativeprofile::resolve_property_removal_groups(profile, document, scheme, {original, original});
            properties = {{"log.tag.VivoProbe", "running"}, {"log.tag.IqooProbe", "running"},
                {"ro.example.vivo_name", "vivo phone"}, {"ro.example.iqoo_name", "iQOO phone"},
                {"log.tag.OnePlusProbe", "running"}, {"ro.example.oplus_name", "OPLUS phone"},
                {"ro.example.own_v", "keep"}, {"ro.example.own_o", "keep"},
                {"ro.unrelated", "keep"}};
            const bool vivo = (std::string(original) == "vivo" || std::string(original) == "iQOO") &&
                std::string(brand) != "vivo" && std::string(brand) != "iQOO";
            const bool oplus = (std::string(original) == "OPPO" || std::string(original) == "OnePlus") &&
                std::string(brand) != "OPPO" && std::string(brand) != "OnePlus";
            std::set<std::string> expected;
            if (vivo) expected.insert({"log.tag.VivoProbe", "log.tag.IqooProbe", "ro.example.vivo_name", "ro.example.iqoo_name", "ro.example.own_v"});
            if (oplus) expected.insert({"log.tag.OnePlusProbe", "ro.example.oplus_name", "ro.example.own_o"});
            traversals = 0;
            const auto edits = profile_edits(profile);
            std::set<std::string> removed;
            for (const auto &area : edits) for (const auto &edit : area.second)
                if (edit.remove) removed.insert(edit.key);
            check(traversals == (expected.empty() ? 0U : 1U) && removed == expected,
                "production planner only removes original-brand names, values and exact rules");
            check(vendor_properties_match(profile) == expected.empty(),
                "verifier only rejects fields covered by the resolved source group");
            check(traversals == (expected.empty() ? 0U : 2U),
                "same-family and unknown-source verification performs no removal enumeration");
            properties.erase(std::remove_if(properties.begin(), properties.end(),
                /** Apply the independently specified expected removals to the simulated view. */
                [&](const auto &property) { return expected.count(property.name); }), properties.end());
            check(vendor_properties_match(profile), "other manufacturers' fields pass the production verifier");
        }
    }
}

/** Request the backend only for matching source groups, retaining explicit rules, disable gates and rollback. */
static void group_backend_selection() {
    using Json = nlohmann::ordered_json;
    Json config = {{"schema", 1}, {"enabled", true}, {"property_removal_groups", {
        {"custom", {{"brands", {"Acme"}}, {"keywords", {"mystery_vendor"}}}}}},
        {"profiles", {{"cleanup", {{"remove_property_groups", {"custom"}}}}}},
        {"targets", {{{"package", "dev.test.app"}, {"profile", "cleanup"}, {"user", 0}}}}};
    const nativeprofile::DeviceIdentity source{"Acme", "Acme"};
    /** Route all backend checks through the same actual device identity as application selection. */
    const auto select = [&] { return nativeprofile::select_profile(config.dump(), "dev.test.app", 0, "", source); };
    auto profile = select();
    nativeprofile::BackendPlan plan;
    check(nativeprofile::backend_plan(config, plan, {"Other", "Other"}) && !plan.file_view &&
        !nativeprofile::property_view_requested(nativeprofile::select_profile(config.dump(), "dev.test.app", 0, "", {})),
        "unmatched or unknown source does not load another manufacturer's group backend");
    check(profile.matched && profile.grouped_property_removal && nativeprofile::property_view_requested(profile) &&
        nativeprofile::backend_plan(config, plan, source) && plan.file_view && !plan.cpu,
        "group-only keywords request the boot backend and application transaction");
    config["property_removal_groups"]["custom"]["keywords"] = Json::array();
    config["property_removal_groups"]["custom"]["properties"] = {"ro.custom.hidden"};
    profile = select();
    check(nativeprofile::property_view_requested(profile) && nativeprofile::backend_plan(config, plan, source) && plan.file_view,
        "group-only property patterns request the same backend without keywords");
    properties = {{"ro.custom.hidden", "source"}, {"ro.vivo.feature", "keep"}};
    auto rollback = profile; rollback.matched = false;
    check(profile_edits(rollback).empty() && vendor_properties_match(rollback),
        "grouped rollback preserves the source view");
    config["profiles"]["cleanup"]["remove_property_groups"] = Json::array();
    profile = select();
    check(!nativeprofile::property_view_requested(profile) && nativeprofile::backend_plan(config, plan, source) && !plan.file_view,
        "empty group selection without assignments requests no backend");
    config["profiles"]["cleanup"]["remove_property_groups"] = {"custom"};
    config["property_removal_groups"]["custom"]["properties"] = Json::array();
    check(nativeprofile::backend_plan(config, plan, source) && !plan.file_view,
        "an empty referenced group requests no backend");
    config["property_removal_groups"]["custom"]["keywords"] = {"mystery_vendor"};
    config["model_enabled"] = false;
    check(!select().matched && nativeprofile::backend_plan(config, plan, source) && !plan.file_view,
        "model disable blocks group-only work");
}

/** Execute production planning and verification for literal, keyword and same-family policies. */
int main() {
    using Json = nlohmann::ordered_json;
    Json config = {{"schema", 1}, {"enabled", true}, {"profiles", {{"cleanup", {
        {"remove_properties", {"ro.build.version.oplusrom", "ro.build.version.oplusrom.*"}}}}}},
        {"targets", {{{"package", "dev.test.app"}, {"profile", "cleanup"}, {"user", 0}}}}};
    auto profile = nativeprofile::select_profile(config.dump(), "dev.test.app", 0);
    check(profile.matched && profile.properties.empty(), "removal-only scheme selected without assignments");
    check(nativeprofile::property_view_requested(profile), "removal-only scheme requests a transaction");
    nativeprofile::BackendPlan plan;
    check(nativeprofile::backend_plan(config, plan) && plan.file_view && !plan.cpu && !plan.gpu,
        "removal-only scheme requests only the property backend at boot");
    properties = {{"ro.build.version.oplusrom", "16"}, {"ro.build.version.oplusrom.display", "ColorOS"},
        {"ro.build.version.oplusrom2", "keep"}, {"ro.build.version.release", "15"}};
    const auto edits = profile_edits(profile);
    check(traversals == 1, "removal-only planner traverses live properties");
    check(edits.size() == 1, "planner selects one changed property area");
    std::set<std::string> removed;
    for (const auto &area : edits) for (const auto &edit : area.second) {
        check(edit.remove && edit.value.empty(), "planned operation deletes rather than blanks");
        removed.insert(edit.key);
    }
    check(removed == std::set<std::string>{"ro.build.version.oplusrom", "ro.build.version.oplusrom.display"},
        "exact and descendant edits exclude unrelated properties");
    check(!vendor_properties_match(profile), "remaining configured removals reject verification");
    properties.erase(properties.begin(), properties.begin() + 2);
    check(vendor_properties_match(profile), "actual cleared view passes verification");
    enumeration_result = -1;
    check(!vendor_properties_match(profile), "enumeration failure cannot report success");
    enumeration_result = 0;
    check(profile_edits(profile).empty() && vendor_properties_match(profile), "absent removal keys already satisfy the requested view");
    auto rollback = profile; rollback.matched = false;
    properties.push_back({"ro.build.version.oplusrom", "16"});
    check(!nativeprofile::property_view_requested(rollback), "unmatched removal-only rollback does not request a new view");
    check(profile_edits(rollback).empty(), "rollback does not reapply removals");
    check(vendor_properties_match(rollback), "restored source properties remain accepted");
    SharedStatus status;
    status.property_verified = 1;
    check(verify_unchanged(true, false, profile, &status, -37) == 2 &&
        status.property_result == 1 && publications == 1 && waits == 1,
        "unchanged view still publishes readiness and requires app confirmation");
    for (const auto rejected : {0, -1}) {
        status = {}; status.property_verified = rejected;
        check(verify_unchanged(true, false, profile, &status, 1) == -60,
            "timeout or app rejection cannot acknowledge an unchanged view");
    }
    status = {}; status.property_verified = 1;
    check(verify_unchanged(false, false, profile, &status, 1) == -46 && status.property_result == -100,
        "disabled module cannot publish no-edit success");
    profile.cpu_file = "fixture";
    check(verify_unchanged(true, true, profile, &status, -37) == -37 && status.property_result == -100,
        "CPU namespace rejection still blocks no-edit verification");
    check(verify_unchanged(true, true, profile, &status, 1) == 2,
        "CPU namespace success retains the property acknowledgment");
    config["model_enabled"] = false;
    check(!nativeprofile::property_view_requested(nativeprofile::select_profile(config.dump(), "dev.test.app", 0)),
        "model master disable blocks cleanup-only work");
    check(nativeprofile::backend_plan(config, plan) && !plan.file_view && !plan.cpu && !plan.gpu,
        "model master disable blocks removal backend loading");
    config.erase("model_enabled");
    config["profiles"]["cleanup"].erase("remove_properties");
    config["profiles"]["cleanup"]["remove_property_keywords"] = {"NuBiA", "红魔"};
    profile = nativeprofile::select_profile(config.dump(), "dev.test.app", 0);
    check(profile.matched && profile.properties.empty() && nativeprofile::property_view_requested(profile),
        "keyword-only scheme requests a transaction without identity assignments");
    check(nativeprofile::backend_plan(config, plan) && plan.file_view && !plan.cpu && !plan.gpu,
        "keyword-only scheme requests the property backend at boot");
    properties = {{"init.svc.nubiahealthd", "running"}, {"ro.example.name", "红魔 phone"}, {"ro.unrelated", "keep"}};
    traversals = 0;
    const auto keyword_edits = profile_edits(profile);
    removed.clear();
    for (const auto &area : keyword_edits) for (const auto &edit : area.second) if (edit.remove) removed.insert(edit.key);
    check(traversals == 1 && removed == std::set<std::string>{"init.svc.nubiahealthd", "ro.example.name"},
        "production planner removes keyword names and values while preserving unrelated fields");
    check(!vendor_properties_match(profile), "remaining keyword properties reject verification");
    properties.erase(properties.begin(), properties.begin() + 2);
    check(vendor_properties_match(profile), "verified keyword-only view contains no matched fields");
    auto keyword_rollback = profile; keyword_rollback.matched = false;
    properties.push_back({"init.svc.nubiahealthd", "running"});
    check(profile_edits(keyword_rollback).empty() && vendor_properties_match(keyword_rollback),
        "keyword-only rollback preserves original fields");
    config["profiles"]["cleanup"]["remove_property_keywords"] = Json::array();
    profile = nativeprofile::select_profile(config.dump(), "dev.test.app", 0);
    check(!nativeprofile::property_view_requested(profile) &&
        nativeprofile::backend_plan(config, plan) && !plan.file_view && profile_edits(profile).empty(),
        "empty keyword-only scheme requests no backend and performs no edits");
    vendor_keyword_traversal();
    group_backend_selection();
    std::printf("property-removal-runtime: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
