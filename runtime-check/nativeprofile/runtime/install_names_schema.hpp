#pragma once
#include "auth_protocol.hpp"
#include <array>
#include <map>
#include <set>

namespace nativeprofile::install_names {
constexpr const char *kModule = "/data/adb/modules/native_profile";
constexpr const char *kFilename = ".install-names.json";
constexpr const char *kProtocol = "nativeprofile.install-names.v3";
constexpr const char *kLegacyProtocol = "nativeprofile.install-names.v2";
enum Role : size_t {
    ModuleFileView, ModuleCpu, ModuleNamespace, ModuleSusfs,
    DeviceFileView, DeviceNamespace, DeviceSusfs, CpuControl, CpuDataPrefix,
    ModuleCpuDirectory, DeviceCpuDirectory, RoleCount
};
constexpr size_t kLegacyRoles = ModuleCpuDirectory;
constexpr std::array<const char *, RoleCount> kRoles = {
    "module_file_view", "module_cpu_provider", "module_namespace_verifier", "module_susfs",
    "device_file_view", "device_namespace_verifier", "device_susfs", "cpu_control", "cpu_data_prefix",
    "module_cpu_directory", "device_cpu_directory"
};
constexpr std::array<size_t, RoleCount> kLengths = {12, 15, 21, 15, 12, 21, 12, 32, 12, 22, 22};
constexpr size_t kEntropyBytes = 16 * (RoleCount + 1);

struct Names {
    std::string install_id, key_binding;
    std::array<std::string, RoleCount> values;
    bool directory_roles = true;
    /** Older signed mappings retain their original claims and cannot select a fixed CPU-directory device. */
    size_t role_count() const { return directory_roles ? RoleCount : kLegacyRoles; }
    /** Return a generated basename; callers add only their fixed kernel filesystem root. */
    const std::string &value(Role role) const { return values[role]; }
    /** Derive the complete data prefix from this installation, with no fixed basename prefix. */
    std::string cpu_prefix() const { return value(CpuDataPrefix) + "_"; }
    /** Keep data outside paths; the channel selects an installation, never grants permission. */
    std::string device(Role role) const { return value(role).empty() ? std::string() : "/dev/" + value(role); }
};

/** Require exact bounded role names and reject collisions before any kernel path is constructed. */
inline bool valid(const Names &names) {
    std::string decoded;
    if (names.install_id.size() != 32 || !auth::unhex(names.install_id, decoded)) return false;
    std::set<std::string> unique;
    for (size_t role = names.role_count(); role < RoleCount; ++role)
        if (!names.values[role].empty()) return false;
    for (size_t role = 0; role < names.role_count(); ++role) {
        const auto &name = names.values[role];
        if (name.size() != kLengths[role]) return false;
        if (role == CpuControl) {
            if (!auth::unhex(name, decoded)) return false;
        } else {
            if (name.front() < 'a' || name.front() > 'z') return false;
            for (const char ch : name)
                if (!((ch >= 'a' && ch <= 'z') || (ch >= '2' && ch <= '7'))) return false;
        }
        if (!unique.insert(name).second) return false;
    }
    return true;
}

/** Consume independent entropy for every role; module metadata keeps its original field lengths. */
inline bool from_entropy(const std::string &entropy, Names &out) {
    if (entropy.size() != kEntropyBytes) return false;
    Names candidate;
    candidate.install_id = auth::hex(entropy.substr(0, 16));
    constexpr char alphabet[] = "abcdefghijklmnopqrstuvwxyz234567";
    for (size_t role = 0; role < RoleCount; ++role) {
        const auto block = entropy.substr(16 * (role + 1), 16);
        auto &name = candidate.values[role];
        if (role == CpuControl) { name = auth::hex(block); continue; }
        uint32_t bits = 0;
        unsigned available = 0;
        for (const unsigned char byte : block) {
            bits = (bits << 8) | byte;
            available += 8;
            while (available >= 5 && name.size() < kLengths[role]) {
                available -= 5;
                name.push_back(alphabet[(bits >> available) & 31]);
            }
            if (name.size() == kLengths[role]) break;
        }
        if (name.front() >= '2' && name.front() <= '7') name.front() = 'a' + name.front() - '2';
    }
    if (!valid(candidate)) return false;
    out = std::move(candidate);
    return true;
}

/** Canonicalize the complete installation mapping before authenticating it with the existing config key. */
inline auth::Json claims(const Names &names) {
    auth::Json roles = auth::Json::object();
    for (size_t role = 0; role < names.role_count(); ++role) roles[kRoles[role]] = names.values[role];
    return {{"protocol", names.directory_roles ? kProtocol : kLegacyProtocol},
        {"install_id", names.install_id}, {"names", roles}};
}

/** Bind names to the protected local configuration key without changing encrypted configuration bytes. */
inline std::string binding(const Names &names, const std::string &key) {
    if (!valid(names) || key.size() != 32) return {};
    return auth::hmac_sha256(key, std::string(names.directory_roles ? kProtocol : kLegacyProtocol) +
        "\n" + claims(names).dump());
}

/** Parse the complete schema; duplicate JSON keys, unknown roles and partial mappings are rejected. */
inline bool parse(const std::string &bytes, Names &out) {
    if (bytes.empty() || bytes.size() > 8192) return false;
    bool duplicate = false;
    std::map<int, std::set<std::string>> keys;
    auto callback = [&](int depth, auth::Json::parse_event_t event, auth::Json &item) {
        if (event == auth::Json::parse_event_t::object_start) keys[depth + 1].clear();
        if (event == auth::Json::parse_event_t::key && !keys[depth].insert(item.get<std::string>()).second)
            duplicate = true;
        return true;
    };
    const auto document = auth::Json::parse(bytes, callback, false);
    if (duplicate || !document.is_object() || document.size() != 4 ||
        (document.value("protocol", auth::Json()) != kProtocol &&
         document.value("protocol", auth::Json()) != kLegacyProtocol) ||
        !document.contains("install_id") || !document["install_id"].is_string() ||
        !document.contains("key_binding") || !document["key_binding"].is_string() ||
        !document.contains("names") || !document["names"].is_object()) return false;
    Names candidate;
    candidate.directory_roles = document["protocol"] == kProtocol;
    if (document["names"].size() != candidate.role_count()) return false;
    candidate.install_id = document["install_id"].get<std::string>();
    candidate.key_binding = document["key_binding"].get<std::string>();
    std::string decoded;
    if (candidate.key_binding.size() != 64 || !auth::unhex(candidate.key_binding, decoded)) return false;
    for (size_t role = 0; role < candidate.role_count(); ++role) {
        const auto entry = document["names"].find(kRoles[role]);
        if (entry == document["names"].end() || !entry->is_string()) return false;
        candidate.values[role] = entry->get<std::string>();
    }
    if (!valid(candidate)) return false;
    out = std::move(candidate);
    return true;
}

/** Serialize only complete authenticated state; names remain identifiers rather than authorization secrets. */
inline std::string serialize(const Names &names) {
    if (!valid(names) || names.key_binding.size() != 64) return {};
    auto document = claims(names);
    document["key_binding"] = names.key_binding;
    return document.dump(2) + "\n";
}

} // namespace nativeprofile::install_names
