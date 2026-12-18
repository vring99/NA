#include "install_names_schema.hpp"
#include <cstdio>
#include <cstring>

static unsigned checks, failures;
/** Emit only test labels; generated installation names never enter the test report. */
static void check(bool ok, const char *label) {
    ++checks;
    if (!ok) ++failures;
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", label);
}

/** Exercise the production generator, strict JSON parser and config-key binding without a device. */
int main() {
    using namespace nativeprofile;
    using namespace install_names;
    std::string entropy(kEntropyBytes, '\0');
    for (size_t i = 0; i < entropy.size(); ++i) entropy[i] = static_cast<char>(i * 37 + i / 16);
    Names names, parsed;
    check(from_entropy(entropy, names), "generate_complete_installation");
    for (size_t role = 0; role < RoleCount; ++role)
        check(names.values[role].size() == kLengths[role], "role_fits_compiled_metadata");
    check(names.cpu_prefix() == names.value(CpuDataPrefix) + "_", "cpu_name_uses_only_installation_config");
    const std::string key(32, 'k');
    names.key_binding = binding(names, key);
    check(names.key_binding.size() == 64 && names.key_binding != binding(names, std::string(32, 'q')),
          "mapping_is_bound_to_the_config_key");
    const auto encoded = serialize(names);
    check(parse(encoded, parsed) && serialize(parsed) == encoded, "round_trip_complete_mapping");
    Names legacy = names;
    legacy.directory_roles = false;
    legacy.values[ModuleCpuDirectory].clear();
    legacy.values[DeviceCpuDirectory].clear();
    legacy.key_binding = binding(legacy, key);
    const auto legacy_bytes = serialize(legacy);
    check(parse(legacy_bytes, parsed) && !parsed.directory_roles && serialize(parsed) == legacy_bytes &&
          parsed.key_binding == binding(parsed, key), "legacy_mapping_keeps_exact_signed_claims");
    check(parsed.device(DeviceCpuDirectory).empty(), "legacy_mapping_cannot_fall_back_to_fixed_directory_device");
    check(parse(encoded, parsed), "new_mapping_restored_after_legacy_comparison");
    Names next;
    entropy[0] ^= 1;
    entropy[16] ^= 1;
    check(from_entropy(entropy, next) && next.install_id != names.install_id &&
          next.values[0] != names.values[0], "new_installation_receives_new_identity");
    check(!from_entropy(entropy.substr(1), next), "short_entropy_refused");
    auto document = auth::Json::parse(encoded);
    const auto preserved = serialize(parsed);
    for (const auto &bad : {"../outside", "/proc/example", "x;command", "ABCDEF234567", "short"}) {
        auto invalid = document;
        invalid["names"]["module_file_view"] = bad;
        check(!parse(invalid.dump(), parsed) && serialize(parsed) == preserved, "invalid_name_cannot_publish_partial_state");
    }
    auto invalid = document;
    invalid["names"]["device_file_view"] = invalid["names"]["module_file_view"];
    check(!parse(invalid.dump(), parsed), "duplicate_names_refused");
    invalid = document;
    invalid["names"].erase("module_susfs");
    check(!parse(invalid.dump(), parsed), "missing_role_refused");
    invalid = document;
    invalid["names"].erase("device_cpu_directory");
    check(!parse(invalid.dump(), parsed), "new_mapping_requires_directory_device");
    invalid = document;
    invalid["names"]["unexpected"] = "abcdefghijkl";
    check(!parse(invalid.dump(), parsed), "unknown_role_refused");
    invalid = document;
    invalid["names"]["cpu_control"] = 42;
    check(!parse(invalid.dump(), parsed), "wrong_json_type_refused");
    invalid = document;
    invalid["key_binding"] = "invalid";
    check(!parse(invalid.dump(), parsed), "malformed_binding_refused");
    invalid = document;
    invalid["protocol"] = "nativeprofile.install-names.v1";
    check(!parse(invalid.dump(), parsed), "unauthenticated_prototype_refused");
    auto duplicate = encoded;
    duplicate.insert(duplicate.find('{') + 1, "\"install_id\":\"00000000000000000000000000000000\",");
    check(!parse(duplicate, parsed), "duplicate_top_level_json_key_refused");
    duplicate = encoded;
    auto role = duplicate.find("\"module_cpu_provider\"");
    duplicate.insert(role, "\"module_cpu_provider\":\"abcdefghijklmno\",");
    check(!parse(duplicate, parsed), "duplicate_nested_json_key_refused");
    check(!parse(encoded + "garbage", parsed), "trailing_content_refused");
    const std::string rfc_key(20, '\x0b');
    check(auth::hmac_sha256(rfc_key, "Hi There") ==
          "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
          "production_hmac_matches_rfc4231");
    std::printf("checks=%u failures=%u\n", checks, failures);
    return failures ? 1 : 0;
}

