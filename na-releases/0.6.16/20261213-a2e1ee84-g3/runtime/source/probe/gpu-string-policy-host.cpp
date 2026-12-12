#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>
#include "gpu-metadata-under-test.hpp"

static unsigned checks = 0, failures = 0;

/** Record observable string behavior without calling the implementation's parser or intern table. */
static void check(bool ok, const char *name) {
    ++checks;
    if (!ok) { ++failures; std::printf("FAIL %s\n", name); }
}

/** Compare the public result while keeping the old null-producing control safe to execute. */
static bool same(const unsigned char *value, const char *expected) {
    return value && !std::strcmp(reinterpret_cast<const char *>(value), expected);
}

/** Exercise real production metadata calls with engine-style queries, context versions and concurrent readers. */
int main() {
    using namespace nativeprofile::gpu_redaction;
    const auto *vendor = reinterpret_cast<const unsigned char *>("Provider Vendor");
    const auto *renderer = reinterpret_cast<const unsigned char *>("Provider GPU 999");
    requested.store(false);
    check(metadata(0x1f00, vendor) == vendor, "disabled_policy_preserves_provider_pointer");
    requested.store(true);
    check(same(metadata(0x1f00, vendor), ""), "valid_vendor_is_empty_nonnull_string");
    check(same(metadata(0x1f01, renderer), ""), "ue4_renderer_contains_receives_nonnull_string");
    const auto *extensions = reinterpret_cast<const unsigned char *>("GL_EXT_real_capability GL_OES_other");
    check(metadata(0x1f03, extensions) == extensions, "extension_capability_pointer_unchanged");
    for (unsigned key : {0x1f00U, 0x1f01U, 0x1f02U, 0x8b8cU, 0xffffffffU})
        check(metadata(key, nullptr) == nullptr, "genuine_provider_null_preserved");
    check(metadata(0xffffffffU, extensions) == extensions, "unrelated_provider_value_unchanged");
    struct Case { unsigned key; const char *raw; const char *public_value; };
    const Case cases[] = {
        {0x1f02, "OpenGL ES 3.2 V@999 DriverBuild123", "OpenGL ES 3.2"},
        {0x1f02, "OpenGL ES 2.0 Vendor", "OpenGL ES 2.0"},
        {0x1f02, "OpenGL ES-CM 1.1 Driver", "OpenGL ES-CM 1.1"},
        {0x1f02, "OpenGL ES-CL 1.0 Vendor", "OpenGL ES-CL 1.0"},
        {0x1f02, "OpenGL ES 3.2.7 Vendor", "OpenGL ES 3.2.7"},
        {0x1f02, "OpenGL ES 3.1", "OpenGL ES 3.1"},
        {0x8b8c, "OpenGL ES GLSL ES 3.20 V@999 Vendor", "OpenGL ES GLSL ES 3.20"},
        {0x8b8c, "OpenGL ES GLSL ES 1.00", "OpenGL ES GLSL ES 1.00"},
        {0x8b8c, "4.60 Driver", "4.60"},
        {0x1f02, "4.6.0 Vendor", "4.6.0"},
        {0x1f02, "OpenGL ES broken Vendor", ""},
        {0x1f02, "OpenGL ES 3.Vendor", ""},
        {0x1f02, "OpenGL ES 3.2Vendor", ""},
        {0x1f02, "OpenGL ES 3.2. Driver", ""},
        {0x1f02, "OpenGL ES 3.2.1.9 Vendor", ""},
        {0x1f02, "OpenGL ES 333333333333333333333333333333333333333333333333333333333333.2 Vendor", ""},
        {0x8b8c, "Vendor secret version", ""},
        {0x1f02, "", ""},
    };
    for (const auto &row : cases)
        check(same(metadata(row.key, reinterpret_cast<const unsigned char *>(row.raw)), row.public_value),
              "genuine_api_version_without_driver_suffix");
    auto transient = std::string("OpenGL ES 3.2 Provider Lifetime Marker");
    const auto *retained = metadata(0x1f02, reinterpret_cast<const unsigned char *>(transient.c_str()));
    transient.assign(256, 'x');
    check(same(retained, "OpenGL ES 3.2"), "public_version_outlives_provider_buffer");
    std::atomic<unsigned> errors{0};
    std::vector<std::thread> readers;
    for (unsigned worker = 0; worker < 16; ++worker) readers.emplace_back([&] {
        for (unsigned iteration = 0; iteration < 2000; ++iteration) {
            const auto *out = metadata(0x1f02, reinterpret_cast<const unsigned char *>("OpenGL ES 3.1 OtherDriver"));
            if (!same(out, "OpenGL ES 3.1") || !same(retained, "OpenGL ES 3.2")) ++errors;
        }
    });
    for (auto &reader : readers) reader.join();
    check(!errors.load(), "32000_concurrent_version_queries_preserve_context_values");
    errno = EBUSY;
    (void)metadata(0x1f02, reinterpret_cast<const unsigned char *>("OpenGL ES 3.2 Build"));
    check(errno == EBUSY, "string_policy_preserves_errno");
    check(identity_reads.load() > 0, "actual_production_policy_exercised");
    requested.store(false);
    check(metadata(0x1f01, renderer) == renderer, "disable_restores_original_identity_pointer");
#ifdef NATIVEPROFILE_GPU_METADATA_CAPTURE_TEST
    RuntimeMetadata capture;
    std::strcpy(capture.vendor, "HUAWEI");
    std::strcpy(capture.renderer, "Maleoon 910");
    std::strcpy(capture.version, "OpenGL ES 3.2 V100R001C10B221.5cd68d95315e3cece69a81c878716db9ef4ece94");
    std::strcpy(capture.shading_language_version, "OpenGL ES GLSL ES 3.20");
    check(configure_metadata(capture), "accept_bounded_selected_profile_capture");
    requested.store(true);
    check(same(metadata(0x1f00, vendor), "HUAWEI"), "captured_vendor_is_not_empty_or_null");
    check(same(metadata(0x1f01, renderer), "Maleoon 910"), "captured_renderer_is_available_to_ue4_contains");
    check(same(metadata(0x1f02, reinterpret_cast<const unsigned char *>("OpenGL ES 3.2 OtherDriver")), capture.version),
          "matching_real_api_version_uses_exact_captured_string");
    check(same(metadata(0x1f02, reinterpret_cast<const unsigned char *>("OpenGL ES 2.0 OtherDriver")), "OpenGL ES 2.0"),
          "lower_context_does_not_claim_captured_higher_api");
    check(same(metadata(0x8b8c, reinterpret_cast<const unsigned char *>("OpenGL ES GLSL ES 3.20 OtherDriver")), capture.shading_language_version),
          "matching_shader_api_uses_exact_captured_string");
    check(metadata(0x1f01, nullptr) == nullptr, "captured_identity_does_not_invent_a_current_context");
    check(metadata(0x1f03, extensions) == extensions, "capture_does_not_replace_driver_extensions");
    std::memset(capture.vendor, 0, sizeof(capture.vendor));
    check(same(metadata(0x1f00, vendor), "HUAWEI"), "helper_owns_copy_after_caller_buffer_changes");
    auto invalid = RuntimeMetadata{};
    invalid.size = sizeof(RuntimeMetadata) - 1;
    check(!configure_metadata(invalid), "reject_metadata_abi_size_mismatch");
    invalid = RuntimeMetadata{};
    std::memset(invalid.vendor, 'x', sizeof(invalid.vendor));
    check(!configure_metadata(invalid), "reject_unterminated_capture_string");
    invalid = RuntimeMetadata{};
    std::strcpy(invalid.renderer, "line\nbreak");
    check(!configure_metadata(invalid), "reject_control_bytes_before_publication");
    check(same(metadata(0x1f01, renderer), "Maleoon 910"), "rejected_metadata_keeps_previous_owned_values");
    check(configure_metadata(RuntimeMetadata{}), "empty_metadata_retains_compatible_privacy_fallback");
#endif
    std::printf("GPU_STRING_COMPATIBILITY checks=%u failures=%u\n", checks, failures);
    return failures ? 1 : 0;
}
