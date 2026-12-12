#include <cstdio>
#include "profile.hpp"
#include "sysfs-identity.hpp"

/** Count failed expectations without treating malformed fixtures as a successful profile. */
static int check(bool value, const char *name) {
    std::printf("%s %s\n", value ? "PASS" : "FAIL", name);
    return value ? 0 : 1;
}

/** Keep legacy GPU data inert while retaining family mapping, CPU selection and validation. */
int main() {
    auto document = nlohmann::ordered_json::parse(R"({"schema":1,"enabled":true,"profiles":{"test":{"device":{"MODEL":"Test","HARDWARE":"Test CPU","SOC_MANUFACTURER":"Test Vendor"},"cpu":"test_cpu"}},"targets":[{"package":"dev.test.app","profile":"test"}]})");
    auto &device = document["profiles"]["test"]["device"];
    int failures = check(nativeprofile::valid_document(document), "legacy_profile_without_gpu");
    device["GPU_MODEL"] = "Test GPU";
    device["GPU_VENDOR"] = "Test Graphics Vendor";
    failures += check(nativeprofile::valid_document(document), "dedicated_gpu_field_accepted");
    auto selected = nativeprofile::select_profile(document.dump(), "dev.test.app", 0);
    failures += check(selected.matched && selected.cpu_file == "test_cpu", "gpu_preserves_profile_and_cpu_selection");
    failures += check(!nativeprofile::select_profile(document.dump(), "dev.other.app", 0).matched, "gpu_preserves_package_scope");
    failures += check(selected.gpu_model.empty(), "retired_gpu_model_is_not_selected");
    failures += check(selected.gpu_vendor.empty(), "retired_gpu_vendor_is_not_selected");
    const auto views = nativeprofile::file_view::sysfs_identity(selected);
    failures += check(views.size() == 1 && views[0].value == "Test Vendor\n" && !views[0].deny_read, "only_soc_family_is_replaced");
    for (const auto &property : selected.properties)
        failures += check(property.first != "ro.gpu.model" && property.second != "Test GPU", "gpu_is_not_an_invented_android_property");
    for (const auto &value : {nlohmann::ordered_json(7), nlohmann::ordered_json("bad\nvalue"),
                              nlohmann::ordered_json(std::string(92, 'x'))}) {
        device["GPU_MODEL"] = value;
        failures += check(!nativeprofile::valid_document(document), "gpu_rejects_invalid_input");
    }
    device["GPU_MODEL"] = "";
    device["GPU_VENDOR"] = "bad\nvalue";
    failures += check(!nativeprofile::valid_document(document), "gpu_vendor_rejects_newlines");
    device["GPU_VENDOR"] = "";
    failures += check(nativeprofile::valid_document(document), "empty_gpu_is_compatible");
    selected = nativeprofile::select_profile(document.dump(), "dev.test.app", 0);
    const auto without_gpu = nativeprofile::file_view::sysfs_identity(selected);
    failures += check(selected.gpu_model.empty() && without_gpu.size() == 1,
                      "gpu_is_untouched_without_optional_gpu_config");
    std::printf("file_view_profile_failures=%d\n", failures);
    return failures ? 1 : 0;
}
