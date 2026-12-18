#include "backend_plan.hpp"
#include "process_route.hpp"
#include "vendor_identity.hpp"
#include "android_version_sync.hpp"
#include <cstdio>

/** Exercise the CPU/model dependency through real selection, boot planning and version export. */
int main() {
    using Json = nlohmann::ordered_json;
    const auto fixture = Json::parse(R"({"schema":1,"enabled":true,
      "profiles":{"full":{"cpu":"fixture_cpu","cpu_enabled":true,"properties":{
        "ro.product.model":"Fixture","ro.product.brand":"HUAWEI","ro.build.version.release":"15",
        "ro.soc.manufacturer":"HiSilicon"}}},
      "targets":[{"package":"com.example.app","profile":"full"}]})");
    int checks = 0, failures = 0;
    const auto check = [&](bool ok, const char *name) {
        ++checks;
        if (!ok) { ++failures; std::printf("FAIL %s\n", name); }
    };
    for (bool model : {false, true}) for (bool cpu : {false, true}) {
        auto config = fixture;
        config["enabled"] = model || cpu;
        config["model_enabled"] = model;
        config["cpu_enabled"] = cpu;
        const auto unchanged = config;
        nativeprofile::BackendPlan plan;
        const auto selected = nativeprofile::select_profile(config.dump(), "com.example.app", 0);
        check(nativeprofile::valid_document(config), "independent choices remain valid");
        check(selected.matched == model, "model is required to select target");
        check(selected.properties.empty() == !model, "CPU-only never prepares identity assignments");
        check(selected.cpu_file.empty() == !(model && cpu), "CPU requires model and CPU consent");
        check(nativeprofile::backend_plan(config, plan) && plan.cpu == (model && cpu) &&
            plan.file_view == model, "model-off never requests CPU or file-view backends");
        const auto leader = nativeprofile::select_process_profile(config.dump(), "com.example.app_zygote", 0, true);
        check(leader.cpu_file.empty() && leader.matched == model, "CPU-only skips the child-zygote leader");
        if (!model) {
            check(nativeprofile::vendor_policy(selected) == nativeprofile::VendorPolicy::unchanged &&
                nativeprofile::xiaomi_policy(selected) == nativeprofile::XiaomiPolicy::unchanged,
                "CPU-only never clears original vendor identity");
        }
        std::string rules, error;
        check(nativeprofile::version_sync::resolve_rs_versions(config, rules, error) &&
            rules == (model ? "com.example.app=15.0.0\n" : ""),
            "CPU-only never exports the scheme Android version to RS");
        check(config == unchanged, "selection never rewrites the saved scheme");
    }
    auto config = fixture;
    config["enabled"] = false;
    config["cpu_enabled"] = true;
    check(!nativeprofile::select_profile(config.dump(), "com.example.app", 0).matched,
          "legacy global disable remains authoritative");
    config = fixture;
    check(!nativeprofile::select_profile(config.dump(), "com.example.app", 0).properties.empty(),
          "legacy documents without model flag keep their behavior");
    config["model_enabled"] = false;
    config["profiles"]["full"]["cpu_enabled"] = false;
    check(!nativeprofile::select_profile(config.dump(), "com.example.app", 0).matched,
          "CPU-only respects a scheme CPU disable");
    config["profiles"]["full"]["cpu_enabled"] = true;
    config["targets"][0]["cpu"] = false;
    check(!nativeprofile::select_profile(config.dump(), "com.example.app", 0).matched,
          "CPU-only respects a target CPU disable");
#ifdef NA_TEST_INSTALL_DEFAULTS
    for (bool model : {false, true}) for (bool cpu : {false, true}) {
        config = fixture;
        nativeprofile::set_feature_choices(config, model, cpu);
        check(config["enabled"] == model && config["model_enabled"] == model &&
              config["cpu_enabled"] == (model && cpu) && config["profiles"] == fixture["profiles"],
              "installer defaults preserve scheme data and enforce model dependency");
    }
#endif
    for (const auto &invalid : {Json(1), Json("false"), Json(nullptr), Json::object()}) {
        config = fixture; config["model_enabled"] = invalid;
        check(!nativeprofile::valid_document(config), "model flag must be boolean");
    }
    std::printf("independent-cpu checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
