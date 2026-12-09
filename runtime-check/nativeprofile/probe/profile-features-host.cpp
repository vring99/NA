#include "backend_plan.hpp"
#include <cstdio>

/** Exercise selected-scheme behavior through production app selection and boot dependency resolution. */
int main() {
    using Json = nlohmann::ordered_json;
    const auto fixture = Json::parse(R"({"schema":1,"enabled":true,
      "profiles":{"full":{"cpu":"fixture_cpu","gpu":{"vendor":"vendor","model":"model"},
          "properties":{"ro.product.model":"Full"}},
        "plain":{"properties":{"ro.product.model":"Plain"}}},
      "targets":[{"package":"com.example.app","profile":"full"}]})");
    int checks = 0, failures = 0;
    const auto check = [&](bool ok, const char *name) {
        ++checks;
        if (!ok) { ++failures; std::printf("FAIL %s\n", name); }
    };
    nativeprofile::BackendPlan plan;
    for (bool cpu : {false, true}) for (bool gpu : {false, true}) {
        auto config = fixture;
        config["profiles"]["full"]["cpu_enabled"] = cpu;
        config["profiles"]["full"]["gpu_enabled"] = gpu;
        const auto original = config;
        check(nativeprofile::backend_plan(config, plan) && plan.cpu == cpu && !plan.gpu && plan.file_view,
              "each scheme controls boot dependencies independently");
        const auto selected = nativeprofile::select_profile(config.dump(), "com.example.app", 0);
        check(selected.matched && !selected.properties.empty() && selected.cpu_file.empty() == !cpu &&
              selected.gpu_vendor.empty() && selected.gpu_model.empty(),
              "app profile and boot plan agree on scheme switches");
        check(config == original, "disabled scheme retains configured CPU and GPU data");
    }
    auto config = fixture;
    config["targets"][0]["profile"] = "plain";
    check(nativeprofile::backend_plan(config, plan) && !plan.cpu && !plan.gpu && plan.file_view,
          "selecting a scheme with no CPU or GPU ignores data in unused schemes");
    config["profiles"]["plain"]["cpu_enabled"] = true;
    config["profiles"]["plain"]["gpu_enabled"] = true;
    check(nativeprofile::backend_plan(config, plan) && !plan.cpu && !plan.gpu,
          "enabled flags cannot invent missing CPU or GPU data");
    config = fixture;
    config["profiles"]["full"]["cpu_enabled"] = false;
    config["profiles"]["full"]["gpu_enabled"] = false;
    config["targets"].push_back({{"package", "com.example.plain"}, {"profile", "plain"}});
    check(nativeprofile::backend_plan(config, plan) && !plan.cpu && !plan.gpu,
          "disabled full scheme and property-only scheme request no dedicated KO");
    config["profiles"]["other"] = fixture["profiles"]["full"];
    config["targets"].push_back({{"package", "com.example.other"}, {"profile", "other"}});
    check(nativeprofile::backend_plan(config, plan) && plan.cpu && !plan.gpu,
          "another selected enabled scheme independently requests shared kernel availability");
    const auto disabled = nativeprofile::select_profile(config.dump(), "com.example.app", 0);
    const auto enabled = nativeprofile::select_profile(config.dump(), "com.example.other", 0);
    check(disabled.cpu_file.empty() && disabled.gpu_model.empty() && !enabled.cpu_file.empty() && enabled.gpu_model.empty(),
          "shared loaded backends do not enable features in disabled app schemes");
    config["targets"][2]["enabled"] = false;
    check(nativeprofile::backend_plan(config, plan) && !plan.cpu && !plan.gpu,
          "inactive target cannot force disabled-feature backends to load");
    for (const char *key : {"cpu_enabled", "gpu_enabled"}) {
        for (const auto &invalid : {Json(1), Json("false"), Json(nullptr), Json::object()}) {
            config = fixture; config["profiles"]["plain"][key] = invalid;
            check(!nativeprofile::valid_document(config), "unused scheme feature flags must also be booleans");
            check(!nativeprofile::backend_plan(config, plan) && !plan.cpu && !plan.gpu && !plan.file_view,
                  "invalid scheme cannot authorize a partial boot plan");
        }
    }
    config = fixture;
    config["profiles"]["full"]["gpu_enabled"] = false;
    config["profiles"]["full"].erase("gpu");
    config["profiles"]["full"]["device"] = {{"GPU_MODEL", "legacy model"}, {"GPU_VENDOR", "legacy vendor"}};
    check(nativeprofile::select_profile(config.dump(), "com.example.app", 0).gpu_model.empty(),
          "scheme GPU disabled covers legacy aliases too");
    config = fixture;
    config["cpu_enabled"] = false;
    config["gpu_enabled"] = false;
    config["profiles"]["full"]["cpu_enabled"] = true;
    config["profiles"]["full"]["gpu_enabled"] = true;
    check(nativeprofile::backend_plan(config, plan) && !plan.cpu && !plan.gpu,
          "explicit legacy global-off remains a compatibility master disable");
    std::printf("profile-feature checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
