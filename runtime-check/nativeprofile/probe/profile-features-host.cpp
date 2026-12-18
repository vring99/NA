#include "backend_plan.hpp"
#include <cstdio>

/** Exercise scheme CPU/SYS defaults, explicit user overrides and matching boot dependencies. */
int main() {
    using Json = nlohmann::ordered_json;
    const auto fixture = Json::parse(R"({"schema":1,"enabled":true,
      "profiles":{"full":{"cpu":"fixture_cpu",
          "properties":{"ro.product.model":"Full"}},
        "plain":{"properties":{"ro.product.model":"Plain"}}},
      "targets":[{"package":"com.example.app","profile":"full"}]})");
    int checks = 0, failures = 0;
    const auto check = [&](bool ok, const char *name) {
        ++checks;
        if (!ok) { ++failures; std::printf("FAIL %s\n", name); }
    };
    nativeprofile::BackendPlan plan;
    for (bool cpu : {false, true}) {
        auto config = fixture;
        config["profiles"]["full"]["cpu_enabled"] = cpu;
        const auto original = config;
        check(nativeprofile::backend_plan(config, plan) && plan.cpu == cpu && plan.file_view,
              "each scheme controls boot dependencies independently");
        const auto selected = nativeprofile::select_profile(config.dump(), "com.example.app", 0);
        check(selected.matched && !selected.properties.empty() && selected.cpu_file.empty() == !cpu,
              "app profile and boot plan agree on scheme switches");
        check(config == original, "disabled scheme retains configured CPU data");
    }
    auto config = fixture;
    config["targets"][0]["profile"] = "plain";
    check(nativeprofile::backend_plan(config, plan) && !plan.cpu && plan.file_view,
          "selecting a scheme with no CPU ignores data in unused schemes");
    config["profiles"]["plain"]["cpu_enabled"] = true;
    check(nativeprofile::backend_plan(config, plan) && !plan.cpu,
          "enabled flags cannot invent missing CPU data");
    config = fixture;
    config["profiles"]["full"]["cpu_enabled"] = false;
    config["targets"].push_back({{"package", "com.example.plain"}, {"profile", "plain"}});
    check(nativeprofile::backend_plan(config, plan) && !plan.cpu,
          "disabled full scheme and property-only scheme request no dedicated KO");
    config["profiles"]["other"] = fixture["profiles"]["full"];
    config["targets"].push_back({{"package", "com.example.other"}, {"profile", "other"}});
    check(nativeprofile::backend_plan(config, plan) && plan.cpu,
          "another selected enabled scheme independently requests shared kernel availability");
    const auto disabled = nativeprofile::select_profile(config.dump(), "com.example.app", 0);
    const auto enabled = nativeprofile::select_profile(config.dump(), "com.example.other", 0);
    check(disabled.cpu_file.empty() && !enabled.cpu_file.empty(),
          "shared loaded backends do not enable features in disabled app schemes");
    config["targets"][2]["enabled"] = false;
    check(nativeprofile::backend_plan(config, plan) && !plan.cpu,
          "inactive target cannot force disabled-feature backends to load");
    for (const char *key : {"cpu_enabled", "sys_enabled"}) {
        for (const auto &invalid : {Json(1), Json("false"), Json(nullptr), Json::object()}) {
            config = fixture; config["profiles"]["plain"][key] = invalid;
            check(!nativeprofile::valid_document(config), "unused scheme feature flags must also be booleans");
            check(!nativeprofile::backend_plan(config, plan) && !plan.cpu && !plan.file_view,
                  "invalid scheme cannot authorize a partial boot plan");
        }
    }
    config = fixture;
    config = fixture;
    config["cpu_enabled"] = false;
    config["profiles"]["full"]["cpu_enabled"] = true;
    check(nativeprofile::backend_plan(config, plan) && !plan.cpu,
          "explicit legacy global-off remains a compatibility master disable");
    config = fixture;
    auto &local = config["profiles"]["local"];
    local = {{"label", "Local CPU"}, {"follow_device", true}, {"cpu", "fixture_cpu"},
             {"sys_enabled", true}, {"cpu_sysfs", {
                 {"cpu0/regs/identification/midr_el1", "midr\n"},
                 {"cpu0/regs/identification/revidr_el1", "revidr\n"},
                 {"cpu0/regs/identification/smidr_el1", "smidr\n"}}}};
    const auto register_nodes = local["cpu_sysfs"];
    config["targets"][0]["profile"] = "local";
    const auto unchanged = config;
    auto selected = nativeprofile::select_profile_document(config, "com.example.app", 0);
    check(selected.matched && selected.sys_enabled && selected.cpu_sysfs.size() == 3 &&
          selected.properties.empty() && selected.java_build.empty() && !selected.defer_brand &&
          !selected.huawei_framework.enabled && !nativeprofile::property_view_requested(selected),
          "local CPU scheme opts in to exactly its SYS records without model or Java hooks");
    check(nativeprofile::backend_plan(config, plan) && plan.cpu && plan.file_view && plan.cpu_directory,
          "scheme SYS default requests its real directory backend");
    check(config == unchanged, "scheme SYS default never rewrites user settings");
    config["sys_enabled"] = false;
    selected = nativeprofile::select_profile_document(config, "com.example.app", 0);
    check(selected.matched && !selected.sys_enabled && selected.cpu_sysfs.empty() &&
          nativeprofile::backend_plan(config, plan) && plan.cpu && plan.cpu_directory,
          "explicit global SYS off withdraws the view while retaining the backend for later activation");
    config.erase("sys_enabled");
    config["targets"][0]["cpu"] = false;
    selected = nativeprofile::select_profile_document(config, "com.example.app", 0);
    check(!selected.matched && selected.cpu_file.empty() && selected.cpu_sysfs.empty() &&
          nativeprofile::backend_plan(config, plan) && !plan.cpu && !plan.cpu_directory,
          "per-app CPU off also withdraws the CPU-only SYS view");
    config["targets"][0].erase("cpu");
    config["targets"][0]["profile"] = "full";
    config["profiles"]["full"]["cpu_sysfs"] = register_nodes;
    selected = nativeprofile::select_profile_document(config, "com.example.app", 0);
    check(selected.matched && !selected.properties.empty() && !selected.sys_enabled && selected.cpu_sysfs.empty() &&
          nativeprofile::backend_plan(config, plan) && plan.cpu && plan.cpu_directory,
          "an unused local SYS default cannot enable SYS for another scheme");
    config["sys_enabled"] = true;
    selected = nativeprofile::select_profile_document(config, "com.example.app", 0);
    check(selected.sys_enabled && selected.cpu_sysfs.size() == 3 &&
          nativeprofile::backend_plan(config, plan) && plan.cpu_directory,
          "explicit global SYS on retains the legacy model-plus-CPU behavior");
    std::printf("profile-feature checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
