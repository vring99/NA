#include "backend_plan.hpp"
#include <cstdio>

/** Exercise model and CPU boot requirements through the production selector. */
int main() {
    using Json = nlohmann::ordered_json;
    const auto fixture = Json::parse(R"({"schema":1,"enabled":true,
        "profiles":{"p":{"cpu":"cpu_fixture","properties":{"ro.product.model":"Fixture"}}},
        "targets":[{"package":"com.example.target","profile":"p"}]})");
    int failures = 0, checks = 0;
    const auto check = [&](bool ok, const char *message) {
        ++checks;
        if (!ok) { ++failures; std::printf("FAIL %s\n", message); }
    };
    nativeprofile::BackendPlan plan;
    for (const bool cpu : {false, true}) {
        auto config = fixture;
        config["cpu_enabled"] = cpu;
        check(nativeprofile::backend_plan(config, plan) && plan.cpu == cpu && plan.file_view,
              "independent switches retain model file-view");
        const auto selected = nativeprofile::select_profile(config.dump(), "com.example.target", 0);
        check(selected.matched && selected.cpu_file.empty() == !cpu && !selected.properties.empty(), "runtime follows the boot switches");
        config["profiles"]["p"].erase("properties");
        check(nativeprofile::backend_plan(config, plan) && plan.file_view == cpu, "no shared KO without any feature");
    }
    auto config = fixture;
    check(nativeprofile::backend_plan(config, plan) && plan.cpu && plan.file_view, "old configurations keep enabled defaults");
    config["enabled"] = false;
    check(nativeprofile::backend_plan(config, plan) && !plan.cpu && !plan.file_view, "global off requests no kernel backend");
    config = fixture; config["targets"][0]["enabled"] = false;
    check(nativeprofile::backend_plan(config, plan) && !plan.cpu && !plan.file_view, "unused profiles do not load a KO");
    config = fixture; config["targets"] = Json::array();
    check(nativeprofile::backend_plan(config, plan) && !plan.cpu && !plan.file_view, "empty target list requests no KO");
    config = fixture; config["targets"][0]["cpu"] = false;
    check(nativeprofile::backend_plan(config, plan) && !plan.cpu, "per-target CPU off avoids CPU dependencies");
    config = fixture; config["targets"][0]["user"] = 10;
    check(nativeprofile::backend_plan(config, plan) && plan.cpu, "work-profile targets are included at boot");
    for (const auto &invalid : {Json(1), Json("false"), Json(nullptr)}) {
        config = fixture; config["model_enabled"] = invalid;
        check(!nativeprofile::backend_plan(config, plan) && !plan.cpu && !plan.file_view,
              "invalid model switch never returns a partial plan");
    }
    std::printf("backend-plan checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
