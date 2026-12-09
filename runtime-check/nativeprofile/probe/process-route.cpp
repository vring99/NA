#include <cstdio>
#include "profile.hpp"
#ifdef NA_ROUTE_BASELINE
namespace nativeprofile {
/** Reproduce the existing call site: raw nice_name is selected without a child-zygote distinction. */
inline std::string application_process(const std::string &name, bool) { return name; }
/** Reproduce existing raw-name profile selection for the RED regression. */
inline Profile select_process_profile(const std::string &text, const std::string &name, int user, bool) {
    return select_profile(text, name, user, "15");
}
}
#else
#include "process_route.hpp"
#endif

/** Exercise real profile selection so suffix normalization cannot authorize another package/user. */
int main() {
    int failures = 0;
    const auto check = [&](bool ok, const char *name) {
        printf("%s %s\n", ok ? "PASS" : "FAIL", name);
        if (!ok) ++failures;
    };
    const std::string config = R"({"schema":1,"enabled":true,"profiles":{"owner":{"device":{"MODEL":"A"},"cpu":"kirin_9030s"},"clone":{"device":{"MODEL":"B"}}},"targets":[{"package":"dev.demo.app","profile":"owner","user":"all"},{"package":"dev.demo.app","profile":"clone","user":10}]})";
    using nativeprofile::application_process;
    using nativeprofile::select_process_profile;
    check(select_process_profile(config, "dev.demo.app", 0, false).key == "owner", "ordinary_exact_target");
    check(select_process_profile(config, "dev.demo.app:worker", 0, false).key == "owner", "ordinary_colon_child");
    check(select_process_profile(config, "dev.demo.app_zygote", 0, true).key == "owner", "flagged_child_zygote_routes_owner");
    check(select_process_profile(config, "dev.demo.app_zygote", 10, true).key == "clone", "child_zygote_preserves_android_user");
    check(!select_process_profile(config, "dev.demo.app_zygote", 0, false).matched, "suffix_alone_does_not_authorize");
    check(!select_process_profile(config, "dev.demo.app_zygote2", 0, true).matched, "suffix_collision_rejected");
    check(!select_process_profile(config, "dev.demo.app_zygote:child", 0, true).matched, "flagged_name_must_be_leader");
    check(!select_process_profile(config, "dev.demo.other_zygote", 0, true).matched, "other_package_not_selected");
    check(select_process_profile(config, "dev.demo.app:worker", 0, false).cpu_file == "kirin_9030s", "ordinary_cpu_unchanged");
    check(select_process_profile(config, "dev.demo.app_zygote", 0, true).cpu_file.empty(), "leader_has_no_process_bound_cpu_channel");
    check(application_process("dev.demo.app", true).empty(), "flag_requires_app_zygote_suffix");
    check(application_process("_zygote", true).empty(), "empty_base_rejected");
    check(application_process(std::string("dev.demo.app\0_zygote", 20), true).empty(), "embedded_nul_rejected");
    auto changed = nlohmann::ordered_json::parse(config);
    changed["enabled"] = false;
    check(!select_process_profile(changed.dump(), "dev.demo.app_zygote", 0, true).matched, "disabled_config_wins");
    changed = nlohmann::ordered_json::parse(config);
    changed["targets"][0]["enabled"] = false;
    check(!select_process_profile(changed.dump(), "dev.demo.app_zygote", 0, true).matched, "disabled_target_wins");
    changed = nlohmann::ordered_json::parse(config);
    changed["targets"][0]["profile"] = "clone";
    check(select_process_profile(changed.dump(), "dev.demo.app_zygote", 0, true).key == "clone", "changed_config_not_cached");
    changed["targets"][0]["package"] = "dev.demo.app_zygote";
    check(select_process_profile(changed.dump(), "dev.demo.app_zygote", 0, false).key == "clone", "literal_zygote_package_still_supported");
    printf("process_route_failures=%d\n", failures);
    return failures ? 1 : 0;
}
