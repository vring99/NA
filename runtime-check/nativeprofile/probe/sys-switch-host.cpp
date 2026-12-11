#include "backend_plan.hpp"
#include <cstdio>
#if defined(__linux__)
#include "runtime/sysfs-identity.hpp"
#endif

namespace {
unsigned checks = 0, failures = 0;

/** Record the real selector and backend-plan result without substituting their decisions. */
void check(bool accepted, const char *label) {
    ++checks;
    if (!accepted) { ++failures; std::printf("FAIL %s\n", label); }
}
}

/** Exercise default-off, explicit opt-in and disable transitions while preserving cpuinfo and saved SYS records. */
int main() {
    using Json = nlohmann::ordered_json;
    using namespace nativeprofile;
    Json config = {
        {"schema", 1}, {"enabled", true},
        {"profiles", {{"full", {
            {"cpu", "fixture"},
            {"properties", {{"ro.soc.manufacturer", "Example"}, {"ro.product.model", "Test"}}},
            {"cpu_sysfs", {{"possible", "0-7\n"}, {"cpu0/online", false}, {"cpu0/topology/cluster_id", nullptr}}}
        }}}},
        {"targets", Json::array({{{"package", "test.sys.switch"}, {"profile", "full"}}})}
    };
    const auto original = config;
    BackendPlan plan;
    const auto select = [&] { return select_profile_document(config, "test.sys.switch", 0, "15"); };
    check(valid_document(config), "older catalog remains valid");
    auto selected = select();
    check(selected.matched && !selected.sys_enabled && selected.cpu_file == "fixture",
          "missing SYS switch keeps cpuinfo enabled");
    check(selected.cpu_sysfs.empty() && selected.cpu_sysfs_missing.empty(),
          "missing SYS switch requests no CPU directory states");
    check(!selected.properties.empty() && backend_plan(config, plan) && plan.cpu && plan.file_view,
          "default-off SYS preserves model and cpuinfo boot dependencies");
#if defined(__linux__)
    check(file_view::sysfs_identity(selected).empty(), "default-off SYS stages no SoC file rule");
#endif
    config["sys_enabled"] = true;
    selected = select();
    check(valid_document(config) && selected.sys_enabled && selected.cpu_file == "fixture",
          "explicit SYS opt-in retains cpuinfo");
    check(selected.cpu_sysfs.size() == 2 && selected.cpu_sysfs_missing.count("cpu0/topology/cluster_id"),
          "SYS opt-in restores values, read denial and missing nodes");
#if defined(__linux__)
    const auto identities = file_view::sysfs_identity(selected);
    check(identities.size() == 1 && std::string(identities[0].path) == "/sys/devices/soc0/family" &&
          identities[0].value == "Example\n", "SYS opt-in restores configured SoC mapping");
#endif
    config["sys_enabled"] = false;
    selected = select();
    check(!selected.sys_enabled && selected.cpu_sysfs.empty() && selected.cpu_sysfs_missing.empty() &&
          selected.cpu_file == "fixture", "turning SYS off keeps cpuinfo and removes directory requests");
    config.erase("sys_enabled");
    check(config == original, "feature transitions preserve every saved scheme field");
    config["sys_enabled"] = true;
    config["cpu_enabled"] = false;
    selected = select();
    check(selected.sys_enabled && selected.cpu_file.empty() && selected.cpu_sysfs.empty(),
          "CPU master still controls CPU data independently of SoC SYS");
    config["cpu_enabled"] = true;
    config["targets"][0]["cpu"] = false;
    check(select().cpu_file.empty() && select().cpu_sysfs.empty(), "per-app CPU disable retains precedence");
    config["model_enabled"] = false;
    check(!select().matched && !sys_requested(config), "model disable prevents all SYS requests");
    config = original;
    for (const auto &invalid : {Json("true"), Json(1), Json(nullptr), Json::array(), Json::object()}) {
        config["sys_enabled"] = invalid;
        check(!valid_document(config), "non-boolean SYS flag is rejected");
    }
    std::printf("sys-switch checks=%u failures=%u\n", checks, failures);
    return failures ? 1 : 0;
}
