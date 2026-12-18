#include "cpu_sysfs_tree.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
using namespace nativeprofile;
struct Files {
    std::map<std::string, std::pair<std::string,bool>> leaves;
    std::set<std::string> dirs;
    std::string fail;
    /** Simulate independent directory creation and expose a staging failure to the production builder. */
    bool directory(const std::string &path) { return path != fail && dirs.insert(path).second; }
    /** Keep each requested pathname distinct even when real hardware would share one cpufreq inode. */
    bool file(const std::string &path, const std::string &text, bool read) { return path != fail && leaves.emplace(path,std::make_pair(text,read)).second; }
};
/** Replay the captured snapshot and exercise all register states on a test-only local profile. */
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    std::ifstream input(argv[1]); nlohmann::ordered_json payload; input >> payload;
    auto config = payload["config"];
    if (payload.contains("property_removal_groups"))
        config["property_removal_groups"] = payload["property_removal_groups"];
    config["targets"] = nlohmann::ordered_json::array({{{"package","test.cpu.snapshot"},{"profile","vivo_v2564a_iqoo15t_kirin9000s_android17"},{"user",0}}});
    int failures = 0;
    const auto check = [&](bool ok, const char *name) { std::cout << (ok ? "PASS " : "FAIL ") << name << '\n'; if (!ok) ++failures; };
    config["sys_enabled"] = true;
    check(valid_document(config), "catalog accepts literal CPU and long-property extensions with explicit SYS opt-in");
    auto selected = select_profile(config.dump(), "test.cpu.snapshot", 0, "16"); Files files;
    check(!selected.cpu_sysfs.empty() && build_cpu_sysfs_tree(selected.cpu_sysfs, files), "production selector stages complete CPU tree");
    check(files.leaves["cpu6/cpufreq/cpuinfo_max_freq"].first == "2150000\n" && files.leaves["cpu7/cpufreq/cpuinfo_max_freq"].first == "2620000\n", "shared actual policy inodes cannot overwrite CPU6 and CPU7");
    check(files.dirs.count("cpufreq/policy0") && files.dirs.count("cpufreq/policy1") && files.dirs.count("cpufreq/policy2") && !files.dirs.count("cpufreq/policy6"), "reference frequency-policy directories");
    check(files.leaves["cpu0/cpu_capacity"].first == "200\n" && files.leaves["cpu4/cpu_capacity"].first == "803\n" && files.leaves["cpu7/cpu_capacity"].first == "1024\n", "capacity follows 4+3+1 reference");
    check(!files.leaves["cpu7/cpufreq/scaling_governor"].second && !files.leaves.count("cpu0/topology/cluster_id"), "read denials and absent nodes remain distinct");
    check(!cpu_sysfs_path("../gpu/gpuclk") && !cpu_sysfs_path("cpu0/../online") && !cpu_sysfs_path("cpufreq/policy256/cpuinfo_max_freq") && !cpu_sysfs_path("cpu00/online"), "path traversal and out-of-range nodes rejected");
    for (auto value : {nlohmann::ordered_json(true),nlohmann::ordered_json(123),nlohmann::ordered_json(std::string(8193,'x')),nlohmann::ordered_json(std::string(1,'\0'))}) {
        auto bad=config; bad["profiles"]["vivo_v2564a_iqoo15t_kirin9000s_android17"]["cpu_sysfs"]["cpu0/online"]=value;
        check(!valid_document(bad), "malformed node values rejected before selection");
    }
    auto disabled=config; disabled["cpu_enabled"]=false;
    check(select_profile(disabled.dump(),"test.cpu.snapshot",0,"16").cpu_sysfs.empty(), "global CPU disable leaves topology unchanged");
    disabled=config; disabled["targets"][0]["cpu"]=false;
    check(select_profile(disabled.dump(),"test.cpu.snapshot",0,"16").cpu_sysfs.empty(), "per-app CPU disable leaves topology unchanged");
    check(select_profile(config.dump(),"other.app",0,"16").cpu_sysfs.empty(), "unmatched apps get no snapshot");
    Files rejected; rejected.fail="cpu4/cpufreq/cpuinfo_max_freq";
    check(!build_cpu_sysfs_tree(selected.cpu_sysfs,rejected), "incomplete staging fails before publication");
    // Check the same captured device on Android 15 as well.
    auto mate=select_profile(config.dump(),"test.cpu.snapshot",0,"15"); Files identification;
    check(build_cpu_sysfs_tree(mate.cpu_sysfs,identification), "captured identification leaves stage through the production selector");
    check(identification.dirs.count("cpu0/regs/identification") && identification.dirs.count("cpu7/regs/identification"),
          "identification parent directories are complete before publication");
    check(identification.leaves["cpu0/regs/identification/midr_el1"].first=="0x00000000411fd461\n" &&
          identification.leaves["cpu4/regs/identification/midr_el1"].first=="0x00000000482fd422\n" &&
          identification.leaves["cpu7/regs/identification/revidr_el1"].first=="0x0000000000000000\n",
          "captured per-CPU register literals remain independent and unchanged");
    for (int cpu=0; cpu<8; ++cpu) {
        const auto path="cpu"+std::to_string(cpu)+"/regs/identification/smidr_el1";
        check(mate.cpu_sysfs_missing.count(path) && !identification.leaves.count(path),
              "captured absent SMIDR is distinct from a readable zero");
    }
    check(cpu_sysfs_path("cpu255/regs/identification/midr_el1") &&
          cpu_sysfs_path("cpu255/regs/identification/smidr_el1") &&
          !cpu_sysfs_path("cpu256/regs/identification/smidr_el1") &&
          !cpu_sysfs_path("cpu0/regs/identification/smidr_el10") &&
          !cpu_sysfs_path("cpu0/regs/identification/smidr_EL1") &&
          !cpu_sysfs_path("cpufreq/policy0/regs/identification/smidr_el1") &&
          !cpu_sysfs_path("cpu256/regs/identification/midr_el1") &&
          !cpu_sysfs_path("cpu00/regs/identification/revidr_el1") &&
          !cpu_sysfs_path("cpu0/regs/identification/midr_EL1") &&
          !cpu_sysfs_path("cpu0/regs/identification/unknown") &&
          !cpu_sysfs_path("cpufreq/policy0/regs/identification/midr_el1"),
          "only the three exact identification leaves are allowed under bounded CPU IDs");
    auto local=config;
    local["targets"][0]["profile"]="local_kirin_9030s";
    auto &local_nodes=local["profiles"]["local_kirin_9030s"]["cpu_sysfs"];
    const std::string midr="cpu0/regs/identification/midr_el1", revidr="cpu0/regs/identification/revidr_el1",
                      smidr="cpu0/regs/identification/smidr_el1";
    // Synthetic test states only. No register values are attributed to the 9030S catalog entry.
    local_nodes={{midr,"test-midr\n"},{revidr,false},{smidr,"0x0000000000000000\n"}};
    const auto local_selected=select_profile_document(local,"test.cpu.snapshot",0,"16");
    Files registers;
    check(local_selected.matched && local_selected.cpu_file=="kirin_9030s" && !property_view_requested(local_selected) &&
          build_cpu_sysfs_tree(local_selected.cpu_sysfs,registers) && registers.leaves.size()==3 &&
          registers.leaves.at(midr).first=="test-midr\n" && !registers.leaves.at(revidr).second &&
          registers.leaves.at(smidr)==std::make_pair(std::string("0x0000000000000000\n"),true),
          "local profile preserves literal bytes and denied state without supplying model properties");
    auto default_sys=local;
    default_sys.erase("sys_enabled");
    const auto scheme_sys=select_profile_document(default_sys,"test.cpu.snapshot",0,"16");
    check(scheme_sys.matched && scheme_sys.sys_enabled && scheme_sys.cpu_sysfs.size()==3,
          "local scheme SYS default starts register coverage without a saved global switch");
    default_sys["profiles"]["local_kirin_9030s"].erase("sys_enabled");
    const auto local_default=select_profile_document(default_sys,"test.cpu.snapshot",0,"16");
    check(local_default.matched && local_default.cpu_file=="kirin_9030s" && local_default.cpu_sysfs.empty() &&
          local_default.cpu_sysfs_missing.empty(), "omitted SYS opt-in keeps CPU text and skips every register");
    local_nodes.erase(smidr);
    const auto omitted=select_profile_document(local,"test.cpu.snapshot",0,"16");
    check(omitted.cpu_sysfs.size()==2 && omitted.cpu_sysfs_missing.empty(), "omitting SMIDR does not mark it absent");
    check(mate.cpu_sysfs_absent_paths.size() == 8, "SoC absence selection contains only the eight permitted leaves");
    auto legacy = config;
    legacy["profiles"]["vivo_v2564a_iqoo15t_kirin9000s_android17"].erase("cpu_sysfs_absent_paths");
    check(valid_document(legacy) && select_profile(legacy.dump(),"test.cpu.snapshot",0,"15").cpu_sysfs_absent_paths.empty(),
          "legacy profiles keep their CPU-only source scope");
    for (unsigned gate = 0; gate < 5; ++gate) {
        auto off = config;
        if (gate == 0) off["cpu_enabled"] = false;
        if (gate == 1) off["sys_enabled"] = false;
        if (gate == 2) off["profiles"]["vivo_v2564a_iqoo15t_kirin9000s_android17"]["cpu_enabled"] = false;
        if (gate == 3) off["targets"][0]["cpu"] = false;
        if (gate == 4) off["targets"][0]["enabled"] = false;
        check(select_profile(off.dump(),"test.cpu.snapshot",0,"15").cpu_sysfs_absent_paths.empty(),
              "each existing feature gate withdraws external missing paths");
    }
    check(select_profile(config.dump(),"other.app",0,"15").cpu_sysfs_absent_paths.empty(),
          "unmatched application gets no external missing paths");
    for (const auto &paths : {
             nlohmann::ordered_json(nullptr), nlohmann::ordered_json::array({1}),
             nlohmann::ordered_json::array({"/sys/devices/soc0/soc_id","/sys/devices/soc0/soc_id"}),
             nlohmann::ordered_json::array({"/sys/devices/soc0/uevent"}),
             nlohmann::ordered_json::array({"/sys/devices/soc0/../soc0/soc_id"}),
             nlohmann::ordered_json::array({"/sys/class/kgsl/kgsl-3d0/gpuclk/child"}),
             nlohmann::ordered_json::array({"/proc/cpuinfo"})}) {
        auto bad = config;
        bad["profiles"]["vivo_v2564a_iqoo15t_kirin9000s_android17"]["cpu_sysfs_absent_paths"] = paths;
        check(!valid_document(bad), "malformed or out-of-scope external absences rejected");
    }
    auto incomplete = config;
    incomplete["profiles"]["vivo_v2564a_iqoo15t_kirin9000s_android17"].erase("cpu_sysfs");
    check(!valid_document(incomplete), "external absences require the existing explicit CPU snapshot");
    std::cout << "cpu snapshot failures=" << failures << '\n'; return failures ? 1 : 0;
}
