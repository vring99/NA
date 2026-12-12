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
/** Resolve shared catalog groups before exercising the current CPU tree builder with explicit SYS opt-in. */
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    std::ifstream input(argv[1]); nlohmann::ordered_json payload; input >> payload;
    auto config = payload["config"];
    if (payload.contains("property_removal_groups"))
        config["property_removal_groups"] = payload["property_removal_groups"];
    config["targets"] = nlohmann::ordered_json::array({{{"package","test.cpu.snapshot"},{"profile","huawei_vyg_al00_meta80_android16_9030s"},{"user",0}}});
    int failures = 0;
    const auto check = [&](bool ok, const char *name) { std::cout << (ok ? "PASS " : "FAIL ") << name << '\n'; if (!ok) ++failures; };
    config["sys_enabled"] = true;
    check(valid_document(config), "catalog accepts literal CPU and long-property extensions with explicit SYS opt-in");
    auto selected = select_profile(config.dump(), "test.cpu.snapshot", 0, "16"); Files files;
    check(!selected.cpu_sysfs.empty() && build_cpu_sysfs_tree(selected.cpu_sysfs, files), "production selector stages complete CPU tree");
    check(files.leaves["cpu6/cpufreq/cpuinfo_max_freq"].first == "2151000\n" && files.leaves["cpu7/cpufreq/cpuinfo_max_freq"].first == "2500000\n", "shared actual policy inodes cannot overwrite CPU6 and CPU7");
    check(files.dirs.count("cpufreq/policy0") && files.dirs.count("cpufreq/policy1") && files.dirs.count("cpufreq/policy2") && !files.dirs.count("cpufreq/policy6"), "reference frequency-policy directories");
    check(files.leaves["cpu0/cpu_capacity"].first == "250\n" && files.leaves["cpu4/cpu_capacity"].first == "740\n" && files.leaves["cpu7/cpu_capacity"].first == "1024\n", "capacity follows 4+3+1 reference");
    check(!files.leaves["cpu7/cpufreq/scaling_governor"].second && !files.leaves.count("cpu0/topology/cluster_id"), "read denials and absent nodes remain distinct");
    check(!cpu_sysfs_path("../gpu/gpuclk") && !cpu_sysfs_path("cpu0/../online") && !cpu_sysfs_path("cpufreq/policy256/cpuinfo_max_freq") && !cpu_sysfs_path("cpu00/online"), "path traversal and out-of-range nodes rejected");
    for (auto value : {nlohmann::ordered_json(true),nlohmann::ordered_json(123),nlohmann::ordered_json(std::string(8193,'x')),nlohmann::ordered_json(std::string(1,'\0'))}) {
        auto bad=config; bad["profiles"]["huawei_vyg_al00_meta80_android16_9030s"]["cpu_sysfs"]["cpu0/online"]=value;
        check(!valid_document(bad), "malformed node values rejected before selection");
    }
    auto disabled=config; disabled["cpu_enabled"]=false;
    check(select_profile(disabled.dump(),"test.cpu.snapshot",0,"16").cpu_sysfs.empty(), "global CPU disable leaves topology unchanged");
    disabled=config; disabled["targets"][0]["cpu"]=false;
    check(select_profile(disabled.dump(),"test.cpu.snapshot",0,"16").cpu_sysfs.empty(), "per-app CPU disable leaves topology unchanged");
    check(select_profile(config.dump(),"other.app",0,"16").cpu_sysfs.empty(), "unmatched apps get no snapshot");
    Files rejected; rejected.fail="cpu4/cpufreq/cpuinfo_max_freq";
    check(!build_cpu_sysfs_tree(selected.cpu_sysfs,rejected), "incomplete staging fails before publication");
    config["targets"][0]["profile"]="huawei_bra_al00_mate60_android12";
    auto mate=select_profile(config.dump(),"test.cpu.snapshot",0,"15"); Files identification;
    check(build_cpu_sysfs_tree(mate.cpu_sysfs,identification), "captured identification leaves stage through the production selector");
    check(identification.dirs.count("cpu0/regs/identification") && identification.dirs.count("cpu7/regs/identification"),
          "identification parent directories are complete before publication");
    check(identification.leaves["cpu0/regs/identification/midr_el1"].first=="0x00000000411fd461\n" &&
          identification.leaves["cpu4/regs/identification/midr_el1"].first=="0x00000000482fd422\n" &&
          identification.leaves["cpu7/regs/identification/revidr_el1"].first=="0x0000000000000000\n",
          "captured per-CPU register literals remain independent and unchanged");
    check(cpu_sysfs_path("cpu255/regs/identification/midr_el1") &&
          !cpu_sysfs_path("cpu256/regs/identification/midr_el1") &&
          !cpu_sysfs_path("cpu00/regs/identification/revidr_el1") &&
          !cpu_sysfs_path("cpu0/regs/identification/midr_EL1") &&
          !cpu_sysfs_path("cpu0/regs/identification/unknown") &&
          !cpu_sysfs_path("cpufreq/policy0/regs/identification/midr_el1"),
          "only the two exact identification leaves are allowed under bounded CPU IDs");
    check(mate.cpu_sysfs_absent_paths.size() == 8, "SoC absence selection retains GPU leaves unless requested by this target");
    config["targets"][0]["hide_gpu_info"] = true;
    check(select_profile(config.dump(),"test.cpu.snapshot",0,"15").cpu_sysfs_absent_paths.size() == 17,
          "explicit GPU metadata selection includes captured missing GPU leaves");
    auto legacy = config;
    legacy["profiles"]["huawei_bra_al00_mate60_android12"].erase("cpu_sysfs_absent_paths");
    check(valid_document(legacy) && select_profile(legacy.dump(),"test.cpu.snapshot",0,"15").cpu_sysfs_absent_paths.empty(),
          "legacy profiles keep their CPU-only source scope");
    for (unsigned gate = 0; gate < 5; ++gate) {
        auto off = config;
        if (gate == 0) off["cpu_enabled"] = false;
        if (gate == 1) off["sys_enabled"] = false;
        if (gate == 2) off["profiles"]["huawei_bra_al00_mate60_android12"]["cpu_enabled"] = false;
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
        bad["profiles"]["huawei_bra_al00_mate60_android12"]["cpu_sysfs_absent_paths"] = paths;
        check(!valid_document(bad), "malformed or out-of-scope external absences rejected");
    }
    auto incomplete = config;
    incomplete["profiles"]["huawei_bra_al00_mate60_android12"].erase("cpu_sysfs");
    check(!valid_document(incomplete), "external absences require the existing explicit CPU snapshot");
    std::cout << "cpu snapshot failures=" << failures << '\n'; return failures ? 1 : 0;
}
