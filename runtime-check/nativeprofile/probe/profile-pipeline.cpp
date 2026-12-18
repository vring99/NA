#include "process_route.hpp"
#include "profile-pipeline-reference.hpp"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>

using Json = nlohmann::ordered_json;

/** Encode every selected field, including vector order and CPU failure states, for exact old/new comparison. */
static Json encoded(const nativeprofile::Profile &profile) {
    Json nodes = Json::array();
    for (const auto &node : profile.cpu_sysfs) nodes.push_back({node.path,node.value,node.readable});
    return {{"matched",profile.matched},{"key",profile.key},{"cpu_file",profile.cpu_file},
        {"cpu_sysfs",nodes},{"missing",profile.cpu_sysfs_missing},{"properties",profile.properties},
        {"explicit_properties",profile.explicit_properties},{"remove_properties",profile.remove_properties},
        {"gpu_vendor",profile.gpu_vendor},{"gpu_model",profile.gpu_model}};
}

/** Compare current parsed/text entries with the exact selector from the installed v2 source snapshot. */
static void compare(const Json &config, const std::string &name, int user, bool child,
                    int &checks, int &failures) {
    const auto text = config.dump();
    const auto reference = encoded(nativeprofile::select_process_profile_reference(text,name,user,child));
    ++checks;
    if (encoded(nativeprofile::select_process_profile_document(config,name,user,child)) != reference) {
        ++failures;std::fprintf(stderr,"FAIL parsed selector case=%d\n",checks);
    }
    ++checks;
    if (encoded(nativeprofile::select_process_profile(text,name,user,child)) != reference) {
        ++failures;std::fprintf(stderr,"FAIL legacy text selector case=%d\n",checks);
    }
    ++checks;
    if (config.dump() != text) { ++failures;std::fprintf(stderr,"FAIL selector changed configuration\n"); }
}

/** Measure only real selection work, keeping the normal monotonic clock and results observable. */
static uint64_t measure(const Json &config, const std::string &text, bool reference, unsigned iterations) {
    volatile size_t consumed = 0;
    const auto begin = std::chrono::steady_clock::now();
    for (unsigned index = 0; index < iterations; ++index) {
        if (reference) {
            for (unsigned phase = 0; phase < 3; ++phase) {
                const auto profile = nativeprofile::select_process_profile_reference(text,"io.nativeprofile.detector",0,false);
                consumed += profile.properties.size() + profile.cpu_sysfs.size() + profile.cpu_sysfs_missing.size();
            }
        } else {
            for (unsigned phase = 0; phase < 2; ++phase) {
                const auto profile = nativeprofile::select_process_profile_document(config,"io.nativeprofile.detector",0,false);
                consumed += profile.properties.size() + profile.cpu_sysfs.size() + profile.cpu_sysfs_missing.size();
            }
        }
    }
    if (!consumed) return 0;
    return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-begin).count();
}

/** Exercise precedence, ordering, malformed inputs, long values, version defaults and exact CPU states before timing. */
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    char *end = nullptr;const auto iterations = std::strtoul(argv[2],&end,10);
    if (!end || *end || !iterations || iterations > 100) return 2;
    std::ifstream input(argv[1]);
    const std::string bytes((std::istreambuf_iterator<char>(input)),std::istreambuf_iterator<char>());
    const auto config = Json::parse(bytes,nullptr,false);
    if (!nativeprofile::valid_document(config)) return 3;
    int checks = 0, failures = 0;
    for (const auto &name : {"io.nativeprofile.detector","io.nativeprofile.detector:worker","io.nativeprofile.detector_zygote",
                             "io.nativeprofile.other","io.nativeprofile.detector_zygote2"})
        for (int user : {0,10,11}) for (bool child : {false,true}) compare(config,name,user,child,checks,failures);
    for (auto profile = config["profiles"].begin(); profile != config["profiles"].end(); ++profile) {
        auto changed = config;changed["targets"][0]["profile"] = profile.key();
        compare(changed,"io.nativeprofile.detector",0,false,checks,failures);
    }
    for (int kind = 0; kind < 14; ++kind) {
        auto changed = config;
        const auto key = changed["targets"][0]["profile"].get<std::string>();
        auto &profile = changed["profiles"][key];
        if (kind == 0) changed["enabled"] = false;
        if (kind == 1) changed["model_enabled"] = false;
        if (kind == 2) changed["cpu_enabled"] = false;
        if (kind == 3) changed["targets"][0]["enabled"] = false;
        if (kind == 4) changed["targets"][0]["cpu"] = false;
        if (kind == 5) profile["cpu_enabled"] = false;
        if (kind == 6) profile["properties"]["ro.product.model"] = "";
        if (kind == 7) profile["properties"]["ro.product.model"] = 7;
        if (kind == 8) changed["targets"][0]["user"] = "invalid";
        if (kind == 9) profile["cpu_sysfs"]["online"] = true;
        if (kind == 10) changed["targets"][0]["profile"] = "missing";
        if (kind == 11) profile["long_properties"]["ro.product.model"] = "literal override";
        if (kind == 12) profile["remove_properties"] = Json::array({"ro.vendor.fixture.*","ro.vendor.fixture.*"});
        if (kind == 13) profile["properties"]["ro.build.fingerprint"] = "HUAWEI/a/a:{ANDROID_VERSION}/id/1:user/release-keys";
        compare(changed,"io.nativeprofile.detector",0,false,checks,failures);
    }
    for (const char *version : {"14","15","17"}) {
        ++checks;
        if (encoded(nativeprofile::select_profile_document(config,"io.nativeprofile.detector",0,version)) !=
            encoded(nativeprofile::select_profile_reference(config.dump(),"io.nativeprofile.detector",0,version))) ++failures;
    }
    const auto selected = nativeprofile::select_process_profile_document(config,"io.nativeprofile.detector",0,false);
    size_t readable=0,denied=0;
    for (const auto &node : selected.cpu_sysfs) if (node.readable) ++readable;else ++denied;
    ++checks;
    if (readable!=125 || denied!=41 || selected.cpu_sysfs_missing.size()!=8 || selected.properties.size()!=508) {
        ++failures;std::fprintf(stderr,"FAIL complete selected CPU/property record counts\n");
    }
    std::printf("profile_pipeline checks=%d failures=%d records=%zu properties=%zu\n",checks,failures,
        readable+denied+selected.cpu_sysfs_missing.size(),selected.properties.size());
    if (failures) return 1;
    Json samples=Json::array();
    for (const bool reference : {true,false,false,true,true,false,false,true}) {
        const auto elapsed=measure(config,bytes,reference,static_cast<unsigned>(iterations));
        if (!elapsed) return 4;
        samples.push_back({{"variant",reference?"reference":"candidate"},{"iterations",iterations},{"elapsed_us",elapsed}});
    }
    std::puts(Json{{"protocol","na.profile.pipeline.v1"},{"read_only",true},{"checks",checks},
        {"failures",failures},{"config_bytes",bytes.size()},{"samples",samples}}.dump().c_str());
    return 0;
}
