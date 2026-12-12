#include <cstdio>
#include "../profile.hpp"

using Json = nlohmann::ordered_json;
static unsigned checks = 0, failures = 0;

/** Fail on the actual selector's policy result rather than matching implementation text. */
static void check(bool ok, const char *name) {
    ++checks;
    if (!ok) { ++failures; std::printf("FAIL %s\n", name); }
}

/** Exercise saved target scopes, disable gates and legacy compatibility through the production selector. */
int main() {
    Json doc = Json::parse(R"({
        "schema":1,"enabled":true,"cpu_enabled":false,"gpu_enabled":true,
        "profiles":{"p":{"device":{"MODEL":"Fixture","GPU_MODEL":"Legacy","GPU_VENDOR":"Legacy"}}},
        "targets":[{"package":"io.nativeprofile.redaction","profile":"p","user":"all"}]
    })");
    auto select = [&](int user = 0) {
        return nativeprofile::select_profile_document(doc, "io.nativeprofile.redaction:worker", user, "15");
    };
    check(nativeprofile::valid_document(doc), "old catalog remains valid");
    check(select().matched && !select().hide_gpu_info, "legacy GPU settings do not activate redaction");
    check(select().gpu_model.empty() && select().gpu_vendor.empty(), "retired identity fields stay inert");
    doc["targets"][0]["hide_gpu_info"] = true;
    check(select().matched && select().hide_gpu_info, "explicit target opt-in");
    doc["profiles"]["p"]["gpu_metadata"] = {{"vendor","HUAWEI"}, {"renderer","Maleoon 910"},
        {"version","OpenGL ES 3.2 RecordedDriver"}, {"shading_language_version","OpenGL ES GLSL ES 3.20"}};
    check(nativeprofile::valid_document(doc) && select().gpu_vendor == "HUAWEI" && select().gpu_model == "Maleoon 910",
        "explicit captured metadata follows selected profile");
    check(select().gpu_version == "OpenGL ES 3.2 RecordedDriver" &&
        select().gpu_shading_language_version == "OpenGL ES GLSL ES 3.20", "captured API strings retained exactly");
    doc["targets"][0]["hide_gpu_info"] = false;
    check(select().gpu_vendor.empty() && select().gpu_model.empty(), "disabled target retains no capture substitution");
    doc["targets"][0]["hide_gpu_info"] = true;
    const auto valid_capture = doc["profiles"]["p"]["gpu_metadata"];
    for (const auto &invalid : Json::array({nullptr, 1, "capture", Json::array(), Json::object(),
        {{"vendor","HUAWEI"}}, {{"vendor","HUAWEI"},{"renderer","Maleoon 910"},{"version","3.2"},{"shading_language_version",false}}})) {
        doc["profiles"]["p"]["gpu_metadata"] = invalid;
        check(!nativeprofile::valid_document(doc), "reject malformed captured metadata");
    }
    doc["profiles"]["p"]["gpu_metadata"] = valid_capture;
    for (const auto &invalid : {std::string(), std::string(256, 'x'), std::string("a\nb"), std::string("a\0b",3)}) {
        doc["profiles"]["p"]["gpu_metadata"]["vendor"] = invalid;
        check(!nativeprofile::valid_document(doc), "reject invalid captured string bytes");
    }
    doc["profiles"]["p"]["gpu_metadata"] = valid_capture;

    check(select().cpu_file.empty() && !select().sys_enabled, "independent of CPU and SYS");
    check(select(10).hide_gpu_info, "all-user target applies");
    check(!nativeprofile::select_profile_document(doc, "io.nativeprofile.unselected", 0, "15").hide_gpu_info,
        "unselected application stays unchanged");
    doc["targets"].push_back({{"package","io.nativeprofile.redaction"},{"profile","p"},
        {"user",10},{"hide_gpu_info",false}});
    check(!select(10).hide_gpu_info && select(0).hide_gpu_info, "exact user overrides broad scope");
    doc["targets"][1]["enabled"] = false;
    check(select(10).hide_gpu_info, "disabled exact rule permits ordinary broad-scope fallback");
    doc["targets"][0]["enabled"] = false;
    check(!select().matched && !select().hide_gpu_info, "disabled targets do not install callbacks");
    doc["targets"][0]["enabled"] = true;
    doc["enabled"] = false;
    check(!select().hide_gpu_info, "global disable");
    doc["enabled"] = true;
    doc["model_enabled"] = false;
    check(!select().hide_gpu_info, "model gate remains effective");
    doc["model_enabled"] = true;
    for (const auto &value : Json::array({nullptr, 1, "true", Json::array(), Json::object()})) {
        doc["targets"][0]["hide_gpu_info"] = value;
        check(!nativeprofile::valid_document(doc) && !select().matched, "reject nonboolean external policy");
    }
    std::printf("GPU_REDACTION_POLICY checks=%u failures=%u\n", checks, failures);
    return failures ? 1 : 0;
}
