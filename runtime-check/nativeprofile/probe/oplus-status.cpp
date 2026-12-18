#define main nativeprofile_status_main
#include "../status.cpp"
#undef main

/** Regress the real status evaluator against system OPLUS identity, legacy evidence, wrong profiles, and bad fingerprints. */
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    auto document = Json::parse(read_file(argv[1]), nullptr, false);
    if (!nativeprofile::valid_document(document)) return 3;
    Json runtime = {{"apps", Json::array()}};
    int errors = 0;
    auto result = model_check(document, runtime);
    if (result["state"] != "not_checked" || result["source_vendor_properties"].size() != 8 ||
        !result["residual_vendor_properties"].empty()) ++errors;
    runtime["apps"].push_back({{"profile", "huawei_sca_al00"},
        {"startup", {{"property_verified", true}, {"vendor_policy", 1}, {"vivo_policy", 1}}}});
    result = model_check(document, runtime);
    if (result["state"] != "pass" || result["verified_apps"] != 1) ++errors;
    runtime["apps"][0]["startup"].erase("vendor_policy");
    if (model_check(document, runtime)["state"] != "not_checked") ++errors;
    runtime["apps"][0]["startup"]["vendor_policy"] = 2;
    if (model_check(document, runtime)["state"] != "not_checked") ++errors;
    runtime["apps"][0]["startup"]["vendor_policy"] = 1;
    runtime["apps"][0]["profile"] = "other_profile";
    if (model_check(document, runtime)["state"] != "not_checked") ++errors;
    document["profiles"]["huawei_sca_al00"]["device"]["BRAND"] = "WrongBrand";
    if (model_check(document, runtime)["state"] != "warning") ++errors;
    Json event = {{"time", 1000.5}, {"config_revision", "current"}};
    if (!startup_record_matches(event, 1000, 1001, "current")) ++errors;
    if (startup_record_matches(event, 1000, 1001, "updated")) ++errors;
    if (startup_record_matches(event, 1001, 1002, "current")) ++errors;
    event.erase("config_revision");
    if (startup_record_matches(event, 1000, 1001, "current")) ++errors;
    printf("status_source_context_cases=10 failures=%d\n", errors);
    return errors ? 1 : 0;
}
