#define NATIVEPROFILE_STANDALONE
#define main nativeprofile_standalone_main
#include "../runtime.cpp"
#undef main

/** Read a property in a freshly executed child, using the same path as application getprop checks. */
std::string child_property(const char *key) {
    const auto command = std::string("/system/bin/getprop ") + key;
    FILE *pipe = popen(command.c_str(), "r");
    if (!pipe) return "<exec-error>";
    char bytes[256]{};
    std::string result;
    while (fgets(bytes, sizeof(bytes), pipe)) result += bytes;
    const int status = pclose(pipe);
    if (status != 0) return "<exec-error>";
    while (!result.empty() && (result.back() == '\n' || result.back() == '\r')) result.pop_back();
    return result;
}

/** Exercise production staging/remapping and its shared-status handshake in the disposable fixture namespace. */
bool initialize_fixture_profile(const nativeprofile::Profile &profile) {
    if (profile.properties.empty()) return true;
    auto *status = static_cast<SharedStatus *>(mmap(nullptr, sizeof(SharedStatus), PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (status == MAP_FAILED) return false;
    status->property_result = -100;
    const auto edits = profile_edits(profile);
    const NamespaceRequest request{getpid(), static_cast<int32_t>(getuid()), 0, 0, 0, 0, 0};
    const pid_t worker = fork();
    if (worker == 0) {
        const int result = initialize_properties(request, profile, edits, status);
        __atomic_store_n(&status->property_result, result, __ATOMIC_RELEASE);
        _exit(result == 2 ? 0 : 1);
    }
    if (worker < 0) { munmap(status, sizeof(SharedStatus)); return false; }
    int result = -100;
    for (int attempt = 0; attempt < 500 && result == -100; ++attempt) {
        usleep(10000);
        result = __atomic_load_n(&status->property_result, __ATOMIC_ACQUIRE);
    }
    bool verified = false;
    if (result == 1) {
        verified = reload_bound_areas(profile) >= 0 && properties_match(profile);
        __atomic_store_n(&status->property_verified, verified ? 1 : -1, __ATOMIC_RELEASE);
    }
    int exit_status = 0;
    while (waitpid(worker, &exit_status, 0) < 0 && errno == EINTR) {}
    result = __atomic_load_n(&status->property_result, __ATOMIC_ACQUIRE);
    printf("property_setup=%d property_verified=%d expected=%zu\n", result, verified, profile.properties.size());
    munmap(status, sizeof(SharedStatus));
    return result == 2 && verified && WIFEXITED(exit_status) && WEXITSTATUS(exit_status) == 0;
}

/** Verify OPLUS identity handling, native/callback/exec agreement, package boundaries, and retained feature values. */
int main(int argc, char **argv) {
    if (argc >= 3 && std::string(argv[1]) == "--fixture") {
        if (unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) {
            perror("private fixture namespace"); return 90;
        }
        execl("/system/bin/sh", "sh", argv[2], argc > 3 ? argv[3] : "clear",
            argc > 4 ? argv[4] : "com.maple.detect", nullptr);
        return 91;
    }
    if (argc != 4) return 2;
    auto document = nlohmann::ordered_json::parse(read_config(argv[1]), nullptr, false);
    if (!nativeprofile::valid_document(document)) return 3;
    const std::string mode = argv[3];
    if (mode == "preserve") {
        auto &device = document["profiles"]["huawei_sca_al00"]["device"];
        device["BRAND"] = "OnePlus"; device["MANUFACTURER"] = "OnePlus"; device["MODEL"] = "OnePlus fixture";
        device["DEVICE"] = "fixture"; device["PRODUCT"] = "fixture";
        device["FINGERPRINT"] = "OnePlus/fixture/fixture:15/NP.1/1:user/release-keys";
    } else if (mode == "vivo_preserve") {
        auto &device = document["profiles"]["huawei_sca_al00"]["device"];
        device["BRAND"] = "vivo"; device["MANUFACTURER"] = "vivo"; device["MODEL"] = "vivo fixture";
        device["DEVICE"] = "fixture"; device["PRODUCT"] = "fixture";
        device["FINGERPRINT"] = "vivo/fixture/fixture:15/OR.1/1:user/release-keys";
    } else if (mode == "cpu_only") document["profiles"]["huawei_sca_al00"]["device"] = nlohmann::ordered_json::object();
    auto profile = nativeprofile::select_profile(document.dump(), argv[2], 0);
    const auto policy = nativeprofile::vendor_policy(profile);
    const auto mask = vendor_identity_mask(profile);
    const auto vivo_mask = vivo_identity_mask(profile);
    nativeprofile::add_vendor_identity_overrides(profile, mask);
    nativeprofile::add_vivo_identity_overrides(profile, vivo_mask);
    const bool cleared = mode == "clear" || mode == "vivo_preserve" || mode == "absent";
    const bool vivo_cleared = mode == "clear" || mode == "preserve" || mode == "absent";
    int errors = 0;
    if (!initialize_fixture_profile(profile)) ++errors;
    if ((mode == "unconfigured") == profile.matched) ++errors;
    if (cleared && policy != nativeprofile::VendorPolicy::clear_oplus_identity) ++errors;
    if (mode == "preserve" && policy != nativeprofile::VendorPolicy::preserve_oplus_identity) ++errors;
    if (mode == "vivo_preserve" && policy != nativeprofile::VendorPolicy::clear_oplus_identity) ++errors;
    if ((mode == "unconfigured" || mode == "cpu_only") && mask != 0) ++errors;
    if ((mode == "clear" || mode == "preserve") && nativeprofile::vivo_policy(profile) != nativeprofile::VivoPolicy::clear_vivo_identity) ++errors;
    if (mode == "vivo_preserve" && nativeprofile::vivo_policy(profile) != nativeprofile::VivoPolicy::preserve_vivo_identity) ++errors;
    if ((mode == "unconfigured" || mode == "cpu_only") && vivo_mask != 0) ++errors;
    const char *originals[] = {"CN", "OnePlus 15", "一加 15", "OnePlus fixture"};
    for (size_t index = 0; index < 4; ++index) {
        const char *key = nativeprofile::oplus_identity_keys[index];
        const std::string expected = cleared ? "" : originals[index];
        char value[PROP_VALUE_MAX]{};
        __system_property_get(key, value);
        std::string callback;
        const auto *pi = __system_property_find(key);
        if (pi) __system_property_read_callback(pi, [](void *cookie, const char *, const char *bytes, uint32_t) {
            *static_cast<std::string *>(cookie) = bytes;
        }, &callback);
        const auto child = child_property(key);
        if (value != expected || callback != expected || child != expected) ++errors;
        printf("%s native=%s callback=%s child=%s\n", key, value, callback.c_str(), child.c_str());
    }
    const char *vivo_originals[] = {"1", "1", "OriginOS 5", "PD2405_A_15.0.12.3.W10"};
    for (size_t index = 0; index < 4; ++index) {
        const char *key = nativeprofile::vivo_identity_keys[index];
        const std::string expected = vivo_cleared ? "" : vivo_originals[index];
        char value[PROP_VALUE_MAX]{};
        __system_property_get(key, value);
        std::string callback;
        const auto *pi = __system_property_find(key);
        if (pi) __system_property_read_callback(pi, [](void *cookie, const char *, const char *bytes, uint32_t) {
            *static_cast<std::string *>(cookie) = bytes;
        }, &callback);
        const auto child = child_property(key);
        if (value != expected || callback != expected || child != expected) ++errors;
        printf("%s native=%s callback=%s child=%s\n", key, value, callback.c_str(), child.c_str());
    }
    for (const auto &feature : std::vector<std::pair<const char *, const char *>>{
        {"ro.oppo.ad_test_sys", "1"}, {"ro.vendor.oplus.app32_boost_support", "1"},
        {"ro.vendor.oplus.camera.backCamSize", "50MP+50MP+50MP"}, {"ro.vendor.oplus.display.cwb.roi", "1"},
        {"ro.vendor.oplus.radio.multisim.config", "dsds"}}) {
        char value[PROP_VALUE_MAX]{};
        __system_property_get(feature.first, value);
        if (value != std::string(feature.second) || child_property(feature.first) != feature.second) ++errors;
    }
    if (cleared && mode != "absent" && mask != nativeprofile::oplus_identity_mask) ++errors;
    if (mode == "absent" && mask != 0) ++errors;
    if (mode == "absent" && vivo_mask != 0) ++errors;
    printf("mode=%s package=%s policy=%d mask=%u failures=%d\n", mode.c_str(), argv[2], static_cast<int>(policy), mask, errors);
    return errors ? 1 : 0;
}
