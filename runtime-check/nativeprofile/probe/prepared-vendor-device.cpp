#define NATIVEPROFILE_STANDALONE
#define main unused_nativeprofile_main
#include "runtime.cpp"
#undef main

struct VendorChecks { int checks, failures; char details[4096]; };
static VendorChecks *results;

/** Preserve actual child results in shared memory while every test mount remains private. */
static bool check_vendor(bool passed, const char *name) {
    ++results->checks;
    if (!passed) {
        ++results->failures;
        const size_t used = strlen(results->details);
        snprintf(results->details + used, sizeof(results->details) - used, "FAIL %s errno=%d\n", name, errno);
    }
    return passed;
}

/** Exercise the production verifier against the real final view, including deliberate invalid expectations. */
static void verify_private_view(nativeprofile::Profile profile) {
    if (!check_vendor(!unshare(CLONE_NEWNS) && !mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr),
                      "test owns a disposable private namespace")) _exit(2);
    auto edits = profile_edits(profile);
    char xiaomi_version[PROP_VALUE_MAX]{};
    __system_property_get("ro.miui.ui.version.name", xiaomi_version);
    if (*xiaomi_version && nativeprofile::xiaomi_policy(profile) == nativeprofile::XiaomiPolicy::clear_xiaomi_identity) {
        size_t selected = 0;
        for (const auto &[path, area] : edits) for (const auto &edit : area)
            if (edit.remove && nativeprofile::xiaomi_property_name(edit.key)) ++selected;
        if (!check_vendor(selected > 0, "actual Xiaomi properties selected by production enumeration")) _exit(9);
    }
    // Reproduce the vendor placeholder/removal overlap on any phone using this private fixture only.
    for (auto &[path, area] : edits) {
        const auto device = std::find_if(area.begin(), area.end(), [](const auto &edit) {
            return edit.key == "ro.product.device" && !edit.remove;
        });
        if (device == area.end()) continue;
        device->value.clear();
        auto removal = *device;
        removal.remove = true;
        area.push_back(std::move(removal));
        break;
    }
    PreparedProperties generation;
    if (!check_vendor(generation.source.load("/dev/__properties__"), "capture untouched original source")) _exit(3);
    NamespaceRequest request{};
    request.pid = getpid(); request.property_reload = 1;
    SharedStatus status{}; status.property_verified = 1;
    if (!check_vendor(initialize_properties(request, profile, edits, &status) == 2,
                      "production builds the complete final property view")) _exit(4);
    size_t overlap = 0;
    for (const auto &[path, area] : edits) for (const auto &edit : area) {
        if (edit.remove || !edit.value.empty()) continue;
        for (const auto &other : area) if (other.key == edit.key && other.remove) ++overlap;
    }
    check_vendor(overlap >= 1, "fixture contains an empty identity placeholder and an explicit removal");
    check_vendor(generation.complete(edits), "correct final removal satisfies the empty identity placeholder");
    auto reordered = edits;
    for (auto &[path, area] : reordered) std::reverse(area.begin(), area.end());
    check_vendor(generation.complete(reordered), "edit order does not change the final-state verdict");
    auto wrong = edits;
    bool changed = false;
    for (auto &[path, area] : wrong) for (auto &edit : area) if (edit.key == "ro.product.model" && !edit.remove) {
        edit.value = "NA-INCORRECT-EXPECTED-MODEL"; changed = true;
    }
    check_vendor(changed && !generation.complete(wrong), "incorrect required property value remains rejected");
    auto missing = edits;
    changed = false;
    for (auto &[path, area] : missing) for (auto &edit : area) if (edit.key == "ro.product.model" && !edit.remove) {
        edit.key = "ro.nativeprofile.missing_required_property"; changed = true;
    }
    check_vendor(changed && !generation.complete(missing), "missing required property remains rejected");
    auto no_removal = edits;
    for (auto &[path, area] : no_removal)
        area.erase(std::remove_if(area.begin(), area.end(), [](const auto &edit) { return edit.remove; }), area.end());
    check_vendor(!generation.complete(no_removal), "missing property without a removal rule remains rejected");
    auto nonempty = edits;
    changed = false;
    for (auto &[path, area] : nonempty) for (auto &edit : area) if (!edit.remove && edit.value.empty()) {
        edit.value = "nonempty-conflict"; changed = true;
    }
    check_vendor(changed && !generation.complete(nonempty), "nonempty value conflicting with removal remains rejected");
    const auto path = edits.begin()->first;
    struct stat metadata{};
    const bool read = !stat(path.c_str(), &metadata);
    const bool altered = read && !chmod(path.c_str(), (metadata.st_mode & 0777) ^ S_IRGRP);
    check_vendor(altered && !generation.complete(edits), "changed file permissions remain rejected");
    if (altered) check_vendor(!chmod(path.c_str(), metadata.st_mode & 0777), "restore only the private test file permissions");
    _exit(0);
}

/** Read config through a phone-local pipe; do not export or save its values or any key. */
int main() {
    if (geteuid()) return 77;
    std::string input; char buffer[4096];
    for (;;) {
        const auto count = read(STDIN_FILENO, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0 || input.size() > 1024 * 1024) return 78;
        if (!count) break;
        input.append(buffer, count);
    }
    const auto response = nlohmann::ordered_json::parse(input, nullptr, false);
    if (!response.is_object() || !response.value("ok", false) || !response.contains("config")) return 79;
    auto profile = nativeprofile::select_process_profile(response["config"].dump(), "com.liuzh.deviceinfo", 0, false);
    omit_unavailable_version_aliases(profile);
    nativeprofile::add_vendor_identity_overrides(profile, vendor_identity_mask(profile));
    nativeprofile::add_vivo_identity_overrides(profile, vivo_identity_mask(profile));
    if (!profile.matched) return 80;
    results = static_cast<VendorChecks *>(mmap(nullptr, sizeof(VendorChecks), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (results == MAP_FAILED) return 81;
    char original[PROP_VALUE_MAX]{}; __system_property_get("ro.product.model", original);
    const pid_t child = fork();
    if (!child) verify_private_view(profile);
    int status = 0;
    if (child > 0) while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    check_vendor(child > 0 && WIFEXITED(status) && !WEXITSTATUS(status), "private child exits normally");
    char after[PROP_VALUE_MAX]{}; __system_property_get("ro.product.model", after);
    check_vendor(!strcmp(original, after), "system model remains unchanged");
    printf("%sRESULT checks=%d failures=%d\n", results->details, results->checks, results->failures);
    const bool passed = !results->failures;
    munmap(results, sizeof(VendorChecks));
    return passed ? 0 : 1;
}
