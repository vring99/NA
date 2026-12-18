// Exercise real bionic lookups and the rebuilt-directory transaction in a disposable namespace.
#define NATIVEPROFILE_STANDALONE
#define main nativeprofile_legacy_probe_main
#include "../runtime.cpp"
#undef main

namespace {
int failures = 0;
/** Record counts and pass/fail only, never device-specific property values. */
void check(bool ok, const char *name) { printf("%s: %s\n", ok ? "PASS" : "FAIL", name); failures += !ok; }
/** Independently select the vendor namespaces exposed by this device's ordinary-app detector. */
bool foreign_name(const char *name) {
    return strstr(name, "oplus.") || strstr(name, "oppo.") || strstr(name, "vivo.") ||
        !strcmp(name, "ro.product.oppo_model") || !strncmp(name, "persist.sys.identifierid", 24);
}
/** Count real foreach names, including empty properties; getter success alone is insufficient. */
size_t foreign_count() {
    size_t count = 0;
    const int result = __system_property_foreach([](const prop_info *pi, void *cookie) {
        __system_property_read_callback(pi, [](void *out, const char *name, const char *, uint32_t) {
            if (foreign_name(name)) ++*static_cast<size_t *>(out);
        }, cookie);
    }, &count);
    return result ? SIZE_MAX : count;
}
/** Check exec starts from the bound directory rather than inheriting only the parent's VMA edits. */
size_t child_foreign_count() {
    FILE *child = popen("/system/bin/getprop", "r");
    if (!child) return SIZE_MAX;
    size_t count = 0;
    char line[4096];
    while (fgets(line, sizeof(line), child)) {
        char *end = strstr(line, "]: [");
        if (line[0] != '[' || !end) continue;
        *end = 0;
        if (foreign_name(line + 1)) ++count;
    }
    return pclose(child) == 0 ? count : SIZE_MAX;
}
/** Remove only this probe's exact staging directory after detaching its private view. */
void cleanup(pid_t worker) {
    umount2("/dev/__properties__", MNT_DETACH);
    const auto path = "/dev/.na_props_" + std::to_string(getpid()) + "_" + std::to_string(worker);
    if (!stage_directory(path.c_str())) return;
    DIR *directory = opendir(path.c_str());
    if (!directory) return;
    while (auto *entry = readdir(directory)) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        unlink((path + "/" + entry->d_name).c_str());
    }
    closedir(directory);
    rmdir(path.c_str());
}
}

/** Validate filtering without changing installed modules, configuration, or the system property service. */
int main(int argc, char **argv) {
    setbuf(stdout, nullptr);
    const bool reject = argc == 2 && !strcmp(argv[1], "--reject");
    if (argc > 1 && !reject) return 2;
    if (getuid() || unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return 20;
    nativeprofile::Profile profile;
    profile.matched = true;
    profile.properties = {{"ro.product.brand", "HUAWEI"}, {"ro.product.system_ext.brand", "HUAWEI"},
        {"ro.system_ext.build.fingerprint", "HUAWEI/a/a:16/id/1:user/release-keys"}};
    const auto before = foreign_count();
    check(before != SIZE_MAX && before > 0, "device provides real foreign-vendor properties for this regression");
    const auto edits = profile_edits(profile);
    std::set<std::string> paths;
    for (const auto &area : edits) paths.insert(area.first);
    auto original = profile;
    original.matched = false;
    for (auto &property : original.properties) {
        char value[PROP_VALUE_MAX]{};
        __system_property_get(property.first.c_str(), value);
        property.second = value;
    }
    struct stat serial_before{}, serial_after{};
    if (stat("/dev/__properties__/properties_serial", &serial_before)) return 21;
    auto *status = static_cast<SharedStatus *>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (status == MAP_FAILED) return 22;
    status->property_result = -100;
    NamespaceRequest request{};
    request.pid = getpid(); request.uid = getuid(); request.start_time = process_start_time(getpid());
    request.property_reload = nativeprofile_zygote_reload ? 1 : 0;
    const pid_t worker = fork();
    if (!worker) {
        const int domain = prepare_mount_worker();
        const int result = domain > 0 ? initialize_properties(request, profile, edits, status) : domain;
        __atomic_store_n(&status->property_result, result, __ATOMIC_RELEASE);
        _exit(result == 2 ? 0 : 1);
    }
    if (worker < 0) return 23;
    int result = -100;
    for (int attempt = 0; attempt < 500 && result == -100; ++attempt) {
        usleep(10000); result = __atomic_load_n(&status->property_result, __ATOMIC_ACQUIRE);
    }
    const bool values = result == 1 && reload_rebuilt_properties(profile, paths, nativeprofile_zygote_reload) >= 3;
    __atomic_store_n(&status->property_verified, values && !reject ? 1 : -1, __ATOMIC_RELEASE);
    int child_status = 0;
    while (waitpid(worker, &child_status, 0) < 0 && errno == EINTR) {}
    check(values, "production context reload verifies identity values and vendor enumeration");
    if (reject) {
        check(status->property_result == -60 && WIFEXITED(child_status) && WEXITSTATUS(child_status) == 1,
            "rejected acknowledgement rolls back the private directory");
        check(reload_rebuilt_properties(original, paths, nativeprofile_zygote_reload, false) >= 3,
            "rollback reopens original identities and deletion-only contexts");
        check(foreign_count() == before && child_foreign_count() == before,
            "rejected transaction restores parent and exec vendor enumeration");
        cleanup(worker);
        munmap(status, 4096);
        printf("vendor_device_failures=%d\n", failures);
        return failures ? 1 : 0;
    }
    check(WIFEXITED(child_status) && !WEXITSTATUS(child_status), "production transaction commits the verified directory");
    const auto remaining = foreign_count(), child_remaining = child_foreign_count();
    printf("foreign_before=%zu foreign_after=%zu child_after=%zu property_result=%d\n", before, remaining, child_remaining, status->property_result);
    check(remaining == 0, "real bionic foreach cannot enumerate foreign vendor names");
    check(child_remaining == 0, "exec getprop sees the same vendor-free private directory");
    check(!__system_property_find("ro.oplus.image.system_ext.brand") && !__system_property_find("ro.product.oplus.cpuinfo"), "direct property lookup cannot rediscover removed names");
    check(!stat("/dev/__properties__/properties_serial", &serial_after) && serial_before.st_ino == serial_after.st_ino &&
        serial_before.st_dev == serial_after.st_dev, "untouched live serial metadata retains its original inode");
    cleanup(worker);
    munmap(status, 4096);
    printf("vendor_device_failures=%d\n", failures);
    return failures ? 1 : 0;
}
