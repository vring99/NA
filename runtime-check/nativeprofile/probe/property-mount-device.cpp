// Run the production property transaction in a disposable, private mount namespace.
#define NATIVEPROFILE_STANDALONE
#define main nativeprofile_legacy_probe_main
#include "../runtime.cpp"
#undef main

namespace {
int mount_test_failures = 0;

/** Report structural invariants only; the probe never prints real or configured property values. */
void mount_check(bool ok, const char *name) {
    printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) ++mount_test_failures;
}

/** Count actual property mountpoints in complete procfs evidence, not substring matches in paths or options. */
std::pair<size_t, size_t> property_mount_counts() {
    const auto text = read_stream("/proc/self/mountinfo", 2 * 1024 * 1024);
    if (text.empty() || text.back() != '\n') return {SIZE_MAX, SIZE_MAX};
    std::istringstream lines(text);
    std::string line;
    size_t directories = 0, files = 0;
    while (std::getline(lines, line)) {
        std::istringstream fields(line);
        std::string id, parent, device, root, point;
        if (!(fields >> id >> parent >> device >> root >> point)) return {SIZE_MAX, SIZE_MAX};
        if (point == "/dev/__properties__") ++directories;
        if (point.rfind("/dev/__properties__/", 0) == 0) ++files;
    }
    return {directories, files};
}
} // namespace

/** Use only a test process's namespace; production properties, installed modules and the ordinary detector stay unchanged. */
int main() {
    setbuf(stdout, nullptr);
    printf("property-mount-probe uid=%u\n", static_cast<unsigned>(getuid()));
    struct stat before_namespace{}, after_namespace{}, before_info{}, before_serial{};
    if (getuid() != 0 || stat("/proc/self/ns/mnt", &before_namespace) || unshare(CLONE_NEWNS) ||
        mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) ||
        stat("/proc/self/ns/mnt", &after_namespace) || before_namespace.st_ino == after_namespace.st_ino) {
        perror("private namespace precondition");
        return 20;
    }
    const auto initial = property_mount_counts();
    mount_check(initial.first == 0 && initial.second == 0, "isolated test starts without property overlays");
    if (initial.first || initial.second || stat("/dev/__properties__/property_info", &before_info) ||
        stat("/dev/__properties__/properties_serial", &before_serial)) return 22;
    nativeprofile::Profile profile;
    profile.matched = true;
    profile.properties = {{"ro.product.model", "NA_TRANSACTION_TEST"},
                          {"ro.build.fingerprint", "NA/TEST/TEST:15/A/1:user/release-keys"}};
    const auto edits = profile_edits(profile);
    mount_check(edits.size() == 2, "two configured fields resolve to separate real property areas");
    if (edits.size() != 2) return 23;
    auto *status = static_cast<SharedStatus *>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (status == MAP_FAILED) return 24;
    status->property_result = -100;
    NamespaceRequest request{};
    request.pid = getpid(); request.uid = getuid(); request.start_time = process_start_time(getpid());
    const pid_t worker = fork();
    if (!worker) {
        const int domain = prepare_mount_worker();
        const int result = domain > 0 ? initialize_properties(request, profile, edits, status) : domain;
        __atomic_store_n(&status->property_result, result, __ATOMIC_RELEASE);
        _exit(result == 2 ? 0 : 1);
    }
    if (worker < 0) { munmap(status, 4096); return 25; }
    int result = -100;
    for (int attempt = 0; attempt < 500 && result == -100; ++attempt) {
        usleep(10000);
        result = __atomic_load_n(&status->property_result, __ATOMIC_ACQUIRE);
    }
    const bool valid = result == 1 && reload_bound_areas(profile) == 2 && properties_match(profile);
    __atomic_store_n(&status->property_verified, valid ? 1 : -1, __ATOMIC_RELEASE);
    int child_status = 0;
    while (waitpid(worker, &child_status, 0) < 0 && errno == EINTR) {}
    mount_check(valid && WIFEXITED(child_status) && !WEXITSTATUS(child_status) && status->property_result == 2,
                "production property transaction verifies both selected fields");
    const auto actual = property_mount_counts();
    printf("property_directory_mounts=%zu property_file_mounts=%zu\n", actual.first, actual.second);
    mount_check(actual.first == 1 && actual.second == 0, "property view has one directory mount and no per-file mounts");
    struct stat after_info{}, after_serial{};
    mount_check(!stat("/dev/__properties__/property_info", &after_info) &&
                before_info.st_dev == after_info.st_dev && before_info.st_ino == after_info.st_ino &&
                !stat("/dev/__properties__/properties_serial", &after_serial) &&
                before_serial.st_dev == after_serial.st_dev && before_serial.st_ino == after_serial.st_ino,
                "unmodified property metadata and serial retain their original inodes");
    const int property_result_last = status->property_result, property_verified_last = status->property_verified;
    printf("property_result_last=%d property_verified_last=%d\n", property_result_last, property_verified_last);
    munmap(status, 4096);
    printf("property_mount_failures=%d\n", mount_test_failures);
    return mount_test_failures ? 1 : 0;
}
