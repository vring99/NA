#include "target_filter.hpp"
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <unistd.h>

static int failures = 0, checks = 0;
/** Report every behavioral assertion so a false pass cannot hide a skipped case. */
static void check(bool condition, const char *name) {
    ++checks;
    printf("%s %s\n", condition ? "PASS" : "FAIL", name);
    if (!condition) ++failures;
}
/** Write only disposable revision fixtures in the test's freshly created private directory. */
static void write_fixture(const std::string &path, const char *bytes) {
    const int fd = open(path.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (fd < 0 || write(fd, bytes, strlen(bytes)) != static_cast<ssize_t>(strlen(bytes))) exit(2);
    close(fd);
}
/** Exercise real filesystem revisions, conservative package/user selection and invalidation races. */
int main() {
    char directory[] = "/data/nativeprofile-state/target-filter-test-XXXXXX";
    if (!mkdtemp(directory)) return 2;
    const std::string root(directory), module = root + "/module", state = root + "/state";
    if (mkdir(module.c_str(), 0700) || mkdir(state.c_str(), 0700)) return 2;
    write_fixture(module + "/.manifest.json", "manifest-fixture");
    write_fixture(module + "/.version", "version-fixture");
    write_fixture(state + "/config.enc", "encrypted-fixture");
    write_fixture(state + "/config.key", "key-fixture-not-a-real-key");
    auto document = nlohmann::ordered_json::parse(R"({"schema":1,"enabled":true,"cpu_enabled":false,"profiles":{"p":{"label":"fixture","device":{"MODEL":"Fixture"}}},"targets":[{"package":"com.example.all","profile":"p","user":"all"},{"package":"com.example.work","profile":"p","user":10}]})");
    nativeprofile::TargetFilter filter;
    const auto first = nativeprofile::target_stamp(module, state);
    check(first.valid, "read real baseline with optional override absent");
    check(!filter.excludes(first, "com.example.none", 0), "cold filter requires validated snapshot");
    check(filter.remember(first, first, document), "remember validated stable routing");
    check(filter.excludes(first, "com.example.none:child", 0), "unconfigured process is skipped");
    check(!filter.excludes(first, "com.example.all", 0), "configured app always requires full authorization");
    check(!filter.excludes(first, "com.example.all:worker", 10), "configured child and all-user scope are retained");
    check(filter.excludes(first, "com.example.work", 0), "other user's target is skipped");
    check(!filter.excludes(first, "com.example.work:worker", 10), "explicit user target requires authorization");
    write_fixture(state + "/overrides.enc", "new-override");
    const auto changed = nativeprofile::target_stamp(module, state);
    check(!filter.excludes(changed, "com.example.none", 0), "new override invalidates old negatives immediately");
    check(!filter.remember(first, changed, document), "concurrent config mutation rejects cache publication");
    document["targets"].push_back({{"package","com.example.none"},{"profile","p"},{"user","all"}});
    check(filter.remember(changed, changed, document), "new config revision can be validated and remembered");
    check(!filter.excludes(changed, "com.example.none", 0), "newly configured package is never skipped");
    check(filter.excludes(changed, "com.example.unlisted", 0), "other unlisted package still skips work");
    write_fixture(module + "/disable", "");
    check(!filter.excludes(nativeprofile::target_stamp(module, state), "com.example.unlisted", 0), "disable marker invalidates routing");
    unlink((module + "/disable").c_str());
    check(!filter.remember(changed, changed, nlohmann::ordered_json::object()), "malformed config is not cached");
    check(!filter.excludes(changed, "com.example.unlisted", 0), "failed publication drops previous routing");
    document["enabled"] = false;
    check(filter.remember(changed, changed, document), "validated global-off state can be remembered");
    check(filter.excludes(changed, "com.example.all", 0), "global-off never authorizes even a configured app");
    unlink((state + "/overrides.enc").c_str());
    check(!filter.excludes(nativeprofile::target_stamp(module, state), "com.example.all", 0), "removed override invalidates global-off hint");
    document["enabled"] = true;
    const auto with_manual_base = nativeprofile::target_stamp(module, state);
    check(filter.remember(with_manual_base, with_manual_base, document), "remember routing before manual package file");
    check(filter.excludes(with_manual_base, "com.example.manual", 0), "unlisted manual target skipped before packages.conf");
    write_fixture(state + "/packages.conf", "com.example.manual=p\n");
    const auto manual_added = nativeprofile::target_stamp(module, state);
    check(!filter.excludes(manual_added, "com.example.manual", 0), "new packages.conf invalidates old negative hint");
    check(filter.remember(manual_added, manual_added, document), "remember routing with packages.conf present");
    write_fixture(state + "/packages.conf", "com.example.manual=p\ncom.example.other=p\n");
    check(!filter.excludes(nativeprofile::target_stamp(module, state), "com.example.other", 0), "updated packages.conf invalidates old negative hint");
    const auto manual_updated = nativeprofile::target_stamp(module, state);
    check(filter.remember(manual_updated, manual_updated, document), "remember routing with updated packages.conf");
    unlink((state + "/packages.conf").c_str());
    check(!filter.excludes(nativeprofile::target_stamp(module, state), "com.example.other", 0), "removed packages.conf invalidates routing");
    write_fixture(state + "/replacement", "encrypted-fixture");
    rename((state + "/replacement").c_str(), (state + "/config.enc").c_str());
    check(!(first == nativeprofile::target_stamp(module, state)), "same-size atomic replacement invalidates by inode");
    unlink((state + "/config.enc").c_str());
    check(!nativeprofile::target_stamp(module, state).valid, "missing required config disables fast path");
    symlink((module + "/.version").c_str(), (state + "/config.enc").c_str());
    check(!nativeprofile::target_stamp(module, state).valid, "symlink state disables fast path");
    for (const auto &file : {module+"/.manifest.json", module+"/.version", module+"/disable", state+"/config.enc", state+"/config.key", state+"/overrides.enc", state+"/packages.conf", state+"/replacement"}) unlink(file.c_str());
    rmdir(module.c_str()); rmdir(state.c_str()); rmdir(root.c_str());
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
