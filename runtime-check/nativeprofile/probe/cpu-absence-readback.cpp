#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "runtime/cpu-sysfs-view.hpp"
#include <cstdio>
#include <cstdlib>

/** Exercise ordinary missing-node readback against real files, symlinks and an inaccessible parent. */
int main() {
    char folder[] = "/tmp/na-sysfs-absence-XXXXXX";
    if (!mkdtemp(folder)) return 2;
    const std::string root = std::string(folder) + "/";
    const std::string devices = root + "devices", soc = devices + "/soc0", leaf = soc + "/soc_id";
    int failures = 0, checks = 0;
    const auto check = [&](bool condition, const char *label) {
        ++checks;
        if (!condition) { ++failures; std::fprintf(stderr, "FAIL %s\n", label); }
    };
    nativeprofile::Profile profile;
    profile.cpu_sysfs_absent_paths.insert("/sys/devices/soc0/soc_id");
    check(nativeprofile::verify_cpu_sysfs(profile, root, 1, root), "missing parent retains true absence");
    if (mkdir(devices.c_str(), 0700) || mkdir(soc.c_str(), 0700)) return 3;
    check(nativeprofile::verify_cpu_sysfs(profile, root, 1, root), "missing leaf is accepted");
    int descriptor = open(leaf.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0000);
    if (descriptor < 0) return 4;
    close(descriptor);
    check(!nativeprofile::verify_cpu_sysfs(profile, root, 1, root), "present read-denied empty file is not absence");
    if (unlink(leaf.c_str()) || symlink("no-such-target", leaf.c_str())) return 5;
    check(!nativeprofile::verify_cpu_sysfs(profile, root, 1, root), "dangling symlink is present to lstat");
    if (unlink(leaf.c_str()) || chmod(soc.c_str(), 0000)) return 6;
    if (geteuid())
        check(!nativeprofile::verify_cpu_sysfs(profile, root, 1, root), "parent permission rejection is not absence");
    if (chmod(soc.c_str(), 0700)) return 7;
    profile.cpu_sysfs_absent_paths = {"/proc/cpuinfo"};
    check(!nativeprofile::verify_cpu_sysfs(profile, root, 1, root), "out-of-scope readback is rejected");
    profile.cpu_sysfs_absent_paths.clear();
    check(nativeprofile::verify_cpu_sysfs(profile, root, 1, root), "legacy CPU-only readback has no external path requirement");
    if (rmdir(soc.c_str()) || rmdir(devices.c_str()) || rmdir(folder)) return 8;
    std::printf("checks=%d failures=%d scope=ordinary-host-readback mounted=false\n", checks, failures);
    return failures ? 1 : 0;
}
