#include "../../json.hpp"
#include <jni.h>
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <set>
#include <string>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

namespace {
using Json = nlohmann::ordered_json;

/** Read an actual process attribute without interpreting an inaccessible read as a passing result. */
std::string text_file(const char *path) {
    std::ifstream input(path);
    return std::string(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}

/** Read through the caller's own real file operations, retaining precise open/read error codes. */
Json bytes_at(int directory, const char *path) {
    const int fd = openat(directory, path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return Json{{"error", errno}};
    std::string bytes;
    char buffer[4096];
    ssize_t count;
    while ((count = read(fd, buffer, sizeof(buffer))) > 0)
        bytes.append(buffer, static_cast<size_t>(count));
    const int error = count < 0 ? errno : 0;
    close(fd);
    return Json{{"error", error}, {"bytes", bytes}};
}

/** Capture one complete directory's real entries for exact configured/native merge comparison. */
Json entries_at(int root, const char *path, std::set<std::string> &names) {
    const int fd = openat(root, path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return Json{{"error", errno}};
    DIR *directory = fdopendir(fd);
    if (!directory) { const int error = errno; close(fd); return Json{{"error", error}}; }
    errno = 0;
    while (const auto entry = readdir(directory)) {
        if (std::string(entry->d_name) != "." && std::string(entry->d_name) != "..")
            names.emplace(entry->d_name);
        errno = 0;
    }
    const int error = errno;
    closedir(directory);
    return Json{{"error", error}, {"names", names}};
}
}

/** Exercise SOURCE and configured states inside real ordinary/isolated ART, leaving filters and mount state unchanged. */
extern "C" JNIEXPORT jstring JNICALL
Java_io_nativeprofile_sysfsfixture_NativeSource_run(JNIEnv *environment, jclass, jint root) {
    Json result{{"pid", getpid()}, {"uid", getuid()}, {"gid", getgid()},
                {"selinux", text_file("/proc/self/attr/current")}, {"real_ART", true},
                {"abi_bits", sizeof(void *) * 8}, {"checks", Json::array()}};
    unsigned failures = 0;
    const auto check = [&](const char *name, bool passed, Json detail = Json::object()) {
        result["checks"].push_back(Json{{"name", name}, {"passed", passed}, {"detail", std::move(detail)}});
        if (!passed) ++failures;
    };
    const auto before_mounts = text_file("/proc/self/mountinfo");
    const int seccomp = prctl(PR_GET_SECCOMP), nnp = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    const int source = open("/sys/devices/system/cpu", O_PATH | O_DIRECTORY | O_CLOEXEC);
    check("native CPU source descriptor", source >= 0, Json{{"error", source < 0 ? errno : 0}});
    if (source >= 0) {
        for (const char *path : {"possible", "present", "cpu0/topology/core_id",
                                 "cpu0/cpufreq/cpuinfo_cur_freq", "cpu0/cpufreq/scaling_driver"}) {
            const auto expected = bytes_at(source, path), actual = bytes_at(root, path);
            check(path, expected == actual, Json{{"native", expected}, {"view", actual}});
        }
        std::set<std::string> expected_names, actual_names;
        const auto native_entries = entries_at(source, "cpu0", expected_names);
        const auto view_entries = entries_at(root, "cpu0", actual_names);
        expected_names.insert("cpu_capacity");
        expected_names.insert("online");
        check("source enumeration and configured overrides",
              native_entries["error"] == 0 && view_entries["error"] == 0 && expected_names == actual_names,
              Json{{"native", native_entries}, {"view", view_entries}});
        close(source);
    }
    const auto value = bytes_at(root, "cpu0/cpu_capacity");
    check("configured value", value["error"] == 0 && value["bytes"] == "configured-k60\n", value);
    const auto denied = bytes_at(root, "cpu0/online");
    check("configured denial", denied["error"] == EACCES, denied);
    const auto absent = bytes_at(root, "cpu0/topology/core_siblings_list");
    check("configured absence", absent["error"] == ENOENT, absent);
    struct statfs filesystem{};
    const int statfs_result = fstatfs(root, &filesystem);
    check("honest filesystem metadata", !statfs_result && filesystem.f_type == 0x4e414350,
          Json{{"error", statfs_result ? errno : 0}, {"magic", filesystem.f_type}});
    check("mount table unchanged", !before_mounts.empty() && before_mounts == text_file("/proc/self/mountinfo"));
    check("existing filters unchanged", seccomp >= 0 && nnp >= 0 &&
          seccomp == prctl(PR_GET_SECCOMP) && nnp == prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
    result["failures"] = failures;
    result["seccomp_used"] = false;
    result["system_path_routed"] = false;
    const auto text = result.dump();
    return environment->NewStringUTF(text.c_str());
}
