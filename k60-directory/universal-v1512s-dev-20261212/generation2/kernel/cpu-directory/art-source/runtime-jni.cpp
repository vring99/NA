#include "../../json.hpp"
#include <jni.h>
#include <cerrno>
#include <fcntl.h>
#include <fstream>
#include <linux/magic.h>
#include <string>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

namespace {
using Json = nlohmann::ordered_json;
/** Preserve actual open/read errors, including the difference between an empty value and a denied file. */
Json read_file(const std::string &path, int directory = AT_FDCWD) {
    const int descriptor = openat(directory, path.c_str(), O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) return {{"error", errno}};
    std::string bytes;
    char buffer[4096];
    int error = 0;
    for (;;) {
        const auto size = read(descriptor, buffer, sizeof(buffer));
        if (size < 0 && errno == EINTR) continue;
        if (size < 0) { error = errno; break; }
        if (!size) break;
        bytes.append(buffer, static_cast<size_t>(size));
        if (bytes.size() > 65536) { error = EFBIG; break; }
    }
    close(descriptor);
    return {{"error", error}, {"bytes", bytes}};
}
/** Capture real process attributes as text without changing credentials, mounts or process filters. */
std::string text_file(const char *path) {
    std::ifstream input(path);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

/** Observe the real process-level proc symlink before any fixture namespace read, without writing its metadata. */
Json namespace_observation() {
    timespec now{};
    if (clock_gettime(CLOCK_REALTIME_COARSE, &now)) return {{"error", errno}};
    usleep(100);
    struct stat link{};
    if (fstatat(AT_FDCWD, "/proc/self/ns/mnt", &link, AT_SYMLINK_NOFOLLOW)) return {{"error", errno}};
    const int64_t delta = (static_cast<int64_t>(link.st_ctim.tv_sec) - now.tv_sec) * 1000000000LL +
        link.st_ctim.tv_nsec - now.tv_nsec;
    return {{"error", 0}, {"delta_ns", delta}, {"mode", link.st_mode & S_IFMT}};
}

/** Exercise real getname failures in each ART process without changing the expected CPU node assertions. */
template <typename Check>
void check_lookup_errors(const Check &check) {
    struct stat status{};
    struct statfs filesystem{};
    errno = 0;
    int value = fstatat(AT_FDCWD, "", &status, 0);
    check("empty_fstatat_native_errno", value == -1 && errno == ENOENT, {{"result", value}, {"error", errno}});
    errno = 0;
    value = statfs("", &filesystem);
    check("empty_statfs_native_errno", value == -1 && errno == ENOENT, {{"result", value}, {"error", errno}});
    errno = 0;
    long access = syscall(SYS_faccessat, AT_FDCWD, "", F_OK);
    check("empty_faccessat_native_errno", access == -1 && errno == ENOENT, {{"result", access}, {"error", errno}});
    errno = 0;
    access = syscall(SYS_faccessat, AT_FDCWD, static_cast<uintptr_t>(1), F_OK);
    check("faulted_faccessat_native_errno", access == -1 && errno == EFAULT, {{"result", access}, {"error", errno}});
    const std::string overlong(4096, 'x');
    errno = 0;
    value = fstatat(AT_FDCWD, overlong.c_str(), &status, 0);
    check("overlong_fstatat_native_errno", value == -1 && errno == ENAMETOOLONG,
          {{"result", value}, {"error", errno}});
}
}

/** Read all public reference records through normal app syscalls after the production Zygisk callback has returned. */
extern "C" JNIEXPORT jstring JNICALL
Java_io_nativeprofile_sysfsfixture_NativeRuntime_verify(JNIEnv *environment, jclass, jstring expected) {
    const char *input = environment->GetStringUTFChars(expected, nullptr);
    if (!input) return nullptr;
    Json reference = Json::parse(input, nullptr, false);
    environment->ReleaseStringUTFChars(expected, input);
    Json result{{"pid", getpid()}, {"uid", getuid()}, {"gid", getgid()}, {"abi_bits", sizeof(void *) * 8},
        {"selinux", text_file("/proc/self/attr/current")}, {"real_ART", true}, {"seccomp_used", false}};
    if (!reference.is_object() || !reference.contains("cpu") || !reference["cpu"].is_string() ||
        !reference.contains("nodes") || !reference["nodes"].is_object() || reference["nodes"].empty()) {
        result["invalid_reference"] = true; result["failures"] = 1;
        return environment->NewStringUTF(result.dump().c_str());
    }
    unsigned checks = 0, failures = 0;
    result["failed_checks"] = Json::array();
    /** Keep every failure visible while bounding report size for the real Binder transport. */
    const auto check = [&](const std::string &name, bool passed, const Json &detail = Json::object()) {
        ++checks;
        if (!passed) { ++failures; result["failed_checks"].push_back({{"name", name}, {"detail", detail}}); }
    };
    const auto namespace_metadata = namespace_observation();
    check("original_proc_namespace_metadata", namespace_metadata.value("error", -1) == 0 &&
        namespace_metadata.value("mode", 0) == S_IFLNK &&
        namespace_metadata.value("delta_ns", int64_t{-1}) >= 0, namespace_metadata);
    const auto cpuinfo = read_file("/proc/cpuinfo");
    check("cpuinfo_exact_bytes", cpuinfo.value("error", -1) == 0 && cpuinfo["bytes"] == reference["cpu"], cpuinfo);
    const int root = open("/sys/devices/system/cpu", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    check("cpu_directory_open", root >= 0, {{"error", root < 0 ? errno : 0}});
    check_lookup_errors(check);
    struct statfs filesystem{};
    const int queried = root < 0 ? -1 : fstatfs(root, &filesystem);
    check("honest_directory_filesystem", !queried && filesystem.f_type == 0x4e414350,
        {{"error", queried ? errno : 0}, {"magic", filesystem.f_type}});
    unsigned values = 0, denied = 0, absent = 0;
    for (auto node = reference["nodes"].begin(); node != reference["nodes"].end(); ++node) {
        const auto path = "/sys/devices/system/cpu/" + node.key();
        const auto absolute = read_file(path);
        if (node->is_string()) {
            ++values;
            check(node.key() + ":value", absolute.value("error", -1) == 0 && absolute["bytes"] == *node, absolute);
        } else if (node->is_null()) {
            ++absent;
            check(node.key() + ":absent", absolute.value("error", -1) == ENOENT, absolute);
        } else if (node->is_boolean() && !node->get<bool>()) {
            ++denied;
            check(node.key() + ":denied", absolute.value("error", -1) == EACCES ||
                absolute.value("error", -1) == EPERM, absolute);
        } else {
            check(node.key() + ":invalid_reference", false);
        }
        check(node.key() + ":relative", root >= 0 && read_file(node.key(), root) == absolute);
    }
    if (root >= 0) close(root);
    const auto mounts = text_file("/proc/self/mountinfo");
    check("no_cpu_snapshot_mount", !mounts.empty() &&
        mounts.find(" /sys/devices/system/cpu ") == std::string::npos &&
        mounts.find(" - na_cpu_directory ") == std::string::npos);
    result["checks"] = checks; result["failures"] = failures;
    result["values"] = values; result["denied"] = denied; result["absent"] = absent;
    result["mountinfo"] = mounts;
    result["maps"] = text_file("/proc/self/maps");
    return environment->NewStringUTF(result.dump().c_str());
}

/** Capture the real native view before activation and after target withdrawal, without supplying a model or route. */
extern "C" JNIEXPORT jstring JNICALL
Java_io_nativeprofile_sysfsfixture_NativeRuntime_nativeState(JNIEnv *environment, jclass) {
    Json result{{"pid", getpid()}, {"uid", getuid()}, {"gid", getgid()}, {"abi_bits", sizeof(void *) * 8},
        {"selinux", text_file("/proc/self/attr/current")}, {"real_ART", true}, {"seccomp_used", false},
        {"mode", "native"}};
    unsigned checks = 0, failures = 0;
    result["failed_checks"] = Json::array();
    /** Preserve every native-view failure rather than converting an unreadable file into a passed observation. */
    const auto check = [&](const char *name, bool passed, const Json &detail = Json::object()) {
        ++checks;
        if (!passed) { ++failures; result["failed_checks"].push_back({{"name", name}, {"detail", detail}}); }
    };
    const auto namespace_metadata = namespace_observation();
    check("original_proc_namespace_metadata", namespace_metadata.value("error", -1) == 0 &&
        namespace_metadata.value("mode", 0) == S_IFLNK &&
        namespace_metadata.value("delta_ns", int64_t{-1}) >= 0, namespace_metadata);
    const auto cpuinfo = read_file("/proc/cpuinfo");
    check("native_cpuinfo_readable", cpuinfo.value("error", -1) == 0 &&
        cpuinfo.contains("bytes") && !cpuinfo["bytes"].get<std::string>().empty(), cpuinfo);
    result["cpuinfo"] = cpuinfo;
    const int root = open("/sys/devices/system/cpu", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    check("native_cpu_directory_open", root >= 0, {{"error", root < 0 ? errno : 0}});
    check_lookup_errors(check);
    struct statfs filesystem{};
    const int queried = root < 0 ? -1 : fstatfs(root, &filesystem);
    check("native_sysfs_identity", !queried && filesystem.f_type == SYSFS_MAGIC,
        {{"error", queried ? errno : 0}, {"magic", filesystem.f_type}});
    result["possible"] = read_file("possible", root);
    result["present"] = read_file("present", root);
    check("native_possible_readable", result["possible"].value("error", -1) == 0, result["possible"]);
    check("native_present_readable", result["present"].value("error", -1) == 0, result["present"]);
    if (root >= 0) close(root);
    const auto mounts = text_file("/proc/self/mountinfo");
    check("native_no_snapshot_mount", !mounts.empty() &&
        mounts.find(" /sys/devices/system/cpu ") == std::string::npos &&
        mounts.find(" - na_cpu_directory ") == std::string::npos);
    result["checks"] = checks; result["failures"] = failures;
    result["mountinfo"] = mounts;
    result["maps"] = text_file("/proc/self/maps");
    return environment->NewStringUTF(result.dump().c_str());
}
